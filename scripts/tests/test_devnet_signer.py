"""Tests of the SIGNER modes of the testbed (#328). No live BN, no sockets."""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from conftest import HANG_LIMIT_S, load_script
from test_attach_rvc import (
    free_port,
    inventory_rows,
    kill_pid,
    plant_attach_tree,
    read_pidfile,
    run_attach,
    write_curl_stub,
    write_rvc_stub,
)
from test_devnet_common_sh import run_common

DEVNET = Path(__file__).resolve().parents[1] / "devnet"
VECTORS = json.loads(
    (Path(__file__).parent / "fixtures/eip2335/vectors.json").read_text()
)
# The secret and the processed password of the EIP-2335 test vectors.
SECRET = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
PASSWORD = "testpassword\U0001f511"

# Stands in for rvc-signer: split-key writes the layout of the real command, and
# serve listens on both ports. The node in DEAD_NODE exits at its start.
SIGNER_STUB = r"""#!/usr/bin/env python3
import json, os, pathlib, re, socket, sys, time
args = sys.argv[1:]
opt = lambda name: args[args.index(name) + 1]
if args[0] == "split-key":
    for i in range(1, int(opt("--shares")) + 1):
        share = pathlib.Path(opt("--output-dir")) / f"share-{i}"
        share.mkdir(parents=True)
        (share / "keystore.json").write_text("{}")
        (share / "share-meta.json").write_text(json.dumps({"index": i}))
    sys.exit(0)
print("MNEMONIC" in os.environ, " ".join(args), flush=True)
config = pathlib.Path(opt("--config"))
if config.parent.name == os.environ.get("DEAD_NODE"):
    sys.exit(1)
grpc = re.search(r'listen_address = "(.*)"', config.read_text())[1]
listeners = []
for address in (opt("--metrics-address"), grpc):
    host, port = address.split(":")
    listeners.append(socket.create_server((host, int(port))))
time.sleep(60)
"""
# The stubs are Python processes: give the name of the real binary.
PS_STUB = """#!/bin/sh
case "$*" in
  *comm=*) case "$(/bin/ps -ww -p "$2" -o args=)" in *"rvc-signer serve"*) echo rvc-signer; exit;; *"/rvc start"*) echo rvc; exit;; esac;;
esac
exec /bin/ps "$@"
"""


@pytest.mark.parametrize("kdf", ["scrypt", "pbkdf2"])
def test_reencrypt_keeps_the_secret_of_the_eip2335_vector(kdf: str):
    keys = load_script("devnet_signer_keys")
    out = keys.reencrypt(json.loads(json.dumps(VECTORS[kdf])), PASSWORD, "new")
    crypto = out["crypto"]
    message = bytes.fromhex(crypto["cipher"]["message"])
    key = keys.derive(crypto["kdf"], "new")
    assert crypto["checksum"]["message"] == keys.checksum(key, message)
    iv = crypto["cipher"]["params"]["iv"]
    assert keys.aes_ctr(key[:16], iv, message).hex() == SECRET


def test_reencrypt_refuses_a_wrong_password():
    keys = load_script("devnet_signer_keys")
    with pytest.raises(ValueError, match="wrong password"):
        keys.reencrypt(VECTORS["pbkdf2"], "wrong", "new")


WORKER = os.environ.get("PYTEST_XDIST_WORKER", "gw0")


def signer_ports(worker: str) -> range:
    """The first ports for the signer stub. Each of eight pytest workers has its own range.

    The nodes use consecutive ports, so the ranges stay below the ephemeral range.
    """
    start = 10000 + int(worker.removeprefix("gw")) % 8 * 2500
    return range(start, start + 2500, 10)


def test_no_two_workers_share_a_signer_port():
    ports = [port for worker in range(8) for port in signer_ports(f"gw{worker}")]
    assert len(ports) == len(set(ports)) == 2000
    assert min(ports) >= 10000 and max(ports) < 30000


@pytest.fixture
def signer(tmp_path: Path):
    """Run attach-rvc.sh with a stub signer. Yields run(mode) and the data dir."""
    data = tmp_path / "data"
    plant_attach_tree(data)
    keystore = VECTORS["pbkdf2"]
    keys_dir = data / "keys" / "rvc"
    lines = []
    for path in sorted(keys_dir.glob("keystore-*.json")):
        pubkey = path.stem.removeprefix("keystore-0x")
        path.write_text(json.dumps({**keystore, "pubkey": pubkey}))
        lines.append(f"0x{pubkey}={PASSWORD}\n")
    (keys_dir / "passwords.txt").write_text("".join(lines))
    stub = tmp_path / "rvc-signer"
    stub.write_text(SIGNER_STUB)
    stub.chmod(0o755)
    ps = tmp_path / "bin" / "ps"
    ps.parent.mkdir()
    ps.write_text(PS_STUB)
    ps.chmod(0o755)
    curl, _ = write_curl_stub(tmp_path)
    port, signer_port = free_port(), random.choice(signer_ports(WORKER))
    rvc, *_ = write_rvc_stub(tmp_path, port=port)
    rvc_text = rvc.read_text()
    env = {
        "SIGNER_BIN": str(stub),
        "MNEMONIC": "x",
        "SIGNER_GRPC_PORT": str(signer_port),
        "SIGNER_METRICS_PORT": str(signer_port + 5),
        "PATH": f"{ps.parent}:{os.environ['PATH']}",
    }

    def run(mode: str, *args: str, keys: int | None = len(lines), **extra: str):
        line = f"gRPC remote signer connected (v2) url=x key_count={keys}"
        line = "no signer" if keys is None else line
        rvc.write_text(rvc_text.replace("rvc-stub mode=%s", line + " %s"))
        return run_attach(
            tmp_path,
            ["--run-dir", str(tmp_path / "runs" / "r"), "--timeout", "10", *args],
            rvc=rvc,
            curl=curl,
            port=port,
            extra={**env, "SIGNER": mode, **extra},
            timeout=HANG_LIMIT_S,
        )

    run.env = env

    yield run, data, tmp_path / "runs" / "r"
    kill_pid(read_pidfile(data))
    for pidfile in data.glob("signer/node-*/signer.pid"):
        kill_pid(int(pidfile.read_text()))


@pytest.mark.parametrize(("mode", "nodes"), [("basic", 1), ("dvt", 3)])
def test_the_signer_holds_every_key_of_rvc(signer, mode: str, nodes: int):
    run, data, run_dir = signer
    proc = run(mode)
    assert proc.returncode == 0, proc.stderr

    pubkeys = (data / "keys" / "rvc" / "pubkeys.txt").read_text().split()
    names = {f"keystore-{pubkey}.json" for pubkey in pubkeys}
    for i in range(1, nodes + 1):
        node = data / "signer" / f"node-{i}"
        assert {p.name for p in (node / "keys").glob("keystore-*")} == names
        conf = tomllib.loads((node / "config.toml").read_text())["signer"]
        assert conf["backend"] == mode
        log = (node / "signer.log").read_text()
        assert log.startswith("False serve"), "the mnemonic must not reach rvc-signer"
        assert "--init-slashing-db" in log and "--disable-slashing" not in log
        if mode == "dvt":
            assert conf["dvt"]["index"] == i and conf["dvt"]["threshold"] == 2
            assert len(conf["dvt"]["peers"]) == 2
            assert conf["listen_address"] not in conf["dvt"]["peers"]
            assert json.loads((node / "keys" / "share-meta.json").read_text())["index"] == i

    config = tomllib.loads((data / "rvc" / "config.toml").read_text())
    assert list(Path(config["keystore_path"]).iterdir()) == []
    assert "grpc_signer" in config
    assert config["grpc_signer"]["url"].startswith("https://127.0.0.1:")
    for key in ("tls_cert", "tls_key", "tls_ca_cert"):
        assert Path(config["grpc_signer"][key]).is_file()
    assert json.loads((run_dir / "rvc.json").read_text()).get("signer") == mode
    rows = [r["name"] for r in inventory_rows(run_dir / "inventory.json")]
    assert [f"signer-{i}" for i in range(1, nodes + 1)] == [
        r for r in rows if r.startswith("signer-")
    ]


def test_the_node_certificates_verify_for_the_dialled_names(signer):
    run, data, _ = signer
    assert run("dvt").returncode == 0
    tls = data / "signer" / "tls"
    for name, flag, value in (
        ("signer-2", "-verify_hostname", "signer-2"),
        ("signer-1", "-verify_ip", "127.0.0.1"),
    ):
        cmd = ["openssl", "verify", "-CAfile", "ca.pem", flag, value, f"{name}.pem"]
        proc = subprocess.run(cmd, cwd=tls, capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr


def live_signers(data: Path) -> list[str]:
    """The argv of each process that serves a signer of this data dir."""
    ps = subprocess.run(["ps", "-axww", "-o", "args="], capture_output=True, text=True)
    return [a for a in ps.stdout.splitlines() if f"{data}/signer/node-" in a]


# No connection, and a signer that does not hold every key.
@pytest.mark.parametrize("keys", [None, 0, 1])
def test_attach_fails_when_rvc_does_not_get_its_keys_from_the_signer(signer, keys):
    run, data, run_dir = signer
    proc = run("basic", keys=keys)
    assert proc.returncode == 5, proc.stderr
    assert "did not connect to the signer" in proc.stderr
    assert not (run_dir / "rvc.json").exists()
    assert live_signers(data) == []


def test_a_dead_signer_is_not_ready_when_another_process_has_its_port(signer):
    run, data, _ = signer
    port = run.env["SIGNER_METRICS_PORT"]
    code = f"import socket,time; s=socket.create_server(('127.0.0.1',{port})); time.sleep(60)"
    other = subprocess.Popen([sys.executable, "-c", code])
    try:
        proc = run("basic", DEAD_NODE="node-1")
    finally:
        other.kill()
        other.wait()
    assert proc.returncode == 5, proc.stderr
    assert "node 1 did not start" in proc.stderr


def test_a_failed_node_stops_the_nodes_before_it(signer):
    run, data, _ = signer
    proc = run("dvt", DEAD_NODE="node-3")
    assert proc.returncode == 5, proc.stderr
    assert "node 3 did not start" in proc.stderr
    assert live_signers(data) == []


def test_signer_off_stops_the_signer_before_rvc_loads_the_same_keys(signer):
    run, data, _ = signer
    assert run("basic").returncode == 0
    assert len(live_signers(data)) == 1
    proc = run("off", "--force")
    assert proc.returncode == 0, proc.stderr
    assert live_signers(data) == []
    config = tomllib.loads((data / "rvc" / "config.toml").read_text())
    assert "grpc_signer" not in config


@pytest.mark.parametrize("how", ["symlink", "keystore"])
def test_a_local_key_next_to_the_signer_is_refused(signer, tmp_path: Path, how: str):
    run, data, _ = signer
    folder = data / "rvc" / "no-keys"
    folder.parent.mkdir(exist_ok=True)
    if how == "symlink":
        folder.symlink_to(data / "keys" / "rvc")
    else:
        folder.mkdir()
        (folder / "keystore-0.json").write_text("{}")
    proc = run("basic")
    assert proc.returncode == 2, proc.stderr
    assert "no-keys" in proc.stderr
    assert live_signers(data) == []


def test_the_state_files_of_rvc_do_not_block_a_second_attach(signer):
    run, data, _ = signer
    assert run("basic").returncode == 0
    (data / "rvc" / "no-keys" / ".rvc.lock").write_text("")
    proc = run("basic", "--force")
    assert proc.returncode == 0, proc.stderr
    assert len(live_signers(data)) == 1


def down(signer, tmp_path: Path, *args: str) -> None:
    run, data, run_dir = signer
    env = {**os.environ, "PATH": run.env["PATH"], "DOCKER": "/bin/echo"}
    env.update(DATA_DIR=str(data), RUNS_DIR=str(tmp_path / "runs"))
    subprocess.run(
        ["bash", str(DEVNET / "down.sh"), *args, "--run-dir", str(run_dir)],
        env=env,
        check=True,
        capture_output=True,
        timeout=HANG_LIMIT_S,
    )


def test_teardown_stops_a_signer_without_an_inventory(signer, tmp_path: Path):
    run, data, run_dir = signer
    assert run("basic").returncode == 0
    (run_dir / "inventory.json").unlink()
    down(signer, tmp_path, "--data")
    assert live_signers(data) == []
    assert not data.exists()


@pytest.mark.parametrize("mode", ["basic", "dvt"])
def test_teardown_without_data_removes_the_signer_secrets(signer, tmp_path: Path, mode):
    run, data, _ = signer
    assert run(mode).returncode == 0
    assert not (data / "signer" / "keys").exists(), "the unsplit keystores must go"
    assert not (data / "signer" / "tls" / "ca.key").exists()
    down(signer, tmp_path)
    assert live_signers(data) == []
    assert not (data / "signer").exists()


def test_the_signer_files_are_private_and_links_are_refused(signer, tmp_path: Path):
    run, data, _ = signer
    old = data / "signer" / "node-1"
    old.mkdir(parents=True)
    (data / "signer" / "password.txt").write_text("old")
    for path in (data / "signer", old):
        path.chmod(0o755)
    (data / "signer" / "password.txt").chmod(0o644)
    victim = tmp_path / "victim"
    victim.write_text("untouched")
    (old / "signer.log").symlink_to(victim)
    assert run("basic").returncode == 0
    for path in (data / "signer").rglob("*"):
        mode = path.stat().st_mode & 0o777
        assert mode == (0o700 if path.is_dir() else 0o600), f"{path}: {mode:o}"
    assert (data / "signer").stat().st_mode & 0o777 == 0o700
    assert victim.read_text() == "untouched"

    (data / "signer" / "node-2").symlink_to(tmp_path)
    proc = run("basic", "--force")
    assert proc.returncode == 2
    assert "refusing symlink" in proc.stderr


def run_signer(signer, tmp_path: Path, **env: str) -> subprocess.CompletedProcess[str]:
    run, data, run_dir = signer
    base = {**os.environ, **run.env, "DATA_DIR": str(data), "SIGNER": "basic"}
    return subprocess.run(
        ["bash", str(DEVNET / "signer.sh"), "--run-dir", str(run_dir), "--profile", "fast"],
        env={**base, "RUNS_DIR": str(tmp_path / "runs"), "CHAIN_ID": "1337", **env},
        capture_output=True,
        text=True,
        timeout=HANG_LIMIT_S,
    )


def test_a_direct_signer_stage_hides_the_mnemonic(signer, tmp_path: Path):
    proc = run_signer(signer, tmp_path, MNEMONIC="secret words")
    assert proc.returncode == 0, proc.stderr
    assert (signer[1] / "signer/node-1/signer.log").read_text().startswith("False serve")


def test_a_direct_signer_stage_refuses_signer_off(signer, tmp_path: Path):
    proc = run_signer(signer, tmp_path, SIGNER="off")
    assert proc.returncode == 2
    assert "SIGNER" in proc.stderr


def test_the_aes_key_never_reaches_another_process(monkeypatch):
    keys = load_script("devnet_signer_keys")
    monkeypatch.setattr(subprocess, "Popen", None)
    # FIPS-197, appendix C.1: one block, so the counter is the plaintext.
    key = bytes(range(16))
    out = keys.aes_ctr(key, "00112233445566778899aabbccddeeff", bytes(16))
    assert out.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"SIGNER": "web3signer"}, "unknown SIGNER: web3signer"),
        ({"SIGNER": "dvt", "LAUNCH_MODE": "docker"}, "needs a native rvc"),
        ({"SIGNER": "dvt", "SIGNER_GRPC_PORT": "65534"}, "SIGNER_GRPC_PORT"),
        ({"SIGNER": "basic", "SIGNER_METRICS_PORT": "a[$(id)]"}, "SIGNER_METRICS_PORT"),
        ({"SIGNER": "basic", "SIGNER_METRICS_PORT": "08"}, "SIGNER_METRICS_PORT"),
    ],
)
def test_signer_mode_rejects_unusable_values(env: dict[str, str], message: str):
    proc = run_common("require_signer_mode", env=env)
    assert proc.returncode == 2
    assert message in proc.stderr


def test_signer_stage_refuses_another_chain():
    proc = subprocess.run(
        ["bash", str(DEVNET / "signer.sh")],
        env={**os.environ, "CHAIN_ID": "1", "SIGNER": "basic"},
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert "CHAIN_ID must be 1337" in proc.stderr


@pytest.mark.parametrize(
    ("args", "env"), [(["--docker"], {"SIGNER": "basic"}), ([], {"SIGNER": "web3signer"})]
)
def test_run_sh_checks_the_signer_mode_before_the_chain(tmp_path: Path, args, env):
    env = {**os.environ, "RUNS_DIR": str(tmp_path), "RVC_BIN": "/bin/echo", **env}
    proc = subprocess.run(
        ["bash", str(DEVNET / "run.sh"), "--profile", "fast", "--dry-run", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=HANG_LIMIT_S,
    )
    assert proc.returncode == 2, proc.stderr
    assert "SIGNER" in proc.stderr
