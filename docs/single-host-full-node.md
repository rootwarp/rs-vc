# A full node on one host

`cl-node` runs the eight beacon-node services, `rvc-signer` and `rvc` on one host: as systemd
units, or as its child processes in a container. rvc and rvc-signer are opt-in. Their units and
the reasons for them are in `crates/bn/cl-node/README.md`.

This does not bring a whole node up by itself: each of the eight services needs its config files
below `/etc/ethswarm` ("Config files and arguments" in that README). cl-sync gives cl-chain its anchor
and the blocks up to the head of the peers. Then it brings the blocks before the anchor, down to the
start of the serve window.
The anchor needs `ws_checkpoint` and `checkpoint_config` in `[sync]` of `cl-sync.toml`
(`crates/bn/cl-sync/src/settings.rs`). The file that `checkpoint_config` names must be
`root:ethswarm-sync` with mode 0640: cl-sync refuses one that others can read.

## Ports

No two of these collide. `cl-node` sets the rvc and rvc-signer addresses on their command lines,
except the Keymanager API's. Set each `metrics_port` of the eight services in its config file.
cl-verify has no config file: its port is the default of its flag `--metrics-port`.

| Program | Protocol | Port | Purpose | Set by |
|---|---|---|---|---|
| cl-p2p | tcp | 9101 | metrics | its config file |
| cl-chain | tcp | 9102 | metrics | its config file |
| cl-discv5 | tcp | 9103 | metrics | its config file |
| cl-engine | tcp | 9104 | metrics | its config file |
| cl-api | tcp | 9105 | metrics | its config file |
| cl-store | tcp | 9106 | metrics | its config file |
| cl-verify | tcp | 9107 | metrics | its default |
| cl-sync | tcp | 9108 | metrics | its config file |
| cl-p2p | tcp | 9000 | libp2p | its default |
| cl-p2p | udp | 9001 | quic | its default |
| cl-discv5 | udp | 9000 | discv5 | its default |
| cl-api | tcp | 5052 | Beacon API | its default |
| rvc-signer | tcp | 50052 | gRPC | `--rvc-signer-port` |
| rvc-signer | tcp | 9201 | metrics | `--rvc-signer-metrics-port` |
| rvc-signer | tcp | 9202 | Web3Signer HTTP API | `cl-node` (off unless its config enables it) |
| rvc | tcp | 8080 | metrics and health | `--rvc-metrics-port` |
| rvc | tcp | 5062 | Keymanager API | its default (off unless its config enables it) |

rvc-signer's own defaults collide on one host: metrics 9101 is cl-p2p's, HTTP 9000 is libp2p's.
The eight services may use 9100 to 9199 for metrics only, so `cl-node` refuses those ports, and
each port of this table, for rvc and rvc-signer. Only 9000 (TCP and UDP) and 9001 (UDP,
QUIC) need to be reachable from outside. The execution client is not in the table: its usual ports (8545, 8551, 30303) are
free.

## Set up

It needs systemd 247 or later. Create the eight services' users and groups as their units name
them. The group `ethswarm-chain-store` is of no service: cl-chain and cl-store do not start without
it. Then:

```bash
groupadd --system ethswarm-chain-store
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin rvc
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin rvc-signer
install -d -m 0700 -o rvc -g rvc /var/lib/rvc /var/lib/rvc/keystores
install -d -m 0700 -o rvc-signer -g rvc-signer /var/lib/rvc-signer /var/lib/rvc-signer/keystores
install -d -m 0700 /etc/ethswarm/credentials
```

Put each secret in `/etc/ethswarm/credentials`, owned by root, mode 0600. systemd gives each
unit its own copies. The config files and the units hold no path of a secret.

| File | Used by | What |
|---|---|---|
| `jwt`; `nodekey` | cl-engine; cl-p2p and cl-discv5 | the beacon node's own secrets |
| `rvc-signer-password` | rvc-signer | the password of its keystores |
| `rvc-signer-server.pem`, `rvc-signer-server-key.pem` | rvc-signer | its certificate, with the DNS name `localhost`, and key |
| `rvc-signer-client.pem`, `rvc-signer-client-key.pem` | rvc | its client certificate and key |
| `rvc-signer-ca.pem` | both | the CA of both certificates |
| `rvc-keystore-passwords` | rvc without rvc-signer | the password file of [running-guide.md](running-guide.md) |

`/etc/rvc/config.toml` (the keys are in rvc-signer, or in `keystore_path` without it):

```toml
beacon_url = "http://127.0.0.1:5052"
network = "mainnet"
keystore_path = "/var/lib/rvc/keystores"
slashing_db_path = "/var/lib/rvc/slashing_protection.sqlite"
validators_config = "/etc/rvc/validators.toml"
```

`/etc/rvc/validators.toml` must set a fee recipient, or rvc does not start
([validators-config.md](validators-config.md)).

`/etc/rvc-signer/config.toml`:

```toml
[signer]
network = "mainnet"
keystore_dir = "/var/lib/rvc-signer/keystores"
```

`/etc/ethswarm/cl-engine.toml` names the execution client. The GID and the UID are those of
`ethswarm-engine` and `ethswarm-chain` on this host. `crates/bn/cl-engine/README.md` has the
limits and the exit codes:

```toml
network = "mainnet"
metrics_port = 9104

[socket]
group = 989

[callers]
cl-chain = 990

[methods]
"/ethswarm.engine.v1.EngineService/OpenSession" = ["cl-chain"]
"/ethswarm.engine.v1.EngineService/NewPayload" = ["cl-chain"]
"/ethswarm.engine.v1.EngineService/ForkchoiceUpdatedGated" = ["cl-chain"]

[engine]
url = "http://127.0.0.1:8551"
```

`/etc/ethswarm/cl-api.toml` must let `cl-node launch` call `GetHealth`, which it does once all eight
services are ready. It runs as root:

```toml
[callers]
supervisor = 0

[methods]
"/ethswarm.api.v1.ApiService/GetHealth" = ["supervisor"]
```

Both slashing databases must exist. If the keys signed before, import their history. Only if they
never did, let each program create its database on its first start, then undo the change:

- rvc: `allow_fresh_db = true` in its config file.
- rvc-signer: `--init-slashing-db` after `serve` in the installed unit. Without systemd, run the
  unit's `ExecStart=` line once as user `rvc-signer`, with that flag and readable credentials.

## Run

With systemd. Make the users first: `cl-node units` puts the UID of `ethswarm-chain` in the unit of
cl-verify. If that UID changes, generate the units again.

```bash
cl-node units --out ./units --with-rvc --with-rvc-signer
install -m 0644 ./units/* /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now ethswarm.target
```

In a container, with the same users, credentials and config files:

```bash
cl-node launch --foreground --network mainnet --with-rvc --with-rvc-signer
```

Give the container a stop timeout of at least 10 minutes. After a doppelganger detection rvc
stops only when a marker is on disk, and a SIGKILL before that loses the detection.

## When rvc exits 12

rvc found its keys in use in another place. Its unit does not restart
(`RestartPreventExitStatus=12`), and `cl-node launch` stops every service and exits 12 itself. Do
not let a container runtime restart it. Stop the other instance, then use
`rvc doppelganger clear-detection` as user `rvc` ("Shutdown" in
[running-guide.md](running-guide.md)).
