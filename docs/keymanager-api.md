# Keymanager API Reference

> rvc Validator Client — [Ethereum Keymanager API](https://github.com/ethereum/keymanager-APIs) implementation

## Overview

rvc exposes a Keymanager API server for managing validator keys and per-validator configuration at runtime. The API conforms to the [Ethereum Keymanager API specification](https://github.com/ethereum/keymanager-APIs).

**Base URL:** `http://127.0.0.1:5062` (configurable via `--keymanager-address`)

## Configuration

| CLI Flag | Default | Description |
|----------|---------|-------------|
| `--keymanager-enabled` | `false` | Enable the Keymanager API server |
| `--keymanager-address` | `127.0.0.1:5062` | Bind address |
| `--keymanager-token-file` | `./keymanager-api-token.txt` | Path to bearer token file |
| `--keymanager-cors-origins` | — | Comma-separated CORS origins |
| `--keymanager-body-limit` | `10485760` (10 MB) | Max request body size |
| `--allow-insecure-remote-signer` | `false` | Allow HTTP (non-TLS) URLs for Web3Signer |

## Authentication

All endpoints require Bearer token authentication.

```
Authorization: Bearer <token>
```

The token is a 64-character hex string (32 random bytes). On first start, rvc generates the token and writes it to the token file with `0400` permissions (owner-read only). Token comparison uses constant-time equality to prevent timing attacks.

**Responses without valid auth:** `401 Unauthorized` (no body).

## Error Responses

All errors return JSON with a `message` field:

```json
{ "message": "description of the error" }
```

| Status | Meaning |
|--------|---------|
| `400` | Bad request — malformed input, invalid pubkey, invalid address |
| `401` | Unauthorized — missing or invalid bearer token |
| `404` | Not found — unknown validator pubkey |
| `500` | Internal server error — beacon node unavailable, signing failure |

## Data Formats

| Type | Format | Example |
|------|--------|---------|
| Pubkey | `0x`-prefixed, lowercase hex, 48 bytes (96 chars) | `0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a` |
| Ethereum address | `0x`-prefixed hex, 20 bytes (40 chars) | `0xAbcF8e0d4e9587369b2301D0790347320302cc09` |
| Uint64 | String-encoded decimal | `"30000000"` |
| Signature | `0x`-prefixed hex, 96 bytes (192 chars) | `0xaa...` |

---

## Endpoints

### Local Keystores

#### `GET /eth/v1/keystores`

List all locally-managed validator keys.

**Response:** `200 OK`

```json
{
  "data": [
    {
      "validating_pubkey": "0x93247f...",
      "derivation_path": "m/12381/3600/0/0/0",
      "readonly": false
    }
  ]
}
```

---

#### `POST /eth/v1/keystores`

Import one or more keystores. Slashing protection data is imported first, before any keys are activated.

**Request:**

```json
{
  "keystores": ["{\"crypto\":{...},\"pubkey\":\"0x...\"}"],
  "passwords": ["password1"],
  "slashing_protection": "{\"metadata\":{...},\"data\":[...]}"
}
```

- `keystores` and `passwords` arrays must have the same length
- `slashing_protection` is optional (EIP-3076 interchange format)

**Response:** `200 OK`

```json
{
  "data": [
    { "status": "imported" },
    { "status": "duplicate", "message": "key already exists" },
    { "status": "error", "message": "decryption failed" }
  ]
}
```

| Status | Meaning |
|--------|---------|
| `imported` | Key successfully imported and activated. The password is stored mode `0600` in `<keystore_dir>/.rvc.keymanager-secrets/` (directory mode `0700`) and is loaded on the next start, ahead of `--password-file`. The keystore file is `0x` plus the lowercase pubkey hex plus `.json`. |
| `duplicate` | Key already exists: the pubkey is already a local key, or is already loaded in another key backend (an HTTP or gRPC remote signer). |
| `error` | Import failed. A missing, non-lowercase, `0x`-prefixed, or mismatched `pubkey` field is reported by name and writes nothing. |

---

#### `DELETE /eth/v1/keystores`

Delete one or more local keystores. Slashing protection is exported before deletion.

**Request:**

```json
{
  "pubkeys": ["0x93247f..."]
}
```

**Response:** `200 OK`

```json
{
  "data": [
    { "status": "deleted" },
    { "status": "not_found" },
    { "status": "error", "message": "..." }
  ],
  "slashing_protection": "{\"metadata\":{...},\"data\":[...]}"
}
```

| Status | Meaning |
|--------|---------|
| `deleted` | This call removed a loaded key, an on-disk keystore, or the validators row. The persisted import password is removed with the keystore, and the pubkey is written to the deletion denylist. The keystore unlink and the denylist entry are fsynced before DELETE reports `deleted`: the keystore directory is fsynced directly after the keystore unlink, also when a retry finds no keystore file. If the unlink fails, DELETE reports `error` before this fsync. If that directory is missing, this fsync is skipped. When the entry creates the denylist file, its directory is fsynced too, and so is every directory created for it and the existing directory that holds the first of them. A restart skips a denylisted key. DELETE is supported only on Unix, because other platforms cannot fsync a directory. |
| `not_active` | No loaded keystore and no remote registration remain. No matching keystore was found in the directory; skipped files (unreadable, or a symlink that DELETE does not follow) are left in place. Slashing history was exported under the node's genesis validators root. |
| `not_found` | No matching keystore was found in the directory, and there is no slashing history. Skipped files (unreadable, or a symlink that DELETE does not follow) are left in place. The interchange still carries an empty record for the key under the node's real genesis validators root. |
| `error` | Deletion failed, or the pubkey is registered only as a remote key (`error`). A remote-only key is refused with no denylist write, no enable-token cancel, and no export entry; delete it through `DELETE /eth/v1/remotekeys`. A read-only key that rvc loaded from the Web3Signer of `--remote-signer-url` is refused in the same way, with the message `read-only: loaded from the Web3Signer of --remote-signer-url; remove the key from that Web3Signer, or remove the flag, and restart the validator client`. A key of the gRPC remote signer (`--grpc-signer-url`) is also refused, with the message `held by the gRPC remote signer; remove it from the remote signer configuration`, no disable, no file removal, no validators-file change, no denylist write, and no export entry. This includes a key that is also a local key: rvc signs such a key through the gRPC signer. The gRPC signer has no call that removes a key, so rvc cannot stop the signer from using the key. Remove the key from the gRPC remote signer or its configuration. If the keystore is removed but the validators-file row is not, the message is `validator config update failed`, and the row stays disabled. A loaded key stays in the signing registry until secret removal, the keystore-directory fsync, and the denylist write all succeed, so the DELETE can be retried. The denylist may already contain the pubkey when import-secret removal or the keystore-directory fsync failed. If the keystore-directory fsync failed, the persisted import password stays until a retry of the DELETE succeeds. A failure to remove the keystore JSON returns before the denylist write. |

Slashing protection is exported per requested key before anything is removed. The export set is the loaded members plus every other parsed pubkey that, after the signing drain, is not loaded, not registered as a remote key, and not held by the gRPC remote signer. An export of one or more keys is admitted in the free slot window. A request with no valid pubkey exports no key, so it does not wait for that window. Every response, including an all-`not_found` body and an empty pubkey list, carries the node's genesis validators root. A key that is not loaded but still has a readable keystore file inside the directory is removed by the pubkey inside that file. A file that cannot be read, or a symlink that DELETE does not follow (see below), is left in place and counts as no matching keystore. rvc logs a warning with the name of each such file. The denylist entry stops the key after a restart.

Three steps of a DELETE can wait for a keystore import to release the key lock: the membership snapshot, the close of the signing gate of each member, and the removal of each key. Each step takes a place in the limit of two calls that it shares with `POST` and `DELETE /eth/v1/remotekeys` (see below). A request over this limit waits until a call ends. It does not use a thread of the blocking pool while it waits. If the client disconnects while a step runs, that step runs to its end and keeps its place in the limit until then. If the client disconnects at any other time, the in-flight DELETE count of the request ends immediately, and a re-import of its keys is possible again.

DELETE removes each `*.json` file in the directory whose `pubkey` field is the key. This set is larger than the set of files that startup loads (see the last paragraph of this section): for example, DELETE also removes a document that has only the pubkey. DELETE reads each `*.json` file of the directory, so its time grows with the number and the size of these files.

DELETE follows a `*.json` symlink only when the text of the link is a relative path with no `..` component, and no directory on that path is a symlink. DELETE then removes the link, not its target. DELETE leaves each other link in place and logs a warning with its name: for example an absolute link, a link through `..`, and a link to a link. Startup loads each link that resolves inside the directory, so this set is smaller than at startup. The denylist entry stops such a key after a restart.

**Directory changes during a DELETE.** DELETE resolves the path of the keystore directory one time, when it starts to remove the files of a key, and opens the directory. All later steps for that key use the open directory, not the path:

- the list of the files, and the read and the removal of each keystore file;
- the fsync of the keystore directory;
- the removal of the import password and of its staged copies: `.rvc.keymanager-secrets` is opened with `O_NOFOLLOW`;
- the removal of the sidecars and of `0x<pubkey>.json.partial`;
- the denylist entry: `.rvc.deleted_keys` is opened with `O_NOFOLLOW`, then written, fsynced, and set to mode `0600` through that open file.

Thus, if the keystore directory path, or a parent directory, changes to a symlink after that point, DELETE does not read, write, remove, or change the mode of a file in another directory. DELETE does not follow a symlink at `.rvc.keymanager-secrets` or at `.rvc.deleted_keys`: it reports `error` instead of a removal or a write through that link.

These cases are not protected:

- A change of the path before DELETE opens the directory. DELETE then uses the directory that the path names at that time.
- A keystore directory that does not exist when DELETE starts. Then the denylist entry is written by its path, and DELETE creates the missing directories. This write also does not follow a symlink at `.rvc.deleted_keys`, and it sets the mode on the open file, but a change of a parent directory during it is not protected.
- A denylist file that is not `.rvc.deleted_keys` in the keystore directory. rvc always puts it there.
- An entry of the open directory that another process replaces while DELETE runs. That process can already change the directory.

DELETE also removes the import sidecars of the key and a `0x<pubkey>.json.partial` file that an interrupted import left. If DELETE cannot remove such a file, the file stays, and rvc logs a warning with its name.

These errors stop the DELETE before it removes a key:

| Response | Cause |
|----------|-------|
| `503` with `Retry-After` | An import holds the free slot window for too long. |
| `503` without `Retry-After` | The export could not start in its free slot window. If the message says `send the request again`, the export started after its window closed, and the same request can succeed. If the message says `a retry does not succeed`, the slot timing leaves no free window, and each retry gets the same answer. |
| `500` | The signing drain timed out, or the export failed. |

**The loaded keys of the request stay disabled after such an error.** To delete them, send the DELETE again. To use a key again instead, stop rvc, set `enabled = true` for the key in the validators file, and start rvc. With doppelganger detection on, the key then runs a full doppelganger window.

If rvc cannot import the exported history of a requested key, DELETE returns HTTP 500 and removes nothing. The message names the key and the reason. An old release can have stored such a history, with an epoch or a slot of `2^63` or more. Each loaded key of the request stays in place and stays disabled, and a retry gives the same result. Then:

- To delete the other keys, send the request again without the named key.
- Do not move the named key to another client, because its history cannot go with it.
- To use the named key in rvc again, stop rvc, set `enabled = true` for the key in the validators file, and start rvc. The slashing database still protects the key, and it can refuse some or all duties.
- To stop the validator, use `rvc voluntary-exit`.

Before the drain, DELETE disables each loaded key and writes the change to the validators file. If a write fails, DELETE returns HTTP 500 and removes nothing, and the signer then refuses the duty signatures of each key that DELETE disabled.

On startup, only `0x<lowercase pubkey>.json` is that key's keystore. An empty, truncated, or unreadable file at that name fails startup when its import secret is present and the key did not load. Any other `*.json` name counts as a keystore only when it validates, or when it has a pubkey and a `crypto` field and validation fails. A document that only shares the pubkey and a `version` does not. Startup also fails with `keystore directory changed during boot` when a key with an import secret did not load, and its keystore appeared, disappeared, or became valid or invalid while startup loaded the directory (for example, because a copy into the directory still runs). A restart after the change finishes runs the usual startup check.

---

### Remote Keys (Web3Signer)

#### `GET /eth/v1/remotekeys`

List all remote validator keys (Web3Signer).

The list has the remote keys that were imported through this API (`readonly: false`), and the keys that rvc loaded from the Web3Signer of `--remote-signer-url` (`readonly: true`), at startup or by the refresh every 384 s. The `url` of a read-only key is that URL without its credentials. For a read-only key, `POST /eth/v1/remotekeys` returns `duplicate`, and `DELETE /eth/v1/remotekeys` and `DELETE /eth/v1/keystores` return `error` and change nothing: no export entry and no denylist write. The next start loads the key again, so to stop signing for it, remove it from the Web3Signer and restart rvc.

The list does not have the keys of the gRPC remote signer (`--grpc-signer-url`) that rvc loads at startup. For such a key, `POST /eth/v1/remotekeys` returns `duplicate` and `DELETE /eth/v1/remotekeys` returns `not_found`. To change these keys, change the keys of the gRPC remote signer or its configuration.

**Response:** `200 OK`

```json
{
  "data": [
    {
      "pubkey": "0x93247f...",
      "url": "https://web3signer.example.com",
      "readonly": false
    }
  ]
}
```

---

#### `POST /eth/v1/remotekeys`

Import remote keys with their Web3Signer URLs.

**Request:**

```json
{
  "remote_keys": [
    {
      "pubkey": "0x93247f...",
      "url": "https://web3signer.example.com"
    }
  ]
}
```

- URLs must be HTTPS unless `--allow-insecure-remote-signer` is set

**Response:** `200 OK`

```json
{
  "data": [
    { "status": "imported" },
    { "status": "duplicate", "message": "key already exists" }
  ]
}
```

- `duplicate`: the pubkey is already a remote key, or is already loaded in another key backend (a local key or a gRPC remote signer).

At most two remote key imports and deletes of `POST` and `DELETE /eth/v1/remotekeys` run at the same time, for all requests together. The steps of `DELETE /eth/v1/keystores` that wait for the key lock use the same limit. Each one can wait for a keystore import to release the key lock. A request over this limit waits until an import or delete ends. It does not use a thread of the blocking pool while it waits. If the client disconnects, an import or delete that started runs to its end and keeps its place in the limit until then.

The URL check of `POST /eth/v1/remotekeys` resolves a host name with its own limit: at most two DNS lookups run at the same time, and a check waits at most 5 s for a free lookup and its answer. After 5 s, the item is an `error` with the message `DNS resolution for <host> did not finish in 5s`. A lookup that did not answer keeps its place in this limit until the resolver returns. Slow DNS does not delay `DELETE /eth/v1/remotekeys`.

---

#### `DELETE /eth/v1/remotekeys`

Delete one or more remote keys.

**Request:**

```json
{
  "pubkeys": ["0x93247f..."]
}
```

**Response:** `200 OK`

```json
{
  "data": [
    { "status": "deleted" },
    { "status": "not_found" }
  ]
}
```

A key that rvc loaded from `--remote-signer-url` (`readonly: true`) is an `error` item with the message `read-only: loaded from the Web3Signer of --remote-signer-url; remove the key from that Web3Signer, or remove the flag, and restart the validator client`. The key keeps signing. A key that this endpoint deletes is not loaded again by the Web3Signer key refresh until the next start.

---

### Fee Recipient

#### `GET /eth/v1/validator/{pubkey}/feerecipient`

Get the fee recipient for a validator. Returns the per-validator override if set, otherwise the global default.

**Response:** `200 OK`

```json
{
  "data": {
    "pubkey": "0x93247f...",
    "ethaddress": "0xAbcF8e0d4e9587369b2301D0790347320302cc09"
  }
}
```

**Errors:** `400` (invalid pubkey), `404` (unknown validator)

---

#### `POST /eth/v1/validator/{pubkey}/feerecipient`

Set a per-validator fee recipient override. The change is persisted to the TOML config file.

**Request:**

```json
{
  "ethaddress": "0xAbcF8e0d4e9587369b2301D0790347320302cc09"
}
```

**Response:** `202 Accepted` (no body)

**Validation:**
- Address must be valid 20-byte hex
- Zero address (`0x0000000000000000000000000000000000000000`) is rejected with `400`

**Errors:** `400` (invalid/zero address), `404` (unknown validator)

---

#### `DELETE /eth/v1/validator/{pubkey}/feerecipient`

Remove the per-validator fee recipient override, reverting to the global default. The change is persisted.

**Response:** `204 No Content`

**Errors:** `404` (unknown validator)

---

### Gas Limit

#### `GET /eth/v1/validator/{pubkey}/gas_limit`

Get the gas limit for a validator. Default is `30000000`.

**Response:** `200 OK`

```json
{
  "data": {
    "pubkey": "0x93247f...",
    "gas_limit": "30000000"
  }
}
```

> `gas_limit` is a **string**, not a JSON number, per the Keymanager API spec (Uint64 type).

**Errors:** `400` (invalid pubkey), `404` (unknown validator)

---

#### `POST /eth/v1/validator/{pubkey}/gas_limit`

Set a per-validator gas limit override. The change is persisted.

**Request:**

```json
{
  "gas_limit": "35000000"
}
```

**Response:** `202 Accepted` (no body)

**Validation:**
- `gas_limit` must be a string-encoded decimal integer `<= i64::MAX` (TOML cannot store a larger value)

**Errors:** `400` (non-numeric value, or above `i64::MAX`), `404` (unknown validator)

---

#### `DELETE /eth/v1/validator/{pubkey}/gas_limit`

Remove the per-validator gas limit override, reverting to the default (`30000000`). The change is persisted.

**Response:** `204 No Content`

**Errors:** `404` (unknown validator)

---

### Graffiti

#### `GET /eth/v1/validator/{pubkey}/graffiti`

Get the graffiti for a validator. Returns empty string if no graffiti is configured.

**Response:** `200 OK`

```json
{
  "data": {
    "pubkey": "0x93247f...",
    "graffiti": "my-validator"
  }
}
```

**Errors:** `400` (invalid pubkey), `404` (unknown validator)

---

#### `POST /eth/v1/validator/{pubkey}/graffiti`

Set a per-validator graffiti override. The change is persisted.

**Request:**

```json
{
  "graffiti": "my-validator"
}
```

**Response:** `202 Accepted` (no body)

**Validation:**
- Graffiti must be 32 bytes or less (consensus layer limit)

**Errors:** `400` (exceeds 32 bytes), `404` (unknown validator)

---

#### `DELETE /eth/v1/validator/{pubkey}/graffiti`

Remove the per-validator graffiti override, reverting to the default. The change is persisted.

**Response:** `204 No Content`

**Errors:** `404` (unknown validator)

---

### Voluntary Exit

#### `POST /eth/v1/validator/{pubkey}/voluntary_exit`

Sign a voluntary exit message for a validator. Returns the signed exit without submitting it to the beacon node.

> **This operation is irreversible.** Once a signed voluntary exit is submitted to the beacon chain, the validator enters the exit queue and cannot be reactivated. A WARN-level log is emitted for every request.

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `epoch` | Uint64 (string) | No | Epoch for the exit. If omitted, rvc uses the current epoch of the local clock and does not compare it with Capella. |

**Examples:**

```
POST /eth/v1/validator/0x93247f.../voluntary_exit
POST /eth/v1/validator/0x93247f.../voluntary_exit?epoch=300000
```

**Response:** `200 OK`

```json
{
  "data": {
    "message": {
      "epoch": "300000",
      "validator_index": "12345"
    },
    "signature": "0xaa..."
  }
}
```

All numeric fields (`epoch`, `validator_index`) are string-encoded per spec. The `signature` is `0x`-prefixed hex (96 bytes).

**Errors:**
- `400` — invalid pubkey, non-numeric `epoch`, or an `epoch` before the Capella fork. If Capella is not scheduled, each `epoch` gives `400`
- `404` — validator not found locally or on the beacon node
- `500` — beacon node unreachable, signing failure, or voluntary exit not configured

**Note:** This endpoint requires the beacon node to be configured and reachable. If rvc was started without a beacon node connection, the endpoint returns `500` with the message `"voluntary exit not available: beacon node not configured"`.

---

## Config Persistence

All POST and DELETE operations on fee recipient, gas limit, and graffiti endpoints persist changes to the TOML config file atomically (temp file + rename). Changes survive process restarts without re-applying. A later proposer-config URL document that names fee recipient or gas limit takes that field back from the value set here.

Concurrent API requests are safe — writes are serialized through a lock, and atomic file operations prevent corruption on crash.

## CORS

When `--keymanager-cors-origins` is set, the server includes CORS headers allowing the specified origins. Allowed methods: `GET`, `POST`, `DELETE`, `OPTIONS`. Allowed headers: `Content-Type`, `Authorization`. Preflight `OPTIONS` requests are handled before authentication.

## Endpoint Summary

| Method | Path | Status | Description |
|--------|------|--------|-------------|
| GET | `/eth/v1/keystores` | 200 | List local keystores |
| POST | `/eth/v1/keystores` | 200 | Import keystores |
| DELETE | `/eth/v1/keystores` | 200 | Delete keystores |
| GET | `/eth/v1/remotekeys` | 200 | List remote keys |
| POST | `/eth/v1/remotekeys` | 200 | Import remote keys |
| DELETE | `/eth/v1/remotekeys` | 200 | Delete remote keys |
| GET | `/eth/v1/validator/{pubkey}/feerecipient` | 200 | Get fee recipient |
| POST | `/eth/v1/validator/{pubkey}/feerecipient` | 202 | Set fee recipient |
| DELETE | `/eth/v1/validator/{pubkey}/feerecipient` | 204 | Reset fee recipient |
| GET | `/eth/v1/validator/{pubkey}/gas_limit` | 200 | Get gas limit |
| POST | `/eth/v1/validator/{pubkey}/gas_limit` | 202 | Set gas limit |
| DELETE | `/eth/v1/validator/{pubkey}/gas_limit` | 204 | Reset gas limit |
| GET | `/eth/v1/validator/{pubkey}/graffiti` | 200 | Get graffiti |
| POST | `/eth/v1/validator/{pubkey}/graffiti` | 202 | Set graffiti |
| DELETE | `/eth/v1/validator/{pubkey}/graffiti` | 204 | Reset graffiti |
| POST | `/eth/v1/validator/{pubkey}/voluntary_exit` | 200 | Sign voluntary exit |
