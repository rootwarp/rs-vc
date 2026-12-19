# Engine API fixture

`engine_newPayloadV5.json` is an extract of the OpenRPC files of
[ethereum/execution-apis](https://github.com/ethereum/execution-apis) at
`fd2ba6a6139406d13cf28bb97d88008b2f597db3`. Its sha256 is
`e526cd25bd30b47f3407299615b830f7f9f15585c519c70dc568b81062370fd0`.
The test `fixture_has_the_recorded_digest` (`tests/schema.rs`) checks it.

| Source file at the pin | sha256 |
| --- | --- |
| `src/engine/openrpc/methods/payload.yaml` | `9c6a4872d338f00a356caf06abfeb49d4014c2a3b2cdad54f8be83bfdd9f346c` |
| `src/engine/openrpc/schemas/payload.yaml` | `90df163a230f678eb6bb8472da815217ebc519e0eb1a5e7ca705550baef0404c` |
| `src/schemas/base-types.yaml` | `3b34fffaea334d8a8e5f44669c10b9329195573b522f35f439cb3f7134b19205` |

## How to make it again

Get the three files from `https://raw.githubusercontent.com/ethereum/execution-apis/<pin>/<path>`
and compare their sha256 with the table. Read `0x` as a string, not as a number.

1. `pin` is `ethereum/execution-apis <pin>`. `sources` is the three paths in the order of the table.
2. `method` is the entry `engine_newPayloadV5` of `methods/payload.yaml`. Keep `name`, `params`,
   `result` and `examples`, in this order. Remove `summary`, `externalDocs` and `errors`.
3. In each example, replace each item of `params`, and `result`, with its `value`. This removes the
   `name` and `value` wrapper. Do not correct the values: the example has known defects, and
   `pinned_example_round_trips` records two of them.
4. `components.schemas` has the schemas that the params and the result refer to, directly or through
   a different schema. Their order is `ExecutionPayloadV4`, `WithdrawalV1` and
   `PayloadStatusNoInvalidBlockHash`, then the base types in the order of `base-types.yaml`.
5. Replace a `$ref` to a property of a schema (`.../ExecutionPayloadV3/properties/parentHash`) with
   that property. Do this again until each `$ref` is to a full schema.
6. `PayloadStatusNoInvalidBlockHash` has a `$ref` to `PayloadStatusV1` with keys next to it. Replace
   that `$ref` with the `type` and `required` of `PayloadStatusV1`. In `status`, keep the `enum` of
   `PayloadStatusNoInvalidBlockHash`, which does not have `INVALID_BLOCK_HASH`.
7. Remove each `title` and `description` from the schemas.
8. Write JSON with an indent of two spaces, the keys in the order of the source, and one newline at
   the end.

After a change of the pin, write the new digests here and in the test.
