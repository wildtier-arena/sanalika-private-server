# The settings reply (the enter request's answer)

The client's enter request is an extension call: controller 1, action 0, payload `{"c":"d","p":{}}`.
The server answers it with this config object. Only after it does the client fetch
`data/ifile.2171`, `data/vf.489` and `locale/ar_AR.766.mo`, and then re-send its enter request,
which is answered with the room/world frames.

`data/enter-reply-new.bin` in this repo is the decrypted real reply from a live session, field for
field. It is 3127 bytes; with our hostname patched in it is 3145 bytes.

## Field table (exact names and types)

| field | type | value in the captured reply |
|---|---|---|
| `okeyEnabled` | bool | true |
| `okey101Enabled` | bool | true |
| `GkD` | string | `<web host>` (bare hostname, no scheme) |
| `OV` | array[1] of string | `[<file host>]` (same hostname, in an array) |
| `rsn` | string | `"Q"` |
| `rid` | int | 0 |
| `NLp` | string | `data/ifile.2171` |
| `Y6p` | string | `data/vf.489` |
| `YBE` | string | `locale/ar_AR.766` |
| `S0o` | string | `ar` |
| `Zra` | int | 12 |
| `Es` | int | 10 |
| `HXa` | int | 30 |
| `HEO` | int | 50 |
| `WQ` | int | 93 |
| `GbD` | object | `{DNz:14400, Ln:30, Bqe:100, ZgH:10, DFl:240, Ap:10}` |
| `Hi` | array[9] | chat balloons, each `{D56:<base64 colour>, JzM:<name>, U60:<id>}` |
| `NgD` | array[31] | moods, each `{O2:<name>, U60:<id>}` |
| `RC` | array[3] | `["fest","snow","christmas"]` |
| `allRoomTheme` | array[8] | `["snow","fest","christmas","halloween","blackfriday","valentine","snowLand","ramadan"]` |
| `La` | array[54] | roles, each `{Rm:<id>, JzM:<ROLE_NAME>}` |

Two hostnames, two different types: `GkD` is a plain string, `OV` is an array of one string. Both
must be the host the client should fetch its data files from.

## Framing of the reply we send

```
3-byte length | 0x01 (controller) | 0x00 | 0x00 (action) | body
```

Body is an SFS object: `0x12`, 2-byte entry count, then per entry a 1-byte key length, the key, a
type byte and the value. In the captured session the body is:

```
p (object) = { c: <counter, 2150 in that session>, d: <payload bytes>, n: <12-byte nonce> }
c (string) = "cmd"
```

The client's frame layer passes `d` straight through when it holds no session key, so a plaintext
`d` with a zero nonce is accepted the same way ciphertext is.

## What we know about the wasm

`Sanalika.wasm` is a Haxe/OpenFL build. It exports the `__hxwasm_*` bridge
(`__hxwasm_transfer`, `__hxwasm_record_values`, `__hxwasm_export_text`, `__hxwasm_value_kind`, ...)
and a `hxlog_base` global, so its objects can be inspected from JS.

The field names above do **not** appear anywhere in the wasm or in `Sanalika.js` as strings: a
search for `ifile`, `locale`, `NLp`, `Y6p`, `GkD`, `data/` over the raw binary finds nothing (the
only readable strings are the embedded animation and localisation data). So there is no string
table to read the parser out of; the payload above is the contract, and it is what we replay.

## Open problem

The client receives our reply (no exception in the wasm, the socket keeps its keepalive) but never
requests the three data files, whatever we send: the real payload sealed with our key, the same
payload plaintext in `d`, the payload flat under `p`, and nine variants of our own construction.
The world frames captured from a live session, replayed afterwards, *are* accepted and render the
street, so the frame layer and the room path work; only this reply's effect is missing.

Next candidates, in order:
1. the reply may have to answer a different controller/action than the request it answers;
2. the client may key its settings parse to a request id it keeps from its own enter call
   (`p.c`), so the reply has to carry that id, not a counter of ours;
3. the settings may arrive as a room/user-variable style push rather than an extension reply.
