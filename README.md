# sml-http2

[![CI](https://github.com/sjqtentacles/sml-http2/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-http2/actions)

Pure [Standard ML](https://en.wikipedia.org/wiki/Standard_ML) implementation of
**HTTP/2 framing** and **HPACK header compression** — with **zero
dependencies**. Builds and tests cleanly under both
[MLton](http://mlton.org/) and [Poly/ML](https://www.polyml.org/).

## Overview

[HTTP/2](https://www.rfc-editor.org/rfc/rfc7540) multiplexes requests over a
single connection using binary *frames* and compresses headers with
[HPACK](https://www.rfc-editor.org/rfc/rfc7541). This library implements the
pieces a client or server needs to speak the wire format, in three modules
exposed under a single `Http2` structure:

- **`Http2.Frame`** — the frame codec (RFC 7540 §4.1). A frame is a 9-octet
  header (24-bit length, 8-bit type, 8-bit flags, 1 reserved bit + 31-bit
  stream identifier) followed by its payload. `encode`/`decode` round-trip all
  ten registered frame types (`DATA`, `HEADERS`, …, `CONTINUATION`) plus a
  catch-all `UNKNOWN` for extension frames.
- **`Http2.Hpack`** — HPACK header compression (RFC 7541): the prefix-coded
  [integer representation](https://www.rfc-editor.org/rfc/rfc7541#section-5.1)
  (§5.1), [string literals](https://www.rfc-editor.org/rfc/rfc7541#section-5.2)
  with and without the canonical Huffman code (§5.2 / Appendix B), the 61-entry
  [static table](https://www.rfc-editor.org/rfc/rfc7541#appendix-A) (Appendix
  A), a [dynamic table](https://www.rfc-editor.org/rfc/rfc7541#section-2.3.2)
  with size accounting (`name + value + 32`) and eviction, and all five header
  field representations (§6: indexed; literal with/without/never indexing;
  dynamic table size update). Encoder and decoder carry a `context` (the
  dynamic table) since HPACK is stateful.
- **`Http2.Conn`** — a minimal stream-multiplexer state machine (RFC 7540
  §5.1): the per-stream lifecycle (`idle`, `reserved(local/remote)`, `open`,
  `half-closed(local/remote)`, `closed`) driven by send/receive of `HEADERS`,
  `DATA` (with `END_STREAM`), `RST_STREAM`, and `PUSH_PROMISE`.

Everything operates on `Word8Vector.vector`. All bit manipulation uses
`Word`/`Word8` (never `Int`), so the result is independent of the host's native
integer width. The code is fully deterministic: no FFI, threads, clock, or RNG.

## Why

HPACK is small but fiddly — prefix integers, a 257-symbol canonical Huffman
code, and a stateful dynamic table with eviction. A readable, dependency-free
reference that is **verified byte-for-byte against every worked example in RFC
7541 Appendix C** is useful for embedding HTTP/2 in SML programs, for testing
other implementations, and for understanding the format. The codec was written
test-first against those golden vectors.

## Install

Using [smlpkg](https://github.com/diku-dk/smlpkg):

```sh
smlpkg add github.com/sjqtentacles/sml-http2
smlpkg sync
```

Then add the library to your MLB file:

```
$(SML_LIB)/basis/basis.mlb
lib/github.com/sjqtentacles/sml-http2/sources.mlb
```

## Usage

```sml
(* HPACK-encode a header list, then decode it back *)
val headers =
  [ (":method", "GET")
  , (":scheme", "https")
  , (":path", "/")
  , (":authority", "www.example.com") ]

val (encCtx, block)  = Http2.Hpack.encode (Http2.Hpack.newContext ())
                          Http2.Hpack.Huffman headers
val (decCtx, decoded) = Http2.Hpack.decode (Http2.Hpack.newContext ()) block

val () =
  if decoded = headers then print "round-trip OK\n" else print "mismatch!\n"

(* Wrap the block in a HEADERS frame on stream 1 *)
val wire = Http2.Frame.encode
  { typ = Http2.Frame.HEADERS
  , flags = Word8.orb (Http2.Frame.flagEndStream, Http2.Frame.flagEndHeaders)
  , streamId = 1
  , payload = block }
```

The default encoder mirrors the strategy used by the RFC examples: a field
whose `(name, value)` pair is already in a table is sent as an indexed field
(§6.1); otherwise it is sent as a literal with incremental indexing (§6.2.1),
reusing an indexed name when only the name is present. The `stringStyle`
argument (`Plain` or `Huffman`) selects raw vs Huffman coding for every
literal. Lower-level entry points (`encodeRepr`, `encodeInteger`,
`huffmanEncode`, …) are exposed for callers that need precise control.

The signature exposes (abridged):

```sml
signature HTTP2 =
sig
  structure Frame :
  sig
    datatype frameType = DATA | HEADERS | PRIORITY | RST_STREAM | SETTINGS
                       | PUSH_PROMISE | PING | GOAWAY | WINDOW_UPDATE
                       | CONTINUATION | UNKNOWN of int
    type frame = { typ : frameType, flags : Word8.word,
                   streamId : int, payload : Word8Vector.vector }
    exception Frame of string
    val encode : frame -> Word8Vector.vector
    val decode : Word8Vector.vector -> frame
    (* … typeToInt/typeFromInt, flag bits, hasFlag … *)
  end

  structure Hpack :
  sig
    type context
    exception Hpack of string
    datatype stringStyle = Plain | Huffman
    datatype nameRef = NameIdx of int | NameLit of string
    datatype repr = Indexed of int
                  | LitIndexed      of nameRef * string * stringStyle
                  | LitNoIndexing   of nameRef * string * stringStyle
                  | LitNeverIndexed of nameRef * string * stringStyle
                  | SizeUpdate of int
    val newContext         : unit -> context
    val newContextWithSize : int -> context
    val setLimit           : context * int -> context
    val encode : context -> stringStyle -> (string * string) list
                 -> context * Word8Vector.vector
    val decode : context -> Word8Vector.vector
                 -> context * (string * string) list
    val encodeRepr    : context -> repr -> context * Word8Vector.vector
    val encodeInteger : int -> int -> Word8Vector.vector
    val decodeInteger : int -> Word8Vector.vector -> int -> int * int
    val huffmanEncode : string -> Word8Vector.vector
    val huffmanDecode : Word8Vector.vector -> string
    (* … maxSize/size/entries, staticEntry … *)
  end

  structure Conn :
  sig
    datatype streamState = Idle | ReservedLocal | ReservedRemote | Open
                         | HalfClosedLocal | HalfClosedRemote | Closed
    datatype event = SendHeaders of int * bool | RecvHeaders of int * bool
                   | SendData of int * bool | RecvData of int * bool
                   | SendRst of int | RecvRst of int
                   | SendPushPromise of int * int | RecvPushPromise of int * int
    datatype action = StateChanged of int * streamState | ProtocolError of string
    type conn
    val newConn     : conn
    val streamState : conn -> int -> streamState
    val step        : conn * event -> conn * action list
  end
end
```

`Hpack.decode` raises `Hpack` on malformed input (bad table index, truncated
literal, invalid Huffman padding, an integer above 2^31-1, or a dynamic table
size update that is late or above the context's limit). That limit is the size
the context was created with; use `setLimit` when a new
`SETTINGS_HEADER_TABLE_SIZE` takes effect. `Frame.decode` raises `Frame` on a
truncated header or a payload whose size disagrees with the declared 24-bit
length. The encoders raise the same exceptions on arguments that do not fit the
wire format.

## Example

`make example` HPACK-encodes a small header list (Huffman literals), prints the
resulting bytes, wraps them in a HEADERS frame, and decodes everything back to
prove a byte-exact round-trip.

Running `make example` prints:

```
header list to encode:
  :method: GET
  :scheme: https
  :path: /
  :authority: www.example.com
  accept-encoding: gzip, deflate

HPACK block (18 bytes): 82 87 84 41 8C F1 E3 C2 E5 F2 3A 6B A0 AB 90 F4 FF 90
dynamic table size after encode: 57 octets
HEADERS frame (27 bytes): 00 00 12 01 05 00 00 00 01 82 87 84 41 8C F1 E3 C2 E5 F2 3A 6B A0 AB 90 F4 FF 90

decoded header list:
  :method: GET
  :scheme: https
  :path: /
  :authority: www.example.com
  accept-encoding: gzip, deflate

round-trip OK
```

(`82 87 84` index `:method: GET`, `:scheme: https`, `:path: /` from the static
table; `41 8C …` is `:authority` with a Huffman-coded literal value; the
trailing `90` indexes `accept-encoding: gzip, deflate`.)

## Testing

The test suite is written strict-TDD against **RFC 7541 Appendix C** — the
authoritative golden vectors are transcribed first, then the codec is
implemented to match them byte-for-byte. Coverage:

- **§C.1** integer representation (10 and 1337 with a 5-bit prefix, 42 with an
  8-bit prefix) plus round-trips across prefix widths;
- **Appendix B** Huffman encode/decode (e.g. `www.example.com`, `no-cache`,
  `custom-key`, `private`, `302`) plus round-trips;
- **§C.2** the four standalone header-field representations (literal with /
  without / never indexing, indexed);
- **§C.3 / §C.4** the three-request sequences without and with Huffman,
  threading one context (exercising static + dynamic indexing);
- **§C.5 / §C.6** the three-response sequences without and with Huffman, with
  the dynamic table capped at 256 octets to force **eviction**, checking the
  resulting table contents and sizes;
- **§6.3** dynamic table size updates;
- HTTP/2 frame encode/decode (PING, HEADERS with flags, a 31-bit stream id,
  empty payloads, unknown types, and malformed input);
- `Conn` stream-state transitions (the `idle → open → half-closed(remote) →
  closed` walk-through, `END_STREAM` half-closing, `RST_STREAM`, `PUSH_PROMISE`
  reservation, and an illegal-transition protocol error).

```sh
make test        # MLton
make test-poly   # Poly/ML
```

Both compilers report `164 passed, 0 failed`.

## License

MIT.
