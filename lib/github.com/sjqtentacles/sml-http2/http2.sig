(* http2.sig — HTTP/2 framing (RFC 7540 §4.1) + HPACK header compression
   (RFC 7541) + a minimal stream-state multiplexer (RFC 7540 §5.1).

   Everything operates on Basis-only types; wire data is
   [Word8Vector.vector].  No FFI, threads, clock, or RNG: fully
   deterministic. *)
signature HTTP2 =
sig

  (* ================================================================== *)
  (*  Frame — HTTP/2 frame codec (RFC 7540 §4.1)                        *)
  (* ================================================================== *)
  structure Frame :
  sig
    (* The ten registered frame types, plus a catch-all so unknown
       extension frames still round-trip. *)
    datatype frameType =
        DATA            (* 0x0 *)
      | HEADERS         (* 0x1 *)
      | PRIORITY        (* 0x2 *)
      | RST_STREAM      (* 0x3 *)
      | SETTINGS        (* 0x4 *)
      | PUSH_PROMISE    (* 0x5 *)
      | PING            (* 0x6 *)
      | GOAWAY          (* 0x7 *)
      | WINDOW_UPDATE   (* 0x8 *)
      | CONTINUATION    (* 0x9 *)
      | UNKNOWN of int

    (* A frame is the 9-octet header fields plus its raw payload.  The
       24-bit length is implied by [Word8Vector.length payload] on encode
       and checked against the declared length on decode. *)
    type frame = { typ : frameType
                 , flags : Word8.word
                 , streamId : int           (* 31-bit, reserved bit dropped *)
                 , payload : Word8Vector.vector }

    (* Raised on truncated/over-long frame data, and by [encode] on a field
       that does not fit the wire format. *)
    exception Frame of string

    val typeToInt   : frameType -> int
    val typeFromInt : int -> frameType

    (* Common flag bits (RFC 7540 §6). *)
    val flagEndStream  : Word8.word   (* 0x01 *)
    val flagEndHeaders : Word8.word   (* 0x04 *)
    val flagPadded     : Word8.word   (* 0x08 *)
    val flagPriority   : Word8.word   (* 0x20 *)
    val flagAck        : Word8.word   (* 0x01, SETTINGS/PING *)
    val hasFlag        : Word8.word * Word8.word -> bool

    (* Serialize / parse exactly one frame.  [decode] requires the vector
       to be exactly 9 + declaredLength octets.  [encode] raises [Frame]
       unless the payload is shorter than 2^24 octets, [streamId] is in
       0..2^31-1 and the code of an [UNKNOWN] type is in 0..255 (codes 0-9
       decode as the named constructors). *)
    val encode : frame -> Word8Vector.vector
    val decode : Word8Vector.vector -> frame
  end

  (* ================================================================== *)
  (*  Hpack — HPACK header compression (RFC 7541)                       *)
  (* ================================================================== *)
  structure Hpack :
  sig
    (* Encoder/decoder context: the dynamic table plus its size bookkeeping.
       HPACK is stateful, so callers thread a context through a sequence of
       header lists on a connection. *)
    type context

    (* Raised on malformed HPACK data (bad index, truncated literal,
       invalid Huffman padding, …). *)
    exception Hpack of string

    (* Whether a string literal is sent raw or Huffman-coded (§5.2). *)
    datatype stringStyle = Plain | Huffman

    (* A header-field name is either a table index or an inline literal. *)
    datatype nameRef = NameIdx of int | NameLit of string

    (* The five header-field representations (§6). *)
    datatype repr =
        Indexed of int                                 (* §6.1   *)
      | LitIndexed     of nameRef * string * stringStyle  (* §6.2.1 (adds) *)
      | LitNoIndexing  of nameRef * string * stringStyle  (* §6.2.2 *)
      | LitNeverIndexed of nameRef * string * stringStyle (* §6.2.3 *)
      | SizeUpdate of int                              (* §6.3   *)

    (* New contexts.  [newContext] uses the protocol default max dynamic
       table size of 4096 octets; [newContextWithSize] sets it explicitly
       (e.g. 256 for the RFC response examples).  The size is also the limit
       that [decode] holds the peer's size updates to; [setLimit] changes that
       limit alone, for when a new SETTINGS_HEADER_TABLE_SIZE takes effect
       (§4.2).  It raises [Hpack] on a negative limit. *)
    val newContext         : unit -> context
    val newContextWithSize : int -> context
    val setLimit           : context * int -> context

    (* Dynamic-table inspection (most-recent entry first). *)
    val maxSize : context -> int
    val size    : context -> int
    val entries : context -> (string * string) list

    (* Static table (Appendix A), 1-indexed, 61 entries. *)
    val staticLength : int
    val staticEntry  : int -> string * string

    (* Integer representation (§5.1): [encodeInteger prefixBits value] and
       [decodeInteger prefixBits bytes start] -> (value, nextIndex).
       [prefixBits] must be in 1..8 and [value] non-negative.  Decoding is
       limited to values up to 2^31-1 in at most five continuation octets.
       Anything else raises [Hpack]. *)
    val encodeInteger : int -> int -> Word8Vector.vector
    val decodeInteger : int -> Word8Vector.vector -> int -> int * int

    (* Huffman string coding (Appendix B). *)
    val huffmanEncode : string -> Word8Vector.vector
    val huffmanDecode : Word8Vector.vector -> string

    (* Encode one representation against a context, returning the updated
       context (LitIndexed and SizeUpdate mutate the dynamic table).
       Raises [Hpack] on index 0 or a negative index or size. *)
    val encodeRepr : context -> repr -> context * Word8Vector.vector

    (* Encode a whole header list.  The default strategy mirrors the RFC
       examples: a field whose (name,value) is already in a table is sent
       indexed (§6.1); otherwise it is sent as a literal with incremental
       indexing (§6.2.1), reusing an indexed name when the name alone is
       present.  [stringStyle] selects raw vs Huffman for every literal. *)
    val encode : context -> stringStyle -> (string * string) list
                 -> context * Word8Vector.vector

    (* Decode a header block, returning the emitted header list (in order)
       and the updated context.  A size update after the first header field,
       or above the context's limit, raises [Hpack] (§4.2, §6.3). *)
    val decode : context -> Word8Vector.vector
                 -> context * (string * string) list
  end

  (* ================================================================== *)
  (*  Conn — minimal stream-state multiplexer (RFC 7540 §5.1)           *)
  (* ================================================================== *)
  structure Conn :
  sig
    (* Per-stream lifecycle states. *)
    datatype streamState =
        Idle
      | ReservedLocal
      | ReservedRemote
      | Open
      | HalfClosedLocal
      | HalfClosedRemote
      | Closed

    (* Events that drive transitions.  Each carries the stream id it acts
       on; PUSH_PROMISE additionally names the promised stream.  It may be
       sent on a stream that is open or half-closed(remote), and received on
       one that is open or half-closed(local) (RFC 9113 §6.6). *)
    datatype event =
        SendHeaders of int * bool        (* (streamId, endStream) *)
      | RecvHeaders of int * bool
      | SendData    of int * bool
      | RecvData    of int * bool
      | SendRst     of int
      | RecvRst     of int
      | SendPushPromise of int * int     (* (stream, promisedStream) *)
      | RecvPushPromise of int * int

    (* Results reported back from a step. *)
    datatype action =
        StateChanged of int * streamState
      | ProtocolError of string

    type conn

    val newConn     : conn
    val streamState : conn -> int -> streamState
    val step        : conn * event -> conn * action list

    val stateToString : streamState -> string
  end

end
