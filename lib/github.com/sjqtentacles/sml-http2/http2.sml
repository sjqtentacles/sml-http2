(* http2.sml — HTTP/2 framing (RFC 7540 §4.1) + HPACK header compression
   (RFC 7541) + a minimal stream-state multiplexer (RFC 7540 §5.1), in
   pure Standard ML (Basis only).  Wire data is [Word8Vector.vector].

   Bit-twiddling uses Word/Word8 throughout (never Int) so the result is
   independent of the host's native integer width.  Everything is
   deterministic: no FFI, threads, clock, or RNG. *)
structure Http2 :> HTTP2 =
struct

  (* ================================================================== *)
  (*  Frame — HTTP/2 frame codec (RFC 7540 §4.1)                        *)
  (* ================================================================== *)
  structure Frame =
  struct
    datatype frameType =
        DATA | HEADERS | PRIORITY | RST_STREAM | SETTINGS
      | PUSH_PROMISE | PING | GOAWAY | WINDOW_UPDATE | CONTINUATION
      | UNKNOWN of int

    type frame = { typ : frameType, flags : Word8.word,
                   streamId : int, payload : Word8Vector.vector }

    exception Frame of string

    fun typeToInt t =
      case t of
          DATA => 0 | HEADERS => 1 | PRIORITY => 2 | RST_STREAM => 3
        | SETTINGS => 4 | PUSH_PROMISE => 5 | PING => 6 | GOAWAY => 7
        | WINDOW_UPDATE => 8 | CONTINUATION => 9 | UNKNOWN k => k

    fun typeFromInt i =
      case i of
          0 => DATA | 1 => HEADERS | 2 => PRIORITY | 3 => RST_STREAM
        | 4 => SETTINGS | 5 => PUSH_PROMISE | 6 => PING | 7 => GOAWAY
        | 8 => WINDOW_UPDATE | 9 => CONTINUATION | k => UNKNOWN k

    val flagEndStream  = 0w1  : Word8.word
    val flagEndHeaders = 0w4  : Word8.word
    val flagPadded     = 0w8  : Word8.word
    val flagPriority   = 0w32 : Word8.word
    val flagAck        = 0w1  : Word8.word

    fun hasFlag (flags, bit) = Word8.andb (flags, bit) <> 0w0

    fun encode ({ typ, flags, streamId, payload } : frame) =
      let
        val len = Word8Vector.length payload
        val () = if len > 16777215 then raise Frame "payload too long" else ()
        val () = if streamId < 0 orelse streamId > 2147483647
                 then raise Frame "stream id out of range" else ()
        val () = case typ of
                     UNKNOWN k => if k < 0 orelse k > 255
                                  then raise Frame "frame type out of range"
                                  else ()
                   | _ => ()
        val sid = Word.fromInt streamId
        fun sidByte shift =
          Word8.fromInt (Word.toInt
            (Word.andb (Word.>> (sid, Word.fromInt shift), 0wxff)))
        val header = Word8Vector.fromList
          [ Word8.fromInt (len div 65536 mod 256)
          , Word8.fromInt (len div 256 mod 256)
          , Word8.fromInt (len mod 256)
          , Word8.fromInt (typeToInt typ)
          , flags
          , Word8.andb (sidByte 24, 0w127)   (* drop reserved bit *)
          , sidByte 16
          , sidByte 8
          , sidByte 0 ]
      in Word8Vector.concat [header, payload] end

    fun decode v =
      let
        val n = Word8Vector.length v
        val () = if n < 9 then raise Frame "frame header truncated" else ()
        fun b i = Word8.toInt (Word8Vector.sub (v, i))
        val len = b 0 * 65536 + b 1 * 256 + b 2
        val typ = typeFromInt (b 3)
        val flags = Word8Vector.sub (v, 4)
        val w = Word.orb
                  (Word.orb (Word.<< (Word.fromInt (b 5), 0w24),
                             Word.<< (Word.fromInt (b 6), 0w16)),
                   Word.orb (Word.<< (Word.fromInt (b 7), 0w8),
                             Word.fromInt (b 8)))
        val sid = Word.toInt (Word.andb (w, 0wx7fffffff))
        val () = if n <> 9 + len then raise Frame "frame length mismatch"
                 else ()
        val payload =
          Word8VectorSlice.vector (Word8VectorSlice.slice (v, 9, SOME len))
      in { typ = typ, flags = flags, streamId = sid, payload = payload } end
  end

  (* ================================================================== *)
  (*  Hpack — HPACK header compression (RFC 7541)                       *)
  (* ================================================================== *)
  structure Hpack =
  struct
    exception Hpack of string

    datatype stringStyle = Plain | Huffman
    datatype nameRef = NameIdx of int | NameLit of string
    datatype repr =
        Indexed of int
      | LitIndexed of nameRef * string * stringStyle
      | LitNoIndexing of nameRef * string * stringStyle
      | LitNeverIndexed of nameRef * string * stringStyle
      | SizeUpdate of int

    (* ---- static table (Appendix A), 1-indexed ---- *)
    val staticTableV : (string * string) vector = Vector.fromList
      [ (":authority", "")
      , (":method", "GET")
      , (":method", "POST")
      , (":path", "/")
      , (":path", "/index.html")
      , (":scheme", "http")
      , (":scheme", "https")
      , (":status", "200")
      , (":status", "204")
      , (":status", "206")
      , (":status", "304")
      , (":status", "400")
      , (":status", "404")
      , (":status", "500")
      , ("accept-charset", "")
      , ("accept-encoding", "gzip, deflate")
      , ("accept-language", "")
      , ("accept-ranges", "")
      , ("accept", "")
      , ("access-control-allow-origin", "")
      , ("age", "")
      , ("allow", "")
      , ("authorization", "")
      , ("cache-control", "")
      , ("content-disposition", "")
      , ("content-encoding", "")
      , ("content-language", "")
      , ("content-length", "")
      , ("content-location", "")
      , ("content-range", "")
      , ("content-type", "")
      , ("cookie", "")
      , ("date", "")
      , ("etag", "")
      , ("expect", "")
      , ("expires", "")
      , ("from", "")
      , ("host", "")
      , ("if-match", "")
      , ("if-modified-since", "")
      , ("if-none-match", "")
      , ("if-range", "")
      , ("if-unmodified-since", "")
      , ("last-modified", "")
      , ("link", "")
      , ("location", "")
      , ("max-forwards", "")
      , ("proxy-authenticate", "")
      , ("proxy-authorization", "")
      , ("range", "")
      , ("referer", "")
      , ("refresh", "")
      , ("retry-after", "")
      , ("server", "")
      , ("set-cookie", "")
      , ("strict-transport-security", "")
      , ("transfer-encoding", "")
      , ("user-agent", "")
      , ("vary", "")
      , ("via", "")
      , ("www-authenticate", "") ]

    val staticLength = Vector.length staticTableV   (* 61 *)
    fun staticEntry i =
      if i >= 1 andalso i <= staticLength
      then Vector.sub (staticTableV, i - 1)
      else raise Hpack ("bad static index " ^ Int.toString i)

    (* ---- Huffman code table (Appendix B): (code, bit-length) ----
       Index = symbol value 0..255, plus index 256 = EOS. *)
    val huffTable : (int * int) vector = Vector.fromList
      [ (0x1ff8,13),(0x7fffd8,23),(0xfffffe2,28),(0xfffffe3,28)
      , (0xfffffe4,28),(0xfffffe5,28),(0xfffffe6,28),(0xfffffe7,28)
      , (0xfffffe8,28),(0xffffea,24),(0x3ffffffc,30),(0xfffffe9,28)
      , (0xfffffea,28),(0x3ffffffd,30),(0xfffffeb,28),(0xfffffec,28)
      , (0xfffffed,28),(0xfffffee,28),(0xfffffef,28),(0xffffff0,28)
      , (0xffffff1,28),(0xffffff2,28),(0x3ffffffe,30),(0xffffff3,28)
      , (0xffffff4,28),(0xffffff5,28),(0xffffff6,28),(0xffffff7,28)
      , (0xffffff8,28),(0xffffff9,28),(0xffffffa,28),(0xffffffb,28)
      , (0x14,6),(0x3f8,10),(0x3f9,10),(0xffa,12)
      , (0x1ff9,13),(0x15,6),(0xf8,8),(0x7fa,11)
      , (0x3fa,10),(0x3fb,10),(0xf9,8),(0x7fb,11)
      , (0xfa,8),(0x16,6),(0x17,6),(0x18,6)
      , (0x0,5),(0x1,5),(0x2,5),(0x19,6)
      , (0x1a,6),(0x1b,6),(0x1c,6),(0x1d,6)
      , (0x1e,6),(0x1f,6),(0x5c,7),(0xfb,8)
      , (0x7ffc,15),(0x20,6),(0xffb,12),(0x3fc,10)
      , (0x1ffa,13),(0x21,6),(0x5d,7),(0x5e,7)
      , (0x5f,7),(0x60,7),(0x61,7),(0x62,7)
      , (0x63,7),(0x64,7),(0x65,7),(0x66,7)
      , (0x67,7),(0x68,7),(0x69,7),(0x6a,7)
      , (0x6b,7),(0x6c,7),(0x6d,7),(0x6e,7)
      , (0x6f,7),(0x70,7),(0x71,7),(0x72,7)
      , (0xfc,8),(0x73,7),(0xfd,8),(0x1ffb,13)
      , (0x7fff0,19),(0x1ffc,13),(0x3ffc,14),(0x22,6)
      , (0x7ffd,15),(0x3,5),(0x23,6),(0x4,5)
      , (0x24,6),(0x5,5),(0x25,6),(0x26,6)
      , (0x27,6),(0x6,5),(0x74,7),(0x75,7)
      , (0x28,6),(0x29,6),(0x2a,6),(0x7,5)
      , (0x2b,6),(0x76,7),(0x2c,6),(0x8,5)
      , (0x9,5),(0x2d,6),(0x77,7),(0x78,7)
      , (0x79,7),(0x7a,7),(0x7b,7),(0x7ffe,15)
      , (0x7fc,11),(0x3ffd,14),(0x1ffd,13),(0xffffffc,28)
      , (0xfffe6,20),(0x3fffd2,22),(0xfffe7,20),(0xfffe8,20)
      , (0x3fffd3,22),(0x3fffd4,22),(0x3fffd5,22),(0x7fffd9,23)
      , (0x3fffd6,22),(0x7fffda,23),(0x7fffdb,23),(0x7fffdc,23)
      , (0x7fffdd,23),(0x7fffde,23),(0xffffeb,24),(0x7fffdf,23)
      , (0xffffec,24),(0xffffed,24),(0x3fffd7,22),(0x7fffe0,23)
      , (0xffffee,24),(0x7fffe1,23),(0x7fffe2,23),(0x7fffe3,23)
      , (0x7fffe4,23),(0x1fffdc,21),(0x3fffd8,22),(0x7fffe5,23)
      , (0x3fffd9,22),(0x7fffe6,23),(0x7fffe7,23),(0xffffef,24)
      , (0x3fffda,22),(0x1fffdd,21),(0xfffe9,20),(0x3fffdb,22)
      , (0x3fffdc,22),(0x7fffe8,23),(0x7fffe9,23),(0x1fffde,21)
      , (0x7fffea,23),(0x3fffdd,22),(0x3fffde,22),(0xfffff0,24)
      , (0x1fffdf,21),(0x3fffdf,22),(0x7fffeb,23),(0x7fffec,23)
      , (0x1fffe0,21),(0x1fffe1,21),(0x3fffe0,22),(0x1fffe2,21)
      , (0x7fffed,23),(0x3fffe1,22),(0x7fffee,23),(0x7fffef,23)
      , (0xfffea,20),(0x3fffe2,22),(0x3fffe3,22),(0x3fffe4,22)
      , (0x7ffff0,23),(0x3fffe5,22),(0x3fffe6,22),(0x7ffff1,23)
      , (0x3ffffe0,26),(0x3ffffe1,26),(0xfffeb,20),(0x7fff1,19)
      , (0x3fffe7,22),(0x7ffff2,23),(0x3fffe8,22),(0x1ffffec,25)
      , (0x3ffffe2,26),(0x3ffffe3,26),(0x3ffffe4,26),(0x7ffffde,27)
      , (0x7ffffdf,27),(0x3ffffe5,26),(0xfffff1,24),(0x1ffffed,25)
      , (0x7fff2,19),(0x1fffe3,21),(0x3ffffe6,26),(0x7ffffe0,27)
      , (0x7ffffe1,27),(0x3ffffe7,26),(0x7ffffe2,27),(0xfffff2,24)
      , (0x1fffe4,21),(0x1fffe5,21),(0x3ffffe8,26),(0x3ffffe9,26)
      , (0xffffffd,28),(0x7ffffe3,27),(0x7ffffe4,27),(0x7ffffe5,27)
      , (0xfffec,20),(0xfffff3,24),(0xfffed,20),(0x1fffe6,21)
      , (0x3fffe9,22),(0x1fffe7,21),(0x1fffe8,21),(0x7ffff3,23)
      , (0x3fffea,22),(0x3fffeb,22),(0x1ffffee,25),(0x1ffffef,25)
      , (0xfffff4,24),(0xfffff5,24),(0x3ffffea,26),(0x7ffff4,23)
      , (0x3ffffeb,26),(0x7ffffe6,27),(0x3ffffec,26),(0x3ffffed,26)
      , (0x7ffffe7,27),(0x7ffffe8,27),(0x7ffffe9,27),(0x7ffffea,27)
      , (0x7ffffeb,27),(0xffffffe,28),(0x7ffffec,27),(0x7ffffed,27)
      , (0x7ffffee,27),(0x7ffffef,27),(0x7fffff0,27),(0x3ffffee,26)
      , (0x3fffffff,30) ]   (* index 256 = EOS *)

    (* ---- integer representation (§5.1) ---- *)
    (* 2^prefixBits - 1, for a legal prefix of 1 to 8 bits *)
    fun prefixMax prefixBits =
      if prefixBits < 1 orelse prefixBits > 8
      then raise Hpack "integer prefix out of range"
      else Word.toInt (Word.<< (0w1, Word.fromInt prefixBits)) - 1

    fun encodeInteger prefixBits value =
      let
        val maxp = prefixMax prefixBits
        val () = if value < 0 then raise Hpack "negative integer" else ()
      in
        if value < maxp then Word8Vector.fromList [Word8.fromInt value]
        else
          let
            fun cont r = if r >= 128 then (r mod 128 + 128) :: cont (r div 128)
                         else [r]
          in
            Word8Vector.fromList
              (List.map Word8.fromInt (maxp :: cont (value - maxp)))
          end
      end

    (* Values are capped at 2^31 - 1 and at five continuation octets (all
       that such a value can need), so the arithmetic fits a 32-bit int. *)
    fun decodeInteger prefixBits bytes start =
      let
        val maxp = prefixMax prefixBits
        fun bv i = Word8.toInt (Word8Vector.sub (bytes, i))
                   handle Subscript => raise Hpack "integer truncated"
        val b0 = Int.rem (bv start, maxp + 1)
      in
        if b0 < maxp then (b0, start + 1)
        else
          let
            fun tooLarge () = raise Hpack "integer too large"
            fun loop (i, m, acc) =
              let val b = bv i
                  val d = b mod 128
                  val () = if d > (2147483647 - acc) div m then tooLarge ()
                           else ()
                  val acc = acc + d * m
              in if b < 128 then (acc, i + 1)
                 else if m >= 268435456 then tooLarge ()   (* 128^4 *)
                 else loop (i + 1, m * 128, acc)
              end
          in loop (start + 1, 1, maxp) end
      end

    (* ---- Huffman coding (Appendix B) ---- *)
    fun huffmanEncode s =
      let
        val acc = ref (0w0 : Word.word)
        val nbits = ref 0
        val out = ref ([] : Word8.word list)
        fun lowMask k = Word.- (Word.<< (0w1, Word.fromInt k), 0w1)
        fun flush () =
          while !nbits >= 8 do
            let
              val sh = !nbits - 8
              val byte = Word.andb (Word.>> (!acc, Word.fromInt sh), 0wxff)
            in
              out := Word8.fromInt (Word.toInt byte) :: !out;
              nbits := sh;
              acc := Word.andb (!acc, lowMask sh)
            end
        (* Up to 7 bits are pending between calls, so a long code goes in two
           parts: at most 7 + 16 bits are ever held, whatever the word size. *)
        fun addBits (code, len) =
          if len > 16 then
            ( addBits (Word.>> (code, 0w16), len - 16);
              addBits (Word.andb (code, 0wxffff), 16) )
          else
            ( acc := Word.orb (Word.<< (!acc, Word.fromInt len), code);
              nbits := !nbits + len;
              flush () )
        fun addSym sym =
          let val (code, len) = Vector.sub (huffTable, sym)
          in addBits (Word.fromInt code, len) end
        val () = List.app (fn c => addSym (Char.ord c)) (String.explode s)
        val () =
          if !nbits > 0 then
            let
              val sh = 8 - !nbits
              val byte = Word.andb
                (Word.orb (Word.<< (!acc, Word.fromInt sh), lowMask sh), 0wxff)
            in out := Word8.fromInt (Word.toInt byte) :: !out end
          else ()
      in Word8Vector.fromList (List.rev (!out)) end

    (* per-length code lists (code, sym) for symbols 0..255 *)
    val huffByLen : (int * int) list array =
      let
        val a = Array.array (32, [] : (int * int) list)
        fun ins sym =
          let val (code, len) = Vector.sub (huffTable, sym)
          in Array.update (a, len, (code, sym) :: Array.sub (a, len)) end
        val () = List.app ins (List.tabulate (256, fn i => i))
      in a end

    fun huffmanDecode v =
      let
        val n = Word8Vector.length v
        val out = ref ([] : char list)
        val cur = ref 0
        val curlen = ref 0
        fun emitIfMatch () =
          case List.find (fn (code, _) => code = !cur)
                 (Array.sub (huffByLen, !curlen)) of
              SOME (_, sym) =>
                (out := Char.chr sym :: !out; cur := 0; curlen := 0)
            | NONE => ()
        fun processBit b =
          ( cur := !cur * 2 + b;
            curlen := !curlen + 1;
            if !curlen > 30 then raise Hpack "huffman: invalid code"
            else emitIfMatch () )
        fun processByte w =
          let
            fun go i =
              if i < 0 then ()
              else ( processBit (Word8.toInt
                       (Word8.andb (Word8.>> (w, Word.fromInt i), 0w1)));
                     go (i - 1) )
          in go 7 end
        val () = Word8Vector.app processByte v
        (* trailing bits must be the EOS prefix: < 8 bits, all ones *)
        val allOnes = Word.toInt (Word.<< (0w1, Word.fromInt (!curlen))) - 1
        val () =
          if !curlen >= 8 then raise Hpack "huffman: padding too long"
          else if !curlen > 0 andalso !cur <> allOnes
          then raise Hpack "huffman: invalid padding"
          else ()
      in String.implode (List.rev (!out)) end

    (* ---- context: dynamic table + size accounting ---- *)
    (* [limit] is the protocol's cap on [maxSize] (§4.2), which a decoded
       size update may not exceed *)
    type context = { dyn : (string * string) list, size : int, maxSize : int,
                     limit : int }

    fun newContextWithSize m = { dyn = [], size = 0, maxSize = m, limit = m }
    fun newContext () = newContextWithSize 4096
    fun setLimit ({ dyn, size, maxSize, ... } : context, m) : context =
      if m < 0 then raise Hpack "negative table size limit"
      else { dyn = dyn, size = size, maxSize = maxSize, limit = m }
    fun maxSize ({ maxSize, ... } : context) = maxSize
    fun size ({ size, ... } : context) = size
    fun entries ({ dyn, ... } : context) = dyn

    fun entrySize (n, v) = String.size n + String.size v + 32

    fun lookupEntry ({ dyn, ... } : context, idx) =
      if idx >= 1 andalso idx <= staticLength then staticEntry idx
      else
        let val p = idx - staticLength - 1
        in if p >= 0 andalso p < List.length dyn then List.nth (dyn, p)
           else raise Hpack ("bad index " ^ Int.toString idx)
        end

    (* drop the oldest (tail) entry, returning shrunk (dyn, size) *)
    fun dropOldest (dyn, size) =
      case List.rev dyn of
          [] => ([], 0)
        | last :: restRev =>
            (List.rev restRev, size - entrySize last)

    fun addDynamic ({ dyn, size, maxSize, limit } : context, n, v) =
      let
        val es = entrySize (n, v)
        fun evict (dyn, size) =
          if size + es <= maxSize then (dyn, size)
          else (case dyn of [] => ([], 0)
                          | _ => evict (dropOldest (dyn, size)))
      in
        if es > maxSize then { dyn = [], size = 0, maxSize = maxSize, limit = limit }
        else
          let val (dyn', size') = evict (dyn, size)
          in { dyn = (n, v) :: dyn', size = size' + es, maxSize = maxSize,
               limit = limit } end
      end

    fun setMaxSize ({ dyn, size, maxSize = _, limit } : context, m) =
      let
        fun shrink (dyn, size) =
          if size <= m then (dyn, size)
          else (case dyn of [] => ([], 0)
                          | _ => shrink (dropOldest (dyn, size)))
        val (dyn', size') = shrink (dyn, size)
      in { dyn = dyn', size = size', maxSize = m, limit = limit } end

    (* ---- table search for the encoder ---- *)
    fun findFull ({ dyn, ... } : context, n, v) =
      let
        fun stat i =
          if i > staticLength then NONE
          else let val (sn, sv) = staticEntry i
               in if sn = n andalso sv = v then SOME i else stat (i + 1) end
        fun dynl (_, []) = NONE
          | dynl (i, (dn, dv) :: rest) =
              if dn = n andalso dv = v then SOME (staticLength + 1 + i)
              else dynl (i + 1, rest)
      in case stat 1 of SOME i => SOME i | NONE => dynl (0, dyn) end

    fun findName ({ dyn, ... } : context, n) =
      let
        fun stat i =
          if i > staticLength then NONE
          else let val (sn, _) = staticEntry i
               in if sn = n then SOME i else stat (i + 1) end
        fun dynl (_, []) = NONE
          | dynl (i, (dn, _) :: rest) =
              if dn = n then SOME (staticLength + 1 + i) else dynl (i + 1, rest)
      in case stat 1 of SOME i => SOME i | NONE => dynl (0, dyn) end

    (* ---- low-level byte builders ---- *)
    (* OR a pattern into the high bits of the first byte *)
    fun orFirst (pattern, v) =
      Word8Vector.tabulate (Word8Vector.length v,
        fn 0 => Word8.orb (Word8Vector.sub (v, 0), pattern)
         | i => Word8Vector.sub (v, i))

    fun setHuffBit v =   (* set H bit (0x80) on the length byte *)
      orFirst (0wx80, v)

    fun encodeString (style, s) =
      case style of
          Plain =>
            Word8Vector.concat
              [encodeInteger 7 (String.size s), Byte.stringToBytes s]
        | Huffman =>
            let val enc = huffmanEncode s
            in Word8Vector.concat
                 [setHuffBit (encodeInteger 7 (Word8Vector.length enc)), enc]
            end

    (* literal representation builder shared by §6.2.1/6.2.2/6.2.3 *)
    fun encodeLiteral (ctx, pattern, prefixBits, add, nameRef, value, style) =
      let
        val (nameBytes, name) =
          case nameRef of
              NameIdx i =>
                (orFirst (pattern, encodeInteger prefixBits i),
                 #1 (lookupEntry (ctx, i)))
            | NameLit nm =>
                (Word8Vector.concat
                   [orFirst (pattern, encodeInteger prefixBits 0),
                    encodeString (style, nm)],
                 nm)
        val bytes = Word8Vector.concat [nameBytes, encodeString (style, value)]
        val ctx' = if add then addDynamic (ctx, name, value) else ctx
      in (ctx', bytes) end

    fun encodeRepr ctx repr =
      case repr of
          Indexed 0 => raise Hpack "index 0"
        | Indexed idx =>
            (ctx, orFirst (0wx80, encodeInteger 7 idx))
        | LitIndexed (nr, v, st) =>
            encodeLiteral (ctx, 0wx40, 6, true, nr, v, st)
        | LitNoIndexing (nr, v, st) =>
            encodeLiteral (ctx, 0wx00, 4, false, nr, v, st)
        | LitNeverIndexed (nr, v, st) =>
            encodeLiteral (ctx, 0wx10, 4, false, nr, v, st)
        | SizeUpdate m =>
            (setMaxSize (ctx, m), orFirst (0wx20, encodeInteger 5 m))

    (* ---- whole-list encode (strategy mirrors RFC examples) ---- *)
    fun encode ctx style headers =
      let
        fun go (ctx, [], acc) = (ctx, List.rev acc)
          | go (ctx, (n, v) :: rest, acc) =
              let
                val (ctx', bytes) =
                  case findFull (ctx, n, v) of
                      SOME idx => encodeRepr ctx (Indexed idx)
                    | NONE =>
                        (case findName (ctx, n) of
                             SOME idx =>
                               encodeRepr ctx (LitIndexed (NameIdx idx, v, style))
                           | NONE =>
                               encodeRepr ctx (LitIndexed (NameLit n, v, style)))
              in go (ctx', rest, bytes :: acc) end
        val (ctx', chunks) = go (ctx, headers, [])
      in (ctx', Word8Vector.concat chunks) end

    (* ---- whole-list decode ---- *)
    fun decode ctx bytes =
      let
        val n = Word8Vector.length bytes
        fun bv i = Word8.toInt (Word8Vector.sub (bytes, i))
        fun readString i =
          let
            val first = bv i handle Subscript => raise Hpack "string truncated"
            val huff = first >= 128
            val (len, i2) = decodeInteger 7 bytes i
            val () = if len > n - i2 then raise Hpack "string truncated" else ()
            val endi = i2 + len
            val slice =
              Word8VectorSlice.vector (Word8VectorSlice.slice (bytes, i2, SOME len))
          in (if huff then huffmanDecode slice else Byte.bytesToString slice, endi)
          end
        fun readNameValue (ctx, prefixBits, i) =
          let
            val (idx, i2) = decodeInteger prefixBits bytes i
            val (name, i3) =
              if idx = 0 then readString i2
              else (#1 (lookupEntry (ctx, idx)), i2)
            val (value, i4) = readString i3
          in (name, value, i4) end
        (* [start] holds until the first field: size updates may only come
           before it (§4.2) *)
        fun loop (ctx, i, start, acc) =
          if i >= n then (ctx, List.rev acc)
          else
            let val b = bv i in
              if b >= 128 then                    (* §6.1 indexed *)
                let
                  val (idx, i2) = decodeInteger 7 bytes i
                  val () = if idx = 0 then raise Hpack "index 0" else ()
                in loop (ctx, i2, false, lookupEntry (ctx, idx) :: acc) end
              else if b >= 64 then                (* §6.2.1 literal incremental *)
                let
                  val (nm, vl, i2) = readNameValue (ctx, 6, i)
                in loop (addDynamic (ctx, nm, vl), i2, false, (nm, vl) :: acc) end
              else if b >= 32 then                (* §6.3 size update *)
                let
                  val () = if start then ()
                           else raise Hpack "size update after a header field"
                  val (m, i2) = decodeInteger 5 bytes i
                  val () = if m > #limit ctx
                           then raise Hpack "size update above the limit" else ()
                in loop (setMaxSize (ctx, m), i2, true, acc) end
              else                                (* §6.2.2 / §6.2.3 no add *)
                let
                  val (nm, vl, i2) = readNameValue (ctx, 4, i)
                in loop (ctx, i2, false, (nm, vl) :: acc) end
            end
      in loop (ctx, 0, true, []) end
  end

  (* ================================================================== *)
  (*  Conn — minimal stream-state multiplexer (RFC 7540 §5.1)           *)
  (* ================================================================== *)
  structure Conn =
  struct
    datatype streamState =
        Idle | ReservedLocal | ReservedRemote | Open
      | HalfClosedLocal | HalfClosedRemote | Closed

    datatype event =
        SendHeaders of int * bool
      | RecvHeaders of int * bool
      | SendData of int * bool
      | RecvData of int * bool
      | SendRst of int
      | RecvRst of int
      | SendPushPromise of int * int
      | RecvPushPromise of int * int

    datatype action =
        StateChanged of int * streamState
      | ProtocolError of string

    (* assoc list streamId -> state; absent streams are Idle *)
    type conn = (int * streamState) list

    val newConn : conn = []

    fun streamState c s =
      case List.find (fn (k, _) => k = s) c of
          SOME (_, st) => st
        | NONE => Idle

    fun setState (c, s, st) =
      (s, st) :: List.filter (fn (k, _) => k <> s) c

    fun stateToString st =
      case st of
          Idle => "idle"
        | ReservedLocal => "reserved(local)"
        | ReservedRemote => "reserved(remote)"
        | Open => "open"
        | HalfClosedLocal => "half-closed(local)"
        | HalfClosedRemote => "half-closed(remote)"
        | Closed => "closed"

    datatype tr = ToState of streamState | Err of string

    fun transition (cur, ev) =
      case ev of
          SendHeaders (_, es) =>
            (case cur of
                 Idle => ToState (if es then HalfClosedLocal else Open)
               | ReservedLocal => ToState (if es then Closed else HalfClosedRemote)
               | Open => ToState (if es then HalfClosedLocal else Open)
               | HalfClosedRemote => ToState (if es then Closed else HalfClosedRemote)
               | _ => Err "send HEADERS in invalid stream state")
        | RecvHeaders (_, es) =>
            (case cur of
                 Idle => ToState (if es then HalfClosedRemote else Open)
               | ReservedRemote => ToState (if es then Closed else HalfClosedLocal)
               | Open => ToState (if es then HalfClosedRemote else Open)
               | HalfClosedLocal => ToState (if es then Closed else HalfClosedLocal)
               | _ => Err "recv HEADERS in invalid stream state")
        | SendData (_, es) =>
            (case cur of
                 Open => ToState (if es then HalfClosedLocal else Open)
               | HalfClosedRemote => ToState (if es then Closed else HalfClosedRemote)
               | _ => Err "send DATA in invalid stream state")
        | RecvData (_, es) =>
            (case cur of
                 Open => ToState (if es then HalfClosedRemote else Open)
               | HalfClosedLocal => ToState (if es then Closed else HalfClosedLocal)
               | _ => Err "recv DATA in invalid stream state")
        | SendRst _ =>
            (case cur of Idle => Err "RST_STREAM on idle stream"
                       | _ => ToState Closed)
        | RecvRst _ =>
            (case cur of Idle => Err "RST_STREAM on idle stream"
                       | _ => ToState Closed)
        | SendPushPromise _ =>
            (case cur of Idle => ToState ReservedLocal
                       | _ => Err "PUSH_PROMISE for non-idle stream")
        | RecvPushPromise _ =>
            (case cur of Idle => ToState ReservedRemote
                       | _ => Err "PUSH_PROMISE for non-idle stream")

    (* the stream id a step acts on (the promised stream for PUSH_PROMISE) *)
    fun eventStream ev =
      case ev of
          SendHeaders (s, _) => s
        | RecvHeaders (s, _) => s
        | SendData (s, _) => s
        | RecvData (s, _) => s
        | SendRst s => s
        | RecvRst s => s
        | SendPushPromise (_, p) => p
        | RecvPushPromise (_, p) => p

    (* PUSH_PROMISE travels on an existing stream, which must be one the
       server may still send on (RFC 9113 §6.6) *)
    fun carrierOk (c, ev) =
      case ev of
          SendPushPromise (s, _) =>
            (case streamState c s of
                 Open => true | HalfClosedRemote => true | _ => false)
        | RecvPushPromise (s, _) =>
            (case streamState c s of
                 Open => true | HalfClosedLocal => true | _ => false)
        | _ => true

    fun step (c, ev) =
      let
        val sid = eventStream ev
        val cur = streamState c sid
      in
        if not (carrierOk (c, ev))
        then (c, [ProtocolError "PUSH_PROMISE on a stream in an invalid state"])
        else
          case transition (cur, ev) of
              ToState st => (setState (c, sid, st), [StateChanged (sid, st)])
            | Err msg => (c, [ProtocolError msg])
      end
  end

end
