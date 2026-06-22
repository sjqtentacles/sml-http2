(* demo.sml — deterministically HPACK-encode a header list, show the wire
   bytes, then decode them back, proving a byte-exact round-trip.  Also
   wraps the block in a HEADERS frame to exercise the frame codec. *)

structure F = Http2.Frame
structure H = Http2.Hpack

fun toHex v =
  String.concatWith " "
    (List.map
       (fn b => StringCvt.padLeft #"0" 2
                  (Int.fmt StringCvt.HEX (Word8.toInt b)))
       (Word8Vector.foldr (op ::) [] v))

val headers =
  [ (":method", "GET")
  , (":scheme", "https")
  , (":path", "/")
  , (":authority", "www.example.com")
  , ("accept-encoding", "gzip, deflate") ]

fun pr s = print (s ^ "\n")

val () = pr "header list to encode:"
val () = List.app (fn (n, v) => pr ("  " ^ n ^ ": " ^ v)) headers

(* HPACK-encode with Huffman literals on a fresh encoder context *)
val (encCtx, block) = H.encode (H.newContext ()) H.Huffman headers

val () = pr ""
val () = pr ("HPACK block (" ^ Int.toString (Word8Vector.length block)
             ^ " bytes): " ^ toHex block)
val () = pr ("dynamic table size after encode: " ^ Int.toString (H.size encCtx)
             ^ " octets")

(* wrap it in a HEADERS frame on stream 1 (END_STREAM | END_HEADERS) *)
val frame : F.frame =
  { typ = F.HEADERS
  , flags = Word8.orb (F.flagEndStream, F.flagEndHeaders)
  , streamId = 1
  , payload = block }
val wire = F.encode frame
val () = pr ("HEADERS frame (" ^ Int.toString (Word8Vector.length wire)
             ^ " bytes): " ^ toHex wire)

(* decode the frame back, then the HPACK block inside it *)
val decFrame = F.decode wire
val (_, decoded) = H.decode (H.newContext ()) (#payload decFrame)

val () = pr ""
val () = pr "decoded header list:"
val () = List.app (fn (n, v) => pr ("  " ^ n ^ ": " ^ v)) decoded

val () = pr ""
val () = pr (if decoded = headers then "round-trip OK"
             else "round-trip MISMATCH")
