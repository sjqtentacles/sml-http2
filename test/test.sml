structure Tests =
struct
  open Harness

  structure F = Http2.Frame
  structure H = Http2.Hpack
  structure C = Http2.Conn

  (* ---- byte-vector helpers ---- *)
  fun bytes (xs : int list) : Word8Vector.vector =
    Word8Vector.fromList (List.map Word8.fromInt xs)

  fun vecToInts (v : Word8Vector.vector) : int list =
    Word8Vector.foldr (fn (b, acc) => Word8.toInt b :: acc) [] v

  (* hex-string (spaces allowed) <-> bytes, to transcribe the RFC vectors. *)
  fun hexDigit c =
    if c >= #"0" andalso c <= #"9" then Char.ord c - Char.ord #"0"
    else if c >= #"a" andalso c <= #"f" then Char.ord c - Char.ord #"a" + 10
    else if c >= #"A" andalso c <= #"F" then Char.ord c - Char.ord #"A" + 10
    else raise Fail ("bad hex digit: " ^ String.str c)

  fun hex (s : string) : Word8Vector.vector =
    let
      val ds = List.filter (not o Char.isSpace) (String.explode s)
      fun pair (a :: b :: rest) = (hexDigit a * 16 + hexDigit b) :: pair rest
        | pair [] = []
        | pair [_] = raise Fail "odd hex length"
    in bytes (pair ds) end

  (* readable byte-vector equality check *)
  fun checkBytes name (expected, actual) =
    if expected = actual then
      check name true
    else
      let
        fun show v = "[" ^ String.concatWith ","
                       (List.map Int.toString (vecToInts v)) ^ "]"
      in
        ( print ("    expected " ^ show expected
                 ^ " but got " ^ show actual ^ "\n");
          check name false )
      end

  (* header-list equality check *)
  fun showHdrs hs =
    "[" ^ String.concatWith ", "
      (List.map (fn (n, v) => n ^ ": " ^ v) hs) ^ "]"
  fun checkHdrs name (expected, actual) =
    if expected = actual then check name true
    else ( print ("    expected " ^ showHdrs expected
                  ^ " but got " ^ showHdrs actual ^ "\n");
           check name false )

  fun checkPair name (a, b) ((a', b')) =
    checkInt (name ^ ".fst") (a, a') before checkInt (name ^ ".snd") (b, b')

  (* ---------------------------------------------------------------- *)
  fun runAll () =
    let
      (* ===== HPACK integer representation (RFC 7541 §C.1) ===== *)
      val () = section "hpack integer (C.1)"
      val () = checkBytes "encode 10, 5-bit prefix" (hex "0a", H.encodeInteger 5 10)
      val () = checkBytes "encode 1337, 5-bit prefix" (hex "1f 9a 0a", H.encodeInteger 5 1337)
      val () = checkBytes "encode 42, 8-bit prefix" (hex "2a", H.encodeInteger 8 42)
      val () = checkPair "decode 10, 5-bit prefix"
                 (10, 1) (H.decodeInteger 5 (hex "0a") 0)
      val () = checkPair "decode 1337, 5-bit prefix"
                 (1337, 3) (H.decodeInteger 5 (hex "1f 9a 0a") 0)
      val () = checkPair "decode 42, 8-bit prefix"
                 (42, 1) (H.decodeInteger 8 (hex "2a") 0)
      (* round-trip a spread of values across prefix widths *)
      val () =
        List.app
          (fn (pfx, v) =>
             checkPair ("int round-trip pfx=" ^ Int.toString pfx
                        ^ " v=" ^ Int.toString v)
               (v, Word8Vector.length (H.encodeInteger pfx v))
               (H.decodeInteger pfx (H.encodeInteger pfx v) 0))
          [(1,0),(1,1),(5,30),(5,31),(7,126),(7,127),(8,255),
           (5,1337),(7,16384),(4,200000),(6,12345)]

      (* ===== HPACK Huffman (RFC 7541 Appendix B / C.4 / C.6) ===== *)
      val () = section "hpack huffman (App. B)"
      val () = checkBytes "huffman encode www.example.com"
                 (hex "f1e3 c2e5 f23a 6ba0 ab90 f4ff", H.huffmanEncode "www.example.com")
      val () = checkString "huffman decode www.example.com"
                 ("www.example.com", H.huffmanDecode (hex "f1e3 c2e5 f23a 6ba0 ab90 f4ff"))
      val () = checkBytes "huffman encode no-cache"
                 (hex "a8eb 1064 9cbf", H.huffmanEncode "no-cache")
      val () = checkBytes "huffman encode custom-key"
                 (hex "25a8 49e9 5ba9 7d7f", H.huffmanEncode "custom-key")
      val () = checkBytes "huffman encode custom-value"
                 (hex "25a8 49e9 5bb8 e8b4 bf", H.huffmanEncode "custom-value")
      val () = checkBytes "huffman encode private"
                 (hex "aec3 771a 4b", H.huffmanEncode "private")
      val () = checkString "huffman decode private"
                 ("private", H.huffmanDecode (hex "aec3 771a 4b"))
      val () = checkBytes "huffman encode 302"
                 (hex "6402", H.huffmanEncode "302")
      val () =
        List.app
          (fn s => checkString ("huffman round-trip \"" ^ s ^ "\"")
                     (s, H.huffmanDecode (H.huffmanEncode s)))
          ["", "a", "abc", "Mon, 21 Oct 2013 20:13:21 GMT",
           "https://www.example.com", "!#$%&'()*+,-./:;<=>?@[]^_`{|}~",
           "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"]

      (* 'z' is 1111011 (7 bits), LF is 0x3ffffffc in 30: 37 bits at once *)
      val () = checkBytes "huffman encode z LF"
                 (hex "f7ff ffff e7", H.huffmanEncode "z\n")
      val () = checkString "huffman decode z LF"
                 ("z\n", H.huffmanDecode (hex "f7ff ffff e7"))
      fun pairOk i =
        let val s = String.implode [Char.chr (i div 256), Char.chr (i mod 256)]
        in H.huffmanDecode (H.huffmanEncode s) = s handle H.Hpack _ => false end
      fun badPairs (i, n) =
        if i = 65536 then n else badPairs (i + 1, if pairOk i then n else n + 1)
      val () = checkInt "huffman octet pairs that do not round-trip"
                 (0, badPairs (0, 0))

      (* ===== argument and range checks ===== *)
      val () = section "hpack integer and index limits"
      fun raisesHpack name f =
        check name ((ignore (f ()); false) handle H.Hpack _ => true | _ => false)
      val () = checkPair "decode 2^31-1"
                 (2147483647, 6) (H.decodeInteger 5 (hex "1f e0 ff ff ff 07") 0)
      val () = raisesHpack "decode 2^31"
                 (fn () => H.decodeInteger 5 (hex "1f e1 ff ff ff 07") 0)
      val () = checkPair "decode five continuation octets"
                 (31, 6) (H.decodeInteger 5 (hex "1f 80 80 80 80 00") 0)
      val () = raisesHpack "decode six continuation octets"
                 (fn () => H.decodeInteger 5 (hex "1f 80 80 80 80 80 00") 0)
      val () = raisesHpack "string length near 2^31"
                 (fn () => H.decode (H.newContext ()) (hex "40 7f 80 ff ff ff 07"))
      val () = raisesHpack "encode negative" (fn () => H.encodeInteger 5 ~1)
      val () = raisesHpack "encode prefix 0" (fn () => H.encodeInteger 0 3)
      val () = raisesHpack "encode prefix 9" (fn () => H.encodeInteger 9 300)
      val () = raisesHpack "decode prefix ~1"
                 (fn () => H.decodeInteger ~1 (hex "01") 0)
      val () = raisesHpack "encode index 0"
                 (fn () => H.encodeRepr (H.newContext ()) (H.Indexed 0))
      val () = raisesHpack "encode negative size update"
                 (fn () => H.encodeRepr (H.newContext ()) (H.SizeUpdate ~1))

      (* ===== HPACK header-field representations (RFC 7541 §C.2) ===== *)
      val () = section "hpack representations (C.2)"

      (* C.2.1 literal w/ incremental indexing, new name *)
      val c21 = hex "400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572"
      val (_, b21) = H.encodeRepr (H.newContext ())
                       (H.LitIndexed (H.NameLit "custom-key", "custom-header", H.Plain))
      val () = checkBytes "C.2.1 encode" (c21, b21)
      val (ctx21, hs21) = H.decode (H.newContext ()) c21
      val () = checkHdrs "C.2.1 decode" ([("custom-key", "custom-header")], hs21)
      val () = checkInt "C.2.1 table size" (55, H.size ctx21)

      (* C.2.2 literal w/o indexing, indexed name *)
      val c22 = hex "040c 2f73 616d 706c 652f 7061 7468"
      val (_, b22) = H.encodeRepr (H.newContext ())
                       (H.LitNoIndexing (H.NameIdx 4, "/sample/path", H.Plain))
      val () = checkBytes "C.2.2 encode" (c22, b22)
      val (ctx22, hs22) = H.decode (H.newContext ()) c22
      val () = checkHdrs "C.2.2 decode" ([(":path", "/sample/path")], hs22)
      val () = checkInt "C.2.2 table empty" (0, H.size ctx22)

      (* C.2.3 literal never indexed *)
      val c23 = hex "1008 7061 7373 776f 7264 0673 6563 7265 74"
      val (_, b23) = H.encodeRepr (H.newContext ())
                       (H.LitNeverIndexed (H.NameLit "password", "secret", H.Plain))
      val () = checkBytes "C.2.3 encode" (c23, b23)
      val (ctx23, hs23) = H.decode (H.newContext ()) c23
      val () = checkHdrs "C.2.3 decode" ([("password", "secret")], hs23)
      val () = checkInt "C.2.3 table empty" (0, H.size ctx23)

      (* C.2.4 indexed (static index 2) *)
      val c24 = hex "82"
      val (_, b24) = H.encodeRepr (H.newContext ()) (H.Indexed 2)
      val () = checkBytes "C.2.4 encode" (c24, b24)
      val (_, hs24) = H.decode (H.newContext ()) c24
      val () = checkHdrs "C.2.4 decode" ([(":method", "GET")], hs24)

      (* ===== HPACK requests, no Huffman (RFC 7541 §C.3) ===== *)
      val () = section "hpack requests no huffman (C.3)"
      val req1 = [(":method","GET"),(":scheme","http"),(":path","/"),
                  (":authority","www.example.com")]
      val req2 = [(":method","GET"),(":scheme","http"),(":path","/"),
                  (":authority","www.example.com"),("cache-control","no-cache")]
      val req3 = [(":method","GET"),(":scheme","https"),(":path","/index.html"),
                  (":authority","www.example.com"),("custom-key","custom-value")]

      val g31 = hex "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d"
      val g32 = hex "8286 84be 5808 6e6f 2d63 6163 6865"
      val g33 = hex "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65"

      (* encode (threaded context) *)
      val ec0 = H.newContext ()
      val (ec1, eb1) = H.encode ec0 H.Plain req1
      val () = checkBytes "C.3.1 encode" (g31, eb1)
      val () = checkInt "C.3.1 enc table size" (57, H.size ec1)
      val () = checkHdrs "C.3.1 enc table entry"
                 ([(":authority","www.example.com")], H.entries ec1)
      val (ec2, eb2) = H.encode ec1 H.Plain req2
      val () = checkBytes "C.3.2 encode" (g32, eb2)
      val (ec3, eb3) = H.encode ec2 H.Plain req3
      val () = checkBytes "C.3.3 encode" (g33, eb3)

      (* decode (threaded context) *)
      val dc0 = H.newContext ()
      val (dc1, dh1) = H.decode dc0 g31
      val () = checkHdrs "C.3.1 decode" (req1, dh1)
      val () = checkInt "C.3.1 dec table size" (57, H.size dc1)
      val (dc2, dh2) = H.decode dc1 g32
      val () = checkHdrs "C.3.2 decode" (req2, dh2)
      val (dc3, dh3) = H.decode dc2 g33
      val () = checkHdrs "C.3.3 decode" (req3, dh3)
      val () = checkInt "C.3.3 dec table size" (164, H.size dc3)

      (* ===== HPACK requests, with Huffman (RFC 7541 §C.4) ===== *)
      val () = section "hpack requests huffman (C.4)"
      val h41 = hex "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"
      val h42 = hex "8286 84be 5886 a8eb 1064 9cbf"
      val h43 = hex "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf"

      val hc0 = H.newContext ()
      val (hc1, hb1) = H.encode hc0 H.Huffman req1
      val () = checkBytes "C.4.1 encode" (h41, hb1)
      val () = checkInt "C.4.1 enc table size" (57, H.size hc1)
      val (hc2, hb2) = H.encode hc1 H.Huffman req2
      val () = checkBytes "C.4.2 encode" (h42, hb2)
      val (hc3, hb3) = H.encode hc2 H.Huffman req3
      val () = checkBytes "C.4.3 encode" (h43, hb3)

      val hd0 = H.newContext ()
      val (hd1, hh1) = H.decode hd0 h41
      val () = checkHdrs "C.4.1 decode" (req1, hh1)
      val (hd2, hh2) = H.decode hd1 h42
      val () = checkHdrs "C.4.2 decode" (req2, hh2)
      val (hd3, hh3) = H.decode hd2 h43
      val () = checkHdrs "C.4.3 decode" (req3, hh3)
      val () = checkInt "C.4.3 dec table size" (164, H.size hd3)

      (* ===== HPACK responses, no Huffman + eviction (RFC 7541 §C.5) ===== *)
      val () = section "hpack responses no huffman + eviction (C.5)"
      val res1 = [(":status","302"),("cache-control","private"),
                  ("date","Mon, 21 Oct 2013 20:13:21 GMT"),
                  ("location","https://www.example.com")]
      val res2 = [(":status","307"),("cache-control","private"),
                  ("date","Mon, 21 Oct 2013 20:13:21 GMT"),
                  ("location","https://www.example.com")]
      val res3 = [(":status","200"),("cache-control","private"),
                  ("date","Mon, 21 Oct 2013 20:13:22 GMT"),
                  ("location","https://www.example.com"),
                  ("content-encoding","gzip"),
                  ("set-cookie","foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1")]

      val r51 = hex ("4803 3330 3258 0770 7269 7661 7465 611d \
                     \4d6f 6e2c 2032 3120 4f63 7420 3230 3133 \
                     \2032 303a 3133 3a32 3120 474d 546e 1768 \
                     \7474 7073 3a2f 2f77 7777 2e65 7861 6d70 \
                     \6c65 2e63 6f6d")
      val r52 = hex "4803 3330 37c1 c0bf"
      val r53 = hex ("88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 \
                     \3230 3133 2032 303a 3133 3a32 3220 474d \
                     \54c0 5a04 677a 6970 7738 666f 6f3d 4153 \
                     \444a 4b48 514b 425a 584f 5157 454f 5049 \
                     \5541 5851 5745 4f49 553b 206d 6178 2d61 \
                     \6765 3d33 3630 303b 2076 6572 7369 6f6e \
                     \3d31")

      val rc0 = H.newContextWithSize 256
      val (rc1, rb1) = H.encode rc0 H.Plain res1
      val () = checkBytes "C.5.1 encode" (r51, rb1)
      val () = checkInt "C.5.1 enc table size" (222, H.size rc1)
      val (rc2, rb2) = H.encode rc1 H.Plain res2
      val () = checkBytes "C.5.2 encode" (r52, rb2)
      val () = checkInt "C.5.2 enc table size" (222, H.size rc2)
      val (rc3, rb3) = H.encode rc2 H.Plain res3
      val () = checkBytes "C.5.3 encode" (r53, rb3)
      val () = checkInt "C.5.3 enc table size" (215, H.size rc3)

      val rd0 = H.newContextWithSize 256
      val (rd1, rh1) = H.decode rd0 r51
      val () = checkHdrs "C.5.1 decode" (res1, rh1)
      val () = checkInt "C.5.1 dec table size" (222, H.size rd1)
      val (rd2, rh2) = H.decode rd1 r52
      val () = checkHdrs "C.5.2 decode" (res2, rh2)
      val (rd3, rh3) = H.decode rd2 r53
      val () = checkHdrs "C.5.3 decode" (res3, rh3)
      val () = checkInt "C.5.3 dec table size" (215, H.size rd3)
      val () = checkHdrs "C.5.3 dec table entries"
                 ([("set-cookie","foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"),
                   ("content-encoding","gzip"),
                   ("date","Mon, 21 Oct 2013 20:13:22 GMT")],
                  H.entries rd3)

      (* ===== HPACK responses, with Huffman + eviction (RFC 7541 §C.6) ===== *)
      val () = section "hpack responses huffman + eviction (C.6)"
      val q61 = hex ("4882 6402 5885 aec3 771a 4b61 96d0 7abe \
                     \9410 54d4 44a8 2005 9504 0b81 66e0 82a6 \
                     \2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 \
                     \e9ae 82ae 43d3")
      val q62 = hex "4883 640e ffc1 c0bf"
      val q63 = hex ("88c1 6196 d07a be94 1054 d444 a820 0595 \
                     \040b 8166 e084 a62d 1bff c05a 839b d9ab \
                     \77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b \
                     \3960 d5af 2708 7f36 72c1 ab27 0fb5 291f \
                     \9587 3160 65c0 03ed 4ee5 b106 3d50 07")

      val qc0 = H.newContextWithSize 256
      val (qc1, qb1) = H.encode qc0 H.Huffman res1
      val () = checkBytes "C.6.1 encode" (q61, qb1)
      val () = checkInt "C.6.1 enc table size" (222, H.size qc1)
      val (qc2, qb2) = H.encode qc1 H.Huffman res2
      val () = checkBytes "C.6.2 encode" (q62, qb2)
      val (qc3, qb3) = H.encode qc2 H.Huffman res3
      val () = checkBytes "C.6.3 encode" (q63, qb3)
      val () = checkInt "C.6.3 enc table size" (215, H.size qc3)

      val qd0 = H.newContextWithSize 256
      val (qd1, qh1) = H.decode qd0 q61
      val () = checkHdrs "C.6.1 decode" (res1, qh1)
      val (qd2, qh2) = H.decode qd1 q62
      val () = checkHdrs "C.6.2 decode" (res2, qh2)
      val (qd3, qh3) = H.decode qd2 q63
      val () = checkHdrs "C.6.3 decode" (res3, qh3)
      val () = checkInt "C.6.3 dec table size" (215, H.size qd3)

      (* ===== HPACK size update (§6.3) ===== *)
      val () = section "hpack dynamic table size update (6.3)"
      (* encode a size update to 0 then back to a value; SizeUpdate emits
         pattern 001xxxxx *)
      val (_, su0) = H.encodeRepr (H.newContext ()) (H.SizeUpdate 0)
      val () = checkBytes "size update 0 byte" (hex "20", su0)
      val (_, su31) = H.encodeRepr (H.newContext ()) (H.SizeUpdate 30)
      val () = checkBytes "size update 30 byte" (hex "3e", su31)
      val (_, su4096) = H.encodeRepr (H.newContext ()) (H.SizeUpdate 4096)
      val () = checkBytes "size update 4096 bytes" (hex "3f e1 1f", su4096)
      (* a size update of 0 must evict everything on decode *)
      val ctxFull =
        let val (c, _) = H.encode (H.newContext ()) H.Plain
                           [("custom-key","custom-value")]
        in c end
      val () = check "size>0 before update" (H.size ctxFull > 0)
      val (ctxEvict, _) = H.decode ctxFull (hex "20")
      val () = checkInt "size update 0 evicts all" (0, H.size ctxEvict)
      val () = checkInt "max size lowered to 0" (0, H.maxSize ctxEvict)

      (* only before the first field, and only up to the limit *)
      val () = raisesHpack "size update after a field"
                 (fn () => H.decode (H.newContext ()) (hex "82 20"))
      val (ctxTwo, hsTwo) = H.decode (H.newContext ()) (hex "20 3f e1 1f 82")
      val () = checkHdrs "two leading size updates" ([(":method", "GET")], hsTwo)
      val () = checkInt "last size update wins" (4096, H.maxSize ctxTwo)
      val () = raisesHpack "size update 4097 above the limit"
                 (fn () => H.decode (H.newContext ()) (hex "3f e2 1f"))
      val (ctxUp, _) = H.decode (H.setLimit (H.newContext (), 16384))
                                (hex "3f e1 7f")
      val () = checkInt "raised limit admits 16384" (16384, H.maxSize ctxUp)
      val () = checkInt "setLimit keeps the current size"
                 (4096, H.maxSize (H.setLimit (H.newContext (), 100)))
      val () = raisesHpack "lowered limit"
                 (fn () => H.decode (H.setLimit (ctxTwo, 100)) (hex "3f 46"))
      val (ctxLow, _) = H.decode ctxTwo (hex "20 82")
      val (ctxBack, _) = H.decode ctxLow (hex "3f e1 1f")
      val () = checkInt "size may return to the limit" (4096, H.maxSize ctxBack)

      (* ===== HTTP/2 frame codec (RFC 7540 §4.1) ===== *)
      val () = section "frame codec (RFC 7540 4.1)"
      (* a PING frame: type 6, length 8 payload, stream 0 *)
      val pingPayload = bytes [0,1,2,3,4,5,6,7]
      val pingFrame : F.frame =
        { typ = F.PING, flags = 0w0, streamId = 0, payload = pingPayload }
      val pingWire = hex "0000 0806 0000 0000 00" (* hdr: len=8,type=6,flags=0,stream=0 *)
      val pingFull = Word8Vector.concat [pingWire, pingPayload]
      val () = checkBytes "PING encode" (pingFull, F.encode pingFrame)
      val dPing = F.decode pingFull
      val () = checkInt "PING decode type" (6, F.typeToInt (#typ dPing))
      val () = checkBytes "PING decode payload" (pingPayload, #payload dPing)

      (* HEADERS frame on stream 1 with END_STREAM|END_HEADERS flags *)
      val hdrPayload = bytes [0x82, 0x86, 0x84]
      val hdrFrame : F.frame =
        { typ = F.HEADERS, flags = Word8.orb (F.flagEndStream, F.flagEndHeaders),
          streamId = 1, payload = hdrPayload }
      (* len=3, type=1, flags=0x05, stream=1 *)
      val hdrWire = Word8Vector.concat [hex "0000 0301 0500 0000 01", hdrPayload]
      val () = checkBytes "HEADERS encode" (hdrWire, F.encode hdrFrame)
      val dHdr = F.decode hdrWire
      val () = check "HEADERS decode END_STREAM" (F.hasFlag (#flags dHdr, F.flagEndStream))
      val () = checkInt "HEADERS decode stream" (1, #streamId dHdr)

      (* large stream id exercising the 31-bit field *)
      fun frameRoundTrip name (fr : F.frame) =
        let val w = F.encode fr
            val fr' = F.decode w
        in checkBytes (name ^ " round-trip")
             (w, F.encode fr')
           before checkInt (name ^ " stream") (#streamId fr, #streamId fr')
        end
      val () = frameRoundTrip "WINDOW_UPDATE big stream"
                 { typ = F.WINDOW_UPDATE, flags = 0w0,
                   streamId = 2147483647, payload = bytes [0,0,0,1] }
      val () = frameRoundTrip "DATA empty"
                 { typ = F.DATA, flags = F.flagEndStream,
                   streamId = 3, payload = bytes [] }
      val () = frameRoundTrip "unknown type"
                 { typ = F.UNKNOWN 200, flags = 0wxFF,
                   streamId = 7, payload = bytes [9,9,9] }
      val () = checkInt "type round-trip GOAWAY"
                 (7, F.typeToInt (F.typeFromInt 7))
      val () = checkRaises "decode truncated frame"
                 (fn () => F.decode (hex "0000 0806 0000"))
      val () = checkRaises "decode wrong length"
                 (fn () => F.decode (hex "0000 0806 0000 0000 00 01")) (* claims 8, has 1 *)

      fun raisesFrame name (typ, sid, len) =
        check name
          ((ignore (F.encode { typ = typ, flags = 0w0, streamId = sid,
                               payload = Word8Vector.tabulate (len, fn _ => 0w0) });
            false) handle F.Frame _ => true | _ => false)
      val () = raisesFrame "encode type 256" (F.UNKNOWN 256, 1, 0)
      val () = raisesFrame "encode type ~1" (F.UNKNOWN ~1, 1, 0)
      val () = frameRoundTrip "type 255"
                 { typ = F.UNKNOWN 255, flags = 0w0, streamId = 0,
                   payload = bytes [] }
      val () = raisesFrame "encode negative stream" (F.DATA, ~1, 0)
      val () = raisesFrame "encode payload of 2^24 octets" (F.DATA, 1, 16777216)

      (* ===== Conn stream state machine (RFC 7540 §5.1) ===== *)
      val () = section "conn state machine (RFC 7540 5.1)"
      fun stateOf c s = C.streamState c s
      (* spec walk-through: idle -send HEADERS-> open
                            -recv END_STREAM-> half-closed(remote)
                            -send END_STREAM-> closed *)
      val () = check "stream 1 starts idle"
                 (stateOf C.newConn 1 = C.Idle)
      val (cn1, _) = C.step (C.newConn, C.SendHeaders (1, false))
      val () = check "after send HEADERS -> open" (stateOf cn1 1 = C.Open)
      val (cn2, _) = C.step (cn1, C.RecvData (1, true))
      val () = check "after recv END_STREAM -> half-closed(remote)"
                 (stateOf cn2 1 = C.HalfClosedRemote)
      val (cn3, acts3) = C.step (cn2, C.SendData (1, true))
      val () = check "after send END_STREAM -> closed"
                 (stateOf cn3 1 = C.Closed)
      val () = check "closing emits StateChanged"
                 (List.exists (fn C.StateChanged (1, C.Closed) => true | _ => false) acts3)

      (* HEADERS with END_STREAM directly half-closes the sender *)
      val (cnA, _) = C.step (C.newConn, C.SendHeaders (3, true))
      val () = check "send HEADERS+END_STREAM -> half-closed(local)"
                 (stateOf cnA 3 = C.HalfClosedLocal)

      (* RST closes an open stream *)
      val (cnB, _) = C.step (C.newConn, C.SendHeaders (5, false))
      val (cnB2, _) = C.step (cnB, C.RecvRst 5)
      val () = check "recv RST_STREAM -> closed" (stateOf cnB2 5 = C.Closed)

      (* PUSH_PROMISE reserves the promised stream *)
      val (cnC0, _) = C.step (C.newConn, C.SendHeaders (1, true))
      val (cnC, _) = C.step (cnC0, C.RecvPushPromise (1, 2))
      val () = check "recv PUSH_PROMISE -> reserved(remote)"
                 (stateOf cnC 2 = C.ReservedRemote)
      val (cnC2, _) = C.step (cnC, C.RecvHeaders (2, false))
      val () = check "reserved(remote) recv HEADERS -> half-closed(local)"
                 (stateOf cnC2 2 = C.HalfClosedLocal)
      val (cnD0, _) = C.step (C.newConn, C.RecvHeaders (1, true))
      val (cnD, _) = C.step (cnD0, C.SendPushPromise (1, 4))
      val () = check "send PUSH_PROMISE -> reserved(local)"
                 (stateOf cnD 4 = C.ReservedLocal)

      (* ... and needs a live stream to travel on (RFC 9113 §6.6) *)
      fun refused name (c, ev, promised) =
        check name
          (case C.step (c, ev) of
               (c', [C.ProtocolError _]) => stateOf c' promised = C.Idle
             | _ => false)
      val () = refused "recv PUSH_PROMISE on idle stream"
                 (C.newConn, C.RecvPushPromise (1, 2), 2)
      val () = refused "send PUSH_PROMISE on idle stream"
                 (C.newConn, C.SendPushPromise (1, 2), 2)
      val () = refused "recv PUSH_PROMISE on half-closed(remote)"
                 (cnD0, C.RecvPushPromise (1, 2), 2)
      val () = refused "send PUSH_PROMISE on half-closed(local)"
                 (cnC0, C.SendPushPromise (1, 2), 2)
      val () = check "recv PUSH_PROMISE on open stream"
                 (stateOf (#1 (C.step (cnB, C.RecvPushPromise (5, 6)))) 6
                  = C.ReservedRemote)

      (* illegal transition reports a protocol error and leaves state *)
      val (cnE, actsE) = C.step (C.newConn, C.RecvData (9, false))
      val () = check "data on idle stream is a protocol error"
                 (List.exists (fn C.ProtocolError _ => true | _ => false) actsE)
      val () = check "errored stream stays idle" (stateOf cnE 9 = C.Idle)
    in () end

  fun run () = (reset (); runAll (); Harness.run ())
end
