(* A TLS connection is accepted only from a server whose certificate names the
   host connected to. The certificates are signed by a test CA of their
   own, valid until 2126: [localhost.pem] for localhost, [wrong.pem] for
   wrong.example. *)

open Core
open Async

(* [f] runs with the URL of a TLS server, [openssl s_server], which serves one
   connection: [from_client] gives what it receives, and ends with the
   connection, and what is written to [to_client] is sent. *)
type server =
  { url : Uri.t
  ; from_client : Reader.t
  ; to_client : Writer.t
  ; hang_up : unit -> unit
  }

let free_port () =
  Tcp.Server.create
    ~on_handler_error:`Ignore
    Tcp.Where_to_listen.of_port_chosen_by_os
    (fun _ _ _ -> Deferred.unit)
  >>= fun server ->
  let port = Tcp.Server.listening_on server in
  Tcp.Server.close server >>| fun () -> port
;;

(* It says nothing once it listens: that takes a connection, its first of two. *)
let rec wait_until_listening port ~tries =
  Monitor.try_with (fun () ->
    Tcp.with_connection
      (Tcp.Where_to_connect.of_host_and_port (Host_and_port.create ~host:"localhost" ~port))
      (fun _ _ _ -> Deferred.unit))
  >>= function
  | Ok () -> Deferred.unit
  | Error _ when tries > 0 ->
    after (Time_float.Span.of_ms 10.)
    >>= fun () -> wait_until_listening port ~tries:(tries - 1)
  | Error _ -> Alcotest.fail "openssl s_server did not start"
;;

let with_server ~cert f =
  free_port ()
  >>= fun port ->
  let args =
    [ "s_server"
    ; "-quiet"
      (* A client that closes without having read the session tickets resets the
         connection, and the server may then lose what it had not read yet. *)
    ; "-num_tickets"
    ; "0"
    ; "-naccept"
    ; "2"
    ; "-accept"
    ; Int.to_string port
    ; "-cert"
    ; cert ^ ".pem"
    ; "-key"
    ; cert ^ ".key"
    ]
  in
  Process.create_exn ~prog:"openssl" ~args ()
  >>= fun server ->
  let hang_up () = Process.send_signal server Signal.kill in
  Monitor.protect
    (fun () ->
       wait_until_listening port ~tries:300
       >>= fun () ->
       f
         { url = Uri.make ~scheme:"https" ~host:"localhost" ~port ()
         ; from_client = Process.stdout server
         ; to_client = Process.stdin server
         ; hang_up
         })
    ~finally:(fun () ->
      hang_up ();
      Process.wait server >>| ignore)
;;

let connect ?ca_file url =
  Monitor.try_with ~extract_exn:true (fun () -> Async_uri.Chunked.connect ?ca_file url)
  >>= function
  | Ok (conn : Async_uri.Chunked.t) ->
    Writer.close conn.w >>= fun () -> Async_uri.Chunk_reader.close conn.r >>| fun () -> Ok ()
  | Error exn -> return (Error (Exn.to_string exn))
;;

let check_refused name ~mentioning = function
  | Ok () -> Alcotest.failf "%s: the connection was accepted" name
  | Error message ->
    if not (String.is_substring message ~substring:mentioning)
    then Alcotest.failf "%s: refused for another reason: %s" name message
;;

let right_name () =
  with_server ~cert:"localhost" (fun { url; _ } ->
    Async_uri.Chunked.connect ~ca_file:"ca.pem" url
    >>= fun conn ->
    (match conn.tls with
     | None -> Alcotest.fail "no TLS info"
     | Some info ->
       if String.is_empty info.version || String.is_empty info.cipher
       then Alcotest.fail "empty TLS version or cipher");
    Writer.close conn.w >>= fun () -> Async_uri.Chunk_reader.close conn.r)
;;

(* The case that matters: a certificate that chains to a trusted root, for
   another name. *)
let wrong_name () =
  with_server ~cert:"wrong" (fun { url; _ } ->
    connect ~ca_file:"ca.pem" url
    >>| check_refused "wrong.example for localhost" ~mentioning:"not valid for localhost")
;;

let untrusted_root () =
  with_server ~cert:"localhost" (fun { url; _ } ->
    connect url >>| check_refused "no test CA" ~mentioning:"certificate verify failed")
;;

let no_host () =
  connect (Uri.of_string "https:///path")
  >>| function
  | Ok () -> Alcotest.fail "a TLS URL with no host was accepted"
  | Error _ -> ()
;;

(* A process-lifetime [interrupt] outlives every connection made with it, so a
   connection must leave nothing behind on it. *)
let live_words () =
  let collect () = Scheduler.yield () >>| fun () -> Gc.full_major () in
  (* The other end of the last connections, in this process too, is still closing. *)
  after (Time_float.Span.of_sec 1.)
  >>= collect
  >>= collect
  >>| fun () -> (Gc.stat ()).live_words
;;

let words_per_connection f =
  let connections = 300 in
  let run n =
    Deferred.List.iter ~how:`Sequential (List.init n ~f:Fn.id) ~f:(fun _ -> f ())
  in
  run 100
  >>= fun () ->
  live_words ()
  >>= fun before ->
  run connections
  >>= fun () -> live_words () >>| fun after -> (after - before) / connections
;;

let with_plain_server f =
  Tcp.Server.create
    ~on_handler_error:`Ignore
    Tcp.Where_to_listen.of_port_chosen_by_os
    (fun _addr _r _w -> Deferred.unit)
  >>= fun server ->
  let port = Tcp.Server.listening_on server in
  Monitor.protect
    (fun () -> f (Uri.make ~scheme:"tcp" ~host:"127.0.0.1" ~port ()))
    ~finally:(fun () -> Tcp.Server.close server)
;;

let leaves_nothing_on_interrupt
      (make : ?interrupt:unit Deferred.t -> Uri.t -> unit Deferred.t)
      ()
  =
  with_plain_server (fun url ->
    let stop = Ivar.create () in
    (* Without an interrupt: only so that lazily built state, on both sides
         of the connection as they share this process, is not counted below. *)
    words_per_connection (fun () -> make url)
    >>= fun (_ : int) ->
    words_per_connection (fun () -> make ~interrupt:(Ivar.read stop) url)
    >>| fun words ->
    (* Also what keeps [stop] alive until here: collected along with
         whatever was left on it, it would hide exactly what is measured. *)
    assert (Ivar.is_empty stop);
    if words > 8 then Alcotest.failf "%d words per connection left on the interrupt" words)
;;

let with_connection ?interrupt url =
  Async_uri.Chunked.with_connection ?interrupt url (fun _ -> Deferred.unit)
;;

let connect_and_close ?interrupt url =
  Async_uri.Chunked.connect ?interrupt url
  >>= fun (conn : Async_uri.Chunked.t) ->
  Writer.close conn.w >>= fun () -> Async_uri.Chunk_reader.close conn.r
;;

let raises what f =
  Monitor.try_with ~extract_exn:true f
  >>| function
  | Ok () -> Alcotest.failf "%s succeeded" what
  | Error _ -> ()
;;

(* Failing to connect has to end the scope too. *)
let refused () =
  with_plain_server return
  >>= fun url ->
  let stop = Ivar.create () in
  raises "connecting to a closed port" (fun () ->
    connect_and_close ~interrupt:(Ivar.read stop) url)
;;

let still_interrupts () =
  let unroutable = Uri.make ~scheme:"tcp" ~host:"10.255.255.1" ~port:9 () in
  let stop = Ivar.create () in
  let attempt =
    raises "an interrupted connect" (fun () ->
      connect_and_close ~interrupt:(Ivar.read stop) unroutable)
  in
  Ivar.fill_exn stop ();
  Clock_ns.with_timeout (Time_ns.Span.of_int_sec 2) attempt
  >>| function
  | `Result () -> ()
  | `Timeout -> Alcotest.fail "the interrupt did not stop the connect"
;;

(* {1 Chunk_reader} *)

module Chunks = Async_uri.Chunk_reader

let pipe_reader ?size strings =
  let r, w = Pipe.create () in
  List.iter strings ~f:(Pipe.write_without_pushback w);
  Pipe.close w;
  Chunks.of_string_pipe ?size r
;;

(* A consumer that asks for [need] bytes before it is called again sees whole
   runs, whatever the fragmentation. *)
let trickle strings =
  let r, w = Pipe.create () in
  let write s = Pipe.write w s >>= fun () -> after (Time_float.Span.of_ms 5.) in
  don't_wait_for (Deferred.List.iter ~how:`Sequential strings ~f:write >>| fun () -> Pipe.close w);
  Chunks.of_string_pipe r
;;

let waits_for_need () =
  let seen = ref [] in
  let handle_chunk buf ~pos ~len =
    seen := Bigstring.To_string.sub buf ~pos ~len :: !seen;
    match len < 4 with
    | true -> return (`Consumed (0, `Need 4))
    | false -> return (`Stop_consumed ((), 4))
  in
  Chunks.read_one_chunk_at_a_time
    (trickle [ "a"; "bc"; "def"; "g" ])
    ~handle_chunk
  >>| function
  | `Stopped () ->
    Alcotest.(check (list string)) "runs seen" [ "abcdef"; "a" ] !seen
  | _ -> Alcotest.fail "not stopped"
;;

let eof_with_unconsumed () =
  let handle_chunk _ ~pos:_ ~len:_ = return (`Consumed (1, `Need_unknown)) in
  Chunks.read_one_chunk_at_a_time (pipe_reader [ "ab"; "c" ]) ~handle_chunk
  >>| function
  | `Eof_with_unconsumed_data rest -> Alcotest.(check string) "tail" "bc" rest
  | `Eof -> Alcotest.fail "no tail"
  | `Stopped _ -> Alcotest.fail "stopped"
;;

(* The buffer grows past its initial size and a tail survives the move. *)
let grows () =
  let big = String.make 200_000 'x' in
  let total = ref 0 in
  let handle_chunk _ ~pos:_ ~len =
    total := !total + len;
    return `Continue
  in
  Chunks.read_one_chunk_at_a_time (pipe_reader ~size:16 [ "head"; big; "tail" ]) ~handle_chunk
  >>| function
  | `Eof ->
    Alcotest.(check int) "all bytes" (String.length big + 8) !total
  | _ -> Alcotest.fail "expected Eof"
;;

let bytes_read_counts () =
  let r = pipe_reader [ "abc"; "de" ] in
  Chunks.read_one_chunk_at_a_time r ~handle_chunk:(fun _ ~pos:_ ~len:_ -> return `Continue)
  >>| fun _ ->
  Alcotest.(check int) "bytes" 5 (Int63.to_int_exn (Chunks.bytes_read r))
;;

let close_ends_a_pending_read () =
  let pipe_r, _pipe_w = Pipe.create () in
  let r = Chunks.of_string_pipe pipe_r in
  let read =
    Chunks.read_one_chunk_at_a_time r ~handle_chunk:(fun _ ~pos:_ ~len:_ ->
      return `Continue)
  in
  Chunks.close r
  >>= fun () ->
  read
  >>| function
  | `Eof -> Alcotest.(check bool) "closed" true (Chunks.is_closed r)
  | _ -> Alcotest.fail "expected Eof"
;;

(* Over TLS: an echo server. *)
let tls_chunks_round_trip () =
  with_server ~cert:"localhost" (fun { url; from_client; to_client; _ } ->
    don't_wait_for (Reader.transfer from_client (Writer.pipe to_client));
    Async_uri.Chunked.with_connection ~ca_file:"ca.pem" url (fun { r; w; _ } ->
      let message = String.init 100_000 ~f:(fun i -> Char.of_int_exn (97 + (i mod 26))) in
      Writer.write w message;
      let got = Buffer.create 100_000 in
      let handle_chunk buf ~pos ~len =
        Buffer.add_string got (Bigstring.To_string.sub buf ~pos ~len);
        match Buffer.length got >= String.length message with
        | true -> return (`Stop_consumed ((), len))
        | false -> return `Continue
      in
      Chunks.read_one_chunk_at_a_time r ~handle_chunk
      >>| function
      | `Stopped () -> Alcotest.(check string) "echo" message (Buffer.contents got)
      | _ -> Alcotest.fail "connection ended early"))
;;

(* A server that sends and hangs up: the data first, then end of file. *)
let chunk_read_all r =
  let n = ref 0 in
  Chunks.read_one_chunk_at_a_time r ~handle_chunk:(fun _ ~pos:_ ~len ->
    n := !n + len;
    return `Continue)
  >>| fun _ -> !n
;;

let server_closes () =
  with_server ~cert:"localhost" (fun { url; to_client; hang_up; _ } ->
    Async_uri.Chunked.with_connection ~ca_file:"ca.pem" url (fun { r; _ } ->
      Writer.write to_client "hello";
      don't_wait_for (after (Time_float.Span.of_ms 200.) >>| hang_up);
      chunk_read_all r
      >>| fun n -> Alcotest.(check int) "bytes before the server closed" 5 n))
;;

(* The server hangs up and the client goes on writing: the socket refuses the
   writes (EPIPE). That is the connection ending, which the reader already
   says; it must not escape to the monitor that connected, where whoever
   connected inside a request handler gets it long after that handler
   returned. *)
let write_while_open (w : Writer.t) =
  let block = String.make 16_384 'x' in
  Deferred.repeat_until_finished 0 (fun n ->
    if n >= 50 || Writer.is_closed w
    then return (`Finished ())
    else (
      Writer.write w block;
      after (Time_float.Span.of_ms 10.) >>| fun () -> `Repeat (n + 1)))
;;

let peer_hangs_up () =
  with_server ~cert:"localhost" (fun { url; hang_up; _ } ->
    let escaped = ref [] in
    Monitor.try_with
      ~rest:(`Call (fun exn -> escaped := exn :: !escaped))
      (fun () -> Async_uri.Chunked.connect ~ca_file:"ca.pem" url)
    >>= function
    | Error exn -> Alcotest.failf "connect: %s" (Exn.to_string exn)
    | Ok (conn : Async_uri.Chunked.t) ->
      hang_up ();
      chunk_read_all conn.r
      >>= fun _ ->
      write_while_open conn.w
      >>= fun () ->
      after (Time_float.Span.of_ms 200.)
      >>= fun () ->
      (match !escaped with
       | [] -> ()
       | exn :: _ ->
         Alcotest.failf
           "%d error(s) escaped, the first: %s"
           (List.length !escaped)
           (Exn.to_string exn));
      Alcotest.(check bool) "the writer is closed" true (Writer.is_closed conn.w);
      Chunks.close conn.r)
;;

(* What is written before a connection is closed reaches the peer, whichever end
   of it is closed, or both: the socket used to be closed as soon as TLS had been
   given the bytes. *)
let connections = 20

let everything_arrives ~size send_and_close () =
  let data = String.make size 'x' in
  let bytes_received (_ : int) =
    with_server ~cert:"localhost" (fun { url; from_client; _ } ->
      let received = Reader.contents from_client in
      send_and_close url data
      >>= fun () ->
      Clock_ns.with_timeout (Time_ns.Span.of_int_sec 5) received
      >>| function
      | `Result s -> String.length s
      | `Timeout -> Alcotest.fail "the connection was not closed")
  in
  Deferred.List.init ~how:`Sequential connections ~f:bytes_received
  >>| fun counts ->
  let expected = List.init connections ~f:(fun _ -> size) in
  Alcotest.(check (list int)) "bytes on each connection" expected counts
;;

let send_and_close ~close_reader url data =
  Async_uri.Chunked.connect ~ca_file:"ca.pem" url
  >>= fun { r; w; _ } ->
  Writer.write w data;
  if close_reader then don't_wait_for (Chunks.close r);
  Writer.close w
;;

(* The reader closed first, and the writer only after that. *)
let send_and_close_reader_first url data =
  Async_uri.Chunked.connect ~ca_file:"ca.pem" url
  >>= fun { r; w; _ } ->
  Writer.write w data;
  Chunks.close r >>= fun () -> Writer.close w
;;

(* The reader only: over TLS as over TCP, there is one socket for both. *)
let send_and_close_reader_only url data =
  Async_uri.Chunked.connect ~ca_file:"ca.pem" url
  >>= fun { r; w; _ } ->
  Writer.write w data;
  Chunks.close r >>= fun () -> Writer.close_finished w
;;

let send_close_reader_and_return url data =
  Async_uri.Chunked.with_connection ~ca_file:"ca.pem" url (fun { r; w; _ } ->
    Writer.write w data;
    Chunks.close r)
;;

let send_and_return url data =
  Async_uri.Chunked.with_connection ~ca_file:"ca.pem" url (fun { w; _ } ->
    Writer.write w data;
    Deferred.unit)
;;

let seconds_since start = Time_ns.Span.to_sec (Time_ns.diff (Time_ns.now ()) start)

(* A peer that reads nothing holds the caller five seconds, not for ever. *)
let peer_reads_nothing () =
  with_server ~cert:"localhost" (fun { url; _ } ->
    let start = Time_ns.now () in
    Async_uri.Chunked.with_connection ~ca_file:"ca.pem" url (fun { w; _ } ->
      Writer.write w (String.make 30_000_000 'x');
      Deferred.unit)
    >>| fun () ->
    let took = seconds_since start in
    if Float.( > ) took 7. then Alcotest.failf "with_connection took %.1f s" took)
;;

(* As over plain TCP, that is an end of stream or a failed write, whichever comes
   first. *)
let server_hangs_up () =
  with_server ~cert:"localhost" (fun { url; from_client; hang_up; _ } ->
    let hang_up_after_reading =
      Reader.read_char from_client
      >>= fun (_ : char Reader.Read_result.t) ->
      after (Time_float.Span.of_ms 200.) >>| hang_up
    in
    don't_wait_for hang_up_after_reading;
    let start = Time_ns.now () in
    Monitor.try_with (fun () ->
      Async_uri.Chunked.with_connection ~ca_file:"ca.pem" url (fun { r; w; _ } ->
        Writer.write w (String.make 30_000_000 'x');
        chunk_read_all r))
    >>| fun (_ : (int, exn) Result.t) ->
    let took = seconds_since start in
    if Float.( > ) took 2. then Alcotest.failf "with_connection took %.1f s" took)
;;

(* A TLS server that says goodbye (close_notify): [openssl s_server]
   answers an HTTP request with a page, and does so. *)
let with_openssl_server f =
  let args =
    [ "s_server"
    ; "-www"
    ; "-accept"
    ; "0"
    ; "-cert"
    ; "localhost.pem"
    ; "-key"
    ; "localhost.key"
    ]
  in
  Process.create_exn ~prog:"openssl" ~args ()
  >>= fun server ->
  let rec port () =
    Reader.read_line (Process.stdout server)
    >>= function
    | `Eof -> Alcotest.fail "openssl s_server did not start"
    | `Ok line ->
      (match String.chop_prefix line ~prefix:"ACCEPT" with
       | None -> port ()
       | Some address ->
         return (Int.of_string (List.last_exn (String.split address ~on:':'))))
  in
  Monitor.protect
    (fun () -> port () >>= f)
    ~finally:(fun () ->
      Process.send_signal server Signal.kill;
      Process.wait server >>| ignore)
;;

(* Between the two, someone who, from [hold] on, keeps what the server sends for
   half a second, passes it on in one piece, [altered], and leaves the connection
   open. *)
let with_holding_proxy ?(altered = Fn.id) ~hold ~port f =
  let handler _addr r w =
    Tcp.with_connection
      (Tcp.Where_to_connect.of_host_and_port
         (Host_and_port.create ~host:"localhost" ~port))
      (fun _ server_r server_w ->
         don't_wait_for (Reader.transfer r (Writer.pipe server_w));
         let held = Buffer.create 1000 in
         let take data =
           if Ivar.is_full hold then Buffer.add_string held data else Writer.write w data
         in
         don't_wait_for (Pipe.iter_without_pushback (Reader.pipe server_r) ~f:take);
         Ivar.read hold
         >>= fun () ->
         Clock_ns.after (Time_ns.Span.of_ms 500.)
         >>= fun () ->
         Writer.write w (altered (Buffer.contents held));
         Deferred.never ())
  in
  Tcp.Server.create
    ~on_handler_error:`Ignore
    Tcp.Where_to_listen.of_port_chosen_by_os
    handler
  >>= fun proxy -> f (Tcp.Server.listening_on proxy)
;;

(* The end of the stream arrives with the last of the data, and the peer leaves
   the socket open: nothing else will come to wake the reader up. *)
let end_with_the_data ?altered () =
  with_openssl_server (fun port ->
    let hold = Ivar.create () in
    with_holding_proxy ?altered ~hold ~port (fun port ->
      let url = Uri.make ~scheme:"https" ~host:"localhost" ~port () in
      Async_uri.Chunked.connect ~ca_file:"ca.pem" url
      >>= fun { r; w; _ } ->
      Ivar.fill_exn hold ();
      Writer.write w "GET / HTTP/1.0\r\n\r\n";
      Clock_ns.with_timeout (Time_ns.Span.of_int_sec 3) (chunk_read_all r)
      >>| function
      | `Result n -> Alcotest.(check bool) "the page, then the end" true (n > 0)
      | `Timeout -> Alcotest.fail "the reader was not told of the end"))
;;

(* The last record is the close_notify: with its last byte changed, it is an
   error. *)
let last_byte_changed data =
  let last = String.length data - 1 in
  String.mapi data ~f:(fun i c ->
    if i = last then Char.of_int_exn (Char.to_int c lxor 1) else c)
;;

(* A certificate for [localhost] does not vouch for an address. *)
let ip_host () =
  with_server ~cert:"localhost" (fun { url; _ } ->
    let url = Uri.with_host url (Some "127.0.0.1") in
    connect ~ca_file:"ca.pem" url
    >>| function
    | Ok () -> Alcotest.fail "a certificate for localhost was accepted for 127.0.0.1"
    | Error _ -> ())
;;

(* Not a TLS server at all: the handshake must end, not hang. *)
let not_tls () =
  Tcp.Server.create
    ~on_handler_error:`Ignore
    Tcp.Where_to_listen.of_port_chosen_by_os
    (fun _ r w ->
       Writer.write w "HTTP/1.1 400 Bad Request\r\n\r\n";
       Writer.close w >>= fun () -> Reader.close r)
  >>= fun server ->
  let port = Tcp.Server.listening_on server in
  Monitor.protect
    (fun () ->
       connect
         ~ca_file:"ca.pem"
         (Uri.make ~scheme:"https" ~host:"localhost" ~port ())
       >>| function
       | Ok () -> Alcotest.fail "a plain-text server was accepted as TLS"
       | Error _ -> ())
    ~finally:(fun () -> Tcp.Server.close server)
;;

let () =
  don't_wait_for
    (Alcotest_async.run
       "async-uri"
       [ ( "tls host"
         , [ Alcotest_async.test_case "right name" `Quick right_name
           ; Alcotest_async.test_case "wrong name" `Quick wrong_name
           ; Alcotest_async.test_case "untrusted root" `Quick untrusted_root
           ; Alcotest_async.test_case "no host" `Quick no_host
           ; Alcotest_async.test_case "IP host" `Quick ip_host
           ; Alcotest_async.test_case "not TLS" `Quick not_tls
           ; Alcotest_async.test_case "peer hangs up" `Quick peer_hangs_up
           ] )
       ; ( "closing"
         , List.concat_map
             [ "a few bytes", 10; "much", 1_000_000 ]
             ~f:(fun (what, size) ->
               let case name f =
                 Alcotest_async.test_case
                   (sprintf "%s, %s" name what)
                   ~timeout:(sec 30.)
                   `Quick
                   (everything_arrives ~size f)
               in
               [ case "the writer" (send_and_close ~close_reader:false)
               ; case "both ends" (send_and_close ~close_reader:true)
               ; case "the reader first" send_and_close_reader_first
               ; case "the reader only" send_and_close_reader_only
               ; case "with_connection closing the reader" send_close_reader_and_return
               ; case "with_connection" send_and_return
               ])
           @ [ Alcotest_async.test_case
                 "a peer that reads nothing"
                 ~timeout:(sec 20.)
                 `Quick
                 peer_reads_nothing
             ; Alcotest_async.test_case
                 "a server that hangs up"
                 ~timeout:(sec 40.)
                 `Quick
                 server_hangs_up
             ] )
       ; ( "chunks"
         , [ Alcotest_async.test_case "waits for need" `Quick waits_for_need
           ; Alcotest_async.test_case "eof with unconsumed" `Quick eof_with_unconsumed
           ; Alcotest_async.test_case "grows" `Quick grows
           ; Alcotest_async.test_case "bytes read" `Quick bytes_read_counts
           ; Alcotest_async.test_case "close" `Quick close_ends_a_pending_read
           ; Alcotest_async.test_case "tls round trip" `Quick tls_chunks_round_trip
           ; Alcotest_async.test_case "server closes" `Quick server_closes
           ; Alcotest_async.test_case
               "the end with the last data"
               ~timeout:(sec 10.)
               `Quick
               (fun () -> end_with_the_data ())
           ; Alcotest_async.test_case
               "an error with the last data"
               ~timeout:(sec 10.)
               `Quick
               (fun () -> end_with_the_data ~altered:last_byte_changed ())
           ] )
       ; ( "interrupt"
         , [ Alcotest_async.test_case
               "connect leaves nothing"
               ~timeout:(sec 20.)
               `Quick
               (leaves_nothing_on_interrupt connect_and_close)
           ; Alcotest_async.test_case
               "with_connection leaves nothing"
               ~timeout:(sec 20.)
               `Quick
               (leaves_nothing_on_interrupt with_connection)
           ; Alcotest_async.test_case "refused" `Quick refused
           ; Alcotest_async.test_case "still interrupts" `Quick still_interrupts
           ] )
       ]);
  never_returns (Scheduler.go ())
;;
