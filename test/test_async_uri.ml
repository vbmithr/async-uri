(* A TLS connection is accepted only from a server whose certificate names the
   host connected to. The certificates are signed by a test CA of their
   own, valid until 2126: [localhost.pem] for localhost, [wrong.pem] for
   wrong.example. *)

open Core
open Async

let with_server ?(handler = fun _addr _conn _r _w -> Deferred.unit) ~cert f =
  Async_uri.listen_ssl
    ~crt_file:(cert ^ ".pem")
    ~key_file:(cert ^ ".key")
    ~on_handler_error:`Ignore
    Tcp.Where_to_listen.of_port_chosen_by_os
    handler
  >>= fun server ->
  let port = Tcp.Server.listening_on server in
  Monitor.protect
    (fun () -> f (Uri.make ~scheme:"https" ~host:"localhost" ~port ()))
    ~finally:(fun () -> Tcp.Server.close server)
;;

let connect ?ca_file url =
  Monitor.try_with ~extract_exn:true (fun () -> Async_uri.connect ?ca_file url)
  >>= function
  | Ok (conn : Async_uri.t) ->
    Writer.close conn.w >>= fun () -> Reader.close conn.r >>| fun () -> Ok ()
  | Error exn -> return (Error (Exn.to_string exn))
;;

let check_refused name ~mentioning = function
  | Ok () -> Alcotest.failf "%s: the connection was accepted" name
  | Error message ->
    if not (String.is_substring message ~substring:mentioning)
    then Alcotest.failf "%s: refused for another reason: %s" name message
;;

let right_name () =
  with_server ~cert:"localhost" (fun url ->
    connect ~ca_file:"ca.pem" url
    >>| function
    | Ok () -> ()
    | Error message -> Alcotest.failf "refused: %s" message)
;;

(* The case that matters: a certificate that chains to a trusted root, for
   another name. *)
let wrong_name () =
  with_server ~cert:"wrong" (fun url ->
    connect ~ca_file:"ca.pem" url
    >>| check_refused "wrong.example for localhost" ~mentioning:"not valid for localhost")
;;

let untrusted_root () =
  with_server ~cert:"localhost" (fun url ->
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
  collect () >>= collect >>| fun () -> (Gc.stat ()).live_words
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
  Async_uri.with_connection ?interrupt url (fun _ -> Deferred.unit)
;;

let connect_and_close ?interrupt url =
  Async_uri.connect ?interrupt url
  >>= fun (conn : Async_uri.t) -> Writer.close conn.w >>= fun () -> Reader.close conn.r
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

(* Over TLS: an echo server, read back through [Chunked]. *)
let echo _addr _conn r w =
  Pipe.transfer_id (Reader.pipe r) (Writer.pipe w) >>= fun () -> Writer.close w
;;

let tls_chunks_round_trip () =
  with_server ~handler:echo ~cert:"localhost" (fun url ->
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

let hello_and_close _addr _conn _r w =
  Writer.write w "hello";
  Writer.flushed w >>= fun () -> after (Time_float.Span.of_ms 100.) >>= fun () -> Writer.close w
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
  with_server ~handler:hello_and_close ~cert:"localhost" (fun url ->
    Async_uri.Chunked.with_connection ~ca_file:"ca.pem" url (fun { r; _ } ->
      chunk_read_all r
      >>| fun n -> Alcotest.(check int) "bytes before the server closed" 5 n))
;;

(* The server hangs up and the client goes on writing: the socket refuses the
   writes (EPIPE). That is the connection ending, which the reader already
   says; it must not escape to the monitor that connected, where whoever
   connected inside a request handler gets it long after that handler
   returned. *)
let hang_up _addr _conn r w = Writer.close w >>= fun () -> Reader.close r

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
  with_server ~handler:hang_up ~cert:"localhost" (fun url ->
    let escaped = ref [] in
    Monitor.try_with
      ~rest:(`Call (fun exn -> escaped := exn :: !escaped))
      (fun () -> Async_uri.connect ~ca_file:"ca.pem" url)
    >>= function
    | Error exn -> Alcotest.failf "connect: %s" (Exn.to_string exn)
    | Ok (conn : Async_uri.t) ->
      Reader.contents conn.r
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
      Reader.close conn.r)
;;

(* The same refusals from the direct engine, which does its own verification:
   the check that matters most. *)
let chunked_connect ?ca_file url =
  Monitor.try_with ~extract_exn:true (fun () -> Async_uri.Chunked.connect ?ca_file url)
  >>= function
  | Ok (conn : Async_uri.Chunked.t) ->
    Writer.close conn.w >>= fun () -> Chunks.close conn.r >>| fun () -> Ok ()
  | Error exn -> return (Error (Exn.to_string exn))
;;

let direct_right_name () =
  with_server ~cert:"localhost" (fun url ->
    Async_uri.Chunked.connect ~ca_file:"ca.pem" url
    >>= fun conn ->
    (match conn.tls with
     | None -> Alcotest.fail "no TLS info from the direct engine"
     | Some info ->
       if String.is_empty info.version || String.is_empty info.cipher
       then Alcotest.fail "empty TLS version or cipher");
    Writer.close conn.w >>= fun () -> Chunks.close conn.r)
;;

let direct_wrong_name () =
  with_server ~cert:"wrong" (fun url ->
    chunked_connect ~ca_file:"ca.pem" url
    >>| check_refused "wrong.example for localhost" ~mentioning:"not valid for localhost")
;;

let direct_untrusted_root () =
  with_server ~cert:"localhost" (fun url ->
    chunked_connect url
    >>| check_refused "no test CA" ~mentioning:"certificate verify failed")
;;

(* A certificate for [localhost] does not vouch for an address. *)
let direct_ip_host () =
  with_server ~cert:"localhost" (fun url ->
    let url = Uri.with_host url (Some "127.0.0.1") in
    chunked_connect ~ca_file:"ca.pem" url
    >>| function
    | Ok () -> Alcotest.fail "a certificate for localhost was accepted for 127.0.0.1"
    | Error _ -> ())
;;

(* Not a TLS server at all: the handshake must end, not hang. *)
let direct_not_tls () =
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
       chunked_connect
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
           ; Alcotest_async.test_case "peer hangs up" `Quick peer_hangs_up
           ] )
       ; ( "chunks"
         , [ Alcotest_async.test_case "waits for need" `Quick waits_for_need
           ; Alcotest_async.test_case "eof with unconsumed" `Quick eof_with_unconsumed
           ; Alcotest_async.test_case "grows" `Quick grows
           ; Alcotest_async.test_case "bytes read" `Quick bytes_read_counts
           ; Alcotest_async.test_case "close" `Quick close_ends_a_pending_read
           ; Alcotest_async.test_case "tls round trip" `Quick tls_chunks_round_trip
           ; Alcotest_async.test_case "server closes" `Quick server_closes
           ] )
       ; ( "direct engine"
         , [ Alcotest_async.test_case "right name" `Quick direct_right_name
           ; Alcotest_async.test_case "wrong name" `Quick direct_wrong_name
           ; Alcotest_async.test_case "untrusted root" `Quick direct_untrusted_root
           ; Alcotest_async.test_case "IP host" `Quick direct_ip_host
           ; Alcotest_async.test_case "not TLS" `Quick direct_not_tls
           ] )
       ; ( "interrupt"
         , [ Alcotest_async.test_case
               "connect leaves nothing"
               `Quick
               (leaves_nothing_on_interrupt connect_and_close)
           ; Alcotest_async.test_case
               "with_connection leaves nothing"
               `Quick
               (leaves_nothing_on_interrupt with_connection)
           ; Alcotest_async.test_case "refused" `Quick refused
           ; Alcotest_async.test_case "still interrupts" `Quick still_interrupts
           ] )
       ]);
  never_returns (Scheduler.go ())
;;
