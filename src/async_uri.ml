open Core
open Async

let src = Logs.Src.create "async.uri"

module Lo = (val Logs.src_log src : Logs.LOG)

let is_tls_url url =
  match Uri.scheme url with
  | Some "https" | Some "wss" -> true
  | _ -> false
;;

module Chunk_reader = Chunk_reader
module Ssl_fd = Ssl_fd

(* The socket ends when the peer hangs up, be it seen by the reader or by a write
   that fails (EPIPE, ECONNRESET). The caller learns that from its reader and from
   the writer it holds being closed; raising it would send it to the monitor that
   connected, which may have returned long ago, and where it reads as a failure of
   whatever ran there. What [app] still has goes nowhere. *)
let end_with_socket ~socket ~app =
  let close w = don't_wait_for (Writer.close ~force_close:Deferred.unit w) in
  Monitor.detach_and_iter_errors (Writer.monitor socket) ~f:(fun exn ->
    Lo.debug (fun m -> m "TLS socket write failed, closing: %a" Exn.pp exn);
    close socket);
  upon (Writer.close_started socket) (fun () -> close app)
;;

(* How long a connection that is closed has to send what was written before. A
   peer that does not read must not keep it for ever. *)
let send_timeout = Time_ns.Span.of_int_sec 5

let close_when_sent ~sent socket =
  Clock_ns.with_timeout
    send_timeout
    (Deferred.any_unit [ sent; Writer.close_finished socket ])
  >>| function
  | `Result () -> don't_wait_for (Writer.close socket)
  | `Timeout -> don't_wait_for (Writer.close ~force_close:Deferred.unit socket)
;;

(* The application closes the ends it holds, [app] and the reader that
   [reader_closed] is about, but there is one socket behind them, and it must
   outlive what TLS still has to send: closing the reader closes [app] too, and
   the socket goes last. [sent] says when there is nothing left. The result is
   when the socket is free to go; a peer that has not read by then gets the
   rest dropped, as [Writer.close] would wait for it once more. *)
let close_after_sending ~app ~reader_closed ~sent r w =
  don't_wait_for (reader_closed >>= fun () -> Writer.close app);
  let finished = Writer.close_started app >>= fun () -> close_when_sent ~sent w in
  don't_wait_for
    (Deferred.all_unit [ reader_closed; finished ] >>= fun () -> Reader.close r);
  finished
;;

(* TLS through OpenSSL on the socket itself ({!Ssl_fd}): the decrypted bytes
   are read straight into the {!Chunk_reader}'s buffer, with no pipe and no
   string between OpenSSL and the consumer. Sending still goes through a
   [Writer.of_pipe], whose pipe a pump drains into [SSL_write]: connections
   here send little. *)
let write_chunk ssl app_to_ssl chunk =
  Ssl_fd.write_all ssl chunk
  >>| function
  | Ok () -> ()
  | Error msg ->
    Lo.debug (fun m -> m "TLS write failed: %s" msg);
    Pipe.close_read app_to_ssl
;;

let pump_writes ssl app_to_ssl =
  Pipe.iter app_to_ssl ~f:(write_chunk ssl app_to_ssl)
  >>| fun () -> Ssl_fd.shutdown ssl
;;

let direct_established ssl r w =
  let app_to_ssl, client_w = Pipe.create () in
  Writer.of_pipe (Info.createf "ssl_w") client_w
  >>= fun (client_w, `Closed_and_flushed_downstream _) ->
  let client_r = Chunk_reader.of_ssl ssl in
  end_with_socket ~socket:w ~app:client_w;
  (* A failed TLS write closes the pipe that [client_w] writes to: more to send is
     then a broken pipe, which is the connection ending too. *)
  end_with_socket ~socket:client_w ~app:client_w;
  let sent = pump_writes ssl app_to_ssl in
  let reader_closed = Chunk_reader.close_finished client_r in
  let finished = close_after_sending ~app:client_w ~reader_closed ~sent r w in
  return (Ssl_fd.info ssl, finished, client_r, client_w)
;;

let ssl_connect_direct
      ?ca_file
      ?ktls
      ?(timeout = Time_ns.Span.of_int_sec 5)
      url
      r
      w
  =
  let hostname =
    Option.value_exn
      ~message:"TLS URL has no host to verify the certificate against"
      (Uri.host url)
  in
  let close_transport () = Deferred.all_unit [ Reader.close r; Writer.close w ] in
  match Ssl_fd.create ?ca_file ?ktls (Reader.fd r) ~hostname with
  | exception exn -> close_transport () >>= fun () -> raise exn
  | ssl ->
    Clock_ns.with_timeout timeout (Ssl_fd.handshake ssl)
    >>= (function
     | `Timeout -> close_transport () >>= fun () -> failwith "SSL handshake timeout"
     | `Result (Error msg) -> close_transport () >>= fun () -> failwith msg
     | `Result (Ok ()) -> direct_established ssl r w)
;;

let port_of_url url =
  match Uri.port url, Uri_services.tcp_port_of_uri url, Uri.scheme url with
  | Some p, _, _ -> p
  | None, Some p, _ -> p
  | None, None, Some "wss" -> 443
  | _ -> invalid_arg "no port in URL"
;;

(* [Tcp] races [interrupt] against its connect timeout. A successful connect
   aborts the timeout, which leaves that race pending for as long as [interrupt]
   is, with its handler still registered: nothing for a short-lived interrupt,
   one retained closure chain per connection for a process-lifetime one. Only
   connecting is interruptible, so [Tcp] gets a deferred that ends with it. *)
let scoped_interrupt = function
  | None -> None, Fn.id
  | Some interrupt ->
    let connected = Ivar.create () in
    ( Some (Deferred.any [ interrupt; Ivar.read connected ])
    , fun () -> Ivar.fill_if_empty connected () )
;;

module Chunked = struct
  type tls_info = Ssl_fd.info =
    { version : string
    ; cipher : string
    ; ktls_recv : bool
    }

  type t =
    { s : ([ `Active ], Socket.Address.Inet.t) Socket.t
    ; tls : tls_info option
    ; r : Chunk_reader.t
    ; w : Writer.t
    }

  let connect
        ?ca_file
        ?ktls
        ?socket
        ?buffer_age_limit
        ?interrupt
        ?reader_buffer_size
        ?writer_buffer_size
        ?timeout
        ?time_source
        url
    =
    let host = Option.value_exn ~message:"no host in URL" (Uri.host url) in
    let port = port_of_url url in
    let timeout_float =
      Option.map timeout ~f:Time_ns.Span.to_span_float_round_nearest
    in
    Unix.Inet_addr.of_string_or_getbyname host
    >>= fun inet_addr ->
    let interrupt, release = scoped_interrupt interrupt in
    Monitor.protect
      (fun () ->
         Tcp.connect
           ?socket
           ?buffer_age_limit
           ?interrupt
           ?reader_buffer_size
           ?writer_buffer_size
           ?timeout:timeout_float
           ?time_source
           (Tcp.Where_to_connect.of_inet_address (`Inet (inet_addr, port))))
      ~finally:(fun () ->
        release ();
        Deferred.unit)
    >>= fun (s, r, w) ->
    match is_tls_url url with
    | false -> return { s; tls = None; r = Chunk_reader.of_reader r; w }
    | true ->
      ssl_connect_direct ?ca_file ?ktls ?timeout url r w
      >>| fun (tls, _finished, r, w) -> { s; tls = Some tls; r; w }
  ;;

  let with_connection
        ?ca_file
        ?ktls
        ?buffer_age_limit
        ?interrupt
        ?reader_buffer_size
        ?writer_buffer_size
        ?timeout
        ?time_source
        url
        f
    =
    let host = Option.value_exn ~message:"no host in URL" (Uri.host url) in
    let port = port_of_url url in
    let timeout_float =
      Option.map timeout ~f:Time_ns.Span.to_span_float_round_nearest
    in
    let hp = Tcp.Where_to_connect.of_host_and_port (Host_and_port.create ~host ~port) in
    let interrupt, release = scoped_interrupt interrupt in
    Monitor.protect
      (fun () ->
         Tcp.with_connection
           ?buffer_age_limit
           ?interrupt
           ?reader_buffer_size
           ?writer_buffer_size
           ?timeout:timeout_float
           ?time_source
           hp
           (fun s r w ->
              release ();
              match is_tls_url url with
              | false -> f { s; tls = None; r = Chunk_reader.of_reader r; w }
              | true ->
                ssl_connect_direct ?ca_file ?ktls ?timeout url r w
                >>= fun (tls, finished, r, w) ->
                Monitor.protect
                  (fun () -> f { s; tls = Some tls; r; w })
                  ~finally:(fun () ->
                    (* [Tcp.with_connection] closes the socket next. Do not wait
                       for close to be finished, writer inner monitor could be
                       stuck etc.: [finished] has a time limit. *)
                    don't_wait_for (Writer.close w);
                    finished >>| fun () -> don't_wait_for (Chunk_reader.close r))))
      ~finally:(fun () ->
        release ();
        Deferred.unit)
  ;;
end

let connect_rpc ?implementations ?heartbeat_config ?identification addr =
  match Uri.scheme addr with
  | Some "unix" ->
    let path = Uri.path addr in
    Async_rpc.Rpc.Connection.client
      ?implementations
      ?heartbeat_config
      ?identification
      (Tcp.Where_to_connect.of_file path)
    |> Deferred.Or_error.of_exn_result
  | Some "tcp" ->
    (match Uri.host addr, Uri.port addr with
     | Some host, Some port ->
       let hp = Host_and_port.create ~host ~port in
       Async_rpc.Rpc.Connection.client
         ?implementations
         ?heartbeat_config
         ?identification
         (Tcp.Where_to_connect.of_host_and_port hp)
       |> Deferred.Or_error.of_exn_result
     | _ -> raise_s [%message "tcp: missing host or port in URL"])
  | _ -> raise_s [%message "only tcp or unix schemes are supported"]
;;
