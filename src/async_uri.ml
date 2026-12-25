open Core
open Async
open Async_ssl.Std

let src = Logs.Src.create "async.uri"

module Lo = (val Logs.src_log src : Logs.LOG)

let is_tls_url url =
  match Uri.scheme url with
  | Some "https" | Some "wss" -> true
  | _ -> false
;;

(* async_ssl gives [hostname] to SNI only, and its default [Verify_peer]
   checks that the chain reaches a trusted root, not that the certificate
   names this host: any publicly trusted certificate, for any domain,
   would do. Checked before the connection is handed back, so nothing is sent
   on one that fails. A URL with no host has nothing to check against. *)
let verify_host conn = function
  | None -> Or_error.error_string "TLS URL has no host to verify the certificate against"
  | Some host ->
    Ssl.Connection.check_peer_certificate_host conn host
    |> Or_error.tag ~tag:(sprintf "TLS certificate is not valid for %s" host)
;;

(* [wrap] turns the pipe TLS decrypts into the reader handed back, and
   [close_finished] says when that reader is closed. [Reader.of_pipe] copies
   the pipe through a Unix pipe, which costs an extra scheduler cycle and two
   syscalls per chunk; {!Chunk_reader} consumes the pipe directly. *)
module Chunk_reader = Chunk_reader
module Ssl_fd = Ssl_fd

(* What the socket gives, until its end. [Reader.pipe] then closes the fd, and [w],
   which writes to the same one, has to go first: with data still to send, it would
   report an fd closed behind its back, and take thirty seconds to close in
   [Tcp.with_connection]. Nothing can be sent any more. *)
let pipe_of_socket r w =
  let from_socket, to_ssl = Pipe.create () in
  upon (Reader.transfer r to_ssl) (fun () ->
    if not (Pipe.is_closed to_ssl)
    then don't_wait_for (Writer.close ~force_close:Deferred.unit w);
    Reader.close r >>> fun () -> Pipe.close to_ssl);
  from_socket
;;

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

(* TLS closes the pipe to the socket when it has written all that came from the
   application. *)
let all_sent ssl_to_net =
  Pipe.closed ssl_to_net >>= fun () -> Pipe.downstream_flushed ssl_to_net >>| ignore
;;

let ssl_connect
      ~wrap
      ~close_finished
      ?version
      ?options
      ?ca_file
      ?(timeout = Time_ns.Span.of_int_sec 5)
      url
      r
      w
  =
  let net_to_ssl = pipe_of_socket r w in
  let ssl_to_net = Writer.pipe w in
  let sent = all_sent ssl_to_net in
  let app_to_ssl, client_w = Pipe.create () in
  let client_r, ssl_to_app = Pipe.create () in
  let hostname = Uri.host url in
  let close_transport () =
    Pipe.close_read app_to_ssl;
    Pipe.close ssl_to_app;
    Deferred.all_unit [ Reader.close r; Writer.close w ]
  in
  Clock_ns.with_timeout
    timeout
    (Ssl.client
       ?hostname
       ?version
       ?options
       ?ca_file
       ~app_to_ssl
       ~ssl_to_app
       ~net_to_ssl
       ~ssl_to_net
       ())
  >>= function
  | `Timeout -> close_transport () >>= fun () -> failwith "SSL handshake timeout"
  | `Result (Error e) -> close_transport () >>= fun () -> Error.raise e
  | `Result (Ok conn) ->
    (match verify_host conn hostname with
     | Error e ->
       (* Not waited for: the fd is closed at once, but after a completed
           handshake [Writer.close w] does not become determined, as the
           writer still waits on the pipe TLS had attached to it. *)
       Ssl.Connection.close conn;
       don't_wait_for (close_transport ());
       Error.raise e
     | Ok () ->
       wrap client_r
       >>= fun client_r ->
       Writer.of_pipe (Info.createf "ssl_w") client_w
       >>= fun (client_w, `Closed_and_flushed_downstream _) ->
       end_with_socket ~socket:w ~app:client_w;
       let reader_closed = close_finished client_r in
       let finished = close_after_sending ~app:client_w ~reader_closed ~sent r w in
       (Deferred.all_unit [ reader_closed; finished ]
        >>> fun () ->
        Lo.debug (fun m -> m "Closing SSL connection");
        Ssl.Connection.close conn);
       return (conn, finished, client_r, client_w))
;;

let ssl_connect_reader =
  ssl_connect
    ~wrap:(Reader.of_pipe (Info.createf "ssl_r"))
    ~close_finished:Reader.close_finished
;;

let ssl_connect_chunks =
  ssl_connect
    ~wrap:(fun pipe -> return (Chunk_reader.of_string_pipe pipe))
    ~close_finished:Chunk_reader.close_finished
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
  let sent = pump_writes ssl app_to_ssl in
  let reader_closed = Chunk_reader.close_finished client_r in
  let finished = close_after_sending ~app:client_w ~reader_closed ~sent r w in
  return (Some (Ssl_fd.info ssl), finished, client_r, client_w)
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

module T = struct
  module Address = Uri_sexp

  type t =
    { s : ([ `Active ], Socket.Address.Inet.t) Socket.t
    ; ssl : Ssl.Connection.t option
    ; r : Reader.t
    ; w : Writer.t
    }

  let create ?ssl s r w = { s; ssl; r; w }
  let close { r; w; _ } = Writer.close w >>= fun () -> Reader.close r
  let close_finished { r; _ } = Reader.close_finished r
  let is_closed { r; _ } = Reader.is_closed r
end

include T
module Persistent = Persistent_connection_kernel.Make (T)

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

let connect_gen
      ~(create : ?tls:'tls -> _ -> _ -> _ -> _)
      ~of_reader
      ~tls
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
  let timeout_float = Option.map timeout ~f:Time_ns.Span.to_span_float_round_nearest in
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
  | false -> return (create s (of_reader r) w)
  | true ->
    tls timeout url r w >>= fun (tls, _finished, r, w) -> return (create ~tls s r w)
;;

let with_connection_gen
      ~(create : ?tls:'tls -> _ -> _ -> _ -> _)
      ~of_reader
      ~close_reader
      ~tls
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
  let timeout_float = Option.map timeout ~f:Time_ns.Span.to_span_float_round_nearest in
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
            | false -> f (create s (of_reader r) w)
            | true ->
              tls timeout url r w
              >>= fun (tls, finished, r, w) ->
              Monitor.protect
                (fun () -> f (create ~tls s r w))
                ~finally:(fun () ->
                  (* [Tcp.with_connection] closes the socket next. Do not wait
                     for close to be finished, writer inner monitor could be
                     stuck etc.: [finished] has a time limit. *)
                  don't_wait_for (Writer.close w);
                  finished >>| fun () -> don't_wait_for (close_reader r))))
    ~finally:(fun () ->
      release ();
      Deferred.unit)
;;

let reader_create ?tls s r w : t = create ?ssl:tls s r w

let reader_tls ?version ?options ?ca_file timeout url r w =
  ssl_connect_reader ?version ?options ?ca_file ?timeout url r w
;;

let connect
      ?version
      ?options
      ?ca_file
      ?socket
      ?buffer_age_limit
      ?interrupt
      ?reader_buffer_size
      ?writer_buffer_size
      ?timeout
      ?time_source
      url
  =
  connect_gen
    ~create:reader_create
    ~of_reader:Fn.id
    ~tls:(reader_tls ?version ?options ?ca_file)
    ?socket
    ?buffer_age_limit
    ?interrupt
    ?reader_buffer_size
    ?writer_buffer_size
    ?timeout
    ?time_source
    url
;;

let with_connection
      ?version
      ?options
      ?ca_file
      ?buffer_age_limit
      ?interrupt
      ?reader_buffer_size
      ?writer_buffer_size
      ?timeout
      ?time_source
      url
      f
  =
  with_connection_gen
    ~create:reader_create
    ~of_reader:Fn.id
    ~close_reader:Reader.close
    ~tls:(reader_tls ?version ?options ?ca_file)
    ?buffer_age_limit
    ?interrupt
    ?reader_buffer_size
    ?writer_buffer_size
    ?timeout
    ?time_source
    url
    f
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

  let create ?tls s r w =
    let tls = Option.join tls in
    { s; tls; r; w }
  ;;

  let tls ?(engine = `Direct) ?ca_file ?ktls timeout url r w =
    match engine with
    | `Direct -> ssl_connect_direct ?ca_file ?ktls ?timeout url r w
    | `Async_ssl ->
      ssl_connect_chunks ?ca_file ?timeout url r w
      >>| fun (_conn, finished, r, w) -> None, finished, r, w
  ;;

  let connect
        ?engine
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
    connect_gen
      ~create
      ~of_reader:Chunk_reader.of_reader
      ~tls:(tls ?engine ?ca_file ?ktls)
      ?socket
      ?buffer_age_limit
      ?interrupt
      ?reader_buffer_size
      ?writer_buffer_size
      ?timeout
      ?time_source
      url
  ;;

  let with_connection
        ?engine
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
    with_connection_gen
      ~create
      ~of_reader:Chunk_reader.of_reader
      ~close_reader:Chunk_reader.close
      ~tls:(tls ?engine ?ca_file ?ktls)
      ?buffer_age_limit
      ?interrupt
      ?reader_buffer_size
      ?writer_buffer_size
      ?timeout
      ?time_source
      url
      f
  ;;
end

let listen_ssl
      ?version
      ?options
      ?name
      ?allowed_ciphers
      ?ca_file
      ?ca_path
      ?verify_modes
      ~crt_file
      ~key_file
      ?buffer_age_limit
      ?max_connections
      ?max_accepts_per_batch
      ?backlog
      ?socket
      ~on_handler_error
      listen_on
      f
  =
  Tcp.Server.create
    ?buffer_age_limit
    ?max_connections
    ?max_accepts_per_batch
    ?backlog
    ?socket
    ~on_handler_error
    listen_on
    (fun s socket_r socket_w ->
       let ssl_to_net = Writer.pipe socket_w in
       let net_to_ssl = pipe_of_socket socket_r socket_w in
       let app_to_ssl, client_write = Pipe.create () in
       let client_read, ssl_to_app = Pipe.create () in
       Reader.of_pipe (Info.of_string "read_pipe") client_read
       >>= fun r ->
       Writer.of_pipe (Info.of_string "writer_pipe") client_write
       >>= fun (w, _) ->
       Monitor.protect
         (fun () ->
            Ssl.server
              ?version
              ?options
              ?name
              ?allowed_ciphers
              ?ca_file
              ?ca_path
              ~crt_file
              ~key_file
              ?verify_modes
              ~ssl_to_net
              ~net_to_ssl
              ~app_to_ssl
              ~ssl_to_app
              ()
            |> Deferred.Or_error.ok_exn
            >>= fun c ->
            Monitor.protect
              (fun () -> f s c r w)
              ~finally:(fun () ->
                don't_wait_for (Writer.close w);
                close_when_sent ~sent:(all_sent ssl_to_net) socket_w))
         ~finally:(fun () ->
           Pipe.close ssl_to_net;
           Pipe.close_read net_to_ssl;
           Pipe.close_read app_to_ssl;
           Pipe.close_read client_read;
           Reader.close r >>= fun () -> Writer.close w))
;;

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
