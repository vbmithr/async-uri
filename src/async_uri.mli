open Core
open Async
module Chunk_reader = Chunk_reader
module Ssl_fd = Ssl_fd

val is_tls_url : Uri.t -> bool

(** Connections to the host and port of a URL, over TLS for [https] and [wss],
    whose reader is a {!Chunk_reader.t}.

    Over TLS, OpenSSL runs on the socket itself, and the decrypted bytes are read
    straight into the reader's buffer; sending goes through a [Writer.of_pipe].

    The server's certificate must chain to a trusted root ([ca_file] when given,
    the system store otherwise) and be valid for the URL's host. A URL with no
    host is refused. A certificate's IP addresses are not matched, so a TLS URL
    whose host is an IP fails. TLS 1.2 and later are accepted; [ktls] asks OpenSSL
    for kernel TLS, where the build and the kernel allow it ([tls.ktls_recv] says
    whether it took).

    There is one socket behind [r] and [w]. Over TLS, closing either closes it,
    after sending what was written to [w], for five seconds at most;
    [Writer.close w] is determined before that, once TLS has the data. As with
    any TCP socket, what the peer sends after that resets the connection, and it
    may then lose the last data: TLS 1.3 servers send something right after the
    handshake, so read before closing. *)
module Chunked : sig
  type tls_info = Ssl_fd.info =
    { version : string
    ; cipher : string
    ; ktls_recv : bool
    }

  type t =
    { s : ([ `Active ], Socket.Address.Inet.t) Socket.t
    ; tls : tls_info option (** [None] for plain TCP. *)
    ; r : Chunk_reader.t
    ; w : Writer.t
    }

  val connect
    :  ?ca_file:string
    -> ?ktls:bool
    -> ?socket:([ `Unconnected ], Socket.Address.Inet.t) Socket.t
    -> ?buffer_age_limit:[ `At_most of Time_float.Span.t | `Unlimited ]
    -> ?interrupt:unit Deferred.t
    -> ?reader_buffer_size:int
    -> ?writer_buffer_size:int
    -> ?timeout:Time_ns.Span.t
    -> ?time_source:Time_source.t
    -> Uri.t
    -> t Deferred.t

  (** As {!connect}. When the function returns, what it wrote is sent, for five
      seconds at most, and the connection closed. *)
  val with_connection
    :  ?ca_file:string
    -> ?ktls:bool
    -> ?buffer_age_limit:[ `At_most of Time_float.Span.t | `Unlimited ]
    -> ?interrupt:unit Deferred.t
    -> ?reader_buffer_size:int
    -> ?writer_buffer_size:int
    -> ?timeout:Time_ns.Span.t
    -> ?time_source:Time_source.t
    -> Uri.t
    -> (t -> 'a Deferred.t)
    -> 'a Deferred.t
end

val connect_rpc
  :  ?implementations:Rpc.Connection.Client_implementations.t
  -> ?heartbeat_config:Rpc.Connection.Heartbeat_config.t
  -> ?identification:Bigstring.t
  -> Uri.t
  -> Rpc.Connection.t Deferred.Or_error.t
