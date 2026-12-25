open Core
open Async
open Async_ssl.Std

type t =
  { s : ([ `Active ], Socket.Address.Inet.t) Socket.t
  ; ssl : Ssl.Connection.t option
  ; r : Reader.t
  ; w : Writer.t
  }

module Chunk_reader = Chunk_reader

val is_tls_url : Uri.t -> bool

(** For a TLS URL, the server's certificate must chain to a trusted root
    ([ca_file] when given, the system store otherwise) and be valid for the
    URL's host. A URL with no host is refused. A certificate's IP addresses are
    not matched, so a TLS URL whose host is an IP fails.

    There is one socket behind [r] and [w]. Over TLS, closing either closes it,
    after sending what was written to [w], for five seconds at most;
    [Writer.close w] is determined before that, once TLS has the data. As with
    any TCP socket, what the peer sends after that resets the connection, and it
    may then lose the last data: TLS 1.3 servers send something right after the
    handshake, so read before closing. *)
val connect
  :  ?version:Async_ssl.Version.t
  -> ?options:Async_ssl.Opt.t list
  -> ?ca_file:string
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
  :  ?version:Async_ssl.Version.t
  -> ?options:Async_ssl.Opt.t list
  -> ?ca_file:string
  -> ?buffer_age_limit:[ `At_most of Time_float.Span.t | `Unlimited ]
  -> ?interrupt:unit Deferred.t
  -> ?reader_buffer_size:int
  -> ?writer_buffer_size:int
  -> ?timeout:Time_ns.Span.t
  -> ?time_source:Time_source.t
  -> Uri.t
  -> (t -> 'a Deferred.t)
  -> 'a Deferred.t

module Ssl_fd = Ssl_fd

(** The same connections with a {!Chunk_reader.t} in place of the [Reader.t].

    Over TLS, [`Direct] (the default) runs OpenSSL on the socket itself and
    reads the decrypted bytes straight into the reader's buffer; [`Async_ssl]
    goes through async_ssl's pipes and the engine of {!connect}. Either way
    the Unix pipe [Reader.of_pipe] puts in {!connect}'s way (one scheduler
    cycle and two syscalls per network packet) is gone; [`Direct] also drops
    async_ssl's string copies and pipe hops. The writing side goes through
    a [Writer.of_pipe] in both.

    Certificate rules as {!connect}'s: the chain must reach a trusted root
    ([ca_file] when given, the system store otherwise) and be valid for the
    URL's host. [`Direct] accepts TLS 1.2 and later; [ktls] asks OpenSSL for
    kernel TLS, where the build and the kernel allow it ([tls.ktls_recv] says
    whether it took). *)
module Chunked : sig
  type tls_info = Ssl_fd.info =
    { version : string
    ; cipher : string
    ; ktls_recv : bool
    }

  type t =
    { s : ([ `Active ], Socket.Address.Inet.t) Socket.t
    ; tls : tls_info option (** [None] for plain TCP and for [`Async_ssl]. *)
    ; r : Chunk_reader.t
    ; w : Writer.t
    }

  val connect
    :  ?engine:[ `Direct | `Async_ssl ]
    -> ?ca_file:string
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

  val with_connection
    :  ?engine:[ `Direct | `Async_ssl ]
    -> ?ca_file:string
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

module Persistent : Persistent_connection_kernel.S with type conn := t

val listen_ssl
  :  ?version:Async_ssl.Version.t
  -> ?options:Async_ssl.Opt.t list
  -> ?name:string
  -> ?allowed_ciphers:[ `Only of string list | `Openssl_default | `Secure ]
  -> ?ca_file:string
  -> ?ca_path:string
  -> ?verify_modes:Async_ssl.Verify_mode.t list
  -> crt_file:string
  -> key_file:string
  -> ?buffer_age_limit:Writer.buffer_age_limit
  -> ?max_connections:int
  -> ?max_accepts_per_batch:int
  -> ?backlog:int
  -> ?socket:([ `Unconnected ], ([< Socket.Address.t ] as 'a)) Socket.t
  -> on_handler_error:[ `Call of 'a -> exn -> unit | `Ignore | `Raise ]
  -> ('a, 'b) Tcp.Where_to_listen.t
  -> ('a -> Ssl.Connection.t -> Reader.t -> Writer.t -> unit Deferred.t)
  -> ('a, 'b) Tcp.Server.t Deferred.t

val connect_rpc
  :  ?implementations:Rpc.Connection.Client_implementations.t
  -> ?heartbeat_config:Rpc.Connection.Heartbeat_config.t
  -> ?identification:Bigstring.t
  -> Uri.t
  -> Rpc.Connection.t Deferred.Or_error.t
