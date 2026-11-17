(** A source of byte chunks with the chunk-at-a-time interface of
    {!Async.Reader.read_one_chunk_at_a_time}, over either a socket's [Reader.t]
    or the string [Pipe] a TLS engine decrypts into.

    The point of the second case is to skip [Reader.of_pipe], which relays every
    chunk through a Unix pipe: one more scheduler cycle and two more syscalls
    per network packet. Here the strings are copied once, into a reused buffer,
    and handed to the consumer directly. *)

open! Core
open Async

type t

val of_reader : Reader.t -> t

(** [of_string_pipe ?size p] reads the strings of [p]. [size] is the initial
    buffer size, 64 KiB by default; it grows to the largest unconsumed run. *)
val of_string_pipe : ?size:int -> string Pipe.Reader.t -> t

(** Decrypted data of a client TLS connection read straight off the socket,
    through OpenSSL, into the reader's own buffer: no pipe, no per-chunk
    string. [size] is the initial buffer size. Closing the reader ends a read
    waiting on the socket only once the socket itself is closed. *)
val of_ssl : ?size:int -> Ssl_fd.t -> t

(** As {!Async.Reader.read_one_chunk_at_a_time}. The chunk handed to
    [handle_chunk] is only valid during the call. At most one call may be
    pending at a time. *)
val read_one_chunk_at_a_time
  :  t
  -> handle_chunk:
       (Bigstring.t
        -> pos:int
        -> len:int
        -> [ `Stop of 'a
           | `Stop_consumed of 'a * int
           | `Continue
           | `Consumed of int * [ `Need of int | `Need_unknown ]
           ]
             Deferred.t)
  -> [ `Eof | `Eof_with_unconsumed_data of string | `Stopped of 'a ] Deferred.t

(** Closing stops the source: a pending read ends with [`Eof]. For a pipe
    source it closes the pipe's read end. *)
val close : t -> unit Deferred.t

val close_finished : t -> unit Deferred.t
val is_closed : t -> bool

(** The bytes received so far, as {!Async.Reader.bytes_read} counts them: over
    TLS, the decrypted ones. *)
val bytes_read : t -> Int63.t
