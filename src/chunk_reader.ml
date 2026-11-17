open! Core
open Async

type feed =
  | Strings of string Pipe.Reader.t
  | Tls of Ssl_fd.t

type source =
  { feed : feed
  ; mutable buf : Bigstring.t
  ; mutable pos : int (* first unconsumed byte *)
  ; mutable len : int (* unconsumed bytes *)
  ; mutable total : int (* bytes ever received from the pipe *)
  ; mutable drained : bool
      (* TLS: the last read emptied OpenSSL, so the next one waits for the socket
         first instead of finding it empty with a read() that fails *)
  ; closed : unit Ivar.t
  }

type t =
  | Fd of Reader.t
  | Pipe of source

let of_reader r = Fd r

let of_feed ?(size = 65536) feed =
  Pipe
    { feed; buf = Bigstring.create size; pos = 0; len = 0; total = 0; drained = false; closed = Ivar.create () }
;;

let of_string_pipe ?size pipe = of_feed ?size (Strings pipe)
let of_ssl ?size ssl = of_feed ?size (Tls ssl)

(* Room for [extra] more bytes behind the unconsumed ones. The unconsumed tail
   (a partial frame, in practice) moves to the front; the buffer only grows
   when that is not enough. *)
let make_room s ~extra =
  let needed = s.len + extra in
  let buf =
    match needed > Bigstring.length s.buf with
    | false -> s.buf
    | true -> Bigstring.create (Int.max needed (2 * Bigstring.length s.buf))
  in
  if s.pos > 0 || not (phys_equal buf s.buf)
  then Bigstring.blit ~src:s.buf ~src_pos:s.pos ~dst:buf ~dst_pos:0 ~len:s.len;
  s.buf <- buf;
  s.pos <- 0
;;

let append s str =
  let n = String.length str in
  if s.pos + s.len + n > Bigstring.length s.buf then make_room s ~extra:n;
  Bigstring.From_string.blit
    ~src:str
    ~src_pos:0
    ~dst:s.buf
    ~dst_pos:(s.pos + s.len)
    ~len:n;
  s.len <- s.len + n;
  s.total <- s.total + n
;;

let consume s n =
  s.pos <- s.pos + n;
  s.len <- s.len - n;
  if s.len = 0 then s.pos <- 0
;;

let eof_result s =
  match s.len with
  | 0 -> `Eof
  | len -> `Eof_with_unconsumed_data (Bigstring.to_string s.buf ~pos:s.pos ~len)
;;

(* OpenSSL hands out one record at a time, at most this much. *)
let record_size = 16384

let free s = Bigstring.length s.buf - s.pos - s.len

let received s n =
  s.len <- s.len + n;
  s.total <- s.total + n
;;

(* Whatever OpenSSL has already buffered, decrypted or not: the socket will not
   signal it again, so it is read now, not at the next readiness. *)
let rec drain_pending s ssl =
  if Ssl_fd.pending ssl
  then (
    if free s < record_size then make_room s ~extra:record_size;
    match Ssl_fd.read ssl s.buf ~pos:(s.pos + s.len) ~len:(free s) with
    | n when n > 0 ->
      received s n;
      drain_pending s ssl
    | _ -> ())
;;

(* Read into the free space of the buffer; wait for the socket only when
   OpenSSL has nothing to give. *)
let rec refill_tls s ssl =
  match s.drained with
  | true ->
    s.drained <- false;
    Ssl_fd.wait_readable ssl >>= continue_tls s ssl
  | false -> read_tls s ssl

and read_tls s ssl =
  if free s < record_size then make_room s ~extra:record_size;
  match Ssl_fd.read ssl s.buf ~pos:(s.pos + s.len) ~len:(free s) with
  | n when n > 0 ->
    received s n;
    drain_pending s ssl;
    s.drained <- true;
    return `More
  | 0 -> return `Eof
  | code when code = Ssl_fd.want_read ->
    Ssl_fd.wait_readable ssl >>= continue_tls s ssl
  | _ -> Ssl_fd.wait_writable ssl >>= continue_tls s ssl

and continue_tls s ssl = function
  | `Ready -> read_tls s ssl
  | `Closed -> return `Eof
;;

let refill_strings s pipe =
  Pipe.read' pipe
  >>| function
  | `Eof -> `Eof
  | `Ok q ->
    Queue.iter q ~f:(append s);
    `More
;;

let refill s =
  match s.feed with
  | Strings pipe -> refill_strings s pipe
  | Tls ssl -> refill_tls s ssl
;;

(* [need] is how many unconsumed bytes the consumer asked for before being
   called again. *)
let rec read_chunks s ~handle_chunk ~need =
  if s.len > 0 && s.len >= need
  then dispatch s ~handle_chunk
  else (
    refill s
    >>= function
    | `Eof -> return (eof_result s)
    | `More -> read_chunks s ~handle_chunk ~need)

and dispatch s ~handle_chunk =
  handle_chunk s.buf ~pos:s.pos ~len:s.len
  >>= function
  | `Stop a -> return (`Stopped a)
  | `Stop_consumed (a, n) ->
    consume s n;
    return (`Stopped a)
  | `Continue ->
    consume s s.len;
    read_chunks s ~handle_chunk ~need:1
  | `Consumed (n, need) ->
    consume s n;
    let need =
      match need with
      | `Need k when n > 0 -> k
      | `Need k -> Int.max k (s.len + 1)
      | `Need_unknown -> s.len + 1
    in
    read_chunks s ~handle_chunk ~need
;;

let read_one_chunk_at_a_time t ~handle_chunk =
  match t with
  | Fd r -> Reader.read_one_chunk_at_a_time r ~handle_chunk
  | Pipe s -> read_chunks s ~handle_chunk ~need:1
;;

let close = function
  | Fd r -> Reader.close r
  | Pipe s ->
    (match s.feed with
     | Strings pipe -> Pipe.close_read pipe
     | Tls _ -> ());
    Ivar.fill_if_empty s.closed ();
    Deferred.unit
;;

let close_finished = function
  | Fd r -> Reader.close_finished r
  | Pipe s -> Ivar.read s.closed
;;

let is_closed = function
  | Fd r -> Reader.is_closed r
  | Pipe s -> Ivar.is_full s.closed
;;

let bytes_read = function
  | Fd r -> Reader.bytes_read r
  | Pipe s -> Int63.of_int s.total
;;
