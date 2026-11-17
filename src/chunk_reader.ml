open! Core
open Async

type source =
  { pipe : string Pipe.Reader.t
  ; mutable buf : Bigstring.t
  ; mutable pos : int (* first unconsumed byte *)
  ; mutable len : int (* unconsumed bytes *)
  ; mutable total : int (* bytes ever received from the pipe *)
  ; closed : unit Ivar.t
  }

type t =
  | Fd of Reader.t
  | Pipe of source

let of_reader r = Fd r

let of_string_pipe ?(size = 65536) pipe =
  Pipe { pipe; buf = Bigstring.create size; pos = 0; len = 0; total = 0; closed = Ivar.create () }
;;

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

(* [need] is how many unconsumed bytes the consumer asked for before being
   called again. *)
let rec read_chunks s ~handle_chunk ~need =
  if s.len > 0 && s.len >= need
  then dispatch s ~handle_chunk
  else (
    Pipe.read' s.pipe
    >>= function
    | `Eof -> return (eof_result s)
    | `Ok q ->
      Queue.iter q ~f:(append s);
      read_chunks s ~handle_chunk ~need)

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
    Pipe.close_read s.pipe;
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
