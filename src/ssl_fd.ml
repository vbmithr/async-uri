open Core
open Async

type ctx
type conn

external ctx_create : string option -> bool -> bool -> ctx = "dm_sslfd_ctx_create"
external conn_create : ctx -> int -> string -> conn = "dm_sslfd_create"
external handshake_step : conn -> int = "dm_sslfd_handshake"
external read_step : conn -> Bigstring.t -> int -> int -> int = "dm_sslfd_read"
external write_step : conn -> string -> int -> int -> int = "dm_sslfd_write"
external pending : conn -> bool = "dm_sslfd_pending"
external shutdown_step : conn -> unit = "dm_sslfd_shutdown"
external last_error : conn -> string * int * string = "dm_sslfd_last_error"
external info_step : conn -> string * string * bool = "dm_sslfd_info"

type t =
  { conn : conn
  ; fd : Fd.t
  ; hostname : string
  }

type info =
  { version : string
  ; cipher : string
  ; ktls_recv : bool
  }

(* Codes of the C stubs: a positive byte count, or one of these. *)
let eof = 0
let want_read = -1
let want_write = -2

(* One context per (CA file, minimum version, kTLS): the CA store is parsed
   once, not for every connection. *)
let contexts = Hashtbl.Poly.create ()

let context ?ca_file ~min_tls13 ~ktls () =
  Hashtbl.find_or_add contexts (ca_file, min_tls13, ktls) ~default:(fun () ->
    ctx_create ca_file min_tls13 ktls)
;;

(* The socket stays [fd]'s: nothing here closes it. Raises [Failure] when the
   context cannot be built, e.g. an unreadable CA file. *)
let create ?ca_file ?(min_tls13 = false) ?(ktls = false) fd ~hostname =
  let ctx = context ?ca_file ~min_tls13 ~ktls () in
  let fd_int = Fd.with_file_descr_exn fd Core_unix.File_descr.to_int in
  { conn = conn_create ctx fd_int hostname; fd; hostname }
;;

let is_closed t = Fd.is_closed t.fd

(* The socket, once closed, may be reused by another connection: nothing
   reaches OpenSSL after that. *)
let guard t ~closed f = if is_closed t then closed else f t.conn

let wait t dir =
  Fd.ready_to t.fd dir
  >>| function
  | `Ready -> `Ready
  | `Closed | `Bad_fd -> `Closed
;;

let x509_v_err_hostname_mismatch = 62

let describe_error t =
  let message, verify, verify_message = last_error t.conn in
  match verify with
  | 0 -> message
  | v when v = x509_v_err_hostname_mismatch ->
    sprintf "TLS certificate is not valid for %s" t.hostname
  | _ -> sprintf "certificate verify failed: %s" verify_message
;;

let rec handshake t =
  match guard t ~closed:want_write handshake_step with
  | 0 -> return (Ok ())
  | _ when is_closed t -> return (Error "connection closed during the TLS handshake")
  | code when code = want_read -> wait t `Read >>= continue_handshake t
  | code when code = want_write -> wait t `Write >>= continue_handshake t
  | _ -> return (Error (describe_error t))

and continue_handshake t = function
  | `Ready -> handshake t
  | `Closed -> return (Error "connection closed during the TLS handshake")
;;

(* One [SSL_read] into [buf]: a byte count, 0 at the end of the stream (a
   close_notify, or the connection dropped), [want_read] or [want_write]. A
   failure is an end of stream too, for the caller: it is not told apart from
   the peer hanging up, as with a plain socket. *)
let read t buf ~pos ~len =
  match guard t ~closed:eof (fun conn -> read_step conn buf pos len) with
  | code when code >= 0 || code = want_read || code = want_write -> code
  | _ -> eof
;;

(* Data OpenSSL holds, decrypted or not: the socket will not signal it again. *)
let pending t = guard t ~closed:false pending

let wait_readable t = wait t `Read
let wait_writable t = wait t `Write

(* All of [s] from [pos], waiting for the socket when OpenSSL needs it. *)
let rec write_from t s ~pos =
  let len = String.length s - pos in
  if len = 0
  then return (Ok ())
  else (
    match guard t ~closed:(-3) (fun conn -> write_step conn s pos len) with
    | n when n > 0 -> write_from t s ~pos:(pos + n)
    | code when code = want_read -> wait t `Read >>= continue_write t s ~pos
    | code when code = want_write -> wait t `Write >>= continue_write t s ~pos
    | _ when is_closed t -> return (Error "connection closed")
    | _ -> return (Error (describe_error t)))

and continue_write t s ~pos = function
  | `Ready -> write_from t s ~pos
  | `Closed -> return (Error "connection closed")
;;

let write_all t s = write_from t s ~pos:0

(* Tell the peer we are done (close_notify), without waiting for its answer. *)
let shutdown t = guard t ~closed:() shutdown_step

let info t =
  let version, cipher, ktls_recv = info_step t.conn in
  { version; cipher; ktls_recv }
;;
