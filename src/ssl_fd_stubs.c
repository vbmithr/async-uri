/* OpenSSL on a non-blocking socket, for Ssl_fd.

   Everything here is non-blocking and takes microseconds, so the runtime lock
   is kept. Nothing allocates on the OCaml heap on the read and write paths:
   they return a code, and the error text, when there is one, is kept in the
   connection for Ssl_fd.last_error to fetch. */

#include <string.h>
#include <arpa/inet.h>

#include <caml/alloc.h>
#include <caml/bigarray.h>
#include <caml/custom.h>
#include <caml/fail.h>
#include <caml/memory.h>
#include <caml/mlvalues.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#define ERRLEN 256

/* OpenSSL 4 deprecates SSL_set1_host for SSL_set1_dnsname; 3.x has only the
   former. */
#if OPENSSL_VERSION_MAJOR >= 4
#define SET_HOST_NAME SSL_set1_dnsname
#else
#define SET_HOST_NAME SSL_set1_host
#endif

/* [ssl] outlives nothing: SSL_new takes a reference on its context. */
struct conn {
  SSL *ssl;
  char err[ERRLEN];
  long verify; /* X509_V_* of the last failed handshake, else 0 */
};

#define Ctx_val(v) (*((SSL_CTX **)Data_custom_val(v)))
#define Conn_val(v) ((struct conn *)Data_custom_val(v))

static void ctx_finalize(value v) {
  if (Ctx_val(v) != NULL) SSL_CTX_free(Ctx_val(v));
}

static void conn_finalize(value v) {
  struct conn *c = Conn_val(v);
  if (c->ssl != NULL) SSL_free(c->ssl);
}

static struct custom_operations ctx_ops = {
    "dm.ssl_fd.ctx", ctx_finalize, custom_compare_default,
    custom_hash_default, custom_serialize_default, custom_deserialize_default,
    custom_compare_ext_default, custom_fixed_length_default};

static struct custom_operations conn_ops = {
    "dm.ssl_fd.conn", conn_finalize, custom_compare_default,
    custom_hash_default, custom_serialize_default, custom_deserialize_default,
    custom_compare_ext_default, custom_fixed_length_default};

/* Text of the oldest queued OpenSSL error; the queue is emptied. */
static void drain_errors(char *dst) {
  unsigned long e = ERR_get_error();
  if (e == 0)
    dst[0] = '\0';
  else
    ERR_error_string_n(e, dst, ERRLEN);
  ERR_clear_error();
}

static void fail_with_errors(const char *what) {
  char buf[ERRLEN];
  char msg[ERRLEN + 64];
  drain_errors(buf);
  snprintf(msg, sizeof msg, "%s: %s", what, buf);
  caml_failwith(msg);
}

/* ca_file : string option; min_tls13, ktls : bool. */
CAMLprim value dm_sslfd_ctx_create(value ca_file, value min_tls13, value ktls) {
  CAMLparam3(ca_file, min_tls13, ktls);
  CAMLlocal1(res);
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == NULL) fail_with_errors("SSL_CTX_new");
  if (SSL_CTX_set_min_proto_version(
          ctx, Bool_val(min_tls13) ? TLS1_3_VERSION : TLS1_2_VERSION) != 1) {
    SSL_CTX_free(ctx);
    fail_with_errors("SSL_CTX_set_min_proto_version");
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  if (Is_block(ca_file)) {
    if (SSL_CTX_load_verify_locations(ctx, String_val(Field(ca_file, 0)),
                                      NULL) != 1) {
      SSL_CTX_free(ctx);
      fail_with_errors("loading the CA file");
    }
  } else if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
    SSL_CTX_free(ctx);
    fail_with_errors("loading the default CA store");
  }
  /* One read() brings whole records instead of a header, then a body, per
     record. The bytes buffered that way are invisible to the socket: the
     reader drains them with dm_sslfd_pending. */
  SSL_CTX_set_read_ahead(ctx, 1);
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE |
                            SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                            SSL_MODE_RELEASE_BUFFERS);
#ifdef SSL_OP_ENABLE_KTLS
  if (Bool_val(ktls)) SSL_CTX_set_options(ctx, SSL_OP_ENABLE_KTLS);
#endif
  res = caml_alloc_custom(&ctx_ops, sizeof(SSL_CTX *), 0, 1);
  Ctx_val(res) = ctx;
  CAMLreturn(res);
}

static int is_ip_literal(const char *host) {
  unsigned char buf[sizeof(struct in6_addr)];
  return inet_pton(AF_INET, host, buf) == 1 ||
         inet_pton(AF_INET6, host, buf) == 1;
}

/* A client connection over the socket [fd], which stays the caller's: it is
   never closed from here. [hostname] is both the SNI (unless an IP literal,
   which RFC 6066 forbids) and the name the certificate must be valid for. */
CAMLprim value dm_sslfd_create(value ctx, value fd, value hostname) {
  CAMLparam3(ctx, fd, hostname);
  CAMLlocal1(res);
  const char *host = String_val(hostname);
  SSL *ssl = SSL_new(Ctx_val(ctx));
  if (ssl == NULL) fail_with_errors("SSL_new");
  if (SSL_set_fd(ssl, Int_val(fd)) != 1) {
    SSL_free(ssl);
    fail_with_errors("SSL_set_fd");
  }
  if (host[0] != '\0') {
    if (!is_ip_literal(host)) SSL_set_tlsext_host_name(ssl, host);
    if (SET_HOST_NAME(ssl, host) != 1) {
      SSL_free(ssl);
      fail_with_errors("SSL_set1_host");
    }
  }
  SSL_set_connect_state(ssl);
  res = caml_alloc_custom(&conn_ops, sizeof(struct conn), 0, 1);
  Conn_val(res)->ssl = ssl;
  Conn_val(res)->err[0] = '\0';
  Conn_val(res)->verify = 0;
  CAMLreturn(res);
}

/* Return codes of the I/O calls: a positive byte count, or: */
#define R_EOF 0
#define R_WANT_READ (-1)
#define R_WANT_WRITE (-2)
#define R_ERROR (-3)

static int classify(struct conn *c, int ret) {
  int e = SSL_get_error(c->ssl, ret);
  switch (e) {
  case SSL_ERROR_WANT_READ: return R_WANT_READ;
  case SSL_ERROR_WANT_WRITE: return R_WANT_WRITE;
  case SSL_ERROR_ZERO_RETURN: return R_EOF;
  default:
    drain_errors(c->err);
    if (c->err[0] == '\0') strcpy(c->err, "connection reset or closed without close_notify");
    return R_ERROR;
  }
}

/* 0 done, R_WANT_READ, R_WANT_WRITE, R_ERROR. */
CAMLprim value dm_sslfd_handshake(value conn) {
  struct conn *c = Conn_val(conn);
  int ret;
  ERR_clear_error();
  ret = SSL_connect(c->ssl);
  if (ret == 1) return Val_int(0);
  ret = classify(c, ret);
  if (ret == R_ERROR) c->verify = SSL_get_verify_result(c->ssl);
  return Val_int(ret);
}

/* A positive count, 0 for a clean end of stream, or a code above. */
CAMLprim value dm_sslfd_read(value conn, value buf, value pos, value len) {
  struct conn *c = Conn_val(conn);
  char *data = (char *)Caml_ba_data_val(buf) + Long_val(pos);
  int ret;
  ERR_clear_error();
  ret = SSL_read(c->ssl, data, (int)Long_val(len));
  if (ret > 0) return Val_int(ret);
  return Val_int(classify(c, ret));
}

CAMLprim value dm_sslfd_write(value conn, value str, value pos, value len) {
  struct conn *c = Conn_val(conn);
  const char *data = String_val(str) + Long_val(pos);
  int ret;
  ERR_clear_error();
  ret = SSL_write(c->ssl, data, (int)Long_val(len));
  if (ret > 0) return Val_int(ret);
  ret = classify(c, ret);
  /* A write that makes no progress is never a clean end of stream. */
  return Val_int(ret == R_EOF ? R_ERROR : ret);
}

/* Whether OpenSSL holds buffered data, decrypted or not: the socket will not
   signal it again, so the reader has to drain it before waiting. A partial
   record counts; reading then gives WANT_READ, which is fine. */
CAMLprim value dm_sslfd_pending(value conn) {
  return Val_bool(SSL_has_pending(Conn_val(conn)->ssl));
}

/* Send close_notify, once, without waiting for the peer's. */
CAMLprim value dm_sslfd_shutdown(value conn) {
  ERR_clear_error();
  SSL_shutdown(Conn_val(conn)->ssl);
  ERR_clear_error();
  return Val_unit;
}

CAMLprim value dm_sslfd_last_error(value conn) {
  CAMLparam1(conn);
  CAMLlocal3(res, msg, verify_msg);
  struct conn *c = Conn_val(conn);
  msg = caml_copy_string(c->err);
  verify_msg = caml_copy_string(
      c->verify == 0 ? "" : X509_verify_cert_error_string(c->verify));
  res = caml_alloc_tuple(3);
  Store_field(res, 0, msg);
  Store_field(res, 1, Val_long(c->verify));
  Store_field(res, 2, verify_msg);
  CAMLreturn(res);
}

/* (protocol version, cipher, kernel TLS receive). */
CAMLprim value dm_sslfd_info(value conn) {
  CAMLparam1(conn);
  CAMLlocal3(res, ver, cipher);
  SSL *ssl = Conn_val(conn)->ssl;
  const SSL_CIPHER *ci = SSL_get_current_cipher(ssl);
  int ktls = 0;
#ifndef OPENSSL_NO_KTLS
  ktls = BIO_get_ktls_recv(SSL_get_rbio(ssl)) ? 1 : 0;
#endif
  ver = caml_copy_string(SSL_get_version(ssl));
  cipher = caml_copy_string(ci == NULL ? "" : SSL_CIPHER_get_name(ci));
  res = caml_alloc_tuple(3);
  Store_field(res, 0, ver);
  Store_field(res, 1, cipher);
  Store_field(res, 2, Val_bool(ktls));
  CAMLreturn(res);
}
