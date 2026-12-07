// Goodix Tls driver for libfprint

// Copyright (C) 2021 Alexander Meiler <alex.meiler@protonmail.com>
// Copyright (C) 2021 Matthieu CHARETTE <matthieu.charette@gmail.com>
// Copyright (C) 2021 Natasha England-Elbro <natasha@natashaee.me>

// This library is free software; you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation; either
// version 2.1 of the License, or (at your option) any later version.

// This library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Lesser General Public License for more details.

// You should have received a copy of the GNU Lesser General Public
// License along with this library; if not, write to the Free Software
// Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA

#include <arpa/inet.h>
#include <errno.h>
#include <glib.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>

#include "drivers_api.h"
#include "fp-device.h"
#include "fpi-device.h"
#include "glibconfig.h"
#include "goodix.h"
#include "goodixtls.h"

static GError *
err_from_ssl (void)
{
  unsigned long code = ERR_get_error ();
  const char *msg = code ? ERR_reason_error_string (code) : NULL;

  return g_error_new (G_IO_ERROR, G_IO_ERROR_FAILED, "openssl: %s",
                      msg ? msg : "unknown error");
}

static unsigned int
tls_server_psk_server_callback (SSL           *ssl,
                                const char    *identity,
                                unsigned char *psk,
                                unsigned int   max_psk_len)
{
  GoodixTlsServer *self = SSL_get_app_data (ssl);

  fp_dbg ("PSK WANTED %d", max_psk_len);
  if (!self || !self->psk || self->psk_len == 0)
    {
      fp_err ("no PSK configured for this device");
      return 0;
    }
  if (self->psk_len > max_psk_len)
    {
      fp_err ("max psk length (%d) too short (needs %d)", max_psk_len, self->psk_len);
      return 0;
    }

  memcpy (psk, self->psk, self->psk_len);
  return self->psk_len;
}

static SSL_CTX *
tls_server_create_ctx (void)
{
  const SSL_METHOD *method;

  method = TLS_server_method ();

  SSL_CTX *ctx = SSL_CTX_new (method);

  if (!ctx)
    return NULL;

  return ctx;
}

static void
tls_server_config_ctx (SSL_CTX *ctx)
{
  SSL_CTX_set_ecdh_auto (ctx, 1);
  SSL_CTX_set_dh_auto (ctx, 1);
  SSL_CTX_set_security_level (ctx, 0);
  SSL_CTX_set_cipher_list (ctx, "PSK-AES128-CBC-SHA256:ALL:@SECLEVEL=0");
  SSL_CTX_set_min_proto_version (ctx, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version (ctx, TLS1_2_VERSION);
  SSL_CTX_set_psk_server_callback (ctx, tls_server_psk_server_callback);
}

int
goodix_tls_client_write (GoodixTlsServer *self, guint8 *data, guint16 length)
{
  return write (self->client_fd, data, length * sizeof (guint8));
}
int
goodix_tls_client_read (GoodixTlsServer *self, guint8 *data, guint16 length)
{
  return read (self->client_fd, data, length * sizeof (guint8));
}

int
goodix_tls_server_read (GoodixTlsServer *self, guint8 *data,
                        guint32 length, GError **error)
{
  int retr = SSL_read (self->ssl_layer, data, length * sizeof (guint8));

  if (retr <= 0)
    *error = err_from_ssl ();
  return retr;
}

static void
tls_config_ssl (SSL *ssl)
{
  SSL_set_min_proto_version (ssl, TLS1_2_VERSION);
  SSL_set_max_proto_version (ssl, TLS1_2_VERSION);
  SSL_set_psk_server_callback (ssl, tls_server_psk_server_callback);
  SSL_set_security_level (ssl, 0);
  SSL_set_cipher_list (ssl, "PSK-AES128-CBC-SHA256:ALL:@SECLEVEL=0");
}

static void *
goodix_tls_init_serve (void *me)
{
  GoodixTlsServer *self = me;

  fp_dbg ("TLS server waiting to accept...");
  int retr = SSL_accept (self->ssl_layer);

  fp_dbg ("TLS server accept done");
  self->accept_ret = retr;
  if (retr <= 0)
    {
      unsigned long e = ERR_get_error ();
      const char *reason = e ? ERR_reason_error_string (e) : "handshake failed";

      g_strlcpy (self->accept_err, reason ? reason : "handshake failed",
                 sizeof (self->accept_err));
      fp_err ("server ready failed: %s", self->accept_err);
    }
  else
    fp_dbg ("TLS connection ready");
  self->accept_done = TRUE;
  return NULL;
}

gboolean
goodix_tls_server_handshake_succeeded (GoodixTlsServer *self, GError **error)
{
  int i;

  /* The serve thread records the result as SSL_accept returns; wait briefly in
   * case we read the server's output a hair before the flag is set. */
  for (i = 0; i < 100 && !self->accept_done; i++)
    g_usleep (2000);               /* up to ~200 ms */

  if (self->accept_ret > 0)
    return TRUE;

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
               "TLS-PSK handshake failed: %s. The device's PSK does not match the "
               "key built into this driver. The 534b PSK is per-unit (provisioned "
               "and sealed in each sensor's enclave), so the hardcoded key only "
               "works on the unit it was extracted from.",
               self->accept_done ? self->accept_err : "timed out waiting for SSL_accept");
  return FALSE;
}

gboolean
goodix_tls_server_deinit (GoodixTlsServer *self, GError **error)
{
  SSL_shutdown (self->ssl_layer);
  SSL_free (self->ssl_layer);

  close (self->client_fd);
  close (self->sock_fd);

  SSL_CTX_free (self->ssl_ctx);
  pthread_join (self->serve_thread, NULL);

  return TRUE;
}

gboolean
goodix_tls_server_init (GoodixTlsServer *self, GError **error)
{
  SSL_load_error_strings ();
  OpenSSL_add_ssl_algorithms ();
  SSL_library_init ();
  self->ssl_ctx = tls_server_create_ctx ();
  tls_server_config_ctx (self->ssl_ctx);

  int socks[2] = {0, 0};
  if (socketpair (AF_UNIX, SOCK_STREAM, 0, socks) != 0)
    {
      g_set_error (error, G_FILE_ERROR, errno,
                   "failed to create socket pair: %s", strerror (errno));
      return FALSE;
    }
  self->sock_fd = socks[0];
  self->client_fd = socks[1];

  if (self->ssl_ctx == NULL)
    {
      fp_dbg ("Unable to create TLS server context\n");
      *error = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL, "Unable to "
                                                                  "create TLS "
                                                                  "server "
                                                                  "context");
      return FALSE;
    }
  self->ssl_layer = SSL_new (self->ssl_ctx);
  SSL_set_app_data (self->ssl_layer, self);
  tls_config_ssl (self->ssl_layer);
  SSL_set_fd (self->ssl_layer, self->sock_fd);

  pthread_create (&self->serve_thread, 0, goodix_tls_init_serve, self);

  return TRUE;
}
