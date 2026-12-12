// Goodix 534b (Dell MS819 mouse) TLS fingerprint driver for libfprint
//
// Copyright (C) 2026 Mateusz Ryczko
// Message layer based on the goodixtls 511 driver:
// Copyright (C) 2021 Alexander Meiler, Matthieu CHARETTE, Natasha England-Elbro
//
// This library is free software; you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation; either
// version 2.1 of the License, or (at your option) any later version.
//
// This library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Lesser General Public License for more details.

/*
 * Protocol summary (reverse engineered, see goodix-534b-re/FLOW.md):
 *
 *  open:  nop, firmware version, 3x preset-psk read, reset, read reg, read OTP,
 *         TLS-PSK handshake (we are the server) + 0xD4, upload MCU config, 0xC4,
 *         0xD2, query MCU state, switch_to_fdt_mode, fdt_up, then read the stored
 *         calibration frame (get_image param 01) = fixed pattern baseline.
 *  touch: poll fdt_down (0x32): it answers with a data frame only while a finger
 *         is present (flag bit 2) -> get_image (param 05) twice, keep the second
 *         (the first frame is still settling) -> ridge map = finger - baseline ->
 *         poll fdt_up/fdt_down until the finger is gone.
 *
 * Matching is done on the host with a phase-correlation matcher (gx534b_match.c):
 * the 5.4x4.4 mm patch has too few minutiae for libfprint's NBIS matcher, so this is
 * a plain FpDevice storing ridge-map views as raw print data rather than an image
 * device.
 */

#define FP_COMPONENT "goodixtls534b"

#include <glib.h>
#include <math.h>
#include <string.h>

#include "drivers_api.h"
#include "fpi-print.h"
#include "goodix.h"
#include "goodix_proto.h"
#include "goodix534b.h"
#include "goodix534b_recovery.h"
#include "gx534b_match.h"

#define IMAGE_TIMEOUT_MS 3000
#define FDT_POLL_TIMEOUT_MS 400    /* a present finger answers 0x32 within ~40 ms */
#define FDT_UP_TIMEOUT_MS 400      /* fdt_up often does not answer at all: do not wait long */
/* During the open, 0x34 answers within ~35 ms without a finger but only when the finger
 * leaves otherwise. A finger is often on the sensor then (it is on the mouse the user
 * grabs to wake the screen), and a slow open loses the race with the Plasma lock
 * screen, which restarts its fingerprint worker right after claiming the device. */
#define OPEN_FDT_UP_TIMEOUT_MS 200
#define OPEN_LIFT_TIMEOUT_MS 3000
#define FDT_WAIT_TIMEOUT_MS 300    /* finger wait: re-poll 0x32 this often */
#define GARBAGE_STDDEV 900.0       /* no capture yet: ~1180, real frames: ~500-650 */
#define LIFT_CLEAR_POLLS 2
#define NO_ACK_LIMIT 10            /* unanswered polls before giving the action up */
#define ENROLL_STAGES 24

#define TEMPLATE_MAGIC "GX534B01"

/* Adaptive template: views of touches that matched only partially (score below
 * LEARN_BELOW) are saved next to fprintd's storage, keyed by the template hash, and
 * used in later matches, so the covered finger area grows with use. */
#define LEARN_DIR "/var/lib/fprint/goodixtls534b-learned"
#define LEARN_MAX 24
#define LEARN_BELOW GX534B_MATCH_EARLY_EXIT

struct _FpiDeviceGoodixTls534b
{
  FpiDeviceGoodixTls parent;

  guint16 *baseline;    /* stored calibration frame (fixed pattern), per open */
  guint16 *finger;      /* decoded frame of the current touch, not yet turned into a probe */
  float   *probe;       /* ridge map of the latest frame */
  float    last_score;  /* score of the latest matched frame */
  gboolean touch_active;   /* a touch state machine is running */
  gboolean touch_pending;  /* an action asked for a touch while one was still lifting */
  gboolean action_done;    /* the current action's result has been reported */
  gboolean close_pending;  /* close requested while a touch was still winding down */
  int      lift_clear;  /* consecutive polls without a finger */

  GByteArray *enroll_views;   /* quantized views collected so far */
  int         enroll_stage;

  gboolean in_iap;            /* firmware reported the IAP bootloader */
  gboolean baseline_retried;  /* calibration frame re-read after the finger lifted */
  gint64   open_started;      /* monotonic time of dev_open, for the debug log */
  gboolean did_reset;         /* USB reset already tried during this open */
  int      no_ack;            /* consecutive polls the sensor did not ACK */
  guint    recovery_offset;   /* next write_firmware offset during recovery */
  guint8   psk[GOODIX_534B_PSK_LEN];            /* this sensor's TLS-PSK */
  guint8   recovery_hmac[32];                   /* check_firmware value for that key */
};

G_DECLARE_FINAL_TYPE (FpiDeviceGoodixTls534b, fpi_device_goodixtls534b, FPI,
                      DEVICE_GOODIXTLS534B, FpiDeviceGoodixTls);

G_DEFINE_TYPE (FpiDeviceGoodixTls534b, fpi_device_goodixtls534b,
               FPI_TYPE_DEVICE_GOODIXTLS);

/* ---- helpers ------------------------------------------------------------ */

/* Send a raw command body; the callback gets the reply (reply=TRUE) or fires on
 * the ACK (reply=FALSE). */
static void
send_raw (FpDevice *dev, guint8 cmd, const guint8 *body, guint16 len,
          gboolean reply, guint timeout_ms, GoodixDefaultCallback cb, gpointer user_data)
{
  GoodixCallbackInfo *cb_info = g_malloc (sizeof (GoodixCallbackInfo));

  cb_info->callback = G_CALLBACK (cb);
  cb_info->user_data = user_data;
  goodix_send_protocol (dev, cmd, body, len, NULL, TRUE, timeout_ms, reply,
                        goodix_receive_default, cb_info);
}

static void
cb_strict (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  if (err)
    {
      fpi_ssm_mark_failed (ssm, err);
      return;
    }
  fpi_ssm_next_state (ssm);
}

/* fdt_up sometimes does not answer; a timeout there is not fatal. */
static void
cb_fdt_up (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  if (err)
    {
      if (!g_error_matches (err, G_IO_ERROR, G_IO_ERROR_TIMED_OUT))
        {
          fpi_ssm_mark_failed (ssm, err);
          return;
        }
      fp_dbg ("fdt_up timed out, continuing");
      g_error_free (err);
    }
  fpi_ssm_next_state (ssm);
}

/* Informational commands: log the reply, never fail on them. */
static void
cb_tolerant (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  if (err)
    {
      fp_warn ("optional command failed: %s", err->message);
      g_error_free (err);
    }
  else if (data && len)
    {
      g_autofree gchar *hex = data_to_str (data, MIN (len, 32));
      fp_dbg ("reply (%d bytes): %s", len, hex);
    }
  fpi_ssm_next_state (ssm);
}

/* 0x32/0x34 data frame payload: u16 type | u16 flags | 12 x u16 column readings.
 * The finger-event frames have flags ff0f (down) / ff0b (up). */
static gboolean
fdt_finger_down (const guint8 *data, guint16 len)
{
  return data && len >= 4 && (data[3] & 0x04);
}

/* 12-bit packed: 6 bytes -> 4 pixels. */
static guint16 *
decode_frame (const guint8 *raw, guint16 len)
{
  guint16 *px;
  int n = 0;

  if (len < GOODIX_534B_RAW_SIZE)
    {
      fp_warn ("short image: %d bytes", len);
      return NULL;
    }
  px = g_malloc (GOODIX_534B_PIXELS * sizeof (guint16));
  for (int i = 0; i + 6 <= GOODIX_534B_RAW_SIZE; i += 6)
    {
      const guint8 *c = raw + i;
      px[n++] = ((c[0] & 0xf) << 8) | c[1];
      px[n++] = (c[3] << 4) | (c[0] >> 4);
      px[n++] = ((c[5] & 0xf) << 8) | c[2];
      px[n++] = (c[4] << 4) | (c[5] >> 4);
    }
  return px;
}

static double
frame_stddev (const guint16 *px)
{
  double mean = 0, var = 0;

  for (int i = 0; i < GOODIX_534B_PIXELS; i++)
    mean += px[i];
  mean /= GOODIX_534B_PIXELS;
  for (int i = 0; i < GOODIX_534B_PIXELS; i++)
    var += (px[i] - mean) * (px[i] - mean);
  return sqrt (var / GOODIX_534B_PIXELS);
}

/* ---- templates: "GX534B01" | u16 n_views | u16 pixels | int8 views ------ */

static GVariant *
template_new (const GByteArray *views, int n_views)
{
  GByteArray *buf = g_byte_array_new ();
  guint16 hdr[2] = { GUINT16_TO_LE (n_views), GUINT16_TO_LE (GX534B_VIEW_PIXELS) };

  g_byte_array_append (buf, (const guint8 *) TEMPLATE_MAGIC, 8);
  g_byte_array_append (buf, (const guint8 *) hdr, sizeof (hdr));
  g_byte_array_append (buf, views->data, n_views * GX534B_VIEW_PIXELS);
  return g_variant_new_from_data (G_VARIANT_TYPE ("ay"), buf->data, buf->len, TRUE,
                                  (GDestroyNotify) g_byte_array_unref, buf);
}

/* Returns the views of @print (owned by the variant) or NULL if it is not ours. */
static const gint8 *
template_views (FpPrint *print, int *n_views, GVariant **keep)
{
  g_autoptr(GVariant) data = NULL;
  const guint8 *bytes;
  gsize len;
  guint16 hdr[2];

  if (fpi_print_get_type (print) != FPI_PRINT_RAW)
    return NULL;
  g_object_get (print, "fpi-data", &data, NULL);
  if (!data || !g_variant_is_of_type (data, G_VARIANT_TYPE ("ay")))
    return NULL;
  bytes = g_variant_get_fixed_array (data, &len, 1);
  if (len < 12 || memcmp (bytes, TEMPLATE_MAGIC, 8) != 0)
    return NULL;
  memcpy (hdr, bytes + 8, sizeof (hdr));
  *n_views = GUINT16_FROM_LE (hdr[0]);
  if (GUINT16_FROM_LE (hdr[1]) != GX534B_VIEW_PIXELS ||
      len < 12 + (gsize) *n_views * GX534B_VIEW_PIXELS || *n_views == 0)
    return NULL;
  *keep = g_steal_pointer (&data);
  return (const gint8 *) bytes + 12;
}

/* ---- adaptive template -------------------------------------------------- */

static gchar *
learned_path (const gint8 *views, int n_views)
{
  g_autofree gchar *hash = g_compute_checksum_for_data (G_CHECKSUM_SHA256, (const guchar *) views,
                                                        (gsize) n_views * GX534B_VIEW_PIXELS);

  return g_strdup_printf (LEARN_DIR "/%s.bin", hash);
}

/* Enrolled views followed by the learned ones; caller frees. */
static gint8 *
all_views (const gint8 *views, int n_views, const gchar *path, int *n_all, int *n_learned)
{
  g_autofree gchar *data = NULL;
  gsize len = 0;
  int nl = 0;
  gint8 *all;

  if (g_file_get_contents (path, &data, &len, NULL))
    nl = MIN ((int) (len / GX534B_VIEW_PIXELS), LEARN_MAX);
  all = g_malloc ((gsize) (n_views + nl) * GX534B_VIEW_PIXELS);
  memcpy (all, views, (gsize) n_views * GX534B_VIEW_PIXELS);
  if (nl)
    memcpy (all + (gsize) n_views * GX534B_VIEW_PIXELS, data, (gsize) nl * GX534B_VIEW_PIXELS);
  *n_all = n_views + nl;
  *n_learned = nl;
  return all;
}

static void
learn_view (const gchar *path, const gint8 *all, int n_views, int n_learned, const float *probe)
{
  gint8 q[GX534B_VIEW_PIXELS];
  g_autoptr(GByteArray) buf = g_byte_array_new ();
  g_autoptr(GError) err = NULL;

  if (n_learned >= LEARN_MAX)
    return;
  gx534b_quantize (probe, q);
  g_byte_array_append (buf, (const guint8 *) (all + (gsize) n_views * GX534B_VIEW_PIXELS),
                       (guint) n_learned * GX534B_VIEW_PIXELS);
  g_byte_array_append (buf, (const guint8 *) q, sizeof q);
  g_mkdir_with_parents (LEARN_DIR, 0700);
  if (!g_file_set_contents (path, (const gchar *) buf->data, buf->len, &err))
    fp_warn ("could not save learned view: %s", err->message);
  else
    fp_dbg ("learned view %d/%d saved", n_learned + 1, LEARN_MAX);
}

/* ---- open: init commands, TLS, config, calibration frame ---------------- */

enum activate_states {
  ACTIVATE_NOP,
  ACTIVATE_FW_VERSION,
  ACTIVATE_PSK_READ_1,
  ACTIVATE_PSK_READ_2,
  ACTIVATE_PSK_READ_3,
  ACTIVATE_RESET,
  ACTIVATE_READ_REG,
  ACTIVATE_READ_OTP,
  ACTIVATE_NUM_STATES,
};

enum post_tls_states {
  POST_UPLOAD_CONFIG,
  POST_C4,
  POST_D2,
  POST_QUERY_MCU,
  POST_FDT_MODE,
  POST_FDT_UP,
  POST_BASELINE,
  POST_WAIT_LIFT,   /* fallback: wait for the finger to lift, then POST_BASELINE again */
  POST_NUM_STATES,
};

static void
fw_version_cb (FpDevice *dev, gchar *firmware, gpointer ssm, GError *err)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  if (err)
    {
      /* the firmware sometimes stops answering altogether (seen after long
       * multi-touch sessions); a USB reset brings it back */
      if (!self->did_reset &&
          (g_error_matches (err, G_IO_ERROR, G_IO_ERROR_TIMED_OUT) ||
           g_error_matches (err, G_IO_ERROR, G_IO_ERROR_HOST_UNREACHABLE)))
        {
          GError *rerr = NULL;

          self->did_reset = TRUE;
          fp_warn ("sensor is not answering (%s); resetting it over USB", err->message);
          g_error_free (err);
          if (!g_usb_device_reset (fpi_device_get_usb_device (dev), &rerr))
            {
              fpi_ssm_mark_failed (ssm, rerr);
              return;
            }
          fpi_ssm_jump_to_state (ssm, ACTIVATE_NOP);
          return;
        }
      fpi_ssm_mark_failed (ssm, err);
      return;
    }
  fp_dbg ("Device firmware: \"%s\"", firmware);
  if (strstr (firmware, "_IAP_"))
    {
      /* bootloader mode: the application must be restored before anything else
       * (the sensor lands here after an application crash) */
      FPI_DEVICE_GOODIXTLS534B (dev)->in_iap = TRUE;
      fpi_ssm_mark_completed (ssm);
      return;
    }
  fpi_ssm_next_state (ssm);
}

static void
activate_run_state (FpiSsm *ssm, FpDevice *dev)
{
  switch (fpi_ssm_get_cur_state (ssm))
    {
    case ACTIVATE_NOP:
      goodix_start_read_loop (dev);
      send_raw (dev, GOODIX_CMD_NOP, goodix_534b_nop, sizeof (goodix_534b_nop),
                FALSE, GOODIX_TIMEOUT, cb_tolerant, ssm);
      break;

    case ACTIVATE_FW_VERSION:
      goodix_send_query_firmware_version (dev, fw_version_cb, ssm);
      break;

    case ACTIVATE_PSK_READ_1:
      send_raw (dev, GOODIX_CMD_PRESET_PSK_READ, goodix_534b_psk_read_1,
                sizeof (goodix_534b_psk_read_1), TRUE, GOODIX_TIMEOUT, cb_tolerant, ssm);
      break;

    case ACTIVATE_PSK_READ_2:
      send_raw (dev, GOODIX_CMD_PRESET_PSK_READ, goodix_534b_psk_read_2,
                sizeof (goodix_534b_psk_read_2), TRUE, GOODIX_TIMEOUT, cb_tolerant, ssm);
      break;

    case ACTIVATE_PSK_READ_3:
      send_raw (dev, GOODIX_CMD_PRESET_PSK_READ, goodix_534b_psk_read_3,
                sizeof (goodix_534b_psk_read_3), TRUE, GOODIX_TIMEOUT, cb_tolerant, ssm);
      break;

    case ACTIVATE_RESET:
      send_raw (dev, GOODIX_CMD_RESET, goodix_534b_reset, sizeof (goodix_534b_reset),
                TRUE, 3000, cb_strict, ssm);
      break;

    case ACTIVATE_READ_REG:
      send_raw (dev, GOODIX_CMD_READ_SENSOR_REGISTER, goodix_534b_read_reg,
                sizeof (goodix_534b_read_reg), TRUE, GOODIX_TIMEOUT, cb_tolerant, ssm);
      break;

    case ACTIVATE_READ_OTP:
      send_raw (dev, GOODIX_CMD_READ_OTP, goodix_534b_read_otp,
                sizeof (goodix_534b_read_otp), TRUE, GOODIX_TIMEOUT, cb_tolerant, ssm);
      break;
    }
}

static void
cb_lift_then_baseline (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  if (err)
    {
      if (!g_error_matches (err, G_IO_ERROR, G_IO_ERROR_TIMED_OUT))
        {
          fpi_ssm_mark_failed (ssm, err);
          return;
        }
      g_error_free (err);
    }
  fpi_ssm_jump_to_state (ssm, POST_BASELINE);
}

static void
on_baseline_image (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);
  guint16 *px = NULL;

  if (err)
    {
      fpi_ssm_mark_failed (ssm, err);
      return;
    }
  px = decode_frame (data, len);
  if (!px || frame_stddev (px) > GARBAGE_STDDEV)
    {
      g_free (px);
      if (!self->baseline_retried)
        {
          /* the finger-up wait is short; maybe a finger was still on the sensor */
          fp_warn ("invalid calibration frame; waiting for the finger to lift and retrying");
          self->baseline_retried = TRUE;
          fpi_ssm_jump_to_state (ssm, POST_WAIT_LIFT);
          return;
        }
      fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                          "invalid calibration frame"));
      return;
    }
  fp_dbg ("calibration frame stddev %.0f", frame_stddev (px));
  g_free (self->baseline);
  self->baseline = px;
  /* last regular state: POST_WAIT_LIFT is only entered by jumping to it */
  fpi_ssm_mark_completed (ssm);
}

static void
post_tls_run_state (FpiSsm *ssm, FpDevice *dev)
{
  switch (fpi_ssm_get_cur_state (ssm))
    {
    case POST_UPLOAD_CONFIG:
      send_raw (dev, GOODIX_CMD_UPLOAD_CONFIG_MCU, goodix_534b_config,
                sizeof (goodix_534b_config), TRUE, 3000, cb_tolerant, ssm);
      break;

    case POST_C4:
      send_raw (dev, 0xc4, goodix_534b_c4, sizeof (goodix_534b_c4),
                FALSE, GOODIX_TIMEOUT, cb_tolerant, ssm);
      break;

    case POST_D2:
      send_raw (dev, 0xd2, goodix_534b_d2, sizeof (goodix_534b_d2),
                FALSE, GOODIX_TIMEOUT, cb_tolerant, ssm);
      break;

    case POST_QUERY_MCU:
      send_raw (dev, GOODIX_CMD_QUERY_MCU_STATE, goodix_534b_query_mcu,
                sizeof (goodix_534b_query_mcu), FALSE, GOODIX_TIMEOUT, cb_strict, ssm);
      break;

    case POST_FDT_MODE:
      send_raw (dev, GOODIX_CMD_MCU_SWITCH_TO_FDT_MODE, goodix_534b_fdt_mode,
                sizeof (goodix_534b_fdt_mode), TRUE, 3000, cb_strict, ssm);
      break;

    case POST_FDT_UP:
      send_raw (dev, GOODIX_CMD_MCU_SWITCH_TO_FDT_UP, goodix_534b_fdt_up,
                sizeof (goodix_534b_fdt_up), TRUE, OPEN_FDT_UP_TIMEOUT_MS, cb_fdt_up, ssm);
      break;

    case POST_WAIT_LIFT:
      /* only reached when the calibration frame was unusable with a finger on */
      send_raw (dev, GOODIX_CMD_MCU_SWITCH_TO_FDT_UP, goodix_534b_fdt_up,
                sizeof (goodix_534b_fdt_up), TRUE, OPEN_LIFT_TIMEOUT_MS, cb_lift_then_baseline, ssm);
      break;

    case POST_BASELINE:
      goodix_tls_read_image_payload (dev, goodix_534b_get_baseline,
                                     sizeof (goodix_534b_get_baseline),
                                     IMAGE_TIMEOUT_MS, on_baseline_image, ssm);
      break;
    }
}

/* ---- IAP recovery: replay the Windows driver's write/check/reset sequence ---- */

enum recovery_states {
  RECOVERY_WRITE,
  RECOVERY_CHECK,
  RECOVERY_NUM_STATES,
};

static void
recovery_write_cb (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  if (err)
    {
      fpi_ssm_mark_failed (ssm, err);
      return;
    }
  if (!data || len < 1 || data[0] != 0x01)
    {
      fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                          "recovery: write_firmware at %u rejected",
                                                          self->recovery_offset));
      return;
    }
  self->recovery_offset += GOODIX_534B_RECOVERY_CHUNK;
  if (self->recovery_offset < sizeof (goodix_534b_recovery_blob))
    fpi_ssm_jump_to_state (ssm, RECOVERY_WRITE);
  else
    fpi_ssm_next_state (ssm);
}

static void
recovery_check_cb (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  if (err)
    {
      fpi_ssm_mark_failed (ssm, err);
      return;
    }
  if (!data || len < 1 || data[0] != 0x01)
    {
      fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                          "recovery: check_firmware rejected"));
      return;
    }
  fpi_ssm_next_state (ssm);
}

/* The bootloader accepts the firmware only with an HMAC that depends on the sensor's
 * PSK: pmk = SHA-256 of the TLS-PSK premaster secret (len, zeros, len, psk),
 * k = HMAC(pmk, bytes 1..64), value = HMAC(k, firmware). For the key the Windows
 * driver had paired during development this gives exactly the value captured from
 * it; goodix-fp-dump uses the same construction for its all-zero key. */
static void
recovery_firmware_hmac (const guint8 *psk, guint8 *out)
{
  guint8 premaster[2 * (2 + GOODIX_534B_PSK_LEN)] = { 0 };
  guint8 pmk[32], key[32], mod[64];
  gsize len = sizeof (pmk);
  g_autoptr(GChecksum) sha = g_checksum_new (G_CHECKSUM_SHA256);
  GHmac *hmac;
  guint i;

  premaster[1] = GOODIX_534B_PSK_LEN;
  premaster[2 + GOODIX_534B_PSK_LEN + 1] = GOODIX_534B_PSK_LEN;
  memcpy (premaster + 2 + GOODIX_534B_PSK_LEN + 2, psk, GOODIX_534B_PSK_LEN);
  g_checksum_update (sha, premaster, sizeof (premaster));
  g_checksum_get_digest (sha, pmk, &len);

  for (i = 0; i < sizeof (mod); i++)
    mod[i] = i + 1;
  hmac = g_hmac_new (G_CHECKSUM_SHA256, pmk, sizeof (pmk));
  g_hmac_update (hmac, mod, sizeof (mod));
  len = sizeof (key);
  g_hmac_get_digest (hmac, key, &len);
  g_hmac_unref (hmac);

  hmac = g_hmac_new (G_CHECKSUM_SHA256, key, sizeof (key));
  g_hmac_update (hmac, goodix_534b_recovery_blob, sizeof (goodix_534b_recovery_blob));
  len = 32;
  g_hmac_get_digest (hmac, out, &len);
  g_hmac_unref (hmac);
  memset (premaster, 0, sizeof (premaster));
  memset (pmk, 0, sizeof (pmk));
  memset (key, 0, sizeof (key));
}

static void
recovery_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case RECOVERY_WRITE:
      {
        guint off = self->recovery_offset;
        guint len = MIN (GOODIX_534B_RECOVERY_CHUNK, sizeof (goodix_534b_recovery_blob) - off);
        guint8 *body = g_malloc (12 + len);
        guint32 hdr[3] = { GUINT32_TO_LE (off), GUINT32_TO_LE (len),
                           GUINT32_TO_LE (GOODIX_534B_RECOVERY_NUMBER) };

        memcpy (body, hdr, 12);
        memcpy (body + 12, goodix_534b_recovery_blob + off, len);
        if (off == 0)
          fp_warn ("sensor is in its IAP bootloader; restoring the application firmware");
        goodix_send_protocol (dev, 0xf0, body, 12 + len, g_free, TRUE, 3000, TRUE,
                              goodix_receive_default,
                              g_memdup2 (&(GoodixCallbackInfo){ G_CALLBACK (recovery_write_cb), ssm },
                                         sizeof (GoodixCallbackInfo)));
        break;
      }

    case RECOVERY_CHECK:
      recovery_firmware_hmac (self->psk, self->recovery_hmac);
      send_raw (dev, 0xf4, self->recovery_hmac, sizeof (self->recovery_hmac),
                TRUE, 5000, recovery_check_cb, ssm);
      break;

    }
}

static void
open_failed (FpDevice *dev, GError *error);

/* Fired after the failed open has been reported: the soft MCU reset makes the sensor
 * drop off the bus, and libfprint must not see that while the open task's deferred
 * return is still pending (it dereferences the device after fprintd released it). */
static void
recovery_reset_sent (FpDevice *dev, gpointer user_data, GError *error)
{
  GError *err = NULL;

  if (error)
    {
      fp_warn ("recovery: reset failed: %s", error->message);
      g_error_free (error);
    }
  goodix_dev_deinit (dev, &err);
  g_clear_error (&err);
}

static void
recovery_reset_timeout (FpDevice *dev, gpointer user_data)
{
  guint8 *pkt;
  guint32 pkt_len;

  goodix_encode_protocol (GOODIX_CMD_RESET, (const guint8 *) "\x02\x32", 2, TRUE,
                          FALSE, &pkt, &pkt_len);
  goodix_send_pack (dev, GOODIX_FLAGS_MSG_PROTOCOL, pkt, pkt_len, g_free,
                    recovery_reset_sent, NULL);
}

static void
recovery_complete (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  if (error)
    {
      open_failed (dev, error);
      return;
    }
  fp_warn ("application firmware restored; the sensor will reboot and re-enumerate, retry the operation");
  fpi_device_open_complete (dev, fpi_device_error_new_msg (FP_DEVICE_ERROR_BUSY,
                                                           "sensor was in bootloader mode and has been restored; "
                                                           "it is reconnecting, please retry"));
  fpi_device_add_timeout (dev, 300, recovery_reset_timeout, NULL, NULL);
}

static void
open_failed (FpDevice *dev, GError *error)
{
  GError *e2 = NULL;

  fp_err ("open failed: %s", error->message);
  goodix_dev_deinit (dev, &e2);
  g_clear_error (&e2);
  fpi_device_open_complete (dev, error);
}

static void
post_tls_complete (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  if (error)
    {
      open_failed (dev, error);
      return;
    }
  fp_dbg ("open took %" G_GINT64_FORMAT " ms",
          (g_get_monotonic_time () - self->open_started) / 1000);
  fpi_device_open_complete (dev, NULL);
}

static void
tls_done (FpDevice *dev, gpointer user_data, GError *error)
{
  if (error)
    {
      open_failed (dev, error);
      return;
    }
  fpi_ssm_start (fpi_ssm_new (dev, post_tls_run_state, POST_NUM_STATES),
                 post_tls_complete);
}

static void
activate_complete (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  if (error)
    {
      open_failed (dev, error);
      return;
    }
  if (self->in_iap)
    {
      self->in_iap = FALSE;
      self->recovery_offset = 0;
      fpi_ssm_start (fpi_ssm_new (dev, recovery_run_state, RECOVERY_NUM_STATES),
                     recovery_complete);
      return;
    }
  goodix_tls_init (dev, tls_done, NULL);
}

/* Read this sensor's PSK: either the 32 raw bytes or 64 hex digits (whitespace
 * and a trailing newline are ignored). Without a key file the all-zero key is
 * used, which is what goodix-534b/tools/gx534b-provision.py writes to the sensor. */
static gboolean
load_psk (FpDevice *dev, GError **error)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);
  const gchar *path = g_getenv (GOODIX_534B_PSK_FILE_ENV);
  g_autofree gchar *text = NULL;
  g_autoptr(GError) read_error = NULL;
  guint8 psk[GOODIX_534B_PSK_LEN];
  gsize length = 0, n = 0, i;
  int high = -1;

  if (!path || !*path)
    path = GOODIX_534B_PSK_FILE;
  if (!g_file_get_contents (path, &text, &length, &read_error))
    {
      if (!g_error_matches (read_error, G_FILE_ERROR, G_FILE_ERROR_NOENT))
        {
          g_propagate_error (error, fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                              "cannot read the sensor PSK from %s (%s)",
                                                              path, read_error->message));
          return FALSE;
        }
      fp_dbg ("no key file %s: using the all-zero PSK of a provisioned sensor", path);
      memset (self->psk, 0, sizeof (self->psk));
      goodix_tls_set_psk (dev, self->psk, sizeof (self->psk));
      return TRUE;
    }
  if (length == sizeof (psk))
    {
      memcpy (psk, text, sizeof (psk));
      n = sizeof (psk);
    }
  else
    {
      for (i = 0; i < length; i++)
        {
          int digit = g_ascii_xdigit_value (text[i]);

          if (digit < 0)
            {
              if (g_ascii_isspace (text[i]) && high < 0)
                continue;
              n = 0;
              break;
            }
          if (high < 0)
            {
              high = digit;
              continue;
            }
          if (n == sizeof (psk))
            {
              n = 0;
              break;
            }
          psk[n++] = high << 4 | digit;
          high = -1;
        }
      if (high >= 0)
        n = 0;
    }
  memset (text, 0, length);
  if (n != sizeof (psk))
    {
      g_propagate_error (error, fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                          "%s must hold a %d-byte PSK as %d hex "
                                                          "digits or as raw bytes",
                                                          path, GOODIX_534B_PSK_LEN,
                                                          2 * GOODIX_534B_PSK_LEN));
      return FALSE;
    }
  memcpy (self->psk, psk, sizeof (psk));
  goodix_tls_set_psk (dev, self->psk, sizeof (self->psk));
  memset (psk, 0, sizeof (psk));
  return TRUE;
}

static void
dev_open (FpDevice *dev)
{
  GError *error = NULL;

  if (!load_psk (dev, &error))
    {
      fpi_device_open_complete (dev, error);
      return;
    }
  if (!goodix_dev_init (dev, &error))
    {
      fpi_device_open_complete (dev, error);
      return;
    }
  FPI_DEVICE_GOODIXTLS534B (dev)->did_reset = FALSE;
  FPI_DEVICE_GOODIXTLS534B (dev)->baseline_retried = FALSE;
  FPI_DEVICE_GOODIXTLS534B (dev)->open_started = g_get_monotonic_time ();
  fpi_ssm_start (fpi_ssm_new (dev, activate_run_state, ACTIVATE_NUM_STATES),
                 activate_complete);
}

static void
do_close (FpDevice *dev)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);
  GError *error = NULL;

  self->close_pending = FALSE;

  goodix_dev_deinit (dev, &error);
  g_clear_pointer (&self->baseline, g_free);
  g_clear_pointer (&self->finger, g_free);
  g_clear_pointer (&self->probe, g_free);
  /* a touch that was still waiting for the lift cannot complete after deinit */
  self->touch_active = FALSE;
  self->touch_pending = FALSE;
  fpi_device_close_complete (dev, error);
}

/* fprintd may close as soon as the result is reported, while the touch is still
 * waiting for the finger to lift; let that finish first (at most one poll). */
static void
dev_close (FpDevice *dev)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  if (self->touch_active)
    {
      fp_dbg ("close requested during a touch; deferring");
      self->close_pending = TRUE;
      return;
    }
  do_close (dev);
}

/* ---- one touch: wait, capture, match right away, then wait for the lift -------- */

/* The frame captured by the finger-down event itself is not settled yet, and a new
 * capture needs an fdt_up/fdt_down re-arm (0x34 is answered only when the finger
 * leaves, so only its ACK is awaited there). */
enum touch_states {
  TOUCH_FDT_DOWN,        /* poll until a finger is present */
  TOUCH_REARM_1,         /* 0x34 ack */
  TOUCH_FDT_DOWN_1,      /* 0x32: new capture of the settled finger */
  TOUCH_IMG_1,
  TOUCH_DECIDE_1,        /* verify/identify: match right away */
  TOUCH_REARM_2,         /* second chance while the finger is still down */
  TOUCH_FDT_DOWN_2,
  TOUCH_IMG_2,
  TOUCH_DECIDE_2,
  TOUCH_LIFT_UP,         /* 0x34 answers when the finger is gone */
  TOUCH_LIFT_POLL,
  TOUCH_NUM_STATES,
};

static gboolean
check_cancelled (FpDevice *dev, FpiSsm *ssm)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  if (self->close_pending)
    {
      fpi_ssm_mark_failed (ssm, g_error_new (G_IO_ERROR, G_IO_ERROR_CANCELLED, "closing"));
      return TRUE;
    }
  if (self->action_done || !fpi_device_action_is_cancelled (dev))
    return FALSE;
  fpi_ssm_mark_failed (ssm, g_error_new (G_IO_ERROR, G_IO_ERROR_CANCELLED, "cancelled"));
  return TRUE;
}

static void
on_fdt_down (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  if (err)
    {
      gboolean no_ack = g_error_matches (err, G_IO_ERROR, G_IO_ERROR_HOST_UNREACHABLE);

      if (no_ack || g_error_matches (err, G_IO_ERROR, G_IO_ERROR_TIMED_OUT))
        {
          g_error_free (err);
          self->no_ack = no_ack ? self->no_ack + 1 : 0;
          if (self->no_ack >= NO_ACK_LIMIT)
            {
              fp_warn ("sensor stopped answering while waiting for a finger");
              fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                                  "sensor stopped answering; it will be reset on the next use"));
              return;
            }
          if (!check_cancelled (dev, ssm))
            fpi_ssm_jump_to_state (ssm, TOUCH_FDT_DOWN);
          return;
        }
      fpi_ssm_mark_failed (ssm, err);
      return;
    }
  self->no_ack = 0;
  if (fdt_finger_down (data, len))
    {
      fp_dbg ("finger down");
      fpi_device_report_finger_status_changes (dev, FP_FINGER_STATUS_PRESENT, FP_FINGER_STATUS_NEEDED);
      fpi_ssm_next_state (ssm);
    }
  else if (!check_cancelled (dev, ssm))
    {
      fpi_ssm_jump_to_state (ssm, TOUCH_FDT_DOWN);
    }
}

/* re-armed fdt_down: capture while the finger is still there; if it is already gone,
 * the first round still reads the frame from the finger-down event, the second
 * round decides on what it has */
static void
on_fdt_down_rearmed (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);
  gboolean first = fpi_ssm_get_cur_state (ssm) == TOUCH_FDT_DOWN_1;
  gboolean down = FALSE;

  if (err)
    {
      if (!g_error_matches (err, G_IO_ERROR, G_IO_ERROR_TIMED_OUT) &&
          !g_error_matches (err, G_IO_ERROR, G_IO_ERROR_HOST_UNREACHABLE))
        {
          fpi_ssm_mark_failed (ssm, err);
          return;
        }
      g_error_free (err);
    }
  else
    {
      down = fdt_finger_down (data, len);
    }
  if (down || (first && !self->probe))
    fpi_ssm_next_state (ssm);                 /* capture */
  else
    fpi_ssm_jump_to_state (ssm, first ? TOUCH_DECIDE_1 : TOUCH_DECIDE_2);
}

static void
on_finger_image (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);
  guint16 *px;

  if (err)
    {
      fpi_ssm_mark_failed (ssm, err);
      return;
    }
  px = decode_frame (data, len);
  if (!px)
    {
      fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                          "short image frame"));
      return;
    }
  fp_dbg ("finger frame stddev %.0f", frame_stddev (px));
  g_free (self->finger);
  self->finger = px;
  fpi_ssm_next_state (ssm);
}

static void
on_lift_poll (FpDevice *dev, guint8 *data, guint16 len, gpointer ssm, GError *err)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);
  gboolean down = FALSE;

  if (err)
    {
      if (!g_error_matches (err, G_IO_ERROR, G_IO_ERROR_TIMED_OUT) &&
          !g_error_matches (err, G_IO_ERROR, G_IO_ERROR_HOST_UNREACHABLE))
        {
          fpi_ssm_mark_failed (ssm, err);
          return;
        }
      g_error_free (err);   /* no data frame: no finger */
    }
  else
    {
      down = fdt_finger_down (data, len);
    }

  self->lift_clear = down ? 0 : self->lift_clear + 1;
  if (self->lift_clear >= LIFT_CLEAR_POLLS)
    {
      if (!self->action_done || fpi_device_get_current_action (dev) == FPI_DEVICE_ACTION_ENROLL)
        fpi_device_report_finger_status_changes (dev, FP_FINGER_STATUS_NONE, FP_FINGER_STATUS_PRESENT);
      fpi_ssm_next_state (ssm);
    }
  else if (!check_cancelled (dev, ssm))
    {
      fpi_ssm_jump_to_state (ssm, TOUCH_LIFT_UP);
    }
}

/* ---- matching and reporting ------------------------------------------------- */

static void
report_fail (FpDevice *dev)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);
  FpiDeviceAction action = fpi_device_get_current_action (dev);

  if (self->action_done)
    return;
  self->action_done = TRUE;
  if (action == FPI_DEVICE_ACTION_VERIFY)
    {
      fpi_device_verify_report (dev, FPI_MATCH_FAIL, NULL, NULL);
      fpi_device_verify_complete (dev, NULL);
    }
  else if (action == FPI_DEVICE_ACTION_IDENTIFY)
    {
      fpi_device_identify_report (dev, NULL, NULL, NULL);
      fpi_device_identify_complete (dev, NULL);
    }
}

/* Match self->probe for the current verify/identify action. Reports and completes
 * the action on a match, or on a miss when @last; returns TRUE when reported. */
static gboolean
match_and_report (FpDevice *dev, gboolean last)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);
  FpiDeviceAction action = fpi_device_get_current_action (dev);

  if (action == FPI_DEVICE_ACTION_VERIFY)
    {
      g_autoptr(GVariant) keep = NULL;
      FpPrint *print = NULL;
      const gint8 *views;
      int n_views = 0, n_all, n_learned;
      g_autofree gchar *path = NULL;
      g_autofree gint8 *all = NULL;
      float score;

      fpi_device_get_verify_data (dev, &print);
      views = template_views (print, &n_views, &keep);
      if (!views)
        {
          self->action_done = TRUE;
          fpi_device_verify_complete (dev, fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                                     "print is not a goodixtls534b template"));
          return TRUE;
        }
      path = learned_path (views, n_views);
      all = all_views (views, n_views, path, &n_all, &n_learned);
      score = gx534b_match (self->probe, all, n_all);
      self->last_score = score;
      fp_dbg ("verify: score %.2f over %d views (%d learned, threshold %.2f)%s",
              score, n_all, n_learned, GX534B_MATCH_THRESHOLD, last ? " [2nd frame]" : "");
      if (score >= GX534B_MATCH_THRESHOLD)
        {
          if (score < LEARN_BELOW)
            learn_view (path, all, n_views, n_learned, self->probe);
          self->action_done = TRUE;
          fpi_device_verify_report (dev, FPI_MATCH_SUCCESS, NULL, NULL);
          fpi_device_verify_complete (dev, NULL);
          return TRUE;
        }
    }
  else if (action == FPI_DEVICE_ACTION_IDENTIFY)
    {
      GPtrArray *prints = NULL;
      FpPrint *best = NULL;
      float best_score = 0;
      g_autofree gchar *best_path = NULL;
      g_autofree gint8 *best_all = NULL;
      int best_n_views = 0, best_n_learned = 0;

      fpi_device_get_identify_data (dev, &prints);
      for (guint i = 0; prints && i < prints->len; i++)
        {
          g_autoptr(GVariant) keep = NULL;
          FpPrint *print = g_ptr_array_index (prints, i);
          int n_views = 0, n_all, n_learned;
          const gint8 *views = template_views (print, &n_views, &keep);
          gchar *path;
          gint8 *all;
          float score;

          if (!views)
            continue;
          path = learned_path (views, n_views);
          all = all_views (views, n_views, path, &n_all, &n_learned);
          score = gx534b_match (self->probe, all, n_all);
          fp_dbg ("identify: print %u score %.2f over %d views (%d learned)%s",
                  i, score, n_all, n_learned, last ? " [2nd frame]" : "");
          if (score > best_score)
            {
              best_score = score; best = print;
              g_free (best_path); best_path = path;
              g_free (best_all); best_all = all;
              best_n_views = n_views; best_n_learned = n_learned;
            }
          else
            {
              g_free (path); g_free (all);
            }
        }
      self->last_score = best_score;
      if (best && best_score >= GX534B_MATCH_THRESHOLD)
        {
          if (best_score < LEARN_BELOW)
            learn_view (best_path, best_all, best_n_views, best_n_learned, self->probe);
          self->action_done = TRUE;
          fpi_device_identify_report (dev, best, NULL, NULL);
          fpi_device_identify_complete (dev, NULL);
          return TRUE;
        }
    }
  else
    {
      return FALSE;   /* enroll: nothing to match */
    }

  if (last)
    {
      report_fail (dev);
      return TRUE;
    }
  return FALSE;
}

static void
touch_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case TOUCH_FDT_DOWN:
      send_raw (dev, GOODIX_CMD_MCU_SWITCH_TO_FDT_DOWN, goodix_534b_fdt_down,
                sizeof (goodix_534b_fdt_down), TRUE, FDT_WAIT_TIMEOUT_MS,
                on_fdt_down, ssm);
      break;

    case TOUCH_IMG_1:
    case TOUCH_IMG_2:
      goodix_tls_read_image_payload (dev, goodix_534b_get_image,
                                     sizeof (goodix_534b_get_image),
                                     IMAGE_TIMEOUT_MS, on_finger_image, ssm);
      break;

    case TOUCH_DECIDE_1:
    case TOUCH_DECIDE_2:
      {
        gboolean last = fpi_ssm_get_cur_state (ssm) == TOUCH_DECIDE_2;
        gboolean new_frame = self->finger != NULL;

        if (new_frame)
          {
            if (!self->probe)
              self->probe = g_malloc (GX534B_VIEW_PIXELS * sizeof (float));
            gx534b_prep_view (self->finger, self->baseline, self->probe);
            g_clear_pointer (&self->finger, g_free);
          }
        if (fpi_device_get_current_action (dev) == FPI_DEVICE_ACTION_ENROLL || self->action_done)
          {
            /* enrollment keeps the later frame and reports after the lift */
            if (last)
              fpi_ssm_jump_to_state (ssm, TOUCH_LIFT_UP);
            else
              fpi_ssm_next_state (ssm);
            break;
          }
        if (!new_frame)
          report_fail (dev);                 /* nothing new to match: it is a miss */
        else
          match_and_report (dev, last);
        self->lift_clear = 0;
        if (self->action_done || last)
          fpi_ssm_jump_to_state (ssm, TOUCH_LIFT_UP);
        else
          fpi_ssm_next_state (ssm);
        break;
      }

    case TOUCH_REARM_1:
    case TOUCH_REARM_2:
      /* ack only: the data frame of 0x34 comes when the finger leaves */
      send_raw (dev, GOODIX_CMD_MCU_SWITCH_TO_FDT_UP, goodix_534b_fdt_up,
                sizeof (goodix_534b_fdt_up), FALSE, FDT_UP_TIMEOUT_MS, cb_fdt_up, ssm);
      break;

    case TOUCH_FDT_DOWN_1:
    case TOUCH_FDT_DOWN_2:
      send_raw (dev, GOODIX_CMD_MCU_SWITCH_TO_FDT_DOWN, goodix_534b_fdt_down,
                sizeof (goodix_534b_fdt_down), TRUE, FDT_POLL_TIMEOUT_MS,
                on_fdt_down_rearmed, ssm);
      break;

    case TOUCH_LIFT_UP:
      send_raw (dev, GOODIX_CMD_MCU_SWITCH_TO_FDT_UP, goodix_534b_fdt_up,
                sizeof (goodix_534b_fdt_up), TRUE, FDT_UP_TIMEOUT_MS, cb_fdt_up, ssm);
      break;

    case TOUCH_LIFT_POLL:
      send_raw (dev, GOODIX_CMD_MCU_SWITCH_TO_FDT_DOWN, goodix_534b_fdt_down,
                sizeof (goodix_534b_fdt_down), TRUE, FDT_POLL_TIMEOUT_MS,
                on_lift_poll, ssm);
      break;
    }
}

static void touch_complete (FpiSsm *ssm, FpDevice *dev, GError *error);

static void
touch_start (FpDevice *dev)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  self->touch_active = TRUE;
  self->touch_pending = FALSE;
  self->close_pending = FALSE;
  self->action_done = FALSE;
  self->lift_clear = 0;
  self->no_ack = 0;
  g_clear_pointer (&self->finger, g_free);
  fpi_device_report_finger_status_changes (dev, FP_FINGER_STATUS_NEEDED, FP_FINGER_STATUS_NONE);
  fpi_ssm_start (fpi_ssm_new (dev, touch_run_state, TOUCH_NUM_STATES), touch_complete);
}

/* an action may start while the previous touch is still waiting for the lift */
static void
touch_request (FpDevice *dev)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  if (self->touch_active)
    self->touch_pending = TRUE;
  else
    touch_start (dev);
}

static void
enroll_touch_done (FpDevice *dev)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);
  gint8 q[GX534B_VIEW_PIXELS];
  FpPrint *print = NULL;

  gx534b_quantize (self->probe, q);
  g_byte_array_append (self->enroll_views, (const guint8 *) q, sizeof (q));
  self->enroll_stage++;
  fp_dbg ("enroll: view %d/%d", self->enroll_stage, ENROLL_STAGES);
  fpi_device_enroll_progress (dev, self->enroll_stage, NULL, NULL);

  if (self->enroll_stage < ENROLL_STAGES)
    {
      touch_start (dev);
      return;
    }

  fpi_device_get_enroll_data (dev, &print);
  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, FALSE);
  g_object_set (print, "fpi-data", template_new (self->enroll_views, self->enroll_stage), NULL);
  g_clear_pointer (&self->enroll_views, g_byte_array_unref);
  self->action_done = TRUE;
  fpi_device_enroll_complete (dev, g_object_ref (print), NULL);
}

static void
touch_complete (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  self->touch_active = FALSE;
  if (self->close_pending)
    {
      /* verify/identify already reported; fprintd closed the device meanwhile */
      g_clear_error (&error);
      self->touch_pending = FALSE;
      do_close (dev);
      return;
    }
  if (error)
    {
      fp_dbg ("touch ended with: %s", error->message);
      if (self->action_done)
        g_error_free (error);
      else
        {
          g_clear_pointer (&self->enroll_views, g_byte_array_unref);
          fpi_device_action_error (dev, error);
        }
    }
  else if (fpi_device_get_current_action (dev) == FPI_DEVICE_ACTION_ENROLL && !self->action_done)
    {
      enroll_touch_done (dev);
      return;   /* enroll_touch_done starts the next touch itself */
    }
  else if (!self->action_done)
    {
      report_fail (dev);
    }

  if (self->touch_pending)
    touch_start (dev);
}

static void
dev_enroll (FpDevice *dev)
{
  FpiDeviceGoodixTls534b *self = FPI_DEVICE_GOODIXTLS534B (dev);

  g_clear_pointer (&self->enroll_views, g_byte_array_unref);
  self->enroll_views = g_byte_array_new ();
  self->enroll_stage = 0;
  touch_request (dev);
}

static void
dev_verify (FpDevice *dev)
{
  touch_request (dev);
}

static void
dev_identify (FpDevice *dev)
{
  touch_request (dev);
}

/* ---- class -------------------------------------------------------------- */

static void
fpi_device_goodixtls534b_init (FpiDeviceGoodixTls534b *self)
{
}

static void
fpi_device_goodixtls534b_class_init (FpiDeviceGoodixTls534bClass *class)
{
  FpiDeviceGoodixTlsClass *gx_class = FPI_DEVICE_GOODIXTLS_CLASS (class);
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (class);

  gx_class->interface = GOODIX_534B_INTERFACE;
  gx_class->ep_in = GOODIX_534B_EP_IN;
  gx_class->ep_out = GOODIX_534B_EP_OUT;
  gx_class->psk = NULL;      /* per unit: read from GOODIX_534B_PSK_FILE at open */
  gx_class->psk_len = 0;

  dev_class->id = "goodixtls534b";
  dev_class->full_name = "Goodix TLS Fingerprint Sensor 534b (Dell MS819)";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->id_table = id_table;
  dev_class->nr_enroll_stages = ENROLL_STAGES;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  /* a tiny capacitive sensor in a mouse does not overheat */
  dev_class->temp_hot_seconds = -1;

  dev_class->open = dev_open;
  dev_class->close = dev_close;
  dev_class->enroll = dev_enroll;
  dev_class->verify = dev_verify;
  dev_class->identify = dev_identify;

  fpi_device_class_auto_initialize_features (dev_class);
}
