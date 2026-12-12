# libfprint driver for the Goodix 27c6:534b (Dell MS819 fingerprint mouse)

A working Linux driver for the Goodix fingerprint sensor built into the Dell MS819
mouse, as a fork of [libfprint](https://gitlab.freedesktop.org/libfprint/libfprint)
1.94.100. It talks the sensor's TLS-PSK protocol, captures and decrypts images, and
authenticates through fprintd with its own matcher — the sensor is far too small
(108×88 px, ≈5.4×4.4 mm) for libfprint's minutiae matcher. The sensor can be set up
from Linux alone; no Windows install is needed.

Status (tested on Fedora 44, fprintd 1.94.5):

| step | result |
|---|---|
| key provisioning from Linux (`gx534b-provision.py`) | works, done on one mouse |
| `fprintd-enroll` (24 touches) | completes |
| `fprintd-verify`, enrolled finger | match, score ≈0.86 |
| `fprintd-verify`, other finger | no match, score ≈0.21 |
| Plasma lock screen unlock | first touch, score ≈0.73 (`kde-fingerprint` → `fingerprint-auth` → `pam_fprintd`) |
| Plasma Login Manager | empty password + touch, score ≈0.63 (sequential PAM stack, see below) |
| PAM | `authselect enable-feature with-fingerprint` (Fedora) |

Everything here was reverse engineered from the Windows driver and USB captures,
without documentation or help from Goodix. The sensor's firmware image, as the
Windows driver uploads it, is included and replayed unchanged. Read the caveats below
before relying on it.

## Build and install

```sh
git clone https://github.com/mattu77/libfprint-goodix-534b
cd libfprint-goodix-534b
meson setup build --prefix=/usr/local -Ddrivers=goodixtls534b \
    -Dudev_rules=disabled -Dudev_hwdb=disabled -Ddoc=false -Dinstalled-tests=false
ninja -C build
sudo ninja -C build install
```

Dependencies (Fedora names): `meson ninja-build gcc glib2-devel libgusb-devel
nss-devel pixman-devel openssl-devel gobject-introspection-devel libgudev-devel`.

### The sensor key

The sensor encrypts everything over TLS-PSK and every mouse has its own key, created
when the Windows driver first pairs with it. There are two ways to give the driver a
key it can use.

**Provision the sensor from Linux.** `goodix-534b/tools/gx534b-provision.py` replaces
the sensor's key with the all-zero key, which the driver uses when it finds no key
file. No Windows install is needed:

```sh
sudo systemctl stop fprintd
sudo goodix-534b/tools/gx534b-provision.py
```

The key can only be written in the sensor's bootloader, so the tool erases the
application firmware, writes the key, flashes the firmware again and resets the
sensor, which is what the Windows driver does when it pairs. It needs `pyusb`,
`--status` only reports the state, and it can be run again if it is interrupted. A
key paired by Windows is lost; Windows pairs again on its own the next time it sees
the mouse, after which the sensor has to be provisioned again for Linux. Read the
caveats below first: this has been done on one unit.

**Or keep the key Windows paired** and put it in
`/etc/libfprint/goodixtls534b.psk` (64 hex digits, or the 32 raw bytes; the
`GOODIX534B_PSK_FILE` environment variable overrides the path):

```sh
sudo install -d -m 755 /etc/libfprint
echo 0123...64-hex-digits...cdef | sudo install -m 600 /dev/stdin /etc/libfprint/goodixtls534b.psk
```

Windows stores that key on the sensor as a DPAPI blob (object `02 00 01 bb`, the
first `0xe4` read of the open sequence). During development it was recovered by
decrypting the blob as SYSTEM on the Windows install that paired the mouse
(`ProtectedData.Unprotect`, LocalMachine scope); the plaintext is the 32-byte PSK.

The sensor returns SHA-256 of its PSK as object `01 00 02 bb` (the third `0xe4`
read, the 32 bytes after the 9-byte header in the debug log), so a key can be checked
before use (`xxd -r -p key.hex | sha256sum`), and `gx534b-provision.py --status`
tells whether the sensor holds the all-zero key. A key that does not match fails the
open with "TLS-PSK handshake failed". `goodix-534b/docs/PROVISIONING.md` has the
protocol details.

Point fprintd at the private library instead of replacing the distro one:

```sh
sudo mkdir -p /etc/systemd/system/fprintd.service.d
printf '[Service]\nEnvironment=LD_LIBRARY_PATH=/usr/local/lib64\n' | \
    sudo tee /etc/systemd/system/fprintd.service.d/override.conf
sudo systemctl daemon-reload && sudo systemctl stop fprintd
fprintd-list "$USER"          # should list "Goodix TLS Fingerprint Sensor 534b"
fprintd-enroll                # 24 touches, ~1 s each, see "Adaptive template and enrollment"
fprintd-verify
sudo authselect enable-feature with-fingerprint   # PAM (Fedora)
```

On Fedora that adds `pam_fprintd` to `system-auth` and `fingerprint-auth`; the Plasma
lock screen uses the `kde-fingerprint` service on top of `fingerprint-auth`, so it picks
it up as well — with one catch. kscreenlocker starts its authenticators when the screen
is woken and never restarts a non-interactive one after it fails, and `pam_fprintd`'s
defaults (30 s × 3 tries) stop listening ~96 s later, so a touch after the monitors have
slept does nothing. Make the lock screen listen until a touch in `/etc/pam.d/kde-fingerprint`:

```
auth  required                    pam_env.so
auth  [success=done default=bad]  pam_fprintd.so timeout=-1 max-tries=-1
auth  required                    pam_deny.so
auth  include                     postlogin
```

In earlier builds that setting could leave the fingerprint silently dead: if the lock
screen's fingerprint client went away while the device was still opening (typically
when the screen was unlocked with the password right after it was woken), every later
claim failed with "Device was already claimed" until fprintd was restarted. The cause
was in this driver: it sent USB data with synchronous transfers, which spin a nested
main loop, and fprintd's client-vanished handler could run inside that loop and wait
for an open that could not finish beneath it. All sends are asynchronous now.

The Plasma 6.8 lock screen also restarts its fingerprint worker right after the first
one has claimed the reader, and the new worker's claim is refused while the first open
is still running (fprintd cannot cancel an open). The open therefore has to be quick:
it takes about 0.5 s and does not wait for a finger resting on the sensor to lift.

`goodix-534b/systemd/` keeps an optional safety net from before the fix, a service
that restarts fprintd at every unlock:

```sh
sudo install -D -m 755 goodix-534b/systemd/fprintd-restart-on-unlock.sh /usr/local/libexec/fprintd-restart-on-unlock.sh
sudo install -m 644 goodix-534b/systemd/fprintd-unlock-restart.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now fprintd-unlock-restart.service
```

If it happens anyway, `sudo systemctl restart fprintd` clears it.

Plasma Login Manager (`plasmalogin`) has no fingerprint authenticator, so
there the sensor can only sit in the sequential stack. Password first, fingerprint only
when the password is empty or wrong (a later module cannot override a failed
`password-auth` substack, hence the explicit lines and the jump), `/etc/pam.d/plasmalogin`:

```
auth  [success=done ignore=ignore default=bad] pam_selinux_permit.so
auth  required                       pam_env.so
auth  required                       pam_faildelay.so delay=2000000
auth  [success=2 default=ignore]     pam_unix.so nullok
auth  [success=done default=ignore]  pam_fprintd.so timeout=10 max-tries=1
auth  required                       pam_deny.so
-auth optional                       pam_gnome_keyring.so
-auth optional                       pam_kwallet5.so
-auth optional                       pam_kwallet.so
auth  include                        postlogin
```

A typed password logs in immediately (and unlocks KWallet); press Enter with an empty
password to get the fingerprint prompt and touch within 10 s.
Logging in by fingerprint cannot unlock KWallet, which needs the password. Without `G_MESSAGES_DEBUG=all` in the
fprintd unit override, fprintd logs nothing about verifications — add it while testing.

Without fprintd: `echo 6 | build/examples/enroll` (6 = right index) and
`build/examples/verify` store the print in `./test-storage.variant`;
`build/examples/img-capture` is not supported (this is not an image device).

## How it works

`libfprint/drivers/goodixtls/`:

- `goodix.c`, `goodixtls.c`, `goodix_proto.c` — message layer and TLS server from the
  [goodix-fp-linux-dev](https://github.com/goodix-fp-linux-dev/libfprint) `goodixtls`
  branch, ported to libfprint 1.94.100 and fixed for this device: `B2` image packs,
  several packs per USB read, a per-device PSK, a handshake that forwards each TLS
  record in its own pack and accepts any number of client packs, raw `MCU_GET_IMAGE`
  payloads. The base class is a plain `FpDevice` here, not an image device.
- `goodix534b.c/.h` — the driver: key from the key file or the all-zero default,
  init sequence, TLS-PSK + `0xD4`, MCU config,
  finger detection by polling `0x32`, two frames per touch, ridge map = frame −
  stored calibration frame (`0x20` param `01`), 24-view enrollment, verify/identify,
  firmware restore from the bootloader.
  Templates are `FPI_PRINT_RAW` byte arrays: `GX534B01 | u16 n_views | u16 pixels |
  int8 views`.
- `gx534b_match.c/.h` — the matcher: band-limited phase-only correlation
  (Ito et al.). Per enrolled view and probe rotation (±12°, 3° steps): POC alignment
  on a 128×128 FFT, crop the common region, BLPOC over the lowest 35 % of the
  spectrum; the peak height is the score, threshold 0.40.

Why not NBIS: a touch of this sensor holds 2–9 real minutiae and bozorth3 needs 10;
every cross-touch score was 0, even with the minimum lowered. Plain correlation does
not separate fingers either (different fingers with parallel ridges score 0.6). BLPOC
measured on this device: same finger with overlapping placement 0.60–0.88, different
finger ≤0.29. Views that do not overlap look like impostors, which is why enrollment
asks for 24 touches that together cover the fingertip.

The protocol notes are in `goodix-534b/docs/` (`FLOW.md` is the current picture,
`PROVISIONING.md` covers the key and firmware, `RE-NOTES.md` and `CALIBRATION.md` are
the earlier reverse-engineering log) and the
Python tools used to get there in `goodix-534b/tools/` (`gxfinal.py` captures a
fingerprint from the command line; `gxcollect.py` collects touches for matcher
experiments).

Polkit prompts (Discover updates, System Settings) and `sudo` need nothing extra:
their PAM services include `system-auth`, where authselect put `pam_fprintd` first.
Verified with `pkexec`: audit `grantors=pam_fprintd`. The fingerprint step runs before
the password there, so a typed password is accepted only once it gives up (30 s × 3
tries by default); touching the sensor with any finger ends the wait.

## Adaptive template and enrollment

A touch that does not overlap any enrolled view scores like a different finger (≈0.2),
so coverage of the fingertip decides the miss rate. Two things help:

- **Enrollment spreads views**: 24 touches; place the finger centred for the first few,
  then deliberately shifted left/right/up/down and tilted, so the views tile the
  fingertip rather than repeat its centre.
- **The template learns**: after a successful verify with a partial-overlap score
  (0.40–0.80) the probe view is saved under `/var/lib/fprint/goodixtls534b-learned/<sha256
  of the template>.bin` (up to 24 views) and used in later matches, so coverage grows
  with use. Views are only ever added after a match, never from failed attempts. Delete
  that file to forget them (it is keyed by the template, so re-enrolling starts fresh).
- Each touch yields two frames; the earlier one is matched too when the later one misses.

## Bootloader (IAP) recovery

After an application crash the sensor reboots into its `MILAN_GM168SEC_IAP_10007`
bootloader and stays there (firmware version query answers, everything else times
out) until the host restores the application. The Windows driver does this by
writing a 25 KB blob in 256-byte `write_firmware` (0xf0) chunks, sending
`check_firmware` (0xf4) with a 32-byte HMAC and a soft MCU reset (0xa2, `02 32`).
The blob is constant and is replayed (`goodix534b_recovery.h`, captured with
usbmon); the HMAC depends on the sensor's PSK and is computed from it. The sensor re-enumerates after the
reset, so the open that triggered the recovery fails with "sensor was in bootloader
mode and has been restored ... please retry" and the next open works. The reset is
fired 300 ms after that failure is reported: if the device drops off the bus while
libfprint's deferred task return is still pending, fprintd crashes (use after free
in `fp_device_task_return_in_idle_cb`). A cold plug
does not cause this; a crashed application does. The blob is Goodix's firmware data,
replayed verbatim like the firmware files in goodix-fp-dump.

## Caveats

- **Provisioning rewrites the sensor's firmware and key.** It has been done on one
  mouse with firmware `GFUSB_GM168SEC_APP_10022`, and the tool refuses other versions
  unless forced. If it fails half way the sensor stays in its bootloader, where the
  tool can be run again; the Windows driver also restores a sensor in that state.
- **The all-zero key is not a secret.** Anyone who can capture the USB traffic of the
  mouse can decrypt the sensor's images. A key paired by Windows and kept in the key
  file avoids that.
- **The match threshold** (0.40) was validated on two fingers of one person. The
  false-accept rate at population scale is unmeasured. Treat fingerprint login as a
  convenience, not a security boundary, until more fingers have been tried against
  a template.
- Genuine matches need overlap with an enrolled view; if false rejects appear, raise
  `ENROLL_STAGES` rather than lowering the threshold.
- Matching runs synchronously inside fprintd (~0.4 s for 16 views; a template has 24
  enrolled views and up to 24 learned ones).
- Only tested with the MS819 (27c6:534b). Other Goodix TLS sensors from the
  community project are not built by this fork.

## License

LGPL-2.1-or-later, like libfprint (see `COPYING`). The goodixtls message layer is
© 2021 Alexander Meiler, Matthieu Charette, Natasha England-Elbro; the 534b driver,
matcher, tools and notes © 2026 Mateusz Ryczko.
