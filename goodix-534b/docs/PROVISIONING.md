# Goodix 534b — key provisioning

How the sensor's TLS-PSK is replaced, as recorded from the Windows driver installing
itself (USB capture) and repeated from Linux with `tools/gx534b-provision.py`.

## Objects

`0xe4` reads and `0xe0` writes address objects by a 4-byte id (little-endian u32).

| id (bytes on the wire) | u32 | content |
|---|---|---|
| `02 00 01 bb` | `0xbb010002` | the PSK sealed by the host (Windows: a 324-byte DPAPI blob); opaque to the sensor |
| `03 00 01 bb` | `0xbb010003` | write only: the PSK in Goodix's white-box wrapping, 96 bytes |
| `01 00 02 bb` | `0xbb020001` | read only: SHA-256 of the PSK |

A read is `u32 length, u32 offset, id, u32 0`; the reply is `status(1), id(4),
u32 length, data`.

## Sequence

1. `0xa4` body `00 32`: erase the application. The sensor stays on the bus and about
   a second later answers the version query with `MILAN_GM168SEC_IAP_10007`. The key
   survives the erase.
2. `0xe0`: write the key. Body: `u32 total, u32 length, u32 offset`, then that part of
   `56 a5 bb 95 6b 7c 8d 9e 00 00` followed by `id, u32 length, data` records.
   Windows writes the sealed blob and the white-box blob in one 446-byte container
   split over two frames; writing only the white-box record (114 bytes, one frame)
   works. Reply `00` on success. In the application firmware the same write is
   refused (`01 00`) and nothing changes.
3. Read `01 00 02 bb` to confirm the new key.
4. `0xf0` × 99: the firmware in 256-byte pages, body `u32 offset, u32 length, u32 2,
   data`; reply `01`.
5. `0xf4`: firmware check, body = 32-byte HMAC (below); reply `01`.
6. `0xa2` body `02 32`: soft reset. The sensor re-enumerates with the application.

The first command sent after claiming the USB interface is not answered; send a nop.

## Firmware check value

    premaster = 00 20 | 32 zero bytes | 00 20 | PSK      (the TLS-PSK premaster secret)
    pmk       = SHA-256(premaster)
    key       = HMAC-SHA256(pmk, bytes 01..40 hex)        (1 to 64)
    value     = HMAC-SHA256(key, firmware)                (25296 bytes)

For the key Windows had paired on the development unit this gives exactly the value
in the capture. goodix-fp-dump writes the premaster as `(len | PSK) * 2`, which is the
same thing for its all-zero key only.

## The all-zero key

The white-box blob for the all-zero PSK comes from goodix-fp-dump, whose 53xd driver
targets the same GM168SEC controller and uses the same write prefix and object ids.
Its first 16 bytes equal those of the blob Windows wrote for a different key. The 534b
bootloader accepts it, after which the hash object reads
`66687aad...2925` = SHA-256 of 32 zero bytes and the TLS handshake works with that key.
Producing the blob for any other key needs Goodix's white-box encryption, which lives
in the Windows driver and has not been reproduced.
