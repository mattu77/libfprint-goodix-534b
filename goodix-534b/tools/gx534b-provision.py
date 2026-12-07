#!/usr/bin/env python3
"""Provision a Goodix 27c6:534b fingerprint sensor (Dell MS819 mouse) from Linux.

The sensor talks TLS-PSK and every unit ships with its own key, normally created by
the Windows driver. This tool replaces that key with the all-zero key, which the
libfprint driver uses when no key file is present, so no Windows install is needed.

The key can only be written in the sensor's bootloader, so the tool erases the
application firmware, writes the key, flashes the firmware again and resets the
sensor. This is the sequence the Windows driver itself performs when it pairs.

    sudo systemctl stop fprintd
    sudo ./gx534b-provision.py            # asks for confirmation
    sudo ./gx534b-provision.py --status   # only report firmware and key state

Needs pyusb. Tested on firmware GFUSB_GM168SEC_APP_10022 only.
"""
import argparse
import hashlib
import hmac
import os
import re
import struct
import sys
import time

import usb.core
import usb.util

EP_OUT, EP_IN = 0x01, 0x83
APP_FIRMWARE = "GFUSB_GM168SEC_APP_10022"
IAP_FIRMWARE = "MILAN_GM168SEC_IAP_10007"
ZERO_PSK = bytes(32)
ZERO_HASH = hashlib.sha256(ZERO_PSK).digest()
# All-zero PSK in the white-box wrapping the bootloader expects (from goodix-fp-dump).
PSK_WHITE_BOX = bytes.fromhex(
    "ec35ae3abb45ed3f12c4751f1e5c2cc05b3c5452e9104d9f2a3118644f37a04b"
    "6fd66b1d97cf80f1345f76c84f03ff30bb51bf308f2a9875c41e6592cd2a2f9e"
    "60809b17b5316037b69bb2fa5d4c8ac31edb3394046ec06bbdacc57da6a756c5")
PSK_WRITE_PREFIX = bytes.fromhex("56a5bb956b7c8d9e0000")
OBJ_PSK_WHITE_BOX = 0xbb010003
OBJ_PSK_HASH = 0xbb020001
FIRMWARE_HEADER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                               "libfprint", "drivers", "goodixtls", "goodix534b_recovery.h")


def die(msg):
    sys.exit("error: " + msg)


def frame(sub, body=b""):
    """A0 | len16 | header sum | subcmd | inner len16 | body | checksum"""
    inner = bytes([sub]) + (len(body) + 1).to_bytes(2, "little") + body
    payload = inner + bytes([(0xAA - sum(inner)) & 0xFF])
    header = bytes([0xA0]) + len(payload).to_bytes(2, "little")
    return header + bytes([sum(header) & 0xFF]) + payload


class Sensor:
    def __init__(self, wait=10.0):
        deadline = time.time() + wait
        while True:
            self.dev = usb.core.find(idVendor=0x27C6, idProduct=0x534B)
            if self.dev is not None:
                break
            if time.time() > deadline:
                die("no 27c6:534b device found")
            time.sleep(0.3)
        try:
            self.dev.set_configuration()
        except usb.core.USBError:
            pass
        try:
            usb.util.claim_interface(self.dev, 0)
        except usb.core.USBError as e:
            die("cannot claim the sensor (%s); run as root and stop fprintd first" % e)
        try:
            while True:
                self.dev.read(EP_IN, 64, timeout=100)
        except usb.core.USBError:
            pass
        # the first command after claiming the interface is not answered
        self.command(0x00, bytes(4), reply=False, timeout=500)

    def close(self):
        try:
            usb.util.release_interface(self.dev, 0)
        except usb.core.USBError:
            pass

    def send(self, packet):
        if len(packet) % 64:
            packet += bytes(64 - len(packet) % 64)
        for i in range(0, len(packet), 64):
            self.dev.write(EP_OUT, packet[i:i + 64], timeout=3000)

    def _read_frame(self, timeout):
        buf = bytes(self.dev.read(EP_IN, 64, timeout=timeout))
        total = 4 + (buf[1] | buf[2] << 8)
        while len(buf) < total:
            buf += bytes(self.dev.read(EP_IN, 64, timeout=timeout))
        payload = buf[4:total]
        return payload[0], payload[3:-1]

    def command(self, sub, body=b"", reply=True, timeout=3000):
        """Send a command; return the reply body (or the ACK body when reply=False),
        None on timeout."""
        self.send(frame(sub, body))
        while True:
            try:
                got, data = self._read_frame(timeout)
            except usb.core.USBError:
                return None
            if got == 0xB0 and not reply:
                return data
            if got == sub:
                return data

    def firmware(self):
        data = self.command(0xA8, bytes(2))
        return None if data is None else data.rstrip(b"\0").decode("ascii", "replace")

    def psk_hash(self):
        """SHA-256 of the sensor's PSK, as the sensor reports it."""
        data = self.command(0xE4, struct.pack("<III", 32, 0, OBJ_PSK_HASH) + bytes(4))
        if data is None or len(data) < 9 + 32 or data[0] != 0:
            return None
        return data[9:9 + struct.unpack_from("<I", data, 5)[0]]


def load_firmware(path):
    if not path.endswith(".h"):
        return open(path, "rb").read()
    text = open(path).read()
    m = re.search(r"goodix_534b_recovery_blob\[(\d+)\]\s*=\s*\{(.*?)\};", text, re.S)
    if not m:
        die("no firmware blob in " + path)
    blob = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(2)))
    if len(blob) != int(m.group(1)):
        die("firmware blob in %s is truncated" % path)
    return blob


def firmware_check_value(psk, firmware):
    """HMAC the bootloader wants before it accepts the firmware; it depends on the PSK."""
    length = struct.pack(">H", len(psk))
    pmk = hashlib.sha256(length + bytes(len(psk)) + length + psk).digest()
    key = hmac.new(pmk, bytes(range(1, 65)), hashlib.sha256).digest()
    return hmac.new(key, firmware, hashlib.sha256).digest()


def describe_key(digest):
    if digest is None:
        return "unreadable"
    if digest == ZERO_HASH:
        return "all-zero key (provisioned)"
    return "a paired key, SHA-256 " + digest.hex()


def report(sensor, label):
    fw, digest = sensor.firmware(), sensor.psk_hash()
    print("%-14s firmware %s, %s" % (label + ":", fw, describe_key(digest)))
    return fw, digest


def reopen(sensor, delay):
    sensor.close()
    time.sleep(delay)
    return Sensor()


def flash(sensor, firmware, psk):
    for offset in range(0, len(firmware), 256):
        chunk = firmware[offset:offset + 256]
        data = sensor.command(0xF0, struct.pack("<III", offset, len(chunk), 2) + chunk)
        if data is None or data[:1] != b"\x01":
            die("the bootloader rejected the firmware at offset %d; the sensor is still in "
                "its bootloader, run this tool again" % offset)
    data = sensor.command(0xF4, firmware_check_value(psk, firmware), timeout=5000)
    if data is None or data[:1] != b"\x01":
        die("the bootloader rejected the firmware check; the sensor is still in its "
            "bootloader, run this tool again")
    sensor.send(frame(0xA2, b"\x02\x32"))      # soft reset; the sensor re-enumerates


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--status", action="store_true", help="report firmware and key state, change nothing")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    ap.add_argument("--key", metavar="HEX", help="the sensor's current key (64 hex digits): restore the "
                    "firmware of a sensor stuck in its bootloader without changing that key")
    ap.add_argument("--firmware", default=FIRMWARE_HEADER, metavar="FILE",
                    help="firmware image (raw file or the driver's goodix534b_recovery.h)")
    ap.add_argument("--force", action="store_true", help="proceed on an untested firmware version")
    args = ap.parse_args()

    sensor = Sensor()
    fw, digest = report(sensor, "sensor")
    if args.status:
        return
    if fw is None or digest is None:
        die("the sensor does not answer")
    in_bootloader = "_IAP_" in fw
    if fw not in (APP_FIRMWARE, IAP_FIRMWARE) and not args.force:
        die("untested firmware %r (tested: %s); --force overrides" % (fw, APP_FIRMWARE))

    keep_key = None
    if args.key:
        try:
            keep_key = bytes.fromhex(args.key)
        except ValueError:
            die("--key is not hex")
        if hashlib.sha256(keep_key).digest() != digest:
            die("--key is not the key this sensor holds")
        if not in_bootloader:
            die("--key only restores the firmware of a sensor that is in its bootloader")
    elif digest == ZERO_HASH and not in_bootloader:
        print("Already provisioned, nothing to do.")
        return

    firmware = load_firmware(args.firmware)
    if not args.yes:
        print("\nThis erases the sensor's application firmware, %s and flashes the\n"
              "firmware again (%d bytes). A key paired by Windows is lost; Windows pairs again on\n"
              "its own when it next sees the mouse. Do not unplug the mouse while this runs."
              % ("keeps its key" if keep_key else "writes the all-zero key", len(firmware)))
        if input("Type yes to continue: ").strip().lower() != "yes":
            print("Aborted, nothing was changed.")
            return

    if not in_bootloader:
        print("Erasing the application firmware ...")
        sensor.command(0xA4, b"\x00\x32", reply=False)
        sensor = reopen(sensor, 1.5)
        fw, digest = report(sensor, "after erase")
        if fw is None or "_IAP_" not in fw:
            die("the sensor did not enter its bootloader")

    psk = keep_key
    if psk is None:
        if digest != ZERO_HASH:
            print("Writing the all-zero key ...")
            data = PSK_WRITE_PREFIX + struct.pack("<II", OBJ_PSK_WHITE_BOX, len(PSK_WHITE_BOX)) + PSK_WHITE_BOX
            sensor.command(0xE0, struct.pack("<III", len(data), len(data), 0) + data, timeout=5000)
            time.sleep(0.3)
            digest = sensor.psk_hash()
        if digest != ZERO_HASH:
            die("the bootloader did not accept the key (sensor reports %s). The sensor is in its "
                "bootloader with its previous key: the Windows driver restores it, or run this "
                "tool with --key <that key>" % describe_key(digest))
        psk = ZERO_PSK

    print("Flashing the firmware ...")
    flash(sensor, firmware, psk)
    sensor = reopen(sensor, 3.0)
    fw, digest = report(sensor, "after flash")
    sensor.close()
    if fw is None or "_APP_" not in fw:
        die("the sensor did not start its application firmware; run this tool again")
    if keep_key:
        print("Firmware restored; the key is unchanged.")
    else:
        print("Done. Remove /etc/libfprint/goodixtls534b.psk if it exists (the driver uses the\n"
              "all-zero key without it), start fprintd and enroll.")


if __name__ == "__main__":
    main()
