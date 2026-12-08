#!/usr/bin/env python3
"""Runs ifx_fw_extract against synthetic firmware images.

Usage: ifx_fw_extract_test.py [path to ifx_fw_extract]
"""

import os
import struct
import subprocess
import sys
import tempfile
import zlib

GUID = bytes([0x1a, 0x53, 0x66, 0x7a, 0xfb, 0x12, 0x47, 0x9e,
              0xac, 0x58, 0xec, 0x99, 0x58, 0x86, 0x10])
TYPE_BLOCK = 0x93   # one signed policy parameter block
TYPE_GROUPS = 0x94  # one manifest per key group

BLOCK = bytes([0x02, 0x01, 0x00, 0x02, 0x02, 0x44]) + bytes(range(256)) * 2 + \
    bytes(68)
FIRMWARE = bytes((i * 7) & 0xFF for i in range(3000))

failures = 0


def utf16(text):
    return text.encode("utf-16-le") + b"\x00\x00"


def header(guid_type):
    out = GUID + bytes([guid_type, 0x02])
    src = utf16("7.85.4555.0")
    dst = utf16("7.99.9001.2")
    out += struct.pack(">H", len(src)) + src + b"\x02"
    out += struct.pack(">H", len(dst)) + dst
    return out


def additional(version, model=None, model_size=None):
    """Structure version, state, capabilities, source versions, optionally the
    part name, then the key id and signature."""
    out = struct.pack(">HIIH", version, 0, 0, 1) + bytes(32)
    if model is not None:
        if model_size is None:
            model_size = len(model)
        out += struct.pack(">H", model_size) + model
    out += struct.pack(">H", 1) + bytes(256)
    return out


def block_image(version=3, model=None, model_size=None, block=BLOCK,
                firmware=FIRMWARE, firmware_size=None):
    if firmware_size is None:
        firmware_size = len(firmware)
    addl = additional(version, model, model_size)
    out = header(TYPE_BLOCK)
    out += struct.pack(">H", len(block)) + block
    out += struct.pack(">I", firmware_size) + firmware
    out += struct.pack(">H", len(addl)) + addl
    return out + struct.pack(">I", zlib.crc32(out) & 0xFFFFFFFF)


def group_image(groups):
    section = struct.pack(">H", 4) + bytes(4) + struct.pack(">H", len(groups))
    for group, manifest in groups:
        section += struct.pack(">IH", group, len(manifest)) + manifest
    out = header(TYPE_GROUPS)
    out += struct.pack(">H", len(section)) + section
    out += struct.pack(">I", len(FIRMWARE)) + FIRMWARE
    out += struct.pack(">H", 8) + bytes(8)
    return out + bytes(4)


def run(tool, tmp, image, group="0", extract=True):
    """Returns (exit status, stdout, manifest, data)."""
    src = os.path.join(tmp, "image.bin")
    man = os.path.join(tmp, "manifest.out")
    dat = os.path.join(tmp, "data.out")
    for name in (man, dat):
        if os.path.exists(name):
            os.remove(name)
    with open(src, "wb") as f:
        f.write(image)
    args = [tool, src]
    if extract:
        args += [group, man, dat]
    res = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    manifest = data = None
    if os.path.exists(man):
        with open(man, "rb") as f:
            manifest = f.read()
    if os.path.exists(dat):
        with open(dat, "rb") as f:
            data = f.read()
    return res.returncode, res.stdout.decode("ascii", "replace"), manifest, data


def check(name, ok):
    global failures
    if not ok:
        failures += 1
    print("%s: %s" % ("ok  " if ok else "FAIL", name))


def main():
    tool = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "ifx_fw_extract")
    tmp = tempfile.mkdtemp()

    # policy parameter block image without a part name
    rc, out, man, dat = run(tool, tmp, block_image())
    check("block image", rc == 0 and man == BLOCK and dat == FIRMWARE and
          "Model" not in out and "Source versions: 7.85.4555.0" in out and
          "Target version: 7.99.9001.2" in out)

    # structure version 5 names the part, which follows the block
    name = b"SLI9670\x00"
    rc, out, man, dat = run(tool, tmp, block_image(5, name))
    check("block image with a part name", rc == 0 and man == BLOCK + name and
          dat == FIRMWARE and "Model: SLI9670" in out)

    # a name the image does not really hold is left out
    for desc, image in (
            ("name size zero", block_image(5, name, 0)),
            ("name size past the section", block_image(5, name, 300)),
            ("name not printable", block_image(5, b"SLI\x01670\x00")),
            ("name in an older structure", block_image(3, name))):
        rc, out, man, dat = run(tool, tmp, image)
        check(desc, rc == 0 and man == BLOCK and "Model" not in out)

    good = block_image(5, name)
    bad = bytearray(good)
    bad[len(good) // 2] ^= 0x01
    check("bad CRC", run(tool, tmp, bytes(bad))[0] != 0)
    bad = bytearray(good)
    bad[0] ^= 0x01
    check("wrong GUID", run(tool, tmp, bytes(bad))[0] != 0)
    bad = bytearray(good)
    bad[15] = 0x95
    check("unknown image type", run(tool, tmp, bytes(bad))[0] != 0)
    check("trailing data", run(tool, tmp, good + b"\x00")[0] != 0)
    check("firmware size past the file",
          run(tool, tmp, block_image(firmware_size=len(FIRMWARE) + 4000))[0]
          != 0)
    truncated = True
    for cut in (1, 16, 17, 30, 60, 80, 700, len(good) - 300, len(good) - 5,
                len(good) - 1):
        rc, out, man, dat = run(tool, tmp, good[:cut])
        if rc == 0 or man is not None:
            truncated = False
            print("truncated at %d was accepted" % cut)
    check("truncated", truncated)

    # key group image
    groups = [(0x00000001, b"first manifest"), (0x00000005, b"second one")]
    image = group_image(groups)
    rc, out, man, dat = run(tool, tmp, image, "5")
    check("group image", rc == 0 and man == groups[1][1] and dat == FIRMWARE
          and "Found group 00000001" in out)
    rc, out, man, dat = run(tool, tmp, image, extract=False)
    check("group list", rc == 0 and "Found group 00000005" in out)
    check("group not found", run(tool, tmp, image, "7")[0] != 0)
    rc, out, man, dat = run(tool, tmp, image, "0")
    check("group image without a group", rc != 0 and man is None and
          dat is None and "No key group chosen" in out)
    bad = bytearray(image)
    pos = image.index(b"first manifest") - 2
    bad[pos:pos + 2] = struct.pack(">H", 5000)
    check("group manifest past the section",
          run(tool, tmp, bytes(bad), "5")[0] != 0)
    check("group image truncated",
          run(tool, tmp, image[:len(image) - 3], "5")[0] != 0)

    if failures:
        print("%d test(s) failed" % failures)
        return 1
    print("ifx_fw_extract tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
