"""UPX unpacker — pure Python, no external tools.

Detects UPX-packed PE binaries and decompresses them by reimplementing
the NRV2B/NRV2D/NRV2E decompression algorithms from UPX's open source.
Also handles LZMA-compressed UPX via Python stdlib.

Usage:
    python upx_unpack.py <packed.exe> [output.exe]
    python upx_unpack.py <packed.exe> --check     # detect only, don't unpack
    python upx_unpack.py <packed.exe> --json       # JSON output
"""

import sys
import json
import struct
import lzma
from pathlib import Path
from io import BytesIO

import pefile


# ---------------------------------------------------------------------------
# UPX detection
# ---------------------------------------------------------------------------

def detect_upx(data: bytes) -> dict:
    """Detect UPX packing and extract metadata."""
    result = {
        "is_upx": False,
        "version": None,
        "method": None,
        "sections": [],
    }

    # Check for UPX! signature (appears in the PE overlay or section data)
    upx_sig_offset = data.find(b"UPX!")
    if upx_sig_offset == -1:
        return result

    result["is_upx"] = True

    # Try to parse UPX version info near the signature
    # UPX! is followed by version info: UPX!<version_byte><format_byte>
    if upx_sig_offset + 8 <= len(data):
        ver_byte = data[upx_sig_offset + 4]
        fmt_byte = data[upx_sig_offset + 5]
        result["version"] = f"{ver_byte >> 4}.{ver_byte & 0xF}"

    # Check for UPX section names
    try:
        pe = pefile.PE(data=data, fast_load=True)
        for section in pe.sections:
            name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
            result["sections"].append(name)
        pe.close()
    except Exception:
        pass

    # Detect compression method from the packed data
    # UPX stores method ID in the l_info structure
    # Common: 2=NRV2B, 5=NRV2D, 8=NRV2E, 14=LZMA
    for offset in range(max(0, upx_sig_offset - 256), upx_sig_offset):
        if offset + 12 <= len(data):
            # l_info: l_checksum(4) + l_magic(4) + l_lsize(2) + l_version(1) + l_format(1)
            magic = struct.unpack_from("<I", data, offset + 4)[0]
            if magic == 0x21585055:  # "UPX!" in little-endian
                method_byte = data[offset + 11] if offset + 12 <= len(data) else 0
                methods = {2: "NRV2B", 5: "NRV2D", 8: "NRV2E", 14: "LZMA"}
                result["method"] = methods.get(method_byte, f"unknown({method_byte})")
                break

    return result


# ---------------------------------------------------------------------------
# NRV2B decompression (most common UPX method)
# ---------------------------------------------------------------------------

class BitReader:
    """Bit-by-bit reader for NRV decompression."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.bits = 0
        self.bit_count = 0

    def get_bit(self) -> int:
        if self.bit_count == 0:
            if self.pos >= len(self.data):
                raise ValueError("Unexpected end of compressed data")
            self.bits = self.data[self.pos]
            self.pos += 1
            self.bit_count = 8
        self.bit_count -= 1
        bit = (self.bits >> self.bit_count) & 1
        return bit

    def get_byte(self) -> int:
        if self.pos >= len(self.data):
            raise ValueError("Unexpected end of compressed data")
        b = self.data[self.pos]
        self.pos += 1
        return b


def decompress_nrv2b(src: bytes, dst_size: int) -> bytes:
    """NRV2B-LE16 decompression — the default UPX algorithm."""
    reader = BitReader(src)
    output = bytearray()
    last_offset = 1

    while len(output) < dst_size:
        # literal byte
        if reader.get_bit():
            output.append(reader.get_byte())
            continue

        # match offset
        offset = 1
        while True:
            offset = offset * 2 + reader.get_bit()
            if reader.get_bit():
                break
            offset = offset * 2 + reader.get_bit()

        if offset == 2:
            offset = last_offset
        else:
            offset -= 3
            if offset < 0:
                break  # end marker
            offset = (offset << 8) | reader.get_byte()
            if offset >= 0:
                offset += 1
            last_offset = offset

        # match length
        length = reader.get_bit() * 2 + reader.get_bit()
        if length == 0:
            length = 1
            while not reader.get_bit():
                length += 1
            length += 2

        length += 1 if offset > 0xD00 else 0
        length += 1  # minimum match = 2

        # copy from output buffer
        if offset > len(output):
            break
        for i in range(length):
            if len(output) >= dst_size:
                break
            output.append(output[-offset])

    return bytes(output[:dst_size])


def decompress_nrv2d(src: bytes, dst_size: int) -> bytes:
    """NRV2D decompression."""
    reader = BitReader(src)
    output = bytearray()
    last_offset = 1

    while len(output) < dst_size:
        if reader.get_bit():
            output.append(reader.get_byte())
            continue

        offset = 1
        while True:
            offset = offset * 2 + reader.get_bit()
            if reader.get_bit():
                break
            offset = offset * 2 + reader.get_bit()

        if offset == 2:
            offset = last_offset
        else:
            offset -= 3
            if offset < 0:
                break
            offset = (offset << 8) | reader.get_byte()
            if offset >= 0:
                offset += 1
            last_offset = offset

        # NRV2D uses different length encoding
        length = 0
        length = reader.get_bit()
        length = length * 2 + reader.get_bit()
        if length == 0:
            length = 1
            while not reader.get_bit():
                length += 1
            length += 2

        length += 1 if offset > 0x500 else 0
        length += 1

        if offset > len(output):
            break
        for i in range(length):
            if len(output) >= dst_size:
                break
            output.append(output[-offset])

    return bytes(output[:dst_size])


def decompress_nrv2e(src: bytes, dst_size: int) -> bytes:
    """NRV2E decompression."""
    reader = BitReader(src)
    output = bytearray()
    last_offset = 1

    while len(output) < dst_size:
        if reader.get_bit():
            output.append(reader.get_byte())
            continue

        offset = 1
        while True:
            offset = offset * 2 + reader.get_bit()
            if reader.get_bit():
                break
            offset = offset * 2 + reader.get_bit()

        if offset == 2:
            offset = last_offset
        else:
            offset -= 3
            if offset < 0:
                break
            offset = (offset << 8) | reader.get_byte()
            if offset >= 0:
                offset += 1
            last_offset = offset

        # NRV2E length encoding
        length = reader.get_bit() * 2 + reader.get_bit()
        if length == 0:
            length = 1
            while not reader.get_bit():
                length += 1
            length += 2

        length += 1 if offset > 0xD00 else 0
        length += 1

        if offset > len(output):
            break
        for i in range(length):
            if len(output) >= dst_size:
                break
            output.append(output[-offset])

    return bytes(output[:dst_size])


def decompress_lzma_upx(src: bytes, dst_size: int) -> bytes:
    """LZMA decompression for UPX — uses Python stdlib."""
    # UPX LZMA format: props(1) + dict_size(4) + uncompressed_size(8) + data
    # But UPX may omit the header — try both
    try:
        return lzma.decompress(src)[:dst_size]
    except Exception:
        pass

    # Try with manual LZMA header construction
    if len(src) > 5:
        props_byte = src[0]
        # Build standard LZMA header
        header = bytes([props_byte]) + struct.pack("<I", 1 << 16) + struct.pack("<Q", dst_size)
        try:
            decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            return decompressor.decompress(header + src[1:], dst_size)
        except Exception:
            pass

    # Try raw LZMA stream
    try:
        decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW,
                                              filters=[{"id": lzma.FILTER_LZMA1}])
        return decompressor.decompress(src, dst_size)
    except Exception:
        pass

    raise ValueError("Could not decompress LZMA data")


# ---------------------------------------------------------------------------
# PE unpacking
# ---------------------------------------------------------------------------

def find_upx_sections(pe: pefile.PE) -> tuple[object, object, object | None]:
    """Find UPX0 (empty), UPX1 (compressed), and optional UPX2 (resources)."""
    sections = list(pe.sections)
    names = [s.Name.rstrip(b"\x00").decode("utf-8", errors="replace") for s in sections]

    # standard UPX section names
    if "UPX0" in names and "UPX1" in names:
        upx0 = sections[names.index("UPX0")]
        upx1 = sections[names.index("UPX1")]
        upx2 = sections[names.index("UPX2")] if "UPX2" in names else None
        return upx0, upx1, upx2

    # sometimes UPX renames sections — use heuristics
    # first section: large virtual size, small/zero raw size (decompression target)
    # second section: large raw size (compressed data)
    if len(sections) >= 2:
        s0, s1 = sections[0], sections[1]
        if s0.SizeOfRawData < s0.Misc_VirtualSize and s1.SizeOfRawData > 0:
            upx2 = sections[2] if len(sections) > 2 else None
            return s0, s1, upx2

    raise ValueError("Could not identify UPX sections")


def detect_method(compressed_data: bytes) -> str:
    """Try to detect compression method by attempting decompression."""
    # try a small decompression with each method
    test_size = 256

    for method_name, method_func in [
        ("NRV2B", decompress_nrv2b),
        ("NRV2D", decompress_nrv2d),
        ("NRV2E", decompress_nrv2e),
    ]:
        try:
            result = method_func(compressed_data, test_size)
            # check if output looks like valid PE data or code
            if len(result) >= 16:
                # valid if it produces non-zero, non-uniform output
                unique_bytes = len(set(result))
                if unique_bytes > 4:
                    return method_name
        except Exception:
            continue

    # try LZMA
    try:
        decompress_lzma_upx(compressed_data, test_size)
        return "LZMA"
    except Exception:
        pass

    return "NRV2B"  # default fallback


def unpack(filepath: str, output_path: str | None = None) -> dict:
    """Unpack a UPX-compressed PE binary."""
    raw = Path(filepath).read_bytes()

    # detect
    info = detect_upx(raw)
    if not info["is_upx"]:
        return {"success": False, "error": "Not a UPX-packed binary", "file": filepath}

    pe = pefile.PE(data=raw)
    image_base = pe.OPTIONAL_HEADER.ImageBase

    try:
        upx0, upx1, upx2 = find_upx_sections(pe)
    except ValueError as e:
        pe.close()
        return {"success": False, "error": str(e), "file": filepath}

    # get compressed data from UPX1
    compressed = upx1.get_data()
    target_size = upx0.Misc_VirtualSize

    # detect method
    method = info.get("method") or detect_method(compressed)

    # decompress
    decompressors = {
        "NRV2B": decompress_nrv2b,
        "NRV2D": decompress_nrv2d,
        "NRV2E": decompress_nrv2e,
        "LZMA": decompress_lzma_upx,
    }

    decompressor = decompressors.get(method)
    if not decompressor:
        pe.close()
        return {"success": False, "error": f"Unsupported method: {method}", "file": filepath}

    try:
        decompressed = decompressor(compressed, target_size)
    except Exception as e:
        # try other methods as fallback
        decompressed = None
        for fallback_name, fallback_func in decompressors.items():
            if fallback_name == method:
                continue
            try:
                decompressed = fallback_func(compressed, target_size)
                method = fallback_name
                break
            except Exception:
                continue

        if decompressed is None:
            pe.close()
            return {"success": False, "error": f"Decompression failed: {e}", "file": filepath}

    # rebuild PE — write decompressed data into UPX0's virtual space
    # create a new PE image
    output = bytearray(raw)

    # expand UPX0 section to hold decompressed data
    upx0_offset = upx0.PointerToRawData
    upx0_raw_size = upx0.SizeOfRawData

    if upx0_raw_size == 0:
        # UPX0 has no raw data — we need to expand the file
        # simpler approach: write decompressed data over UPX1's space
        # and fix up the section headers
        upx1_offset = upx1.PointerToRawData
        upx1_raw_size = upx1.SizeOfRawData

        if len(decompressed) <= upx1_raw_size:
            # decompressed fits in UPX1's raw space
            output[upx1_offset:upx1_offset + len(decompressed)] = decompressed
            # pad remainder with zeros
            if len(decompressed) < upx1_raw_size:
                output[upx1_offset + len(decompressed):upx1_offset + upx1_raw_size] = \
                    b"\x00" * (upx1_raw_size - len(decompressed))
        else:
            # need to extend — append decompressed data
            # update UPX0 to point to new location
            new_offset = len(output)
            aligned_size = (len(decompressed) + 0x1FF) & ~0x1FF  # 512-byte align
            output.extend(decompressed)
            output.extend(b"\x00" * (aligned_size - len(decompressed)))

            # patch UPX0 section header
            upx0_header_offset = pe.sections[0].get_file_offset()
            struct.pack_into("<I", output, upx0_header_offset + 20, new_offset)  # PointerToRawData
            struct.pack_into("<I", output, upx0_header_offset + 16, aligned_size)  # SizeOfRawData
    else:
        # UPX0 has raw space — write directly
        write_size = min(len(decompressed), upx0_raw_size)
        output[upx0_offset:upx0_offset + write_size] = decompressed[:write_size]

    # fix section characteristics — mark all sections as readable
    for section in pe.sections:
        header_offset = section.get_file_offset()
        chars = struct.unpack_from("<I", output, header_offset + 36)[0]
        chars |= 0xE0000000  # IMAGE_SCN_MEM_READ | WRITE | EXECUTE
        struct.pack_into("<I", output, header_offset + 36, chars)

    # output
    if output_path is None:
        stem = Path(filepath).stem
        suffix = Path(filepath).suffix
        output_path = str(Path(filepath).parent / f"{stem}_unpacked{suffix}")

    Path(output_path).write_bytes(bytes(output))
    pe.close()

    return {
        "success": True,
        "file": filepath,
        "output": output_path,
        "method": method,
        "compressed_size": len(compressed),
        "decompressed_size": len(decompressed),
        "ratio": round(len(compressed) / len(decompressed), 3) if decompressed else 0,
        "upx_version": info.get("version"),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) < 2:
        print("Usage: python upx_unpack.py <packed.exe> [output.exe] [--check] [--json]",
              file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]
    flags = sys.argv[2:]
    as_json = "--json" in flags
    check_only = "--check" in flags

    raw = Path(filepath).read_bytes()
    info = detect_upx(raw)

    if check_only:
        if as_json:
            print(json.dumps(info, indent=2))
        else:
            if info["is_upx"]:
                print(f"UPX DETECTED: version={info['version']}, method={info['method']}, "
                      f"sections={info['sections']}")
            else:
                print("Not UPX-packed")
        sys.exit(0 if info["is_upx"] else 1)

    if not info["is_upx"]:
        if as_json:
            print(json.dumps({"success": False, "error": "Not UPX-packed", "file": filepath}))
        else:
            print("Not a UPX-packed binary", file=sys.stderr)
        sys.exit(1)

    # find output path
    output_path = None
    for arg in flags:
        if not arg.startswith("--") and arg != filepath:
            output_path = arg
            break

    result = unpack(filepath, output_path)

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        if result["success"]:
            print(f"Unpacked: {result['output']}")
            print(f"Method: {result['method']}")
            print(f"Size: {result['compressed_size']:,} -> {result['decompressed_size']:,} "
                  f"(ratio {result['ratio']})")
        else:
            print(f"Failed: {result['error']}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
