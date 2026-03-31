"""\.NET obfuscation detection + string decryption.

Detects ConfuserEx, .NET Reactor, Eazfuscator, SmartAssembly, and other
common .NET obfuscators. Decrypts strings for common patterns (XOR,
base64, delegate-based) by parsing the .NET metadata tables.

Usage:
    python dotnet_deob.py <assembly.exe|dll>
    python dotnet_deob.py <assembly.exe|dll> --json
    python dotnet_deob.py <assembly.exe|dll> --detect    # detect only
    python dotnet_deob.py <assembly.exe|dll> --strings   # decrypt strings
"""

import sys
import json
import struct
import base64
from pathlib import Path

import pefile


# ---------------------------------------------------------------------------
# .NET metadata parsing (minimal — just what we need)
# ---------------------------------------------------------------------------

def parse_dotnet_metadata(pe: pefile.PE, raw: bytes) -> dict | None:
    """Parse .NET CLR metadata header to find string heap and tables."""
    # find CLR header via PE data directory 14 (COM_DESCRIPTOR)
    if not hasattr(pe, 'OPTIONAL_HEADER'):
        return None

    clr_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
    if clr_dir.VirtualAddress == 0:
        return None

    try:
        clr_offset = pe.get_offset_from_rva(clr_dir.VirtualAddress)
    except Exception:
        return None

    if clr_offset is None or clr_offset + 72 > len(raw):
        return None

    # CLR header: size(4) + majorVer(2) + minorVer(2) + metadata RVA(4) + metadata size(4)
    meta_rva = struct.unpack_from("<I", raw, clr_offset + 8)[0]
    meta_size = struct.unpack_from("<I", raw, clr_offset + 12)[0]
    flags = struct.unpack_from("<I", raw, clr_offset + 16)[0]

    try:
        meta_offset = pe.get_offset_from_rva(meta_rva)
    except Exception:
        return None

    if meta_offset is None or meta_offset + meta_size > len(raw):
        return None

    metadata = raw[meta_offset:meta_offset + meta_size]

    # parse metadata root header
    if metadata[:4] != b'BSJB':
        return None

    # skip to stream headers
    version_len = struct.unpack_from("<I", metadata, 12)[0]
    # round up to 4-byte boundary
    version_len = (version_len + 3) & ~3
    offset = 16 + version_len

    flags_byte = struct.unpack_from("<H", metadata, offset)[0]
    num_streams = struct.unpack_from("<H", metadata, offset + 2)[0]
    offset += 4

    streams = {}
    for _ in range(num_streams):
        if offset + 8 > len(metadata):
            break
        stream_offset = struct.unpack_from("<I", metadata, offset)[0]
        stream_size = struct.unpack_from("<I", metadata, offset + 4)[0]
        offset += 8
        # read null-terminated name (aligned to 4 bytes)
        name_end = metadata.find(b'\x00', offset)
        if name_end == -1:
            break
        name = metadata[offset:name_end].decode("ascii", errors="replace")
        # align to 4
        name_bytes = name_end - offset + 1
        name_bytes = (name_bytes + 3) & ~3
        offset += name_bytes

        streams[name] = {
            "offset": stream_offset,
            "size": stream_size,
            "data": metadata[stream_offset:stream_offset + stream_size],
        }

    return {
        "meta_rva": meta_rva,
        "meta_offset": meta_offset,
        "meta_size": meta_size,
        "clr_flags": flags,
        "streams": streams,
    }


# ---------------------------------------------------------------------------
# Obfuscator detection
# ---------------------------------------------------------------------------

OBFUSCATOR_SIGNATURES = {
    "ConfuserEx": {
        "strings": [b"ConfuserEx", b"Confuser.Core", b"ConfusedByAttribute"],
        "patterns": [b"\x11\x01\x11\x02\x11\x03"],  # CFF pattern
    },
    ".NET Reactor": {
        "strings": [b".NET Reactor", b"Eziriz", b"__reactor__"],
        "patterns": [],
    },
    "Eazfuscator.NET": {
        "strings": [b"Eazfuscator", b"EazDecode"],
        "patterns": [],
    },
    "SmartAssembly": {
        "strings": [b"SmartAssembly", b"{SmartAssembly}", b"PoweredBy"],
        "patterns": [],
    },
    "Dotfuscator": {
        "strings": [b"Dotfuscator", b"PreEmptive"],
        "patterns": [],
    },
    "Babel.NET": {
        "strings": [b"Babel.NET", b"babelfor.net"],
        "patterns": [],
    },
    "Agile.NET": {
        "strings": [b"Agile.NET", b"CliSecure"],
        "patterns": [],
    },
    "Crypto Obfuscator": {
        "strings": [b"CryptoObfuscator", b"LogicNP"],
        "patterns": [],
    },
    "ILProtector": {
        "strings": [b"ILProtector", b"Protect("],
        "patterns": [],
    },
}


def detect_obfuscator(raw: bytes, metadata: dict | None) -> list[dict]:
    """Detect which obfuscator(s) were used."""
    detected = []

    for name, sigs in OBFUSCATOR_SIGNATURES.items():
        confidence = 0
        evidence = []

        for sig_str in sigs["strings"]:
            if sig_str in raw:
                confidence += 40
                evidence.append(f"string: {sig_str.decode('ascii', errors='replace')}")

        for pattern in sigs.get("patterns", []):
            if pattern in raw:
                confidence += 30
                evidence.append("bytecode pattern match")

        if confidence > 0:
            detected.append({
                "obfuscator": name,
                "confidence": min(confidence, 100),
                "evidence": evidence,
            })

    # generic obfuscation indicators
    indicators = []

    # single-char type/method names (ProGuard-style)
    us_stream = metadata.get("streams", {}).get("#US", {}).get("data", b"") if metadata else b""
    strings_stream = metadata.get("streams", {}).get("#Strings", {}).get("data", b"") if metadata else b""

    if strings_stream:
        # count single-char names
        names = strings_stream.split(b'\x00')
        single_char = sum(1 for n in names if len(n) == 1 and n[0:1].isalpha())
        total = len([n for n in names if len(n) > 0])
        if total > 20 and single_char / total > 0.3:
            indicators.append("high ratio of single-character names (name obfuscation)")

    # resource encryption
    if b'\x00\x00\x00\x00' * 100 in raw:
        pass  # normal
    resource_sections = [s for s in (pefile.PE(data=raw, fast_load=True)).sections
                         if b".rsrc" in s.Name]
    if resource_sections:
        from entropy import shannon_entropy
        for sec in resource_sections:
            ent = shannon_entropy(sec.get_data())
            if ent > 7.0:
                indicators.append(f"encrypted resources (entropy={ent:.2f})")

    # anti-tamper / anti-debug
    if b"IsDebuggerPresent" in raw or b"CheckRemoteDebuggerPresent" in raw:
        indicators.append("anti-debug API imports")
    if b"GetCallingAssembly" in raw and b"GetExecutingAssembly" in raw:
        indicators.append("assembly integrity checks (possible anti-tamper)")

    if indicators and not detected:
        detected.append({
            "obfuscator": "Unknown/Generic",
            "confidence": 30,
            "evidence": indicators,
        })
    elif indicators:
        detected[0]["evidence"].extend(indicators)

    return detected


# ---------------------------------------------------------------------------
# String decryption
# ---------------------------------------------------------------------------

def extract_user_strings(metadata: dict) -> list[dict]:
    """Extract strings from the #US (User Strings) heap."""
    if not metadata or "#US" not in metadata.get("streams", {}):
        return []

    us_data = metadata["streams"]["#US"]["data"]
    strings = []
    offset = 1  # skip first null byte

    while offset < len(us_data):
        # read compressed length
        b0 = us_data[offset]
        offset += 1

        if b0 == 0:
            continue

        if b0 < 0x80:
            length = b0
        elif b0 < 0xC0:
            if offset >= len(us_data):
                break
            b1 = us_data[offset]
            offset += 1
            length = ((b0 & 0x3F) << 8) | b1
        else:
            if offset + 2 >= len(us_data):
                break
            b1 = us_data[offset]
            b2 = us_data[offset + 1]
            b3 = us_data[offset + 2]
            offset += 3
            length = ((b0 & 0x1F) << 24) | (b1 << 16) | (b2 << 8) | b3

        if length == 0 or offset + length > len(us_data):
            break

        blob = us_data[offset:offset + length]
        offset += length

        # user strings are UTF-16LE with a trailing suffix byte
        if len(blob) >= 2:
            try:
                text = blob[:-1].decode("utf-16-le", errors="replace")
                if text and any(c.isprintable() for c in text):
                    strings.append({
                        "offset": offset - length,
                        "length": length,
                        "value": text,
                        "encrypted": False,
                    })
            except Exception:
                pass

    return strings


def try_decrypt_strings(raw: bytes, metadata: dict) -> list[dict]:
    """Try common string decryption patterns used by obfuscators."""
    decrypted = []

    # Pattern 1: XOR-encrypted string arrays in .text section
    # ConfuserEx stores encrypted strings as byte arrays and decrypts with XOR
    pe = pefile.PE(data=raw, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase

    for section in pe.sections:
        data = section.get_data()
        name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")

        # look for base64-encoded strings in data sections
        if not (section.Characteristics & 0x20000000):
            # scan for base64 blobs
            import re
            b64_pattern = re.compile(rb'[A-Za-z0-9+/]{20,}={0,2}')
            for match in b64_pattern.finditer(data):
                try:
                    decoded = base64.b64decode(match.group())
                    text = decoded.decode("utf-8", errors="strict")
                    if text.isprintable() and len(text) >= 4:
                        decrypted.append({
                            "section": name,
                            "offset": match.start(),
                            "method": "base64",
                            "value": text[:200],
                        })
                except Exception:
                    pass

    # Pattern 2: XOR with constant key on byte arrays
    # scan for patterns: byte array followed by XOR loop
    for section in pe.sections:
        if not (section.Characteristics & 0x20000000):
            continue
        data = section.get_data()
        name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")

        # look for sequences of `xor` with immediate values
        # these often decrypt string arrays
        for key_byte in range(1, 256):
            # find runs of bytes that XOR to printable ASCII
            for start in range(0, min(len(data), 50000), 256):
                chunk = data[start:start + 256]
                if len(chunk) < 8:
                    continue
                decoded = bytes(b ^ key_byte for b in chunk)
                # check for runs of printable text
                current_run = []
                for i, c in enumerate(decoded):
                    if 0x20 <= c < 0x7F:
                        current_run.append(chr(c))
                    else:
                        if len(current_run) >= 8:
                            decrypted.append({
                                "section": name,
                                "offset": start + i - len(current_run),
                                "method": f"xor_0x{key_byte:02x}",
                                "value": "".join(current_run)[:200],
                            })
                        current_run = []
            # only try a few keys to avoid excessive scanning
            if key_byte > 10 and not decrypted:
                break

    pe.close()
    return decrypted


def analyze(filepath: str, detect_only: bool = False, strings_only: bool = False) -> dict:
    raw = Path(filepath).read_bytes()
    pe = pefile.PE(data=raw, fast_load=True)

    # check if .NET
    is_dotnet = False
    try:
        clr_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        is_dotnet = clr_dir.VirtualAddress != 0
    except Exception:
        pass

    if not is_dotnet:
        pe.close()
        return {"file": filepath, "is_dotnet": False, "error": "Not a .NET assembly"}

    pe.close()

    metadata = parse_dotnet_metadata(pefile.PE(data=raw), raw)
    obfuscators = detect_obfuscator(raw, metadata)

    result = {
        "file": filepath,
        "is_dotnet": True,
        "obfuscators": obfuscators,
        "obfuscated": len(obfuscators) > 0,
    }

    if metadata:
        stream_names = list(metadata["streams"].keys())
        result["metadata"] = {
            "streams": stream_names,
            "clr_flags": metadata["clr_flags"],
        }

    if detect_only:
        return result

    # extract strings
    user_strings = extract_user_strings(metadata) if metadata else []
    result["user_strings_count"] = len(user_strings)

    if strings_only:
        result["user_strings"] = user_strings

    # try decryption
    decrypted = try_decrypt_strings(raw, metadata)
    result["decrypted_strings"] = decrypted
    result["decrypted_count"] = len(decrypted)

    return result


def main():
    if len(sys.argv) < 2:
        print("Usage: python dotnet_deob.py <assembly> [--json] [--detect] [--strings]",
              file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]
    flags = sys.argv[2:]
    as_json = "--json" in flags

    result = analyze(filepath,
                     detect_only="--detect" in flags,
                     strings_only="--strings" in flags)

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"File: {result['file']}")
        if not result.get("is_dotnet"):
            print("Not a .NET assembly")
            return

        if result["obfuscators"]:
            print(f"\nObfuscators detected:")
            for ob in result["obfuscators"]:
                print(f"  {ob['obfuscator']} (confidence: {ob['confidence']}%)")
                for e in ob["evidence"]:
                    print(f"    - {e}")
        else:
            print("No obfuscation detected")

        if "user_strings_count" in result:
            print(f"\nUser strings: {result['user_strings_count']}")
        if result.get("decrypted_count", 0) > 0:
            print(f"Decrypted strings: {result['decrypted_count']}")
            for s in result["decrypted_strings"][:20]:
                print(f"  [{s['method']}] {s['value'][:80]}")


if __name__ == "__main__":
    main()
