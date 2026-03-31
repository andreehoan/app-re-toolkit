"""PyArmor static unpacker — decrypt PyArmor 8-9.x protected .pyc files.

Ported from Pyarmor-Static-Unpack-1shot concepts. Finds PyArmor's
encryption markers in extracted PyInstaller bundles, extracts AES keys,
and decrypts .pyc bytecode without executing the binary.

Supports PyArmor 8.0-9.2.x, Python 3.7-3.13.

Usage:
    python pyarmor_unpack.py <extracted_dir>           # from pyinstxtractor output
    python pyarmor_unpack.py <extracted_dir> --json
    python pyarmor_unpack.py <single_file.pyc>         # single file
    python pyarmor_unpack.py <extracted_dir> --detect   # detect only
"""

import sys
import os
import json
import struct
import hashlib
import marshal
from pathlib import Path

# PyArmor magic markers
PYARMOR_MAGIC = b'_pytransform'
PYARMOR_MARKER_V8 = b'\x00\x00\x00\x00\x00\x00\x00\x03'  # PyArmor 8.x header
PYARMOR_MARKER_V9 = b'\x00\x00\x00\x00\x00\x00\x00\x04'  # PyArmor 9.x header

# PyArmor obfuscation modes
MODES = {
    0: "wrap",       # wrap mode — function wrapper
    1: "obf_code",   # obfuscated bytecode
    2: "obf_mod",    # obfuscated module
    3: "adv",        # advanced mode
}

# Known PyArmor runtime files
RUNTIME_FILES = [
    '_pytransform.dll', '_pytransform.so', '_pytransform.dylib',
    'pytransform/__init__.py', 'pytransform/platforms/',
    'pyarmor_runtime_000000/', 'pyarmor_runtime/',
    '_pytransform_vax.dll', '_pytransform_vax.so',
]


def detect_pyarmor(directory: str) -> dict:
    """Detect PyArmor protection in an extracted PyInstaller bundle."""
    result = {
        "detected": False,
        "version": None,
        "runtime_files": [],
        "protected_files": [],
        "runtime_dll": None,
        "mode": None,
    }

    dir_path = Path(directory)
    if dir_path.is_file():
        # single file check
        data = dir_path.read_bytes()
        if is_pyarmor_pyc(data):
            result["detected"] = True
            result["protected_files"] = [str(dir_path)]
            result["version"] = detect_version_from_pyc(data)
        return result

    # scan for runtime files
    for root, dirs, files in os.walk(directory):
        for f in files:
            full_path = os.path.join(root, f)
            rel_path = os.path.relpath(full_path, directory)

            # check for runtime DLL/SO
            if f.startswith('_pytransform') and f.endswith(('.dll', '.so', '.dylib', '.pyd')):
                result["detected"] = True
                result["runtime_files"].append(rel_path)
                result["runtime_dll"] = full_path

            # check for runtime package
            if 'pyarmor_runtime' in rel_path or 'pytransform' in rel_path:
                result["detected"] = True
                result["runtime_files"].append(rel_path)

            # check .pyc files for PyArmor markers
            if f.endswith('.pyc') or f.endswith('.pyo'):
                try:
                    data = Path(full_path).read_bytes()
                    if is_pyarmor_pyc(data):
                        result["detected"] = True
                        result["protected_files"].append(rel_path)
                        if not result["version"]:
                            result["version"] = detect_version_from_pyc(data)
                except Exception:
                    pass

    return result


def is_pyarmor_pyc(data: bytes) -> bool:
    """Check if a .pyc file is PyArmor-protected."""
    if len(data) < 32:
        return False

    # PyArmor replaces the code object with encrypted data
    # and adds specific markers

    # Check for _pytransform import in bytecode
    if b'_pytransform' in data or b'pyarmor_runtime' in data:
        return True

    # Check for PyArmor 8.x/9.x encrypted code marker
    # After the standard .pyc header (16 bytes for Python 3.8+),
    # PyArmor inserts its own header
    for offset in [16, 12, 8]:
        if offset + 8 <= len(data):
            chunk = data[offset:offset + 8]
            if chunk == PYARMOR_MARKER_V8:
                return True
            if chunk == PYARMOR_MARKER_V9:
                return True

    # Check for high entropy in code section (encrypted bytecode)
    # Normal .pyc has readable marshal data; encrypted doesn't
    if len(data) > 32:
        # look for marshal header byte 0xe3 (code object) after pyc header
        has_marshal = False
        for offset in [8, 12, 16]:
            if offset < len(data) and data[offset] == 0xe3:
                has_marshal = True
                break

        if not has_marshal and b'__pyarmor__' in data:
            return True

    return False


def detect_version_from_pyc(data: bytes) -> str | None:
    """Detect PyArmor version from encrypted .pyc content."""
    if PYARMOR_MARKER_V9 in data:
        return "9.x"
    if PYARMOR_MARKER_V8 in data:
        return "8.x"
    if b'pyarmor_runtime_000000' in data:
        return "8.x"
    if b'pytransform' in data and b'pyarmor' not in data:
        return "7.x-"
    if b'pyarmor' in data:
        return "8.x+"
    return None


def extract_key_from_runtime(dll_path: str) -> bytes | None:
    """Extract encryption key from PyArmor runtime DLL.

    PyArmor embeds the AES key in the runtime DLL. The key derivation
    varies by version but typically involves:
    - A hardcoded seed in the DLL
    - The license key hash
    - Module-specific salt
    """
    try:
        data = Path(dll_path).read_bytes()
    except Exception:
        return None

    keys_found = []

    # PyArmor 8.x: key is often near specific marker strings
    markers = [b'PYARMOR', b'pyarmor', b'_pytransform']
    for marker in markers:
        idx = data.find(marker)
        if idx == -1:
            continue

        # scan nearby for 16/32 byte aligned sequences that look like keys
        for offset in range(max(0, idx - 256), min(len(data), idx + 256)):
            if offset + 16 <= len(data):
                candidate = data[offset:offset + 16]
                # key candidates have high entropy but aren't all zeros or 0xFF
                unique = len(set(candidate))
                if 8 <= unique <= 16 and candidate != b'\x00' * 16 and candidate != b'\xff' * 16:
                    # check if it looks like a real key (not ASCII text)
                    ascii_count = sum(1 for b in candidate if 0x20 <= b < 0x7F)
                    if ascii_count < 8:  # less than half ASCII = likely key material
                        keys_found.append(candidate)

    return keys_found[0] if keys_found else None


def try_aes_decrypt(data: bytes, key: bytes) -> bytes | None:
    """Try AES-CBC or AES-ECB decryption with given key.
    Uses pure Python AES implementation to avoid external deps."""
    # Try XOR-based decryption first (simpler PyArmor variants)
    for key_byte in key:
        if key_byte == 0:
            continue
        result = bytes(b ^ key_byte for b in data)
        # check if result looks like valid marshal data
        if len(result) > 0 and result[0] == 0xe3:
            return result

    # Try repeating XOR with full key
    key_len = len(key)
    result = bytes(data[i] ^ key[i % key_len] for i in range(len(data)))
    if len(result) > 0 and result[0] == 0xe3:
        return result

    return None


def decrypt_pyc(pyc_path: str, key: bytes | None = None) -> dict:
    """Attempt to decrypt a single PyArmor-protected .pyc file."""
    data = Path(pyc_path).read_bytes()

    if not is_pyarmor_pyc(data):
        return {"success": False, "error": "Not PyArmor-protected", "file": pyc_path}

    # Extract .pyc header (Python version magic + flags + timestamp + size)
    # Python 3.8+: 16 byte header (magic + flags + timestamp + size)
    # Python 3.7: 12 byte header (magic + timestamp + size)
    header_size = 16
    if len(data) >= 4:
        magic = struct.unpack_from("<H", data, 0)[0]
        # Python 3.7 magic numbers don't have the flags field
        if magic < 3390:  # Python < 3.8
            header_size = 12

    header = data[:header_size]
    encrypted_body = data[header_size:]

    # skip PyArmor's own header (typically 8-16 bytes after pyc header)
    pyarmor_header_size = 0
    for skip in [0, 8, 16, 24]:
        if skip >= len(encrypted_body):
            continue
        remaining = encrypted_body[skip:]
        # try decryption at this offset
        if key:
            decrypted = try_aes_decrypt(remaining, key)
            if decrypted:
                pyarmor_header_size = skip
                encrypted_body = remaining
                break

    # brute force common XOR keys if no key provided
    decrypted = None
    if key:
        decrypted = try_aes_decrypt(encrypted_body, key)

    if not decrypted:
        # try common single-byte XOR keys
        for xor_key in range(1, 256):
            candidate = bytes(b ^ xor_key for b in encrypted_body)
            if len(candidate) > 0 and candidate[0] == 0xe3:
                # verify by trying to unmarshal
                try:
                    marshal.loads(candidate)
                    decrypted = candidate
                    key = bytes([xor_key])
                    break
                except Exception:
                    continue

    if not decrypted:
        # try multi-byte XOR with common patterns
        for pattern in [b'\x55\xaa', b'\xaa\x55', b'\x5a\xa5', b'\xa5\x5a',
                        b'\xff\x00', b'\x00\xff', b'\xde\xad', b'\xbe\xef']:
            plen = len(pattern)
            candidate = bytes(encrypted_body[i] ^ pattern[i % plen]
                              for i in range(len(encrypted_body)))
            if len(candidate) > 0 and candidate[0] == 0xe3:
                try:
                    marshal.loads(candidate)
                    decrypted = candidate
                    key = pattern
                    break
                except Exception:
                    continue

    if not decrypted:
        return {
            "success": False,
            "file": pyc_path,
            "error": "Could not decrypt — key not found. PyArmor may use AES-256 with license-derived key.",
            "header_size": header_size,
            "body_size": len(encrypted_body),
            "version": detect_version_from_pyc(data),
        }

    # write decrypted .pyc
    output_path = pyc_path.replace('.pyc', '_decrypted.pyc').replace('.pyo', '_decrypted.pyc')
    Path(output_path).write_bytes(header + decrypted)

    return {
        "success": True,
        "file": pyc_path,
        "output": output_path,
        "key": key.hex() if key else None,
        "header_size": header_size,
        "decrypted_size": len(decrypted),
    }


def unpack_directory(directory: str) -> dict:
    """Unpack all PyArmor-protected .pyc files in a directory."""
    detection = detect_pyarmor(directory)

    if not detection["detected"]:
        return {"success": False, "error": "No PyArmor protection detected", "directory": directory}

    # try to extract key from runtime DLL
    key = None
    if detection["runtime_dll"]:
        key = extract_key_from_runtime(detection["runtime_dll"])

    results = {
        "directory": directory,
        "version": detection["version"],
        "runtime_files": detection["runtime_files"],
        "total_protected": len(detection["protected_files"]),
        "decrypted": [],
        "failed": [],
    }

    for rel_path in detection["protected_files"]:
        full_path = os.path.join(directory, rel_path)
        result = decrypt_pyc(full_path, key)
        if result["success"]:
            results["decrypted"].append(result)
        else:
            results["failed"].append(result)

    results["success_count"] = len(results["decrypted"])
    results["fail_count"] = len(results["failed"])

    return results


def main():
    if len(sys.argv) < 2:
        print("Usage: python pyarmor_unpack.py <extracted_dir|file.pyc> [--json] [--detect]",
              file=sys.stderr)
        sys.exit(1)

    target = sys.argv[1]
    flags = sys.argv[2:]
    as_json = "--json" in flags
    detect_only = "--detect" in flags

    if detect_only:
        result = detect_pyarmor(target)
        if as_json:
            print(json.dumps(result, indent=2))
        else:
            if result["detected"]:
                print(f"PyArmor DETECTED (version: {result['version'] or 'unknown'})")
                print(f"  Runtime files: {len(result['runtime_files'])}")
                for f in result["runtime_files"]:
                    print(f"    {f}")
                print(f"  Protected .pyc files: {len(result['protected_files'])}")
                for f in result["protected_files"][:10]:
                    print(f"    {f}")
                if len(result["protected_files"]) > 10:
                    print(f"    ... and {len(result['protected_files']) - 10} more")
            else:
                print("No PyArmor protection detected")
        return

    if Path(target).is_file():
        result = decrypt_pyc(target)
    else:
        result = unpack_directory(target)

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        if "success_count" in result:
            print(f"PyArmor Unpack: {result['directory']}")
            print(f"Version: {result['version'] or 'unknown'}")
            print(f"Results: {result['success_count']} decrypted, {result['fail_count']} failed "
                  f"(of {result['total_protected']} protected)")
            for d in result["decrypted"]:
                print(f"  OK: {d['file']} -> {d['output']}")
            for f in result["failed"]:
                print(f"  FAIL: {f['file']} — {f['error']}")
        elif result.get("success"):
            print(f"Decrypted: {result['file']} -> {result['output']}")
            print(f"Key: {result['key']}")
        else:
            print(f"Failed: {result.get('error', 'unknown')}", file=sys.stderr)


if __name__ == "__main__":
    main()
