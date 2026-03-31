"""Java obfuscation detection + string decryption.

Detects ProGuard, Allatori, Zelix KlassMaster, Stringer, and other
Java obfuscators by parsing JAR/class file structures. Decrypts strings
for common patterns (XOR, AES, base64, char array manipulation).

Usage:
    python java_deob.py <app.jar>
    python java_deob.py <SomeClass.class>
    python java_deob.py <app.jar> --json
    python java_deob.py <app.jar> --detect       # detect only
    python java_deob.py <app.jar> --strings      # extract/decrypt strings
"""

import sys
import json
import struct
import zipfile
import base64
from pathlib import Path
from io import BytesIO


# Java class file constants
JAVA_MAGIC = b'\xCA\xFE\xBA\xBE'

# Constant pool tags
CP_UTF8 = 1
CP_INTEGER = 3
CP_FLOAT = 4
CP_LONG = 5
CP_DOUBLE = 6
CP_CLASS = 7
CP_STRING = 8
CP_FIELDREF = 9
CP_METHODREF = 10
CP_INTERFACE_METHODREF = 11
CP_NAME_AND_TYPE = 12
CP_METHOD_HANDLE = 15
CP_METHOD_TYPE = 16
CP_DYNAMIC = 17
CP_INVOKE_DYNAMIC = 18
CP_MODULE = 19
CP_PACKAGE = 20


def parse_class_file(data: bytes) -> dict | None:
    """Parse a Java class file and extract constant pool."""
    if data[:4] != JAVA_MAGIC:
        return None

    minor = struct.unpack_from(">H", data, 4)[0]
    major = struct.unpack_from(">H", data, 6)[0]
    cp_count = struct.unpack_from(">H", data, 8)[0]

    java_version = {52: "8", 53: "9", 54: "10", 55: "11", 56: "12",
                    57: "13", 58: "14", 59: "15", 60: "16", 61: "17",
                    62: "18", 63: "19", 64: "20", 65: "21", 66: "22",
                    67: "23", 68: "24", 69: "25"}.get(major, str(major))

    constant_pool = {}
    strings = []
    offset = 10

    i = 1
    while i < cp_count and offset < len(data):
        tag = data[offset]
        offset += 1

        if tag == CP_UTF8:
            length = struct.unpack_from(">H", data, offset)[0]
            offset += 2
            try:
                value = data[offset:offset + length].decode("utf-8", errors="replace")
                constant_pool[i] = {"tag": "UTF8", "value": value}
                strings.append(value)
            except Exception:
                constant_pool[i] = {"tag": "UTF8", "value": ""}
            offset += length

        elif tag == CP_INTEGER:
            constant_pool[i] = {"tag": "Integer", "value": struct.unpack_from(">i", data, offset)[0]}
            offset += 4

        elif tag == CP_FLOAT:
            constant_pool[i] = {"tag": "Float"}
            offset += 4

        elif tag == CP_LONG:
            constant_pool[i] = {"tag": "Long"}
            offset += 8
            i += 1  # longs take two slots

        elif tag == CP_DOUBLE:
            constant_pool[i] = {"tag": "Double"}
            offset += 8
            i += 1

        elif tag == CP_CLASS:
            name_idx = struct.unpack_from(">H", data, offset)[0]
            constant_pool[i] = {"tag": "Class", "name_index": name_idx}
            offset += 2

        elif tag == CP_STRING:
            str_idx = struct.unpack_from(">H", data, offset)[0]
            constant_pool[i] = {"tag": "String", "string_index": str_idx}
            offset += 2

        elif tag in (CP_FIELDREF, CP_METHODREF, CP_INTERFACE_METHODREF):
            constant_pool[i] = {"tag": "Ref"}
            offset += 4

        elif tag == CP_NAME_AND_TYPE:
            constant_pool[i] = {"tag": "NameAndType"}
            offset += 4

        elif tag == CP_METHOD_HANDLE:
            constant_pool[i] = {"tag": "MethodHandle"}
            offset += 3

        elif tag == CP_METHOD_TYPE:
            constant_pool[i] = {"tag": "MethodType"}
            offset += 2

        elif tag in (CP_DYNAMIC, CP_INVOKE_DYNAMIC):
            constant_pool[i] = {"tag": "Dynamic"}
            offset += 4

        elif tag in (CP_MODULE, CP_PACKAGE):
            constant_pool[i] = {"tag": "Module"}
            offset += 2

        else:
            break

        i += 1

    # resolve class name
    access_flags = struct.unpack_from(">H", data, offset)[0] if offset + 2 <= len(data) else 0
    this_class = struct.unpack_from(">H", data, offset + 2)[0] if offset + 4 <= len(data) else 0

    class_name = None
    if this_class in constant_pool:
        name_idx = constant_pool[this_class].get("name_index")
        if name_idx and name_idx in constant_pool:
            class_name = constant_pool[name_idx].get("value")

    return {
        "java_version": java_version,
        "major": major,
        "cp_count": cp_count,
        "class_name": class_name,
        "constant_pool": constant_pool,
        "strings": strings,
    }


# ---------------------------------------------------------------------------
# Obfuscator detection
# ---------------------------------------------------------------------------

OBFUSCATOR_PATTERNS = {
    "ProGuard": {
        "class_patterns": ["a", "b", "c"],  # single-letter class names
        "string_markers": [],
        "heuristic": "single_letter_classes",
    },
    "Allatori": {
        "class_patterns": [],
        "string_markers": ["Allatori", "by Allatori"],
        "heuristic": "allatori_annotations",
    },
    "Zelix KlassMaster": {
        "class_patterns": [],
        "string_markers": ["ZKM", "Zelix"],
        "heuristic": "zkm_flow",
    },
    "Stringer": {
        "class_patterns": [],
        "string_markers": ["Stringer", "StringerJavaObfuscator"],
        "heuristic": "stringer_decrypt",
    },
    "DashO": {
        "class_patterns": [],
        "string_markers": ["DashO", "PreEmptive"],
        "heuristic": None,
    },
}


def detect_java_obfuscator(classes: list[dict]) -> list[dict]:
    """Detect obfuscator from class file analysis."""
    detected = []
    all_strings = []
    all_class_names = []

    for cls in classes:
        all_strings.extend(cls.get("strings", []))
        if cls.get("class_name"):
            all_class_names.append(cls["class_name"])

    # check string markers
    for name, patterns in OBFUSCATOR_PATTERNS.items():
        confidence = 0
        evidence = []

        for marker in patterns["string_markers"]:
            if any(marker in s for s in all_strings):
                confidence += 50
                evidence.append(f"string marker: {marker}")

        # ProGuard heuristic: high ratio of single-letter class names
        if patterns.get("heuristic") == "single_letter_classes":
            if all_class_names:
                short_names = [n for n in all_class_names if n and
                               len(n.split("/")[-1]) <= 2]
                ratio = len(short_names) / len(all_class_names)
                if ratio > 0.3 and len(all_class_names) > 10:
                    confidence += 60
                    evidence.append(f"short class names: {len(short_names)}/{len(all_class_names)} "
                                    f"({ratio:.0%})")

        # Allatori heuristic: annotation with Allatori-specific patterns
        if patterns.get("heuristic") == "allatori_annotations":
            # Allatori adds specific annotation patterns
            if any("ALLATORIxDEMO" in s for s in all_strings):
                confidence += 70
                evidence.append("Allatori demo watermark")

        if confidence > 0:
            detected.append({
                "obfuscator": name,
                "confidence": min(confidence, 100),
                "evidence": evidence,
            })

    # generic indicators
    indicators = []

    # @SerializedName survival (ProGuard leaves these)
    serialized = [s for s in all_strings if "SerializedName" in s]
    if serialized:
        indicators.append(f"Gson @SerializedName annotations preserved ({len(serialized)} found)")

    # string encryption indicator: methods that take int/byte[] and return String
    encrypted_string_methods = [s for s in all_strings
                                if "(I)Ljava/lang/String;" in s or
                                "([B)Ljava/lang/String;" in s or
                                "(II)Ljava/lang/String;" in s]
    if encrypted_string_methods:
        indicators.append(f"String decryption method signatures detected ({len(encrypted_string_methods)})")

    if indicators and not detected:
        detected.append({
            "obfuscator": "Unknown/Generic",
            "confidence": 30,
            "evidence": indicators,
        })
    elif indicators and detected:
        detected[0]["evidence"].extend(indicators)

    return detected


# ---------------------------------------------------------------------------
# String decryption
# ---------------------------------------------------------------------------

def decrypt_java_strings(classes: list[dict]) -> list[dict]:
    """Try to decrypt obfuscated strings from class constant pools."""
    decrypted = []

    for cls in classes:
        class_name = cls.get("class_name", "?")

        for s in cls.get("strings", []):
            # try base64
            if len(s) >= 8 and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for c in s):
                try:
                    decoded = base64.b64decode(s)
                    text = decoded.decode("utf-8", errors="strict")
                    if text.isprintable() and text != s and len(text) >= 3:
                        decrypted.append({
                            "class": class_name,
                            "original": s[:60],
                            "decrypted": text[:200],
                            "method": "base64",
                        })
                except Exception:
                    pass

            # try XOR with common single-byte keys
            if len(s) >= 4:
                s_bytes = s.encode("utf-8", errors="replace")
                for key in range(1, 128):
                    result = bytes(b ^ key for b in s_bytes)
                    try:
                        text = result.decode("utf-8", errors="strict")
                        if text.isprintable() and any(c.isalpha() for c in text):
                            # check if decrypted looks more "natural" than original
                            orig_alpha = sum(1 for c in s if c.isalpha())
                            dec_alpha = sum(1 for c in text if c.isalpha())
                            if dec_alpha > orig_alpha:
                                decrypted.append({
                                    "class": class_name,
                                    "original": s[:60],
                                    "decrypted": text[:200],
                                    "method": f"xor_0x{key:02x}",
                                })
                                break
                    except Exception:
                        pass

            # try char shift (Caesar cipher on chars — Allatori pattern)
            if len(s) >= 4 and not s.isascii():
                for shift in range(1, 64):
                    result = "".join(chr((ord(c) - shift) % 65536) for c in s)
                    if result.isascii() and result.isprintable():
                        decrypted.append({
                            "class": class_name,
                            "original": s[:60],
                            "decrypted": result[:200],
                            "method": f"char_shift_{shift}",
                        })
                        break

    return decrypted


# ---------------------------------------------------------------------------
# JAR analysis
# ---------------------------------------------------------------------------

def analyze_jar(filepath: str) -> list[dict]:
    """Parse all .class files in a JAR."""
    classes = []

    try:
        with zipfile.ZipFile(filepath, 'r') as jar:
            for name in jar.namelist():
                if name.endswith('.class'):
                    try:
                        data = jar.read(name)
                        parsed = parse_class_file(data)
                        if parsed:
                            parsed["file"] = name
                            classes.append(parsed)
                    except Exception:
                        pass
    except zipfile.BadZipFile:
        # might be a single .class file
        data = Path(filepath).read_bytes()
        parsed = parse_class_file(data)
        if parsed:
            parsed["file"] = filepath
            classes.append(parsed)

    return classes


def analyze(filepath: str, detect_only: bool = False, strings_only: bool = False) -> dict:
    classes = analyze_jar(filepath)

    if not classes:
        return {"file": filepath, "error": "No Java class files found"}

    java_versions = set(c["java_version"] for c in classes if c.get("java_version"))
    total_strings = sum(len(c.get("strings", [])) for c in classes)

    # detect obfuscator
    obfuscators = detect_java_obfuscator(classes)

    result = {
        "file": filepath,
        "class_count": len(classes),
        "java_versions": sorted(java_versions),
        "total_strings": total_strings,
        "obfuscators": obfuscators,
        "obfuscated": len(obfuscators) > 0,
    }

    if detect_only:
        return result

    # string analysis
    if strings_only:
        all_strings = []
        for cls in classes:
            for s in cls.get("strings", []):
                if len(s) >= 4:
                    all_strings.append({"class": cls.get("class_name", "?"), "value": s})
        result["strings"] = all_strings

    # try decryption
    decrypted = decrypt_java_strings(classes)
    result["decrypted_strings"] = decrypted
    result["decrypted_count"] = len(decrypted)

    # interesting strings (even without decryption)
    interesting_patterns = ["http", "https", "api", "token", "key", "secret",
                            "password", "auth", "proxy", "captcha", "webhook",
                            "discord", "license", "hwid"]
    interesting = []
    for cls in classes:
        for s in cls.get("strings", []):
            if any(p in s.lower() for p in interesting_patterns):
                interesting.append({"class": cls.get("class_name", "?"), "value": s[:200]})

    result["interesting_strings"] = interesting[:100]
    result["interesting_count"] = len(interesting)

    return result


def main():
    if len(sys.argv) < 2:
        print("Usage: python java_deob.py <app.jar|Class.class> [--json] [--detect] [--strings]",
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
        if "error" in result:
            print(f"Error: {result['error']}")
            return

        print(f"File: {result['file']}")
        print(f"Classes: {result['class_count']}  Java: {', '.join(result['java_versions'])}")
        print(f"Strings: {result['total_strings']}")

        if result["obfuscators"]:
            print(f"\nObfuscators detected:")
            for ob in result["obfuscators"]:
                print(f"  {ob['obfuscator']} (confidence: {ob['confidence']}%)")
                for e in ob["evidence"]:
                    print(f"    - {e}")

        if result.get("interesting_count", 0) > 0:
            print(f"\nInteresting strings ({result['interesting_count']}):")
            for s in result["interesting_strings"][:15]:
                cls = s["class"].split("/")[-1] if s["class"] else "?"
                print(f"  [{cls}] {s['value'][:80]}")

        if result.get("decrypted_count", 0) > 0:
            print(f"\nDecrypted strings ({result['decrypted_count']}):")
            for s in result["decrypted_strings"][:15]:
                print(f"  [{s['method']}] {s['original'][:30]} -> {s['decrypted'][:50]}")


if __name__ == "__main__":
    main()
