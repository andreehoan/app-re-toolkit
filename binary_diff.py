"""Binary diff — compare two versions of the same app.

Ported from antibot-decoder's px-diff.js pattern. Instead of diffing
anti-bot payloads, this diffs binary analysis results: new/removed
strings, imports, exports, functions. Severity classification for
each change.

Usage:
    python binary_diff.py <current.exe> <previous.exe>
    python binary_diff.py <current.exe> <previous.exe> --json
    python binary_diff.py <current.exe> <previous.exe> --strings-only
    python binary_diff.py <current.exe> <previous.exe> --imports-only
"""

import sys
import json
from pathlib import Path

import pefile


# severity for different types of changes
IMPORT_SEVERITY = {
    # high severity — new capabilities
    "ws2_32.dll": "high",       # networking
    "winhttp.dll": "high",
    "wininet.dll": "high",
    "crypt32.dll": "high",      # crypto
    "advapi32.dll": "medium",   # registry/services
    "shell32.dll": "medium",
    "user32.dll": "low",
    "kernel32.dll": "low",
    "ntdll.dll": "low",
    "msvcrt.dll": "low",
}

STRING_SEVERITY_KEYWORDS = {
    "high": ["password", "token", "secret", "api_key", "apikey", "auth",
             "credential", "webhook", "discord.com/api", "license"],
    "medium": ["http://", "https://", "proxy", "captcha", "endpoint",
               "api/", "/v1/", "/v2/", "socket", "wss://"],
    "low": ["error", "warning", "debug", "version", "update"],
}


def extract_strings(pe: pefile.PE, image_base: int, min_length: int = 8) -> set[str]:
    """Extract strings from data sections."""
    strings = set()
    for section in pe.sections:
        data = section.get_data()
        current = []
        for b in data:
            if 0x20 <= b < 0x7F:
                current.append(chr(b))
            else:
                if len(current) >= min_length:
                    strings.add("".join(current))
                current = []
        if len(current) >= min_length:
            strings.add("".join(current))
    return strings


def extract_imports(pe: pefile.PE) -> dict[str, set[str]]:
    """Extract imports as {dll: {function, ...}}."""
    imports = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("utf-8", errors="replace").lower()
            funcs = set()
            for imp in entry.imports:
                if imp.name:
                    funcs.add(imp.name.decode("utf-8", errors="replace"))
                else:
                    funcs.add(f"ordinal_{imp.ordinal}")
            imports[dll] = funcs
    return imports


def extract_exports(pe: pefile.PE) -> set[str]:
    """Extract export names."""
    exports = set()
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exports.add(exp.name.decode("utf-8", errors="replace"))
    return exports


def classify_string_severity(s: str) -> str:
    s_lower = s.lower()
    for sev, keywords in STRING_SEVERITY_KEYWORDS.items():
        if any(kw in s_lower for kw in keywords):
            return sev
    return "info"


def diff_strings(current_strings: set[str], previous_strings: set[str]) -> dict:
    added = current_strings - previous_strings
    removed = previous_strings - current_strings
    unchanged = current_strings & previous_strings

    added_classified = []
    for s in sorted(added):
        sev = classify_string_severity(s)
        added_classified.append({"value": s[:200], "severity": sev})

    removed_classified = []
    for s in sorted(removed):
        sev = classify_string_severity(s)
        removed_classified.append({"value": s[:200], "severity": sev})

    # sort by severity
    sev_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    added_classified.sort(key=lambda x: sev_order.get(x["severity"], 3))
    removed_classified.sort(key=lambda x: sev_order.get(x["severity"], 3))

    return {
        "added": added_classified,
        "removed": removed_classified,
        "added_count": len(added),
        "removed_count": len(removed),
        "unchanged_count": len(unchanged),
        "total_current": len(current_strings),
        "total_previous": len(previous_strings),
    }


def diff_imports(current_imports: dict, previous_imports: dict) -> dict:
    current_dlls = set(current_imports.keys())
    previous_dlls = set(previous_imports.keys())

    new_dlls = current_dlls - previous_dlls
    removed_dlls = previous_dlls - current_dlls
    common_dlls = current_dlls & previous_dlls

    new_functions = []
    removed_functions = []

    for dll in new_dlls:
        sev = IMPORT_SEVERITY.get(dll, "medium")
        for func in sorted(current_imports[dll]):
            new_functions.append({"dll": dll, "function": func, "severity": sev})

    for dll in removed_dlls:
        for func in sorted(previous_imports[dll]):
            removed_functions.append({"dll": dll, "function": func, "severity": "info"})

    for dll in common_dlls:
        cur = current_imports[dll]
        prev = previous_imports[dll]
        added = cur - prev
        removed = prev - cur
        sev = IMPORT_SEVERITY.get(dll, "low")
        for func in sorted(added):
            new_functions.append({"dll": dll, "function": func, "severity": sev})
        for func in sorted(removed):
            removed_functions.append({"dll": dll, "function": func, "severity": "info"})

    sev_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    new_functions.sort(key=lambda x: sev_order.get(x["severity"], 3))

    return {
        "new_dlls": sorted(new_dlls),
        "removed_dlls": sorted(removed_dlls),
        "new_functions": new_functions,
        "removed_functions": removed_functions,
        "new_function_count": len(new_functions),
        "removed_function_count": len(removed_functions),
    }


def diff_exports(current_exports: set[str], previous_exports: set[str]) -> dict:
    added = current_exports - previous_exports
    removed = previous_exports - current_exports

    return {
        "added": sorted(added),
        "removed": sorted(removed),
        "added_count": len(added),
        "removed_count": len(removed),
    }


def analyze(current_path: str, previous_path: str) -> dict:
    cur_pe = pefile.PE(current_path)
    prev_pe = pefile.PE(previous_path)

    cur_base = cur_pe.OPTIONAL_HEADER.ImageBase
    prev_base = prev_pe.OPTIONAL_HEADER.ImageBase

    # basic info
    cur_size = Path(current_path).stat().st_size
    prev_size = Path(previous_path).stat().st_size
    size_delta = cur_size - prev_size

    # sections comparison
    cur_sections = {s.Name.rstrip(b"\x00").decode("utf-8", errors="replace"): s.SizeOfRawData
                    for s in cur_pe.sections}
    prev_sections = {s.Name.rstrip(b"\x00").decode("utf-8", errors="replace"): s.SizeOfRawData
                     for s in prev_pe.sections}

    section_changes = []
    for name in set(cur_sections.keys()) | set(prev_sections.keys()):
        cur_s = cur_sections.get(name, 0)
        prev_s = prev_sections.get(name, 0)
        if cur_s != prev_s:
            section_changes.append({
                "name": name,
                "current_size": cur_s,
                "previous_size": prev_s,
                "delta": cur_s - prev_s,
            })

    # diff components
    string_diff = diff_strings(
        extract_strings(cur_pe, cur_base),
        extract_strings(prev_pe, prev_base)
    )
    import_diff = diff_imports(
        extract_imports(cur_pe),
        extract_imports(prev_pe)
    )
    export_diff = diff_exports(
        extract_exports(cur_pe),
        extract_exports(prev_pe)
    )

    cur_pe.close()
    prev_pe.close()

    # compute overall score (similarity)
    total_strings = max(string_diff["total_current"], string_diff["total_previous"], 1)
    string_similarity = round(string_diff["unchanged_count"] / total_strings * 100)

    # high severity count
    high_sev_count = (
        sum(1 for s in string_diff["added"] if s["severity"] == "high") +
        sum(1 for f in import_diff["new_functions"] if f["severity"] == "high")
    )

    return {
        "current": current_path,
        "previous": previous_path,
        "size_delta": size_delta,
        "size_current": cur_size,
        "size_previous": prev_size,
        "string_similarity": string_similarity,
        "high_severity_changes": high_sev_count,
        "section_changes": section_changes,
        "strings": string_diff,
        "imports": import_diff,
        "exports": export_diff,
    }


def main():
    if len(sys.argv) < 3:
        print("Usage: python binary_diff.py <current.exe> <previous.exe> [--json] [--strings-only] [--imports-only]",
              file=sys.stderr)
        sys.exit(1)

    current = sys.argv[1]
    previous = sys.argv[2]
    flags = sys.argv[3:]
    as_json = "--json" in flags

    result = analyze(current, previous)

    if "--strings-only" in flags:
        data = result["strings"]
        if as_json:
            print(json.dumps(data, indent=2))
        else:
            print(f"Strings: +{data['added_count']} -{data['removed_count']} ={data['unchanged_count']}")
            if data["added"]:
                print(f"\nAdded ({data['added_count']}):")
                for s in data["added"][:30]:
                    print(f"  [{s['severity'].upper():6s}] {s['value'][:80]}")
            if data["removed"]:
                print(f"\nRemoved ({data['removed_count']}):")
                for s in data["removed"][:20]:
                    print(f"  {s['value'][:80]}")
        return

    if "--imports-only" in flags:
        data = result["imports"]
        if as_json:
            print(json.dumps(data, indent=2))
        else:
            if data["new_dlls"]:
                print(f"New DLLs: {', '.join(data['new_dlls'])}")
            if data["new_functions"]:
                print(f"\nNew imports ({data['new_function_count']}):")
                for f in data["new_functions"]:
                    print(f"  [{f['severity'].upper():6s}] {f['dll']}!{f['function']}")
            if data["removed_functions"]:
                print(f"\nRemoved imports ({data['removed_function_count']}):")
                for f in data["removed_functions"][:20]:
                    print(f"  {f['dll']}!{f['function']}")
        return

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"=== Binary Diff ===")
        print(f"Current:  {result['current']} ({result['size_current']:,} bytes)")
        print(f"Previous: {result['previous']} ({result['size_previous']:,} bytes)")
        print(f"Size delta: {result['size_delta']:+,} bytes")
        print(f"String similarity: {result['string_similarity']}%")
        if result["high_severity_changes"]:
            print(f"HIGH SEVERITY CHANGES: {result['high_severity_changes']}")

        if result["section_changes"]:
            print(f"\nSection changes:")
            for sc in result["section_changes"]:
                print(f"  {sc['name']:12s} {sc['previous_size']:>10,} -> {sc['current_size']:>10,} ({sc['delta']:+,})")

        sd = result["strings"]
        print(f"\nStrings: +{sd['added_count']} -{sd['removed_count']} ={sd['unchanged_count']}")
        high_strings = [s for s in sd["added"] if s["severity"] in ("high", "medium")]
        if high_strings:
            print(f"  Notable new strings:")
            for s in high_strings[:10]:
                print(f"    [{s['severity'].upper()}] {s['value'][:80]}")

        id = result["imports"]
        if id["new_dlls"] or id["new_functions"]:
            print(f"\nImports: +{id['new_function_count']} -{id['removed_function_count']}")
            if id["new_dlls"]:
                print(f"  New DLLs: {', '.join(id['new_dlls'])}")
            high_imports = [f for f in id["new_functions"] if f["severity"] in ("high", "medium")]
            if high_imports:
                for f in high_imports[:10]:
                    print(f"  [{f['severity'].upper()}] {f['dll']}!{f['function']}")

        ed = result["exports"]
        if ed["added_count"] or ed["removed_count"]:
            print(f"\nExports: +{ed['added_count']} -{ed['removed_count']}")


if __name__ == "__main__":
    main()
