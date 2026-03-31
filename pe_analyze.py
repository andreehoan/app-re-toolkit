"""PE binary analyzer — headers, sections, imports, exports, metadata.

Extracts the same fields Rizin's PE parser does, using pefile.
Covers: PE headers, section table, import/export tables, Rich header,
.NET detection, timestamps, and embedded resource summary.

Usage:
    python pe_analyze.py <binary>
    python pe_analyze.py <binary> --json
    python pe_analyze.py <binary> --imports-only
    python pe_analyze.py <binary> --exports-only
"""

import sys
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import pefile


def analyze(filepath: str) -> dict:
    pe = pefile.PE(filepath)

    # Basic header info
    machine_map = {0x14C: "x86", 0x8664: "x86_64", 0xAA64: "ARM64", 0x1C0: "ARM"}
    machine = pe.FILE_HEADER.Machine
    arch = machine_map.get(machine, hex(machine))

    ts = pe.FILE_HEADER.TimeDateStamp
    compile_time = None
    if ts and ts != 0:
        try:
            compile_time = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        except (OSError, ValueError):
            compile_time = f"raw:{ts}"

    subsystem_map = {
        1: "native", 2: "GUI", 3: "console", 7: "POSIX",
        9: "WinCE", 10: "EFI", 14: "Xbox",
    }
    subsystem = subsystem_map.get(
        pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)
    )

    is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    is_64bit = pe.OPTIONAL_HEADER.Magic == 0x20B

    # .NET detection
    is_dotnet = False
    clr_version = None
    if hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR"):
        is_dotnet = True
    else:
        for section in pe.sections:
            name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
            if name == ".cormeta" or name == ".text":
                data = section.get_data()[:200]
                if b"_CorExeMain" in data or b"_CorDllMain" in data or b"mscoree" in data:
                    is_dotnet = True
                    break

    # Go detection
    is_go = False
    go_version = None
    for section in pe.sections:
        data = section.get_data()
        if b"runtime.main" in data or b"go.buildid" in data:
            is_go = True
            idx = data.find(b"go1.")
            if idx >= 0:
                end = data.find(b"\x00", idx)
                if end > idx and end - idx < 20:
                    go_version = data[idx:end].decode("ascii", errors="replace")
            break

    # Rust detection
    is_rust = False
    for section in pe.sections:
        data = section.get_data()[:50000]
        if b"rust_begin_unwind" in data or b"rust_panic" in data or b".rustc" in data:
            is_rust = True
            break

    # Sections
    sections = []
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
        sections.append({
            "name": name,
            "virtual_address": hex(section.VirtualAddress),
            "virtual_size": section.Misc_VirtualSize,
            "raw_size": section.SizeOfRawData,
            "executable": bool(section.Characteristics & 0x20000000),
            "writable": bool(section.Characteristics & 0x80000000),
            "readable": bool(section.Characteristics & 0x40000000),
        })

    # Imports
    imports = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("utf-8", errors="replace")
            funcs = []
            for imp in entry.imports:
                if imp.name:
                    funcs.append(imp.name.decode("utf-8", errors="replace"))
                else:
                    funcs.append(f"ordinal_{imp.ordinal}")
            imports.append({"dll": dll_name, "functions": funcs, "count": len(funcs)})

    # Delay imports
    delay_imports = []
    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
            dll_name = entry.dll.decode("utf-8", errors="replace")
            funcs = []
            for imp in entry.imports:
                if imp.name:
                    funcs.append(imp.name.decode("utf-8", errors="replace"))
                else:
                    funcs.append(f"ordinal_{imp.ordinal}")
            delay_imports.append({"dll": dll_name, "functions": funcs, "count": len(funcs)})

    # Exports
    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = exp.name.decode("utf-8", errors="replace") if exp.name else None
            exports.append({
                "name": name,
                "ordinal": exp.ordinal,
                "address": hex(pe.OPTIONAL_HEADER.ImageBase + exp.address) if exp.address else None,
                "forwarder": exp.forwarder.decode("utf-8", errors="replace") if exp.forwarder else None,
            })

    # Rich header
    rich_header = None
    if pe.RICH_HEADER:
        rich_header = {
            "checksum": hex(pe.RICH_HEADER.checksum) if hasattr(pe.RICH_HEADER, "checksum") else None,
            "entries": len(pe.RICH_HEADER.values) // 2 if pe.RICH_HEADER.values else 0,
        }

    # Debug directory
    debug_info = []
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            entry = {"type": dbg.struct.Type}
            if hasattr(dbg, "entry") and dbg.entry:
                if hasattr(dbg.entry, "PdbFileName"):
                    entry["pdb"] = dbg.entry.PdbFileName.decode("utf-8", errors="replace").rstrip("\x00")
            debug_info.append(entry)

    # TLS callbacks
    tls_callbacks = []
    if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        tls = pe.DIRECTORY_ENTRY_TLS
        if hasattr(tls, "callbacks") and tls.callbacks:
            tls_callbacks = [hex(cb) for cb in tls.callbacks if cb]

    file_size = Path(filepath).stat().st_size

    pe.close()

    result = {
        "file": filepath,
        "file_size": file_size,
        "architecture": arch,
        "is_64bit": is_64bit,
        "is_dll": is_dll,
        "subsystem": subsystem,
        "compile_time": compile_time,
        "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "framework": {
            "dotnet": is_dotnet,
            "go": is_go,
            "go_version": go_version,
            "rust": is_rust,
        },
        "sections": sections,
        "imports": imports,
        "delay_imports": delay_imports,
        "exports": exports,
        "import_dll_count": len(imports),
        "import_func_count": sum(i["count"] for i in imports),
        "export_count": len(exports),
        "rich_header": rich_header,
        "debug_info": debug_info,
        "tls_callbacks": tls_callbacks,
    }
    return result


def main():
    if len(sys.argv) < 2:
        print("Usage: python pe_analyze.py <binary> [--json] [--imports-only] [--exports-only]", file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]
    flags = sys.argv[2:]
    result = analyze(filepath)
    as_json = "--json" in flags

    if "--imports-only" in flags:
        data = result["imports"] + result["delay_imports"]
        if as_json:
            print(json.dumps(data, indent=2))
        else:
            for dll in data:
                print(f"\n{dll['dll']} ({dll['count']} functions):")
                for fn in dll["functions"]:
                    print(f"  {fn}")
        return

    if "--exports-only" in flags:
        if as_json:
            print(json.dumps(result["exports"], indent=2))
        else:
            for exp in result["exports"]:
                fwd = f" -> {exp['forwarder']}" if exp["forwarder"] else ""
                print(f"  {exp['ordinal']:4d}  {exp['name'] or '(unnamed)':40s}  {exp['address'] or ''}{fwd}")
        return

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"File: {result['file']} ({result['file_size']:,} bytes)")
        print(f"Arch: {result['architecture']} ({'64-bit' if result['is_64bit'] else '32-bit'})")
        print(f"Type: {'DLL' if result['is_dll'] else 'EXE'} ({result['subsystem']})")
        print(f"Compiled: {result['compile_time'] or 'unknown'}")
        print(f"Entry: {result['entry_point']}  Base: {result['image_base']}")

        fw = result["framework"]
        if fw["dotnet"]:
            print("Framework: .NET")
        elif fw["go"]:
            print(f"Framework: Go {fw['go_version'] or ''}")
        elif fw["rust"]:
            print("Framework: Rust")

        print(f"\nSections ({len(result['sections'])}):")
        for s in result["sections"]:
            perms = ("R" if s["readable"] else "-") + ("W" if s["writable"] else "-") + ("X" if s["executable"] else "-")
            print(f"  {s['name']:12s} {perms}  vsize={s['virtual_size']:>10,}  rsize={s['raw_size']:>10,}")

        print(f"\nImports: {result['import_dll_count']} DLLs, {result['import_func_count']} functions")
        for dll in result["imports"][:10]:
            print(f"  {dll['dll']} ({dll['count']})")
        if len(result["imports"]) > 10:
            print(f"  ... and {len(result['imports']) - 10} more DLLs")

        if result["exports"]:
            print(f"\nExports: {result['export_count']}")
            for exp in result["exports"][:10]:
                name = exp['name'] or f"ordinal_{exp['ordinal']}"
                print(f"  {name}")

        if result["debug_info"]:
            for d in result["debug_info"]:
                if "pdb" in d:
                    print(f"\nPDB: {d['pdb']}")

        if result["tls_callbacks"]:
            print(f"\nTLS Callbacks: {result['tls_callbacks']}")


if __name__ == "__main__":
    main()
