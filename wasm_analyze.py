"""WASM module analyzer — sections, functions, imports, exports, strings.

Parses WebAssembly binary format to extract structure without needing
a full runtime. Useful for RE of DataDome, Incapsula, and other anti-bot
WASM modules.

Usage:
    python wasm_analyze.py <module.wasm>
    python wasm_analyze.py <module.wasm> --json
    python wasm_analyze.py <module.wasm> --strings
"""

import sys
import json
import struct
from pathlib import Path

WASM_MAGIC = b"\x00asm"
WASM_VERSION = 1

SECTION_NAMES = {
    0: "custom", 1: "type", 2: "import", 3: "function",
    4: "table", 5: "memory", 6: "global", 7: "export",
    8: "start", 9: "element", 10: "code", 11: "data",
    12: "datacount",
}

EXPORT_KINDS = {0: "function", 1: "table", 2: "memory", 3: "global"}
IMPORT_KINDS = EXPORT_KINDS

VALUE_TYPES = {
    0x7F: "i32", 0x7E: "i64", 0x7D: "f32", 0x7C: "f64",
    0x7B: "v128", 0x70: "funcref", 0x6F: "externref",
}


def read_leb128(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            break
        shift += 7
    return result, offset


def read_name(data: bytes, offset: int) -> tuple[str, int]:
    length, offset = read_leb128(data, offset)
    name = data[offset:offset + length].decode("utf-8", errors="replace")
    return name, offset + length


def parse_type_section(data: bytes) -> list[dict]:
    types = []
    count, offset = read_leb128(data, 0)
    for _ in range(count):
        form = data[offset]
        offset += 1
        if form != 0x60:
            break
        param_count, offset = read_leb128(data, offset)
        params = []
        for _ in range(param_count):
            params.append(VALUE_TYPES.get(data[offset], hex(data[offset])))
            offset += 1
        result_count, offset = read_leb128(data, offset)
        results = []
        for _ in range(result_count):
            results.append(VALUE_TYPES.get(data[offset], hex(data[offset])))
            offset += 1
        types.append({"params": params, "results": results})
    return types


def parse_import_section(data: bytes) -> list[dict]:
    imports = []
    count, offset = read_leb128(data, 0)
    for _ in range(count):
        module, offset = read_name(data, offset)
        name, offset = read_name(data, offset)
        kind = data[offset]
        offset += 1
        kind_name = IMPORT_KINDS.get(kind, f"unknown({kind})")
        if kind == 0:  # function
            type_idx, offset = read_leb128(data, offset)
            imports.append({"module": module, "name": name, "kind": kind_name, "type_index": type_idx})
        elif kind == 1:  # table
            offset += 1  # reftype
            _, offset = read_leb128(data, offset)  # limits flag
            _, offset = read_leb128(data, offset)  # min
            imports.append({"module": module, "name": name, "kind": kind_name})
        elif kind == 2:  # memory
            flag, offset = read_leb128(data, offset)
            _, offset = read_leb128(data, offset)  # min
            if flag & 1:
                _, offset = read_leb128(data, offset)  # max
            imports.append({"module": module, "name": name, "kind": kind_name})
        elif kind == 3:  # global
            offset += 1  # valtype
            offset += 1  # mutability
            imports.append({"module": module, "name": name, "kind": kind_name})
        else:
            imports.append({"module": module, "name": name, "kind": kind_name})
    return imports


def parse_export_section(data: bytes) -> list[dict]:
    exports = []
    count, offset = read_leb128(data, 0)
    for _ in range(count):
        name, offset = read_name(data, offset)
        kind = data[offset]
        offset += 1
        index, offset = read_leb128(data, offset)
        exports.append({
            "name": name,
            "kind": EXPORT_KINDS.get(kind, f"unknown({kind})"),
            "index": index,
        })
    return exports


def parse_function_section(data: bytes) -> list[int]:
    type_indices = []
    count, offset = read_leb128(data, 0)
    for _ in range(count):
        idx, offset = read_leb128(data, offset)
        type_indices.append(idx)
    return type_indices


def parse_code_section(data: bytes) -> list[dict]:
    functions = []
    count, offset = read_leb128(data, 0)
    for _ in range(count):
        body_size, offset = read_leb128(data, offset)
        body_start = offset
        local_count, inner_offset = read_leb128(data, offset)
        total_locals = 0
        for _ in range(local_count):
            n, inner_offset = read_leb128(data, inner_offset)
            inner_offset += 1  # valtype
            total_locals += n
        functions.append({
            "body_offset": body_start,
            "body_size": body_size,
            "local_count": total_locals,
        })
        offset = body_start + body_size
    return functions


def extract_data_strings(data: bytes, min_length: int = 6) -> list[dict]:
    """Extract printable strings from data section payloads."""
    strings = []
    count, offset = read_leb128(data, 0)
    for seg_idx in range(count):
        # data segment: mode (0=active, 1=passive, 2=active with memidx)
        mode, offset = read_leb128(data, offset)
        if mode == 0:
            # skip init expr (expect i32.const + end)
            while offset < len(data) and data[offset] != 0x0B:
                offset += 1
            offset += 1  # skip end opcode
        elif mode == 2:
            _, offset = read_leb128(data, offset)  # memidx
            while offset < len(data) and data[offset] != 0x0B:
                offset += 1
            offset += 1

        seg_size, offset = read_leb128(data, offset)
        seg_data = data[offset:offset + seg_size]

        # extract printable ASCII runs
        current = []
        start_pos = 0
        for i, b in enumerate(seg_data):
            if 0x20 <= b < 0x7F:
                if not current:
                    start_pos = i
                current.append(chr(b))
            else:
                if len(current) >= min_length:
                    strings.append({
                        "segment": seg_idx,
                        "offset_in_segment": start_pos,
                        "data_offset": offset + start_pos,
                        "value": "".join(current),
                    })
                current = []
        if len(current) >= min_length:
            strings.append({
                "segment": seg_idx,
                "offset_in_segment": start_pos,
                "data_offset": offset + start_pos,
                "value": "".join(current),
            })

        offset += seg_size
    return strings


def analyze(filepath: str) -> dict:
    raw = Path(filepath).read_bytes()

    if raw[:4] != WASM_MAGIC:
        return {"error": "Not a WASM file", "file": filepath}

    version = struct.unpack_from("<I", raw, 4)[0]
    offset = 8

    sections_summary = []
    types = []
    imports = []
    exports = []
    func_type_indices = []
    code_bodies = []
    data_strings = []
    custom_sections = []

    while offset < len(raw):
        section_id = raw[offset]
        offset += 1
        section_size, offset = read_leb128(raw, offset)
        section_data = raw[offset:offset + section_size]
        section_name = SECTION_NAMES.get(section_id, f"unknown({section_id})")

        sections_summary.append({
            "id": section_id,
            "name": section_name,
            "offset": offset,
            "size": section_size,
        })

        try:
            if section_id == 0:  # custom
                name, _ = read_name(section_data, 0)
                custom_sections.append({"name": name, "size": section_size})
            elif section_id == 1:
                types = parse_type_section(section_data)
            elif section_id == 2:
                imports = parse_import_section(section_data)
            elif section_id == 3:
                func_type_indices = parse_function_section(section_data)
            elif section_id == 7:
                exports = parse_export_section(section_data)
            elif section_id == 10:
                code_bodies = parse_code_section(section_data)
            elif section_id == 11:
                data_strings = extract_data_strings(section_data)
        except Exception:
            pass  # best-effort parsing

        offset += section_size

    # Build function table: merge type indices with code bodies
    import_func_count = sum(1 for i in imports if i["kind"] == "function")
    functions = []
    for i, type_idx in enumerate(func_type_indices):
        func = {
            "index": import_func_count + i,
            "type_index": type_idx,
            "signature": types[type_idx] if type_idx < len(types) else None,
        }
        if i < len(code_bodies):
            func["body_size"] = code_bodies[i]["body_size"]
            func["local_count"] = code_bodies[i]["local_count"]
        # check if exported
        for exp in exports:
            if exp["kind"] == "function" and exp["index"] == func["index"]:
                func["export_name"] = exp["name"]
                break
        functions.append(func)

    return {
        "file": filepath,
        "file_size": len(raw),
        "version": version,
        "sections": sections_summary,
        "custom_sections": custom_sections,
        "type_count": len(types),
        "import_count": len(imports),
        "function_count": len(functions),
        "export_count": len(exports),
        "imports": imports,
        "exports": exports,
        "functions": functions,
        "data_strings": data_strings,
    }


def main():
    if len(sys.argv) < 2:
        print("Usage: python wasm_analyze.py <module.wasm> [--json] [--strings]", file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]
    flags = sys.argv[2:]
    result = analyze(filepath)
    as_json = "--json" in flags

    if "error" in result:
        print(f"Error: {result['error']}", file=sys.stderr)
        sys.exit(1)

    if "--strings" in flags:
        if as_json:
            print(json.dumps(result["data_strings"], indent=2))
        else:
            for s in result["data_strings"]:
                print(f"  seg{s['segment']}+{s['offset_in_segment']:04x}: {s['value']}")
        return

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"File: {result['file']} ({result['file_size']:,} bytes)")
        print(f"WASM version: {result['version']}")
        print(f"Types: {result['type_count']}  Imports: {result['import_count']}  "
              f"Functions: {result['function_count']}  Exports: {result['export_count']}")

        if result["imports"]:
            print(f"\nImports ({len(result['imports'])}):")
            for imp in result["imports"]:
                print(f"  {imp['module']}.{imp['name']} ({imp['kind']})")

        if result["exports"]:
            print(f"\nExports ({len(result['exports'])}):")
            for exp in result["exports"]:
                print(f"  {exp['name']} ({exp['kind']}, idx={exp['index']})")

        if result["functions"]:
            exported = [f for f in result["functions"] if "export_name" in f]
            largest = sorted(result["functions"], key=lambda f: f.get("body_size", 0), reverse=True)[:10]
            print(f"\nExported functions ({len(exported)}):")
            for f in exported:
                sig = f["signature"]
                sig_str = f"({', '.join(sig['params'])}) -> ({', '.join(sig['results'])})" if sig else "?"
                print(f"  [{f['index']}] {f['export_name']} {sig_str}  body={f.get('body_size', '?')}B")
            print(f"\nLargest functions (top 10):")
            for f in largest:
                name = f.get("export_name", f"func_{f['index']}")
                print(f"  [{f['index']}] {name}  body={f.get('body_size', '?')}B  locals={f.get('local_count', '?')}")

        if result["data_strings"]:
            print(f"\nData strings ({len(result['data_strings'])}):")
            for s in result["data_strings"][:30]:
                print(f"  {s['value'][:80]}")
            if len(result["data_strings"]) > 30:
                print(f"  ... and {len(result['data_strings']) - 30} more")


if __name__ == "__main__":
    main()
