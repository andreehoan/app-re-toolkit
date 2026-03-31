# App RE Toolkit

Static reverse engineering toolkit for desktop applications. Pure Python, JSON output, optimized for LLM agents (Claude Code, app-recon).

## What It Does

Analyzes Windows desktop apps (PE, WASM) without executing them. Algorithms ported from Rizin, Ghidra, GoStringUngarbler, GoResolver, de4dotEx, and java-deobfuscator — rewritten as lightweight Python modules.

## Commands

```bash
python analyze.py <command> <target> [--json]
```

| Command | What It Does |
|---------|-------------|
| `full` | Auto-detect format, run all applicable analyses |
| `pe` | PE headers, sections, imports, exports, framework detection |
| `entropy` | Detect packed/encrypted sections (Shannon entropy) |
| `functions` | Find function boundaries (call targets + prologue patterns) |
| `xref` | Find string cross-references — WHERE strings are used in code |
| `callgraph` | Function call graph (caller → callee edges) |
| `go` | Go binary analysis (gopclntab, Garble detection) |
| `degarble` | Decrypt Garble-obfuscated strings in Go binaries |
| `goresolve` | CFG-based function signature matching across Go versions |
| `wasm` | WASM module structure (sections, functions, imports, exports) |
| `upx` | Detect and unpack UPX-compressed binaries |
| `pyarmor` | Detect and unpack PyArmor 8-9.x protected .pyc files |
| `dotnet` | .NET obfuscation detection + string decryption |
| `java` | Java obfuscation detection + string decryption |
| `diff` | Compare two versions of same binary |

## Install

```bash
pip install -r requirements.txt
```

3 dependencies: `capstone`, `pefile`, `wasm-tob`

## Examples

```bash
# Full analysis on any binary
python analyze.py full app.exe --json

# Find where interesting strings are used
python analyze.py xref app.exe --filter "http|api|token|password" --json

# Compare two versions of the same app
python analyze.py diff v2.exe v1.exe --json

# Analyze a Go+Garble binary
python analyze.py go bot.exe --json
python analyze.py degarble bot.exe --json

# Check if packed
python analyze.py entropy app.exe
```
