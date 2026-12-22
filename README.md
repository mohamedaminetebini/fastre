# fastre

Fast reverse engineering of very large Windows programs, made for AI agents.

fastre is an [MCP](https://modelcontextprotocol.io) server written in Rust. Instead of analysing a
whole program first, it reads the function table already in the file, records every reference using several
CPU cores, and works out the rest when asked. A 543 MB program with 675,000 functions is indexed in
about 1.5 seconds on 6 cores once the file is in memory. After that, most questions take a few milliseconds.

It can:

- find text, imports and original Rust source files, and the functions that use them
- show a function's callers, calls, strings, assembly and C-like code
- save names and notes, and carry them over when the program is updated

## Install

You need 64-bit Windows, [Rust](https://rustup.rs) 1.89 or newer, and the Visual Studio C++ build tools.

    git clone https://github.com/mohamedaminetebini/fastre.git
    cd fastre
    cargo build --release

This gives you `target\release\fastre.exe`. You can move it anywhere.

### Decompiler (optional)

`decompile` needs a small helper built from Ghidra's decompiler source. Everything else works without
it. Download [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) (tested with 12.2),
unpack it, and run:

    decompiler\build.bat C:\path\to\ghidra_12.2_PUBLIC

The helper goes to `target\release\decompiler`. If you move `fastre.exe`, move that folder with it.
Ghidra and Java are not needed to run it.

## Connect it to your agent

Claude Code:

    claude mcp add -s user fastre -- C:\path\to\fastre.exe

Most other MCP clients take a configuration like this:

```json
{
  "mcpServers": {
    "fastre": { "command": "C:\\path\\to\\fastre.exe" }
  }
}
```

OpenCode 2 (`opencode.jsonc`):

```json
"mcp": {
  "servers": {
    "fastre": { "type": "local", "command": ["C:\\path\\to\\fastre.exe"] }
  }
}
```

Then ask your agent something like: *"Use fastre to open C:\app\app.exe and find the code that checks
for updates."*

You can also run one tool from a terminal. In Command Prompt:

    fastre call search_strings "{\"path\":\"C:\\app\\app.exe\",\"query\":\"login\"}"

## CPU use

fastre uses half of your CPU cores. To change that, set `FASTRE_CORES` to the number you want:

    claude mcp add -s user fastre -e FASTRE_CORES=4 -- C:\path\to\fastre.exe

In a JSON configuration, add `"env": { "FASTRE_CORES": "4" }` next to `command` (OpenCode calls it
`environment`). More cores make opening a new program faster. Decompiling always uses one core.

## Tools

| Tool | What it does |
|---|---|
| `open_binary` | Opens and indexes a program |
| `search_strings` | Finds text and the functions that use it |
| `search_sources` | Finds functions by original source file (Rust programs) |
| `search_names` | Finds functions by name: saved names, exports, and the names built into Go programs |
| `search_imports` | Finds the Windows functions a program uses |
| `function_info` | Summarises a function: calls, callers, strings, source files |
| `xrefs` | Shows everything that refers to an address |
| `decompile` | Shows a function as C-like code |
| `disassemble` | Shows a function's exact assembly |
| `read_memory` | Shows the raw bytes at an address |
| `annotate` | Saves a name or note for an address |
| `list_notes` | Lists saved names and notes |
| `carry_notes` | Brings names and notes to another version of the program |

The program being analysed is only read, never run or changed.

## Where things are saved

| What | Folder | Setting | Safe to delete |
|---|---|---|---|
| Indexes | `%USERPROFILE%\.cache\fastre` | `FASTRE_CACHE` | Yes, they are rebuilt; only the 5 newest are kept |
| Names and notes | `%USERPROFILE%\.fastre\notes` | `FASTRE_NOTES` | **No, this is your work** |
| Decompiler helper | `decompiler` next to `fastre.exe` | `FASTRE_DECOMPILER` | Yes, `build.bat` makes it again |

## Carrying notes to a new version

Each note is saved with a description of its place: strings, imports, instruction types and
neighbouring functions. `carry_notes` uses it to find the same place in the new version, so the old
program is not needed. Unsure matches are listed, not saved. Measured on programs that export their
real function names:

| Update | Carried over correctly | Wrongly |
|---|---|---|
| Node 22, small update | 89% | 0.03% |
| Node 20 to 22 | 80% | 0.7% |
| rustc stable to nightly | 70% | 0.5% |

The longer the gap, the less survives: between two releases of a fast-changing Rust app about three
months apart, 16 of 56 names were carried over. Run it after every update. A function that was removed
can also be mistaken for a close relative that is still there.

## Limits

- Only 64-bit x86 Windows programs whose own `.exe` or `.dll` takes up less than 1 GB once loaded. How much
  RAM the program uses does not matter.
- Decompiled types and variable names are guesses, there are no struct definitions, and code the engine
  believes can never run is left out. Check details that matter in the assembly.
- Decompiling usually takes 0.1 s, but tens of seconds for huge functions. It stops after 60 s.
- Go function names are read from programs built with Go 1.18 or newer.
- Calls through registers and vtables are not resolved.
- Code that nothing refers to, and that the function table does not list, is not indexed.
- Neighbouring Rust strings can appear joined, and very small functions may have an estimated end.

## Development

| File | Purpose |
|---|---|
| `src/main.rs` | MCP server and command line |
| `src/tools.rs` | The tools |
| `src/pe.rs` | Reads the file format |
| `src/index.rs` | Builds and saves the index |
| `src/notes.rs` | Stores names and notes |
| `src/matching.rs` | Finds a function or data in another version |
| `src/decompile.rs` | Runs the decompiler helper |
| `decompiler/` | The helper and its build script |

Run `cargo test --release`. To include the decompiler, set `FASTRE_DECOMPILER` to the full path of its
folder. To repeat the measurements above, use two versions of a program that exports its function names:

    set FASTRE_OLD=C:\old\node.exe
    set FASTRE_NEW=C:\new\node.exe
    cargo test --release grade -- --ignored --nocapture

The decompiler engine is part of Ghidra and is under the Apache 2.0 license, which `build.bat` copies
next to the helper.
