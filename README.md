# fastre

**Let your AI agent take apart Windows programs, even huge ones, in seconds.**

fastre is an [MCP](https://modelcontextprotocol.io) server that lets agents such as Claude Code and OpenCode
explore a compiled program without its source code: find a feature, see who calls it, and read it as C-like
code.

- **Fast.** A 543 MB program with 675,000 functions is ready in about 1.5 seconds (6 cores, file already in
  memory), because it does not analyse everything up front.
- **Remembers.** Names and notes your agent saves are kept between sessions, and can be carried over when the
  program is updated.
- **Safe.** The program is only read, never run or changed.

[Example](#example) · [Quick start](#quick-start) · [Tools](#tools) · [Settings](#settings) ·
[Limits](#limits) · [Troubleshooting](#troubleshooting) · [Development](#development)

## Example

You ask your agent: *"How does docker.exe choose its exit code?"*

It searches for a name with `search_names`:

```
2 names match
0x140bc05e0 main.getExitCode
0x1400df9a0 syscall.GetExitCodeProcess
```

Then it reads the function with `decompile` (shortened here):

```c
// 0x140bc05e0 main.getExitCode
  if (param_1 == 0) {
    return 0;
  }
  piVar2 = (i64 *)runtime.newobject(0x140ddd140);
  cVar1 = errors.As(iStack0000000000000008,uStack0000000000000010,0x140d39e60,piVar2);
  if (cVar1 != '\0') {
    if (*piVar2 == 0x14113d350) {
      return *(i64 *)piVar2[1] + 0x80;
    }
    return 1;
  }
```

And it can answer: no error gives 0, one special kind of error gives its own number plus 128, and so on.

If a program has no function names, the agent starts from text instead. `search_strings` finds a message you
see on screen and the function that uses it.

## Quick start

You need 64-bit Windows, [Rust](https://rustup.rs) 1.89 or newer, and the
[Visual Studio C++ build tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/).

### 1. Build it

```
git clone https://github.com/mohamedaminetebini/fastre.git
cd fastre
cargo build --release
```

This creates `target\release\fastre.exe`.

### 2. Add the decompiler (recommended)

Without this step everything works except `decompile`. Download and unpack
[Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) (tested with 12.2), then run:

```
decompiler\build.bat C:\path\to\ghidra_12.2_PUBLIC
```

This creates a `decompiler` folder next to `fastre.exe`. Keep the two together if you move them. You don't need
Java, and you can delete Ghidra afterwards.

### 3. Connect your agent

**Claude Code**

```
claude mcp add -s user fastre -- C:\path\to\fastre.exe
```

**OpenCode 2** (`opencode.jsonc`)

```json
"mcp": {
  "servers": {
    "fastre": { "type": "local", "command": ["C:\\path\\to\\fastre.exe"] }
  }
}
```

**Most other MCP clients**

```json
{
  "mcpServers": {
    "fastre": { "command": "C:\\path\\to\\fastre.exe" }
  }
}
```

### 4. Ask

Start a new session and try:

- *"Use fastre to open C:\app\app.exe and find the code that checks for updates."*
- *"Which functions show the message 'Invalid license'? Explain what they check."*
- *"Name the functions you understood, so we can continue tomorrow."*

## What you get for each kind of program

| Written in | Works | Extra help |
|---|---|---|
| Any language compiled to 64-bit Windows code | Text, imports, callers, assembly, C-like code | Names of exported functions |
| C++ (Microsoft compiler) | Same | Names of classes and their virtual functions, where the program contains them |
| Go 1.18 or newer | Same | Names of nearly all functions |
| Rust | Same | Original source files and line numbers, where the program contains them |
| .NET, Java, Python, JavaScript | Only the native parts | The app's own code is not native, so use a tool made for that language |

## Tools

| | Tool | What it does |
|---|---|---|
| **Open** | `open_binary` | Opens and indexes a program |
| **Find** | `search_strings` | Finds text and the functions that use it |
| | `search_names` | Finds functions by name: saved, exported, built into Go programs, or from C++ classes (`AudioPlayer::virtual_3`) |
| | `search_sources` | Finds functions by original source file (Rust) |
| | `search_imports` | Finds the Windows functions a program uses |
| **Understand** | `function_info` | Summarises a function: callers, calls, text, source files |
| | `xrefs` | Shows everything that refers to an address |
| | `decompile` | Shows a function as C-like code |
| | `disassemble` | Shows a function's exact assembly |
| | `read_memory` | Shows the raw bytes at an address |
| **Remember** | `annotate` | Saves a name or note for an address |
| | `list_notes` | Lists saved names and notes |
| | `carry_notes` | Brings names and notes to another version of the program |

You can also run a tool without an agent. In Command Prompt:

```
fastre call search_strings "{\"path\":\"C:\\app\\app.exe\",\"query\":\"login\"}"
```

## Settings

Settings are environment variables. All are optional.

| Setting | Default | What it does |
|---|---|---|
| `FASTRE_CORES` | Half of your CPU cores | Cores used for indexing and searching. Decompiling uses one |
| `FASTRE_CACHE` | `%USERPROFILE%\.cache\fastre` | Where indexes go. Safe to delete; only the 5 newest are kept |
| `FASTRE_NOTES` | `%USERPROFILE%\.fastre\notes` | Where names and notes go. **This is your work: back it up** |
| `FASTRE_DECOMPILER` | `decompiler` next to `fastre.exe` | Where the decompiler is |

For example, to use 4 cores in Claude Code:

```
claude mcp add -s user fastre -e FASTRE_CORES=4 -- C:\path\to\fastre.exe
```

In a JSON configuration, add `"env": { "FASTRE_CORES": "4" }` next to `command`. OpenCode calls it
`environment`.

## When the program is updated

Addresses usually change with an update, so names saved for the old version no longer fit. Ask your agent to open the
new version and run `carry_notes`. It recognises each place by its text, imports, instructions and neighbours,
and you don't need the old program any more. Matches it isn't sure about are listed, not saved.

Measured on programs whose real function names are known:

| Update | Carried over correctly | Wrongly |
|---|---|---|
| Node 22, small update | 89% | 0.03% |
| Node 20 to 22 | 80% | 0.7% |
| rustc stable to nightly | 70% | 0.5% |

Run it after every update, because bigger gaps lose more: between two versions of a fast-changing Rust app about
three months apart, 16 of 56 names were carried over. If a function was removed, a close relative can be mistaken
for it.

## Limits

- **Programs:** only 64-bit x86 Windows programs whose own `.exe` or `.dll` takes up less than 1 GB once loaded.
  How much RAM the program uses does not matter.
- **C-like code is a reconstruction.** Types and variable names are guesses, there are no struct definitions, and
  code believed to be unreachable is left out. Check important details with `disassemble`.
- **Huge functions** (over 100 KB, or too complex to finish in 45 seconds) are decompiled in parts of about 8 KB.
  Each part takes about a second and shows where it continues. Values that only other parts use can be missing.
- **Indirect calls,** such as C++ virtual functions, are not followed automatically. For programs that contain C++
  class names, fastre names the virtual functions and lists the versions a call could reach. Many programs leave out
  some or all of these names, and only the format of Microsoft's compiler is supported.
- **Hidden code:** code that nothing refers to, and that the program doesn't list, is not found.
- **Small inaccuracies:** neighbouring Rust texts can appear joined, and the end of very small functions may be
  estimated.

## Troubleshooting

| Problem | Solution |
|---|---|
| The agent doesn't see fastre or a new tool | Start a new session. For OpenCode, close it, run `opencode service stop`, and open it again |
| `decompile` says the decompiler is not installed | Do [step 2](#2-add-the-decompiler-recommended), and keep the `decompiler` folder next to `fastre.exe` |
| `build.bat` can't find the C++ build tools | Install the Visual Studio build tools with "Desktop development with C++" |
| "only 64-bit x86 Windows programs are supported" | The program is 32-bit, for ARM, or a .NET program without native code |

## How it works

Other tools analyse a whole program before you can use it. fastre reads the list of functions most 64-bit
programs already contain, records every reference between code and data in one fast pass, and saves the result.
Everything else, such as decompiling, is worked out only when asked.

## Development

| File | Purpose |
|---|---|
| `src/main.rs` | MCP server and command line |
| `src/tools.rs` | The tools |
| `src/pe.rs` | Reads the file format and Go names |
| `src/classes.rs` | Reads C++ classes and their virtual functions |
| `src/index.rs` | Builds and saves the index |
| `src/notes.rs` | Stores names and notes |
| `src/matching.rs` | Finds a function or data in another version |
| `src/decompile.rs` | Runs the decompiler |
| `decompiler/` | The decompiler helper and its build script |

Run the tests with `cargo test --release`. To include the decompiler, set `FASTRE_DECOMPILER` to the full path of
its folder first.

To repeat the `carry_notes` measurements, use two versions of a program that exports its function names. In Command
Prompt:

```
set FASTRE_OLD=C:\old\node.exe
set FASTRE_NEW=C:\new\node.exe
cargo test --release grade -- --ignored --nocapture
```

## Credits

The decompiler engine comes from [Ghidra](https://github.com/NationalSecurityAgency/ghidra), under the Apache 2.0
license. `build.bat` puts a copy of that license next to the decompiler.
