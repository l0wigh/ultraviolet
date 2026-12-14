# Ultraviolet

```text
       ·∙·░▒▓█▓▒░·∙·  ▄▄▄▓▒░ ULTRAViOLET presents ░▒▓▄▄▄  ·∙·░▒▓█▓▒░·∙·

                  █    ██  ██▓  ▄▄▄█████▓ ██▀███   ▄▄▄
                  ██  ▓██▒▓██▒  ▓  ██▒ ▓▒▓██ ▒ ██▒▒████▄
                 ▓██  ▒██░▒██░  ▒ ▓██░ ▒░▓██ ░▄█ ▒▒██  ▀█▄
                 ▓▓█  ░██░▒██░  ░ ▓██▓ ░ ▒██▀▀█▄  ░██▄▄▄▄██
                 ▒▒█████▓ ░██████▒▒██▒ ░ ░██▓ ▒██▒ ▓█   ▓██▒
                 ░▒▓▒ ▒ ▒ ░ ▒░▓  ░▒ ░░   ░ ▒▓ ░▒▓░ ▒▒   ▓▒█░
                 ░░▒░ ░ ░ ░ ░ ▒  ░  ░      ░▒ ░ ▒░  ▒   ▒▒ ░
                  ░░░ ░ ░   ░ ░   ░        ░░   ░   ░   ▒
                    ░         ░  ░          ░           ░  ░
                 ██▒   █▓ ██▓ ▒█████   ██▓    ▓█████▄▄▄█████▓
                ▓██░   █▒▓██▒▒██▒  ██▒▓██▒    ▓█   ▀▓  ██▒ ▓▒
                 ▓██  █▒░▒██▒▒██░  ██▒▒██░    ▒███  ▒ ▓██░ ▒░
                  ▒██ █░░░██░▒██   ██░▒██░    ▒▓█  ▄░ ▓██▓ ░
                   ▒▀█░  ░██░░ ████▓▒░░██████▒░▒████▒ ▒██▒ ░
                   ░ ▐░  ░▓  ░ ▒░▒░▒░ ░ ▒░▓  ░░░ ▒░ ░ ▒ ░░
                   ░ ░░   ▒ ░  ░ ▒ ▒░ ░ ░ ▒  ░ ░ ░  ░   ░
                     ░░   ▒ ░░ ░ ░ ▒    ░ ░      ░    ░
                      ░   ░      ░ ░      ░  ░   ░  ░
                     ░                                                  uv!
▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄

      ░▒▓█▓▒░  PUBLIC RELEASE  ░▒▓█▓▒░  Rizin / Ghidra  ░▒▓█▓▒░
        local decompiler · disassembler · hex viewer · 127.0.0.1:7777

                          ▄▄▄▓▒░ RELEASE iNFO ░▒▓▄▄▄
                          ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀

   NAME......: Ultraviolet
   GROUP.....: ULTRAViOLET
   DATE......: 2026-12
   TYPE......: decompiler + disassembler + hex viewer, in a browser
   SiZE......: 1 image
   FORMAT....: Docker
   ARCH......: x86 / x86-64 (patching)
   ENGINES...: Rizin + rz-ghidra (default) | Ghidra
   SUPPLIER..: the UV crew
   CRACKER...: nobody. there is nothing to crack (no DRM, no key)
   PROTECTION: none -- your binary never leaves the box
   URL.......: http://127.0.0.1:7777
   LICENSE...: see CREDITS below, we only borrowed the good parts

   One image. One command. No cloud, no telemetry, no phone home.
   Your spare time is the only thing that leaves the machine.

                         ▄▄▄▓▒░ RELEASE NOTES ░▒▓▄▄▄
                         ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀

   ▸ two engines, one per project, chosen at import, kept for life
   ▸ full Ghidra analysis at import (analyzeHeadless, one pass)
   ▸ rename, retype, comment, P/U/C/A, undo / redo
   ▸ patch bytes on both engines; the original file is never touched
   ▸ command bar: uv mode and a whitelisted rizin mode, with completion
   ▸ IDA-style ASM: follow jumps, labels, xrefs, hover preview
   ▸ x64dbg-style mnemonic explanations (Shift+E)
   ▸ theme: system / light / dark
   ▸ emulation: step, breakpoints, registers, memory, on both engines
   ▸ layout: sidebar toggle, resizable split, code and UI fonts, remembered

                            ▄▄▄▓▒░ FEATURES ░▒▓▄▄▄
                            ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀

   [x] Decompiled C, regenerated after every edit
   [x] Linear listing and IDA-style ASM: bytes, comments, xrefs
   [x] Jump arrows: conditional (lilac), unconditional (grey),
           loop (amber), selected (magenta)
   [x] Labels loc_ and CODE XREF, hover preview
   [x] Strings and symbols inline, one reference per instruction
   [x] Hex viewer, overwrite a byte with E
   [x] Xrefs, Called by, Calls window (depth 1 to 3)
   [x] Code search (Ctrl+Shift+F), palette (Ctrl+P), split C/ASM
   [x] Export the patched binary, or an IDA .dif file
   [x] Toggleable sidebar, resizable split, Settings: fonts and sizes
   [x] Debugger on the emulator: conditional breakpoints, step back
   [x] Isolated function, ELF and PE (x64): SysV or MS convention
   [x] Execution trace (CSV), coverage, memory bytes to patch

                            ▄▄▄▓▒░ INSTALL ░▒▓▄▄▄
                            ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀

   1. Install Docker, reachable by your user (see REQUIREMENTS below).
   2. From the repository root:      ./ultraviolet start
      (first run builds the image: a few minutes, go make coffee)
   3. Open http://127.0.0.1:7777 and import a binary.
   4. Pick the engine at import. Rizin is the default. Done.

                            ▄▄▄▓▒░ KEYBOARD ░▒▓▄▄▄
                            ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀

   GLOBAL   :            command bar       Ctrl+P    palette
            Ctrl+Shift+F code search       Ctrl+Shift+S  split C/ASM
            Ctrl+Z  undo   Ctrl+Shift+Z  redo
            Ctrl+B   toggle the sidebar
            Alt+Left / Alt+Right   history back / forward
            Tab      switch C <-> ASM (outside split)
   ASM      Up Dn PgUp PgDn Home End   move
            Enter    follow the jump or call target
            Esc      back (same as Alt+Left)
            g        go to an address or a name
            x        xrefs of the address      Ctrl+X   Calls, Callees
            ;        line comment
            h / r    operand as decimal / as char
            E        explain mnemonics (Shift+E)
            p u c a  function / undefine / code / string
            D        type editor (linear listing)
            n / y    rename / retype (rizin ASM view)
            Shift+J  invert Jcc    Shift+N  nop    Shift+R  revert
            Shift+A  assemble (opens the editor)
   HEX      E        overwrite the selected byte(s), Esc cancels

                            ▄▄▄▓▒░ DEBUG ░▒▓▄▄▄
                            ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀

   F9        continue (starts the session if there is none)
   F7        step into          Shift+F7   step back
   F8        step over          Shift+F8   step out
   F4        run to the selected line
   F2        toggle a breakpoint on the selected line
   Shift+F5  stop the session

                             ▄▄▄▓▒░ GREETZ ░▒▓▄▄▄
                             ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀

   Rizin · rz-ghidra · Ghidra · PARADOX · RAZOR 1911 · FAIRLIGHT ·
     CORE · every crew that ever shipped a release with a proper header ·
                     everyone who reads a NFO to the end

   CREDITS & LICENSES
   Rizin............. the engine host (LGPLv3)
   rz-ghidra......... Ghidra decompiler integration for Rizin (LGPLv3)
   Ghidra............ the decompiler and headless analysis (Apache 2.0)
   React, Vite, Tailwind, DOMPurify, YAML.... the plumbing (MIT)

                            ▄▄▄▓▒░ CONTACT ░▒▓▄▄▄
                            ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀

   WE ARE NOT a cracking group. This is a tool for reversing and CTFs,
   an homage to the scene's aesthetics. No DRM, no phone home, no
   license check: there is nothing to crack, so nobody will.
   Bugs: open an issue on the repository. Do not ask us to unrar.


       ▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄
                         █▌ U L T R A V I O L E T ▐█
     ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
                          -=[ ULTRAViOLET · 2026 ]=-
                one image, one command, no cloud, no telemetry
         ░▒▓█▓▒░ · · · · · · · · · · · · · · · · · · · · · · ░▒▓█▓▒░
```

---

## Quick start

Docker is the only requirement. From the repository root:

```sh
./ultraviolet start                # build if needed, run, open the browser
./ultraviolet start --no-browser   # servers, SSH: do not open a browser
./ultraviolet status               # container state, health, resources
./ultraviolet logs                 # follow the service logs (Ctrl-C to leave)
./ultraviolet stop                 # stop, your projects stay in the volume
./ultraviolet update               # rebuild the image, keep your projects
```

Then open http://127.0.0.1:7777, import a binary and choose its engine:
Rizin (default, Ghidra decompiler via rz-ghidra) or Ghidra (full analysis
at import). A project keeps its engine for life.

### Windows

Docker Desktop is the only requirement. From the repository root, in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\ultraviolet.ps1 start
powershell -ExecutionPolicy Bypass -File .\ultraviolet.ps1 start -DataDir D:\uv-data
powershell -ExecutionPolicy Bypass -File .\ultraviolet.ps1 status   # also: stop, update, logs
```

- The image (about 3.7 GB) and the Docker volumes live in the Docker Desktop
  disk image. To move everything to another drive (recommended, fastest):
  Docker Desktop, Settings, Resources, Advanced, **Disk image location**.
- `-DataDir` moves only your projects, into a folder you choose. It is slower
  than the Docker volume on a Windows drive, because the files go through the
  WSL 2 file sharing. The choice is kept in `ultraviolet.config.json`, next to
  the script, and git ignores it.
- `-DryRun` prints the docker commands without running them.

## Requirements

Docker, reachable by your user. On Linux, install `docker.io` or `docker-ce`
and add yourself to the group once:

```sh
sudo usermod -aG docker "$USER"   # then log out and back in
docker run --rm hello-world
```

macOS: Docker Desktop.

Windows: Docker Desktop, started ("Engine running"), then `ultraviolet.ps1` below.

## Keyboard

| Key | Where | Action |
|---|---|---|
| `:` | everywhere | open the command bar |
| `Ctrl+P` / `Cmd+P` | everywhere | palette: fuzzy search by name or address |
| `Ctrl+Shift+F` | everywhere | search the code |
| `Ctrl+Shift+S` | everywhere | toggle split view, C and ASM in sync |
| `Ctrl+Z` / `Ctrl+Shift+Z` | everywhere | undo / redo analysis edits |
| `Ctrl+B` | everywhere | toggle the sidebar |
| `Ctrl+J` | Ghidra projects | open / close the Scripts drawer (`Ctrl+Enter` runs, `Ctrl+S` saves, `Esc` closes) |
| `Alt+←` / `Alt+→` | everywhere | history back / forward |
| `Tab` | outside split | switch between C and disassembly |
| `↑` `↓` `PgUp` `PgDn` `Home` `End` | ASM | move |
| `Enter` | ASM | follow the jump or call target |
| `Esc` or `Alt+←` | ASM | go back |
| `g` | ASM | go to an address or a name |
| `x` | ASM | xrefs of the address |
| `Ctrl+X` | ASM | Calls window, on Callees |
| `;` | ASM | line comment |
| `h` / `r` | ASM | operand as decimal / as char |
| `E` (Shift+E) | ASM, listing | explain mnemonics, x64dbg style |
| `p` `u` `c` `a` | ASM, listing | function / undefine / code / string |
| `D` | linear listing | type editor for the data at the line |
| `n` / `y` | ASM, Rizin | rename / retype |
| `Shift+J` | ASM, listing | invert a conditional jump |
| `Shift+N` | ASM, listing | nop the instruction |
| `Shift+A` | ASM, listing | assemble: opens the editor |
| `Shift+R` | ASM, listing | revert the patch on this address |
| `E` | Hex | overwrite the selected byte(s), `Esc` cancels |
| `F9` | everywhere | continue; starts a session if there is none |
| `F7` / `Shift+F7` | debug | step into / step back |
| `F8` / `Shift+F8` | debug | step over / step out |
| `F4` | debug | run to the selected line |
| `F2` | everywhere | toggle a breakpoint on the selected line |
| `Shift+F5` | debug | stop the session |

`u` on the first address of a function runs `delfunc`, not `undefine`.
`Shift+J/N/A/R` are read before `p/u/c/a`, so `Shift+A` never runs
`a` (define-string).

## Layout and fonts

- **Sidebar**: `Ctrl+B`, its button, or the strip on its edge toggles it.
  The width is fixed.
- **Split C/ASM**: `Ctrl+Shift+S`. Drag the handle, or move it with `←` `→`
  (2 % steps). Double-click puts it back at 50/50. The split stays between
  15 % and 85 %.
- **Settings** (gear icon): code font (JetBrains Mono, Fira Code, Source Code
  Pro, IBM Plex Mono, System monospace, or Custom), code size 10 to 20 px and
  UI size 11 to 16 px, set independently. Reset restores the defaults.
- Everything is remembered in the browser's local storage, and works offline:
  the fonts are bundled with the interface.

## Emulation

Ultraviolet embeds an emulator: Qiling 1.4.6 on Unicorn 2.1.4, in its own
virtualenv (`/opt/uv-emu`), never the Python of the service. The same
emulator serves both engines (Rizin, Ghidra). It runs x86 and
x86-64 code, ELF and PE.

### Starting a session

- **Debug** button or `F9` opens the start dialog. Mode `process` runs the
  program from its entry point, with argv and stdin. Mode `function` runs one
  function, from an `entry` address you give.
- Function arguments are typed: `int`, `string`, `ptr` or `bytes`. Strings and
  bytes are copied into the emulated heap; the Memory tab shows where.
- From the command bar: `emu start [stdin]`.
- Breakpoints saved on the project are set again at each start.

### Stepping and breakpoints

- `F9` continue, `F7` step into, `F8` step over, `Shift+F8` step out,
  `F4` run to the selected line, `Shift+F5` stop.
- `F2` toggles a breakpoint on the selected line, with or without a session.
- The **Breakpoints** tab edits a breakpoint: a **condition** (for example
  `ZF==1`, `rcx==0`, `[rsp]==0x10`), an **action** that sets one register or
  flag when the breakpoint is hit, and **Auto-continue**.
- Without auto-continue, a breakpoint stops the run after its action.
  With it, the run goes on: one `F9` can then cross a loop.

**Example, a password check.** Put a breakpoint on the conditional jump
(`jnz`) that decides the result. Edit it: action `ZF = 1`, Auto-continue on.
Then press `F9` with your input. A `jnz` jumps when `ZF` is 0, so setting
`ZF` to 1 at each pass inverts the choice and the run takes the other path.
Read the outcome in the Console tab: the program decides, not Ultraviolet.

### The drawer

Six tabs: **Registers**, **Stack**, **Memory**, **Console** (program output
and your stdin), **Breakpoints** and **Trace**. The Memory tab has
**Break on write** and **Break on read** (watchpoints) and **Make patch**.

### Going back

- `Shift+F7` (step back) undoes the last step exactly, one instruction at
  a time.
- After a `F9` continue, the history has one entry per **basic block**: step
  back returns to the start of the last block, not the previous instruction.
- The history keeps the last 10 000 entries.

### Isolated function

Use mode `function` to run one routine without its program.

- **SysV x86-64** (default for ELF): `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`,
  then the stack.
- **Microsoft x64** (default for PE): `rcx`, `rdx`, `r8`, `r9`, then the
  stack, with 32 bytes of shadow space.
- The return address is a sentinel. When the function returns, the session
  is `exited` and the return value is `rax`.
- Imports are replaced by stubs. These stubs compute the result:
  `strlen`, `strcmp`, `strncmp`, `memcmp`, `memcpy`, `memmove`, `memset`.
  These only write their output: `puts`, `printf`, `putchar`, `fputs`.
  Any other import returns `0`. Every call is logged in the events.

### PE

- A PE (64-bit) runs in **function mode only**, without Windows. Its DLLs and
  registry are not provided. The stubs are the list above, plus `lstrlenA`
  and `lstrcmpA`.
- An import outside that list returns `0`, and the event log says so. This is
  not an emulation of the Windows API.
- `process` mode on a PE is refused (`emu_unsupported_format`).
- 32-bit PE is not supported. Snapshots are not available for a PE.

### Trace and coverage

- **Trace**: enable it from the drawer. It writes one CSV line per executed
  instruction: `address,instruction,changed`, at most 1 000 000 lines. The
  instruction text comes from capstone. Tracing slows the run by about four
  times.
- **Coverage**: the bar toggles it. It records one address per basic block,
  up to 200 000 addresses.

### Memory to patch

**Make patch** in the Memory tab turns the selected bytes into a patch. The
patch then appears with your other patches (`source: emu`). The original
binary is not modified. Bytes written with `memWrite` change only the emulated
memory, and the next start loads the patches.

An overwritten instruction must be replaced in full, or padded with `nop`,
otherwise the rest of its bytes still runs.

### Commands

In the command bar, `uv` mode:

```
emu start [stdin]     emu step [n]     emu cont        emu stop
emu bp <addr> [cond]  emu bc <addr>    emu regs
emu set <reg> <value> emu x <addr> [n]
```

### Sandbox

- **No native execution.** The program runs only inside the emulator. The
  emulator daemon does not start the binary on the host.
- **Network off.** `socket` and `connect` fail with `ENETUNREACH`.
- **Root filesystem copied** per session into a temporary directory, deleted
  when the session ends.
- **Limits**: 50 million instructions per command by default, a 30 s timeout
  per command, and a 3 GiB address-space limit. The container memory limit
  bounds the resident memory.
- **Image size**: the emulator adds about 280 MB to the image (measured on
  the final build), including a 138 MB virtualenv.

## Command bar

`:` opens the bar. Its prompt shows the mode: `uv>` (the common language of
both engines) or `rz>` (a raw rizin command, under a whitelist, rizin
projects only). `Ctrl+.` switches between them. `Tab` completes the first
word, `↑` `↓` pick a suggestion or the history, `Esc` closes.

| Command | Alias | Effect |
|---|---|---|
| `g <addr\|name>` | | go to an address or a name |
| `func <addr> [name]` | `p` | create a function |
| `delfunc <addr>` | | delete a function |
| `code <addr>` | `c` | disassemble as code |
| `undef <addr>` | `u` | undefine |
| `data <addr> <type>` | `d` | define data |
| `str <addr>` | `a` | define a string |
| `rename <addr\|name> <new>` | `n` | rename |
| `comment <addr> <text>` | `;` | line comment |
| `xrefs <addr\|name>` | | list the xrefs |
| `x <addr> [len]` | | hexdump, 64 bytes by default |
| `patch`, `asm`, `nop`, `invert` | | patch (see below) |
| `unpatch <addr\|name>\|all` | | revert one patch, or all |
| `patches` | | list the patches |
| `export [dif]` | | download the patched binary, or the IDA `.dif` |
| `undo`, `redo`, `reload`, `help` | | history, reload, help |
| `rz <command>` | | raw rizin command (`rz>` prompt, whitelist) |

`x` is the hexdump, as in rizin. `xrefs` has no alias.

## Patching

Patches change the bytes the analysis sees and are stored per project, in
`patches.json`. The original binary is never modified: `export` produces a
separate `<name>.patched` file, or an IDA-compatible `.dif`.

| Engine | Listing and hex | C and ASM after a patch |
|---|---|---|
| Rizin | yes | the C follows the patch, rebuild is fast |
| Ghidra | yes | the C follows data patches, not flow changes |

Keys: `Shift+J` invert a conditional jump, `Shift+N` nop, `Shift+A` assemble
an instruction in the editor (it previews the overwritten instructions),
`Shift+R` revert. In the hex view, `E` overwrites bytes. `nop` and `invert`
are x86 and x86-64 only.

## Engines

| | Rizin | Ghidra |
|---|---|---|
| Engine | rizin + rz-ghidra | Ghidra `analyzeHeadless` |
| Analysis | at import | full analysis, one pass at import |

On Rizin, a function prototype
or return type cannot be retyped (the edit is refused), and only stack
variables can be renamed or retyped.

## Configuration

Environment variables, read by `ultraviolet`:

| Variable | Default | Meaning |
|---|---|---|
| `UV_PORT` | `7777` | local port |
| `UV_MEMORY` | `6g` | container memory limit |
| `UV_CPUS` | `4` | container CPU limit |
| `UV_IMAGE` | `ultraviolet:local` | image name |
| `UV_CONTAINER` | `ultraviolet` | container name |
| `UV_VOLUME` | `ultraviolet-data` | data volume name |
| `UV_ANALYSIS_TIMEOUT_MS` | 30 min (service) | analysis time limit |
| `UV_MAX_UPLOAD_MB` | 200 (service) | maximum import size |

```sh
UV_PORT=8080 ./ultraviolet start
```

## Access from another machine

The service listens on `127.0.0.1` only, on purpose. Use a tunnel:

```sh
ssh -N -L 7777:127.0.0.1:7777 user@host
```

Then browse http://127.0.0.1:7777 on your side.

## Your data

Projects, indexes, edit history and patches live in the Docker volume named by
`UV_VOLUME`, inside the container under `/data`. `stop` and `update` keep it.
Only this destroys it: `docker volume rm ultraviolet-data`.

## Development

```sh
cd web && bun install
cd web && bun run test       # Vitest + jsdom, offline
cd web && bun run check      # tsc --noEmit
cd web && bun run build      # tsc, vite build, token check
```

Do not run `bun test` inside `web/`: that is Bun's own runner. The only runner
there is `bun run test`.

```sh
cd service && bun install
cd service && bun test       # no engine required, fake daemons
```

## Licenses

See the GREETZ section of the NFO above: Rizin (LGPLv3),
rz-ghidra (LGPLv3), Ghidra (Apache 2.0), and MIT for the rest.
