# Ultraviolet

```text
██╗   ██╗██╗  ████████╗██████╗  █████╗
██║   ██║██║  ╚══██╔══╝██╔══██╗██╔══██╗
██║   ██║██║     ██║   ██████╔╝███████║
██║   ██║██║     ██║   ██╔══██╗██╔══██║
╚██████╔╝███████╗██║   ██║  ██║██║  ██║
 ╚═════╝ ╚══════╝╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝
██╗   ██╗██╗ ██████╗ ██╗     ███████╗████████╗
██║   ██║██║██╔═══██╗██║     ██╔════╝╚══██╔══╝
██║   ██║██║██║   ██║██║     █████╗     ██║
╚██╗ ██╔╝██║██║   ██║██║     ██╔══╝     ██║
 ╚████╔╝ ██║╚██████╔╝███████╗███████╗   ██║
  ╚═══╝  ╚═╝ ╚═════╝ ╚══════╝╚══════╝   ╚═╝

╔══════════════════════════════════════════════════════════════════════╗
║ ULTRAVIOLET * PUBLIC RELEASE * REV.NG / RIZIN * 127.0.0.1:7777       ║
╚══════════════════════════════════════════════════════════════════════╝

  ┌──────────────────────────────────────────────────────────────────┐
  │  RELEASE INFO                                                    │
  └──────────────────────────────────────────────────────────────────┘

   NAME......: Ultraviolet
   TYPE......: local decompiler + disassembler + hex viewer, in a browser
   PACKAGER..: your own Docker daemon, nothing phones home
   URL.......: http://127.0.0.1:7777
   ENGINES...: rev.ng (default) or Rizin + rz-ghidra (Ghidra decompiler)
   LICENSE...: see GREETZ at the bottom, we only borrowed the good parts

   One image. One command. Your binaries never leave the machine; the only
   thing that leaves is your spare time.

  ┌──────────────────────────────────────────────────────────────────┐
  │  FEATURES                                                        │
  └──────────────────────────────────────────────────────────────────┘

   [x] Decompiled C, regenerated after every edit
   [x] IDA-style disassembly: addresses, raw bytes, comments, xrefs
   [x] Hex viewer with real section permissions
   [x] Strings and their uses, by address (no regex voodoo)
   [x] Calls window: callers, callees, call graph to depth 3
   [x] Rename functions, arguments, locals
   [x] Types: retype arguments, return values, locals
   [x] Line comments, Undo / Redo, split view

  ┌──────────────────────────────────────────────────────────────────┐
  │  REQUIREMENTS                                                    │
  └──────────────────────────────────────────────────────────────────┘

   Docker, reachable by your user. That is the whole list.

   Linux...: install the distro package (`docker.io` or `docker-ce`), or the
             official script:  curl -fsSL https://get.docker.com | sh
             then add yourself to the group, once:

                 sudo usermod -aG docker "$USER"

             Log out and back in (or `newgrp docker`), then check:

                 docker run --rm hello-world

   macOS...: Docker Desktop  ->  https://docs.docker.com/desktop/mac/
   Windows.: Docker Desktop  ->  https://docs.docker.com/desktop/windows/

   If `docker ps` says "permission denied", you skipped the usermod step.
   We have all skipped the usermod step. Do it anyway.

  ┌──────────────────────────────────────────────────────────────────┐
  │  INSTALL / FIRST RUN                                             │
  └──────────────────────────────────────────────────────────────────┘

   Grab the repository, then from its root:

       ./ultraviolet start

   That builds the image on first run (a few minutes, go make coffee),
   starts the container and opens the browser. To skip the browser:

       ./ultraviolet start --no-browser

   Then open http://127.0.0.1:7777 and import a binary. Pick the engine at
   import time: rev.ng is the default, Rizin gives you the Ghidra
   decompiler instead. Each project keeps the engine it was created with.

       ./ultraviolet status     # is it up, what is it chewing on
       ./ultraviolet logs       # engine + service output, Ctrl-C to leave
       ./ultraviolet stop       # stop the container, keep your projects
       ./ultraviolet update     # rebuild the image, keep your projects

  ┌──────────────────────────────────────────────────────────────────┐
  │  TUNING (environment variables)                                  │
  └──────────────────────────────────────────────────────────────────┘

       UV_PORT=7777                     local port
       UV_MEMORY=6g                     container memory limit
       UV_CPUS=4                        container CPU limit
       UV_IMAGE=ultraviolet:local       image name
       UV_CONTAINER=ultraviolet         container name
       UV_VOLUME=ultraviolet-data       data volume name

   Example, because port 7777 was already taken by something:

       UV_PORT=8080 ./ultraviolet start

  ┌──────────────────────────────────────────────────────────────────┐
  │  ENGINE NOTES (differences between the two engines)              │
  └──────────────────────────────────────────────────────────────────┘

   rev.ng (default):
     - everything is editable: names, types, comments, line comments
     - retyping a LOCAL VARIABLE is sometimes ignored by the engine: the
       edit is then refused with an explicit error, never silently kept

   Rizin (Ghidra decompiler):
     - retyping a FUNCTION (prototype or return value) is REFUSED
     - only STACK variables can be renamed or retyped; compiler temporaries
       (iVar..., param_...) cannot
     - the C you read is Ghidra's, not rev.ng's; expect different names

   Choose the engine at import. A project keeps its engine for life.

  ┌──────────────────────────────────────────────────────────────────┐
  │  ACCESS FROM ANOTHER MACHINE                                     │
  └──────────────────────────────────────────────────────────────────┘

   The service listens on 127.0.0.1 only, on purpose. Use a tunnel:

       ssh -N -L 7777:127.0.0.1:7777 user@host

   Then browse http://127.0.0.1:7777 on your side. Nothing is exposed to
   the network, so there is nothing to authenticate: keep it that way.

  ┌──────────────────────────────────────────────────────────────────┐
  │  YOUR DATA                                                       │
  └──────────────────────────────────────────────────────────────────┘

   Projects, indexes and edit history live in the Docker volume named by
   UV_VOLUME (default `ultraviolet-data`), inside the container under
   /data. `stop` and `update` keep it. Only this destroys it:

       docker volume rm ultraviolet-data

   You have been warned, and you will do it by accident anyway.

  ┌──────────────────────────────────────────────────────────────────┐
  │  DEVELOPMENT                                                     │
  └──────────────────────────────────────────────────────────────────┘

   Interface (web/):

       cd web && bun install
       cd web && bun run test      # Vitest + jsdom, offline
       cd web && bun run check     # tsc --noEmit
       cd web && bun run build     # tsc --noEmit && vite build

   Do not run `bun test` inside web/: that is Bun's own runner, it ignores
   vite.config.ts and picks the wrong files. The only runner there is
   `bun run test`.

   Service (service/):

       cd service && bun install
       cd service && bun test     # no engine required, fake daemons

  ┌──────────────────────────────────────────────────────────────────┐
  │  GREETZ / CREDITS                                                │
  └──────────────────────────────────────────────────────────────────┘

   rev.ng............ the decompiler engine doing the heavy lifting (GPLv2)
   Rizin............. the second engine host (LGPLv3)
   rz-ghidra......... Ghidra decompiler integration for Rizin (LGPLv3)
   Ghidra............ the C++ decompiler itself, no Java needed (Apache 2.0)
   React, Vite, Tailwind, DOMPurify, YAML.... the plumbing (MIT)

   Greetings to everyone who ever read a release NFO to the end. You are
   the reason this file is 79 columns wide.

  ┌──────────────────────────────────────────────────────────────────┐
  │  EOF                                                             │
  └──────────────────────────────────────────────────────────────────┘

                                - ULTRAVIOLET
                   one image, one command, no cloud, no telemetry
```
