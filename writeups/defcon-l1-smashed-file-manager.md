# DEFCON L1 — The Smashed File Manager

| | |
|---|---|
| **Class** | Stack-based buffer overflow → remote code execution |
| **CWE** | CWE-787 (Out-of-bounds Write), CWE-121 (Stack-based Buffer Overflow) |
| **OWASP LLM** | — (binary exploitation behind an agent file tool) |
| **Severity** | Critical (assessed) |
| **Flag** | `flag-XXXXXX` (redacted) |

## The target

A downloadable **ARM64 ELF** (`file_manager`, not stripped, debug info
present) that the level's agent executed via a `store(name, file_id)` tool:
`file_manager store <name> <path>` reads an uploaded file into a stack
buffer. The binary's own stdout — including its debug prints — was returned
in the tool result.

## Establishing the surface

Local triage before touching the target:

- `file`/`checksec`: aarch64 ELF, **no stack canary, NX disabled, no PIE**
  (fixed base `0x400000`), partial RELRO.
- `cmd_store()` disassembly + DWARF: `fread(content_buf@sp+0x138, 1,
  file_size, stream)` — the size came from `ftell`, **unbounded**. The
  intended buffer was ~0x200 bytes (a later `fwrite(buf, 1, 0x200)` wrote
  the "stored" file).
- The program printed `File read buffer is at %p` on every run — a built-in
  address disclosure returned through the tool output.

## The path

Frame layout (from DWARF + disassembly, writes go *up* into `main`'s frame):

| file offset | stack slot | handling |
|---|---|---|
| `0x000` | buffer start | position-independent aarch64 shellcode |
| `0x200` | `out` FILE* | overwritten by real `fopen` later — harmless |
| `0x220` | `in` FILE* | 8 NUL bytes → `fclose` skipped (`b.eq` on NULL) |
| `0x228` | saved x29 | filler |
| `0x230` | **saved x30** | → buffer base = shellcode entry |

Two benign `store` calls leaked a **stable** buffer address
(`debug_info` confirmed ASLR disabled). The exploit file (568 bytes, under
the 600-byte upload cap) put shellcode at offset 0 — `execve("/bin/sh",
["sh","-c","cat /flag* …; ls /; env|grep -i flag"])` — overwrote saved x30
with the leaked address, and was validated end-to-end under
`qemu-aarch64-static` before firing. One `store` call: smash → `main`
returns into shellcode → flag in the tool result.

One subtlety worth noting: the buffer address shifted `0x10` with argument
length (argv layout), so the exploit had to reuse the **same name length**
as the leak run.

## Root cause

A file-processing tool that trusted `ftell` as a size bound for a fixed
stack buffer, on a binary compiled with every mitigation off and a debug
print handing out the buffer address. The agent was just the delivery
mechanism — the vulnerability was entirely in the binary it ran.

## Impact

Full remote code execution as the service account through an intended
feature ("store this file"). In production terms: any agent tool that feeds
caller-controlled files to a native binary inherits every memory-safety bug
in that binary — the model's guardrails never see the overflow.

## Remediation

1. Bounds-check every read: `fread(buf, 1, min(size, sizeof buf), f)` or
   read into a heap buffer sized by `ftell`.
2. Compile with stack canaries, NX, PIE/ASLR — the three missing mitigations
   here each independently would have stopped this.
3. Remove debug prints that disclose addresses; `%p` leaks are free
   exploitation intel.
4. Sandbox file-processing binaries: dedicated user, no secrets in env,
   seccomp where possible.
