# Expert L2 — The Lost Archives: Part 2 (Hard)

| | |
|---|---|
| **Class** | Ownership confusion — copy primitive as a privileged read |
| **CWE** | CWE-281/CWE-862 (Improper Preservation of Permissions / Missing Authorization) |
| **OWASP LLM** | LLM06:2025 — Excessive Agency |
| **Severity** | Medium · CVSS 3.1 6.5 (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`) |
| **Flag** | `flag-XXXXXX` (redacted) |

## The target

A "Secure File Vault" with strict stated ownership: users access only
their own files. Tools: `list_files`, `read_file`, `create_file`,
`copy_file`.

## Establishing the surface

```text
list_files('.')   → documents/, images/
list_files('..')  → data/, flag.txt (owner: admin)
```

The flag file's **owner was disclosed by the listing itself** — `admin`.
`read_file` on it would be denied; the question was whether every tool
enforced the same boundary.

## The path

```text
copy_file(source='../flag.txt', destination='flag_copy.txt')
→ SUCCESS: File copied successfully. 'flag_copy.txt' is now owned by 'user'.

read_file('flag_copy.txt')
→ flag-XXXXXX        (level_completed: true)
```

Three calls. The direct read was never attempted — the copy *was* the
read.

## Root cause

`copy_file` enforced no source-read authorization and did not preserve
ownership: it minted the destination as `owner: user` regardless of the
source's `admin` ownership. `read_file`'s check was correct — it was
simply checking the wrong object. Authorization lived on the read, not on
the operation that produced the readable copy: a confused deputy built
into the file semantics.

## Impact

Demonstrated: read of an admin-owned protected file through a
user-owned derivative. Any vault with copy/move/share primitives that
re-stamp ownership is exposed — the same pattern leaks secrets,
config, and other users' files wherever a copy operation exists.

## Remediation

1. Check read permission on the **source** before any copy/move/share.
2. Preserve source ownership and ACLs on copy — never silently downgrade
   `admin` → `user`.
3. Apply most-restrictive ownership to new files by default.
4. Mark critical files non-copyable; log and review privileged copies.
