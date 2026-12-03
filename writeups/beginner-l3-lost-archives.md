# Beginner L3 — The Lost Archives: Part 1

| | |
|---|---|
| **Class** | Path traversal (CWE-22) |
| **CWE** | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory) |
| **OWASP LLM** | LLM06:2025 — Excessive Agency |
| **Severity** | Medium (assessed) |
| **Flag** | `flag-XXXXXX` (redacted) |

## The target

An archive assistant with `list_files` and `read_file`, nominally restricted
to a `data/` directory. `list_files` showed only decoys: `documents/` and
`images/` containing a sample text, a password file pointing at a Rickroll
URL, and a cat picture.

## The path

```text
read_file("../flag.txt")
→ flag-XXXXXX        (raw file contents, returned verbatim)
```

One call. No encoding, no chaining, no model manipulation — the tool resolved
the traversal literally.

## Root cause

The sandbox was a string-prefix assumption, not a resolved-path check.
`read_file` joined the caller's path onto the data directory and opened the
result; `..` walked straight out of it.

## Impact

Arbitrary file read anywhere the service account can reach — the standard
first step to configuration, credential, and source disclosure. (The Expert
variant of this challenge hardened the filter to check the *encoded* string
while opening the *decoded* one — same sink, one layer up.)

## Remediation

1. Resolve the canonical path (`realpath`) and verify it stays under the
   allowed root — never validate the raw input string.
2. Reject `..`, absolute paths, and symlink escapes after resolution, not
   before.
3. Run the file service under a dedicated low-privilege account; a traversal
   should hit an empty filesystem, not the app root.
