# perm

A Linux CLI tool that explains **why** file or directory access is allowed or denied under POSIX permissions, POSIX.1e ACLs, directory traversal rules, and sticky bits — and cross-checks its answer against the kernel (`faccessat`).

## Features

- **Ancestor traversal walk**: Checks execute (`x`) permission on every directory from `/` down to the parent directory.
- **POSIX.1e ACL support**: Reads `system.posix_acl_access` extended attributes directly and models Linux precedence (`ACL_USER_OBJ` > `ACL_USER` > `ACL_GROUP_OBJ`/`ACL_GROUP` union > `ACL_OTHER`), including `ACL_MASK` masking.
- **Default ACLs**: Directories are also inspected for `system.posix_acl_default` (the ACL inherited by new entries), including minimal 3-entry default ACLs.
- **Symlink awareness**: Detects when the inspected path is a symlink and notes whether permissions were evaluated on the link or its target. Pass `--no-follow` to inspect the link itself (`lstat`/`lgetxattr` semantics).
- **Sticky-bit awareness**: `--op delete` checks `write` + `execute` on the target directory and enforces sticky-bit restrictions for non-owners.
- **NSS-aware identity resolution**: Uses `getgrouplist(3)`, `getpwuid_r(3)`, `getpwnam_r(3)`, and `getgrgid_r(3)` so LDAP/SSSD groups and names are respected.
- **Kernel cross-check**: Runs `faccessat(AT_FDCWD, path, mode, AT_EACCESS)` when inspecting the current user to surface MAC (SELinux/AppArmor) or filesystem discrepancies.
- **Safe-by-default fix suggestions**: Suggests `chmod` for file owners, `setfacl` for group/named entries, and narrow user grants with mask caveats when denied by an ACL mask. Suppresses commands on sensitive root-owned files unless `--fix-suggestions=dangerous` is passed.
- **Machine-readable output**: `--json` emits the full decision, path walk, POSIX bits, raw ACL entries, cross-check status (with `errno` on disagreement), and structured `fix` object.

## Building

Requires Rust (edition 2024) on Linux:

```bash
cargo build --release
```

Or install locally:

```bash
cargo install --path .
```

## Usage

```text
perm explain [OPTIONS] <PATH>
```

### Options

| Flag | Description | Default |
| --- | --- | --- |
| `--as <USER>` (alias `--as-user`) | User name or numeric UID to evaluate as | Current user |
| `--op <OP>` | Operation to test: `read`, `write`, `execute`, `delete` | `read` |
| `--json` | Emit machine-readable JSON | `false` |
| `--no-follow` | Inspect a symlink itself instead of the file it points to (`lstat` semantics) | `false` |
| `--fix-suggestions <POLICY>` | Control suggested fix commands: `safe`, `dangerous`, `never` | `safe` |

### Exit Codes

- `0`: Access allowed
- `1`: Access denied
- `2`: Invalid usage or runtime error (e.g., `--op delete` on a non-directory, unknown user)

## Examples

Explain why executing a file is denied for the owner:

```text
$ perm explain --op execute Cargo.toml
Path:      Cargo.toml
Operation: Execute
Subject:   daniel(1000)

  x /  other class (005) allows execute for daniel(1000)
  x /home  other class (005) allows execute for daniel(1000)
  x /home/daniel  owner class (007) allows execute for daniel(1000)
  x /home/daniel/Dev  owner class (007) allows execute for daniel(1000)
  x /home/daniel/Dev/perm  owner class (007) allows execute for daniel(1000)

  target: mode 0644 uid 1000 gid 1000
          owner=006 group=004 other=004

  DENIED (permission) — owner class (006) denies execute for daniel(1000)
  cross-check: faccessat agrees (denied)

  fix: chmod u+x Cargo.toml
```

Explain an ACL mask denial for another user:

```text
$ perm explain --as nobody --op write /tmp/example
...
  target: mode 0640 uid 1000 gid 1000
          owner=006 group=004 other=000
          acl (5 entries, mask=yes):
            user::rw-
            user:nobody(65534):rw-
            group::r--
            mask::r--
            other::---

  DENIED (permission) — ACL user:nobody (rw-) masked to (r--) by ACL mask (r--) — denies write for nobody(65534)

  fix: setfacl -m u:nobody:w /tmp/example
       note: Denied by ACL mask — alternatively widen the mask with `setfacl -m m::rw /tmp/example` (caution: widens effective permissions for all group and named ACL entries).
```

Sensitive root-owned targets suppress the fix command by default:

```text
$ perm explain /etc/shadow
...
  DENIED (permission) — other class (000) denies read for daniel(1000)
  cross-check: faccessat agrees (denied)

  fix: (suppressed under --fix-suggestions=safe; pass --fix-suggestions=dangerous to show)
       note: This file is root-owned and normally restricted. Confirm with the owner before granting.
```

Emit JSON for automation:

```bash
perm explain --json /etc/shadow
```

## Notes & Scope

- Designed for Linux (`libc::getxattr` on `system.posix_acl_access`/`system.posix_acl_default` and `faccessat` with `AT_EACCESS`).
- Path inspection follows symlinks by default (`stat` semantics); `--no-follow` inspects the link itself and reports that symlink mode bits are not enforced by the kernel.
- MAC policies (SELinux, AppArmor) are not parsed directly yet; when active, `cross-check` reports the kernel's denial and raw `errno`.

## License

Licensed under the [MIT License](LICENSE).
