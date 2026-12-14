use std::path::Path;

use anyhow::{Context, Result};

use crate::acl;
use crate::cli::{ExplainArgs, FixSuggestions, Operation};
use crate::groups;
use crate::model::*;
use crate::pathwalk;

pub fn explain(args: &ExplainArgs) -> Result<Report> {
    let subject = groups::resolve_subject(args.as_user.as_deref())?;

    // Detect whether the inspected path itself is a symlink. `symlink_metadata`
    // never follows, so this works regardless of --no-follow.
    let is_symlink = std::fs::symlink_metadata(&args.path)
        .is_ok_and(|m| m.file_type().is_symlink());
    let symlink_target = if is_symlink {
        std::fs::read_link(&args.path).ok()
    } else {
        None
    };

    // The thing we're testing.
    let stat = if args.no_follow {
        std::fs::symlink_metadata(&args.path)
    } else {
        std::fs::metadata(&args.path)
    };
    let meta = match stat {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return explain_stat_permission_denied(args, subject, &e);
        }
        Err(e) => {
            return Ok(Report::not_found(subject, args.path.clone(), args.op, &e));
        }
    };

    if matches!(args.op, Operation::Delete) && !meta.is_dir() {
        anyhow::bail!(
            "--op delete applies to a directory, but {} is not a directory",
            args.path.display()
        );
    }

    // Walk ancestors of the *parent* (traversal needs x on every dir
    // down to and including the parent, not on the target itself).
    let abs_path = std::path::absolute(&args.path)
        .with_context(|| format!("resolving path {}", args.path.display()))?;
    let parent = abs_path.parent().unwrap_or_else(|| Path::new("/"));
    let walk = pathwalk::walk_ancestors(&subject, parent)
        .with_context(|| format!("walking ancestors of {}", args.path.display()))?;

    let mut report = Report {
        subject: subject.clone(),
        path: args.path.clone(),
        operation: args.op,
        decision: Decision::Allowed {
            rule: String::new(),
        }, // placeholder
        path_walk: walk.steps,
        target: None,
        cross_check: None,
        policy_layer: None,
        fix: None,
        notes: Vec::new(),
    };

    if let Some(i) = walk.first_fail {
        apply_traversal_denial(&mut report, &subject, i, args.fix_suggestions);
        return Ok(report);
    }

    // Target detail.
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
    let uid = std::os::unix::fs::MetadataExt::uid(&meta);
    let gid = std::os::unix::fs::MetadataExt::gid(&meta);
    let is_dir = meta.is_dir();
    let sticky = mode & 0o1000 != 0;
    let setgid = mode & 0o2000 != 0;

    let acl = if args.no_follow {
        acl::read_acl_nofollow(&args.path)
    } else {
        acl::read_acl(&args.path)
    }
    .ok()
    .flatten();
    // Default ACLs only exist on directories. Following a symlink to a directory
    // reads the target's default ACL, which is what the kernel would use.
    let default_acl = if is_dir {
        acl::read_default_acl(&args.path).ok().flatten()
    } else {
        None
    };
    let target = TargetDetail {
        mode,
        owner_uid: uid,
        group_gid: gid,
        posix: PosixBits {
            owner: ((mode >> 6) & 7) as u8,
            group: ((mode >> 3) & 7) as u8,
            other: (mode & 7) as u8,
        },
        is_dir,
        is_symlink,
        symlink_target: symlink_target.clone(),
        sticky,
        setgid,
        acl,
        default_acl,
    };

    let need = args.op.required_bit();
    // Compute r/w/x once and derive the requested operation from that, instead
    // of re-evaluating ACLs and POSIX bits for each bit we care about.
    let access = eval_access_all(target.acl.as_ref(), &subject, uid, gid, mode);
    let (verdict, masked_by_acl, effective_mask) = access.for_op(args.op).into_parts();

    let mount = inspect_mount_flags(&args.path);
    let ro_blocks = mount.is_some_and(|m| m.read_only)
        && matches!(args.op, Operation::Write | Operation::Delete);
    let noexec_blocks =
        mount.is_some_and(|m| m.noexec) && !is_dir && matches!(args.op, Operation::Execute);
    if ro_blocks {
        report.policy_layer = Some("mount (ro)".into());
    } else if noexec_blocks {
        report.policy_layer = Some("mount (noexec)".into());
    }

    // Cross-check with faccessat when we're explaining the current user.
    // faccessat enforces ST_RDONLY (EROFS), whereas noexec and sticky deletion
    // are enforced at execve/unlink time rather than by faccessat.
    if subject.is_current_user {
        let model_for_faccessat = verdict.allowed && !ro_blocks;
        report.cross_check = Some(cross_check(
            &args.path,
            need,
            model_for_faccessat,
            args.no_follow,
        ));
    }

    if verdict.allowed {
        if ro_blocks || noexec_blocks {
            let mount_reason = if ro_blocks {
                "filesystem is mounted read-only (ro)"
            } else {
                "filesystem is mounted noexec"
            };
            let (fix, fix_notes) = suggest_fix(&FixContext {
                subject: &subject,
                path: &args.path,
                target: &target,
                op: args.op,
                policy: args.fix_suggestions,
                deny_reason: Some(&DenyReason::Mount),
                masked_by_acl,
                effective_mask,
            });
            report.decision = Decision::Denied {
                reason: DenyReason::Mount,
                rule: format!("{}; {mount_reason}", verdict.detail),
            };
            report.fix = fix;
            report.notes.extend(fix_notes);
        } else if sticky
            && is_dir
            && matches!(args.op, Operation::Delete)
            && subject.uid != 0
            && subject.uid != uid
        {
            let (fix, fix_notes) = suggest_fix(&FixContext {
                subject: &subject,
                path: &args.path,
                target: &target,
                op: args.op,
                policy: args.fix_suggestions,
                deny_reason: Some(&DenyReason::StickyBit),
                masked_by_acl,
                effective_mask,
            });
            report.decision = Decision::Denied {
                reason: DenyReason::StickyBit,
                rule: format!(
                    "{}; sticky bit restricts deletion of entries owned by others to owner, directory owner, or root",
                    verdict.detail
                ),
            };
            report.fix = fix;
            report.notes.extend(fix_notes);
        } else {
            report.decision = Decision::Allowed {
                rule: verdict.detail,
            };
        }
    } else {
        let (fix, fix_notes) = suggest_fix(&FixContext {
            subject: &subject,
            path: &args.path,
            target: &target,
            op: args.op,
            policy: args.fix_suggestions,
            deny_reason: Some(&DenyReason::Permission),
            masked_by_acl,
            effective_mask,
        });
        report.decision = Decision::Denied {
            reason: DenyReason::Permission,
            rule: verdict.detail,
        };
        report.fix = fix;
        report.notes.extend(fix_notes);
        if ro_blocks {
            report.notes.push(
                "Filesystem is mounted read-only; writes will still fail even if permissions are granted."
                    .into(),
            );
        } else if noexec_blocks {
            report.notes.push(
                "Filesystem is mounted noexec; executing this file will still fail even if x is granted."
                    .into(),
            );
        }
    }

    if is_dir && matches!(args.op, Operation::Read) {
        report.notes.push(
            "Directory read requires r on this directory; x on this directory is additionally required to access entries within it."
                .into(),
        );
    }
    if is_dir && !access.execute.result.allowed {
        match args.op {
            Operation::Read => report.notes.push(format!(
                "Even if r were granted, access would still require x on {}.",
                args.path.display()
            )),
            Operation::Write => report.notes.push(format!(
                "Even if w were granted, access would still require x on {}.",
                args.path.display()
            )),
            Operation::Execute | Operation::Delete => {}
        }
    }
    if let Some(link) = &target.symlink_target {
        if args.no_follow {
            report.notes.push(format!(
                "Inspecting the symlink itself (-> {}); symlink mode bits are not enforced by the kernel — parent traversal governs resolution, and path operations follow the link unless an l* syscall is used.",
                link.display()
            ));
        } else {
            report.notes.push(format!(
                "Path is a symlink to {}; permissions are evaluated on the link target (use --no-follow to inspect the link itself).",
                link.display()
            ));
        }
    }
    if target.default_acl.is_some() {
        report.notes.push(
            "Directory has a default ACL: newly created files and subdirectories inherit it (in place of the umask)."
                .into(),
        );
    }
    report.target = Some(target);
    if sticky && is_dir && matches!(args.op, Operation::Delete) {
        report.notes.push(
            "Directory has the sticky bit: only the file owner, directory owner, or root can remove entries."
                .into(),
        );
    }
    if setgid && is_dir {
        report.notes.push(
            "Directory is setgid: new files inherit this directory's group; new subdirs inherit setgid."
                .into(),
        );
    }
    if subject.name.is_none() {
        report.notes.push(
            "Subject has no passwd entry; supplementary groups could not be resolved.".into(),
        );
    }

    Ok(report)
}

fn explain_stat_permission_denied(
    args: &ExplainArgs,
    subject: Subject,
    err: &std::io::Error,
) -> Result<Report> {
    let abs_path = std::path::absolute(&args.path)
        .with_context(|| format!("resolving path {}", args.path.display()))?;
    let parent = abs_path.parent().unwrap_or_else(|| Path::new("/"));
    let walk = pathwalk::walk_ancestors(&subject, parent)
        .with_context(|| format!("walking ancestors of {}", args.path.display()))?;

    if let Some(i) = walk.first_fail {
        let mut report = Report {
            subject: subject.clone(),
            path: args.path.clone(),
            operation: args.op,
            decision: Decision::Allowed {
                rule: String::new(),
            },
            path_walk: walk.steps,
            target: None,
            cross_check: None,
            policy_layer: None,
            fix: None,
            notes: Vec::new(),
        };
        apply_traversal_denial(&mut report, &subject, i, args.fix_suggestions);
        return Ok(report);
    }

    let mut report = Report::not_found(subject, args.path.clone(), args.op, err);
    report.path_walk = walk.steps;
    if let Some(stopped) = walk.stopped_permission_denied {
        report.notes.push(format!(
            "Current process hit PermissionDenied at {} (run with sufficient privileges to inspect deeper).",
            stopped.display()
        ));
    } else {
        report.notes.push(
            "Current process hit PermissionDenied on stat (possibly across a symlink target or MAC policy)."
                .into(),
        );
    }
    Ok(report)
}

fn apply_traversal_denial(
    report: &mut Report,
    subject: &Subject,
    fail_idx: usize,
    policy: FixSuggestions,
) {
    let bad = report.path_walk[fail_idx].path.clone();
    report.decision = Decision::Denied {
        reason: DenyReason::Traversal,
        rule: format!(
            "missing 'x' on {} for {} — cannot traverse to target",
            bad.display(),
            subject_label(subject),
        ),
    };
    if policy != FixSuggestions::Never {
        report.fix = Some(FixSuggestion {
            command: Some(format!(
                "setfacl -m u:{}:x {}",
                subject_acl_spec(subject),
                bad.display()
            )),
            caveats: vec![
                "Prefer setfacl over `chmod o+x` — the latter widens access for every user."
                    .into(),
            ],
            suppressed: false,
        });
    }
}

#[derive(Copy, Clone)]
struct MountFlags {
    read_only: bool,
    noexec: bool,
}

fn inspect_mount_flags(path: &Path) -> Option<MountFlags> {
    let cpath = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    let mut vfs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), vfs.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    let flags = unsafe { vfs.assume_init() }.f_flag;
    Some(MountFlags {
        read_only: (flags & libc::ST_RDONLY) != 0,
        noexec: (flags & libc::ST_NOEXEC) != 0,
    })
}

#[derive(Clone)]
pub struct PermResult {
    pub allowed: bool,
    pub detail: String,
}

/// Evaluate POSIX.1e ACL precedence first, then fall back to POSIX bits.
/// Returns `(verdict, masked_by_acl, effective_mask)`.
pub fn eval_access(
    acl: Option<&acl::Acl>,
    subject: &Subject,
    file_uid: u32,
    file_gid: u32,
    mode: u32,
    need: i32,
) -> (PermResult, bool, Option<u8>) {
    if let Some(acl) = acl
        && let Some(v) = acl::decide(acl, subject, file_uid, file_gid, need)
    {
        return (
            PermResult {
                allowed: v.allowed,
                detail: v.detail,
            },
            v.masked_by_acl,
            v.effective_mask,
        );
    }
    (effective_perm(subject, file_uid, file_gid, mode, need), false, None)
}

/// A single permission bit's verdict, along with whether an ACL mask caused the
/// denial and the effective mask value.
#[derive(Clone)]
pub struct BitVerdict {
    pub result: PermResult,
    pub masked_by_acl: bool,
    pub effective_mask: Option<u8>,
}

impl BitVerdict {
    fn into_parts(self) -> (PermResult, bool, Option<u8>) {
        (self.result, self.masked_by_acl, self.effective_mask)
    }
}

/// Read, write, and execute verdicts computed once for a target.
pub struct AccessEval {
    read: BitVerdict,
    write: BitVerdict,
    execute: BitVerdict,
}

impl AccessEval {
    /// Select (or, for delete, combine) the verdict for `op`.
    pub fn for_op(&self, op: Operation) -> BitVerdict {
        match op {
            Operation::Read => self.read.clone(),
            Operation::Write => self.write.clone(),
            Operation::Execute => self.execute.clone(),
            Operation::Delete => {
                // Deleting an entry needs write+execute on the directory. POSIX
                // unions matching ACL group entries per bit, so granting each
                // bit independently and AND-ing them is equivalent (and more
                // accurate than requiring one entry to carry both bits).
                let allowed = self.write.result.allowed && self.execute.result.allowed;
                BitVerdict {
                    result: PermResult {
                        allowed,
                        detail: delete_detail(&self.write, &self.execute),
                    },
                    masked_by_acl: self.write.masked_by_acl || self.execute.masked_by_acl,
                    effective_mask: self.execute.effective_mask.or(self.write.effective_mask),
                }
            }
        }
    }
}

fn delete_detail(write: &BitVerdict, execute: &BitVerdict) -> String {
    match (write.result.allowed, execute.result.allowed) {
        (true, true) => "delete requires write+execute on the directory; both are granted".into(),
        (false, true) => write.result.detail.clone(),
        (true, false) => execute.result.detail.clone(),
        (false, false) => format!("{}; {}", write.result.detail, execute.result.detail),
    }
}

/// Evaluate read, write, and execute access once for `target`.
pub fn eval_access_all(
    acl: Option<&acl::Acl>,
    subject: &Subject,
    file_uid: u32,
    file_gid: u32,
    mode: u32,
) -> AccessEval {
    let one = |need: i32| {
        let (result, masked_by_acl, effective_mask) =
            eval_access(acl, subject, file_uid, file_gid, mode, need);
        BitVerdict {
            result,
            masked_by_acl,
            effective_mask,
        }
    };
    AccessEval {
        read: one(libc::R_OK),
        write: one(libc::W_OK),
        execute: one(libc::X_OK),
    }
}

/// The single source of truth for POSIX bit semantics in v1.
/// ACLs are consulted in `eval_access` before falling back here.
pub fn effective_perm(
    subject: &Subject,
    file_uid: u32,
    file_gid: u32,
    mode: u32,
    need: i32,
) -> PermResult {
    if subject.uid == 0 {
        // root bypasses DAC (subject to MAC, which we note separately).
        // Exception: root still needs at least one x bit on a non-directory file to exec it.
        let is_dir = (mode & libc::S_IFMT) == libc::S_IFDIR;
        if !is_dir && (need & libc::X_OK != 0) && mode & 0o111 == 0 {
            return PermResult {
                allowed: false,
                detail: "root, but no execute bit is set on any class".into(),
            };
        }
        return PermResult {
            allowed: true,
            detail: "root bypasses DAC checks".into(),
        };
    }

    let (bits, class_name) = if subject.uid == file_uid {
        ((mode >> 6) & 7, "owner")
    } else if subject.groups.contains(&file_gid) {
        ((mode >> 3) & 7, "group")
    } else {
        (mode & 7, "other")
    };

    let allowed = bits & (need as u32) == (need as u32);
    let want = op_name(need);
    PermResult {
        allowed,
        detail: format!(
            "{class_name} class ({:03o}) {} {want} for {}",
            bits,
            if allowed { "allows" } else { "denies" },
            subject_label(subject),
        ),
    }
}

pub(crate) fn op_name(need: i32) -> &'static str {
    if need == libc::R_OK {
        "read"
    } else if need == libc::W_OK {
        "write"
    } else if need == libc::X_OK {
        "execute"
    } else if need == (libc::W_OK | libc::X_OK) {
        "delete"
    } else {
        "access"
    }
}

pub fn subject_label(s: &Subject) -> String {
    match &s.name {
        Some(n) => format!("{n}({})", s.uid),
        None => format!("uid {}", s.uid),
    }
}

pub fn subject_acl_spec(s: &Subject) -> String {
    match &s.name {
        Some(n) => n.clone(),
        None => s.uid.to_string(),
    }
}

fn cross_check(path: &Path, need: i32, model_allowed: bool, no_follow: bool) -> CrossCheck {
    let cpath = match std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
        Ok(c) => c,
        Err(_) => {
            return CrossCheck {
                faccessat_agrees: true,
                errno: None,
                detail: "path could not be converted for faccessat".into(),
            };
        }
    };
    let flags = libc::AT_EACCESS
        | (if no_follow {
            libc::AT_SYMLINK_NOFOLLOW
        } else {
            0
        });
    let rc = unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            cpath.as_ptr(),
            need as libc::c_int,
            flags,
        )
    };
    let os_err = (rc != 0).then(std::io::Error::last_os_error);
    let kernel_ok = rc == 0;
    let agrees = kernel_ok == model_allowed;
    let errno = if !agrees {
        os_err.as_ref().and_then(std::io::Error::raw_os_error)
    } else {
        None
    };
    CrossCheck {
        faccessat_agrees: agrees,
        errno,
        detail: if agrees {
            format!(
                "faccessat agrees ({})",
                if kernel_ok { "allowed" } else { "denied" }
            )
        } else {
            let err_suffix = os_err
                .as_ref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            format!(
                "faccessat says {}{err_suffix}, model says {} — possible MAC layer or model bug",
                if kernel_ok { "allowed" } else { "denied" },
                if model_allowed { "allowed" } else { "denied" },
            )
        },
    }
}

struct FixContext<'a> {
    subject: &'a Subject,
    path: &'a Path,
    target: &'a TargetDetail,
    op: Operation,
    policy: FixSuggestions,
    deny_reason: Option<&'a DenyReason>,
    masked_by_acl: bool,
    effective_mask: Option<u8>,
}

fn suggest_fix(ctx: &FixContext<'_>) -> (Option<FixSuggestion>, Vec<String>) {
    let FixContext {
        subject,
        path,
        target,
        op,
        policy,
        deny_reason,
        masked_by_acl,
        effective_mask,
    } = *ctx;

    if matches!(deny_reason, Some(DenyReason::Mount)) {
        return (
            None,
            vec![
                "Mount options (ro/noexec) cannot be bypassed with chmod or setfacl; remount or move the target to a writable/executable filesystem."
                    .into(),
            ],
        );
    }

    if matches!(deny_reason, Some(DenyReason::StickyBit)) {
        return (
            None,
            vec![
                "No chmod/setfacl on the directory can bypass the sticky bit for entries owned by others; only the entry owner, directory owner, or root can delete them."
                    .into(),
            ],
        );
    }

    // Never guess for root — root's denial is either no-x-file or MAC.
    if subject.uid == 0 || policy == FixSuggestions::Never {
        return (None, Vec::new());
    }

    let bit = match op {
        Operation::Read => "r",
        Operation::Write => "w",
        Operation::Execute => "x",
        Operation::Delete => "wx",
    };

    // 1. Owner: plain chmod is the idiomatic fix (ACL mask does not apply to owner).
    if subject.uid == target.owner_uid {
        return (
            Some(FixSuggestion {
                command: Some(format!("chmod u+{bit} {}", path.display())),
                caveats: vec![],
                suppressed: false,
            }),
            Vec::new(),
        );
    }

    let sensitive = target.owner_uid == 0 && (looks_sensitive(path) || (target.mode & 0o077 == 0));

    // 2. ACL mask caused the denial: suggest the narrow named-user grant by default
    //    and mention widening the mask as an explicit caveat.
    if masked_by_acl {
        let needed_mask = effective_mask.unwrap_or(0) | ((op.required_bit() as u8) & 0o7);
        let mask_str = acl::format_perms(needed_mask, false);
        let mut caveats = sticky_delete_caveats(target.sticky, target.is_dir, op);
        caveats.push(format!(
            "Denied by ACL mask — alternatively widen the mask with `setfacl -m m::{mask_str} {}` (caution: widens effective permissions for all group and named ACL entries).",
            path.display()
        ));
        return finish_named_user_fix(subject, path, bit, policy, sensitive, caveats);
    }

    // 3. Group member: narrow group grant (preferring resolved group name via getgrgid_r).
    if subject.groups.contains(&target.group_gid) {
        let group_spec = groups::lookup_group_name(target.group_gid)
            .unwrap_or_else(|| target.group_gid.to_string());
        return (
            Some(FixSuggestion {
                command: Some(format!("setfacl -m g:{group_spec}:{bit} {}", path.display())),
                caveats: sticky_delete_caveats(target.sticky, target.is_dir, op),
                suppressed: false,
            }),
            Vec::new(),
        );
    }

    // 4. Named-user grant — check for restricted root-owned targets.
    let caveats = sticky_delete_caveats(target.sticky, target.is_dir, op);
    finish_named_user_fix(subject, path, bit, policy, sensitive, caveats)
}

fn finish_named_user_fix(
    subject: &Subject,
    path: &Path,
    bit: &str,
    policy: FixSuggestions,
    sensitive: bool,
    mut caveats: Vec<String>,
) -> (Option<FixSuggestion>, Vec<String>) {
    if sensitive {
        caveats.push(
            "This file is root-owned and normally restricted. Confirm with the owner before granting."
                .into(),
        );
        if policy == FixSuggestions::Safe {
            return (
                Some(FixSuggestion {
                    command: None,
                    caveats,
                    suppressed: true,
                }),
                Vec::new(),
            );
        }
    }
    (
        Some(FixSuggestion {
            command: Some(format!(
                "setfacl -m u:{}:{bit} {}",
                subject_acl_spec(subject),
                path.display()
            )),
            caveats,
            suppressed: false,
        }),
        Vec::new(),
    )
}

fn sticky_delete_caveats(sticky: bool, is_dir: bool, op: Operation) -> Vec<String> {
    if sticky && is_dir && matches!(op, Operation::Delete) {
        vec![
            "Sticky bit set: this may not allow deletion of files owned by others.".into(),
            "Only the file owner, directory owner, or root can remove them.".into(),
        ]
    } else {
        vec![]
    }
}

fn looks_sensitive(path: &Path) -> bool {
    let s = path.to_string_lossy();
    matches!(s.as_ref(), "/etc/shadow" | "/etc/gshadow" | "/etc/sudoers")
        || s.starts_with("/etc/sudoers.d/")
        || s.contains("/.ssh/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_subject(uid: u32, primary_gid: u32, groups: Vec<u32>) -> Subject {
        Subject {
            uid,
            name: Some(format!("user{uid}")),
            primary_gid,
            groups,
            is_current_user: false,
        }
    }

    #[test]
    fn effective_perm_checks_owner_class_without_falling_through() {
        // Owner has 000 even though group/other have 777: POSIX denies owner.
        let s = test_subject(1000, 1000, vec![1000, 2000]);
        let res = effective_perm(&s, 1000, 2000, libc::S_IFREG | 0o077, libc::R_OK);
        assert!(!res.allowed);
        assert!(res.detail.contains("owner class"));
        assert!(res.detail.contains("denies"));
    }

    #[test]
    fn subject_acl_spec_omits_uid_parens() {
        let named = test_subject(1000, 1000, vec![1000]);
        assert_eq!(subject_label(&named), "user1000(1000)");
        assert_eq!(subject_acl_spec(&named), "user1000");

        let unnamed = Subject {
            uid: 1234,
            name: None,
            primary_gid: 1234,
            groups: vec![1234],
            is_current_user: false,
        };
        assert_eq!(subject_label(&unnamed), "uid 1234");
        assert_eq!(subject_acl_spec(&unnamed), "1234");
    }

    #[test]
    fn suggest_fix_uses_chmod_for_owner_and_warns_for_sensitive_root_file() {
        let s = test_subject(1000, 1000, vec![1000]);
        let owned = TargetDetail {
            mode: libc::S_IFREG | 0o644,
            owner_uid: 1000,
            group_gid: 1000,
            posix: PosixBits {
                owner: 6,
                group: 4,
                other: 4,
            },
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            sticky: false,
            setgid: false,
            acl: None,
            default_acl: None,
        };
        let (owner_fix, owner_notes) = suggest_fix(&FixContext {
            subject: &s,
            path: Path::new("Cargo.toml"),
            target: &owned,
            op: Operation::Execute,
            policy: FixSuggestions::Safe,
            deny_reason: Some(&DenyReason::Permission),
            masked_by_acl: false,
            effective_mask: None,
        });
        let owner_fix = owner_fix.unwrap();
        assert_eq!(owner_fix.command.as_deref(), Some("chmod u+x Cargo.toml"));
        assert!(!owner_fix.suppressed);
        assert!(owner_fix.caveats.is_empty());
        assert!(owner_notes.is_empty());

        let shadow = TargetDetail {
            mode: libc::S_IFREG,
            owner_uid: 0,
            group_gid: 0,
            posix: PosixBits {
                owner: 0,
                group: 0,
                other: 0,
            },
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            sticky: false,
            setgid: false,
            acl: None,
            default_acl: None,
        };
        let (safe_fix, safe_notes) = suggest_fix(&FixContext {
            subject: &s,
            path: Path::new("/etc/shadow"),
            target: &shadow,
            op: Operation::Read,
            policy: FixSuggestions::Safe,
            deny_reason: Some(&DenyReason::Permission),
            masked_by_acl: false,
            effective_mask: None,
        });
        let safe_fix = safe_fix.expect("suppressed FixSuggestion should be present");
        assert!(safe_fix.suppressed);
        assert!(safe_fix.command.is_none());
        assert!(safe_fix.caveats.iter().any(|n| n.contains("root-owned")));
        assert!(safe_notes.is_empty());

        let (dangerous_fix, dangerous_notes) = suggest_fix(&FixContext {
            subject: &s,
            path: Path::new("/etc/shadow"),
            target: &shadow,
            op: Operation::Read,
            policy: FixSuggestions::Dangerous,
            deny_reason: Some(&DenyReason::Permission),
            masked_by_acl: false,
            effective_mask: None,
        });
        let dangerous_fix = dangerous_fix.unwrap();
        assert!(!dangerous_fix.suppressed);
        assert_eq!(
            dangerous_fix.command.as_deref(),
            Some("setfacl -m u:user1000:r /etc/shadow")
        );
        assert!(!dangerous_fix.caveats.is_empty());
        assert!(dangerous_notes.is_empty());

        let (never_fix, never_notes) = suggest_fix(&FixContext {
            subject: &s,
            path: Path::new("Cargo.toml"),
            target: &owned,
            op: Operation::Execute,
            policy: FixSuggestions::Never,
            deny_reason: Some(&DenyReason::Permission),
            masked_by_acl: false,
            effective_mask: None,
        });
        assert!(never_fix.is_none());
        assert!(never_notes.is_empty());

        let masked_target = TargetDetail {
            mode: libc::S_IFREG | 0o640,
            owner_uid: 999,
            group_gid: 999,
            posix: PosixBits {
                owner: 6,
                group: 4,
                other: 0,
            },
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            sticky: false,
            setgid: false,
            acl: None,
            default_acl: None,
        };
        let (mask_fix, _) = suggest_fix(&FixContext {
            subject: &s,
            path: Path::new("/tmp/masked"),
            target: &masked_target,
            op: Operation::Write,
            policy: FixSuggestions::Safe,
            deny_reason: Some(&DenyReason::Permission),
            masked_by_acl: true,
            effective_mask: Some(4),
        });
        let mask_fix = mask_fix.unwrap();
        assert!(!mask_fix.suppressed);
        assert_eq!(
            mask_fix.command.as_deref(),
            Some("setfacl -m u:user1000:w /tmp/masked")
        );
        assert!(
            mask_fix
                .caveats
                .iter()
                .any(|c| c.contains("setfacl -m m::rw /tmp/masked"))
        );

        let (sticky_fix, sticky_notes) = suggest_fix(&FixContext {
            subject: &s,
            path: Path::new("/tmp"),
            target: &masked_target,
            op: Operation::Delete,
            policy: FixSuggestions::Safe,
            deny_reason: Some(&DenyReason::StickyBit),
            masked_by_acl: false,
            effective_mask: None,
        });
        assert!(sticky_fix.is_none());
        assert!(
            sticky_notes
                .iter()
                .any(|n| n.contains("No chmod/setfacl on the directory can bypass the sticky bit"))
        );
    }

    #[test]
    fn explain_adds_dir_read_note_and_rejects_delete_on_file() {
        let dir_report = explain(&ExplainArgs {
            path: PathBuf::from("src"),
            as_user: None,
            op: Operation::Read,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        })
        .expect("explain src should succeed");
        assert!(
            dir_report
                .notes
                .iter()
                .any(|n| n.contains("x on this directory is additionally required"))
        );

        let err = explain(&ExplainArgs {
            path: PathBuf::from("Cargo.toml"),
            as_user: None,
            op: Operation::Delete,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        })
        .expect_err("delete on non-directory should fail");
        assert!(err.to_string().contains("not a directory"));
    }

    #[test]
    fn effective_perm_checks_group_before_other() {
        let s = test_subject(1000, 1000, vec![1000, 2000]);
        let res = effective_perm(&s, 999, 2000, libc::S_IFREG | 0o707, libc::R_OK);
        assert!(!res.allowed);
        assert!(res.detail.contains("group class"));
    }

    #[test]
    fn effective_perm_root_needs_x_on_file_but_not_dir() {
        let root = test_subject(0, 0, vec![0]);
        let file_res = effective_perm(&root, 1000, 1000, libc::S_IFREG | 0o600, libc::X_OK);
        assert!(!file_res.allowed);

        let dir_res = effective_perm(&root, 1000, 1000, libc::S_IFDIR, libc::X_OK);
        assert!(dir_res.allowed);
    }

    #[test]
    fn delete_requires_both_write_and_execute() {
        let s = test_subject(1000, 1000, vec![1000]);
        let need = Operation::Delete.required_bit();
        assert!(!effective_perm(&s, 1000, 1000, libc::S_IFDIR | 0o500, need).allowed);
        assert!(effective_perm(&s, 1000, 1000, libc::S_IFDIR | 0o700, need).allowed);
    }

    #[test]
    fn explain_walks_ancestors_for_relative_path() {
        let args = ExplainArgs {
            path: PathBuf::from("Cargo.toml"),
            as_user: None,
            op: Operation::Read,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        };
        let report = explain(&args).expect("explain Cargo.toml should succeed");
        assert!(report.decision.is_allowed());
        assert!(report.path_walk.len() > 1);
        assert!(
            report
                .cross_check
                .as_ref()
                .is_some_and(|c| c.faccessat_agrees)
        );
    }

    #[test]
    fn explain_notes_missing_x_on_directory_read() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("perm-test-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir(&dir);
        std::fs::create_dir(&dir).expect("create temp dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000 temp dir");

        let report = explain(&ExplainArgs {
            path: dir.clone(),
            as_user: None,
            op: Operation::Read,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        });

        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir(&dir);

        let report = report.expect("explain temp dir should succeed");
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("Even if r were granted, access would still require x on"))
        );
    }

    fn have_setfacl() -> bool {
        std::process::Command::new("setfacl")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[test]
    fn explain_sticky_dir_downgrades_delete_for_non_owner() {
        if unsafe { libc::getuid() } == 0 {
            eprintln!("skipping explain_sticky_dir_downgrades_delete_for_non_owner: running as root");
            return;
        }
        // /tmp is sticky (1777) and root-owned.
        let report = explain(&ExplainArgs {
            path: PathBuf::from("/tmp"),
            as_user: None,
            op: Operation::Delete,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        })
        .expect("explain /tmp should succeed");
        assert!(matches!(
            report.decision,
            Decision::Denied {
                reason: DenyReason::StickyBit,
                ..
            }
        ));
    }

    #[test]
    fn explain_reads_real_setfacl_acl_and_agrees_with_faccessat() {
        use std::os::unix::fs::PermissionsExt;

        if !have_setfacl() {
            eprintln!("skipping explain_reads_real_setfacl_acl_and_agrees_with_faccessat: setfacl not available");
            return;
        }

        let file = std::env::temp_dir().join(format!("perm-acl-test-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, b"hello").expect("write temp file");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400))
            .expect("chmod 400 temp file");

        let status = std::process::Command::new("setfacl")
            .args(["-m", "u:65534:rw", "-m", "m::r"])
            .arg(&file)
            .status()
            .expect("run setfacl");
        assert!(status.success(), "setfacl failed");

        let read_report = explain(&ExplainArgs {
            path: file.clone(),
            as_user: None,
            op: Operation::Read,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        })
        .expect("explain read on acl file");
        assert!(read_report.decision.is_allowed());
        assert!(
            read_report
                .target
                .as_ref()
                .and_then(|t| t.acl.as_ref())
                .is_some_and(|a| a.has_mask)
        );
        assert!(
            read_report
                .cross_check
                .as_ref()
                .is_some_and(|c| c.faccessat_agrees)
        );

        let write_report = explain(&ExplainArgs {
            path: file.clone(),
            as_user: None,
            op: Operation::Write,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        })
        .expect("explain write on acl file");
        assert!(!write_report.decision.is_allowed());
        assert!(
            write_report
                .cross_check
                .as_ref()
                .is_some_and(|c| c.faccessat_agrees)
        );

        let nobody_write = explain(&ExplainArgs {
            path: file.clone(),
            as_user: Some("65534".into()),
            op: Operation::Write,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        })
        .expect("explain write as 65534 on acl file");
        assert!(!nobody_write.decision.is_allowed());
        assert!(matches!(
            nobody_write.decision,
            Decision::Denied {
                reason: DenyReason::Permission,
                ref rule,
            } if rule.contains("ACL mask")
        ));
        let fix = nobody_write.fix.expect("fix for masked ACL denial");
        assert!(
            fix.command
                .as_deref()
                .is_some_and(|c| c.starts_with("setfacl -m u:"))
        );
        assert!(fix.caveats.iter().any(|c| c.contains("setfacl -m m::rw")));

        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn owner_named_acl_does_not_mask_owner_on_linux() {
        use std::os::unix::fs::PermissionsExt;

        if !have_setfacl() {
            eprintln!("skipping owner_named_acl_does_not_mask_owner_on_linux: setfacl not available");
            return;
        }

        let file =
            std::env::temp_dir().join(format!("perm-owner-acl-test-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, b"hello").expect("write temp file");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 700 temp file");

        let uid = unsafe { libc::getuid() };
        let status = std::process::Command::new("setfacl")
            .args(["-m", &format!("u:{uid}:rwx"), "-m", "m::r"])
            .arg(&file)
            .status()
            .expect("run setfacl");
        assert!(status.success(), "setfacl failed");

        let write_report = explain(&ExplainArgs {
            path: file.clone(),
            as_user: None,
            op: Operation::Write,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        })
        .expect("explain write on owner named-acl file");
        assert!(write_report.decision.is_allowed());
        assert!(
            write_report
                .cross_check
                .as_ref()
                .is_some_and(|c| c.faccessat_agrees)
        );

        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn explain_reports_traversal_when_parent_eacces_blocks_stat() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::getuid() } == 0 {
            eprintln!("skipping explain_reports_traversal_when_parent_eacces_blocks_stat: running as root");
            return;
        }

        let dir = std::env::temp_dir().join(format!("perm-eacces-test-{}", std::process::id()));
        let sub = dir.join("sub");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&sub).expect("create nested temp dir");
        std::fs::write(sub.join("secret"), b"x").expect("write nested file");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000 temp dir");

        let report = explain(&ExplainArgs {
            path: sub.join("secret"),
            as_user: None,
            op: Operation::Read,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        });

        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&dir);

        let report = report.expect("explain blocked nested path should succeed");
        assert!(matches!(
            report.decision,
            Decision::Denied {
                reason: DenyReason::Traversal,
                ref rule,
            } if rule.contains(&dir.display().to_string())
        ));
    }

    #[test]
    fn mount_flags_and_mount_fix_branch_work() {
        let proc_flags = inspect_mount_flags(Path::new("/proc")).expect("statvfs /proc");
        assert!(proc_flags.noexec);

        let s = test_subject(1000, 1000, vec![1000]);
        let target = TargetDetail {
            mode: libc::S_IFREG | 0o755,
            owner_uid: 1000,
            group_gid: 1000,
            posix: PosixBits {
                owner: 7,
                group: 5,
                other: 5,
            },
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            sticky: false,
            setgid: false,
            acl: None,
            default_acl: None,
        };
        let (fix, notes) = suggest_fix(&FixContext {
            subject: &s,
            path: Path::new("/mnt/ro/file"),
            target: &target,
            op: Operation::Write,
            policy: FixSuggestions::Safe,
            deny_reason: Some(&DenyReason::Mount),
            masked_by_acl: false,
            effective_mask: None,
        });
        assert!(fix.is_none());
        assert!(notes.iter().any(|n| n.contains("Mount options (ro/noexec)")));
    }

    #[test]
    fn explain_detects_symlink_and_no_follow() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = std::env::temp_dir().join(format!("perm-symlink-test-{}", std::process::id()));
        let target = dir.join("target");
        let link = dir.join("link");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(&target, b"hello").expect("write target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640))
            .expect("chmod target");
        symlink(&target, &link).expect("create symlink");

        let followed = explain(&ExplainArgs {
            path: link.clone(),
            as_user: None,
            op: Operation::Read,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        })
        .expect("explain symlink should succeed");
        let followed_target = followed.target.as_ref().expect("target detail");
        assert!(followed_target.is_symlink);
        assert_eq!(followed_target.symlink_target.as_deref(), Some(target.as_path()));
        assert_eq!(followed_target.mode & 0o7777, 0o640);
        assert!(
            followed
                .notes
                .iter()
                .any(|n| n.contains("Path is a symlink to"))
        );

        let not_followed = explain(&ExplainArgs {
            path: link.clone(),
            as_user: None,
            op: Operation::Read,
            json: false,
            no_follow: true,
            fix_suggestions: FixSuggestions::Safe,
        })
        .expect("explain symlink --no-follow should succeed");
        let link_target = not_followed.target.as_ref().expect("target detail");
        assert!(link_target.is_symlink);
        assert_eq!(link_target.mode & 0o7777, 0o777);
        assert!(
            not_followed
                .notes
                .iter()
                .any(|n| n.contains("Inspecting the symlink itself"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn explain_reads_default_acl_on_directory() {
        if !have_setfacl() {
            eprintln!("skipping explain_reads_default_acl_on_directory: setfacl not available");
            return;
        }

        let dir = std::env::temp_dir().join(format!("perm-default-acl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let status = std::process::Command::new("setfacl")
            .args(["-d", "-m", "u::rwx,g::r-x,o::r-x"])
            .arg(&dir)
            .status()
            .expect("run setfacl");
        assert!(status.success(), "setfacl failed");

        let report = explain(&ExplainArgs {
            path: dir.clone(),
            as_user: None,
            op: Operation::Read,
            json: false,
            no_follow: false,
            fix_suggestions: FixSuggestions::Safe,
        })
        .expect("explain directory with default acl");

        let _ = std::fs::remove_dir_all(&dir);

        let default_acl = report
            .target
            .as_ref()
            .and_then(|t| t.default_acl.as_ref())
            .expect("default ACL should be present");
        assert_eq!(default_acl.entries.len(), 3);
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("default ACL"))
        );
    }
}
