use std::path::{Path, PathBuf};

use crate::acl::read_acl;
use crate::model::{PathStep, Subject};
use crate::resolve::eval_access;

pub struct WalkResult {
    pub steps: Vec<PathStep>,
    pub first_fail: Option<usize>,
    pub stopped_permission_denied: Option<PathBuf>,
}

/// Walk ancestors from `/` down to `dir`, checking `x` for the subject.
/// Stops cleanly if the current process hits `PermissionDenied` on a deeper component.
pub fn walk_ancestors(subject: &Subject, dir: &Path) -> std::io::Result<WalkResult> {
    let abs_dir = std::path::absolute(dir)?;
    let mut steps = Vec::new();
    let mut first_fail = None;
    let mut stopped_permission_denied = None;
    let mut acc = PathBuf::from("/");

    // Always include root.
    push_step(subject, &acc, &mut steps, &mut first_fail)?;

    for comp in abs_dir.components() {
        if matches!(comp, std::path::Component::RootDir) {
            continue;
        }
        acc.push(comp);
        if let Err(e) = push_step(subject, &acc, &mut steps, &mut first_fail) {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                stopped_permission_denied = Some(acc);
                break;
            }
            return Err(e);
        }
    }
    Ok(WalkResult {
        steps,
        first_fail,
        stopped_permission_denied,
    })
}

fn push_step(
    subject: &Subject,
    p: &Path,
    steps: &mut Vec<PathStep>,
    first_fail: &mut Option<usize>,
) -> std::io::Result<()> {
    let meta = std::fs::metadata(p)?;
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
    let uid = std::os::unix::fs::MetadataExt::uid(&meta);
    let gid = std::os::unix::fs::MetadataExt::gid(&meta);

    let acl = read_acl(p).ok().flatten();
    let (x, _, _) = eval_access(acl.as_ref(), subject, uid, gid, mode, libc::X_OK);
    let have = x.allowed;
    if !have && first_fail.is_none() {
        *first_fail = Some(steps.len());
    }
    steps.push(PathStep {
        path: p.to_path_buf(),
        have_execute: have,
        detail: x.detail,
    });
    Ok(())
}
