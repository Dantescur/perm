use std::path::{Path, PathBuf};

use crate::acl::read_acl;
use crate::model::{PathStep, Subject};
use crate::resolve::eval_access;

/// Walk ancestors from `/` down to `dir`, checking `x` for the subject.
/// Returns the steps and the index of the first failure, if any.
pub fn walk_ancestors(
    subject: &Subject,
    dir: &Path,
) -> std::io::Result<(Vec<PathStep>, Option<usize>)> {
    let abs_dir = std::path::absolute(dir)?;
    let mut steps = Vec::new();
    let mut first_fail = None;
    let mut acc = PathBuf::from("/");

    // Always include root.
    push_step(subject, &acc, &mut steps, &mut first_fail)?;

    for comp in abs_dir.components() {
        if matches!(comp, std::path::Component::RootDir) {
            continue;
        }
        acc.push(comp);
        push_step(subject, &acc, &mut steps, &mut first_fail)?;
    }
    Ok((steps, first_fail))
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
