use anyhow::{Context, Result};

use crate::model::Subject;

/// Resolve effective credentials for `user` (name or numeric uid),
/// or the current user if `None`. Uses `getgrouplist(3)` so NSS
/// (LDAP/SSSD) is respected — do NOT parse /etc/group.
pub fn resolve_subject(user: Option<&str>) -> Result<Subject> {
    let current_uid = unsafe { libc::getuid() };

    let (uid, name) = match user {
        None => (current_uid, lookup_name(current_uid)),
        Some(s) => {
            if let Ok(uid) = s.parse::<u32>() {
                (uid, lookup_name(uid))
            } else {
                let uid = lookup_uid(s).with_context(|| format!("unknown user {s:?}"))?;
                (uid, Some(s.to_string()))
            }
        }
    };

    let primary_gid = lookup_gid(uid).with_context(|| format!("no passwd entry for uid {uid}"))?;

    // getgrouplist needs a username; if we don't have one, we can't
    // resolve supplementary groups. That's a real limitation to surface.
    let mut groups: Vec<u32> = match &name {
        Some(n) => grouplist(n, primary_gid)?,
        None => vec![primary_gid],
    };
    groups.sort_unstable();
    groups.dedup();

    Ok(Subject {
        uid,
        name,
        primary_gid,
        groups,
        is_current_user: uid == current_uid,
    })
}

fn grouplist(name: &str, gid: u32) -> Result<Vec<u32>> {
    let cname = std::ffi::CString::new(name)?;
    let mut ngroups: libc::c_int = 16;
    loop {
        let mut buf: Vec<libc::gid_t> = vec![0; ngroups as usize];
        let rc = unsafe { libc::getgrouplist(cname.as_ptr(), gid, buf.as_mut_ptr(), &mut ngroups) };
        if rc >= 0 {
            buf.truncate(ngroups as usize);
            return Ok(buf);
        }
        // rc < 0 means buffer too small; ngroups now holds required size.
        if ngroups <= 0 || ngroups as usize > 1 << 20 {
            anyhow::bail!("getgrouplist: implausibly large group list for {name}");
        }
    }
}

fn lookup_uid(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    let pw = unsafe { libc::getpwnam(cname.as_ptr()) };
    if pw.is_null() {
        None
    } else {
        Some(unsafe { (*pw).pw_uid })
    }
}

fn lookup_name(uid: u32) -> Option<String> {
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return None;
    }
    let cstr = unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) };
    cstr.to_str().ok().map(|s| s.to_string())
}

fn lookup_gid(uid: u32) -> Option<u32> {
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        None
    } else {
        Some(unsafe { (*pw).pw_gid })
    }
}
