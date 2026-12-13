use std::ffi::{CStr, CString};
use std::mem::MaybeUninit;

use anyhow::{Context, Result};

use crate::model::Subject;

/// Resolve effective credentials for `user` (name or numeric uid),
/// or the current user if `None`. Uses `getgrouplist(3)` so NSS
/// (LDAP/SSSD) is respected — do NOT parse /etc/group.
pub fn resolve_subject(user: Option<&str>) -> Result<Subject> {
    let current_uid = unsafe { libc::getuid() };

    let (uid, name, primary_gid) = match user {
        None => {
            let (name, gid) = lookup_passwd_by_uid(current_uid)
                .with_context(|| format!("no passwd entry for uid {current_uid}"))?;
            (current_uid, Some(name), gid)
        }
        Some(s) => {
            if let Ok(uid) = s.parse::<u32>() {
                let (name, gid) = lookup_passwd_by_uid(uid)
                    .with_context(|| format!("no passwd entry for uid {uid}"))?;
                (uid, Some(name), gid)
            } else {
                let (uid, gid) =
                    lookup_passwd_by_name(s).with_context(|| format!("unknown user {s:?}"))?;
                (uid, Some(s.to_string()), gid)
            }
        }
    };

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

/// Resolve a user name from `uid` via reentrant `getpwuid_r`.
pub fn lookup_user_name(uid: u32) -> Option<String> {
    lookup_passwd_by_uid(uid).map(|(name, _)| name)
}

/// Resolve a group name from `gid` via reentrant `getgrgid_r`.
pub fn lookup_group_name(gid: u32) -> Option<String> {
    let mut gr = MaybeUninit::<libc::group>::uninit();
    let mut result: *mut libc::group = std::ptr::null_mut();
    let _buf = retry_erange(libc::_SC_GETGR_R_SIZE_MAX, |buf| {
        unsafe {
            libc::getgrgid_r(
                gid,
                gr.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        }
    })?;
    if result.is_null() {
        return None;
    }
    let gr = unsafe { gr.assume_init() };
    cstr_to_string(gr.gr_name)
}

fn grouplist(name: &str, gid: u32) -> Result<Vec<u32>> {
    let cname = CString::new(name)?;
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

fn lookup_passwd_by_uid(uid: u32) -> Option<(String, u32)> {
    let mut pw = MaybeUninit::<libc::passwd>::uninit();
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let _buf = retry_erange(libc::_SC_GETPW_R_SIZE_MAX, |buf| unsafe {
        libc::getpwuid_r(
            uid,
            pw.as_mut_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    })?;
    if result.is_null() {
        return None;
    }
    let pw = unsafe { pw.assume_init() };
    let name = cstr_to_string(pw.pw_name)?;
    Some((name, pw.pw_gid))
}

fn lookup_passwd_by_name(name: &str) -> Option<(u32, u32)> {
    let cname = CString::new(name).ok()?;
    let mut pw = MaybeUninit::<libc::passwd>::uninit();
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let _buf = retry_erange(libc::_SC_GETPW_R_SIZE_MAX, |buf| unsafe {
        libc::getpwnam_r(
            cname.as_ptr(),
            pw.as_mut_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    })?;
    if result.is_null() {
        return None;
    }
    let pw = unsafe { pw.assume_init() };
    Some((pw.pw_uid, pw.pw_gid))
}

fn retry_erange<F>(sysconf_name: libc::c_int, mut call: F) -> Option<Vec<u8>>
where
    F: FnMut(&mut [u8]) -> libc::c_int,
{
    let mut buf_len = match unsafe { libc::sysconf(sysconf_name) } {
        n if n > 0 => n as usize,
        _ => 1024,
    };
    loop {
        let mut buf = vec![0u8; buf_len];
        let rc = call(&mut buf);
        if rc == 0 {
            return Some(buf);
        }
        if rc == libc::ERANGE {
            buf_len = buf_len.checked_mul(2).filter(|&n| n <= 1 << 20)?;
            continue;
        }
        return None;
    }
}

fn cstr_to_string(ptr: *const libc::c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::to_string)
}
