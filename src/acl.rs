use std::ffi::CString;
use std::path::Path;

use serde::Serialize;

use crate::groups::lookup_group_name;
use crate::model::Subject;
use crate::resolve::{op_name, subject_acl_spec, subject_label};

const POSIX_ACL_ACCESS_XATTR: &[u8] = b"system.posix_acl_access\0";
const POSIX_ACL_DEFAULT_XATTR: &[u8] = b"system.posix_acl_default\0";
const POSIX_ACL_XATTR_VERSION: u32 = 2;

const ACL_USER_OBJ: u16 = 0x0001;
const ACL_USER: u16 = 0x0002;
const ACL_GROUP_OBJ: u16 = 0x0004;
const ACL_GROUP: u16 = 0x0008;
const ACL_MASK: u16 = 0x0010;
const ACL_OTHER: u16 = 0x0020;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Acl {
    pub entries: Vec<AclEntry>,
    pub has_mask: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AclEntry {
    pub tag: AclTag,
    pub id: Option<u32>,
    pub perms: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AclTag {
    UserObj,
    User,
    GroupObj,
    Group,
    Mask,
    Other,
}

pub struct AclVerdict {
    pub allowed: bool,
    pub detail: String,
    pub masked_by_acl: bool,
    pub effective_mask: Option<u8>,
}

/// Read the extended POSIX access ACL from `path` via `system.posix_acl_access`.
/// Returns `Ok(None)` when the file has only standard POSIX mode bits.
pub fn read_acl(path: &Path) -> std::io::Result<Option<Acl>> {
    read_acl_xattr(path, POSIX_ACL_ACCESS_XATTR, false, false)
}

/// Like [`read_acl`], but does not follow a trailing symlink (`lgetxattr`).
pub fn read_acl_nofollow(path: &Path) -> std::io::Result<Option<Acl>> {
    read_acl_xattr(path, POSIX_ACL_ACCESS_XATTR, false, true)
}

/// Read a directory's default ACL (`system.posix_acl_default`), which controls
/// the ACL inherited by newly created entries. Minimal 3-entry default ACLs are
/// meaningful here, so they are retained.
pub fn read_default_acl(path: &Path) -> std::io::Result<Option<Acl>> {
    read_acl_xattr(path, POSIX_ACL_DEFAULT_XATTR, true, false)
}

fn read_acl_xattr(
    path: &Path,
    attr_name: &[u8],
    keep_minimal: bool,
    no_follow: bool,
) -> std::io::Result<Option<Acl>> {
    let cpath = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
    })?;
    let attr = attr_name.as_ptr().cast::<libc::c_char>();
    let getxattr = if no_follow {
        libc::lgetxattr
    } else {
        libc::getxattr
    };

    loop {
        let len = unsafe { getxattr(cpath.as_ptr(), attr, std::ptr::null_mut(), 0) };
        if len < 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(e) if e == libc::ENODATA || e == libc::ENOTSUP || e == libc::EOPNOTSUPP => {
                    Ok(None)
                }
                _ => Err(err),
            };
        }
        if len == 0 {
            return Ok(None);
        }

        let mut buf = vec![0u8; len as usize];
        let got = unsafe {
            getxattr(
                cpath.as_ptr(),
                attr,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if got < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ERANGE) => continue,
                Some(e) if e == libc::ENODATA || e == libc::ENOTSUP || e == libc::EOPNOTSUPP => {
                    return Ok(None);
                }
                _ => return Err(err),
            }
        }
        buf.truncate(got as usize);
        return parse_posix_acl_xattr_with(&buf, keep_minimal);
    }
}

/// Parse a Linux POSIX ACL xattr payload.
fn parse_posix_acl_xattr_with(buf: &[u8], keep_minimal: bool) -> std::io::Result<Option<Acl>> {
    if buf.len() < 4 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "truncated posix_acl_access header",
        ));
    }
    let version = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if version != POSIX_ACL_XATTR_VERSION {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsupported posix_acl_access version {version}"),
        ));
    }

    let (chunks, remainder) = buf[4..].as_chunks::<8>();
    if !remainder.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid posix_acl_access entry alignment",
        ));
    }

    let mut entries = Vec::with_capacity(chunks.len());
    let mut has_mask = false;
    let mut has_named = false;

    for chunk in chunks {
        let raw_tag = u16::from_le_bytes([chunk[0], chunk[1]]);
        let raw_perm = u16::from_le_bytes([chunk[2], chunk[3]]);
        let raw_id = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);

        let tag = match raw_tag {
            ACL_USER_OBJ => AclTag::UserObj,
            ACL_USER => {
                has_named = true;
                AclTag::User
            }
            ACL_GROUP_OBJ => AclTag::GroupObj,
            ACL_GROUP => {
                has_named = true;
                AclTag::Group
            }
            ACL_MASK => {
                has_mask = true;
                AclTag::Mask
            }
            ACL_OTHER => AclTag::Other,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unknown ACL tag {raw_tag:#x}"),
                ));
            }
        };

        let id = match tag {
            AclTag::User | AclTag::Group => Some(raw_id),
            _ => None,
        };
        entries.push(AclEntry {
            tag,
            id,
            perms: (raw_perm & 0o7) as u8,
        });
    }

    if entries.is_empty() {
        return Ok(None);
    }

    // Standard 3-entry access ACLs (user_obj, group_obj, other) have no extended
    // semantics. A minimal default ACL, however, is still inherited by new
    // entries, so callers may ask to retain it.
    if !has_mask && !has_named && !keep_minimal {
        return Ok(None);
    }

    Ok(Some(Acl { entries, has_mask }))
}

/// Evaluate POSIX.1e ACL precedence for `subject`.
/// Returns `Some(verdict)` when a named-user entry or any group entry (subject to mask)
/// decides access; returns `None` when root, file owner, or `other` should fall back to POSIX.
pub fn decide(
    acl: &Acl,
    subject: &Subject,
    file_uid: u32,
    file_gid: u32,
    need: i32,
) -> Option<AclVerdict> {
    // Linux fs/posix_acl.c (`posix_acl_permission`) checks `ACL_USER_OBJ` before
    // `ACL_USER` and does not apply `ACL_MASK` to `ACL_USER_OBJ`. Even if a named
    // `ACL_USER` entry exists for the owner's uid, `ACL_USER_OBJ` (owner mode bits)
    // still governs owner access unmasked.
    if subject.uid == 0 || subject.uid == file_uid {
        return None;
    }

    let mask = acl
        .entries
        .iter()
        .find(|e| e.tag == AclTag::Mask)
        .map(|e| e.perms);
    let apply_mask = |perms: u8| match mask {
        Some(m) => perms & m,
        None => perms,
    };
    let need_u8 = (need as u8) & 0o7;
    let want = op_name(need);

    // 1. Named user entry (takes precedence over all group entries).
    if let Some(entry) = acl
        .entries
        .iter()
        .find(|e| e.tag == AclTag::User && e.id == Some(subject.uid))
    {
        let eff = apply_mask(entry.perms);
        let allowed = (eff & need_u8) == need_u8;
        let masked_by_acl = !allowed && (entry.perms & need_u8) == need_u8;
        let label = format!("ACL user:{}", subject_acl_spec(subject));
        let detail =
            format_verdict_detail(&label, entry.perms, mask, allowed, masked_by_acl, want, subject);
        return Some(AclVerdict {
            allowed,
            detail,
            masked_by_acl,
            effective_mask: mask,
        });
    }

    // 2. Group entries: owning group (ACL_GROUP_OBJ) and matching named groups (ACL_GROUP).
    // Sort deterministically by (tag, id) so tie-breaking on multiple matching groups is stable.
    let mut matching_groups: Vec<&AclEntry> = acl
        .entries
        .iter()
        .filter(|e| match e.tag {
            AclTag::GroupObj => subject.groups.contains(&file_gid),
            AclTag::Group => e.id.is_some_and(|gid| subject.groups.contains(&gid)),
            _ => false,
        })
        .collect();
    matching_groups.sort_by_key(|e| (e.tag, e.id));

    if !matching_groups.is_empty() {
        if let Some(entry) = matching_groups
            .iter()
            .copied()
            .find(|e| (apply_mask(e.perms) & need_u8) == need_u8)
        {
            let label = group_entry_label(entry, file_gid);
            let detail =
                format_verdict_detail(&label, entry.perms, mask, true, false, want, subject);
            return Some(AclVerdict {
                allowed: true,
                detail,
                masked_by_acl: false,
                effective_mask: mask,
            });
        }

        if let Some(entry) = matching_groups
            .iter()
            .copied()
            .find(|e| (e.perms & need_u8) == need_u8)
        {
            let label = group_entry_label(entry, file_gid);
            let detail =
                format_verdict_detail(&label, entry.perms, mask, false, true, want, subject);
            return Some(AclVerdict {
                allowed: false,
                detail,
                masked_by_acl: true,
                effective_mask: mask,
            });
        }

        let entry = matching_groups[0];
        let label = group_entry_label(entry, file_gid);
        let detail =
            format_verdict_detail(&label, entry.perms, mask, false, false, want, subject);
        return Some(AclVerdict {
            allowed: false,
            detail,
            masked_by_acl: false,
            effective_mask: mask,
        });
    }

    // 3. Fall back to ACL_OTHER / POSIX other class.
    None
}

fn format_verdict_detail(
    entry_label: &str,
    raw_perms: u8,
    mask: Option<u8>,
    allowed: bool,
    masked_by_acl: bool,
    want: &str,
    subject: &Subject,
) -> String {
    if masked_by_acl && let Some(m) = mask {
        let effective_perms = raw_perms & m;
        return format!(
            "{entry_label} ({}) masked to ({}) by ACL mask ({}) — denies {want} for {}",
            format_perms(raw_perms, true),
            format_perms(effective_perms, true),
            format_perms(m, true),
            subject_label(subject),
        );
    }

    let verb = if allowed { "allows" } else { "denies" };
    match mask {
        Some(m) => format!(
            "{entry_label} ({}, mask {}) {verb} {want} for {}",
            format_perms(raw_perms, true),
            format_perms(m, true),
            subject_label(subject),
        ),
        None => format!(
            "{entry_label} ({}) {verb} {want} for {}",
            format_perms(raw_perms, true),
            subject_label(subject),
        ),
    }
}

fn group_entry_label(entry: &AclEntry, file_gid: u32) -> String {
    match entry.tag {
        AclTag::GroupObj => match lookup_group_name(file_gid) {
            Some(name) => format!("ACL group_obj:{name}({file_gid})"),
            None => format!("ACL group_obj:{file_gid}"),
        },
        AclTag::Group => {
            let gid = entry.id.unwrap_or(file_gid);
            match lookup_group_name(gid) {
                Some(name) => format!("ACL group:{name}({gid})"),
                None => format!("ACL group:{gid}"),
            }
        }
        _ => "ACL group".into(),
    }
}

pub fn format_perms(perms: u8, include_dashes: bool) -> String {
    let mut s = String::with_capacity(3);
    for (bit, ch) in [(4, 'r'), (2, 'w'), (1, 'x')] {
        if perms & bit != 0 {
            s.push(ch);
        } else if include_dashes {
            s.push('-');
        }
    }
    if s.is_empty() {
        s.push('-');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject(uid: u32, groups: Vec<u32>) -> Subject {
        Subject {
            uid,
            name: Some(format!("user{uid}")),
            primary_gid: groups[0],
            groups,
            is_current_user: false,
        }
    }

    #[test]
    fn parse_xattr_decodes_entries_and_mask() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&POSIX_ACL_XATTR_VERSION.to_le_bytes());
        let push_entry = |b: &mut Vec<u8>, tag: u16, perm: u16, id: u32| {
            b.extend_from_slice(&tag.to_le_bytes());
            b.extend_from_slice(&perm.to_le_bytes());
            b.extend_from_slice(&id.to_le_bytes());
        };
        push_entry(&mut buf, ACL_USER_OBJ, 7, u32::MAX);
        push_entry(&mut buf, ACL_USER, 6, 1000);
        push_entry(&mut buf, ACL_GROUP_OBJ, 4, u32::MAX);
        push_entry(&mut buf, ACL_MASK, 4, u32::MAX);
        push_entry(&mut buf, ACL_OTHER, 0, u32::MAX);

        let acl = parse_posix_acl_xattr_with(&buf, false)
            .expect("valid xattr")
            .expect("extended acl");
        assert!(acl.has_mask);
        assert_eq!(acl.entries.len(), 5);
        assert_eq!(acl.entries[1].tag, AclTag::User);
        assert_eq!(acl.entries[1].id, Some(1000));
        assert_eq!(acl.entries[1].perms, 6);
    }

    #[test]
    fn decide_enforces_precedence_and_mask() {
        let acl = Acl {
            has_mask: true,
            entries: vec![
                AclEntry {
                    tag: AclTag::UserObj,
                    id: None,
                    perms: 7,
                },
                AclEntry {
                    tag: AclTag::User,
                    id: Some(1000),
                    perms: 6, // rw-
                },
                AclEntry {
                    tag: AclTag::GroupObj,
                    id: None,
                    perms: 7,
                },
                AclEntry {
                    tag: AclTag::Group,
                    id: Some(2000),
                    perms: 7,
                },
                AclEntry {
                    tag: AclTag::Mask,
                    id: None,
                    perms: 4, // r--
                },
                AclEntry {
                    tag: AclTag::Other,
                    id: None,
                    perms: 7,
                },
            ],
        };

        // Named user 1000 has rw- but mask r-- masks out write; must NOT fall through to group/other.
        let s = subject(1000, vec![1000, 2000]);
        let v = decide(&acl, &s, 999, 2000, libc::W_OK).expect("named user matches");
        assert!(!v.allowed);
        assert!(v.masked_by_acl);

        // Named user 1000 read is allowed by both entry and mask.
        let v_read = decide(&acl, &s, 999, 2000, libc::R_OK).expect("named user matches");
        assert!(v_read.allowed);
        assert!(!v_read.masked_by_acl);

        // Other user 3000 falls through to POSIX other.
        let other = subject(3000, vec![3000]);
        assert!(decide(&acl, &other, 999, 2000, libc::R_OK).is_none());
    }

    #[test]
    fn decide_sorts_matching_groups_deterministically() {
        let mk_acl = |entries: Vec<AclEntry>| Acl {
            has_mask: true,
            entries,
        };
        let g1 = AclEntry {
            tag: AclTag::Group,
            id: Some(2000),
            perms: 4,
        };
        let g2 = AclEntry {
            tag: AclTag::Group,
            id: Some(3000),
            perms: 4,
        };
        let mask = AclEntry {
            tag: AclTag::Mask,
            id: None,
            perms: 4,
        };
        let s = subject(1000, vec![1000, 2000, 3000]);

        let v1 = decide(&mk_acl(vec![g2.clone(), g1.clone(), mask.clone()]), &s, 999, 999, libc::W_OK)
            .expect("group match");
        let v2 = decide(&mk_acl(vec![g1, g2, mask]), &s, 999, 999, libc::W_OK)
            .expect("group match");
        assert_eq!(v1.detail, v2.detail);
    }
}
