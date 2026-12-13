// Step 2: link libacl (acl_get_file + acl_get_entry) and populate
// TargetDetail::acl. For v1 this module exists only so resolve.rs
// has a stable call site.
#![allow(dead_code)]

pub struct AclEntry {
    pub tag: AclTag,
    pub id: Option<u32>,
    pub perms: u8,
}

pub enum AclTag {
    UserObj,
    User(u32),
    GroupObj,
    Group(u32),
    Mask,
    Other,
}

pub fn read_acl(_path: &std::path::Path) -> std::io::Result<Option<Vec<AclEntry>>> {
    // Step 2.
    Ok(None)
}
