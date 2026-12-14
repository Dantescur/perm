use std::path::PathBuf;

use serde::Serialize;

use crate::cli::Operation;

#[derive(Debug, Serialize)]
pub struct Report {
    pub subject: Subject,
    pub path: PathBuf,
    pub operation: Operation,
    pub decision: Decision,
    pub path_walk: Vec<PathStep>,
    pub target: Option<TargetDetail>,
    pub cross_check: Option<CrossCheck>,
    pub policy_layer: Option<String>,
    pub fix: Option<FixSuggestion>,
    pub notes: Vec<String>,
}

impl Report {
    pub fn not_found(
        subject: Subject,
        path: PathBuf,
        operation: Operation,
        err: &std::io::Error,
    ) -> Self {
        Self {
            subject,
            path,
            operation,
            decision: Decision::Denied {
                reason: DenyReason::NotFound,
                rule: format!("stat failed: {err}"),
            },
            path_walk: Vec::new(),
            target: None,
            cross_check: None,
            policy_layer: None,
            fix: None,
            notes: vec!["Path could not be stat'd.".into()],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Subject {
    pub uid: u32,
    pub name: Option<String>,
    pub primary_gid: u32,
    pub groups: Vec<u32>,
    pub is_current_user: bool,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Decision {
    Allowed { rule: String },
    Denied { reason: DenyReason, rule: String },
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allowed { .. })
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    /// A parent directory lacks `x` for the subject.
    Traversal,
    /// The target's permission bits / ACL deny the operation.
    Permission,
    /// Sticky directory forbids non-owner deletion.
    StickyBit,
    /// Mount options (`ro` / `noexec`) forbid the operation.
    Mount,
    /// Path does not exist or was not accessible for stat.
    NotFound,
}

#[derive(Debug, Serialize)]
pub struct PathStep {
    pub path: PathBuf,
    pub have_execute: bool,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct TargetDetail {
    pub mode: u32,
    pub owner_uid: u32,
    pub group_gid: u32,
    pub posix: PosixBits,
    pub is_dir: bool,
    pub is_symlink: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<PathBuf>,
    pub sticky: bool,
    pub setgid: bool,
    pub acl: Option<crate::acl::Acl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_acl: Option<crate::acl::Acl>,
}

#[derive(Debug, Serialize)]
pub struct PosixBits {
    pub owner: u8,
    pub group: u8,
    pub other: u8,
}

#[derive(Debug, Serialize)]
pub struct CrossCheck {
    pub faccessat_agrees: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno: Option<i32>,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct FixSuggestion {
    pub command: Option<String>,
    pub caveats: Vec<String>,
    pub suppressed: bool,
}
