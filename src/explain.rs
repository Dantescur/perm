use crate::acl::{AclEntry, AclTag, format_perms};
use crate::groups::{lookup_group_name, lookup_user_name};
use crate::model::{Decision, DenyReason, Report};
use crate::resolve::subject_label;

pub fn render(r: &Report) {
    println!("Path:      {}", r.path.display());
    println!("Operation: {:?}", r.operation);
    println!("Subject:   {}", subject_label(&r.subject));
    println!();

    for step in &r.path_walk {
        println!(
            "  {} {}  {}",
            if step.have_execute { "x" } else { "-" },
            step.path.display(),
            step.detail,
        );
    }

    if let Some(t) = &r.target {
        println!();
        println!(
            "  target: mode {:04o} uid {} gid {}{}{}{}",
            t.mode & 0o7777,
            t.owner_uid,
            t.group_gid,
            if t.is_dir { " dir" } else { "" },
            if t.is_symlink { " symlink" } else { "" },
            if t.sticky { " sticky" } else { "" },
        );
        println!(
            "          owner={:03o} group={:03o} other={:03o}",
            t.posix.owner, t.posix.group, t.posix.other,
        );
        if let Some(acl) = &t.acl {
            println!(
                "          acl ({} entries, mask={}):",
                acl.entries.len(),
                if acl.has_mask { "yes" } else { "no" },
            );
            for entry in &acl.entries {
                println!("            {}", format_acl_entry(entry));
            }
        }
        if let Some(acl) = &t.default_acl {
            println!(
                "          default acl ({} entries, mask={}):",
                acl.entries.len(),
                if acl.has_mask { "yes" } else { "no" },
            );
            for entry in &acl.entries {
                println!("            {}", format_acl_entry(entry));
            }
        }
    }

    println!();
    match &r.decision {
        Decision::Allowed { rule } => println!("  ALLOWED — {rule}"),
        Decision::Denied { reason, rule } => {
            let tag = match reason {
                DenyReason::Traversal => "DENIED (traversal)",
                DenyReason::Permission => "DENIED (permission)",
                DenyReason::StickyBit => "DENIED (sticky bit)",
                DenyReason::Mount => "DENIED (mount)",
                DenyReason::NotFound => "DENIED (not found)",
            };
            println!("  {tag} — {rule}");
        }
    }

    if let Some(layer) = &r.policy_layer {
        println!("  policy layer: {layer}");
    }

    if let Some(c) = &r.cross_check {
        println!("  cross-check: {}", c.detail);
    }

    if let Some(f) = &r.fix {
        println!();
        match &f.command {
            Some(cmd) => println!("  fix: {cmd}"),
            None if f.suppressed => {
                println!(
                    "  fix: (suppressed under --fix-suggestions=safe; pass --fix-suggestions=dangerous to show)"
                );
            }
            None => {}
        }
        for caveat in &f.caveats {
            println!("       note: {caveat}");
        }
    }

    for note in &r.notes {
        println!("  note: {note}");
    }
}

fn format_acl_entry(entry: &AclEntry) -> String {
    let perms = format_perms(entry.perms, true);
    match entry.tag {
        AclTag::UserObj => format!("user::{perms}"),
        AclTag::User => {
            let uid = entry.id.unwrap_or(0);
            match lookup_user_name(uid) {
                Some(name) => format!("user:{name}({uid}):{perms}"),
                None => format!("user:{uid}:{perms}"),
            }
        }
        AclTag::GroupObj => format!("group::{perms}"),
        AclTag::Group => {
            let gid = entry.id.unwrap_or(0);
            match lookup_group_name(gid) {
                Some(name) => format!("group:{name}({gid}):{perms}"),
                None => format!("group:{gid}:{perms}"),
            }
        }
        AclTag::Mask => format!("mask::{perms}"),
        AclTag::Other => format!("other::{perms}"),
    }
}
