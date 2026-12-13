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
            "  target: mode {:04o} uid {} gid {}{}{}",
            t.mode & 0o7777,
            t.owner_uid,
            t.group_gid,
            if t.is_dir { " dir" } else { "" },
            if t.sticky { " sticky" } else { "" },
        );
        println!(
            "          owner={:03o} group={:03o} other={:03o}",
            t.posix.owner, t.posix.group, t.posix.other,
        );
    }

    println!();
    match &r.decision {
        Decision::Allowed { rule } => println!("  ALLOWED — {rule}"),
        Decision::Denied { reason, rule } => {
            let tag = match reason {
                DenyReason::Traversal => "DENIED (traversal)",
                DenyReason::Permission => "DENIED (permission)",
                DenyReason::NotFound => "DENIED (not found)",
            };
            println!("  {tag} — {rule}");
        }
    }

    if let Some(c) = &r.cross_check {
        println!("  cross-check: {}", c.detail);
    }

    if let Some(f) = &r.fix {
        println!();
        println!("  fix: {}", f.command);
        for caveat in &f.caveats {
            println!("       note: {caveat}");
        }
    }

    for note in &r.notes {
        println!("  note: {note}");
    }
}
