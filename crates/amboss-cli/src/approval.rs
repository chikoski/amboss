use std::io::{self, BufRead, Write};

use amboss_core::{ApprovalDecision, ApprovalHandler, ApprovalRequest};

/// Interactive REPL approval handler prompting the user on stdout and reading from stdin.
pub struct InteractiveApproval;

impl ApprovalHandler for InteractiveApproval {
    fn request_approval(&self, req: &ApprovalRequest<'_>) -> ApprovalDecision {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut reader = stdin.lock();
        let mut writer = stdout.lock();
        prompt_approval_with_io(req, &mut reader, &mut writer)
    }
}

pub fn prompt_approval_with_io<R: BufRead, W: Write>(
    req: &ApprovalRequest<'_>,
    reader: &mut R,
    writer: &mut W,
) -> ApprovalDecision {
    let _ = writeln!(writer, "\nApproval required for task `{}`:", req.task);
    let _ = writeln!(writer, "  command: {:?}", req.command);
    if !req.args.is_empty() {
        let _ = writeln!(writer, "  extra args: {:?}", req.args);
    }

    let mut line = String::new();
    loop {
        let _ = write!(writer, "Allow? [y]es / [n]o / [a]lways: ");
        let _ = writer.flush();

        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return ApprovalDecision::Deny,
            Ok(_) => match parse_approval_input(&line) {
                Some(decision) => return decision,
                None => {
                    let _ = writeln!(writer, "Please answer y, n, or a.");
                }
            },
        }
    }
}

#[must_use]
pub fn parse_approval_input(input: &str) -> Option<ApprovalDecision> {
    match input.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Some(ApprovalDecision::AllowOnce),
        "n" | "no" | "" => Some(ApprovalDecision::Deny),
        "a" | "always" => Some(ApprovalDecision::AllowSession),
        _ => None,
    }
}
