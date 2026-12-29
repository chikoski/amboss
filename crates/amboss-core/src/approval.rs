#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    AllowOnce,
    AllowSession,
    Deny,
}

#[derive(Debug, Clone, Copy)]
pub struct ApprovalRequest<'a> {
    pub task: &'a str,
    pub command: &'a [String],
    pub args: &'a [String],
}

pub trait ApprovalHandler: Send + Sync {
    fn request_approval(&self, req: &ApprovalRequest<'_>) -> ApprovalDecision;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllApproval;

impl ApprovalHandler for DenyAllApproval {
    fn request_approval(&self, _req: &ApprovalRequest<'_>) -> ApprovalDecision {
        ApprovalDecision::Deny
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllApproval;

impl ApprovalHandler for AllowAllApproval {
    fn request_approval(&self, _req: &ApprovalRequest<'_>) -> ApprovalDecision {
        ApprovalDecision::AllowOnce
    }
}
