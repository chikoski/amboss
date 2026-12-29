use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskRequest {
    pub task: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejected: Option<bool>,
}

impl TaskResponse {
    #[must_use]
    pub fn rejected(message: impl Into<String>) -> Self {
        Self {
            exit_code: -1,
            stdout: String::new(),
            stderr: message.into(),
            duration_ms: 0,
            truncated: false,
            rejected: Some(true),
        }
    }

    #[must_use]
    pub fn validation_error(message: impl Into<String>) -> Self {
        Self {
            exit_code: 1,
            stdout: String::new(),
            stderr: message.into(),
            duration_ms: 0,
            truncated: false,
            rejected: None,
        }
    }
}

#[async_trait]
pub trait TaskRunner: Send + Sync {
    async fn run_task(&self, request: TaskRequest) -> TaskResponse;
}
