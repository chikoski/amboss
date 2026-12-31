use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    User,
    Model,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub args: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thought_signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ContentPart {
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "is_false")]
        thought: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    FunctionCall(ToolCall),
    FunctionResponse {
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        name: String,
        response: Value,
    },
}

const fn is_false(value: &bool) -> bool {
    !*value
}

impl ContentPart {
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text {
            text: text.into(),
            thought: false,
            thought_signature: None,
        }
    }

    #[must_use]
    pub fn function_response(id: Option<String>, name: impl Into<String>, response: Value) -> Self {
        Self::FunctionResponse {
            id,
            name: name.into(),
            response: ensure_json_object(response),
        }
    }
}

/// Gemini functionResponse.response must be a JSON object.
#[must_use]
pub fn ensure_json_object(value: Value) -> Value {
    match value {
        Value::Object(_) => value,
        other => {
            let mut map = Map::new();
            map.insert("value".to_owned(), other);
            Value::Object(map)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub parts: Vec<ContentPart>,
}

impl Message {
    #[must_use]
    pub fn user_text(text: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            parts: vec![ContentPart::text(text)],
        }
    }

    #[must_use]
    pub fn model_parts(parts: Vec<ContentPart>) -> Self {
        Self {
            role: Role::Model,
            parts,
        }
    }

    #[must_use]
    pub fn function_responses(parts: Vec<ContentPart>) -> Self {
        Self {
            role: Role::User,
            parts,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDeclaration {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub system_prompt: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolDeclaration>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LlmResponse {
    pub text: String,
    pub parts: Vec<ContentPart>,
    pub tool_calls: Vec<ToolCall>,
}

#[derive(Debug, Error)]
pub enum LlmError {
    #[error(
        "GEMINI_API_KEY is not set or empty, and no key is stored in the OS keychain \
         (run `amboss auth login` or set GEMINI_API_KEY)"
    )]
    MissingApiKey,

    #[error("{0}")]
    Auth(#[from] crate::auth::AuthError),

    #[error("LLM request failed with HTTP {status}: {message}")]
    ClientError { status: u16, message: String },

    #[error("LLM rate limited (HTTP {status}) after retries: {message}")]
    RateLimited { status: u16, message: String },

    #[error("LLM server error (HTTP {status}) after retries: {message}")]
    ServerError { status: u16, message: String },

    #[error("LLM API error{}: {message}", code.map(|c| format!(" ({c})")).unwrap_or_default())]
    ApiError { code: Option<i64>, message: String },

    #[error("LLM transport error: {0}")]
    Transport(String),

    #[error("LLM stream decode error: {0}")]
    Decode(String),
}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    async fn generate(
        &self,
        request: &LlmRequest,
        on_text_delta: &mut (dyn FnMut(&str) + Send),
    ) -> Result<LlmResponse, LlmError>;
}
