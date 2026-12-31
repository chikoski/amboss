use std::env::VarError;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use amboss_core::LlmConfig;
use async_trait::async_trait;
use futures_util::StreamExt;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::{AuthError, OsKeychainStore, SecretStore, resolve_api_key_with};
use crate::llm::{
    ContentPart, LlmError, LlmProvider, LlmRequest, LlmResponse, Message, Role, ToolCall,
    ToolDeclaration, ensure_json_object,
};

pub const GEMINI_API_KEY_ENV: &str = "GEMINI_API_KEY";
pub const GEMINI_API_KEY_HEADER: &str = "x-goog-api-key";
pub const DEFAULT_GEMINI_BASE_URL: &str = "https://generativelanguage.googleapis.com/v1beta";
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);
const MAX_ERROR_BODY_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_retries: usize,
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub enable_jitter: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(30),
            enable_jitter: true,
        }
    }
}

#[derive(Clone)]
pub struct GeminiClient {
    http: reqwest::Client,
    api_key: String,
    model: String,
    base_url: String,
    retry_policy: RetryPolicy,
}

impl fmt::Debug for GeminiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeminiClient")
            .field("api_key", &"[REDACTED]")
            .field("model", &self.model)
            .field("base_url", &self.base_url)
            .field("retry_policy", &self.retry_policy)
            .finish()
    }
}

impl GeminiClient {
    pub fn from_config(config: &LlmConfig) -> Result<Self, LlmError> {
        let store = OsKeychainStore::default();
        Self::from_config_with_store(config, &store)
    }

    pub fn from_config_with_store(
        config: &LlmConfig,
        store: &dyn SecretStore,
    ) -> Result<Self, LlmError> {
        Self::from_config_with(config, |k| std::env::var(k), store)
    }

    pub fn from_config_with<F>(
        config: &LlmConfig,
        env_lookup: F,
        store: &dyn SecretStore,
    ) -> Result<Self, LlmError>
    where
        F: Fn(&str) -> Result<String, VarError>,
    {
        let resolved = resolve_api_key_with(env_lookup, store).map_err(|err| match err {
            AuthError::MissingApiKey => LlmError::MissingApiKey,
            other => LlmError::Auth(other),
        })?;
        Self::new(resolved.api_key, config.model.clone())
    }

    pub fn new(api_key: impl Into<String>, model: impl Into<String>) -> Result<Self, LlmError> {
        let api_key = api_key.into();
        if api_key.trim().is_empty() {
            return Err(LlmError::MissingApiKey);
        }

        let http = reqwest::Client::builder()
            .build()
            .map_err(|err| LlmError::Transport(err.to_string()))?;

        Ok(Self {
            http,
            api_key,
            model: model.into(),
            base_url: DEFAULT_GEMINI_BASE_URL.to_owned(),
            retry_policy: RetryPolicy::default(),
        })
    }

    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    #[must_use]
    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    fn endpoint_url(&self) -> String {
        format!(
            "{}/models/{}:streamGenerateContent?alt=sse",
            self.base_url.trim_end_matches('/'),
            self.model
        )
    }

    fn build_headers(&self) -> Result<HeaderMap, LlmError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let key_value =
            HeaderValue::from_str(&self.api_key).map_err(|_| LlmError::ClientError {
                status: 0,
                message: "Gemini API key contains invalid HTTP header characters".to_owned(),
            })?;
        headers.insert(GEMINI_API_KEY_HEADER, key_value);
        Ok(headers)
    }

    fn backoff_delay(&self, attempt: usize, retry_after: Option<Duration>) -> Duration {
        if let Some(delay) = retry_after {
            return delay.min(MAX_RETRY_AFTER);
        }
        let exp = 2u32.saturating_pow(attempt.min(31) as u32);
        let base = self
            .retry_policy
            .base_delay
            .saturating_mul(exp)
            .min(self.retry_policy.max_delay);
        if !self.retry_policy.enable_jitter || base.is_zero() {
            return base;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos() as u64;
        // Mix in attempt index so consecutive calls jitter differently.
        let seed = nanos
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(attempt as u64);
        let quarter = (base.as_millis() as u64) / 4;
        let jitter_ms = if quarter > 0 { seed % (quarter + 1) } else { 0 };
        base.saturating_add(Duration::from_millis(jitter_ms))
            .min(self.retry_policy.max_delay)
    }
}

#[async_trait]
impl LlmProvider for GeminiClient {
    async fn generate(
        &self,
        request: &LlmRequest,
        on_text_delta: &mut (dyn FnMut(&str) + Send),
    ) -> Result<LlmResponse, LlmError> {
        if self.api_key.trim().is_empty() {
            return Err(LlmError::MissingApiKey);
        }

        let url = self.endpoint_url();
        let headers = self.build_headers()?;
        let body = build_gemini_request(request);

        let mut attempt = 0usize;
        loop {
            let send_result = self
                .http
                .post(&url)
                .headers(headers.clone())
                .json(&body)
                .send()
                .await;

            let response = match send_result {
                Ok(resp) => resp,
                Err(err) => {
                    if attempt < self.retry_policy.max_retries {
                        let delay = self.backoff_delay(attempt, None);
                        tokio::time::sleep(delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(LlmError::Transport(sanitize_error_text(
                        &err.to_string(),
                        &self.api_key,
                    )));
                }
            };

            let status = response.status().as_u16();
            if response.status().is_success() {
                return consume_sse_stream(response, on_text_delta).await;
            }

            let retry_after = parse_retry_after_header(response.headers());
            let err_body = response.text().await.unwrap_or_default();
            let message = truncate_utf8(
                &sanitize_error_text(&err_body, &self.api_key),
                MAX_ERROR_BODY_BYTES,
            );

            match status {
                400 | 401 | 403 => {
                    return Err(LlmError::ClientError { status, message });
                }
                429 => {
                    if attempt < self.retry_policy.max_retries {
                        let delay = self.backoff_delay(attempt, retry_after);
                        tokio::time::sleep(delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(LlmError::RateLimited { status, message });
                }
                500..=599 => {
                    if attempt < self.retry_policy.max_retries {
                        let delay = self.backoff_delay(attempt, retry_after);
                        tokio::time::sleep(delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(LlmError::ServerError { status, message });
                }
                _ => {
                    return Err(LlmError::ClientError { status, message });
                }
            }
        }
    }
}

async fn consume_sse_stream(
    response: reqwest::Response,
    on_text_delta: &mut (dyn FnMut(&str) + Send),
) -> Result<LlmResponse, LlmError> {
    let mut stream = response.bytes_stream();
    let mut decoder = SseDecoder::new();
    let mut result = LlmResponse::default();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|err| LlmError::Transport(err.to_string()))?;
        for payload in decoder.push(&chunk) {
            apply_sse_payload(&payload, &mut result, on_text_delta)?;
        }
    }

    for payload in decoder.finish() {
        apply_sse_payload(&payload, &mut result, on_text_delta)?;
    }

    Ok(result)
}

fn apply_sse_payload(
    payload: &str,
    result: &mut LlmResponse,
    on_text_delta: &mut (dyn FnMut(&str) + Send),
) -> Result<(), LlmError> {
    let chunk: GeminiStreamChunk = serde_json::from_str(payload)
        .map_err(|err| LlmError::Decode(format!("invalid SSE JSON chunk: {err}")))?;

    if let Some(error) = chunk.error {
        return Err(LlmError::ApiError {
            code: error.code,
            message: error.message,
        });
    }

    if chunk.candidates.is_empty() {
        if let Some(reason) = chunk.prompt_feedback.and_then(|fb| fb.block_reason) {
            return Err(LlmError::ApiError {
                code: None,
                message: format!("prompt blocked: {reason}"),
            });
        }
        return Ok(());
    }

    let Some(content) = chunk.candidates.into_iter().next().and_then(|c| c.content) else {
        return Ok(());
    };

    for part in content.parts {
        if let Some(fc) = part.function_call {
            let call = ToolCall {
                id: fc.id,
                name: fc.name,
                args: fc.args.unwrap_or_else(|| json!({})),
                thought_signature: part.thought_signature,
            };
            result.tool_calls.push(call.clone());
            result.parts.push(ContentPart::FunctionCall(call));
            continue;
        }

        if let Some(text) = part.text {
            let is_thought = part.thought.unwrap_or(false);
            let thought_signature = part.thought_signature;

            if !is_thought && !text.is_empty() {
                on_text_delta(&text);
                result.text.push_str(&text);
            }

            if !text.is_empty() || thought_signature.is_some() {
                let merged = if let Some(ContentPart::Text {
                    text: prev_text,
                    thought: prev_thought,
                    thought_signature: prev_sig,
                }) = result.parts.last_mut()
                {
                    if *prev_thought == is_thought
                        && *prev_sig == thought_signature
                        && thought_signature.is_none()
                    {
                        prev_text.push_str(&text);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };

                if !merged {
                    result.parts.push(ContentPart::Text {
                        text,
                        thought: is_thought,
                        thought_signature,
                    });
                }
            }
        }
    }

    Ok(())
}

/// Incremental SSE decoder operating on raw bytes so split UTF-8 sequences across chunks stay intact.
pub struct SseDecoder {
    buf: Vec<u8>,
    data_lines: Vec<String>,
}

impl Default for SseDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SseDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            data_lines: Vec::new(),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(chunk);
        let mut events = Vec::new();

        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
            // Pop trailing '\n'
            line_bytes.pop();
            // Pop optional '\r'
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            if let Some(event) = self.process_line(&line_bytes) {
                events.push(event);
            }
        }

        events
    }

    #[must_use]
    pub fn finish(mut self) -> Vec<String> {
        let mut events = Vec::new();
        if !self.buf.is_empty() {
            if self.buf.last() == Some(&b'\r') {
                self.buf.pop();
            }
            let remaining = std::mem::take(&mut self.buf);
            if let Some(event) = self.process_line(&remaining) {
                events.push(event);
            }
        }
        if let Some(event) = self.flush_event() {
            events.push(event);
        }
        events
    }

    fn process_line(&mut self, line_bytes: &[u8]) -> Option<String> {
        let line = String::from_utf8_lossy(line_bytes);
        if line.is_empty() {
            return self.flush_event();
        }
        if line.starts_with(':') {
            return None;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let value = rest.strip_prefix(' ').unwrap_or(rest);
            self.data_lines.push(value.to_owned());
        }
        None
    }

    fn flush_event(&mut self) -> Option<String> {
        if self.data_lines.is_empty() {
            return None;
        }
        let payload = self.data_lines.join("\n");
        self.data_lines.clear();
        let trimmed = payload.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            return None;
        }
        Some(payload)
    }
}

fn parse_retry_after_header(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<f64>()
        && secs.is_finite()
        && secs >= 0.0
    {
        return Some(Duration::from_secs_f64(secs));
    }
    None
}

fn sanitize_error_text(text: &str, api_key: &str) -> String {
    if api_key.is_empty() {
        return text.to_owned();
    }
    text.replace(api_key, "[REDACTED]")
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].to_owned();
    out.push_str("...");
    out
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiGenerateRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    system_instruction: Option<GeminiContentOut>,
    contents: Vec<GeminiContentOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<GeminiToolOut>>,
}

#[derive(Debug, Serialize)]
struct GeminiContentOut {
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<&'static str>,
    parts: Vec<GeminiPartOut>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiPartOut {
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    thought: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    thought_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    function_call: Option<GeminiFunctionCallOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    function_response: Option<GeminiFunctionResponseOut>,
}

#[derive(Debug, Serialize)]
struct GeminiFunctionCallOut {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    name: String,
    args: Value,
}

#[derive(Debug, Serialize)]
struct GeminiFunctionResponseOut {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    name: String,
    response: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiToolOut {
    function_declarations: Vec<ToolDeclaration>,
}

fn build_gemini_request(request: &LlmRequest) -> GeminiGenerateRequest {
    let system_instruction = if request.system_prompt.trim().is_empty() {
        None
    } else {
        Some(GeminiContentOut {
            role: None,
            parts: vec![GeminiPartOut {
                text: Some(request.system_prompt.clone()),
                thought: None,
                thought_signature: None,
                function_call: None,
                function_response: None,
            }],
        })
    };

    let contents = request.messages.iter().map(convert_message).collect();

    let tools = if request.tools.is_empty() {
        None
    } else {
        Some(vec![GeminiToolOut {
            function_declarations: request.tools.clone(),
        }])
    };

    GeminiGenerateRequest {
        system_instruction,
        contents,
        tools,
    }
}

fn convert_message(msg: &Message) -> GeminiContentOut {
    let role = match msg.role {
        Role::User => "user",
        Role::Model => "model",
    };

    let parts = msg
        .parts
        .iter()
        .map(|part| match part {
            ContentPart::Text {
                text,
                thought,
                thought_signature,
            } => GeminiPartOut {
                text: Some(text.clone()),
                thought: (*thought).then_some(true),
                thought_signature: thought_signature.clone(),
                function_call: None,
                function_response: None,
            },
            ContentPart::FunctionCall(call) => GeminiPartOut {
                text: None,
                thought: None,
                thought_signature: call.thought_signature.clone(),
                function_call: Some(GeminiFunctionCallOut {
                    id: call.id.clone(),
                    name: call.name.clone(),
                    args: ensure_json_object(call.args.clone()),
                }),
                function_response: None,
            },
            ContentPart::FunctionResponse { id, name, response } => GeminiPartOut {
                text: None,
                thought: None,
                thought_signature: None,
                function_call: None,
                function_response: Some(GeminiFunctionResponseOut {
                    id: id.clone(),
                    name: name.clone(),
                    response: ensure_json_object(response.clone()),
                }),
            },
        })
        .collect();

    GeminiContentOut {
        role: Some(role),
        parts,
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiStreamChunk {
    #[serde(default)]
    candidates: Vec<GeminiCandidate>,
    #[serde(default)]
    error: Option<GeminiApiErrorBody>,
    #[serde(default)]
    prompt_feedback: Option<GeminiPromptFeedback>,
}

#[derive(Debug, Deserialize)]
struct GeminiCandidate {
    #[serde(default)]
    content: Option<GeminiContentIn>,
}

#[derive(Debug, Deserialize)]
struct GeminiContentIn {
    #[serde(default)]
    parts: Vec<GeminiPartIn>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiPartIn {
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    thought: Option<bool>,
    #[serde(default)]
    thought_signature: Option<String>,
    #[serde(default)]
    function_call: Option<GeminiFunctionCallIn>,
}

#[derive(Debug, Deserialize)]
struct GeminiFunctionCallIn {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    args: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct GeminiApiErrorBody {
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiPromptFeedback {
    #[serde(default)]
    block_reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn sanitize_error_text_redacts_api_key_and_handles_empty_key() {
        assert_eq!(
            sanitize_error_text("failed with key=secret123 and secret123", "secret123"),
            "failed with key=[REDACTED] and [REDACTED]"
        );
        assert_eq!(sanitize_error_text("plain error", ""), "plain error");
    }

    #[test]
    fn sse_decoder_handles_crlf_comments_multiline_data_done_and_finish() {
        let raw = concat!(
            ": keepalive comment\r\n",
            "data: line1\r\n",
            "data:line2\n",
            "\r\n",
            "data: [DONE]\n\n",
            "data:   \n\n",
            "data: trailing_without_newline"
        );
        let mut dec = SseDecoder::new();
        let mut events = dec.push(raw.as_bytes());
        events.extend(dec.finish());
        assert_eq!(events, vec!["line1\nline2", "trailing_without_newline"]);
    }

    proptest! {
        #[test]
        fn prop_sanitize_error_text_removes_key(
            prefix in ".{0,32}",
            suffix in ".{0,32}",
            key in "sk-[A-Za-z0-9_\\-]{4,24}",
        ) {
            let text = format!("{prefix}{key}{suffix}");
            let sanitized = sanitize_error_text(&text, &key);
            prop_assert!(!sanitized.contains(&key));
        }

        #[test]
        fn prop_sse_decoder_chunk_split_invariance(
            lines in prop::collection::vec(
                prop_oneof![
                    Just(":comment".to_owned()),
                    "[a-zA-Z0-9あいう🚀 ]{0,20}".prop_map(|s| format!("data: {s}")),
                    Just(String::new()),
                ],
                1..24,
            ),
            use_crlf in any::<bool>(),
            split_sizes in prop::collection::vec(1usize..=17, 1..32),
        ) {
            let sep = if use_crlf { "\r\n" } else { "\n" };
            let stream = lines.join(sep) + sep;
            let raw = stream.as_bytes();

            let mut single = SseDecoder::new();
            let mut expected = single.push(raw);
            expected.extend(single.finish());

            let mut chunked = SseDecoder::new();
            let mut actual = Vec::new();
            let mut pos = 0usize;
            let mut idx = 0usize;
            while pos < raw.len() {
                let step = split_sizes[idx % split_sizes.len()];
                let end = (pos + step).min(raw.len());
                actual.extend(chunked.push(&raw[pos..end]));
                pos = end;
                idx += 1;
            }
            actual.extend(chunked.finish());

            prop_assert_eq!(actual, expected);
        }
    }
}
