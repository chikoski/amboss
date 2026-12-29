use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use amboss_cli::gemini::{GEMINI_API_KEY_HEADER, GeminiClient, RetryPolicy};
use amboss_cli::llm::{ContentPart, LlmError, LlmProvider, LlmRequest, Message};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct RecordedRequest {
    target: String,
    headers: HashMap<String, String>,
    body: String,
}

#[derive(Debug, Clone)]
struct MockResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    chunks: Vec<Vec<u8>>,
}

impl MockResponse {
    fn sse(events: Vec<String>) -> Self {
        let chunks = events
            .into_iter()
            .map(|e| format!("data: {e}\n\n").into_bytes())
            .collect();
        Self {
            status: 200,
            reason: "OK",
            headers: vec![("content-type".to_owned(), "text/event-stream".to_owned())],
            chunks,
        }
    }

    fn error(
        status: u16,
        reason: &'static str,
        body: &str,
        extra_headers: Vec<(&str, &str)>,
    ) -> Self {
        let mut headers = vec![("content-type".to_owned(), "application/json".to_owned())];
        for (k, v) in extra_headers {
            headers.push((k.to_owned(), v.to_owned()));
        }
        Self {
            status,
            reason,
            headers,
            chunks: vec![body.as_bytes().to_vec()],
        }
    }
}

async fn spawn_mock_server(
    responses: Vec<MockResponse>,
) -> (String, Arc<Mutex<Vec<RecordedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(responses)));

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let Some(resp) = queue.lock().unwrap().pop_front() else {
                break;
            };

            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = socket.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break None;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };

            let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut lines = header_text.split("\r\n");
            let request_line = lines.next().unwrap_or_default();
            let target = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let mut headers = HashMap::new();
            let mut content_length = 0usize;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().to_owned();
                    if key == "content-length" {
                        content_length = val.parse().unwrap_or(0);
                    }
                    headers.insert(key, val);
                }
            }

            let mut body_bytes = buf[header_end..].to_vec();
            while body_bytes.len() < content_length {
                let n = socket.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                body_bytes.extend_from_slice(&tmp[..n]);
            }

            recorded_clone.lock().unwrap().push(RecordedRequest {
                target,
                headers,
                body: String::from_utf8_lossy(&body_bytes[..content_length.min(body_bytes.len())])
                    .into_owned(),
            });

            let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
            let total_len: usize = resp.chunks.iter().map(Vec::len).sum();
            let use_chunked = resp.status == 200;
            if use_chunked {
                head.push_str("transfer-encoding: chunked\r\n");
            } else {
                head.push_str(&format!("content-length: {total_len}\r\n"));
            }
            for (k, v) in &resp.headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("connection: close\r\n\r\n");
            let _ = socket.write_all(head.as_bytes()).await;

            for chunk in &resp.chunks {
                if use_chunked {
                    let frame_head = format!("{:x}\r\n", chunk.len());
                    let _ = socket.write_all(frame_head.as_bytes()).await;
                    let _ = socket.write_all(chunk).await;
                    let _ = socket.write_all(b"\r\n").await;
                    let _ = socket.flush().await;
                } else {
                    let _ = socket.write_all(chunk).await;
                }
            }
            if use_chunked {
                let _ = socket.write_all(b"0\r\n\r\n").await;
            }
            let _ = socket.flush().await;
            let _ = socket.shutdown().await;
        }
    });

    (format!("http://{addr}/v1beta"), recorded)
}

fn fast_retry() -> RetryPolicy {
    RetryPolicy {
        max_retries: 3,
        base_delay: Duration::from_millis(5),
        max_delay: Duration::from_millis(50),
        enable_jitter: false,
    }
}

fn simple_request() -> LlmRequest {
    LlmRequest {
        system_prompt: "You are a test assistant.".to_owned(),
        messages: vec![Message::user_text("hello")],
        tools: Vec::new(),
    }
}

#[tokio::test]
async fn streams_text_deltas_with_split_utf8_and_sends_key_header_only() {
    let part1 =
        r#"data: {"candidates":[{"content":{"parts":[{"text":"こんに"}]}}]}"#.to_owned() + "\n\n";
    let part2 =
        r#"data: {"candidates":[{"content":{"parts":[{"text":"ちは世界"}]}}]}"#.to_owned() + "\n\n";
    let combined = format!("{part1}{part2}");
    let bytes = combined.as_bytes();
    // Intentionally split right in the middle of a multi-byte UTF-8 character.
    let split = combined.find("ん").expect("multibyte char") + 1;

    let (base_url, recorded) = spawn_mock_server(vec![MockResponse {
        status: 200,
        reason: "OK",
        headers: vec![("content-type".to_owned(), "text/event-stream".to_owned())],
        chunks: vec![bytes[..split].to_vec(), bytes[split..].to_vec()],
    }])
    .await;

    let secret_key = "test-secret-api-key-12345";
    let client = GeminiClient::new(secret_key, "gemini-2.5-pro")
        .unwrap()
        .with_base_url(base_url)
        .with_retry_policy(fast_retry());

    assert!(!format!("{client:?}").contains(secret_key));

    let mut deltas = Vec::new();
    let resp = client
        .generate(&simple_request(), &mut |d| deltas.push(d.to_owned()))
        .await
        .expect("should succeed");

    assert_eq!(resp.text, "こんにちは世界");
    assert_eq!(deltas, vec!["こんに", "ちは世界"]);

    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(
        reqs[0]
            .headers
            .get(GEMINI_API_KEY_HEADER)
            .map(String::as_str),
        Some(secret_key)
    );
    assert!(!reqs[0].target.contains(secret_key));
    assert!(!reqs[0].target.contains("key="));
    assert_eq!(
        reqs[0].target,
        "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
    );
}

#[tokio::test]
async fn parses_multiple_function_calls_and_roundtrips_thought_signature() {
    let event = json!({
        "candidates": [{
            "content": {
                "parts": [
                    { "text": "Checking files. " },
                    {
                        "functionCall": { "name": "run_js", "args": { "code": "return 1;" } },
                        "thoughtSignature": "sig-abc-123"
                    },
                    {
                        "functionCall": { "name": "run_task", "args": { "task": "git_status" } },
                        "thoughtSignature": "sig-def-456"
                    }
                ]
            }
        }]
    });

    let roundtrip_event = json!({
        "candidates": [{
            "content": {
                "parts": [{ "text": "All done." }]
            }
        }]
    });

    let (base_url, recorded) = spawn_mock_server(vec![
        MockResponse::sse(vec![event.to_string()]),
        MockResponse::sse(vec![roundtrip_event.to_string()]),
    ])
    .await;

    let client = GeminiClient::new("dummy-key", "gemini-2.5-pro")
        .unwrap()
        .with_base_url(base_url)
        .with_retry_policy(fast_retry());

    let mut deltas = String::new();
    let resp = client
        .generate(&simple_request(), &mut |d| deltas.push_str(d))
        .await
        .expect("first turn ok");

    assert_eq!(deltas, "Checking files. ");
    assert_eq!(resp.tool_calls.len(), 2);
    assert_eq!(resp.tool_calls[0].name, "run_js");
    assert_eq!(
        resp.tool_calls[0].thought_signature.as_deref(),
        Some("sig-abc-123")
    );
    assert_eq!(resp.tool_calls[1].name, "run_task");
    assert_eq!(
        resp.tool_calls[1].thought_signature.as_deref(),
        Some("sig-def-456")
    );

    // Send a second turn including the model parts and matching function responses.
    let second_req = LlmRequest {
        system_prompt: "You are a test assistant.".to_owned(),
        messages: vec![
            Message::user_text("hello"),
            Message::model_parts(resp.parts),
            Message::function_responses(vec![
                ContentPart::function_response(None, "run_js", json!({ "ok": true, "result": 1 })),
                ContentPart::function_response(None, "run_task", json!({ "exit_code": 0 })),
            ]),
        ],
        tools: Vec::new(),
    };
    let resp2 = client
        .generate(&second_req, &mut |_| {})
        .await
        .expect("second turn ok");
    assert_eq!(resp2.text, "All done.");

    let reqs = recorded.lock().unwrap();
    let second_body: Value = serde_json::from_str(&reqs[1].body).expect("valid JSON");
    let model_parts = second_body["contents"][1]["parts"].as_array().unwrap();
    assert_eq!(model_parts[1]["thoughtSignature"], "sig-abc-123");
    assert_eq!(model_parts[2]["thoughtSignature"], "sig-def-456");
}

#[tokio::test]
async fn missing_or_empty_api_key_fails_immediately() {
    let err = GeminiClient::new("   ", "gemini-2.5-pro").unwrap_err();
    assert!(matches!(err, LlmError::MissingApiKey));
}

#[tokio::test]
async fn client_errors_400_401_403_do_not_retry() {
    for status in [400u16, 401, 403] {
        let (base_url, recorded) = spawn_mock_server(vec![
            MockResponse::error(status, "Error", r#"{"error":"nope"}"#, vec![]),
            MockResponse::sse(vec![
                json!({"candidates":[{"content":{"parts":[{"text":"should not reach"}]}}]})
                    .to_string(),
            ]),
        ])
        .await;

        let client = GeminiClient::new("dummy-key", "gemini-2.5-pro")
            .unwrap()
            .with_base_url(base_url)
            .with_retry_policy(fast_retry());

        let err = client
            .generate(&simple_request(), &mut |_| {})
            .await
            .expect_err("must fail without retry");
        assert!(matches!(err, LlmError::ClientError { status: s, .. } if s == status));
        assert_eq!(recorded.lock().unwrap().len(), 1, "status {status} retried");
    }
}

#[tokio::test]
async fn retries_429_respecting_retry_after_and_succeeds() {
    let (base_url, recorded) = spawn_mock_server(vec![
        MockResponse::error(
            429,
            "Too Many Requests",
            r#"{"error":"quota"}"#,
            vec![("Retry-After", "0.15")],
        ),
        MockResponse::sse(vec![
            json!({"candidates":[{"content":{"parts":[{"text":"recovered"}]}}]}).to_string(),
        ]),
    ])
    .await;

    let client = GeminiClient::new("dummy-key", "gemini-2.5-pro")
        .unwrap()
        .with_base_url(base_url)
        .with_retry_policy(fast_retry());

    let start = Instant::now();
    let resp = client
        .generate(&simple_request(), &mut |_| {})
        .await
        .expect("should recover on retry");
    let elapsed = start.elapsed();

    assert_eq!(resp.text, "recovered");
    assert_eq!(recorded.lock().unwrap().len(), 2);
    assert!(
        elapsed >= Duration::from_millis(120),
        "expected Retry-After >= 150ms to be respected, got {elapsed:?}"
    );
}

#[tokio::test]
async fn retries_5xx_and_succeeds() {
    let (base_url, recorded) = spawn_mock_server(vec![
        MockResponse::error(500, "Internal Server Error", "boom", vec![]),
        MockResponse::error(503, "Service Unavailable", "busy", vec![]),
        MockResponse::sse(vec![
            json!({"candidates":[{"content":{"parts":[{"text":"ok"}]}}]}).to_string(),
        ]),
    ])
    .await;

    let client = GeminiClient::new("dummy-key", "gemini-2.5-pro")
        .unwrap()
        .with_base_url(base_url)
        .with_retry_policy(fast_retry());

    let resp = client
        .generate(&simple_request(), &mut |_| {})
        .await
        .expect("should succeed after 5xx retries");
    assert_eq!(resp.text, "ok");
    assert_eq!(recorded.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn exhausts_retries_on_persistent_429_and_500() {
    let (base_url_429, rec_429) = spawn_mock_server(vec![
        MockResponse::error(429, "Too Many Requests", "still limited", vec![]),
        MockResponse::error(429, "Too Many Requests", "still limited", vec![]),
        MockResponse::error(429, "Too Many Requests", "still limited", vec![]),
    ])
    .await;

    let policy = RetryPolicy {
        max_retries: 2,
        base_delay: Duration::from_millis(2),
        max_delay: Duration::from_millis(10),
        enable_jitter: false,
    };

    let client_429 = GeminiClient::new("dummy-key", "gemini-2.5-pro")
        .unwrap()
        .with_base_url(base_url_429)
        .with_retry_policy(policy);
    let err = client_429
        .generate(&simple_request(), &mut |_| {})
        .await
        .unwrap_err();
    assert!(matches!(err, LlmError::RateLimited { status: 429, .. }));
    assert_eq!(rec_429.lock().unwrap().len(), 3);

    let (base_url_500, rec_500) = spawn_mock_server(vec![
        MockResponse::error(502, "Bad Gateway", "down", vec![]),
        MockResponse::error(502, "Bad Gateway", "down", vec![]),
        MockResponse::error(502, "Bad Gateway", "down", vec![]),
    ])
    .await;
    let client_500 = GeminiClient::new("dummy-key", "gemini-2.5-pro")
        .unwrap()
        .with_base_url(base_url_500)
        .with_retry_policy(policy);
    let err = client_500
        .generate(&simple_request(), &mut |_| {})
        .await
        .unwrap_err();
    assert!(matches!(err, LlmError::ServerError { status: 502, .. }));
    assert_eq!(rec_500.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn invalid_sse_json_returns_decode_error_and_error_body_redacts_api_key() {
    let (base_url, _) = spawn_mock_server(vec![
        MockResponse::sse(vec!["{not-valid-json".to_owned()]),
        MockResponse::error(
            403,
            "Forbidden",
            r#"{"error":"invalid api key sk-leak-999"}"#,
            vec![],
        ),
    ])
    .await;

    let client = GeminiClient::new("sk-leak-999", "gemini-2.5-pro")
        .unwrap()
        .with_base_url(base_url)
        .with_retry_policy(fast_retry());

    let decode_err = client
        .generate(&simple_request(), &mut |_| {})
        .await
        .unwrap_err();
    assert!(matches!(decode_err, LlmError::Decode(_)));

    let auth_err = client
        .generate(&simple_request(), &mut |_| {})
        .await
        .unwrap_err();
    match auth_err {
        LlmError::ClientError { status, message } => {
            assert_eq!(status, 403);
            assert!(
                !message.contains("sk-leak-999"),
                "API key leaked: {message}"
            );
            assert!(message.contains("[REDACTED]"));
        }
        other => panic!("expected ClientError, got {other:?}"),
    }
}

#[tokio::test]
async fn truncated_sse_stream_without_trailing_newline_returns_decode_error_on_partial_json() {
    let partial = b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"half".to_vec();
    let (base_url, _) = spawn_mock_server(vec![MockResponse {
        status: 200,
        reason: "OK",
        headers: vec![("content-type".to_owned(), "text/event-stream".to_owned())],
        chunks: vec![partial],
    }])
    .await;

    let client = GeminiClient::new("dummy-key", "gemini-2.5-pro")
        .unwrap()
        .with_base_url(base_url)
        .with_retry_policy(fast_retry());

    let err = client
        .generate(&simple_request(), &mut |_| {})
        .await
        .unwrap_err();
    assert!(matches!(err, LlmError::Decode(_)));
}
