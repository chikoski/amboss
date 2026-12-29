use std::collections::VecDeque;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use amboss_cli::agent::{
    AgentOutcome, AgentSession, JsExecutor, RUN_JS_TOOL_NAME, RUN_TASK_TOOL_NAME,
    build_tool_declarations,
};
use amboss_cli::approval::{parse_approval_input, prompt_approval_with_io};
use amboss_cli::cli::{Cli, Command, init_config_in_dir};
use amboss_cli::llm::{ContentPart, LlmError, LlmProvider, LlmRequest, LlmResponse, ToolCall};
use amboss_cli::prompt::build_system_prompt;
use amboss_core::{
    AmbossConfig, ApprovalDecision, ApprovalRequest, RunJsResult, SandboxErrorKind, TaskDefinition,
    TaskRequest, TaskResponse, TaskRunner,
};
use async_trait::async_trait;
use clap::Parser;
use serde_json::json;

struct ScriptedLlm {
    responses: Mutex<VecDeque<LlmResponse>>,
    requests: Arc<Mutex<Vec<LlmRequest>>>,
}

impl ScriptedLlm {
    fn new(responses: Vec<LlmResponse>) -> (Self, Arc<Mutex<Vec<LlmRequest>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                responses: Mutex::new(VecDeque::from(responses)),
                requests: Arc::clone(&requests),
            },
            requests,
        )
    }
}

#[async_trait]
impl LlmProvider for ScriptedLlm {
    async fn generate(
        &self,
        request: &LlmRequest,
        on_text_delta: &mut (dyn FnMut(&str) + Send),
    ) -> Result<LlmResponse, LlmError> {
        self.requests.lock().unwrap().push(request.clone());
        let resp = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("scripted LLM ran out of responses");
        if !resp.text.is_empty() {
            on_text_delta(&resp.text);
        }
        Ok(resp)
    }
}

struct MockJsExecutor {
    events: Arc<Mutex<Vec<String>>>,
    results: Mutex<VecDeque<RunJsResult>>,
}

#[async_trait]
impl JsExecutor for MockJsExecutor {
    async fn run_js(&self, code: &str) -> RunJsResult {
        self.events.lock().unwrap().push(format!("js:start:{code}"));
        tokio::time::sleep(Duration::from_millis(10)).await;
        self.events.lock().unwrap().push(format!("js:end:{code}"));
        self.results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| RunJsResult::ok(json!(null), String::new(), String::new(), false))
    }
}

struct MockTaskRunner {
    events: Arc<Mutex<Vec<String>>>,
    results: Mutex<VecDeque<TaskResponse>>,
}

#[async_trait]
impl TaskRunner for MockTaskRunner {
    async fn run_task(&self, request: TaskRequest) -> TaskResponse {
        self.events
            .lock()
            .unwrap()
            .push(format!("task:start:{}", request.task));
        tokio::time::sleep(Duration::from_millis(10)).await;
        self.events
            .lock()
            .unwrap()
            .push(format!("task:end:{}", request.task));
        self.results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(TaskResponse {
                exit_code: 0,
                stdout: "ok".to_owned(),
                stderr: String::new(),
                duration_ms: 10,
                truncated: false,
                rejected: None,
            })
    }
}

fn config_with_task() -> AmbossConfig {
    let mut cfg = AmbossConfig::default();
    cfg.tasks.insert(
        "test".to_owned(),
        TaskDefinition {
            description: "Run unit tests".to_owned(),
            command: vec!["cargo".to_owned(), "test".to_owned()],
            allow_extra_args: true,
            arg_pattern: Some("^[a-zA-Z0-9_:]+$".to_owned()),
            require_approval: true,
        },
    );
    cfg
}

#[test]
fn system_prompt_contains_workspace_apis_and_hides_denied_paths() {
    let mut cfg = AmbossConfig::default();
    cfg.wasm_sandbox.denied_paths = vec![
        ".env.production.secret".to_owned(),
        "secrets/private_key_pem".to_owned(),
    ];

    let prompt = build_system_prompt(&cfg);

    for api in [
        "readText",
        "writeText",
        "listDir",
        "stat",
        "mkdir",
        "remove",
        "rename",
        "find",
        "grep",
        "readLines",
        "edit",
    ] {
        assert!(prompt.contains(api), "missing workspace API `{api}`");
    }

    assert!(prompt.contains("async"));
    assert!(prompt.contains("stateless"));
    assert!(prompt.contains("setTimeout"));
    assert!(prompt.contains("fetch"));
    assert!(prompt.contains("TextEncoder"));
    assert!(prompt.contains("amboss.toml"));
    assert!(prompt.contains(".git"));
    assert!(prompt.contains("readonly_paths"));
    assert!(prompt.contains("denied_paths"));
    assert!(prompt.contains("overlapping") || prompt.contains("Overlapping"));
    assert!(!prompt.contains(".env.production.secret"));
    assert!(!prompt.contains("secrets/private_key_pem"));
    assert!(!prompt.contains("## Defined Tasks"));

    let cfg_tasks = config_with_task();
    let prompt_with_tasks = build_system_prompt(&cfg_tasks);
    assert!(prompt_with_tasks.contains("## Defined Tasks"));
    assert!(prompt_with_tasks.contains("`test`"));
    assert!(prompt_with_tasks.contains("Run unit tests"));
    assert!(prompt_with_tasks.contains("allow_extra_args=true"));
    assert!(prompt_with_tasks.contains("^[a-zA-Z0-9_:]+$"));
}

#[test]
fn tool_declarations_hide_run_task_when_zero_tasks() {
    let empty_cfg = AmbossConfig::default();
    let empty_tools = build_tool_declarations(&empty_cfg);
    assert_eq!(empty_tools.len(), 1);
    assert_eq!(empty_tools[0].name, RUN_JS_TOOL_NAME);

    let task_cfg = config_with_task();
    let tools = build_tool_declarations(&task_cfg);
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].name, RUN_JS_TOOL_NAME);
    assert_eq!(tools[1].name, RUN_TASK_TOOL_NAME);
}

#[tokio::test]
async fn agent_loop_executes_multiple_calls_sequentially_and_continues_after_failures() {
    let cfg = config_with_task();
    let c1 = ToolCall {
        id: None,
        name: RUN_JS_TOOL_NAME.to_owned(),
        args: json!({ "code": "step1" }),
        thought_signature: Some("sig-1".to_owned()),
    };
    let c2 = ToolCall {
        id: None,
        name: RUN_TASK_TOOL_NAME.to_owned(),
        args: json!({ "task": "test" }),
        thought_signature: None,
    };
    let c3 = ToolCall {
        id: None,
        name: RUN_JS_TOOL_NAME.to_owned(),
        args: json!({ "wrong": 123 }),
        thought_signature: None,
    };
    let c3b = ToolCall {
        id: None,
        name: RUN_JS_TOOL_NAME.to_owned(),
        args: json!("not an object"),
        thought_signature: None,
    };
    let c3c = ToolCall {
        id: None,
        name: RUN_JS_TOOL_NAME.to_owned(),
        args: json!({ "code": 42 }),
        thought_signature: None,
    };
    let c4 = ToolCall {
        id: None,
        name: RUN_JS_TOOL_NAME.to_owned(),
        args: json!({ "code": "step4" }),
        thought_signature: None,
    };

    let (llm, requests) = ScriptedLlm::new(vec![
        LlmResponse {
            text: String::new(),
            parts: vec![
                ContentPart::FunctionCall(c1.clone()),
                ContentPart::FunctionCall(c2.clone()),
                ContentPart::FunctionCall(c3.clone()),
                ContentPart::FunctionCall(c3b.clone()),
                ContentPart::FunctionCall(c3c.clone()),
                ContentPart::FunctionCall(c4.clone()),
            ],
            tool_calls: vec![c1, c2, c3, c3b, c3c, c4],
        },
        LlmResponse {
            text: "Done".to_owned(),
            parts: vec![ContentPart::text("Done")],
            tool_calls: Vec::new(),
        },
    ]);

    let events = Arc::new(Mutex::new(Vec::new()));
    let js = MockJsExecutor {
        events: Arc::clone(&events),
        results: Mutex::new(VecDeque::from(vec![
            RunJsResult::err(
                SandboxErrorKind::GuardDenied,
                "blocked",
                String::new(),
                String::new(),
                false,
            ),
            RunJsResult::ok(json!(42), String::new(), String::new(), false),
        ])),
    };
    let tasks = MockTaskRunner {
        events: Arc::clone(&events),
        results: Mutex::new(VecDeque::from(vec![TaskResponse::rejected("user denied")])),
    };

    let mut session = AgentSession::new(&cfg, &llm, &js, &tasks);
    let mut streamed = String::new();
    let outcome = session
        .run_turn("do it", &mut |d| streamed.push_str(d), &mut |_| {})
        .await
        .expect("turn ok");

    assert_eq!(
        outcome,
        AgentOutcome::Completed {
            final_text: "Done".to_owned(),
            iterations: 2
        }
    );
    assert_eq!(streamed, "Done");

    // Verify strictly sequential execution across all valid tool calls.
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "js:start:step1",
            "js:end:step1",
            "task:start:test",
            "task:end:test",
            "js:start:step4",
            "js:end:step4",
        ]
    );

    // Verify all 4 functionResponse entries were sent together in the second request.
    let reqs = requests.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    let model_msg = &reqs[1].messages[1];
    assert!(matches!(
        &model_msg.parts[0],
        ContentPart::FunctionCall(tc) if tc.thought_signature.as_deref() == Some("sig-1")
    ));
    let tool_resp_msg = &reqs[1].messages[2];
    assert_eq!(tool_resp_msg.parts.len(), 6);

    match &tool_resp_msg.parts[0] {
        ContentPart::FunctionResponse { name, response, .. } => {
            assert_eq!(name, RUN_JS_TOOL_NAME);
            assert_eq!(response["ok"], false);
            assert_eq!(response["error"]["kind"], "guard_denied");
        }
        other => panic!("unexpected part: {other:?}"),
    }
    match &tool_resp_msg.parts[1] {
        ContentPart::FunctionResponse { name, response, .. } => {
            assert_eq!(name, RUN_TASK_TOOL_NAME);
            assert_eq!(response["rejected"], true);
            assert_eq!(response["exit_code"], -1);
        }
        other => panic!("unexpected part: {other:?}"),
    }
    for idx in [2usize, 3, 4] {
        match &tool_resp_msg.parts[idx] {
            ContentPart::FunctionResponse { name, response, .. } => {
                assert_eq!(name, RUN_JS_TOOL_NAME);
                assert_eq!(response["ok"], false);
                assert_eq!(response["error"]["kind"], "invalid_input");
            }
            other => panic!("unexpected part: {other:?}"),
        }
    }
    match &tool_resp_msg.parts[5] {
        ContentPart::FunctionResponse { name, response, .. } => {
            assert_eq!(name, RUN_JS_TOOL_NAME);
            assert_eq!(response["ok"], true);
            assert_eq!(response["result"], 42);
        }
        other => panic!("unexpected part: {other:?}"),
    }
}

#[tokio::test]
async fn max_iterations_stops_turn_and_continue_resumes() {
    let mut cfg = AmbossConfig::default();
    cfg.llm.max_iterations = 2;

    let call = ToolCall {
        id: None,
        name: RUN_JS_TOOL_NAME.to_owned(),
        args: json!({ "code": "return 1;" }),
        thought_signature: None,
    };
    let (llm, _) = ScriptedLlm::new(vec![
        LlmResponse {
            text: String::new(),
            parts: vec![ContentPart::FunctionCall(call.clone())],
            tool_calls: vec![call.clone()],
        },
        LlmResponse {
            text: String::new(),
            parts: vec![ContentPart::FunctionCall(call.clone())],
            tool_calls: vec![call],
        },
        LlmResponse {
            text: "Finally finished".to_owned(),
            parts: vec![ContentPart::text("Finally finished")],
            tool_calls: Vec::new(),
        },
    ]);

    let events = Arc::new(Mutex::new(Vec::new()));
    let js = MockJsExecutor {
        events: Arc::clone(&events),
        results: Mutex::new(VecDeque::new()),
    };
    let tasks = MockTaskRunner {
        events,
        results: Mutex::new(VecDeque::new()),
    };

    let mut session = AgentSession::new(&cfg, &llm, &js, &tasks);
    let outcome = session
        .run_turn("loop", &mut |_| {}, &mut |_| {})
        .await
        .unwrap();
    assert_eq!(
        outcome,
        AgentOutcome::MaxIterationsReached { iterations: 2 }
    );

    let resumed = session
        .continue_turn(&mut |_| {}, &mut |_| {})
        .await
        .unwrap();
    assert_eq!(
        resumed,
        AgentOutcome::Completed {
            final_text: "Finally finished".to_owned(),
            iterations: 1
        }
    );
}

#[test]
fn interactive_approval_parses_and_prompts_clearly() {
    assert_eq!(
        parse_approval_input("y\n"),
        Some(ApprovalDecision::AllowOnce)
    );
    assert_eq!(
        parse_approval_input("YES"),
        Some(ApprovalDecision::AllowOnce)
    );
    assert_eq!(parse_approval_input("n"), Some(ApprovalDecision::Deny));
    assert_eq!(parse_approval_input("no"), Some(ApprovalDecision::Deny));
    assert_eq!(parse_approval_input(""), Some(ApprovalDecision::Deny));
    assert_eq!(
        parse_approval_input("a"),
        Some(ApprovalDecision::AllowSession)
    );
    assert_eq!(
        parse_approval_input("always"),
        Some(ApprovalDecision::AllowSession)
    );
    assert_eq!(parse_approval_input("maybe"), None);

    let cmd = vec!["cargo".to_owned(), "test".to_owned()];
    let args = vec!["parser::tests".to_owned()];
    let req = ApprovalRequest {
        task: "test",
        command: &cmd,
        args: &args,
    };
    let mut input = Cursor::new("wat\na\n");
    let mut output = Vec::new();
    let decision = prompt_approval_with_io(&req, &mut input, &mut output);
    assert_eq!(decision, ApprovalDecision::AllowSession);
    let out_str = String::from_utf8(output).unwrap();
    assert!(out_str.contains("test"));
    assert!(out_str.contains("cargo"));
    assert!(out_str.contains("parser::tests"));
    assert!(out_str.contains("Please answer y, n, or a."));
}

#[test]
fn cli_parsing_supports_repl_oneshot_yes_wasm_path_and_init() {
    let repl = Cli::try_parse_from(["amboss"]).unwrap();
    assert!(repl.command.is_none());
    assert!(repl.instruction.is_none());
    assert!(!repl.yes);
    assert!(repl.wasm_path.is_none());

    let oneshot =
        Cli::try_parse_from(["amboss", "--yes", "--wasm-path", "custom.wasm", "fix it"]).unwrap();
    assert!(oneshot.command.is_none());
    assert_eq!(oneshot.instruction.as_deref(), Some("fix it"));
    assert!(oneshot.yes);
    assert_eq!(oneshot.wasm_path, Some(PathBuf::from("custom.wasm")));

    let init = Cli::try_parse_from(["amboss", "init"]).unwrap();
    assert_eq!(init.command, Some(Command::Init));
}

#[test]
fn init_config_creates_template_and_refuses_overwrite() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp_dir = repo_root
        .join(".tmp")
        .join(format!("cli-init-test-{unique}"));
    fs::create_dir_all(&temp_dir).unwrap();

    let created = init_config_in_dir(&temp_dir, true).expect("init should succeed");
    assert!(created.exists());
    let contents = fs::read_to_string(&created).unwrap();
    assert!(contents.contains("readonly_paths = []"));
    assert!(contents.contains("denied_paths = []"));
    assert!(contents.contains("sandbox_exec"));

    fs::write(&created, "# sentinel").unwrap();
    let err = init_config_in_dir(&temp_dir, true).expect_err("must refuse overwrite");
    assert!(err.to_string().contains("already exists"));
    assert_eq!(fs::read_to_string(&created).unwrap(), "# sentinel");

    let _ = fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn agent_session_handles_zero_max_iterations_unknown_tool_and_invalid_task_args() {
    let mut zero_cfg = config_with_task();
    zero_cfg.llm.max_iterations = 0;

    let (empty_llm, empty_reqs) = ScriptedLlm::new(vec![]);
    let events = Arc::new(Mutex::new(Vec::new()));
    let js = MockJsExecutor {
        events: Arc::clone(&events),
        results: Mutex::new(VecDeque::new()),
    };
    let tasks = MockTaskRunner {
        events: Arc::clone(&events),
        results: Mutex::new(VecDeque::new()),
    };

    let mut zero_session = AgentSession::new(&zero_cfg, &empty_llm, &js, &tasks);
    let outcome = zero_session
        .run_turn("hello", &mut |_| {}, &mut |_| {})
        .await
        .unwrap();
    assert_eq!(
        outcome,
        AgentOutcome::MaxIterationsReached { iterations: 0 }
    );
    assert!(empty_reqs.lock().unwrap().is_empty());

    // Unknown tool and malformed run_task args must return structured error responses without panicking.
    let cfg = config_with_task();
    let calls = vec![
        ToolCall {
            id: None,
            name: "no_such_tool".to_owned(),
            args: json!({}),
            thought_signature: None,
        },
        ToolCall {
            id: None,
            name: RUN_TASK_TOOL_NAME.to_owned(),
            args: json!({ "task": "test", "args": "not-an-array" }),
            thought_signature: None,
        },
        ToolCall {
            id: None,
            name: RUN_TASK_TOOL_NAME.to_owned(),
            args: json!({ "task": "test", "args": [123] }),
            thought_signature: None,
        },
        ToolCall {
            id: None,
            name: RUN_TASK_TOOL_NAME.to_owned(),
            args: json!({}),
            thought_signature: None,
        },
    ];
    let (llm, reqs) = ScriptedLlm::new(vec![
        LlmResponse {
            text: String::new(),
            parts: calls
                .iter()
                .cloned()
                .map(ContentPart::FunctionCall)
                .collect(),
            tool_calls: calls,
        },
        LlmResponse {
            text: "recovered".to_owned(),
            parts: vec![ContentPart::text("recovered")],
            tool_calls: Vec::new(),
        },
    ]);

    let mut session = AgentSession::new(&cfg, &llm, &js, &tasks);
    let mut tool_statuses = Vec::new();
    let outcome = session
        .run_turn("test bad calls", &mut |_| {}, &mut |ev| {
            tool_statuses.push((ev.tool_name.clone(), ev.ok));
        })
        .await
        .unwrap();
    assert_eq!(
        outcome,
        AgentOutcome::Completed {
            final_text: "recovered".to_owned(),
            iterations: 2
        }
    );
    assert_eq!(
        tool_statuses,
        vec![
            ("no_such_tool".to_owned(), false),
            (RUN_TASK_TOOL_NAME.to_owned(), false),
            (RUN_TASK_TOOL_NAME.to_owned(), false),
            (RUN_TASK_TOOL_NAME.to_owned(), false),
        ]
    );
    let sent = reqs.lock().unwrap();
    assert_eq!(sent[1].messages[2].parts.len(), 4);
    assert!(events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn agent_session_preserves_consistent_history_on_llm_error() {
    struct FailingLlm;

    #[async_trait]
    impl LlmProvider for FailingLlm {
        async fn generate(
            &self,
            _request: &LlmRequest,
            _on_text_delta: &mut (dyn FnMut(&str) + Send),
        ) -> Result<LlmResponse, LlmError> {
            Err(LlmError::Transport("network down".to_owned()))
        }
    }

    let cfg = AmbossConfig::default();
    let events = Arc::new(Mutex::new(Vec::new()));
    let js = MockJsExecutor {
        events: Arc::clone(&events),
        results: Mutex::new(VecDeque::new()),
    };
    let tasks = MockTaskRunner {
        events,
        results: Mutex::new(VecDeque::new()),
    };
    let llm = FailingLlm;
    let mut session = AgentSession::new(&cfg, &llm, &js, &tasks);

    let err = session
        .run_turn("ping", &mut |_| {}, &mut |_| {})
        .await
        .unwrap_err();
    assert!(matches!(err, LlmError::Transport(_)));
    // Only the user message was pushed; no dangling model/functionResponse entries exist.
    assert_eq!(session.history().len(), 1);
}
