use amboss_core::{
    AmbossConfig, RunJsResult, SandboxErrorKind, TaskRequest, TaskResponse, TaskRunner,
};
use async_trait::async_trait;
use serde_json::{Value, json};

use crate::llm::{
    ContentPart, LlmError, LlmProvider, LlmRequest, Message, ToolCall, ToolDeclaration,
};
use crate::prompt::build_system_prompt;

pub const RUN_JS_TOOL_NAME: &str = "run_js";
pub const RUN_TASK_TOOL_NAME: &str = "run_task";

#[async_trait]
pub trait JsExecutor: Send + Sync {
    async fn run_js(&self, code: &str) -> RunJsResult;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentOutcome {
    Completed { final_text: String, iterations: u32 },
    MaxIterationsReached { iterations: u32 },
}

#[derive(Debug, Clone)]
pub struct ToolExecutionEvent {
    pub tool_name: String,
    pub ok: bool,
}

#[must_use]
pub fn build_tool_declarations(config: &AmbossConfig) -> Vec<ToolDeclaration> {
    let mut tools = vec![ToolDeclaration {
        name: RUN_JS_TOOL_NAME.to_owned(),
        description: "Execute ES2023 JavaScript inside the sandboxed workspace runtime. Code runs as an async function body with `workspace` and `console` globals.".to_owned(),
        parameters: json!({
            "type": "OBJECT",
            "properties": {
                "code": {
                    "type": "STRING",
                    "description": "JavaScript source code (async function body; top-level await and return allowed)."
                }
            },
            "required": ["code"]
        }),
    }];

    if !config.tasks.is_empty() {
        let task_names: Vec<Value> = config
            .tasks
            .keys()
            .map(|name| Value::String(name.clone()))
            .collect();

        tools.push(ToolDeclaration {
            name: RUN_TASK_TOOL_NAME.to_owned(),
            description: "Run an allowed task defined in amboss.toml.".to_owned(),
            parameters: json!({
                "type": "OBJECT",
                "properties": {
                    "task": {
                        "type": "STRING",
                        "enum": task_names,
                        "description": "Name of the defined task to execute."
                    },
                    "args": {
                        "type": "ARRAY",
                        "items": { "type": "STRING" },
                        "description": "Optional extra arguments for tasks with allow_extra_args = true."
                    }
                },
                "required": ["task"]
            }),
        });
    }

    tools
}

pub struct AgentSession<'a> {
    llm: &'a dyn LlmProvider,
    js_executor: &'a dyn JsExecutor,
    task_runner: &'a dyn TaskRunner,
    system_prompt: String,
    tools: Vec<ToolDeclaration>,
    max_iterations: u32,
    history: Vec<Message>,
}

impl<'a> AgentSession<'a> {
    #[must_use]
    pub fn new(
        config: &AmbossConfig,
        llm: &'a dyn LlmProvider,
        js_executor: &'a dyn JsExecutor,
        task_runner: &'a dyn TaskRunner,
    ) -> Self {
        Self {
            llm,
            js_executor,
            task_runner,
            system_prompt: build_system_prompt(config),
            tools: build_tool_declarations(config),
            max_iterations: config.llm.max_iterations,
            history: Vec::new(),
        }
    }

    #[must_use]
    pub fn history(&self) -> &[Message] {
        &self.history
    }

    #[must_use]
    pub fn tools(&self) -> &[ToolDeclaration] {
        &self.tools
    }

    #[must_use]
    pub fn system_prompt(&self) -> &str {
        &self.system_prompt
    }

    pub async fn run_turn(
        &mut self,
        user_input: &str,
        on_text_delta: &mut (dyn FnMut(&str) + Send),
        on_tool_event: &mut (dyn FnMut(&ToolExecutionEvent) + Send),
    ) -> Result<AgentOutcome, LlmError> {
        self.history.push(Message::user_text(user_input));
        self.continue_turn(on_text_delta, on_tool_event).await
    }

    /// Continue executing the current turn with a fresh `max_iterations` budget.
    /// Used in REPL when the user chooses to continue after hitting `max_iterations`.
    pub async fn continue_turn(
        &mut self,
        on_text_delta: &mut (dyn FnMut(&str) + Send),
        on_tool_event: &mut (dyn FnMut(&ToolExecutionEvent) + Send),
    ) -> Result<AgentOutcome, LlmError> {
        if self.max_iterations == 0 {
            return Ok(AgentOutcome::MaxIterationsReached { iterations: 0 });
        }

        let mut iterations = 0u32;
        loop {
            iterations += 1;

            let request = LlmRequest {
                system_prompt: self.system_prompt.clone(),
                messages: self.history.clone(),
                tools: self.tools.clone(),
            };

            let response = self.llm.generate(&request, on_text_delta).await?;

            if response.tool_calls.is_empty() {
                if !response.parts.is_empty() {
                    self.history.push(Message::model_parts(response.parts));
                }
                return Ok(AgentOutcome::Completed {
                    final_text: response.text,
                    iterations,
                });
            }

            // Record model message (including all functionCall parts and thoughtSignatures).
            self.history.push(Message::model_parts(response.parts));

            // Execute every tool call SEQUENTIALLY, continuing even on errors/rejections,
            // so all functionResponse entries match Gemini's call count 1-to-1.
            let mut response_parts = Vec::with_capacity(response.tool_calls.len());
            for call in &response.tool_calls {
                let (payload, ok) = self.execute_tool_call(call).await;
                on_tool_event(&ToolExecutionEvent {
                    tool_name: call.name.clone(),
                    ok,
                });
                response_parts.push(ContentPart::function_response(
                    call.id.clone(),
                    call.name.clone(),
                    payload,
                ));
            }
            self.history
                .push(Message::function_responses(response_parts));

            if iterations >= self.max_iterations {
                return Ok(AgentOutcome::MaxIterationsReached { iterations });
            }
        }
    }

    async fn execute_tool_call(&self, call: &ToolCall) -> (Value, bool) {
        match call.name.as_str() {
            RUN_JS_TOOL_NAME => {
                let result = match parse_run_js_args(&call.args) {
                    Ok(code) => self.js_executor.run_js(code).await,
                    Err(msg) => RunJsResult::err(
                        SandboxErrorKind::InvalidInput,
                        msg,
                        String::new(),
                        String::new(),
                        false,
                    ),
                };
                let ok = result.ok;
                let value = serde_json::to_value(&result).unwrap_or_else(|err| {
                    json!({
                        "ok": false,
                        "error": {
                            "kind": "internal_error",
                            "message": format!("failed to serialize RunJsResult: {err}")
                        },
                        "stdout": "",
                        "stderr": "",
                        "truncated": false
                    })
                });
                (value, ok)
            }
            RUN_TASK_TOOL_NAME => {
                let resp = match parse_run_task_args(&call.args) {
                    Ok(req) => self.task_runner.run_task(req).await,
                    Err(msg) => TaskResponse::validation_error(msg),
                };
                let ok = resp.exit_code == 0 && resp.rejected != Some(true);
                let value = serde_json::to_value(&resp).unwrap_or_else(|err| {
                    json!({
                        "exit_code": 1,
                        "stdout": "",
                        "stderr": format!("failed to serialize TaskResponse: {err}"),
                        "duration_ms": 0,
                        "truncated": false
                    })
                });
                (value, ok)
            }
            other => (
                json!({
                    "ok": false,
                    "error": {
                        "kind": "invalid_input",
                        "message": format!("unknown tool: {other}")
                    }
                }),
                false,
            ),
        }
    }
}

fn parse_run_js_args(args: &Value) -> Result<&str, String> {
    let Some(obj) = args.as_object() else {
        return Err("run_js arguments must be a JSON object with a string `code` field".to_owned());
    };
    let Some(code_val) = obj.get("code") else {
        return Err("run_js arguments missing required string field `code`".to_owned());
    };
    code_val
        .as_str()
        .ok_or_else(|| "run_js field `code` must be a string".to_owned())
}

fn parse_run_task_args(args: &Value) -> Result<TaskRequest, String> {
    let Some(obj) = args.as_object() else {
        return Err(
            "run_task arguments must be a JSON object with a string `task` field".to_owned(),
        );
    };
    let Some(task) = obj.get("task").and_then(Value::as_str) else {
        return Err("run_task arguments missing required string field `task`".to_owned());
    };
    let extra_args = match obj.get("args") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut parsed = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err("run_task field `args` must be an array of strings".to_owned());
                };
                parsed.push(s.to_owned());
            }
            parsed
        }
        Some(_) => {
            return Err("run_task field `args` must be an array of strings".to_owned());
        }
    };
    Ok(TaskRequest {
        task: task.to_owned(),
        args: extra_args,
    })
}
