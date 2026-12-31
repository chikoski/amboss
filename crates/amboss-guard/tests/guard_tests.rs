use amboss_guard::logic::{
    ErrorKind, EvalEnvelope, SandboxError, error_envelope, finalize_run_result, truncate_head_tail,
    truncate_result_json, validate_script_size,
};

#[test]
fn script_size_validation() {
    assert!(validate_script_size("return 1;", 9).is_ok());
    let err = validate_script_size("return 12;", 9).unwrap_err();
    assert_eq!(err.kind, ErrorKind::ScriptTooLarge);
    assert!(err.message.contains("10"));
    assert!(err.message.contains("9"));
}

#[test]
fn truncate_head_tail_preserves_short_strings() {
    let (out, trunc) = truncate_head_tail("hello", 10);
    assert_eq!(out, "hello");
    assert!(!trunc);
}

#[test]
fn truncate_head_tail_respects_utf8_boundaries_and_limit() {
    // Mix of ASCII, Japanese (3 bytes each), and emoji (4 bytes each).
    let input = "先頭🚀".repeat(50) + &"末尾😀".repeat(50);
    let max_bytes = 120;
    let (out, trunc) = truncate_head_tail(&input, max_bytes);
    assert!(trunc);
    assert!(out.len() <= max_bytes, "len {} > {}", out.len(), max_bytes);
    assert!(out.contains("truncated"));
    assert!(out.starts_with("先頭"));
    assert!(out.ends_with("😀"));
}

#[test]
fn truncate_head_tail_tiny_limit() {
    let input = "あいうえおかきくけこ";
    let (out, trunc) = truncate_head_tail(input, 5);
    assert!(trunc);
    assert!(out.len() <= 5);
    assert_eq!(out, "あ"); // 3 bytes, fits; next char would be 6 bytes

    let (empty, trunc0) = truncate_head_tail(input, 0);
    assert!(trunc0);
    assert!(empty.is_empty());
}

#[test]
fn truncate_result_json_wraps_preview_safely() {
    let short = r#"[1,2,3]"#;
    let (out, trunc) = truncate_result_json(short, 64);
    assert_eq!(out, short);
    assert!(!trunc);

    // Long JSON with quotes, backslashes, and multi-byte UTF-8.
    let long = format!(r#"["{}"]"#, "日本語\\\"パス\n".repeat(40));
    let max_bytes = 100;
    let (out, trunc) = truncate_result_json(&long, max_bytes);
    assert!(trunc);
    assert!(out.len() <= max_bytes, "len {} > {}", out.len(), max_bytes);
    assert!(out.starts_with(r#"{"truncated":true,"preview":""#));
    assert!(out.ends_with(r#""}"#));
    // Verify the escaped string ends cleanly without dangling backslash.
    let inner = &out[r#"{"truncated":true,"preview":""#.len()..out.len() - 2];
    let mut bs = 0;
    for b in inner.bytes().rev() {
        if b == b'\\' {
            bs += 1;
        } else {
            break;
        }
    }
    assert_eq!(bs % 2, 0, "dangling backslash in preview: {out}");
}

#[test]
fn finalize_run_result_combines_truncation_and_preserves_errors() {
    let eval = EvalEnvelope {
        ok: false,
        result_json: None,
        error: Some(SandboxError {
            kind: ErrorKind::GuardDenied,
            message: "access denied".into(),
        }),
        stdout: "a".repeat(200),
        stderr: "b".repeat(10),
        truncated: false,
    };

    let res = finalize_run_result(eval, 80);
    assert!(!res.ok);
    assert!(res.truncated);
    assert!(res.stdout.len() <= 80);
    assert_eq!(res.stderr, "bbbbbbbbbb");
    assert_eq!(res.error.unwrap().kind, ErrorKind::GuardDenied);

    let env = error_envelope(SandboxError {
        kind: ErrorKind::ScriptTooLarge,
        message: "too large".into(),
    });
    assert!(!env.ok);
    assert!(!env.truncated);
    assert!(env.result_json.is_none());
}

#[test]
fn finalize_run_result_propagates_existing_truncated_and_handles_tiny_limits() {
    let eval = EvalEnvelope {
        ok: true,
        result_json: Some(r#"{"msg":"hello\u0001\b\f\t\r\n"}"#.into()),
        error: None,
        stdout: "ok".into(),
        stderr: String::new(),
        truncated: true,
    };
    let res = finalize_run_result(eval, 1024);
    assert!(res.truncated);
    assert_eq!(res.stdout, "ok");

    // Verify tiny max_output_bytes boundaries around the 31-byte fixed JSON wrapper overhead.
    let big_json = format!(r#"{{"k":"{}"}}"#, "あ\x00\x08\x0c\x1f\"\\".repeat(20));
    let wrapper_overhead = r#"{"truncated":true,"preview":""}"#.len();
    assert_eq!(wrapper_overhead, 31);

    for limit in [0usize, 1, 15, 30, 31, 32, 33, 40, 64] {
        let (out, trunc) = truncate_result_json(&big_json, limit);
        assert!(trunc);
        let parsed: serde_json::Value =
            serde_json::from_str(&out).expect("truncated result_json must always be valid JSON");
        assert_eq!(parsed["truncated"], serde_json::Value::Bool(true));
        assert!(parsed["preview"].is_string());
        if limit <= wrapper_overhead {
            assert_eq!(out, r#"{"truncated":true,"preview":""}"#);
        } else {
            assert!(
                out.len() <= limit,
                "limit={limit}, actual len={}, out={out}",
                out.len()
            );
        }
    }
}

mod prop_tests {
    use amboss_guard::logic::{truncate_head_tail, truncate_result_json};
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn prop_truncate_head_tail_invariants(input in ".*", max_bytes in 0usize..=512) {
            let (out, trunc) = truncate_head_tail(&input, max_bytes);
            prop_assert!(std::str::from_utf8(out.as_bytes()).is_ok());
            prop_assert!(out.len() <= max_bytes, "out.len()={} > max_bytes={}", out.len(), max_bytes);
            if input.len() <= max_bytes {
                prop_assert!(!trunc);
                prop_assert_eq!(out, input);
            } else {
                prop_assert!(trunc);
            }
        }

        #[test]
        fn prop_truncate_result_json_always_valid_json(input in ".*", max_bytes in 0usize..=512) {
            const WRAPPER_OVERHEAD: usize = r#"{"truncated":true,"preview":""}"#.len();
            let (out, trunc) = truncate_result_json(&input, max_bytes);
            prop_assert!(std::str::from_utf8(out.as_bytes()).is_ok());
            if input.len() <= max_bytes {
                prop_assert!(!trunc);
                prop_assert_eq!(out, input);
            } else {
                prop_assert!(trunc);
                let parsed: serde_json::Value = serde_json::from_str(&out)
                    .expect("truncated JSON wrapper must be valid JSON");
                prop_assert_eq!(&parsed["truncated"], &serde_json::Value::Bool(true));
                prop_assert!(parsed["preview"].is_string());
                if max_bytes <= WRAPPER_OVERHEAD {
                    prop_assert_eq!(out.len(), WRAPPER_OVERHEAD);
                } else {
                    prop_assert!(out.len() <= max_bytes);
                }
            }
        }
    }
}
