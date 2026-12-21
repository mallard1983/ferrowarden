//! What a run adds to its event and to its answer. No request reaches a run
//! yet (#19), so these are checked on an outcome made by hand.

use super::*;
use crate::ssh::exec::Stream;
use crate::ssh::Negotiated;
use std::time::Duration;

fn outcome() -> ExecOutcome {
    ExecOutcome {
        exit: Some(ExitStatus::Code(3)),
        stdout: Stream {
            body: "out".into(),
            base64: false,
        },
        stderr: Stream {
            body: "AP8=".into(),
            base64: true,
        },
        truncated: true,
        withheld: false,
        timed_out: false,
        ended_cleanly: true,
        bind_file_sha384: None,
        definition_sha384: None,
        failed_prepare: None,
        duration: Duration::from_millis(1234),
        bytes_in: 99,
        bytes_out: 7,
        negotiated: Negotiated {
            kex: "mlkem768x25519-sha256",
            host_key_alg: "ssh-ed25519",
            cipher_c2s: "aes256-gcm@openssh.com",
            cipher_s2c: "aes256-gcm@openssh.com",
            strict_kex: true,
        },
    }
}

#[test]
fn the_answer_has_the_documented_members() {
    let json = serde_json::to_value(ExecResponse::from(outcome())).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "exit_code": 3,
            "signal": null,
            "stdout": "out",
            "stderr": "AP8=",
            "stdout_encoding": "utf8",
            "stderr_encoding": "base64",
            "truncated": true,
            "duration_ms": 1234,
            "timed_out": false,
            "ended_cleanly": true,
        })
    );
    // A `prepare` command that ended the run is named, the first as 0.
    let mut prepare = outcome();
    prepare.failed_prepare = Some(0);
    let json = serde_json::to_value(ExecResponse::from(prepare)).unwrap();
    assert_eq!(json["failed_prepare"], 0);
    let mut killed = outcome();
    killed.exit = Some(ExitStatus::Signal(9));
    let json = serde_json::to_value(ExecResponse::from(killed)).unwrap();
    assert_eq!(
        (&json["exit_code"], &json["signal"]),
        (&Value::Null, &Value::from(9))
    );
    let mut unknown = outcome();
    unknown.exit = None;
    unknown.timed_out = true;
    let json = serde_json::to_value(ExecResponse::from(unknown)).unwrap();
    assert_eq!(
        (&json["exit_code"], &json["signal"]),
        (&Value::Null, &Value::Null)
    );
    assert_eq!(json["timed_out"], true);
}

#[test]
fn a_run_adds_counts_and_flags_to_its_event_and_never_output() {
    let marker = crate::test_values::random_secret();
    let mut o = outcome();
    o.stdout.body = marker.clone();
    let event = with_outcome(SecurityEvent::new(Action::SshExec), &o);
    let json = serde_json::to_value(&event).unwrap();
    let d = &json["ferrowarden"]["details"];
    assert_eq!(d["exit_code"], 3);
    assert_eq!(d["bytes_in"], 99);
    assert_eq!(d["bytes_out"], 7);
    assert_eq!(d["truncated"], true);
    assert_eq!(d["withheld"], false);
    assert_eq!(d["timed_out"], false);
    assert_eq!(d["ended_cleanly"], true);
    assert_eq!(d["ssh_post_quantum"], true);
    let text = json.to_string();
    assert!(!text.contains(&marker) && !text.contains("AP8="), "{text}");
}
