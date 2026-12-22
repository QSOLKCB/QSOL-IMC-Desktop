use qsol_chatgpt::input;
use qsol_chatgpt::policy::{self, Disposition};

fn proposal(args: &str) -> String {
    format!(r#"{{"schema_version":"qsol-chatgpt-proposal/1","kind":"shell.exec","args":{args}}}"#)
}

#[test]
fn strict_wire_limits() {
    for args in [r#"{"x":1,"x":2}"#, r#"{"a":{"x":1,"\u0078":2}}"#,
        r#"{"a":1.5}"#, r#"{"a":9007199254740992}"#, r#"{"a":1e4}"#] {
        assert!(input::parse(&proposal(args)).is_err());
    }
    let nested = format!(r#"{{"a":{}1{}}}"#, "[".repeat(12), "]".repeat(12));
    assert!(input::parse(&proposal(&nested)).is_err());
    assert!(input::parse(&proposal(&format!(r#"{{"a":"{}"}}"#, "a".repeat(32768)))).is_err());
}

#[test]
fn reject_unbound_worker_inputs() -> Result<(), Box<dyn std::error::Error>> {
    for args in [
        r#"{"argv":["/tmp/printf","hello"]}"#,
        r#"{"argv":["printf","hello"],"cwd":"/"}"#,
        r#"{"argv":["printf","%9999999s","x"]}"#,
        r#"{"argv":["sleep","300"]}"#,
        r#"{"argv":["env","true"]}"#,
        r#"{"argv":["true","extra"]}"#,
        r#"{"argv":["printf","hi\u0000"]}"#,
    ] {
        assert_eq!(policy::evaluate(&input::parse(&proposal(args))?).disposition, Disposition::Deny);
    }
    Ok(())
}
