//! Each command's JSON, as `agent-cli help handle` shapes it, read back as
//! the same command.
use serde_json::{Value, json};
use sesame_core::command::{Answer, Call, ProviderCommand, Request, StoreCommand};

#[test]
fn a_request_is_one_object_tagged_by_its_command_and_verb() {
    let fields = json!({"scopes": ["read"], "services.mail": null});
    for (request, want) in [
        (Request::Providers, json!({"command": "providers"})),
        (
            Request::Provider(ProviderCommand::Set {
                name: "acme".into(),
                fields: fields.as_object().unwrap().clone(),
            }),
            json!({"command": "provider", "verb": "set", "name": "acme", "fields": fields}),
        ),
        (
            Request::Store(StoreCommand::Migrate),
            json!({"command": "store", "verb": "migrate"}),
        ),
        (
            Request::Api(Call {
                provider: "gmail".into(),
                path: "/me".into(),
                method: None,
                headers: vec![],
                data: Some("@-".into()),
                include: false,
            }),
            json!({"command": "api", "provider": "gmail", "path": "/me", "method": null,
                "headers": [], "data": "@-", "include": false}),
        ),
    ] {
        let sent: Value = serde_json::to_value(&request).unwrap();
        assert_eq!(sent, want);
        assert_eq!(serde_json::from_value::<Request>(sent).unwrap(), request);
    }
}

/// Untagged: each kind is read back as itself, though a failed call and a
/// refusal both hold an `error`.
#[test]
fn an_answer_is_its_fields_alone() {
    let error = || "no".to_string();
    for (answer, want) in [
        (
            Answer::Called {
                body: b"{}".to_vec(),
                ok: false,
                error: Some(error()),
            },
            json!({"body": [123, 125], "ok": false, "error": "no"}),
        ),
        (
            Answer::Printed { stdout: "x".into() },
            json!({"stdout": "x"}),
        ),
        (Answer::Done { stderr: "x".into() }, json!({"stderr": "x"})),
        (Answer::Refused { error: error() }, json!({"error": "no"})),
    ] {
        let sent: Value = serde_json::to_value(&answer).unwrap();
        assert_eq!(sent, want);
        assert_eq!(serde_json::from_value::<Answer>(sent).unwrap(), answer);
    }
}
