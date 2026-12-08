//! The effect crate of sesame: the store, the sign-ins and the API calls.
//! `handle` answers each command; the binary crate parses and prints.
mod api;
mod guide;
mod oauth;
mod providers;
mod refresh;
mod setup;
mod source;
mod standing;
mod store;
// build.rs runs it to stamp the version; compiled here too, for its tests.
#[cfg_attr(not(test), allow(dead_code))]
mod version;
mod wire;

pub use providers::FieldFlags;
pub use providers::fields::FIELDS;
pub use sesame_core::command::{Answer, Call, ProviderCommand, Request, StoreCommand};
pub use store::take_token;

use providers::Target;
use standing::who;
use std::fmt::Write;
use store::{Client, Store};

/// This build's version, as build.rs stamps it (src/version.rs).
pub const VERSION: &str = env!("SESAME_VERSION");

/// The names the manual places by `{const:NAME}` that this crate owns.
pub fn constants() -> [(&'static str, String); 4] {
    [
        ("TOKEN_PREFIX", source::TOKEN_PREFIX.into()),
        ("PROVIDERS_VAR", source::PROVIDERS_VAR.into()),
        ("VAULT_VAR", store::VAULT_VAR.into()),
        ("MIN_LIFE", refresh::MIN_LIFE.to_string()),
    ]
}

/// Answers one command: reads the store and the world, and acts.
pub fn handle(request: Request) -> Answer {
    run(request).unwrap_or_else(|error| Answer::Refused { error })
}

fn printed(stdout: String) -> Answer {
    Answer::Printed { stdout }
}

fn done(stderr: String) -> Answer {
    Answer::Done { stderr }
}

fn run(request: Request) -> Result<Answer, String> {
    Ok(match request {
        Request::Providers => {
            let store = Store::open_current()?;
            let mut out = String::new();
            for (name, p) in providers::all(&store)? {
                let st = standing::standing(&store, &name, &p)?;
                let state = st.state.label();
                let source = st.source().map(|s| s.label()).unwrap_or_default();
                let next_col =
                    |n: Option<&String>| n.map(|n| format!("next: {n}")).unwrap_or_default();
                let next = next_col(st.next().as_ref());
                let _ = writeln!(
                    out,
                    "{name:<12} {state:<24} {source:<16} {next:<28} {}",
                    p.about
                );
                for (s, svc) in st.services.iter().zip(p.services.values()) {
                    let (service, state) = (&s.name, s.label());
                    let next = next_col(s.next.as_ref());
                    let _ = writeln!(
                        out,
                        "  {service:<10} {state:<24} {:<16} {next:<28} {}",
                        "", svc.about
                    );
                }
            }
            printed(out)
        }
        Request::Provider(cmd) => return provider(cmd),
        Request::Store(StoreCommand::Migrate) => done(store::migrate()?),
        Request::Setup { provider } => {
            let t = providers::find(&Store::open()?, &provider)?;
            printed(setup::render(&t.provider, &t.p))
        }
        Request::Client {
            provider,
            client_id,
            secret_stdin,
            no_secret,
            reset,
        } => {
            let store = Store::open()?;
            let Target { provider, p, .. } = providers::find(&store, &provider)?;
            if reset {
                let what = if store.delete_client(&provider)? {
                    "Forgot your"
                } else {
                    "There was no stored"
                };
                let then = if oauth::client(&store, &provider, &p)?.is_some() {
                    "login uses the built-in client"
                } else {
                    "it has no built-in client: store one with `sesame client` to log in"
                };
                return Ok(done(format!("{what} `{provider}` client; {then}.")));
            }
            let client = Client {
                client_id: client_id.ok_or("give --client-id, or --reset")?,
                client_secret: if no_secret {
                    None
                } else {
                    let s = secret(secret_stdin, "Client secret: ")?;
                    Some(if secret_stdin { s.trim().into() } else { s })
                },
            };
            store.save_client(&provider, &client)?;
            done(format!("Stored the `{provider}` client."))
        }
        Request::Login {
            provider,
            token,
            token_stdin,
            scopes,
            no_browser,
            browser,
            site,
        } => {
            let store = Store::open()?;
            let t = providers::find(&store, &provider)?;
            if token || token_stdin {
                let pasted = secret(token_stdin, "Token: ")?;
                let token = oauth::save_pasted(&store, &t.provider, &t.p, &pasted)?;
                return Ok(done(format!(
                    "Stored the pasted `{}` token{}.",
                    t.provider,
                    who(&token)
                )));
            }
            let opts = oauth::LoginOptions {
                scopes: (!scopes.is_empty()).then_some(scopes),
                open_browser: !no_browser && std::env::var_os("SSH_CONNECTION").is_none(),
                site,
                loopback: browser,
            };
            let token = oauth::login(&store, &t, &opts)?;
            let service = t
                .service
                .as_ref()
                .map(|s| format!(" for `{s}`"))
                .unwrap_or_default();
            done(format!(
                "Logged in to `{}`{service}{}.",
                t.provider,
                who(&token)
            ))
        }
        Request::Logout { provider } => {
            let store = Store::open()?;
            let provider = providers::find(&store, &provider)?.provider;
            store.delete_token(&provider)?;
            done(format!(
                "Logged out of `{provider}` (the token of all its services)."
            ))
        }
        Request::Token {
            provider,
            json,
            min_life,
        } => {
            let (t, source) = source::find(&provider, Store::open)?;
            let token = source.token(&t, min_life.unwrap_or(refresh::MIN_LIFE))?;
            if json {
                let v = serde_json::json!({
                    "access_token": token.access_token,
                    "expires_at": token.expires_at,
                });
                printed(format!("{v}\n"))
            } else {
                printed(format!("{}\n", token.access_token))
            }
        }
        Request::Api(call) => return api::run(call),
    })
}

/// A secret the person gives: all of stdin, or typed at `prompt`, hidden.
fn secret(stdin: bool, prompt: &str) -> Result<String, String> {
    if stdin {
        std::io::read_to_string(std::io::stdin())
    } else {
        rpassword::prompt_password(prompt)
    }
    .map_err(|e| e.to_string())
}

/// `sesame provider …`.
fn provider(cmd: ProviderCommand) -> Result<Answer, String> {
    Ok(match cmd {
        ProviderCommand::Add { name, fields } => {
            providers::add(&Store::open()?, &name, fields)?;
            done(format!(
                "Added the provider `{name}`; next: sesame setup {name}"
            ))
        }
        ProviderCommand::Set { name, fields } => {
            providers::set(&Store::open()?, &name, fields)?;
            done(format!(
                "Changed the provider `{name}`; see it with `sesame provider show {name}`."
            ))
        }
        ProviderCommand::Show { name } => {
            let v = providers::show(&Store::open()?, &name)?;
            printed(format!("{v:#}\n"))
        }
        ProviderCommand::Rm { name } => done(providers::remove(&Store::open()?, &name)?),
        ProviderCommand::Guide => printed(guide::render()),
        ProviderCommand::Discover { url } => printed(guide::discover(&url)?),
        ProviderCommand::Export { name } => printed(providers::export(&Store::open()?, &name)?),
    })
}

#[cfg(test)]
mod tests {
    /// A command opens the store once and hands it down: only the command
    /// entry points (`lib.rs`, `api.rs`) open it, never a function they call.
    #[test]
    fn only_commands_open_the_store() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src.clone()];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let path = e.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let rel = path.strip_prefix(&src).unwrap().to_string_lossy();
                if ["lib.rs", "api.rs"].contains(&rel.as_ref()) {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                assert!(
                    !text.contains(concat!("Store", "::open(")),
                    "{rel} opens the store: take a `&Store` from the command instead"
                );
            }
        }
    }
}
