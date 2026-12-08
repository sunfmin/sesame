//! sesame's binary crate: it parses the command line into a `Request`, hands
//! it to the effect crate's `handle` (crates/sesame-service), and prints the
//! `Answer`.
mod help;

use clap::{FromArgMatches, Parser, Subcommand};
use help::groups;
use sesame_service::{Answer, Call, FieldFlags, ProviderCommand, Request, StoreCommand};
use std::borrow::Cow;
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;

agent_help::binary!("sesame");

/// Sign in to SaaS APIs that have no CLI of their own, from the terminal, and call their REST APIs with the stored token.
///
/// A provider is one OAuth login and its one token (`google`, `github`); a service is one API of a provider, reached with its token (`gmail`, `calendar`). sesame keeps clients, tokens and the person's provider definitions in `sesame.db`, or in the 1Password vault `{const:VAULT_VAR}` names, reached through opcore (no `op` needed; see [the 1Password vault](help:1password-vault)).
///
/// Run `sesame <command> --help` before a command's first run. If you are an AI using sesame for someone:
///
/// 1. Run `sesame providers` to see where each provider stands.
/// 2. For one showing `no client`, run `sesame setup <provider>` and walk the person through its steps. One with a `built-in client` (github) needs no setup.
/// 3. Have the person run `sesame login <service>` (or `<provider>`) in their own terminal and approve access in the browser themselves (see [signing in](help:signing-in)).
/// 4. Then call the API: `sesame api <service> <path>`.
/// 5. When the person wants a platform sesame does not know, run `sesame provider guide` and follow it.
///
/// ## Rules to know first
///
/// - Never ask for a client secret or a token in the chat: the person runs `sesame client` (or `sesame login --token`) in their own terminal, which prompts for it.
/// - stdout is not one JSON object: `sesame api` prints the API's answer as it came (pretty-printed on a terminal), `sesame token` the token, `sesame provider show` JSON, and the other commands text. What sesame says goes to stderr; a failure is one line there starting `sesame:` and a non-zero exit.
/// - `sesame api` and `sesame token` take a token handed in the environment before the stored one (see [handed tokens](help:handed-token)).
#[derive(Parser)]
#[command(
    name = "sesame",
    version = sesame_service::VERSION,
    disable_help_subcommand = true,
    verbatim_doc_comment
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(flatten)]
    Request(Command),
    /// Show one topic of this manual, or all of it.
    ///
    /// `sesame help <topic>` shows a topic, `sesame help all` the whole manual, every command and topic in full; without a topic it shows what `sesame --help` does. An unknown topic is a usage error naming the topics.
    #[command(next_help_heading = groups::AGENT, verbatim_doc_comment)]
    Help {
        /// The topic, such as `signing-in`, or `all`.
        #[arg(verbatim_doc_comment)]
        topic: Option<String>,
    },
}

/// The commands `handle` answers.
#[derive(Subcommand)]
enum Command {
    /// List the providers and their services, and where you stand with each.
    ///
    /// Run it first. It prints one line per provider, then one per service of it, indented: the name, whether a client is stored and you are signed in, where the token comes from, the next step (`next: sesame setup jira`), and what it is. Reads the store; with the 1Password store it syncs its local copy first.
    #[command(next_help_heading = groups::AGENT, verbatim_doc_comment)]
    Providers,
    /// Add, change, show or remove a provider definition.
    ///
    /// Definitions are stored in `sesame.db`, or the 1Password vault of `{const:VAULT_VAR}`. A built-in provider's fields you did not `set` follow each new version of sesame.
    #[command(next_help_heading = groups::AGENT, verbatim_doc_comment)]
    Provider {
        #[command(subcommand)]
        cmd: Box<ProviderCmd>,
    },
    /// Move what sesame keeps from one store to another.
    #[command(next_help_heading = groups::PERSON, verbatim_doc_comment)]
    Store {
        #[command(subcommand)]
        cmd: StoreCmd,
    },
    /// Print the steps to register a provider's OAuth app and get to a working login.
    ///
    /// Run it for a provider `sesame providers` shows with `no client`, and walk the person through the steps; it writes nothing.
    #[command(next_help_heading = groups::AGENT, verbatim_doc_comment)]
    Setup {
        /// A provider, or a service of one.
        #[arg(verbatim_doc_comment)]
        provider: String,
    },
    /// Store your own OAuth client (app) to sign in to a provider with.
    ///
    /// It takes the place of the built-in one where the provider has one (github); `--reset` forgets it. Without `--secret-stdin` or `--no-secret` it prompts for the client secret with hidden input: the person runs it, never the chat (see [signing in](help:signing-in)).
    #[command(next_help_heading = groups::PERSON, verbatim_doc_comment)]
    Client {
        /// A provider, or a service of one.
        #[arg(verbatim_doc_comment)]
        provider: String,
        /// The client's id, from the provider's app page.
        #[arg(long, required_unless_present = "reset", verbatim_doc_comment)]
        client_id: Option<String>,
        /// Read the client secret from stdin instead of prompting.
        #[arg(long, verbatim_doc_comment)]
        secret_stdin: bool,
        /// The client has no secret (public client with PKCE).
        #[arg(long, conflicts_with = "secret_stdin", verbatim_doc_comment)]
        no_secret: bool,
        /// Forget your stored client: login goes back to the built-in one, if any.
        #[arg(long, conflicts_with_all = ["client_id", "secret_stdin", "no_secret"], verbatim_doc_comment)]
        reset: bool,
    },
    /// Sign in through the provider's OAuth page and store the token.
    ///
    /// A provider with a device endpoint (github) prints a code to enter on its page instead. For a service (gmail), it signs in to its provider asking for the scopes already granted and the service's: the one token then covers both. `--token` stores a token you paste instead. The person runs it and approves access themselves (see [signing in](help:signing-in)).
    #[command(next_help_heading = groups::PERSON, verbatim_doc_comment)]
    Login {
        /// A provider, or a service of one.
        #[arg(verbatim_doc_comment)]
        provider: String,
        /// Store a token you got another way (e.g. from the provider's app page) instead of the OAuth login; asks for it with hidden input. It has no refresh: when it stops working, paste a new one.
        #[arg(long, conflicts_with_all = ["scopes", "no_browser", "browser", "site"], verbatim_doc_comment)]
        token: bool,
        /// Like --token, reading the token from stdin.
        #[arg(long, conflicts_with_all = ["token", "scopes", "no_browser", "browser", "site"], verbatim_doc_comment)]
        token_stdin: bool,
        /// Scope to ask for instead of the defaults; repeatable.
        #[arg(long = "scope", verbatim_doc_comment)]
        scopes: Vec<String>,
        /// Print the URL only; do not try to open a browser.
        #[arg(long, verbatim_doc_comment)]
        no_browser: bool,
        /// Sign in through the loopback redirect even when the provider offers the device flow (needs the client secret where the provider does).
        #[arg(long, verbatim_doc_comment)]
        browser: bool,
        /// Which site to use when the login reaches several (Jira).
        #[arg(long, verbatim_doc_comment)]
        site: Option<String>,
    },
    /// Forget the stored token.
    ///
    /// It forgets the token of the provider and so of all its services, in the store only: the grant on the provider's side stays.
    #[command(next_help_heading = groups::AGENT, verbatim_doc_comment)]
    Logout {
        /// A provider, or a service of one.
        #[arg(verbatim_doc_comment)]
        provider: String,
    },
    /// Print a valid access token, refreshing it if needed (for curl and scripts), or the token handed in the environment.
    ///
    /// It prints the token alone on one line, or with `--json` one JSON object. A token handed in the environment is printed as it is, never refreshed (see [handed tokens](help:handed-token)).
    #[command(next_help_heading = groups::AGENT, verbatim_doc_comment)]
    Token {
        /// A provider, or a service of one.
        #[arg(verbatim_doc_comment)]
        provider: String,
        /// Print one JSON line, `{"access_token": "…", "expires_at": <unix seconds>}`, instead of the token alone; `expires_at` is null when sesame knows no expiry (a pasted token, a handed one).
        #[arg(long, verbatim_doc_comment)]
        json: bool,
        /// Refresh the stored token first where it expires within these seconds ({const:MIN_LIFE} without it), for a holder that hands it on and needs it to last. The provider's new token is printed even where it lasts less: its expiry (`--json`) says how long. A handed token is printed as it is.
        #[arg(long, value_name = "SECONDS", verbatim_doc_comment)]
        min_life: Option<u64>,
    },
    /// Call the API with the provider's stored token, or one handed in the environment.
    ///
    /// The path is resolved under the API base; a full URL is sent only to a host the provider lists. On a 401 the stored token is refreshed and the call made once more; on a 403 for want of a scope it says which login adds it. The answer goes to stdout as it came, pretty-printed on a terminal; the status line goes to stderr when it is an error or with `-i`. It exits non-zero when the API answered an error status, or an error field the provider names (GraphQL `errors`). A token handed in the environment is used as it is (see [handed tokens](help:handed-token)).
    #[command(next_help_heading = groups::AGENT, verbatim_doc_comment)]
    Api(ApiArgs),
}

#[derive(Subcommand)]
enum StoreCmd {
    /// Copy every client, token and provider field in sesame.db into the 1Password vault of `{const:VAULT_VAR}`, then rename sesame.db (not delete it).
    ///
    /// Overwrites nothing: what the vault already holds for a provider is reported as a conflict. Run it again to go on after a run cut short; once everything is copied it writes nothing.
    #[command(verbatim_doc_comment)]
    Migrate,
}

#[derive(Subcommand)]
enum ProviderCmd {
    /// Add a provider; the flags marked (required) must be given.
    ///
    /// It refuses an invalid value, or a fixed `--redirect-port` another provider already uses, before writing anything. Next: `sesame setup <name>`.
    #[command(verbatim_doc_comment)]
    Add {
        /// The provider's name, used on the command line.
        #[arg(verbatim_doc_comment)]
        name: String,
        #[command(flatten)]
        fields: FieldFlags,
    },
    /// Change a provider's fields; a repeatable flag replaces its whole list.
    ///
    /// For a built-in provider only the changed fields are stored: the rest follows each new sesame version. It refuses an invalid value before writing anything.
    #[command(verbatim_doc_comment)]
    Set {
        /// The provider's name.
        #[arg(verbatim_doc_comment)]
        name: String,
        #[command(flatten)]
        fields: FieldFlags,
    },
    /// Print the definition in force as JSON, each field marked `built-in`, `user` or `default`.
    #[command(verbatim_doc_comment)]
    Show {
        /// The provider's name.
        #[arg(verbatim_doc_comment)]
        name: String,
    },
    /// Remove a provider you added, or your changes to a built-in one.
    #[command(verbatim_doc_comment)]
    Rm {
        /// The provider's name.
        #[arg(verbatim_doc_comment)]
        name: String,
    },
    /// How to connect a platform sesame does not know: the steps and the questions to answer from its docs, one per field.
    ///
    /// Written for an AI: run it and follow it when the person wants a platform sesame does not know. Its answer is its output, on stdout; it writes nothing.
    #[command(verbatim_doc_comment)]
    Guide,
    /// Read a platform's OAuth metadata (RFC 8414, OpenID Connect) and print a draft `sesame provider add`.
    ///
    /// Takes a domain, an issuer or a metadata URL; writes nothing. The draft holds only what the metadata says: `sesame provider guide` says how to find the rest.
    #[command(verbatim_doc_comment)]
    Discover {
        /// A domain, an OAuth issuer, or a metadata URL.
        #[arg(verbatim_doc_comment)]
        url: String,
    },
    /// Print the `sesame provider add` command that makes this definition again.
    #[command(verbatim_doc_comment)]
    Export {
        /// The provider's name.
        #[arg(verbatim_doc_comment)]
        name: String,
    },
}

/// The arguments of `sesame api`.
#[derive(clap::Args)]
struct ApiArgs {
    /// A provider, or a service of one (`gmail`), whose API base paths are under.
    #[arg(verbatim_doc_comment)]
    provider: String,
    /// Path under the API base, or a full URL on one of the provider's hosts.
    #[arg(verbatim_doc_comment)]
    path: String,
    /// The HTTP method: GET, or POST when `-d` is given.
    #[arg(short = 'X', long, verbatim_doc_comment)]
    method: Option<String>,
    /// Header `Name: value`; repeatable. One the provider sends on every call (`--api-header`) is replaced by the one of that name.
    #[arg(short = 'H', long = "header", verbatim_doc_comment)]
    headers: Vec<String>,
    /// Request body; `@file` reads a file, `@-` reads stdin. Implies POST.
    #[arg(short = 'd', long, verbatim_doc_comment)]
    data: Option<String>,
    /// Print the status line and response headers to stderr.
    #[arg(short = 'i', long, verbatim_doc_comment)]
    include: bool,
}

impl From<Command> for Request {
    fn from(command: Command) -> Request {
        match command {
            Command::Providers => Request::Providers,
            Command::Provider { cmd } => Request::Provider(match *cmd {
                ProviderCmd::Add { name, fields } => ProviderCommand::Add {
                    name,
                    fields: fields.0,
                },
                ProviderCmd::Set { name, fields } => ProviderCommand::Set {
                    name,
                    fields: fields.0,
                },
                ProviderCmd::Show { name } => ProviderCommand::Show { name },
                ProviderCmd::Rm { name } => ProviderCommand::Rm { name },
                ProviderCmd::Guide => ProviderCommand::Guide,
                ProviderCmd::Discover { url } => ProviderCommand::Discover { url },
                ProviderCmd::Export { name } => ProviderCommand::Export { name },
            }),
            Command::Store {
                cmd: StoreCmd::Migrate,
            } => Request::Store(StoreCommand::Migrate),
            Command::Setup { provider } => Request::Setup { provider },
            Command::Client {
                provider,
                client_id,
                secret_stdin,
                no_secret,
                reset,
            } => Request::Client {
                provider,
                client_id,
                secret_stdin,
                no_secret,
                reset,
            },
            Command::Login {
                provider,
                token,
                token_stdin,
                scopes,
                no_browser,
                browser,
                site,
            } => Request::Login {
                provider,
                token,
                token_stdin,
                scopes,
                no_browser,
                browser,
                site,
            },
            Command::Logout { provider } => Request::Logout { provider },
            Command::Token {
                provider,
                json,
                min_life,
            } => Request::Token {
                provider,
                json,
                min_life,
            },
            Command::Api(ApiArgs {
                provider,
                path,
                method,
                headers,
                data,
                include,
            }) => Request::Api(Call {
                provider,
                path,
                method,
                headers,
                data,
                include,
            }),
        }
    }
}

/// Parses `args`, has the command answered and prints its answer: the
/// binary's whole run, `main.rs` its one caller.
pub fn main(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    sesame_service::take_token();
    let answer = match parse(args.into_iter().collect()).cmd {
        Cmd::Request(command) => sesame_service::handle(command.into()),
        Cmd::Help { topic } => Answer::Printed {
            stdout: help::answer(topic.as_deref()).unwrap_or_else(|e| e.exit()),
        },
    };
    print(answer).unwrap_or_else(|e| fail(&e.to_string()))
}

/// Parse without the manual when the line parses; `--help`, `-h` and a line
/// clap refuses go through the manual, so every help answer and usage error
/// is its text.
fn parse(args: Vec<OsString>) -> Cli {
    Cli::try_parse_from(&args).unwrap_or_else(|_| {
        let command = help::manual()
            .clap()
            .expect("checked by the_manual_is_whole");
        command
            .try_get_matches_from(&args)
            .and_then(|m| Cli::from_arg_matches(&m))
            .unwrap_or_else(|e| e.exit())
    })
}

/// Prints `answer`; its exit code.
fn print(answer: Answer) -> std::io::Result<ExitCode> {
    let mut out = std::io::stdout().lock();
    let code = match answer {
        Answer::Printed { stdout } => {
            out.write_all(stdout.as_bytes())?;
            ExitCode::SUCCESS
        }
        Answer::Done { stderr } => {
            eprintln!("{stderr}");
            ExitCode::SUCCESS
        }
        Answer::Called { body, ok, error } => {
            let terminal = out.is_terminal();
            out.write_all(&printed(&body, terminal))?;
            match error {
                Some(e) => fail(&e),
                None if ok => ExitCode::SUCCESS,
                None => ExitCode::FAILURE,
            }
        }
        Answer::Refused { error } => fail(&error),
    };
    out.flush()?;
    Ok(code)
}

fn fail(error: &str) -> ExitCode {
    eprintln!("sesame: {error}");
    ExitCode::FAILURE
}

/// An answer as stdout gets it: as it came, or, JSON on a terminal, indented.
fn printed(answer: &[u8], terminal: bool) -> Cow<'_, [u8]> {
    match serde_json::from_slice::<serde_json::Value>(answer) {
        Ok(v) if terminal => format!("{v:#}\n").into_bytes().into(),
        _ => answer.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_tree_is_well_formed() {
        <Cli as clap::CommandFactory>::command().debug_assert();
    }

    #[test]
    fn json_is_indented_on_a_terminal_only() {
        let json = br#"{"me":"felix"}"#;
        assert_eq!(*printed(json, true), *b"{\n  \"me\": \"felix\"\n}\n");
        assert_eq!(*printed(json, false), *json);
        assert_eq!(*printed(b"not json", true), *b"not json");
    }
}
