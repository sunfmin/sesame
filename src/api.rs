//! `sesame api`: one call to a provider's API with its token. It resolves the
//! path under the API base (refusing hosts the provider does not list), sends
//! the request, refreshes and retries once on a 401, says which login adds a
//! missing scope on a 403, and prints the answer.

use crate::oauth;
use crate::providers::Target;
use crate::refresh;
use crate::source::{self, Refused};
use crate::store::{Store, Token};
use crate::wire;
use std::borrow::Cow;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;

/// The arguments of `sesame api`.
#[derive(clap::Args)]
pub struct Call {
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

impl Call {
    /// Make the call and print the answer to stdout; failure when the API
    /// answered with an error status or an error field.
    pub fn run(self) -> Result<ExitCode, String> {
        let Call {
            provider,
            path,
            method,
            headers,
            data,
            include,
        } = self;
        let (name, path, headers) = (provider.as_str(), path.as_str(), headers.as_slice());
        let (t, source) = source::find(name, Store::open)?;
        let p = &t.p;
        let mut token = source.token(&t, refresh::MIN_LIFE)?;
        let url = wire::api_url(t.api_base(), p, &token, path)?;
        let body = wire::api_body(data.as_deref(), std::io::stdin())?;
        let method = method.unwrap_or_else(|| if body.is_some() { "POST" } else { "GET" }.into());
        let method = reqwest::Method::from_bytes(method.to_uppercase().as_bytes())
            .map_err(|e| e.to_string())?;
        let headers = wire::api_headers(p, headers, body.is_some())?;
        let http = oauth::http();
        let send = |token: &Token| {
            let mut req = http
                .request(method.clone(), url.clone())
                .bearer_auth(&token.access_token);
            for (k, v) in &headers {
                req = req.header(k, v);
            }
            if let Some(b) = &body {
                req = req.body(b.clone());
            }
            req.send().map_err(|e| format!("{url}: {e}"))
        };
        let mut resp = send(&token)?;
        let mut tell = None;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            match source.refused(&t, &token)? {
                Refused::Retry(new) => {
                    token = new;
                    resp = send(&token)?;
                }
                Refused::Tell(words) => tell = Some(words),
            }
        }
        let status = resp.status();
        if include || !status.is_success() {
            eprintln!("{:?} {status}", resp.version());
            if include {
                for (k, v) in resp.headers() {
                    eprintln!("{k}: {}", v.to_str().unwrap_or("<binary>"));
                }
            }
        }
        let challenge = resp
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let bytes = resp.bytes().map_err(|e| e.to_string())?;
        if let Some(words) = tell {
            eprintln!("{words}");
        }
        if status == reqwest::StatusCode::FORBIDDEN && wire::lacks_scope(&challenge, &bytes) {
            eprintln!("{}", scope_hint(&t, &url));
        }
        let mut out = std::io::stdout().lock();
        let terminal = out.is_terminal();
        out.write_all(&printed(&bytes, terminal))
            .map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Ok(ExitCode::FAILURE);
        }
        if let Some(f) = wire::error_in(p, &bytes) {
            eprintln!("sesame: the answer carries `{f}`: the call failed despite {status}");
            return Ok(ExitCode::FAILURE);
        }
        Ok(ExitCode::SUCCESS)
    }
}

/// An answer as stdout gets it: as it came, or, JSON on a terminal, indented.
fn printed(answer: &[u8], terminal: bool) -> Cow<'_, [u8]> {
    match serde_json::from_slice::<serde_json::Value>(answer) {
        Ok(v) if terminal => format!("{v:#}\n").into_bytes().into(),
        _ => answer.into(),
    }
}

/// The next step for a call refused for want of a scope: log in to the service
/// it was made through, or to the one whose API base the URL is under.
fn scope_hint(t: &Target, url: &url::Url) -> String {
    let service = t.service.clone().or_else(|| {
        t.p.services
            .iter()
            .find(|(_, s)| url.as_str().starts_with(s.api_base.trim_end_matches('/')))
            .map(|(n, _)| n.clone())
    });
    match service {
        Some(s) => format!(
            "sesame: the `{}` token lacks a scope this call needs; run `sesame login {s}` to add the scopes of `{s}`",
            t.provider
        ),
        None => format!(
            "sesame: the `{p}` token lacks a scope this call needs; run `sesame login {p} --scope <scope>` with every scope it needs",
            p = t.provider
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_indented_on_a_terminal_only() {
        let json = br#"{"me":"felix"}"#;
        assert_eq!(*printed(json, true), *b"{\n  \"me\": \"felix\"\n}\n");
        assert_eq!(*printed(json, false), *json);
        assert_eq!(*printed(b"not json", true), *b"not json");
    }

    /// No service's API base holds the URL: no login is known to add the
    /// scope, so the person names it.
    #[test]
    fn a_scope_no_service_adds_is_asked_for_by_name() {
        let t = Target {
            provider: "google".into(),
            p: crate::providers::built_in("google"),
            service: None,
        };
        let url = url::Url::parse("https://www.googleapis.com/oauth2/v3/userinfo").unwrap();
        assert_eq!(
            scope_hint(&t, &url),
            "sesame: the `google` token lacks a scope this call needs; run `sesame login google --scope <scope>` with every scope it needs"
        );
    }
}
