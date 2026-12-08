//! What sesame decides without touching the world, and each command as data
//! (`command`). Pure: no I/O, the clock
//! arrives as an argument; Flux checks every function, none trusted or
//! ignored (`./verify.sh --gate`).
//!
//! When the stored token is used as it is and when it is refreshed first:
//! `decide` makes every such choice from what the store holds, the time and
//! the refresh mode, and nothing else; the binary's `refresh::valid_token`
//! runs it against the store and the provider's token endpoint.

// Flux's refinements of the standard library. Both are empty outside Flux.
extern crate flux_alloc;
extern crate flux_core;

pub mod command;

/// A stored token, as the store keeps it.
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// Unix seconds.
    pub expires_at: Option<u64>,
    pub scope: Option<String>,
    pub resource_id: Option<String>,
    pub resource_name: Option<String>,
    /// Pasted by the person (`sesame login --token`), not from an OAuth login.
    pub pasted: bool,
    /// Who signed in, from the provider's `identity_url`.
    pub account: Option<String>,
}

/// The least life, in seconds, a stored token is used with: one that expires
/// sooner is refreshed first.
pub const MIN_LIFE: u64 = 60;

/// When `valid_token` refreshes the stored token.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Refresh {
    /// Where it expires within these seconds (never fewer than `MIN_LIFE`).
    Within(u64),
    /// Always: the provider refused it.
    Now,
}

/// How far the store has been read.
#[derive(Debug, PartialEq)]
pub enum Read {
    /// Once, as this machine had it.
    First,
    /// Again, after the store caught up with what other machines wrote;
    /// `before` is the access token the first read found, if any.
    CaughtUp { before: Option<String> },
}

/// What to do with the token a read found.
#[derive(Debug, PartialEq)]
pub enum Step {
    /// Use it as it is.
    Use(Token),
    /// Let the store catch up (another machine may have logged in or
    /// refreshed already), then read again.
    CatchUp,
    /// Refresh it with its refresh token.
    Refresh(Token, String),
    /// There is no token, even after catching up.
    NotLoggedIn,
    /// It must be refreshed and cannot be.
    NoRefreshToken,
}

/// The life a token must have left to be used under `Within(within)`: the
/// seconds asked, never fewer than `MIN_LIFE`.
#[flux_rs::sig(fn(within: u64) -> u64{v: v >= 60 && v >= within && (v == 60 || v == within)})]
pub fn least_life(within: u64) -> u64 {
    if within < MIN_LIFE { MIN_LIFE } else { within }
}

/// Whether a token expiring at `expires_at` still has more than `life`
/// seconds left at `now`: one with exactly `life` left is not.
#[flux_rs::sig(fn(expires_at: u64, now: u64, life: u64) -> bool[expires_at > now + life])]
pub fn lasts(expires_at: u64, now: u64, life: u64) -> bool {
    if expires_at <= now {
        false
    } else {
        expires_at - now > life
    }
}

/// Whether `token` is used as it is under `refresh` at `now`: one with no
/// expiry always is, under `Now` none is.
fn fresh(token: &Token, now: u64, refresh: Refresh) -> bool {
    match refresh {
        Refresh::Now => false,
        Refresh::Within(within) => match token.expires_at {
            None => true,
            Some(e) => lasts(e, now, least_life(within)),
        },
    }
}

/// The one place each refresh rule is decided: given the token `read` found
/// (`None` for none), the time in Unix seconds and the mode, what to do next.
pub fn decide(token: Option<Token>, read: &Read, now: u64, refresh: Refresh) -> Step {
    match read {
        Read::First => match token {
            Some(t) if fresh(&t, now, refresh) => Step::Use(t),
            _ => Step::CatchUp,
        },
        Read::CaughtUp { before } => match token {
            None => Step::NotLoggedIn,
            Some(t) => {
                // For `Now`, any token other than the one refused is new.
                let other = refresh == Refresh::Now && !same(before, &t.access_token);
                if fresh(&t, now, refresh) || other {
                    return Step::Use(t);
                }
                match t.refresh_token.clone() {
                    Some(r) => Step::Refresh(t, r),
                    None => Step::NoRefreshToken,
                }
            }
        },
    }
}

/// Whether the access token the first read found is `access`.
fn same(before: &Option<String>, access: &str) -> bool {
    match before {
        Some(b) => b == access,
        None => false,
    }
}
