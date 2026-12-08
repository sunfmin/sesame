//! Each command as data: what the binary asks (`Request`) and what it prints
//! (`Answer`). A `Request` holds what the command line said, never a secret:
//! a secret is read by the command that stores it.
use serde_json::{Map, Value};

/// One command, its arguments as clap checked them.
pub enum Request {
    Providers,
    Provider(ProviderCommand),
    Store(StoreCommand),
    Setup {
        provider: String,
    },
    Client {
        provider: String,
        client_id: Option<String>,
        secret_stdin: bool,
        no_secret: bool,
        reset: bool,
    },
    Login {
        provider: String,
        token: bool,
        token_stdin: bool,
        scopes: Vec<String>,
        no_browser: bool,
        browser: bool,
        site: Option<String>,
    },
    Logout {
        provider: String,
    },
    Token {
        provider: String,
        json: bool,
        min_life: Option<u64>,
    },
    Api(Call),
}

/// One call to a provider's API.
pub struct Call {
    pub provider: String,
    pub path: String,
    pub method: Option<String>,
    pub headers: Vec<String>,
    pub data: Option<String>,
    pub include: bool,
}

pub enum ProviderCommand {
    Add {
        name: String,
        fields: Map<String, Value>,
    },
    Set {
        name: String,
        fields: Map<String, Value>,
    },
    Show {
        name: String,
    },
    Rm {
        name: String,
    },
    Guide,
    Discover {
        url: String,
    },
    Export {
        name: String,
    },
}

pub enum StoreCommand {
    Migrate,
}

/// What a command ends with. What it says on the way (a login's URL, a
/// warning, an API's status line) it has written to stderr.
pub enum Answer {
    /// An API's answer, as it came; a failed call may have an `error` to say
    /// after it.
    Called {
        body: Vec<u8>,
        ok: bool,
        error: Option<String>,
    },
    /// Text for stdout.
    Printed {
        stdout: String,
    },
    /// What a write did, for stderr.
    Done {
        stderr: String,
    },
    Refused {
        error: String,
    },
}
