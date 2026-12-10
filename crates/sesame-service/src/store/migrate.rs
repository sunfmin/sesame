//! `sesame store migrate`: copies `sesame.db` into the 1Password vault the
//! environment selects, so switching the vault on keeps the logins.
//!
//! Never overwrites: what the vault already holds for a provider is either the
//! same (copied before: nothing to write) or a conflict, reported and left as
//! it is. One write for all provider fields and one per provider's login, each
//! only where something is missing, so a run cut short (the service account's
//! write budget, an error) goes on where it stopped when run again. Only when
//! everything is in the vault is `sesame.db` renamed, not deleted.
use super::sqlite;
use super::vault::{TOKEN_VAR, VAULT_VAR, Vault};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Says what it copied as it goes, and answers how the move ended.
pub fn migrate() -> Result<String, String> {
    let Some(vault) = Vault::from_env(false)? else {
        return Err(format!(
            "`sesame store migrate` copies sesame.db into a 1Password vault, but {VAULT_VAR} is \
             not set: set it to the vault's name and {TOKEN_VAR} to the token of a service \
             account that can read and write that vault (README, \"Keeping logins in 1Password\")"
        ));
    };
    migrate_at(&vault, &sqlite::path(), &mut |m| eprintln!("{m}"))
}

/// Where a run says what it copied and what conflicts, a line at a time.
type Say<'a> = &'a mut dyn FnMut(String);

/// `migrate`, copying the sesame.db at `path` into `vault`.
fn migrate_at(vault: &Vault, path: &Path, say: Say) -> Result<String, String> {
    if !path.exists() {
        return Ok(format!(
            "There is no {}: nothing to copy into the 1Password vault `{}`.",
            path.display(),
            vault.name()
        ));
    }
    let conflicts = {
        let db = sqlite::Sqlite::open_at(path.to_path_buf())?;
        // What the vault holds, not what this machine's copy last saw of it:
        // a conflict another machine just made is still one.
        vault.locked(|| {
            vault.sync()?;
            copy(&db, vault, say)
        })?
    };
    if !conflicts.is_empty() {
        return Err(format!(
            "kept {} as it is: the vault already holds something else for {}. For each, keep \
             either: sesame.db's, by archiving that in 1Password (`sesame.<provider>`, or the \
             provider's field in `sesame-providers`); or the vault's, by removing it from \
             sesame.db with `{VAULT_VAR}= sesame logout <provider>`, `{VAULT_VAR}= sesame client \
             <provider> --reset` or `{VAULT_VAR}= sesame provider rm <provider>`. Then run \
             `sesame store migrate` again.",
            path.display(),
            conflicts.join(", ")
        ));
    }
    let moved = retire(path)?;
    let dir = path.parent().unwrap_or(Path::new("."));
    Ok(format!(
        "Everything in sesame.db is in the 1Password vault `{v}`; moved sesame.db to {m}.\n\
         It still holds your clients and tokens in plaintext. Once sesame works from the vault, \
         delete it: rm {m}\n\
         To go back to sesame.db: unset {VAULT_VAR} and mv {m} {d}",
        v = vault.name(),
        m = moved.display(),
        d = dir.join("sesame.db").display(),
    ))
}

/// Copies what the vault lacks; the conflicts, as `what (provider)`.
fn copy(db: &sqlite::Sqlite, vault: &Vault, say: Say) -> Result<Vec<String>, String> {
    let mut conflicts = Vec::new();
    let stopped = |done: usize, e: String| {
        format!(
            "{e}\nStopped after copying {done} item(s); sesame.db is kept. Run \
             `sesame store migrate` again to go on from here."
        )
    };
    let mut done = 0;

    // Provider fields: one write for all of them.
    let have = vault.provider_fields().map_err(|e| stopped(done, e))?;
    let mut add = BTreeMap::new();
    for (provider, fields) in db.provider_fields()? {
        match have.get(&provider) {
            _ if fields.is_empty() => {}
            None => {
                add.insert(provider, fields);
            }
            Some(h) if *h == fields => {}
            Some(_) => {
                say(format!(
                    "Conflict: the vault holds other provider fields for `{provider}`."
                ));
                conflicts.push(format!("the provider fields of `{provider}`"));
            }
        }
    }
    if !add.is_empty() {
        vault
            .save_many_provider_fields(&add)
            .map_err(|e| stopped(done, e))?;
        let names: Vec<&str> = add.keys().map(String::as_str).collect();
        say(format!(
            "Copied the provider fields of {}.",
            names.join(", ")
        ));
        done += 1;
    }

    // Clients and tokens: one write per provider.
    for provider in db.logins()? {
        let client = db.client(&provider)?.and_then(|c| vault.as_kept_client(&c));
        let token = db.token(&provider)?.and_then(|t| vault.as_kept_token(&t));
        let in_vault = (|| Ok((vault.client(&provider)?, vault.token(&provider)?)))()
            .map_err(|e: String| stopped(done, e))?;
        let (vc, vt) = in_vault;
        let mut clash = Vec::new();
        if client.is_some() && vc.is_some() && vc != client {
            clash.push("client");
        }
        if token.is_some() && vt.is_some() && vt != token {
            clash.push("token");
        }
        if !clash.is_empty() {
            let what = clash.join(" and ");
            say(format!(
                "Conflict: the vault holds another {what} for `{provider}`."
            ));
            conflicts.push(format!("the {what} of `{provider}`"));
            continue;
        }
        let client = client.filter(|_| vc.is_none());
        let token = token.filter(|_| vt.is_none());
        if client.is_none() && token.is_none() {
            continue;
        }
        vault
            .save_login(&provider, client.as_ref(), token.as_ref())
            .map_err(|e| stopped(done, e))?;
        let what = match (&client, &token) {
            (Some(_), Some(_)) => "client and token",
            (Some(_), None) => "client",
            _ => "token",
        };
        say(format!("Copied the `{provider}` {what}."));
        done += 1;
    }
    if done == 0 && conflicts.is_empty() {
        say(format!(
            "The vault `{}` already holds all of sesame.db.",
            vault.name()
        ));
    }
    Ok(conflicts)
}

/// Renames `sesame.db` to `sesame.db.migrated-<date>` (`-2`, … if taken).
fn retire(path: &Path) -> Result<PathBuf, String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let base = format!("{}.migrated-{}", path.display(), date(secs));
    let to = (1..)
        .map(|n| match n {
            1 => PathBuf::from(&base),
            n => PathBuf::from(format!("{base}-{n}")),
        })
        .find(|p| !p.exists())
        .expect("a free name");
    std::fs::rename(path, &to).map_err(|e| format!("moving {}: {e}", path.display()))?;
    Ok(to)
}

/// `YYYY-MM-DD` (UTC) of Unix seconds.
fn date(secs: u64) -> String {
    // Howard Hinnant's civil_from_days.
    let z = (secs / 86400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No sesame.db: nothing to copy, so nothing made, moved or asked of
    /// 1Password.
    #[test]
    fn without_sesame_db_makes_nothing_and_asks_the_vault_nothing() {
        let root = std::env::temp_dir().join(format!("sesame-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (op, dir) = (root.join("1password"), root.join("config"));
        std::fs::create_dir_all(&op).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let vault = super::super::vault::on_stand_in(&op, dir.clone(), None);
        let listing = |d: &Path| {
            let mut names: Vec<_> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let (before_op, before_dir) = (listing(&op), listing(&dir));

        let path = dir.join("sesame.db");
        assert_eq!(
            migrate_at(&vault, &path, &mut |_| {}).unwrap(),
            format!(
                "There is no {}: nothing to copy into the 1Password vault `v`.",
                path.display()
            )
        );
        assert_eq!(listing(&dir), before_dir);
        assert_eq!(listing(&op), before_op, "1Password was called");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A write 1Password refuses (its rate limit) stops the copy, saying how
    /// far it got and to run it again, and keeps sesame.db where it is: the
    /// provider fields' write, and a login's.
    #[test]
    fn a_refused_write_stops_and_keeps_sesame_db() {
        let fields = |db: &sqlite::Sqlite| {
            let f = serde_json::json!({"api_base": "https://x.example"});
            db.save_provider_fields("x", f.as_object().unwrap())
                .unwrap();
        };
        let login = |db: &sqlite::Sqlite| {
            let t = crate::store::Token {
                access_token: "a".into(),
                refresh_token: None,
                expires_at: None,
                scope: None,
                resource_id: None,
                resource_name: None,
                pasted: true,
                account: None,
            };
            db.save_token("github", &t).unwrap();
        };
        // What the case is, and what it puts in sesame.db.
        type Case<'a> = (&'a str, &'a dyn Fn(&sqlite::Sqlite));
        let cases: [Case; 2] = [("fields", &fields), ("login", &login)];
        for (what, fill) in cases {
            let root = std::env::temp_dir()
                .join(format!("sesame-migrate-stop-{what}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let (op, dir) = (root.join("1password"), root.join("config"));
            std::fs::create_dir_all(&op).unwrap();
            let path = dir.join("sesame.db");
            fill(&sqlite::Sqlite::open_at(path.clone()).unwrap());

            let vault = super::super::vault::on_stand_in(&op, dir, Some("over-budget"));
            let e = migrate_at(&vault, &path, &mut |_| {}).unwrap_err();
            assert!(
                e.contains("Stopped after copying 0 item(s); sesame.db is kept")
                    && e.contains("`sesame store migrate` again"),
                "{what}: {e}"
            );
            assert!(path.exists(), "{what}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// Provider fields the vault holds otherwise are a conflict: named,
    /// left as the vault has them, and sesame.db kept.
    #[test]
    fn other_provider_fields_in_the_vault_are_a_conflict() {
        let root =
            std::env::temp_dir().join(format!("sesame-migrate-fields-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (op, dir) = (root.join("1password"), root.join("config"));
        std::fs::create_dir_all(&op).unwrap();
        let path = dir.join("sesame.db");
        let fields = |base: &str| {
            serde_json::json!({ "api_base": base })
                .as_object()
                .unwrap()
                .clone()
        };
        sqlite::Sqlite::open_at(path.clone())
            .unwrap()
            .save_provider_fields("x", &fields("https://db.example"))
            .unwrap();
        let vault = super::super::vault::on_stand_in(&op, dir, None);
        vault
            .save_provider_fields("x", &fields("https://vault.example"))
            .unwrap();

        let e = migrate_at(&vault, &path, &mut |_| {}).unwrap_err();
        assert!(e.contains("the provider fields of `x`"), "{e}");
        assert_eq!(
            vault.provider_fields().unwrap()["x"],
            fields("https://vault.example")
        );
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Each login copied is said as what it held: client and token, client,
    /// or token; then sesame.db is moved aside.
    #[test]
    fn each_copied_login_is_named_by_what_it_held() {
        let root = std::env::temp_dir().join(format!("sesame-migrate-said-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (op, dir) = (root.join("1password"), root.join("config"));
        std::fs::create_dir_all(&op).unwrap();
        let path = dir.join("sesame.db");
        let client = crate::store::Client {
            client_id: "id".into(),
            client_secret: None,
        };
        let token = crate::store::Token {
            access_token: "a".into(),
            refresh_token: None,
            expires_at: None,
            scope: None,
            resource_id: None,
            resource_name: None,
            pasted: true,
            account: None,
        };
        {
            let db = sqlite::Sqlite::open_at(path.clone()).unwrap();
            db.save_client("both", &client).unwrap();
            db.save_token("both", &token).unwrap();
            db.save_client("cli", &client).unwrap();
            db.save_token("tok", &token).unwrap();
        }
        let vault = super::super::vault::on_stand_in(&op, dir, None);

        let mut said = Vec::new();
        migrate_at(&vault, &path, &mut |m| said.push(m)).unwrap();
        assert_eq!(
            said,
            [
                "Copied the `both` client and token.",
                "Copied the `cli` client.",
                "Copied the `tok` token.",
            ]
        );
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn date_of_unix_seconds() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(951_782_400), "2000-02-29");
        assert_eq!(date(1_795_132_800), "2026-11-20");
    }
}
