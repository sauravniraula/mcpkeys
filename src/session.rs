use crate::crypto::{decode, encode, VaultKey};
use crate::storage::write_private_file;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const APP_DIR: &str = "rust_keystore";
/// Variables that can hold the vault password. The second is from when MCPKeys
/// was called KS.
pub const PASSWORD_VARIABLES: [&str; 2] = ["MCPKEYS_PASSWORD", "KS_PASSWORD"];

pub fn password_from_env() -> Result<Option<String>> {
    for name in PASSWORD_VARIABLES {
        match std::env::var(name) {
            Ok(password) => return Ok(Some(password)),
            Err(std::env::VarError::NotPresent) => {}
            Err(err) => return Err(err).context(name),
        }
    }
    Ok(None)
}
const SESSION_FILE: &str = "session.json";
const SESSION_TTL_SECONDS: u64 = 12 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    version: u8,
    key: String,
    pub active_group: String,
    expires_at: u64,
}

impl Session {
    pub fn new(key: &VaultKey, active_group: &str) -> Result<Self> {
        Ok(Self {
            version: 1,
            key: encode(key),
            active_group: active_group.to_string(),
            expires_at: now_seconds()? + SESSION_TTL_SECONDS,
        })
    }

    pub fn key(&self) -> Result<VaultKey> {
        if self.version != 1 {
            return Err(anyhow!("unsupported session version {}", self.version));
        }
        if self.expires_at < now_seconds()? {
            return Err(anyhow!("session expired; run `mcpkeys login` again"));
        }

        let decoded = decode(&self.key, "session key")?;
        let key: VaultKey = decoded
            .try_into()
            .map_err(|_| anyhow!("session key has invalid length; run `mcpkeys login` again"))?;
        Ok(key)
    }
}

pub fn load() -> Result<Session> {
    let path = session_path()?;
    let content = fs::read_to_string(&path).context("not logged in; run `mcpkeys login` first")?;
    serde_json::from_str(&content).context("failed to parse session; run `mcpkeys login` again")
}

pub fn save(session: &Session) -> Result<()> {
    save_at_path(&session_path()?, session)
}

fn save_at_path(path: &Path, session: &Session) -> Result<()> {
    let content = serde_json::to_string_pretty(session).context("failed to encode session")?;
    write_private_file(path, content.as_bytes()).context("failed to save session")
}

pub fn clear() -> Result<bool> {
    let path = session_path()?;
    if path.exists() {
        fs::remove_file(&path).context("failed to remove session")?;
        #[cfg(unix)]
        fs::File::open(path.parent().unwrap())
            .and_then(|parent| parent.sync_all())
            .context("failed to sync session directory")?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn session_path() -> Result<PathBuf> {
    let mut path = dirs::config_dir().ok_or_else(|| anyhow!("could not find config directory"))?;
    path.push(APP_DIR);
    path.push(SESSION_FILE);
    Ok(path)
}

fn now_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before Unix epoch")?
        .as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_keys;

    #[test]
    fn session_file_is_private_and_replaced_atomically() {
        let directory =
            std::env::temp_dir().join(format!("ks-session-test-{}", api_keys::new_id()));
        let path = directory.join("session.json");
        let mut session = Session::new(&[0; 32], "default").unwrap();
        save_at_path(&path, &session).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        session.active_group = "work".into();
        save_at_path(&path, &session).unwrap();
        let loaded: Session = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(loaded.active_group, "work");
        fs::remove_dir_all(directory).unwrap();
    }
}
