//! Apps that may use the vault through the MCP server.
use crate::api_keys::{self, now, Access};
use crate::storage::VaultData;
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub type Permissions = BTreeMap<String, Access>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    pub id: String,
    /// Chosen by the app itself, so it proves nothing.
    pub name: String,
    pub permissions: Permissions,
    pub expires_at: Option<i64>,
    pub connected_at: i64,
    pub last_used_at: Option<i64>,
    pub client_hash: String,
    pub token_hash: String,
}

/// Who sent an MCP request.
pub struct Caller {
    pub permissions: Permissions,
    /// `None` for an API key from an older version.
    pub connection: Option<Connection>,
}

pub fn hash(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

pub fn authenticate(token: &str, data: &VaultData) -> Result<Caller> {
    let token_hash = hash(token);
    let Some(connection) = data
        .connections
        .values()
        .find(|connection| connection.token_hash == token_hash)
    else {
        return Ok(Caller {
            permissions: api_keys::authenticate_data(token, data)?.permissions,
            connection: None,
        });
    };
    if let Some(end) = connection.expires_at {
        if end <= now()? {
            return Err(anyhow!("access ended"));
        }
    }
    Ok(Caller {
        permissions: connection.permissions.clone(),
        connection: Some(connection.clone()),
    })
}

pub fn check_permissions(permissions: &Permissions, data: &VaultData) -> Result<()> {
    if permissions.is_empty() {
        return Err(anyhow!("Choose at least one group."));
    }
    match permissions
        .keys()
        .find(|group| !data.groups.contains_key(*group))
    {
        Some(group) => Err(anyhow!("The group {group} no longer exists.")),
        None => Ok(()),
    }
}

pub fn expiry_after(days: Option<u32>) -> Result<Option<i64>> {
    days.map(|days| Ok(now()? + i64::from(days.clamp(1, 3650)) * 24 * 60 * 60))
        .transpose()
}

/// For example `development (read), staging (read and write)`.
pub fn describe(permissions: &Permissions) -> String {
    permissions
        .iter()
        .map(|(group, access)| match access {
            Access::ReadOnly => format!("{group} (read)"),
            Access::ReadWrite => format!("{group} (read and write)"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}
