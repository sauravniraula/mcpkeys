//! Local, stateless MCP endpoint. A token is validated against the current vault
//! on *every HTTP request*, not merely on initialize or on a tool call. While
//! the vault is locked no token can be validated, and no tool does anything.
use crate::api_keys::{now, Access};
use crate::biometric;
use crate::connections::{authenticate, Caller, Permissions};
use crate::oauth::{self, base_url, ConnectRequest};
use crate::session;
use crate::storage::{LiveVault, UnlockedVault, VaultStore};
use anyhow::{Context, Result};
use axum::{
    body::Body,
    http::{
        header::{AUTHORIZATION, HOST, WWW_AUTHENTICATE},
        HeaderMap, Request, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};
use rmcp::schemars;
use rmcp::{
    handler::server::{tool::Extension, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
    transport::{
        streamable_http_server::{
            session::never::NeverSessionManager, tower::StreamableHttpService,
        },
        StreamableHttpServerConfig,
    },
    ErrorData, ServerHandler,
};
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

pub const DEFAULT_PORT: u16 = 8765;
/// How precisely the vault remembers when an app was last seen.
const LAST_USED_SECONDS: i64 = 60;

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?;
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        None
    } else {
        Some(token)
    }
}

fn allowed(permissions: &Permissions, group: &str, write: bool) -> bool {
    matches!(permissions.get(group), Some(Access::ReadWrite))
        || (!write && matches!(permissions.get(group), Some(Access::ReadOnly)))
}

fn visible_groups<'a>(
    permissions: &Permissions,
    names: impl Iterator<Item = &'a str>,
) -> Vec<&'a str> {
    names
        .filter(|name| allowed(permissions, name, false))
        .collect()
}

/// Called with a line about apps that ask for access or connect.
pub type Notify = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone)]
pub struct ServerState {
    pub vault: LiveVault,
    pub notify: Notify,
    /// Held while the user answers one request.
    pub approving: Arc<tokio::sync::Mutex<()>>,
    requests: Arc<Mutex<BTreeMap<String, ConnectRequest>>>,
}

impl ServerState {
    pub fn new(vault: LiveVault, notify: Notify) -> Self {
        Self {
            vault,
            notify,
            approving: Arc::default(),
            requests: Arc::default(),
        }
    }

    pub fn requests(&self) -> MutexGuard<'_, BTreeMap<String, ConnectRequest>> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

enum Denied {
    /// The token cannot be checked until the user unlocks the vault.
    Locked,
    Unauthorized,
}

fn authenticate_request(
    headers: &HeaderMap,
    state: &ServerState,
) -> Result<(UnlockedVault, Caller), Denied> {
    let token = bearer(headers).ok_or(Denied::Unauthorized)?;
    let vault = state.vault.read().map_err(|_| Denied::Locked)?;
    let caller = authenticate(token, vault.data()).map_err(|_| Denied::Unauthorized)?;
    Ok((vault, caller))
}

async fn require_bearer(
    axum::extract::State(state): axum::extract::State<ServerState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    // Fail closed for *all* requests including initialize, notifications, GET,
    // and tools/list. Never include the token or vault error in an HTTP response.
    match authenticate_request(request.headers(), &state) {
        Ok((_, caller)) => remember_use(&state, &caller),
        // Refusing here would make apps drop a good token or give up on the
        // server. Without the vault they only get the fixed list of tools:
        // every tool checks the token again and says that the vault is locked.
        Err(Denied::Locked) => {}
        Err(Denied::Unauthorized) => {
            let challenge = format!(
                "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
                base_url(request.headers())
            );
            return (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, challenge)]).into_response();
        }
    }
    next.run(request).await
}

/// Failing to save this must not fail the request.
fn remember_use(state: &ServerState, caller: &Caller) {
    let (Some(connection), Ok(now)) = (&caller.connection, now()) else {
        return;
    };
    if connection
        .last_used_at
        .is_none_or(|used| now - used >= LAST_USED_SECONDS)
    {
        let _ = state.vault.update(|vault| {
            vault.change_connection(&connection.id, |saved| saved.last_used_at = Some(now))
        });
    }
}

/// A website could point its own name at 127.0.0.1 to reach this server.
async fn require_local_host(request: Request<Body>, next: Next) -> Response {
    let local = match request.headers().get(HOST).map(|host| host.to_str()) {
        None => true,
        Some(Ok(host)) => {
            let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
            matches!(name, "127.0.0.1" | "localhost")
        }
        Some(Err(_)) => false,
    };
    if local {
        next.run(request).await
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}

#[derive(Clone)]
struct VaultTools {
    state: ServerState,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
struct GroupArg {
    group: String,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
struct SearchArg {
    group: String,
    query: String,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
struct SecretArg {
    group: String,
    key: String,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
struct SetArg {
    group: String,
    key: String,
    value: String,
}

fn result(value: impl Into<String>) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(value.into())])
}

fn tool_error(message: &'static str) -> ErrorData {
    ErrorData::invalid_params(message, None)
}

impl VaultTools {
    fn new(state: ServerState) -> Self {
        Self { state }
    }

    fn vault_and_caller(
        &self,
        parts: &axum::http::request::Parts,
    ) -> Result<(UnlockedVault, Caller), ErrorData> {
        authenticate_request(&parts.headers, &self.state).map_err(|denied| match denied {
            Denied::Locked => {
                tool_error("MCPKeys is locked. Ask the user to unlock it, then try again.")
            }
            Denied::Unauthorized => tool_error("Unauthorized"),
        })
    }

    /// Access is checked again on the vault that gets saved, because it may
    /// have been removed while this change waited for another one.
    fn change<T>(
        &self,
        parts: &axum::http::request::Parts,
        group: &str,
        change: impl FnOnce(&mut UnlockedVault) -> Result<T>,
    ) -> Result<T> {
        let token = bearer(&parts.headers).context("missing bearer token")?;
        self.state.vault.update(|vault| {
            let caller = authenticate(token, vault.data())?;
            if !allowed(&caller.permissions, group, true) {
                anyhow::bail!("group access denied");
            }
            change(vault)
        })
    }

    fn checked_group<'a>(
        &self,
        vault: &'a UnlockedVault,
        caller: &Caller,
        group: &str,
        write: bool,
    ) -> Result<&'a crate::storage::Group, ErrorData> {
        if !allowed(&caller.permissions, group, write) {
            return Err(tool_error("Group access denied"));
        }
        vault
            .data()
            .groups
            .get(group)
            .ok_or_else(|| tool_error("Group not found"))
    }
}

#[tool_router]
impl VaultTools {
    #[tool(description = "List groups this app may use (no secret values)")]
    fn list_groups(
        &self,
        Extension(parts): Extension<axum::http::request::Parts>,
    ) -> Result<CallToolResult, ErrorData> {
        let (vault, caller) = self.vault_and_caller(&parts)?;
        let groups = visible_groups(
            &caller.permissions,
            vault.data().groups.keys().map(String::as_str),
        );
        Ok(result(
            serde_json::to_string(&groups).map_err(|_| tool_error("Serialization failed"))?,
        ))
    }

    #[tool(description = "List secret names in an authorized group; never returns values")]
    fn list_keys(
        &self,
        Parameters(args): Parameters<GroupArg>,
        Extension(parts): Extension<axum::http::request::Parts>,
    ) -> Result<CallToolResult, ErrorData> {
        let (vault, caller) = self.vault_and_caller(&parts)?;
        let group = self.checked_group(&vault, &caller, &args.group, false)?;
        let keys: Vec<&str> = group.secrets.keys().map(String::as_str).collect();
        Ok(result(
            serde_json::to_string(&keys).map_err(|_| tool_error("Serialization failed"))?,
        ))
    }

    #[tool(
        description = "Find case-insensitive matching secret names in an authorized group; never returns values"
    )]
    fn search_keys(
        &self,
        Parameters(args): Parameters<SearchArg>,
        Extension(parts): Extension<axum::http::request::Parts>,
    ) -> Result<CallToolResult, ErrorData> {
        let (vault, caller) = self.vault_and_caller(&parts)?;
        let group = self.checked_group(&vault, &caller, &args.group, false)?;
        let query = args.query.to_lowercase();
        let keys: Vec<&str> = group
            .secrets
            .keys()
            .filter(|name| name.to_lowercase().contains(&query))
            .map(String::as_str)
            .collect();
        Ok(result(
            serde_json::to_string(&keys).map_err(|_| tool_error("Serialization failed"))?,
        ))
    }

    #[tool(description = "Get a secret value from an authorized group")]
    fn get_secret(
        &self,
        Parameters(args): Parameters<SecretArg>,
        Extension(parts): Extension<axum::http::request::Parts>,
    ) -> Result<CallToolResult, ErrorData> {
        let (vault, caller) = self.vault_and_caller(&parts)?;
        self.checked_group(&vault, &caller, &args.group, false)?;
        let value = vault
            .get_in_group(&args.group, &args.key)
            .map_err(|_| tool_error("Cannot read secret"))?
            .ok_or_else(|| tool_error("Secret not found"))?;
        Ok(result(value))
    }

    #[tool(description = "Set a secret in a group with read-write permission")]
    fn set_secret(
        &self,
        Parameters(args): Parameters<SetArg>,
        Extension(parts): Extension<axum::http::request::Parts>,
    ) -> Result<CallToolResult, ErrorData> {
        let (vault, caller) = self.vault_and_caller(&parts)?;
        self.checked_group(&vault, &caller, &args.group, true)?;
        self.change(&parts, &args.group, |vault| {
            vault.set_in_group(&args.group, &args.key, &args.value)
        })
        .map_err(|_| tool_error("Cannot set secret"))?;
        Ok(result("OK"))
    }

    #[tool(description = "Delete a secret in a group with read-write permission")]
    fn delete_secret(
        &self,
        Parameters(args): Parameters<SecretArg>,
        Extension(parts): Extension<axum::http::request::Parts>,
    ) -> Result<CallToolResult, ErrorData> {
        let (vault, caller) = self.vault_and_caller(&parts)?;
        self.checked_group(&vault, &caller, &args.group, true)?;
        let removed = self
            .change(&parts, &args.group, |vault| {
                vault.delete_in_group(&args.group, &args.key)
            })
            .map_err(|_| tool_error("Cannot delete secret"))?;
        Ok(result(removed.to_string()))
    }
}

#[tool_handler]
impl ServerHandler for VaultTools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

pub fn router(state: ServerState) -> Router {
    let factory_state = state.clone();
    let service: StreamableHttpService<VaultTools, NeverSessionManager> =
        StreamableHttpService::new(
            move || Ok(VaultTools::new(factory_state.clone())),
            NeverSessionManager::default().into(),
            StreamableHttpServerConfig::default()
                .with_legacy_session_mode(false)
                .with_json_response(true)
                .enforce_origin_validation(),
        );
    Router::new()
        .nest_service("/mcp", service)
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer,
        ))
        .merge(oauth::router(state))
        .layer(middleware::from_fn(require_local_host))
}

/// A running server. It stops when this is dropped.
pub struct McpServer {
    runtime: Option<tokio::runtime::Runtime>,
    pub port: u16,
}

impl McpServer {
    /// Listen on this computer only, also while the vault is locked. The vault
    /// key is retained only in process memory; every request opens the *current*
    /// encrypted vault file.
    pub fn start(vault: LiveVault, port: u16, notify: Notify) -> Result<Self> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .with_context(|| format!("port {port} is already in use"))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let listener = {
            let _guard = runtime.enter();
            tokio::net::TcpListener::from_std(listener)?
        };
        let router = router(ServerState::new(vault, notify));
        runtime.spawn(async move { axum::serve(listener, router).await });
        Ok(Self {
            runtime: Some(runtime),
            port,
        })
    }
}

impl Drop for McpServer {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Run the server for `mcpkeys start-mcp-server` until the process is stopped.
pub fn start(port: u16) -> Result<()> {
    let store = VaultStore::new()?;
    let vault = match biometric::unlock_for_terminal(&store) {
        Some(vault) => vault,
        None => {
            let password = match session::password_from_env()? {
                Some(password) => password,
                None => rpassword::prompt_password("Vault password: ")?,
            };
            store.unlock(&password).context("failed to unlock vault")?
        }
    };
    let notify = Arc::new(|line: &str| println!("{line}"));
    let server = McpServer::start(LiveVault::new(&vault), port, notify)?;
    drop(vault);
    println!(
        "MCP server listening on http://127.0.0.1:{}/mcp\n",
        server.port
    );
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
pub struct TestServer {
    directory: std::path::PathBuf,
    pub state: ServerState,
}

#[cfg(test)]
impl TestServer {
    pub fn vault(&self) -> UnlockedVault {
        self.state.vault.read().unwrap()
    }
}

#[cfg(test)]
impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// A server on its own new vault. The password is `password`.
#[cfg(test)]
pub fn test_server() -> TestServer {
    let directory = std::env::temp_dir().join(format!("ks-mcp-test-{}", crate::api_keys::new_id()));
    std::fs::create_dir_all(&directory).unwrap();
    let store = VaultStore::for_test(directory.join("vault.json"));
    let vault = store.create("password").unwrap();
    TestServer {
        directory,
        state: ServerState::new(LiveVault::new(&vault), Arc::new(|_: &str| {})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    async fn call_http(
        state: &ServerState,
        token: &str,
        method: &str,
        params: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("Host", "localhost")
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-03-26")
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::from(
                serde_json::json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params})
                    .to_string(),
            ))
            .unwrap();
        let response = router(state.clone()).oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn authorized_http_scopes_and_revocation() {
        let test = test_server();
        let mut vault = test.vault();
        vault
            .set_in_group("default", "VISIBLE", "visible value")
            .unwrap();
        vault.create_group("private").unwrap();
        vault
            .set_in_group("private", "HIDDEN", "hidden value")
            .unwrap();
        let (read_id, read_token) = vault
            .create_api_key("readonly", key(&[("default", Access::ReadOnly)]), None)
            .unwrap();
        let (_, write_token) = vault
            .create_api_key("writer", key(&[("private", Access::ReadWrite)]), None)
            .unwrap();
        let state = test.state.clone();

        let (status, initialize) = call_http(&state, &read_token, "initialize", serde_json::json!({"protocolVersion":"2025-03-26", "capabilities":{}, "clientInfo":{"name":"test", "version":"1"}})).await;
        assert_eq!(status, StatusCode::OK);
        assert!(initialize.get("result").is_some(), "initialization failed");
        let (status, tools) =
            call_http(&state, &read_token, "tools/list", serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 6);

        let (_, groups) = call_http(
            &state,
            &read_token,
            "tools/call",
            serde_json::json!({"name":"list_groups","arguments":{}}),
        )
        .await;
        assert_eq!(groups["result"]["content"][0]["text"], "[\"default\"]");
        let (_, value) = call_http(&state, &read_token, "tools/call", serde_json::json!({"name":"get_secret","arguments":{"group":"default","key":"VISIBLE"}})).await;
        assert_eq!(value["result"]["content"][0]["text"], "visible value");
        let (_, denied_write) = call_http(&state, &read_token, "tools/call", serde_json::json!({"name":"set_secret","arguments":{"group":"default","key":"X","value":"no"}})).await;
        assert!(denied_write.get("error").is_some() || denied_write["result"]["isError"] == true);
        let (_, denied_group) = call_http(
            &state,
            &read_token,
            "tools/call",
            serde_json::json!({"name":"get_secret","arguments":{"group":"private","key":"HIDDEN"}}),
        )
        .await;
        assert!(denied_group.get("error").is_some() || denied_group["result"]["isError"] == true);
        assert!(vault.get_in_group("default", "X").unwrap().is_none());

        let (_, other_value) = call_http(
            &state,
            &write_token,
            "tools/call",
            serde_json::json!({"name":"get_secret","arguments":{"group":"private","key":"HIDDEN"}}),
        )
        .await;
        assert_eq!(other_value["result"]["content"][0]["text"], "hidden value");
        let (_, other_groups) = call_http(
            &state,
            &write_token,
            "tools/call",
            serde_json::json!({"name":"list_groups","arguments":{}}),
        )
        .await;
        assert_eq!(
            other_groups["result"]["content"][0]["text"],
            "[\"private\"]"
        );

        vault.delete_api_key(&read_id).unwrap();
        let (status, _) = call_http(&state, &read_token, "tools/list", serde_json::json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_locked_vault_keeps_apps_connected_but_opens_nothing() {
        let test = test_server();
        let mut vault = test.vault();
        vault.set_in_group("default", "KEY", "hidden").unwrap();
        let (_, token) = vault
            .create_api_key("writer", key(&[("default", Access::ReadWrite)]), None)
            .unwrap();
        let state = &test.state;
        let secret = serde_json::json!({"group":"default","key":"KEY","value":"new","query":"K"});
        let call = |tool: &str| serde_json::json!({ "name": tool, "arguments": secret });
        state.vault.lock();

        let (status, tools) = call_http(state, &token, "tools/list", serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK);
        for tool in tools["result"]["tools"].as_array().unwrap() {
            // A made-up token learns nothing either, not even that it is wrong.
            for token in [token.as_str(), "made-up"] {
                let name = tool["name"].as_str().unwrap();
                let (status, answer) = call_http(state, token, "tools/call", call(name)).await;
                assert_eq!(status, StatusCode::OK);
                let message = answer["error"]["message"].as_str().unwrap();
                assert!(
                    message.starts_with("MCPKeys is locked."),
                    "{name}: {answer}"
                );
            }
        }
        let (status, _) = call_http(state, "", "tools/list", serde_json::json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        state.vault.open(&vault);
        let (_, value) = call_http(state, &token, "tools/call", call("get_secret")).await;
        assert_eq!(value["result"]["content"][0]["text"], "hidden");
        let (status, _) = call_http(state, "made-up", "tools/list", serde_json::json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    fn key(scopes: &[(&str, Access)]) -> BTreeMap<String, Access> {
        scopes
            .iter()
            .map(|(name, access)| (name.to_string(), *access))
            .collect()
    }

    #[test]
    fn bearer_rejects_missing_malformed_and_empty_header() {
        let mut headers = axum::http::HeaderMap::new();
        assert!(bearer(&headers).is_none());
        for value in ["token", "Basic foo", "Bearer ", "Bearer x y"] {
            headers.insert(axum::http::header::AUTHORIZATION, value.parse().unwrap());
            assert!(
                bearer(&headers).is_none(),
                "accepted malformed bearer header"
            );
        }
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer abc.def.ghi".parse().unwrap(),
        );
        assert_eq!(bearer(&headers), Some("abc.def.ghi"));
    }

    #[test]
    fn authorization_is_scoped_to_exact_group_and_access_level() {
        let key = key(&[("team", Access::ReadOnly), ("prod", Access::ReadWrite)]);
        assert!(allowed(&key, "team", false));
        assert!(!allowed(&key, "team", true));
        assert!(allowed(&key, "prod", false));
        assert!(allowed(&key, "prod", true));
        assert!(!allowed(&key, "team-other", false));
    }

    #[test]
    fn group_listing_only_exposes_authorized_existing_groups() {
        let key = key(&[("team", Access::ReadOnly), ("removed", Access::ReadWrite)]);
        let names = ["team", "personal"];
        assert_eq!(visible_groups(&key, names.into_iter()), vec!["team"]);
    }

    #[tokio::test]
    async fn http_initialization_and_listing_require_a_bearer_even_without_tool_call() {
        let test = test_server();
        let state = test.state.clone();
        for body in [
            serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{"protocolVersion":"2025-03-26", "capabilities":{}, "clientInfo":{"name":"test", "version":"1"}}}),
            serde_json::json!({"jsonrpc":"2.0", "id":2, "method":"tools/list"}),
        ] {
            let request = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = router(state.clone()).oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    #[test]
    fn only_six_secret_tools_are_advertised() {
        let test = test_server();
        let state = test.state.clone();
        let _ = VaultTools::new(state);
        let names: Vec<_> = VaultTools::tool_router()
            .list_all()
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect();
        assert_eq!(
            names,
            [
                "delete_secret",
                "get_secret",
                "list_groups",
                "list_keys",
                "search_keys",
                "set_secret"
            ]
        );
    }
}
