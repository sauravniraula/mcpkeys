//! OAuth sign-in for the MCP server: discovery, app registration, the page in
//! the browser where the user chooses what an app may open, and the token.
//!
//! Nothing reaches the vault until the user approves with Touch ID or the
//! password and the app redeems its code. Registrations are not stored: the
//! client ID is a signed copy of what the app registered.
use crate::api_keys::{self, Access};
use crate::biometric;
use crate::connections::{
    check_permissions, describe, expiry_after, hash, Connection, Permissions,
};
use crate::crypto::decode;
use crate::mcp::ServerState;
use anyhow::{anyhow, bail, Context, Result};
use axum::{
    extract::{DefaultBodyLimit, Form, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tauri::Url;

const CLIENT_ISSUER: &str = "ks-client";
const ANSWER_TIME: Duration = Duration::from_secs(10 * 60);
const CODE_TIME: Duration = Duration::from_secs(60);
/// Old requests are kept for a while so their page can say what happened.
const KEEP_TIME: Duration = Duration::from_secs(60 * 60);
const MAX_REQUESTS: usize = 100;
const MAX_WRONG_PASSWORDS: u8 = 5;

const PAGE_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    font-src 'self'; img-src 'self'; connect-src 'self' http://localhost:* http://127.0.0.1:*; \
    base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[derive(Serialize, Deserialize)]
struct Client {
    iss: String,
    jti: String,
    name: String,
    redirect_uris: Vec<String>,
}

/// One time that an app asked for access.
pub struct ConnectRequest {
    created: Instant,
    name: String,
    client_hash: String,
    redirect_uri: String,
    state: Option<String>,
    challenge: String,
    issuer: String,
    wrong_passwords: u8,
    stage: Stage,
}

enum Stage {
    Asking,
    Approved {
        code: String,
        at: Instant,
        permissions: Permissions,
        expires_at: Option<i64>,
    },
    Connected {
        permissions: Permissions,
        expires_at: Option<i64>,
    },
    Denied,
}

impl ConnectRequest {
    fn stage_name(&self) -> &'static str {
        match &self.stage {
            Stage::Asking if self.created.elapsed() < ANSWER_TIME => "asking",
            Stage::Approved { at, .. } if at.elapsed() < CODE_TIME => "waiting",
            Stage::Connected { .. } => "connected",
            Stage::Denied => "denied",
            _ => "expired",
        }
    }

    fn redirect(&self, parameters: &[(&str, &str)]) -> Result<String> {
        redirect_url(
            &self.redirect_uri,
            self.state.as_deref(),
            &self.issuer,
            parameters,
        )
    }
}

pub fn router(state: ServerState) -> Router {
    let resource = get(protected_resource);
    let server = get(authorization_server);
    Router::new()
        .route("/.well-known/oauth-protected-resource", resource.clone())
        .route("/.well-known/oauth-protected-resource/mcp", resource)
        .route("/.well-known/oauth-authorization-server", server.clone())
        .route("/.well-known/oauth-authorization-server/mcp", server)
        .route("/register", post(register))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/connect/{id}", get(page))
        .route("/connect/{id}/state", get(request_state))
        .route("/connect/{id}/approve", post(approve))
        .route("/connect/{id}/deny", post(deny))
        .route("/ui/{*file}", get(asset))
        .layer(DefaultBodyLimit::max(32 * 1024))
        .with_state(state)
}

/// The address the app used. The host was already checked to be this computer.
pub fn base_url(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or("127.0.0.1");
    format!("http://{host}")
}

// ---- Discovery and registration

async fn protected_resource(headers: HeaderMap) -> Json<Value> {
    let base = base_url(&headers);
    Json(json!({
        "resource": format!("{base}/mcp"),
        "resource_name": "MCPKeys",
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
    }))
}

async fn authorization_server(headers: HeaderMap) -> Json<Value> {
    let base = base_url(&headers);
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "authorization_response_iss_parameter_supported": true,
    }))
}

#[derive(Deserialize)]
struct Registration {
    client_name: Option<String>,
    redirect_uris: Vec<String>,
}

async fn register(
    State(server): State<ServerState>,
    Json(registration): Json<Registration>,
) -> Response {
    let uris = registration.redirect_uris;
    if uris.is_empty() || uris.len() > 10 || !uris.iter().all(|uri| redirect_is_safe(uri)) {
        return oauth_error("invalid_redirect_uri", "redirect_uris are not allowed");
    }
    let client = Client {
        iss: CLIENT_ISSUER.into(),
        jti: api_keys::new_id(),
        name: clean_name(registration.client_name.as_deref().unwrap_or_default()),
        redirect_uris: uris,
    };
    let signed = server
        .vault
        .update(|vault| vault.signing_key())
        .and_then(|key| {
            let key = EncodingKey::from_secret(&decode(&key, "signing key")?);
            Ok(jsonwebtoken::encode(
                &Header::new(Algorithm::HS256),
                &client,
                &key,
            )?)
        });
    match signed {
        Ok(client_id) => (
            StatusCode::CREATED,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({
                "client_id": client_id,
                "client_name": client.name,
                "redirect_uris": client.redirect_uris,
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            })),
        )
            .into_response(),
        Err(_) if server.vault.is_locked() => locked(),
        Err(_) => server_error(),
    }
}

fn read_client(server: &ServerState, client_id: &str) -> Result<Client> {
    let vault = server.vault.read()?;
    let key = vault
        .data()
        .api_signing_key
        .as_deref()
        .context("unknown app")?;
    let mut validation = Validation::new(Algorithm::HS256);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    let key = DecodingKey::from_secret(&decode(key, "signing key")?);
    let client = jsonwebtoken::decode::<Client>(client_id, &key, &validation)?.claims;
    if client.iss != CLIENT_ISSUER {
        bail!("unknown app");
    }
    Ok(client)
}

/// Codes may go to a program on this computer, an app's own link type, or an
/// HTTPS page. Never to something a browser would run or read from disk.
fn redirect_is_safe(uri: &str) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    if uri.len() > 1000 || url.fragment().is_some() || !url.username().is_empty() {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => is_loopback(&url),
        "javascript" | "vbscript" | "data" | "file" | "blob" | "about" | "view-source" | "ws"
        | "wss" | "ftp" => false,
        _ => true,
    }
}

fn is_loopback(url: &Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// Programs on this computer may use a different port each time (RFC 8252).
fn redirect_matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let (Ok(mut registered), Ok(mut requested)) = (Url::parse(registered), Url::parse(requested))
    else {
        return false;
    };
    if registered.scheme() != "http" || !is_loopback(&registered) {
        return false;
    }
    registered.set_port(None).is_ok() && requested.set_port(None).is_ok() && registered == requested
}

/// The app picks its own name, so remove anything that could disguise text.
fn clean_name(name: &str) -> String {
    let name: String = name
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        .take(60)
        .collect();
    match name.trim() {
        "" => "An unnamed app".into(),
        name => name.into(),
    }
}

// ---- Asking the user

#[derive(Deserialize)]
struct AuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    response_type: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
    resource: Option<String>,
}

async fn authorize(
    State(server): State<ServerState>,
    headers: HeaderMap,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    // Until the app and its address are known, errors must not be redirected.
    let client = match read_client(&server, &query.client_id) {
        Ok(client) => client,
        Err(_) if server.vault.is_locked() => return locked(),
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                "MCPKeys does not know this app. Remove MCPKeys from the app, add it again, and connect.",
            )
                .into_response()
        }
    };
    if !redirect_is_safe(&query.redirect_uri)
        || !client
            .redirect_uris
            .iter()
            .any(|uri| redirect_matches(uri, &query.redirect_uri))
    {
        return (
            StatusCode::BAD_REQUEST,
            "The app asked to return to an address that it did not register.",
        )
            .into_response();
    }

    let base = base_url(&headers);
    let error = if query.response_type.as_deref() != Some("code") {
        Some("unsupported_response_type")
    } else if query.code_challenge_method.as_deref() != Some("S256")
        || query.code_challenge.as_deref().map(str::len) != Some(43)
    {
        Some("invalid_request")
    } else if query.resource.as_deref().is_some_and(|resource| {
        let resource = resource.trim_end_matches('/');
        resource != base && resource != format!("{base}/mcp")
    }) {
        Some("invalid_target")
    } else {
        None
    };
    if let Some(error) = error {
        return match redirect_url(
            &query.redirect_uri,
            query.state.as_deref(),
            &base,
            &[("error", error)],
        ) {
            Ok(url) => Redirect::to(&url).into_response(),
            Err(_) => server_error(),
        };
    }

    let id = api_keys::new_id();
    (server.notify)(&format!(
        "{} is asking for access. Choose in your browser.",
        client.name
    ));
    let mut requests = server.requests();
    requests.retain(|_, request| request.created.elapsed() < KEEP_TIME);
    if requests.len() >= MAX_REQUESTS {
        let oldest = requests
            .iter()
            .min_by_key(|(_, request)| request.created)
            .map(|(id, _)| id.clone());
        if let Some(oldest) = oldest {
            requests.remove(&oldest);
        }
    }
    requests.insert(
        id.clone(),
        ConnectRequest {
            created: Instant::now(),
            name: client.name,
            client_hash: hash(&query.client_id),
            redirect_uri: query.redirect_uri,
            state: query.state,
            challenge: query.code_challenge.unwrap_or_default(),
            issuer: base,
            wrong_passwords: 0,
            stage: Stage::Asking,
        },
    );
    Redirect::to(&format!("/connect/{id}")).into_response()
}

async fn page() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, PAGE_POLICY),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        include_str!("../ui/connect.html"),
    )
        .into_response()
}

async fn asset(Path(file): Path<String>) -> Response {
    let (kind, content): (&str, &[u8]) = match file.as_str() {
        "style.css" => ("text/css", include_bytes!("../ui/style.css")),
        "common.js" => ("text/javascript", include_bytes!("../ui/common.js")),
        "connect.js" => ("text/javascript", include_bytes!("../ui/connect.js")),
        "icons.svg" => ("image/svg+xml", include_bytes!("../ui/icons.svg")),
        "fonts/HankenGrotesk-Variable.ttf" => (
            "font/ttf",
            include_bytes!("../ui/fonts/HankenGrotesk-Variable.ttf"),
        ),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [
            (header::CONTENT_TYPE, kind),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        content,
    )
        .into_response()
}

async fn request_state(State(server): State<ServerState>, Path(id): Path<String>) -> Response {
    let requests = server.requests();
    let Some(request) = requests.get(&id) else {
        return no_store(json!({ "stage": "expired" }));
    };
    let stage = request.stage_name();
    let mut view = json!({ "stage": stage, "name": request.name });
    match &request.stage {
        Stage::Asking if stage == "asking" => {
            let Ok(vault) = server.vault.read() else {
                return server_error();
            };
            let groups: Vec<_> = vault
                .data()
                .groups
                .iter()
                .map(|(name, group)| json!({ "name": name, "count": group.secrets.len() }))
                .collect();
            view["groups"] = json!(groups);
            view["return_to"] = json!(return_address(&request.redirect_uri));
            view["touch_id"] = json!(biometric::ready(server.vault.store()));
        }
        Stage::Connected {
            permissions,
            expires_at,
        } => {
            view["permissions"] = json!(permissions);
            view["expires_at"] = json!(expires_at);
        }
        _ => {}
    }
    no_store(view)
}

/// Where the browser goes afterwards, short enough to check at a glance.
fn return_address(uri: &str) -> String {
    let Ok(url) = Url::parse(uri) else {
        return String::new();
    };
    match (url.scheme(), url.host_str(), url.port()) {
        ("http" | "https", Some(host), Some(port)) => format!("{host}:{port}"),
        ("http" | "https", Some(host), None) => host.to_string(),
        (scheme, _, _) => format!("{scheme}://"),
    }
}

#[derive(Deserialize)]
struct Approval {
    permissions: Permissions,
    /// `None` means until the user removes it.
    days: Option<u32>,
    /// `None` means Touch ID.
    password: Option<String>,
}

async fn approve(
    State(server): State<ServerState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(approval): Json<Approval>,
) -> Response {
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    // One prompt or password check at a time.
    let Ok(_turn) = server.approving.clone().try_lock_owned() else {
        return refusal("MCPKeys is already waiting for another answer. Try again.");
    };
    let name = match server.requests().get(&id) {
        Some(request) if request.stage_name() == "asking" => request.name.clone(),
        _ => return refusal("This request timed out."),
    };
    let checked = server
        .vault
        .read()
        .and_then(|vault| check_permissions(&approval.permissions, vault.data()));
    if let Err(error) = checked {
        return refusal(&error.to_string());
    }

    let with_password = approval.password.is_some();
    let store = server.vault.store().clone();
    let reason = touch_id_reason(&name, &approval.permissions);
    let password = approval.password;
    let unlocked = tokio::task::spawn_blocking(move || match password {
        Some(password) => store
            .unlock(&password)
            .map_err(|_| anyhow!("That password is not right.")),
        None => biometric::unlock_to(&store, &reason),
    })
    .await;
    let error = match unlocked {
        Ok(Ok(_)) => None,
        Ok(Err(error)) => Some(error.to_string()),
        Err(_) => return server_error(),
    };
    if error.is_some() && with_password {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    let mut requests = server.requests();
    let Some(request) = requests
        .get_mut(&id)
        .filter(|request| request.stage_name() == "asking")
    else {
        return refusal("This request timed out.");
    };
    if let Some(error) = error {
        if with_password {
            request.wrong_passwords += 1;
            if request.wrong_passwords >= MAX_WRONG_PASSWORDS {
                request.stage = Stage::Denied;
            }
        }
        return refusal(&error);
    }
    let code = api_keys::new_id();
    let redirect = request.redirect(&[("code", &code)]);
    match (redirect, expiry_after(approval.days)) {
        (Ok(redirect), Ok(expires_at)) => {
            request.stage = Stage::Approved {
                code,
                at: Instant::now(),
                permissions: approval.permissions,
                expires_at,
            };
            no_store(json!({ "redirect": redirect }))
        }
        _ => server_error(),
    }
}

async fn deny(
    State(server): State<ServerState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut requests = server.requests();
    let Some(request) = requests
        .get_mut(&id)
        .filter(|request| request.stage_name() == "asking")
    else {
        return refusal("This request timed out.");
    };
    request.stage = Stage::Denied;
    match request.redirect(&[("error", "access_denied")]) {
        Ok(redirect) => no_store(json!({ "redirect": redirect })),
        Err(_) => server_error(),
    }
}

/// The Touch ID prompt itself says what is being approved, because another
/// program could have opened the page and chosen for the user.
fn touch_id_reason(name: &str, permissions: &Permissions) -> String {
    let list = |wanted: Access| {
        let groups: Vec<_> = permissions
            .iter()
            .filter(|(_, access)| **access == wanted)
            .map(|(group, _)| group.as_str())
            .collect();
        match groups.len() {
            0..=3 => groups.join(", "),
            count => format!("{} and {} more groups", groups[..2].join(", "), count - 2),
        }
    };
    let mut parts = Vec::new();
    for (verb, access) in [
        ("read", Access::ReadOnly),
        ("read and change", Access::ReadWrite),
    ] {
        let groups = list(access);
        if !groups.is_empty() {
            parts.push(format!("{verb} {groups}"));
        }
    }
    format!("let “{name}” {}", parts.join(", and "))
}

/// Only the page itself may answer, not another website.
fn same_origin(headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|origin| origin.to_str().ok())
        == Some(base_url(headers).as_str())
}

fn redirect_url(
    uri: &str,
    state: Option<&str>,
    issuer: &str,
    parameters: &[(&str, &str)],
) -> Result<String> {
    let mut url = Url::parse(uri)?;
    url.query_pairs_mut()
        .extend_pairs(parameters)
        .extend_pairs(state.map(|state| ("state", state)))
        .append_pair("iss", issuer);
    Ok(url.into())
}

// ---- Token

async fn token(
    State(server): State<ServerState>,
    Form(form): Form<BTreeMap<String, String>>,
) -> Response {
    let field = |name: &str| form.get(name).map(String::as_str).unwrap_or_default();
    if field("grant_type") != "authorization_code" {
        return oauth_error(
            "unsupported_grant_type",
            "only authorization_code is supported",
        );
    }

    let mut requests = server.requests();
    let request = requests.values_mut().find(|request| {
        request.stage_name() == "waiting"
            && matches!(&request.stage, Stage::Approved { code, .. } if code == field("code"))
    });
    let Some(request) = request.filter(|request| {
        request.client_hash == hash(field("client_id"))
            && request.challenge == hash(field("code_verifier"))
            && form
                .get("redirect_uri")
                .is_none_or(|uri| *uri == request.redirect_uri)
    }) else {
        return oauth_error("invalid_grant", "the code is wrong, used or too old");
    };
    let Stage::Approved {
        permissions,
        expires_at,
        ..
    } = &request.stage
    else {
        return server_error();
    };
    let (permissions, expires_at) = (permissions.clone(), *expires_at);

    let token = format!("ks_{}{}", api_keys::new_id(), api_keys::new_id());
    let saved = api_keys::now().and_then(|now| {
        server.vault.update(|vault| {
            check_permissions(&permissions, vault.data())?;
            vault.add_connection(Connection {
                id: api_keys::new_id(),
                name: request.name.clone(),
                permissions: permissions.clone(),
                expires_at,
                connected_at: now,
                last_used_at: None,
                client_hash: request.client_hash.clone(),
                token_hash: hash(&token),
            })
        })
    });
    // The code stays valid if saving failed, so the app can try again.
    if saved.is_err() {
        return server_error();
    }
    (server.notify)(&format!(
        "{} connected: {}",
        request.name,
        describe(&permissions)
    ));
    request.stage = Stage::Connected {
        permissions,
        expires_at,
    };
    no_store(json!({ "access_token": token, "token_type": "Bearer" }))
}

// ---- Responses

fn no_store(body: Value) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

fn refusal(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "message": message }))).into_response()
}

fn oauth_error(error: &str, description: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response()
}

/// Apps show this text, and so does the browser. Loading the page again after
/// unlocking continues the sign-in.
fn locked() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::CACHE_CONTROL, "no-store")],
        "MCPKeys is locked. Unlock it, then try again.",
    )
        .into_response()
}

fn server_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "server_error", "message": "MCPKeys could not open the vault." })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::test_server;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    const VERIFIER: &str = "a-verifier-that-only-the-app-knows-0123456789";
    const CALLBACK: &str = "http://localhost:54120/callback";

    struct Browser {
        server: ServerState,
    }

    impl Browser {
        async fn send(
            &self,
            method: &str,
            uri: &str,
            headers: &[(&str, &str)],
            body: String,
        ) -> (StatusCode, HeaderMap, Value) {
            let mut request = Request::builder()
                .method(method)
                .uri(uri)
                .header("Host", "127.0.0.1:8765");
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let response = crate::mcp::router(self.server.clone())
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            let (parts, body) = response.into_parts();
            let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
            let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (parts.status, parts.headers, body)
        }

        async fn post(&self, uri: &str, body: Value) -> (StatusCode, HeaderMap, Value) {
            let headers = [
                ("Content-Type", "application/json"),
                ("Origin", "http://127.0.0.1:8765"),
            ];
            self.send("POST", uri, &headers, body.to_string()).await
        }

        async fn register(&self) -> String {
            let body = json!({ "client_name": "Claude Code", "redirect_uris": [CALLBACK] });
            let (status, _, body) = self.post("/register", body).await;
            assert_eq!(status, StatusCode::CREATED);
            body["client_id"].as_str().unwrap().to_string()
        }

        /// Returns the path of the page that asks the user.
        async fn authorize(&self, client: &str) -> String {
            let uri = authorize_uri(client, CALLBACK, &hash(VERIFIER));
            let (status, headers, _) = self.send("GET", &uri, &[], String::new()).await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            let page = headers["location"].to_str().unwrap().to_string();
            assert!(page.starts_with("/connect/"), "{page}");
            page
        }

        async fn approve(&self, page: &str, password: &str) -> (StatusCode, Value) {
            let body = json!({
                "permissions": { "default": "read_only" },
                "days": 30,
                "password": password,
            });
            let (status, _, body) = self.post(&format!("{page}/approve"), body).await;
            (status, body)
        }

        async fn redeem(&self, client: &str, code: &str, verifier: &str) -> (StatusCode, Value) {
            let mut form = Url::parse("http://form").unwrap();
            form.query_pairs_mut()
                .append_pair("grant_type", "authorization_code")
                .append_pair("code", code)
                .append_pair("client_id", client)
                .append_pair("redirect_uri", CALLBACK)
                .append_pair("code_verifier", verifier);
            let headers = [("Content-Type", "application/x-www-form-urlencoded")];
            let body = form.query().unwrap().to_string();
            let (status, _, body) = self.send("POST", "/token", &headers, body).await;
            (status, body)
        }

        async fn list_tools(&self, token: &str) -> (StatusCode, HeaderMap) {
            let authorization = format!("Bearer {token}");
            let headers = [
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
                ("MCP-Protocol-Version", "2025-06-18"),
                ("Authorization", authorization.as_str()),
            ];
            let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
            let (status, headers, _) = self.send("POST", "/mcp", &headers, body.to_string()).await;
            (status, headers)
        }
    }

    fn authorize_uri(client: &str, redirect: &str, challenge: &str) -> String {
        let mut url = Url::parse("http://x/authorize").unwrap();
        url.query_pairs_mut()
            .append_pair("client_id", client)
            .append_pair("redirect_uri", redirect)
            .append_pair("response_type", "code")
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", "a b&c")
            .append_pair("resource", "http://127.0.0.1:8765/mcp");
        format!("/authorize?{}", url.query().unwrap())
    }

    fn query(url: &str, name: &str) -> Option<String> {
        Url::parse(url)
            .unwrap()
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    }

    #[tokio::test]
    async fn an_app_signs_in_and_can_be_disconnected() {
        let test = test_server();
        let browser = Browser {
            server: test.state.clone(),
        };
        let (status, headers) = browser.list_tools("nope").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let challenge = headers["www-authenticate"].to_str().unwrap();
        assert!(challenge.contains("/.well-known/oauth-protected-resource/mcp"));

        let client = browser.register().await;
        let page = browser.authorize(&client).await;
        let (_, _, asked) = browser
            .send("GET", &format!("{page}/state"), &[], String::new())
            .await;
        assert_eq!(asked["stage"], "asking");
        assert_eq!(asked["name"], "Claude Code");
        assert_eq!(asked["return_to"], "localhost:54120");

        let (status, body) = browser.approve(&page, "password").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let redirect = body["redirect"].as_str().unwrap();
        assert!(redirect.starts_with(CALLBACK));
        assert_eq!(query(redirect, "state").unwrap(), "a b&c");
        assert_eq!(query(redirect, "iss").unwrap(), "http://127.0.0.1:8765");
        let code = query(redirect, "code").unwrap();

        // Nothing is stored until the app proves that it started this.
        assert!(test.vault().data().connections.is_empty());
        let (status, body) = browser.redeem(&client, &code, "wrong").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
        let other = browser.register().await;
        let (status, _) = browser.redeem(&other, &code, VERIFIER).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, body) = browser.redeem(&client, &code, VERIFIER).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = body["access_token"].as_str().unwrap();
        let (status, _) = browser.redeem(&client, &code, VERIFIER).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "a code works once");
        assert_eq!(browser.list_tools(token).await.0, StatusCode::OK);

        let vault = test.vault();
        let connection = vault.data().connections.values().next().unwrap();
        assert_eq!(connection.permissions["default"], Access::ReadOnly);
        assert!(connection.last_used_at.is_some());
        assert!(connection.expires_at.unwrap() > connection.connected_at);
        assert!(!serde_json::to_string(vault.data()).unwrap().contains(token));

        // Access that ended or was removed stops at the next request.
        let id = connection.id.clone();
        let change = |expires_at| {
            test.state
                .vault
                .update(|vault| vault.change_connection(&id, |c| c.expires_at = expires_at))
                .unwrap();
        };
        change(Some(1));
        assert_eq!(browser.list_tools(token).await.0, StatusCode::UNAUTHORIZED);
        change(None);
        assert_eq!(browser.list_tools(token).await.0, StatusCode::OK);
        test.state
            .vault
            .update(|vault| vault.remove_connection(&id))
            .unwrap();
        assert_eq!(browser.list_tools(token).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn signing_in_waits_until_the_vault_is_unlocked() {
        let test = test_server();
        let browser = Browser {
            server: test.state.clone(),
        };
        let client = browser.register().await;
        let page = browser.authorize(&client).await;
        let vault = test.vault();
        test.state.vault.lock();

        let registration = json!({ "redirect_uris": [CALLBACK] });
        let (status, _, _) = browser.post("/register", registration).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let uri = authorize_uri(&client, CALLBACK, &hash(VERIFIER));
        let (status, _, _) = browser.send("GET", &uri, &[], String::new()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        // The password approves a request but does not unlock the vault.
        let (status, _) = browser.approve(&page, "password").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(test.state.vault.is_locked());

        test.state.vault.open(&vault);
        browser.authorize(&client).await;
        let (status, _) = browser.approve(&page, "password").await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn signing_in_again_replaces_the_old_connection() {
        let test = test_server();
        let browser = Browser {
            server: test.state.clone(),
        };
        let client = browser.register().await;
        let mut tokens = Vec::new();
        for _ in 0..2 {
            let page = browser.authorize(&client).await;
            let (_, body) = browser.approve(&page, "password").await;
            let code = query(body["redirect"].as_str().unwrap(), "code").unwrap();
            let (_, body) = browser.redeem(&client, &code, VERIFIER).await;
            tokens.push(body["access_token"].as_str().unwrap().to_string());
        }
        assert_eq!(test.vault().data().connections.len(), 1);
        assert_eq!(
            browser.list_tools(&tokens[0]).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(browser.list_tools(&tokens[1]).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn approval_needs_the_password_and_the_page_itself() {
        let test = test_server();
        let browser = Browser {
            server: test.state.clone(),
        };
        let client = browser.register().await;
        let page = browser.authorize(&client).await;
        let approval = json!({ "permissions": { "default": "read_only" }, "password": "password" })
            .to_string();
        for origin in [None, Some("https://evil.example")] {
            let mut headers = vec![("Content-Type", "application/json")];
            headers.extend(origin.map(|origin| ("Origin", origin)));
            let uri = format!("{page}/approve");
            let (status, _, _) = browser.send("POST", &uri, &headers, approval.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }

        let (_, body) = browser.approve(&page, "wrong").await;
        assert_eq!(body["message"], "That password is not right.");
        test.state
            .requests()
            .values_mut()
            .for_each(|request| request.wrong_passwords = MAX_WRONG_PASSWORDS - 1);
        browser.approve(&page, "wrong").await;
        let (status, _) = browser.approve(&page, "password").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "guessing ends the request");

        let page = browser.authorize(&client).await;
        let (_, _, body) = browser.post(&format!("{page}/deny"), json!({})).await;
        let redirect = body["redirect"].as_str().unwrap();
        assert_eq!(query(redirect, "error").unwrap(), "access_denied");
        assert!(test.vault().data().connections.is_empty());
    }

    #[tokio::test]
    async fn unknown_apps_and_addresses_are_not_redirected() {
        let test = test_server();
        let browser = Browser {
            server: test.state.clone(),
        };
        let client = browser.register().await;
        let challenge = hash(VERIFIER);
        for (client, redirect) in [
            ("made-up", CALLBACK),
            (client.as_str(), "http://localhost:54120/other"),
            (client.as_str(), "https://evil.example/callback"),
        ] {
            let uri = authorize_uri(client, redirect, &challenge);
            let (status, _, _) = browser.send("GET", &uri, &[], String::new()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let uri = authorize_uri(&client, "http://localhost:9999/callback", &challenge);
        let (_, headers, _) = browser.send("GET", &uri, &[], String::new()).await;
        assert!(headers["location"]
            .to_str()
            .unwrap()
            .starts_with("/connect/"));
        let uri = authorize_uri(&client, CALLBACK, "short");
        let (_, headers, _) = browser.send("GET", &uri, &[], String::new()).await;
        let location = headers["location"].to_str().unwrap();
        assert_eq!(query(location, "error").unwrap(), "invalid_request");
    }

    #[tokio::test]
    async fn other_host_names_are_refused() {
        let test = test_server();
        let request = Request::builder()
            .uri("/.well-known/oauth-protected-resource")
            .header("Host", "evil.example:8765")
            .body(Body::empty())
            .unwrap();
        let response = crate::mcp::router(test.state.clone())
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn names_addresses_and_prompts_are_safe_to_show() {
        assert_eq!(clean_name(" Claude\u{202e}\n Code "), "Claude Code");
        assert_eq!(clean_name("\u{200b}"), "An unnamed app");
        assert!(redirect_is_safe(
            "cursor://anysphere.cursor-mcp/oauth/callback"
        ));
        for uri in [
            "javascript:alert(1)",
            "data:text/html,x",
            "http://example.com/callback",
            "https://example.com/#x",
            "nonsense",
        ] {
            assert!(!redirect_is_safe(uri), "{uri}");
        }
        assert_eq!(return_address("cursor://x/y"), "cursor://");

        let permissions = [
            ("development".to_string(), Access::ReadOnly),
            ("staging".to_string(), Access::ReadWrite),
        ]
        .into();
        assert_eq!(
            touch_id_reason("Claude Code", &permissions),
            "let “Claude Code” read development, and read and change staging"
        );
        assert_eq!(
            describe(&permissions),
            "development (read), staging (read and write)"
        );
    }
}
