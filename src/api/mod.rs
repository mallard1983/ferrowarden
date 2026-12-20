pub mod admin;
pub mod approval_service;
pub mod captured_sessions;
pub mod create_credential;
pub mod credentials;
pub mod forward;
pub mod health;
pub mod key_service;
pub mod openapi;
pub mod rotate_credential;
pub mod ssh_compose;
pub mod ssh_exec;
pub mod ssh_read;
pub mod ssh_targets;
pub mod ssh_write_file;
pub mod strict_json;
pub mod unlock;

use axum::{
    middleware,
    routing::{on, MethodFilter, MethodRouter},
    Extension, Router,
};
use std::sync::Arc;

use crate::config::split_list;
use crate::middleware::rate_limit::{rate_limit, LimitState};
use crate::middleware::request_context::{request_context, TrustedProxies};
use crate::middleware::run_to_end::run_to_end;
use crate::net::Cidr;
use crate::state::AppState;

/// Who calls a route, which decides its rate limiter and whether it moves
/// under `api_prefix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// Public, no authentication, no rate limit, never prefixed.
    Public,
    /// Agent endpoints (and the OpenAPI document): the agent rate limiter.
    Agent,
    /// Operator endpoints: the admin rate limiter.
    Admin,
}

/// The handler behind a route. [`handler`] maps each one to its axum handler
/// with an exhaustive `match`, so a route cannot be listed without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Health,
    OpenApi,
    ListCredentials,
    CreateCredential,
    RotateStart,
    RotateCommit,
    RotateAbort,
    Forward,
    SshExec,
    SshWriteFile,
    ListSessions,
    DeleteSession,
    Unlock,
    ListKeys,
    CreateKey,
    UpdateKeyPolicy,
    RevokeKey,
    PreviewKeyPolicy,
    ListAuditEvents,
    GetStatus,
    ListExcluded,
    SendTestNotification,
    ListApprovals,
    ApproveApproval,
    DenyApproval,
    RevokeGrant,
    AdminRotateAbort,
    RunReminders,
    ListSshTargets,
    CreateSshTarget,
    UpdateSshTarget,
    SshInstallKey,
    DeleteSshTarget,
}

/// One route of the HTTP API.
#[derive(Debug, Clone, Copy)]
pub struct Route {
    /// Upper-case HTTP method.
    pub method: &'static str,
    /// Path template in the form OpenAPI and axum share (`{id}`), without
    /// `api_prefix`.
    pub path: &'static str,
    pub group: Group,
    op: Op,
}

/// Every route Ferrowarden serves, declared once. [`router`] builds the axum
/// router from this table, and a unit test compares it with `docs/openapi.yaml`,
/// so a route cannot be added without being described there.
#[rustfmt::skip]
pub const ROUTES: [Route; 33] = [
    Route { method: "GET", path: "/health", group: Group::Public, op: Op::Health },
    Route { method: "GET", path: "/v1/openapi.json", group: Group::Agent, op: Op::OpenApi },
    Route { method: "GET", path: "/v1/credentials", group: Group::Agent, op: Op::ListCredentials },
    Route { method: "POST", path: "/v1/credentials", group: Group::Agent, op: Op::CreateCredential },
    Route { method: "POST", path: "/v1/credentials/{name}/rotate", group: Group::Agent, op: Op::RotateStart },
    Route { method: "POST", path: "/v1/credentials/{name}/rotate/commit", group: Group::Agent, op: Op::RotateCommit },
    Route { method: "POST", path: "/v1/credentials/{name}/rotate/abort", group: Group::Agent, op: Op::RotateAbort },
    Route { method: "POST", path: "/v1/forward", group: Group::Agent, op: Op::Forward },
    Route { method: "POST", path: "/v1/ssh/exec", group: Group::Agent, op: Op::SshExec },
    Route { method: "POST", path: "/v1/ssh/write-file", group: Group::Agent, op: Op::SshWriteFile },
    Route { method: "GET", path: "/v1/sessions", group: Group::Agent, op: Op::ListSessions },
    Route { method: "DELETE", path: "/v1/sessions/{name}", group: Group::Agent, op: Op::DeleteSession },
    Route { method: "POST", path: "/v1/unlock", group: Group::Admin, op: Op::Unlock },
    Route { method: "GET", path: "/v1/admin/keys", group: Group::Admin, op: Op::ListKeys },
    Route { method: "POST", path: "/v1/admin/keys", group: Group::Admin, op: Op::CreateKey },
    Route { method: "PATCH", path: "/v1/admin/keys/{id}", group: Group::Admin, op: Op::UpdateKeyPolicy },
    Route { method: "DELETE", path: "/v1/admin/keys/{id}", group: Group::Admin, op: Op::RevokeKey },
    Route { method: "POST", path: "/v1/admin/keys/{id}/preview", group: Group::Admin, op: Op::PreviewKeyPolicy },
    Route { method: "GET", path: "/v1/admin/audit", group: Group::Admin, op: Op::ListAuditEvents },
    Route { method: "GET", path: "/v1/admin/status", group: Group::Admin, op: Op::GetStatus },
    Route { method: "GET", path: "/v1/admin/vault/excluded", group: Group::Admin, op: Op::ListExcluded },
    Route { method: "POST", path: "/v1/admin/notify/test", group: Group::Admin, op: Op::SendTestNotification },
    Route { method: "GET", path: "/v1/admin/approvals", group: Group::Admin, op: Op::ListApprovals },
    Route { method: "POST", path: "/v1/admin/approvals/{id}/approve", group: Group::Admin, op: Op::ApproveApproval },
    Route { method: "POST", path: "/v1/admin/approvals/{id}/deny", group: Group::Admin, op: Op::DenyApproval },
    Route { method: "DELETE", path: "/v1/admin/grants/{id}", group: Group::Admin, op: Op::RevokeGrant },
    Route { method: "POST", path: "/v1/admin/credentials/{name}/rotate/abort", group: Group::Admin, op: Op::AdminRotateAbort },
    Route { method: "POST", path: "/v1/admin/reminders/run", group: Group::Admin, op: Op::RunReminders },
    Route { method: "GET", path: "/v1/admin/ssh/targets", group: Group::Admin, op: Op::ListSshTargets },
    Route { method: "POST", path: "/v1/admin/ssh/targets", group: Group::Admin, op: Op::CreateSshTarget },
    Route { method: "PATCH", path: "/v1/admin/ssh/targets/{name}", group: Group::Admin, op: Op::UpdateSshTarget },
    Route { method: "DELETE", path: "/v1/admin/ssh/targets/{name}", group: Group::Admin, op: Op::DeleteSshTarget },
    Route { method: "GET", path: "/v1/admin/ssh/install-key", group: Group::Admin, op: Op::SshInstallKey },
];

/// The axum method filter for a table entry's method.
fn filter(method: &str) -> MethodFilter {
    match method {
        "GET" => MethodFilter::GET,
        "POST" => MethodFilter::POST,
        "PATCH" => MethodFilter::PATCH,
        "DELETE" => MethodFilter::DELETE,
        other => panic!("route table lists unsupported method {other}"),
    }
}

/// The axum handler for a route, bound to the method the table gives it.
fn handler(route: &Route) -> MethodRouter<Arc<AppState>> {
    let f = filter(route.method);
    match route.op {
        Op::Health => on(f, health::health),
        Op::OpenApi => on(f, openapi::get_openapi),
        Op::ListCredentials => on(f, credentials::list_credentials),
        Op::CreateCredential => on(f, create_credential::create_credential),
        Op::RotateStart => on(f, rotate_credential::rotate_start),
        Op::RotateCommit => on(f, rotate_credential::rotate_commit),
        Op::RotateAbort => on(f, rotate_credential::rotate_abort),
        Op::Forward => on(f, forward::forward),
        Op::SshExec => on(f, ssh_exec::exec),
        Op::SshWriteFile => on(f, ssh_write_file::write_file),
        Op::SshInstallKey => on(f, ssh_write_file::install_key),
        Op::ListSessions => on(f, captured_sessions::list_sessions),
        Op::DeleteSession => on(f, captured_sessions::delete_session),
        Op::Unlock => on(f, unlock::unlock),
        Op::ListKeys => on(f, admin::list_keys),
        Op::CreateKey => on(f, admin::create_key),
        Op::UpdateKeyPolicy => on(f, admin::patch_key),
        Op::RevokeKey => on(f, admin::revoke_key),
        Op::PreviewKeyPolicy => on(f, admin::preview_key),
        Op::ListAuditEvents => on(f, admin::get_audit),
        Op::GetStatus => on(f, admin::get_status),
        Op::ListExcluded => on(f, admin::list_excluded),
        Op::SendTestNotification => on(f, admin::send_test_notification),
        Op::ListApprovals => on(f, approval_service::list_approvals),
        Op::ApproveApproval => on(f, approval_service::approve_approval),
        Op::DenyApproval => on(f, approval_service::deny_approval),
        Op::RevokeGrant => on(f, approval_service::revoke_grant_route),
        Op::AdminRotateAbort => on(f, rotate_credential::admin_abort_route),
        Op::RunReminders => on(f, admin::run_reminders),
        Op::ListSshTargets => on(f, ssh_targets::list_targets),
        Op::CreateSshTarget => on(f, ssh_targets::create_target),
        Op::UpdateSshTarget => on(f, ssh_targets::patch_target),
        Op::DeleteSshTarget => on(f, ssh_targets::delete_target),
    }
}

/// The routes of one group as a router. Routes that share a path (the method
/// routers are merged by axum) end up on one path entry.
fn group_router(group: Group) -> Router<Arc<AppState>> {
    ROUTES
        .iter()
        .filter(|r| r.group == group)
        .fold(Router::new(), |router, r| router.route(r.path, handler(r)))
}

/// Adds `Cache-Control: no-store` to a response that has no `Cache-Control`.
async fn no_store(
    request: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .entry(axum::http::header::CACHE_CONTROL)
        .or_insert(axum::http::HeaderValue::from_static("no-store"));
    response
}

pub fn router(state: Arc<AppState>) -> Router {
    // Agent endpoints: configurable, default 120 requests/min sustained with a
    // burst of 20 — a single agent making one call per second (60/min) fits
    // with headroom. Validated > 0 in Config::validate.
    let agent_limiter = LimitState::new(
        "agent",
        state.config.agent_rate_limit_per_minute,
        state.config.agent_rate_limit_burst,
        state.events.clone(),
    );

    // Admin endpoints: configurable, default 30 requests/min sustained with a
    // burst of 5. Admin actions (unlock, key management, audit queries) are
    // infrequent by design; stricter limits slow down admin key guessing.
    let admin_limiter = LimitState::new(
        "admin",
        state.config.admin_rate_limit_per_minute,
        state.config.admin_rate_limit_burst,
        state.events.clone(),
    );

    // Validated in Config::validate, so every entry parses.
    let trusted = TrustedProxies(Arc::new(
        split_list(&state.config.trusted_proxies)
            .iter()
            .filter_map(|e| Cidr::parse(e))
            .collect(),
    ));

    let prefix = state.config.api_prefix.clone();

    // The OpenAPI document is parsed once, here. The YAML is part of the
    // binary, so a failure is a bug and must stop startup, not leave the
    // endpoint broken (a unit test keeps it from shipping).
    let openapi_docs = Arc::new(
        openapi::OpenApiDocs::build(&prefix)
            .unwrap_or_else(|e| panic!("embedded OpenAPI document is invalid: {e}")),
    );

    // Layer ordering: Axum runs the last-added layer first.
    // Extension (outer, added second) adds the limiter to request extensions.
    // rate_limit middleware (inner, added first) reads it from extensions.
    // The client IP it keys on comes from the request-context middleware,
    // which wraps the whole router (see the end of this function).
    //
    // The OpenAPI document counts against the agent limiter, also when it is
    // fetched with the admin key.
    let agent_routes = group_router(Group::Agent)
        .layer(middleware::from_fn(rate_limit))
        .layer(Extension(agent_limiter))
        .layer(Extension(openapi_docs));

    let admin_routes = group_router(Group::Admin)
        .layer(middleware::from_fn(rate_limit))
        .layer(Extension(admin_limiter));

    // Nothing an API route answers may be stored by a cache between Ferrowarden
    // and its caller: the answers hold key names, credential names and hosts,
    // and a shared cache would hand them to a caller that never
    // authenticated. A route that sets its own `Cache-Control` keeps it.
    let api = agent_routes
        .merge(admin_routes)
        .layer(middleware::from_fn(no_store));

    // Health check: public, no auth, no rate limit, never prefixed.
    // Used by Docker healthcheck and reverse proxies.
    let router = group_router(Group::Public);
    let router = if prefix.is_empty() {
        router.merge(api)
    } else {
        // Config::load normalizes the prefix to "/seg[/seg...]".
        router.nest(&prefix, api)
    };
    // Every request runs to its end in a task of its own, so a client that
    // goes away cannot stop a handler between a change and its event
    // (middleware::run_to_end). Inside the request context, so the task has
    // the request id and client IP.
    let in_flight = state.requests.clone();
    // Outermost layer, added last: every response (including /health, 404s and
    // 429s) gets an X-Request-Id, and the client IP is computed exactly once.
    router
        .with_state(state)
        .layer(middleware::from_fn_with_state(in_flight, run_to_end))
        .layer(middleware::from_fn_with_state(trusted, request_context))
}

#[cfg(test)]
mod tests;
