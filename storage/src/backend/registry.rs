// Copyright 2020 Ant Group. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Storage backend driver to access blobs on container image registry.
use std::collections::HashMap;
use std::error::Error;
use std::io::{Read, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fmt, thread};

use arc_swap::{ArcSwap, ArcSwapOption};
use base64::Engine;
pub use reqwest::header::HeaderMap;
use reqwest::header::{HeaderValue, CONTENT_LENGTH};
use reqwest::{Method, StatusCode};
use url::{ParseError, Url};

use nydus_api::RegistryConfig;
use nydus_utils::metrics::BackendMetrics;

use crate::backend::connection::{Connection, ConnectionConfig, ConnectionError, ReqBody};
use crate::backend::request;
use crate::backend::request::is_success_status;
use crate::backend::{
    BackendContext, BackendError, BackendResult, BlobBackend, BlobReader, ErrorClass,
    RequestSource, RetryPolicy,
};

const REGISTRY_CLIENT_ID: &str = "nydus-registry-client";
const HEADER_AUTHORIZATION: &str = "Authorization";
const HEADER_WWW_AUTHENTICATE: &str = "www-authenticate";

const REGISTRY_DEFAULT_TOKEN_EXPIRATION: u64 = 10 * 60; // in seconds
const REGISTRY_CONFIG_POLL_INTERVAL: u64 = 5; // in seconds

// Refresh tokens this many seconds before they expire to avoid using an expired token.
const REGISTRY_TOKEN_REFRESH_MARGIN: u64 = 20; // in seconds

// Spread proactive refreshes across backends.
const REGISTRY_TOKEN_REFRESH_JITTER_MAX: u64 = 5 * 60; // in seconds
const REGISTRY_TOKEN_REFRESH_JITTER_DIVISOR: u64 = 10;
const REGISTRY_TOKEN_REFRESH_BACKOFF_INITIAL: u64 = REGISTRY_CONFIG_POLL_INTERVAL; // in seconds
const REGISTRY_TOKEN_REFRESH_BACKOFF_MAX: u64 = 10 * 60; // in seconds

/// Error codes related to registry storage backend operations.
#[derive(Debug)]
pub enum RegistryError {
    Common(String),
    Url(String, ParseError),
    Request(ConnectionError),
    Scheme(String),
    Transport(std::io::Error),
    #[cfg(feature = "backend-dragonfly-proxy")]
    Proxy(request::RequestError),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::Common(s) => write!(f, "failed to access blob from registry, {}", s),
            RegistryError::Url(u, e) => write!(f, "failed to parse URL {}, {}", u, e),
            RegistryError::Request(e) => write!(f, "failed to issue request, {}", e),
            RegistryError::Scheme(s) => write!(f, "invalid scheme, {}", s),
            RegistryError::Transport(e) => write!(f, "network transport error, {}", e),
            #[cfg(feature = "backend-dragonfly-proxy")]
            RegistryError::Proxy(e) => write!(f, "proxy error: {:?}", e),
        }
    }
}

impl From<RegistryError> for BackendError {
    fn from(error: RegistryError) -> Self {
        // Proxy errors must surface as BackendError::Request so that
        // retry_op's is_proxy_forbidden/is_proxy_limited checks match.
        #[cfg(feature = "backend-dragonfly-proxy")]
        if let RegistryError::Proxy(e) = error {
            return BackendError::Request(e);
        }
        BackendError::Registry(error)
    }
}

type RegistryResult<T> = std::result::Result<T, RegistryError>;

/// Convert a `RequestError` into a `RegistryError`, preserving proxy error types
/// so that retry_op's is_proxy_forbidden/is_proxy_limited checks work correctly.
fn request_err_to_registry(e: request::RequestError) -> RegistryError {
    match e {
        request::RequestError::Connection(ce) => RegistryError::Request(ce),
        #[cfg(feature = "backend-dragonfly-proxy")]
        e @ request::RequestError::Proxy(_) => RegistryError::Proxy(e),
        other => RegistryError::Request(ConnectionError::ErrorWithMsg(format!("{:?}", other))),
    }
}

/// Convert a request::Response into a RegistryResult, checking status if needed.
fn respond(resp: request::Response, catch_status: bool) -> RegistryResult<request::Response> {
    if !catch_status || is_success_status(resp.status()) {
        Ok(resp)
    } else {
        let mut err = resp.status_error(String::new());
        err.message = resp
            .text()
            .unwrap_or_else(|e| format!("failed to read response body: {}", e));
        Err(RegistryError::Request(ConnectionError::Status(err)))
    }
}

#[derive(Default)]
struct Cache(RwLock<String>);

impl Cache {
    fn new(val: String) -> Self {
        Cache(RwLock::new(val))
    }

    fn get(&self) -> String {
        let cached_guard = self.0.read().unwrap();
        if !cached_guard.is_empty() {
            return cached_guard.clone();
        }
        String::new()
    }

    fn set(&self, last: &str, current: String) {
        if last != current {
            let mut cached_guard = self.0.write().unwrap();
            *cached_guard = current;
        }
    }
}

enum ConfigAuthUpdate {
    Clear,
    Basic(String),
    RefreshBearer(BearerAuth),
}

#[derive(Default)]
struct HashCache<T>(RwLock<HashMap<String, T>>);

impl<T> HashCache<T> {
    fn new() -> Self {
        HashCache(RwLock::new(HashMap::new()))
    }

    fn get(&self, key: &str) -> Option<T>
    where
        T: Clone,
    {
        let cached_guard = self.0.read().unwrap();
        cached_guard.get(key).cloned()
    }

    fn set(&self, key: String, value: T) {
        let mut cached_guard = self.0.write().unwrap();
        cached_guard.insert(key, value);
    }

    fn remove(&self, key: &str) {
        let mut cached_guard = self.0.write().unwrap();
        cached_guard.remove(key);
    }
}

#[derive(Clone, serde::Deserialize)]
struct TokenResponse {
    /// Registry token string.
    /// This field might vary depending on the registry server.
    #[serde(default)]
    token: String,
    #[serde(default)]
    access_token: String,
    /// Registry token period of validity, in seconds.
    #[serde(default = "default_expires_in")]
    expires_in: u64,
}

fn default_expires_in() -> u64 {
    REGISTRY_DEFAULT_TOKEN_EXPIRATION
}

impl TokenResponse {
    // Extract the bearer token from the registry auth server response
    fn from_resp(resp: request::Response) -> Result<Self> {
        let body = resp.text().map_err(|e| einval!(e))?;
        let mut token: TokenResponse = serde_json::from_str(&body).map_err(|e| {
            einval!(format!(
                "failed to decode registry auth server response: {:?}",
                e
            ))
        })?;

        if token.token.is_empty() {
            if token.access_token.is_empty() {
                return Err(einval!("failed to get auth token from registry"));
            }
            token.token = token.access_token.clone();
        }
        Ok(token)
    }
}

#[derive(Debug)]
struct BasicAuth {
    #[allow(unused)]
    realm: String,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct BearerAuth {
    realm: String,
    service: String,
    scope: String,
}

#[derive(Debug)]
#[allow(dead_code)]
enum Auth {
    Basic(BasicAuth),
    Bearer(BearerAuth),
}

pub struct Scheme(AtomicBool);

impl Scheme {
    fn new(value: bool) -> Self {
        Scheme(AtomicBool::new(value))
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.load(Ordering::Relaxed) {
            write!(f, "https")
        } else {
            write!(f, "http")
        }
    }
}

struct RegistryState {
    id: String,
    // HTTP scheme like: https, http
    scheme: Scheme,
    host: String,
    // Image repo name like: library/ubuntu
    repo: String,
    // How reads are retried, including the configured retry limit
    retry_policy: RetryPolicy,
    // When true, skip TLS certificate verification AND allow HTTPS-to-HTTP fallback.
    // When false (default), TLS errors propagate as-is without falling back to HTTP.
    skip_verify: bool,
    // Scheme specified for blob server
    blob_url_scheme: String,
    // Replace registry redirected url host with the given host
    blob_redirected_host: String,
    // Cache bearer token (get from registry authentication server) or basic authentication auth string.
    // We need use it to reduce the pressure on token authentication server or reduce the base64 compute workload for every request.
    // Use RwLock here to avoid using mut backend trait object.
    // Example: RwLock<"Bearer <token>">
    //          RwLock<"Basic base64(<username:password>)">
    cached_auth: Cache,
    // Cache the last registry_auth value observed from the dynamic config API.
    cached_config_auth: Cache,
    // Cache for the HTTP method when getting auth, it is "true" when using "GET" method.
    // Due to the different implementations of various image registries, auth requests
    // may use the GET or POST methods, we need to cache the method after the
    // fallback, so it can be reused next time and reduce an unnecessary request.
    cached_auth_using_http_get: HashCache<bool>,
    // Cache 30X redirect url
    // Example: RwLock<HashMap<"<blob_id>", "<redirected_url>">>
    cached_redirect: HashCache<String>,
    // The epoch timestamp for the next background token refresh attempt,
    // including proactive jitter and failure backoff.
    token_refresh_at: ArcSwapOption<u64>,
    // Cache bearer auth for refreshing token.
    cached_bearer_auth: ArcSwapOption<BearerAuth>,
}

fn token_refresh_jitter_max(ttl_secs: u64) -> u64 {
    std::cmp::min(
        ttl_secs / REGISTRY_TOKEN_REFRESH_JITTER_DIVISOR,
        REGISTRY_TOKEN_REFRESH_JITTER_MAX,
    )
}

fn token_refresh_at(now: u64, ttl_secs: u64) -> u64 {
    use rand::Rng;

    let jitter_max = token_refresh_jitter_max(ttl_secs);
    let jitter = rand::thread_rng().gen_range(0..=jitter_max);
    let expires_at = now + ttl_secs;
    let refresh_before_expiration = REGISTRY_TOKEN_REFRESH_MARGIN + jitter;

    std::cmp::max(now, expires_at.saturating_sub(refresh_before_expiration))
}

fn next_token_refresh_backoff(backoff_secs: &mut u64) -> u64 {
    let current = *backoff_secs;
    *backoff_secs = (*backoff_secs * 2).min(REGISTRY_TOKEN_REFRESH_BACKOFF_MAX);
    current
}

impl RegistryState {
    fn url(&self, path: &str, query: &[&str]) -> std::result::Result<String, ParseError> {
        let path = if query.is_empty() {
            format!("/v2/{}{}", self.repo, path)
        } else {
            format!("/v2/{}{}?{}", self.repo, path, query.join("&"))
        };
        let url = format!("{}://{}", self.scheme, self.host.as_str());
        let url = Url::parse(url.as_str())?;
        let url = url.join(path.as_str())?;

        Ok(url.to_string())
    }

    fn needs_fallback_http(&self, e: &dyn Error) -> bool {
        if !self.skip_verify {
            return false;
        }
        match e.source() {
            Some(err) => match err.source() {
                Some(err) => {
                    if !self.scheme.0.load(Ordering::Relaxed) {
                        return false;
                    }
                    let msg = err.to_string().to_lowercase();
                    // If we attempt to establish a TLS connection with the HTTP registry server,
                    // we are likely to encounter these types of error:
                    // https://github.com/openssl/openssl/blob/6b3d28757620e0781bb1556032bb6961ee39af63/crypto/err/openssl.txt#L1574
                    // https://github.com/containerd/nerdctl/blob/225a70bdc3b93cdb00efac7db1ceb50c098a8a16/pkg/cmd/image/push.go#LL135C66-L135C66
                    let fallback = msg.contains("wrong version number")
                        || msg.contains("connection refused")
                        || msg.to_lowercase().contains("ssl");
                    if fallback {
                        warn!("fallback to http due to tls connection error: {}", err);
                    }
                    fallback
                }
                None => false,
            },
            None => false,
        }
    }

    fn get_config_auth(&self) -> String {
        nydus_utils::config::get(&self.id, &nydus_utils::config::Keys::RegistryAuth)
    }

    fn set_config_auth(&self, auth: Option<String>) {
        if let Some(auth) = auth {
            nydus_utils::config::set(
                &self.id,
                &nydus_utils::config::Keys::RegistryAuth,
                auth.clone(),
            );
        }
    }

    fn clear_cached_auth(&self) {
        let last_cached_auth = self.cached_auth.get();
        self.cached_auth.set(&last_cached_auth, String::new());
        self.token_refresh_at.store(None);
    }

    fn detect_config_auth_update(&self) -> Option<ConfigAuthUpdate> {
        let last_config_auth = self.cached_config_auth.get();
        let (config_auth, changed) = nydus_utils::config::get_changed(
            &self.id,
            &nydus_utils::config::Keys::RegistryAuth,
            &last_config_auth,
        );
        if !changed {
            return None;
        }

        self.cached_config_auth
            .set(&last_config_auth, config_auth.clone());

        if config_auth.is_empty() {
            return Some(ConfigAuthUpdate::Clear);
        }

        if let Some(cached_bearer_auth) = self.cached_bearer_auth.load().as_deref() {
            return Some(ConfigAuthUpdate::RefreshBearer(
                cached_bearer_auth.to_owned(),
            ));
        }

        Some(ConfigAuthUpdate::Basic(config_auth))
    }

    fn refresh_cached_auth_from_config(&self, request: &request::Request) {
        match self.detect_config_auth_update() {
            None => {}
            Some(ConfigAuthUpdate::Clear) => self.clear_cached_auth(),
            Some(ConfigAuthUpdate::Basic(config_auth)) => {
                let last_cached_auth = self.cached_auth.get();
                self.cached_auth
                    .set(&last_cached_auth, format!("Basic {}", config_auth));
                self.token_refresh_at.store(None);
                debug!("refreshed basic registry auth after registry_auth config update");
            }
            Some(ConfigAuthUpdate::RefreshBearer(auth)) => {
                match self.get_token(auth, request, RequestSource::OnDemand) {
                    Ok(token) => {
                        let last_cached_auth = self.cached_auth.get();
                        self.cached_auth
                            .set(&last_cached_auth, format!("Bearer {}", token.token));
                        debug!("refreshed bearer registry token after registry_auth config update");
                    }
                    Err(err) => {
                        warn!(
                        "failed to refresh registry token after registry_auth config update: {}",
                        err
                    );
                        self.clear_cached_auth();
                    }
                }
            }
        }
    }

    // Request registry authentication server to get bearer token
    fn get_token(
        &self,
        auth: BearerAuth,
        request: &request::Request,
        source: RequestSource,
    ) -> RegistryResult<TokenResponse> {
        let http_get = self
            .cached_auth_using_http_get
            .get(&self.host)
            .unwrap_or_default();
        let resp = if http_get {
            self.fetch_token(&auth, request, Method::GET, source)?
        } else {
            match self.fetch_token(&auth, request, Method::POST, source) {
                Ok(resp) => resp,
                // A GET wouldn't fare better when the auth server is rate limiting or the
                // connection is shut down, and it would add to the load.
                Err(RegistryError::Request(e))
                    if matches!(e, ConnectionError::Disconnected)
                        || matches!(
                            e.classify(),
                            ErrorClass::RateLimited { .. } | ErrorClass::HostHeld
                        ) =>
                {
                    return Err(RegistryError::Request(e));
                }
                Err(_) => {
                    warn!("retry http GET method to get auth token");
                    let resp = self.fetch_token(&auth, request, Method::GET, source)?;
                    // Cache http method for next use.
                    self.cached_auth_using_http_get.set(self.host.clone(), true);
                    resp
                }
            }
        };

        let ret = TokenResponse::from_resp(resp).map_err(|e| {
            RegistryError::Common(format!("failed to get auth token from registry: {:?}", e))
        })?;

        if let Ok(now_timestamp) = SystemTime::now().duration_since(UNIX_EPOCH) {
            let now = now_timestamp.as_secs();
            let expires_at = now + ret.expires_in;
            let refresh_at = token_refresh_at(now, ret.expires_in);
            self.token_refresh_at.store(Some(Arc::new(refresh_at)));
            debug!(
                "cached bearer auth, expires at: {}, refresh at: {}",
                expires_at, refresh_at
            );
        }

        // Cache bearer auth for refreshing token.
        self.cached_bearer_auth.store(Some(Arc::new(auth)));

        Ok(ret)
    }

    // Fetches a bearer token from the registry's authentication
    fn fetch_token(
        &self,
        auth: &BearerAuth,
        request: &request::Request,
        method: Method,
        source: RequestSource,
    ) -> RegistryResult<request::Response> {
        let mut headers = HeaderMap::new();

        let config_auth = self.get_config_auth();
        if !config_auth.is_empty() {
            headers.insert(
                HEADER_AUTHORIZATION,
                format!("Basic {}", config_auth).parse().unwrap(),
            );
        }

        let mut query: Option<&[(&str, &str)]> = None;
        let mut body = None;

        let query_params_get;

        match method {
            Method::GET => {
                query_params_get = [
                    ("service", auth.service.as_str()),
                    ("scope", auth.scope.as_str()),
                    ("client_id", REGISTRY_CLIENT_ID),
                ];
                query = Some(&query_params_get);
            }
            Method::POST => {
                let mut form = HashMap::new();
                form.insert("service".to_string(), auth.service.clone());
                form.insert("scope".to_string(), auth.scope.clone());
                form.insert("client_id".to_string(), REGISTRY_CLIENT_ID.to_string());
                body = Some(ReqBody::Form(form));
            }
            _ => {
                return Err(RegistryError::Common(format!(
                    "unsupported auth method {method}"
                )))
            }
        }

        let mut ctx = BackendContext {
            request_source: source,
            ..Default::default()
        };
        let token_resp = request
            .call::<&[u8]>(
                method.clone(),
                auth.realm.as_str(),
                query,
                body,
                &mut headers,
                true,
                &mut ctx,
                true, // temp_disable_proxy: auth always goes direct
            )
            .map_err(move |e| {
                warn!(
                    "failed to request registry auth server by {:?} method: {:?}",
                    method, e
                );
                request_err_to_registry(e)
            })?;

        Ok(token_resp)
    }

    fn get_auth_header(
        &self,
        auth: Auth,
        request: &request::Request,
        source: RequestSource,
    ) -> RegistryResult<String> {
        match auth {
            Auth::Basic(_) => Ok(format!("Basic {}", self.get_config_auth())),
            Auth::Bearer(auth) => {
                let token = self.get_token(auth, request, source)?;
                Ok(format!("Bearer {}", token.token))
            }
        }
    }

    /// Parse `www-authenticate` response header respond from registry server
    /// The header format like: `Bearer realm="https://auth.my-registry.com/token",service="my-registry.com",scope="repository:test/repo:pull,push"`
    fn parse_auth(source: &HeaderValue) -> Option<Auth> {
        let source = source.to_str().unwrap();
        let source: Vec<&str> = source.splitn(2, ' ').collect();
        if source.len() < 2 {
            return None;
        }
        let scheme = source[0].trim();
        let pairs = source[1].trim();
        let pairs = pairs.split("\",");
        let mut paras = HashMap::new();
        for pair in pairs {
            let pair: Vec<&str> = pair.trim().split('=').collect();
            if pair.len() < 2 {
                return None;
            }
            let key = pair[0].trim();
            let value = pair[1].trim().trim_matches('"');
            paras.insert(key, value);
        }

        match scheme {
            "Basic" => {
                let realm = if let Some(realm) = paras.get("realm") {
                    (*realm).to_string()
                } else {
                    String::new()
                };
                Some(Auth::Basic(BasicAuth { realm }))
            }
            "Bearer" => {
                if !paras.contains_key("realm") || !paras.contains_key("service") {
                    return None;
                }

                let scope = if let Some(scope) = paras.get("scope") {
                    (*scope).to_string()
                } else {
                    debug!("no scope specified for token auth challenge");
                    String::new()
                };

                Some(Auth::Bearer(BearerAuth {
                    realm: (*paras.get("realm").unwrap()).to_string(),
                    service: (*paras.get("service").unwrap()).to_string(),
                    scope,
                }))
            }
            _ => None,
        }
    }

    fn fallback_http(&self) {
        self.scheme.0.store(false, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct First {
    inner: Arc<ArcSwap<Once>>,
}

impl First {
    fn new() -> Self {
        First {
            inner: Arc::new(ArcSwap::new(Arc::new(Once::new()))),
        }
    }

    fn once<F>(&self, f: F)
    where
        F: FnOnce(),
    {
        self.inner.load().call_once(f)
    }

    fn renew(&self) {
        self.inner.store(Arc::new(Once::new()));
    }

    fn handle<F, T>(&self, handle: &mut F) -> Option<BackendResult<T>>
    where
        F: FnMut() -> BackendResult<T>,
    {
        let mut ret = None;
        // Call once twice to ensure the subsequent requests use the new
        // Once instance after renew happens.
        for _ in 0..=1 {
            self.once(|| {
                ret = Some(handle().inspect_err(|_err| {
                    // Replace the Once instance so that we can retry it when
                    // the handle call failed.
                    self.renew();
                }));
            });
            if ret.is_some() {
                break;
            }
        }
        ret
    }

    /// When invoking concurrently, only one of the handle methods will be executed first,
    /// then subsequent handle methods will be allowed to execute concurrently.
    ///
    /// Nydusd uses a registry backend which generates a surge of blob requests without
    /// auth tokens on initial startup, this caused mirror backends (e.g. dragonfly)
    /// to process very slowly. The method implements waiting for the first blob request
    /// to complete before making other blob requests, this ensures the first request
    /// caches a valid registry auth token, and subsequent concurrent blob requests can
    /// reuse the cached token.
    fn handle_force<F, T>(&self, handle: &mut F) -> BackendResult<T>
    where
        F: FnMut() -> BackendResult<T>,
    {
        self.handle(handle).unwrap_or_else(handle)
    }
}

struct RegistryReader {
    blob_id: String,
    request: Arc<request::Request>,
    state: Arc<RegistryState>,
    metrics: Arc<BackendMetrics>,
    first: First,
}

impl RegistryReader {
    /// Request registry server with `authorization` header
    ///
    /// Bearer token authenticate workflow:
    ///
    /// Request:  POST https://my-registry.com/test/repo/blobs/uploads
    /// Response: status: 401 Unauthorized
    ///           header: www-authenticate: Bearer realm="https://auth.my-registry.com/token",service="my-registry.com",scope="repository:test/repo:pull,push"
    ///
    /// Request:  POST https://auth.my-registry.com/token
    ///           body: "service=my-registry.com&scope=repository:test/repo:pull,push&grant_type=password&username=x&password=x&client_id=nydus-registry-client"
    /// Response: status: 200 Ok
    ///           body: { "token": "<token>" }
    ///
    /// Request:  POST https://my-registry.com/test/repo/blobs/uploads
    ///           header: authorization: Bearer <token>
    /// Response: status: 200 Ok
    ///
    /// Basic authenticate workflow:
    ///
    /// Request:  POST https://my-registry.com/test/repo/blobs/uploads
    /// Response: status: 401 Unauthorized
    ///           header: www-authenticate: Basic
    ///
    /// Request:  POST https://my-registry.com/test/repo/blobs/uploads
    ///           header: authorization: Basic base64(<username:password>)
    /// Response: status: 200 Ok
    fn request<R: Read + Clone + Send + 'static>(
        &self,
        method: Method,
        url: &str,
        data: Option<ReqBody<R>>,
        mut headers: HeaderMap,
        catch_status: bool,
        context: &mut BackendContext,
    ) -> RegistryResult<request::Response> {
        // Try get authorization header from cache for this request
        let mut last_cached_auth = String::new();
        let cached_auth = self.state.cached_auth.get();
        if !cached_auth.is_empty() {
            last_cached_auth = cached_auth.clone();
            headers.insert(
                HEADER_AUTHORIZATION,
                HeaderValue::from_str(cached_auth.as_str()).unwrap(),
            );
        }

        // For upload request with payload, the auth header should be cached
        // after create_upload(), so we can request registry server directly
        if let Some(data) = data {
            return self
                .request
                .call(
                    method,
                    url,
                    None,
                    Some(data),
                    &mut headers,
                    catch_status,
                    context,
                    false,
                )
                .map_err(request_err_to_registry);
        }

        // Try to request registry server with `authorization` header
        let mut resp = self
            .request
            .call::<&[u8]>(
                method.clone(),
                url,
                None,
                None,
                &mut headers,
                false,
                context,
                false,
            )
            .map_err(request_err_to_registry)?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            if headers.contains_key(HEADER_AUTHORIZATION) {
                // If we request registry (harbor server) with expired authorization token,
                // the `www-authenticate: Basic realm="harbor"` in response headers is not expected.
                // Related code in harbor:
                // https://github.com/goharbor/harbor/blob/v2.5.3/src/server/middleware/v2auth/auth.go#L98
                //
                // We can remove the expired authorization token and
                // resend the request to get the correct "www-authenticate" value.
                headers.remove(HEADER_AUTHORIZATION);

                resp = self
                    .request
                    .call::<&[u8]>(
                        method.clone(),
                        url,
                        None,
                        None,
                        &mut headers,
                        false,
                        context,
                        false,
                    )
                    .map_err(request_err_to_registry)?;
            };

            if let Some(resp_auth_header) = resp.headers().get(HEADER_WWW_AUTHENTICATE) {
                // Get token from registry authorization server
                if let Some(auth) = RegistryState::parse_auth(resp_auth_header) {
                    let auth_header =
                        self.state
                            .get_auth_header(auth, &self.request, context.request_source)?;

                    headers.insert(
                        HEADER_AUTHORIZATION,
                        HeaderValue::from_str(auth_header.as_str()).unwrap(),
                    );

                    // Try to request registry server with `authorization` header again
                    let resp = self
                        .request
                        .call(
                            method,
                            url,
                            None,
                            data,
                            &mut headers,
                            catch_status,
                            context,
                            false,
                        )
                        .map_err(request_err_to_registry)?;

                    let status = resp.status();
                    if is_success_status(status) {
                        // Cache authorization header for next request
                        self.state.cached_auth.set(&last_cached_auth, auth_header)
                    }
                    return respond(resp, catch_status);
                }
            }
        }

        respond(resp, catch_status)
    }

    /// Read data from registry server
    ///
    /// Step:
    ///
    /// Request:  GET /blobs/sha256:<blob_id>
    /// Response: status: 307 Temporary Redirect
    ///           header: location: https://raw-blob-storage-host.com/signature=x
    ///
    /// Request:  GET https://raw-blob-storage-host.com/signature=x
    /// Response: status: 200 Ok / 403 Forbidden
    /// If responding 403, we need to repeat step one
    fn _try_read(
        &self,
        buf: &mut [u8],
        offset: u64,
        allow_retry: bool,
        context: &mut BackendContext,
    ) -> RegistryResult<usize> {
        let url = format!("/blobs/sha256:{}", self.blob_id);
        let url = self
            .state
            .url(url.as_str(), &[])
            .map_err(|e| RegistryError::Url(url, e))?;
        let mut headers = HeaderMap::new();
        let end_at = offset + buf.len() as u64 - 1;
        let range = format!("bytes={offset}-{end_at}");
        headers.insert("Range", range.parse().unwrap());

        let mut resp;
        let cached_redirect = self.state.cached_redirect.get(&self.blob_id);

        if let Some(cached_redirect) = cached_redirect {
            resp = self
                .request
                .call::<&[u8]>(
                    Method::GET,
                    cached_redirect.as_str(),
                    None,
                    None,
                    &mut headers,
                    false,
                    context,
                    false,
                )
                .map_err(request_err_to_registry)?;

            // The request has expired or has been denied, need to re-request
            if allow_retry
                && [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&resp.status())
            {
                warn!(
                    "The redirected link has expired: {}, will retry read",
                    cached_redirect.as_str()
                );
                self.state.cached_redirect.remove(&self.blob_id);
                // Try read again only once
                return self._try_read(buf, offset, false, context);
            }
        } else {
            resp = match self.request::<&[u8]>(
                Method::GET,
                url.as_str(),
                None,
                headers.clone(),
                false,
                context,
            ) {
                Ok(res) => res,
                Err(RegistryError::Request(ConnectionError::Common(e)))
                    if self.state.needs_fallback_http(&e) =>
                {
                    self.state.fallback_http();
                    let url = format!("/blobs/sha256:{}", self.blob_id);
                    let url = self
                        .state
                        .url(url.as_str(), &[])
                        .map_err(|e| RegistryError::Url(url, e))?;
                    self.request::<&[u8]>(
                        Method::GET,
                        url.as_str(),
                        None,
                        headers.clone(),
                        false,
                        context,
                    )?
                }
                Err(RegistryError::Request(ConnectionError::Common(e))) => {
                    if e.to_string().contains("self signed certificate") {
                        warn!("try to enable \"skip_verify: true\" option");
                    }
                    return Err(RegistryError::Request(ConnectionError::Common(e)));
                }
                Err(e) => {
                    return Err(e);
                }
            };
            let status = resp.status();
            let need_redirect =
                status >= StatusCode::MULTIPLE_CHOICES && status < StatusCode::BAD_REQUEST;

            // Handle redirect request and cache redirect url
            if need_redirect {
                if let Some(location) = resp.headers().get("location") {
                    let location = location.to_str().map_err(|e| {
                        RegistryError::Common(format!("invalid Location header: {}", e))
                    })?;
                    let mut location = Url::parse(&url)
                        .and_then(|base| base.join(location))
                        .map_err(|e| RegistryError::Url(location.to_string(), e))?;
                    // Note: Some P2P proxy server supports only scheme specified origin blob server,
                    // so we need change scheme to `blob_url_scheme` here
                    if !self.state.blob_url_scheme.is_empty() {
                        location
                            .set_scheme(&self.state.blob_url_scheme)
                            .map_err(|_| {
                                RegistryError::Scheme(self.state.blob_url_scheme.clone())
                            })?;
                    }
                    if !self.state.blob_redirected_host.is_empty() {
                        location
                            .set_host(Some(self.state.blob_redirected_host.as_str()))
                            .map_err(|e| {
                                error!(
                                    "Failed to set blob redirected host to {}: {:?}",
                                    self.state.blob_redirected_host.as_str(),
                                    e
                                );
                                RegistryError::Url(location.to_string(), e)
                            })?;
                        debug!("New redirected location {:?}", location.host_str());
                    }
                    let resp_ret = self
                        .request
                        .call::<&[u8]>(
                            Method::GET,
                            location.as_str(),
                            None,
                            None,
                            &mut headers,
                            true,
                            context,
                            false,
                        )
                        .map_err(request_err_to_registry);
                    match resp_ret {
                        Ok(_resp) => {
                            trace!(
                                "redirect cache for blob={}, status={}",
                                self.blob_id,
                                status,
                            );
                            resp = _resp;
                            self.state
                                .cached_redirect
                                .set(self.blob_id.clone(), location.as_str().to_string())
                        }
                        Err(err) => {
                            return Err(err);
                        }
                    }
                };
            } else {
                resp = respond(resp, true)?;
            }
        }

        let status = resp.status();
        if !status.is_success() {
            return Err(RegistryError::Request(ConnectionError::Status(
                resp.status_error(format!(
                    "unexpected HTTP {status} response to Range {range}"
                )),
            )));
        }
        resp.copy_to(buf)
            .map_err(|e| {
                RegistryError::Transport(std::io::Error::other(format!(
                    "HTTP {status} response to Range {range}; copying blob body failed: {e}"
                )))
            })
            .map(|size| size as usize)
    }

    /// Start a streaming read from the blob at the given offset.
    ///
    /// When `offset` is 0, the request is sent WITHOUT a Range header, causing
    /// Dragonfly dfdaemon to download and cache the entire blob. When `offset > 0`,
    /// an open-ended Range header (`bytes=offset-`) is used.
    fn _stream_read(
        &self,
        offset: u64,
        allow_retry: bool,
        context: &mut BackendContext,
    ) -> RegistryResult<Box<dyn Read + Send>> {
        let url = format!("/blobs/sha256:{}", self.blob_id);
        let url = self
            .state
            .url(url.as_str(), &[])
            .map_err(|e| RegistryError::Url(url, e))?;
        let mut headers = HeaderMap::new();

        // Only add Range header if offset > 0 (open-ended range to stream from offset).
        // When offset == 0: NO Range header — dfdaemon downloads full blob and caches it.
        if offset > 0 {
            let range = format!("bytes={}-", offset);
            headers.insert("Range", range.parse().unwrap());
        }

        let resp = self.request::<&[u8]>(
            Method::GET,
            url.as_str(),
            None,
            headers,
            allow_retry,
            context,
        )?;

        let status = resp.status();
        if !is_success_status(status) {
            return Err(RegistryError::Common(format!(
                "stream_read failed, status: {}",
                status,
            )));
        }

        Ok(resp.reader())
    }
}

impl BlobReader for RegistryReader {
    fn blob_size(&self) -> BackendResult<u64> {
        self.first.handle_force(&mut || -> BackendResult<u64> {
            let url = format!("/blobs/sha256:{}", self.blob_id);
            let url = self
                .state
                .url(&url, &[])
                .map_err(|e| RegistryError::Url(url, e))?;

            let mut ctx = BackendContext::default();
            let resp = match self.request::<&[u8]>(
                Method::HEAD,
                url.as_str(),
                None,
                HeaderMap::new(),
                true,
                &mut ctx,
            ) {
                Ok(res) => res,
                Err(RegistryError::Request(ConnectionError::Common(e)))
                    if self.state.needs_fallback_http(&e) =>
                {
                    self.state.fallback_http();
                    let url = format!("/blobs/sha256:{}", self.blob_id);
                    let url = self
                        .state
                        .url(&url, &[])
                        .map_err(|e| RegistryError::Url(url, e))?;
                    self.request::<&[u8]>(
                        Method::HEAD,
                        url.as_str(),
                        None,
                        HeaderMap::new(),
                        true,
                        &mut ctx,
                    )?
                }
                Err(e) => {
                    return Err(BackendError::from(e));
                }
            };
            let content_length = resp
                .headers()
                .get(CONTENT_LENGTH)
                .ok_or_else(|| RegistryError::Common("invalid content length".to_string()))?;

            Ok(content_length
                .to_str()
                .map_err(|err| RegistryError::Common(format!("invalid content length: {err:?}")))?
                .parse::<u64>()
                .map_err(|err| RegistryError::Common(format!("invalid content length: {err:?}")))?)
        })
    }

    fn try_read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
        self.try_read_ctx(buf, offset, None)
    }

    fn try_read_ctx(
        &self,
        buf: &mut [u8],
        offset: u64,
        ctx: Option<&mut BackendContext>,
    ) -> BackendResult<usize> {
        let mut default_ctx = BackendContext::default();
        let ctx = ctx.unwrap_or(&mut default_ctx);
        self.first.handle_force(&mut || -> BackendResult<usize> {
            self._try_read(buf, offset, true, ctx)
                .map_err(BackendError::from)
        })
    }

    fn try_stream_read(
        &self,
        offset: u64,
        ctx: Option<&mut BackendContext>,
    ) -> BackendResult<Box<dyn Read + Send>> {
        let mut default_ctx = BackendContext::default();
        let ctx = ctx.unwrap_or(&mut default_ctx);
        self.first
            .handle_force(&mut || -> BackendResult<Box<dyn Read + Send>> {
                self._stream_read(offset, true, ctx)
                    .map_err(BackendError::from)
            })
    }

    fn metrics(&self) -> &BackendMetrics {
        &self.metrics
    }

    fn retry_limit(&self) -> u8 {
        self.state.retry_policy.retry_limit
    }

    fn retry_policy(&self) -> RetryPolicy {
        self.state.retry_policy
    }
}

/// Storage backend based on image registry.
pub struct Registry {
    request: Arc<request::Request>,
    state: Arc<RegistryState>,
    metrics: Arc<BackendMetrics>,
    first: First,
}

impl Registry {
    #[allow(clippy::useless_let_if_seq)]
    pub fn new(config: &RegistryConfig, id: Option<&str>) -> Result<Registry> {
        let id = id.ok_or_else(|| einval!("Registry backend requires id"))?;
        let con_config: ConnectionConfig = config.clone().into();

        let retry_limit = con_config.retry_limit;
        let proxy_config = con_config.proxy.clone();
        let connection = Connection::new(&con_config)?;
        let request = request::Request::new(connection, proxy_config, false, id);
        let auth = trim(config.auth.clone());
        let registry_token = trim(config.registry_token.clone());
        Self::validate_authorization_info(&auth)?;
        let cached_auth = if let Some(registry_token) = registry_token {
            // Store the registry bearer token to cached_auth, prefer to
            // use the token stored in cached_auth to request registry.
            Cache::new(format!("Bearer {registry_token}"))
        } else {
            Cache::new(String::new())
        };

        let scheme = if !config.scheme.is_empty() && config.scheme == "http" {
            Scheme::new(false)
        } else {
            Scheme::new(true)
        };

        let state = Arc::new(RegistryState {
            id: id.to_owned(),
            scheme,
            host: config.host.clone(),
            repo: config.repo.clone(),
            cached_auth,
            cached_config_auth: Cache::new(auth.clone().unwrap_or_default()),
            retry_policy: RetryPolicy::new(retry_limit)
                .with_request_timeout(Duration::from_secs(config.timeout as u64)),
            skip_verify: config.skip_verify,
            blob_url_scheme: config.blob_url_scheme.clone(),
            blob_redirected_host: config.blob_redirected_host.clone(),
            cached_auth_using_http_get: HashCache::new(),
            cached_redirect: HashCache::new(),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(None),
        });
        state.set_config_auth(auth);

        let registry = Registry {
            request,
            state,
            metrics: BackendMetrics::new(id, "registry"),
            first: First::new(),
        };

        registry.start_refresh_token_thread();
        info!("Refresh token thread started.");

        Ok(registry)
    }

    fn validate_authorization_info(auth: &Option<String>) -> Result<()> {
        if let Some(auth) = &auth {
            let auth: Vec<u8> = base64::engine::general_purpose::STANDARD
                .decode(auth.as_bytes())
                .map_err(|e| {
                    einval!(format!(
                        "Invalid base64 encoded registry auth config: {:?}",
                        e
                    ))
                })?;
            let auth = std::str::from_utf8(&auth).map_err(|e| {
                einval!(format!(
                    "Invalid utf-8 encoded registry auth config: {:?}",
                    e
                ))
            })?;
            let auth: Vec<&str> = auth.splitn(2, ':').collect();
            if auth.len() < 2 {
                return Err(einval!("Invalid registry auth config"));
            }
        }
        Ok(())
    }

    fn start_refresh_token_thread(&self) {
        let request = self.request.clone();
        let state = self.state.clone();
        thread::spawn(move || {
            let mut refresh_backoff_secs = REGISTRY_TOKEN_REFRESH_BACKOFF_INITIAL;
            loop {
                // Check for config auth changes every tick.
                state.refresh_cached_auth_from_config(&request);

                if let Ok(now_timestamp) = SystemTime::now().duration_since(UNIX_EPOCH) {
                    let now = now_timestamp.as_secs();
                    if let Some(token_refresh_at) = state.token_refresh_at.load().as_deref() {
                        // Refresh token at the jittered proactive refresh time.
                        if now >= *token_refresh_at {
                            if let Some(cached_bearer_auth) =
                                state.cached_bearer_auth.load().as_deref()
                            {
                                match state.get_token(
                                    cached_bearer_auth.to_owned(),
                                    &request,
                                    RequestSource::OnDemand,
                                ) {
                                    Ok(token) => {
                                        let new_cached_auth = format!("Bearer {}", token.token);
                                        debug!(
                                            "[refresh_token_thread] registry token has been refreshed"
                                        );
                                        state
                                            .cached_auth
                                            .set(&state.cached_auth.get(), new_cached_auth);
                                        refresh_backoff_secs =
                                            REGISTRY_TOKEN_REFRESH_BACKOFF_INITIAL;
                                    }
                                    Err(err) => {
                                        let backoff =
                                            next_token_refresh_backoff(&mut refresh_backoff_secs);
                                        state.token_refresh_at.store(Some(Arc::new(now + backoff)));
                                        error!(
                                            "[refresh_token_thread] failed to refresh registry token: {}, retry after {}s",
                                            err, backoff
                                        );
                                    }
                                }
                            }
                        }
                    }
                }

                if request.is_shutdown() {
                    break;
                }
                thread::sleep(Duration::from_secs(REGISTRY_CONFIG_POLL_INTERVAL));
                if request.is_shutdown() {
                    break;
                }
            }
        });
    }
}

impl BlobBackend for Registry {
    fn shutdown(&self) {
        self.request.shutdown();
    }

    fn metrics(&self) -> &BackendMetrics {
        &self.metrics
    }

    fn get_reader(&self, blob_id: &str) -> BackendResult<Arc<dyn BlobReader>> {
        Ok(Arc::new(RegistryReader {
            blob_id: blob_id.to_owned(),
            state: self.state.clone(),
            request: self.request.clone(),
            metrics: self.metrics.clone(),
            first: self.first.clone(),
        }))
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.metrics.release().unwrap_or_else(|e| error!("{:?}", e));
    }
}

fn trim(value: Option<String>) -> Option<String> {
    if let Some(val) = value.as_ref() {
        let trimmed_val = val.trim();
        if trimmed_val.is_empty() {
            None
        } else if trimmed_val.len() == val.len() {
            value
        } else {
            Some(trimmed_val.to_string())
        }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::error::Error as StdError;
    use std::fmt::{Display, Formatter};

    #[cfg(feature = "backend-registry")]
    use http;

    #[derive(Debug)]
    struct NestedErr {
        msg: &'static str,
        source: Option<Box<dyn StdError + Send + Sync>>,
    }

    impl Display for NestedErr {
        fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}", self.msg)
        }
    }

    impl StdError for NestedErr {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            self.source
                .as_ref()
                .map(|source| &**source as &(dyn StdError + 'static))
        }
    }

    fn create_state(use_https: bool) -> RegistryState {
        create_state_with_skip_verify(use_https, false)
    }

    fn create_state_with_skip_verify(use_https: bool, skip_verify: bool) -> RegistryState {
        RegistryState {
            id: String::from("/"),
            scheme: Scheme::new(use_https),
            host: "example.com".to_string(),
            repo: "library/test".to_string(),
            retry_policy: RetryPolicy::new(5),
            skip_verify,
            blob_url_scheme: "https".to_string(),
            blob_redirected_host: "blob.example.com".to_string(),
            cached_auth_using_http_get: Default::default(),
            cached_auth: Default::default(),
            cached_config_auth: Default::default(),
            cached_redirect: Default::default(),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(None),
        }
    }

    fn nested_error(msg: &'static str) -> NestedErr {
        NestedErr {
            msg: "outer",
            source: Some(Box::new(NestedErr {
                msg: "middle",
                source: Some(Box::new(NestedErr { msg, source: None })),
            })),
        }
    }

    #[test]
    fn test_string_cache() {
        let cache = Cache::new("test".to_owned());

        assert_eq!(cache.get(), "test");

        cache.set("test", "test1".to_owned());
        assert_eq!(cache.get(), "test1");
        cache.set("test1", "test1".to_owned());
        assert_eq!(cache.get(), "test1");
    }

    #[test]
    fn test_hash_cache() {
        let cache = HashCache::new();

        assert_eq!(cache.get("test"), None);
        cache.set("test".to_owned(), "test".to_owned());
        assert_eq!(cache.get("test"), Some("test".to_owned()));
        cache.set("test".to_owned(), "test1".to_owned());
        assert_eq!(cache.get("test"), Some("test1".to_owned()));
        cache.remove("test");
        assert_eq!(cache.get("test"), None);
    }

    #[test]
    fn test_no_fallback_http_by_default() {
        // With skip_verify=false (default), never fall back to http.
        let state = create_state(true);
        assert_eq!(state.scheme.to_string(), "https");
        assert!(!state.needs_fallback_http(&nested_error("wrong version number")));
        assert!(!state.needs_fallback_http(&nested_error("SSL routines")));
    }

    #[test]
    fn test_scheme_and_fallback_http() {
        // With skip_verify=true and https, TLS errors trigger fallback.
        let state = create_state_with_skip_verify(true, true);
        assert_eq!(state.scheme.to_string(), "https");
        assert!(state.needs_fallback_http(&nested_error("wrong version number")));
        assert!(state.needs_fallback_http(&nested_error("SSL routines")));
        assert!(!state.needs_fallback_http(&nested_error("permission denied")));

        // With skip_verify=true and http, no fallback needed (already http).
        let state = create_state_with_skip_verify(false, true);
        assert_eq!(state.scheme.to_string(), "http");
        assert!(!state.needs_fallback_http(&nested_error("wrong version number")));
    }

    #[test]
    fn test_validate_authorization_info() {
        assert!(Registry::validate_authorization_info(&None).is_ok());

        let valid = Some(base64::engine::general_purpose::STANDARD.encode("user:pass"));
        assert!(Registry::validate_authorization_info(&valid).is_ok());

        let invalid_base64 = Some("%%%".to_string());
        assert!(Registry::validate_authorization_info(&invalid_base64).is_err());

        let invalid_utf8 = Some(base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe]));
        assert!(Registry::validate_authorization_info(&invalid_utf8).is_err());

        let missing_colon = Some(base64::engine::general_purpose::STANDARD.encode("useronly"));
        assert!(Registry::validate_authorization_info(&missing_colon).is_err());
    }

    #[test]
    fn test_detect_config_auth_update_basic() {
        let id = "/test-detect-config-auth-update-basic";
        let state = RegistryState {
            id: id.to_string(),
            scheme: Scheme::new(true),
            host: "example.com".to_string(),
            repo: "library/test".to_string(),
            retry_policy: RetryPolicy::new(5),
            skip_verify: false,
            blob_url_scheme: "https".to_string(),
            blob_redirected_host: "blob.example.com".to_string(),
            cached_auth_using_http_get: Default::default(),
            cached_auth: Default::default(),
            cached_config_auth: Default::default(),
            cached_redirect: Default::default(),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(None),
        };

        nydus_utils::config::set(
            id,
            &nydus_utils::config::Keys::RegistryAuth,
            "dGVzdDp0ZXN0".to_string(),
        );

        match state.detect_config_auth_update() {
            Some(ConfigAuthUpdate::Basic(auth)) => assert_eq!(auth, "dGVzdDp0ZXN0"),
            _ => panic!("unexpected config auth update result"),
        }
        assert!(state.detect_config_auth_update().is_none());

        nydus_utils::config::remove(id, &nydus_utils::config::Keys::RegistryAuth);
    }

    #[test]
    fn test_detect_config_auth_update_clear_and_refresh_bearer() {
        let id = "/test-detect-config-auth-update-refresh-bearer";
        let state = RegistryState {
            id: id.to_string(),
            scheme: Scheme::new(true),
            host: "example.com".to_string(),
            repo: "library/test".to_string(),
            retry_policy: RetryPolicy::new(5),
            skip_verify: false,
            blob_url_scheme: "https".to_string(),
            blob_redirected_host: "blob.example.com".to_string(),
            cached_auth_using_http_get: Default::default(),
            cached_auth: Default::default(),
            cached_config_auth: Cache::new("old-auth".to_string()),
            cached_redirect: Default::default(),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(Some(Arc::new(BearerAuth {
                realm: "https://auth.example.com/token".to_string(),
                service: "example.com".to_string(),
                scope: "repository:library/test:pull".to_string(),
            }))),
        };

        nydus_utils::config::set(
            id,
            &nydus_utils::config::Keys::RegistryAuth,
            "bmV3LWF1dGg=".to_string(),
        );

        match state.detect_config_auth_update() {
            Some(ConfigAuthUpdate::RefreshBearer(auth)) => {
                assert_eq!(auth.realm, "https://auth.example.com/token");
                assert_eq!(auth.service, "example.com");
                assert_eq!(auth.scope, "repository:library/test:pull");
            }
            _ => panic!("unexpected config auth update result"),
        }

        nydus_utils::config::remove(id, &nydus_utils::config::Keys::RegistryAuth);

        match state.detect_config_auth_update() {
            Some(ConfigAuthUpdate::Clear) => {}
            _ => panic!("unexpected config auth clear result"),
        }
    }

    #[test]
    fn test_state_url() {
        let state = RegistryState {
            id: String::from("/"),
            scheme: Scheme::new(false),
            host: "alibaba-inc.com".to_string(),
            repo: "nydus".to_string(),
            retry_policy: RetryPolicy::new(5),
            skip_verify: false,
            blob_url_scheme: "https".to_string(),
            blob_redirected_host: "oss.alibaba-inc.com".to_string(),
            cached_auth_using_http_get: Default::default(),
            cached_auth: Default::default(),
            cached_config_auth: Default::default(),
            cached_redirect: Default::default(),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(None),
        };

        assert_eq!(
            state.url("image", &["blabla"]).unwrap(),
            "http://alibaba-inc.com/v2/nydusimage?blabla".to_owned()
        );
        assert_eq!(
            state.url("image", &[]).unwrap(),
            "http://alibaba-inc.com/v2/nydusimage".to_owned()
        );
    }

    #[test]
    fn test_parse_auth() {
        let str = "Bearer realm=\"https://auth.my-registry.com/token\",service=\"my-registry.com\",scope=\"repository:test/repo:pull,push\"";
        let header = HeaderValue::from_str(str).unwrap();
        let auth = RegistryState::parse_auth(&header).unwrap();
        match auth {
            Auth::Bearer(auth) => {
                assert_eq!(&auth.realm, "https://auth.my-registry.com/token");
                assert_eq!(&auth.service, "my-registry.com");
                assert_eq!(&auth.scope, "repository:test/repo:pull,push");
            }
            _ => panic!("failed to parse `Bearer` authentication header"),
        }

        // No scope is accetpable
        let str = "Bearer realm=\"https://auth.my-registry.com/token\",service=\"my-registry.com\"";
        let header = HeaderValue::from_str(str).unwrap();
        let auth = RegistryState::parse_auth(&header).unwrap();
        match auth {
            Auth::Bearer(auth) => {
                assert_eq!(&auth.realm, "https://auth.my-registry.com/token");
                assert_eq!(&auth.service, "my-registry.com");
                assert_eq!(&auth.scope, "");
            }
            _ => panic!("failed to parse `Bearer` authentication header without scope"),
        }

        let str = "Basic realm=\"https://auth.my-registry.com/token\"";
        let header = HeaderValue::from_str(str).unwrap();
        let auth = RegistryState::parse_auth(&header).unwrap();
        match auth {
            Auth::Basic(auth) => assert_eq!(&auth.realm, "https://auth.my-registry.com/token"),
            _ => panic!("failed to parse `Basic` authentication header"),
        }

        let str = "Base realm=\"https://auth.my-registry.com/token\"";
        let header = HeaderValue::from_str(str).unwrap();
        assert!(RegistryState::parse_auth(&header).is_none());

        let header = HeaderValue::from_static("Basic realm");
        assert!(RegistryState::parse_auth(&header).is_none());

        let header = HeaderValue::from_static("");
        assert!(RegistryState::parse_auth(&header).is_none());

        let header = HeaderValue::from_static(
            "Bearer realm=\"https://auth.my-registry.com/token\",scope=\"repository:test/repo:pull\"",
        );
        assert!(RegistryState::parse_auth(&header).is_none());

        let header = HeaderValue::from_static(
            "Bearer service=\"my-registry.com\",scope=\"repository:test/repo:pull\"",
        );
        assert!(RegistryState::parse_auth(&header).is_none());

        let header = HeaderValue::from_static("Basic realm=\"harbor\"");
        let auth = RegistryState::parse_auth(&header).unwrap();
        match auth {
            Auth::Basic(auth) => assert_eq!(&auth.realm, "harbor"),
            _ => panic!("failed to parse `Basic` authentication header with explicit realm"),
        }
    }

    #[test]
    fn test_trim() {
        assert_eq!(trim(None), None);
        assert_eq!(trim(Some("".to_owned())), None);
        assert_eq!(trim(Some("    ".to_owned())), None);
        assert_eq!(trim(Some("  test  ".to_owned())), Some("test".to_owned()));
        assert_eq!(trim(Some("test  ".to_owned())), Some("test".to_owned()));
        assert_eq!(trim(Some("  test".to_owned())), Some("test".to_owned()));
        assert_eq!(trim(Some("  te st  ".to_owned())), Some("te st".to_owned()));
        assert_eq!(trim(Some("te st".to_owned())), Some("te st".to_owned()));
    }

    #[test]
    #[allow(clippy::redundant_clone)]
    fn test_first_basically() {
        let first = First::new();
        let mut val = 0;
        first.once(|| {
            val += 1;
        });
        assert_eq!(val, 1);

        first.clone().once(|| {
            val += 1;
        });
        assert_eq!(val, 1);

        first.renew();
        first.clone().once(|| {
            val += 1;
        });
        assert_eq!(val, 2);
    }

    #[test]
    #[allow(clippy::redundant_clone)]
    fn test_first_concurrently() {
        let val = Arc::new(ArcSwap::new(Arc::new(0)));
        let first = First::new();

        let mut handlers = Vec::new();
        for _ in 0..100 {
            let val_cloned = val.clone();
            let first_cloned = first.clone();
            handlers.push(std::thread::spawn(move || {
                let _ = first_cloned.handle(&mut || -> BackendResult<()> {
                    let val = val_cloned.load();
                    let ret = if *val.as_ref() == 0 {
                        std::thread::sleep(std::time::Duration::from_secs(2));
                        Err(BackendError::Registry(RegistryError::Common(String::from(
                            "network error",
                        ))))
                    } else {
                        Ok(())
                    };
                    val_cloned.store(Arc::new(val.as_ref() + 1));
                    ret
                });
            }));
        }

        for handler in handlers {
            handler.join().unwrap();
        }

        assert_eq!(*val.load().as_ref(), 2);
    }

    #[test]
    fn test_token_response_from_resp() {
        // Case 1: Response contains "token"
        let json_with_token = json!({
            "token": "test_token_value",
            "expires_in": 3600
        });
        let response = request::Response::HTTP(reqwest::blocking::Response::from(
            http::response::Builder::new()
                .body(json_with_token.to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response).unwrap();
        assert_eq!(result.token, "test_token_value");
        assert_eq!(result.expires_in, 3600);

        // Case 2: Response contains "access_token"
        let json_with_access_token = json!({
            "access_token": "test_access_token_value",
            "expires_in": 7200
        });
        let response = request::Response::HTTP(reqwest::blocking::Response::from(
            http::response::Builder::new()
                .body(json_with_access_token.to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response).unwrap();
        assert_eq!(result.token, "test_access_token_value");
        assert_eq!(result.expires_in, 7200);

        // Case 3: Default expiration time when "expires_in" is missing
        let json_with_default_expiration = json!({
            "token": "default_expiration_token"
        });
        let response = request::Response::HTTP(reqwest::blocking::Response::from(
            http::response::Builder::new()
                .body(json_with_default_expiration.to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response).unwrap();
        assert_eq!(result.token, "default_expiration_token");
        assert_eq!(result.expires_in, REGISTRY_DEFAULT_TOKEN_EXPIRATION);

        // Case 4: Response contains both token and access_token
        let json_with_both_tokens = json!({
            "token": "test_token_value",
            "access_token": "test_access_token_value",
        });
        let response = request::Response::HTTP(reqwest::blocking::Response::from(
            http::response::Builder::new()
                .body(json_with_both_tokens.to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response).unwrap();
        assert_eq!(result.token, "test_token_value");

        // Case 5: Response contains no token
        let json_with_no_token = json!({});
        let response = request::Response::HTTP(reqwest::blocking::Response::from(
            http::response::Builder::new()
                .body(json_with_no_token.to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response);
        assert!(result.is_err());
    }

    #[test]
    fn test_token_refresh_jitter_max() {
        assert_eq!(token_refresh_jitter_max(0), 0);
        assert_eq!(token_refresh_jitter_max(60), 6);
        assert_eq!(token_refresh_jitter_max(30 * 60), 3 * 60);
        assert_eq!(
            token_refresh_jitter_max(10 * 60 * 60),
            REGISTRY_TOKEN_REFRESH_JITTER_MAX
        );
    }

    #[test]
    fn test_token_refresh_at_range() {
        let now = 10_000;
        let ttl_secs = 30 * 60;
        let refresh_at = token_refresh_at(now, ttl_secs);
        let earliest =
            now + ttl_secs - REGISTRY_TOKEN_REFRESH_MARGIN - token_refresh_jitter_max(ttl_secs);
        let latest = now + ttl_secs - REGISTRY_TOKEN_REFRESH_MARGIN;

        assert!(refresh_at >= earliest);
        assert!(refresh_at <= latest);
    }

    #[test]
    fn test_token_refresh_at_short_ttl_never_before_now() {
        let now = 10_000;
        assert_eq!(token_refresh_at(now, REGISTRY_TOKEN_REFRESH_MARGIN), now);
    }

    #[test]
    fn test_next_token_refresh_backoff() {
        let mut backoff = REGISTRY_TOKEN_REFRESH_BACKOFF_INITIAL;

        assert_eq!(next_token_refresh_backoff(&mut backoff), 5);
        assert_eq!(backoff, 10);
        assert_eq!(next_token_refresh_backoff(&mut backoff), 10);
        assert_eq!(backoff, 20);
        assert_eq!(next_token_refresh_backoff(&mut backoff), 20);
        assert_eq!(backoff, 40);

        while backoff < REGISTRY_TOKEN_REFRESH_BACKOFF_MAX {
            let current = backoff;
            assert_eq!(next_token_refresh_backoff(&mut backoff), current);
            assert_eq!(
                (current * 2).min(REGISTRY_TOKEN_REFRESH_BACKOFF_MAX),
                backoff
            );
        }

        assert_eq!(
            next_token_refresh_backoff(&mut backoff),
            REGISTRY_TOKEN_REFRESH_BACKOFF_MAX
        );
        assert_eq!(backoff, REGISTRY_TOKEN_REFRESH_BACKOFF_MAX);
    }

    #[test]
    fn test_registry_error_display() {
        let err = RegistryError::Common("something went wrong".to_string());
        assert!(err
            .to_string()
            .contains("failed to access blob from registry"));
        assert!(err.to_string().contains("something went wrong"));

        let pe = url::Url::parse("::not-a-url").unwrap_err();
        let err = RegistryError::Url("::not-a-url".to_string(), pe);
        assert!(err.to_string().contains("failed to parse URL"));
        assert!(err.to_string().contains("::not-a-url"));

        let err = RegistryError::Request(ConnectionError::ErrorWithMsg(
            "connection refused".to_string(),
        ));
        assert!(err.to_string().contains("failed to issue request"));
        assert!(err.to_string().contains("connection refused"));

        let err = RegistryError::Scheme("ftp".to_string());
        assert!(err.to_string().contains("invalid scheme"));
        assert!(err.to_string().contains("ftp"));

        let io_err = std::io::Error::other("transport failure");
        let err = RegistryError::Transport(io_err);
        assert!(err.to_string().contains("network transport error"));
        assert!(err.to_string().contains("transport failure"));
    }

    #[cfg(feature = "backend-dragonfly-proxy")]
    #[test]
    fn test_registry_error_proxy_display() {
        let proxy_err = request::RequestError::Common("proxy unreachable".to_string());
        let err = RegistryError::Proxy(proxy_err);
        let s = err.to_string();
        assert!(s.contains("proxy"), "expected 'proxy' in '{}' ", s);
    }

    #[test]
    fn test_registry_error_into_backend_error() {
        // RegistryError::Common → BackendError::Registry
        let err: BackendError = RegistryError::Common("test".to_string()).into();
        assert!(
            matches!(err, BackendError::Registry(RegistryError::Common(_))),
            "expected BackendError::Registry, got: {:?}",
            err
        );

        // RegistryError::Request → BackendError::Registry
        let err: BackendError =
            RegistryError::Request(ConnectionError::ErrorWithMsg("msg".to_string())).into();
        assert!(
            matches!(err, BackendError::Registry(RegistryError::Request(_))),
            "expected BackendError::Registry(Request), got: {:?}",
            err
        );
    }

    #[cfg(feature = "backend-dragonfly-proxy")]
    #[test]
    fn test_registry_error_proxy_into_backend_error() {
        // RegistryError::Proxy → BackendError::Request (so retry_op checks work)
        let proxy_req_err = request::RequestError::Common("proxy error".to_string());
        let err: BackendError = RegistryError::Proxy(proxy_req_err).into();
        assert!(
            matches!(err, BackendError::Request(_)),
            "expected BackendError::Request for proxy error, got: {:?}",
            err
        );
    }

    #[test]
    fn test_request_err_to_registry_connection() {
        // RequestError::Connection → RegistryError::Request preserving inner ConnectionError
        let ce = ConnectionError::ErrorWithMsg("conn failed".to_string());
        let result = request_err_to_registry(request::RequestError::Connection(ce));
        match result {
            RegistryError::Request(ConnectionError::ErrorWithMsg(msg)) => {
                assert_eq!(msg, "conn failed");
            }
            other => panic!(
                "expected RegistryError::Request(ErrorWithMsg), got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_request_err_to_registry_common() {
        // RequestError::Common → RegistryError::Request(ErrorWithMsg) containing Debug repr
        let result =
            request_err_to_registry(request::RequestError::Common("unknown error".to_string()));
        match result {
            RegistryError::Request(ConnectionError::ErrorWithMsg(msg)) => {
                // The Debug repr of RequestError::Common("unknown error") is embedded
                assert!(
                    msg.contains("unknown error"),
                    "expected debug repr in message, got: {}",
                    msg
                );
            }
            other => panic!(
                "expected RegistryError::Request(ErrorWithMsg), got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_respond_returns_ok_when_status_check_disabled() {
        let response = request::Response::HTTP(reqwest::blocking::Response::from(
            http::response::Builder::new()
                .status(StatusCode::UNAUTHORIZED)
                .body("denied".to_string())
                .unwrap(),
        ));

        let result = respond(response, false).unwrap();

        assert_eq!(result.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn test_respond_returns_ok_for_success_status() {
        let response = request::Response::HTTP(reqwest::blocking::Response::from(
            http::response::Builder::new()
                .status(StatusCode::OK)
                .body("ok".to_string())
                .unwrap(),
        ));

        let result = respond(response, true).unwrap();

        assert_eq!(result.status(), StatusCode::OK);
    }

    #[test]
    fn test_respond_returns_request_error_for_failure_status() {
        let response = request::Response::HTTP(reqwest::blocking::Response::from(
            http::response::Builder::new()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .body("rate limited".to_string())
                .unwrap(),
        ));

        let result = respond(response, true);

        assert!(matches!(
            result,
            Err(RegistryError::Request(ConnectionError::Status(e)))
                if e.status == StatusCode::TOO_MANY_REQUESTS && e.message == "rate limited"
        ));
    }

    #[cfg(feature = "backend-dragonfly-proxy")]
    #[test]
    fn test_request_err_to_registry_proxy() {
        use crate::backend::proxy::ProxyError;
        // RequestError::Proxy → RegistryError::Proxy preserving the original error
        let proxy_err = request::RequestError::Proxy(ProxyError::Common("proxy down".to_string()));
        let result = request_err_to_registry(proxy_err);
        assert!(
            matches!(result, RegistryError::Proxy(_)),
            "expected RegistryError::Proxy, got {:?}",
            result
        );
    }

    #[test]
    fn test_first_handle_force_success() {
        let first = First::new();
        let mut call_count = 0u32;
        let result: BackendResult<u32> = first.handle_force(&mut || {
            call_count += 1;
            Ok(42)
        });
        assert_eq!(result.unwrap(), 42);
        assert_eq!(call_count, 1);
    }

    #[test]
    fn test_first_handle_force_failure() {
        let first = First::new();
        let mut call_count = 0u32;
        let result: BackendResult<u32> = first.handle_force(&mut || {
            call_count += 1;
            Err(BackendError::Registry(RegistryError::Common(
                "forced fail".to_string(),
            )))
        });
        assert!(result.is_err());
        // The Once fires the closure once; on error it renews, then handle returns
        // Some(Err) and unwrap_or_else doesn't call the closure again.
        assert_eq!(call_count, 1);
    }

    #[test]
    fn test_first_handle_force_always_executes() {
        // Fire the Once successfully so subsequent handle() calls return None.
        let first = First::new();
        first.once(|| {});

        // handle() would return None; handle_force falls back to calling the fn directly.
        let mut call_count = 0u32;
        let result: BackendResult<u32> = first.handle_force(&mut || {
            call_count += 1;
            Ok(99)
        });
        assert_eq!(result.unwrap(), 99);
        assert_eq!(
            call_count, 1,
            "handle_force must always execute the closure"
        );
    }

    #[test]
    fn test_registry_state_fallback_http() {
        let state = create_state(true);
        assert_eq!(state.scheme.to_string(), "https");
        state.fallback_http();
        assert_eq!(state.scheme.to_string(), "http");

        // Calling again on already-http state is idempotent.
        state.fallback_http();
        assert_eq!(state.scheme.to_string(), "http");
    }

    #[test]
    fn test_get_and_set_config_auth() {
        let id = "/test-get-set-config-auth";
        let state = RegistryState {
            id: id.to_string(),
            scheme: Scheme::new(true),
            host: "example.com".to_string(),
            repo: "library/test".to_string(),
            retry_policy: RetryPolicy::new(5),
            skip_verify: false,
            blob_url_scheme: String::new(),
            blob_redirected_host: String::new(),
            cached_auth_using_http_get: Default::default(),
            cached_auth: Default::default(),
            cached_config_auth: Default::default(),
            cached_redirect: Default::default(),
            token_refresh_at: ArcSwapOption::new(None),
            cached_bearer_auth: ArcSwapOption::new(None),
        };

        // Initially empty
        assert_eq!(state.get_config_auth(), "");

        // Set a value
        state.set_config_auth(Some("dGVzdDpwYXNz".to_string()));
        assert_eq!(state.get_config_auth(), "dGVzdDpwYXNz");

        // set_config_auth(None) is a no-op
        state.set_config_auth(None);
        assert_eq!(state.get_config_auth(), "dGVzdDpwYXNz");

        // Overwrite
        state.set_config_auth(Some("bmV3OnZhbHVl".to_string()));
        assert_eq!(state.get_config_auth(), "bmV3OnZhbHVl");

        nydus_utils::config::remove(id, &nydus_utils::config::Keys::RegistryAuth);
    }

    #[test]
    fn test_needs_fallback_http_connection_refused() {
        let state = create_state_with_skip_verify(true, true);
        assert!(state.needs_fallback_http(&nested_error("connection refused")));
    }

    #[test]
    fn test_needs_fallback_http_non_tls_error_no_fallback() {
        let state = create_state_with_skip_verify(true, true);
        assert!(!state.needs_fallback_http(&nested_error("timeout")));
        assert!(!state.needs_fallback_http(&nested_error("dns resolution failed")));
    }

    #[test]
    fn test_needs_fallback_http_single_level_error() {
        // Error with only one level of nesting (no source.source) returns false
        let err = NestedErr {
            msg: "wrong version number",
            source: Some(Box::new(NestedErr {
                msg: "no inner source",
                source: None,
            })),
        };
        let state = create_state_with_skip_verify(true, true);
        assert!(!state.needs_fallback_http(&err));
    }

    #[test]
    fn test_needs_fallback_http_no_source() {
        let err = NestedErr {
            msg: "no source at all",
            source: None,
        };
        let state = create_state_with_skip_verify(true, true);
        assert!(!state.needs_fallback_http(&err));
    }

    #[cfg(feature = "backend-registry")]
    #[test]
    fn test_respond_catch_status_disabled_passes_error_status() {
        let response = request::Response::HTTP(reqwest::blocking::Response::from(
            http::response::Builder::new()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body("server error".to_string())
                .unwrap(),
        ));
        // catch_status=false, so even 500 is returned as Ok
        let result = respond(response, false);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[cfg(feature = "backend-registry")]
    #[test]
    fn test_token_response_from_resp_invalid_json() {
        let response = request::Response::HTTP(reqwest::blocking::Response::from(
            http::response::Builder::new()
                .body("not valid json {{{{".to_string())
                .unwrap(),
        ));
        let result = TokenResponse::from_resp(response);
        assert!(result.is_err());
    }

    #[test]
    fn test_request_err_to_registry_other_error() {
        let other_err = request::RequestError::Common("some other error".to_string());
        let result = request_err_to_registry(other_err);
        assert!(matches!(
            result,
            RegistryError::Request(ConnectionError::ErrorWithMsg(msg))
                if msg.contains("some other error")
        ));
    }

    #[test]
    fn test_hash_cache_remove_nonexistent() {
        let cache: HashCache<String> = HashCache::new();
        // Removing a key that doesn't exist should not panic
        cache.remove("nonexistent");
        assert_eq!(cache.get("nonexistent"), None);
    }

    #[test]
    fn test_cache_set_skips_when_last_equals_current() {
        let cache = Cache::new("initial".to_owned());
        // set() is a no-op when last == current (dedup guard)
        cache.set("same_value", "same_value".to_owned());
        assert_eq!(cache.get(), "initial");
    }

    #[test]
    fn test_state_url_with_query() {
        let state = create_state(true);
        let url = state.url("/blobs/sha256:abc", &["scope=read"]).unwrap();
        assert!(url.contains("scope=read"));
        assert!(url.contains("/v2/library/test/blobs/sha256:abc"));
    }

    #[test]
    fn test_state_url_with_multiple_queries() {
        let state = create_state(true);
        let url = state.url("/tags/list", &["n=100", "last=latest"]).unwrap();
        assert!(url.contains("n=100"));
        assert!(url.contains("last=latest"));
        assert!(url.contains("&"));
    }

    #[test]
    fn test_parse_auth_basic_with_realm() {
        let hdr = HeaderValue::from_str(r#"Basic realm="https://registry.example.com""#).unwrap();
        let auth = RegistryState::parse_auth(&hdr);
        assert!(matches!(
            auth,
            Some(Auth::Basic(b)) if b.realm == "https://registry.example.com"
        ));
    }

    #[test]
    fn test_parse_auth_bearer_missing_service() {
        let hdr =
            HeaderValue::from_str(r#"Bearer realm="https://auth.example.com/token""#).unwrap();
        let auth = RegistryState::parse_auth(&hdr);
        assert!(auth.is_none(), "Bearer without service should return None");
    }

    #[test]
    fn test_parse_auth_bearer_no_scope() {
        let hdr = HeaderValue::from_str(
            r#"Bearer realm="https://auth.example.com/token",service="example.com""#,
        )
        .unwrap();
        let auth = RegistryState::parse_auth(&hdr);
        assert!(matches!(
            auth,
            Some(Auth::Bearer(b)) if b.scope.is_empty() && b.realm == "https://auth.example.com/token"
        ));
    }

    #[test]
    fn test_parse_auth_unknown_scheme() {
        let hdr = HeaderValue::from_str(r#"Digest realm="example.com""#).unwrap();
        let auth = RegistryState::parse_auth(&hdr);
        assert!(auth.is_none());
    }

    #[test]
    fn test_first_renew_allows_re_execution() {
        let first = First::new();
        let mut count = 0u32;
        first.once(|| count += 1);
        assert_eq!(count, 1);

        // Without renew, once is a no-op
        first.once(|| count += 1);
        assert_eq!(count, 1);

        // After renew, once executes again
        first.renew();
        first.once(|| count += 1);
        assert_eq!(count, 2);
    }

    #[test]
    fn test_first_handle_error_allows_retry() {
        let first = First::new();
        let mut attempts = 0u32;

        // First handle() call fails — error triggers renew() inside once()
        let result: Option<BackendResult<u32>> = first.handle(&mut || {
            attempts += 1;
            Err(BackendError::Registry(RegistryError::Common(
                "fail".to_string(),
            )))
        });
        assert!(result.is_some());
        assert!(result.unwrap().is_err());
        assert_eq!(attempts, 1);

        // After error+renew, a second handle() call can execute again
        let result2: Option<BackendResult<u32>> = first.handle(&mut || {
            attempts += 1;
            Ok(42)
        });
        assert_eq!(result2.unwrap().unwrap(), 42);
        assert_eq!(attempts, 2);
    }

    #[test]
    fn test_registry_state_clear_cached_auth() {
        let state = create_state(true);

        // Set a cached auth token and token refresh time.
        let last = state.cached_auth.get();
        state
            .cached_auth
            .set(&last, "Bearer eyJhbGciOiJSUzI1NiJ9".to_string());
        state
            .token_refresh_at
            .store(Some(Arc::new(9_999_999_900u64)));

        assert_eq!(state.cached_auth.get(), "Bearer eyJhbGciOiJSUzI1NiJ9");
        assert!(state.token_refresh_at.load().is_some());

        state.clear_cached_auth();

        assert_eq!(
            state.cached_auth.get(),
            "",
            "cached_auth should be empty after clear"
        );
        assert!(
            state.token_refresh_at.load().is_none(),
            "token_refresh_at should be None after clear"
        );
    }

    #[test]
    fn test_stream_read_default_returns_unsupported() {
        // Verify the default BlobReader::try_stream_read() returns Unsupported.
        // RegistryReader overrides this — tested via integration/e2e with a real server.
        struct DummyReader;
        impl BlobReader for DummyReader {
            fn blob_size(&self) -> BackendResult<u64> {
                Ok(100)
            }
            fn try_read(&self, _buf: &mut [u8], _offset: u64) -> BackendResult<usize> {
                Ok(0)
            }
            fn metrics(&self) -> &nydus_utils::metrics::BackendMetrics {
                unimplemented!()
            }
        }

        let reader = DummyReader;
        let result = reader.try_stream_read(0, None);
        assert!(result.is_err());
        let err = result.err().unwrap();
        match err {
            BackendError::Unsupported(msg) => {
                assert!(msg.contains("streaming read not supported"));
            }
            other => panic!("expected Unsupported, got: {:?}", other),
        }
    }

    /// Tests against registries served on local sockets, which Miri can't run.
    mod net {
        use super::*;

        /// A registry and its token server, which hands out bearer tokens to any client and records
        /// the Authorization header of every token request.
        use std::sync::Mutex;

        #[derive(Default)]
        struct MockRegistry {
            valid_tokens: std::collections::HashSet<String>,
            token_request_auth: Vec<String>,
        }

        fn start_mock_registry() -> (String, Arc<Mutex<MockRegistry>>) {
            use std::io::{BufRead, BufReader, Read, Write};
            use std::net::TcpListener;

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let mock = Arc::new(Mutex::new(MockRegistry::default()));
            let (server_addr, server_mock) = (addr.clone(), mock.clone());
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { break };
                    let mut reader = BufReader::new(stream);
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).is_err() {
                        continue;
                    }
                    let path = request_line.split(' ').nth(1).unwrap_or("").to_string();
                    let (mut auth, mut content_length) = (String::new(), 0);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.trim_end().split_once(':') {
                            match name.to_ascii_lowercase().as_str() {
                                "authorization" => auth = value.trim().to_string(),
                                "content-length" => content_length = value.trim().parse().unwrap(),
                                _ => {}
                            }
                        }
                    }
                    let mut body = vec![0u8; content_length];
                    let _ = reader.read_exact(&mut body);

                    let mut mock = server_mock.lock().unwrap();
                    let response = if path.starts_with("/token") {
                        mock.token_request_auth.push(auth);
                        let token = format!("fake-token-{}", mock.token_request_auth.len());
                        mock.valid_tokens.insert(token.clone());
                        let body = format!(r#"{{"token":"{token}","expires_in":3600}}"#);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else if auth
                        .strip_prefix("Bearer ")
                        .is_some_and(|t| mock.valid_tokens.contains(t))
                    {
                        "HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nfake-blob-data!!"
                            .to_string()
                    } else {
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{server_addr}/token\",service=\"fake-registry\",scope=\"repository:test:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    };
                    drop(mock);
                    let _ = reader.get_mut().write_all(response.as_bytes());
                }
            });
            (addr, mock)
        }

        // base64 of "old-user:old-password" and "new-user:new-password"
        const OLD_AUTH: &str = "b2xkLXVzZXI6b2xkLXBhc3N3b3Jk";
        const NEW_AUTH: &str = "bmV3LXVzZXI6bmV3LXBhc3N3b3Jk";

        fn token_request_auth(mock: &Mutex<MockRegistry>) -> Vec<String> {
            mock.lock().unwrap().token_request_auth.clone()
        }

        fn wait_for_token_requests(mock: &Mutex<MockRegistry>, count: usize) -> Vec<String> {
            // The refresh thread polls every REGISTRY_CONFIG_POLL_INTERVAL seconds.
            for _ in 0..(REGISTRY_CONFIG_POLL_INTERVAL * 30) {
                let auth = token_request_auth(mock);
                if auth.len() >= count {
                    return auth;
                }
                thread::sleep(Duration::from_millis(100));
            }
            panic!(
                "expected {count} token requests, got {:?}",
                token_request_auth(mock)
            );
        }

        fn read_blob(reader: &dyn BlobReader) {
            let mut buf = [0u8; 16];
            assert_eq!(reader.read(&mut buf, 0).unwrap(), 16);
            assert_eq!(&buf, b"fake-blob-data!!");
        }

        #[test]
        fn test_token_fetch_after_401_sends_updated_registry_auth() {
            let id = "/test-token-fetch-after-401";
            let (addr, mock) = start_mock_registry();
            let config = RegistryConfig {
                scheme: "http".to_string(),
                host: addr.clone(),
                repo: "test".to_string(),
                retry_limit: 0,
                ..Default::default()
            };
            let con_config: ConnectionConfig = config.clone().into();
            let request = request::Request::new(
                Connection::new(&con_config).unwrap(),
                con_config.proxy.clone(),
                false,
                id,
            );
            // A state without the refresh thread, so that only the reads below fetch tokens.
            let state = Arc::new(RegistryState {
                id: id.to_string(),
                scheme: Scheme::new(false),
                host: addr,
                repo: "test".to_string(),
                retry_policy: RetryPolicy::new(0),
                skip_verify: false,
                blob_url_scheme: String::new(),
                blob_redirected_host: String::new(),
                cached_auth_using_http_get: Default::default(),
                cached_auth: Default::default(),
                cached_config_auth: Cache::new(OLD_AUTH.to_string()),
                cached_redirect: Default::default(),
                token_refresh_at: ArcSwapOption::new(None),
                cached_bearer_auth: ArcSwapOption::new(None),
            });
            state.set_config_auth(Some(OLD_AUTH.to_string()));
            let reader = RegistryReader {
                blob_id: "fake-blob".to_string(),
                request: request.clone(),
                state,
                metrics: BackendMetrics::new(id, "registry"),
                first: First::new(),
            };

            read_blob(&reader);
            assert_eq!(token_request_auth(&mock), [format!("Basic {OLD_AUTH}")]);

            // As PUT /api/v1/config does. The cached token is still valid, so reads keep using it.
            nydus_utils::config::set(
                id,
                &nydus_utils::config::Keys::RegistryAuth,
                NEW_AUTH.to_string(),
            );
            read_blob(&reader);
            read_blob(&reader);
            assert_eq!(token_request_auth(&mock).len(), 1);

            // Once the token expires, the token fetch after the 401 sends the new credential.
            mock.lock().unwrap().valid_tokens.clear();
            read_blob(&reader);
            assert_eq!(
                token_request_auth(&mock),
                [format!("Basic {OLD_AUTH}"), format!("Basic {NEW_AUTH}")]
            );

            request.shutdown();
            reader.metrics.release().unwrap();
            nydus_utils::config::remove(id, &nydus_utils::config::Keys::RegistryAuth);
        }

        #[test]
        fn test_refresh_thread_token_fetch_sends_updated_registry_auth() {
            let id = "/test-refresh-thread-token-fetch";
            let (addr, mock) = start_mock_registry();
            let config = RegistryConfig {
                scheme: "http".to_string(),
                host: addr,
                repo: "test".to_string(),
                auth: Some(OLD_AUTH.to_string()),
                retry_limit: 0,
                ..Default::default()
            };
            let registry = Registry::new(&config, Some(id)).unwrap();
            let reader = registry.get_reader("fake-blob").unwrap();

            read_blob(reader.as_ref());
            assert_eq!(token_request_auth(&mock), [format!("Basic {OLD_AUTH}")]);

            // As PUT /api/v1/config does. The refresh thread notices and fetches a token with the new
            // credential, without a read.
            nydus_utils::config::set(
                id,
                &nydus_utils::config::Keys::RegistryAuth,
                NEW_AUTH.to_string(),
            );
            let auth = wait_for_token_requests(&mock, 2);
            assert_eq!(auth[1], format!("Basic {NEW_AUTH}"));

            // The refresh before the token expires also sends the new credential.
            registry.state.token_refresh_at.store(Some(Arc::new(0)));
            let auth = wait_for_token_requests(&mock, 3);
            assert_eq!(auth[2], format!("Basic {NEW_AUTH}"));

            // Reads use the refreshed token.
            read_blob(reader.as_ref());
            assert_eq!(token_request_auth(&mock).len(), 3);

            registry.shutdown();
            nydus_utils::config::remove(id, &nydus_utils::config::Keys::RegistryAuth);
        }

        /// A request to a `ScriptedRegistry`.
        struct ScriptedRequest {
            path: String,
            /// The `Authorization` header, or "".
            auth: String,
            /// The registry's address.
            addr: String,
        }

        /// A registry that answers each request with `respond(request)` and logs the time and path of
        /// every request. It serves connections concurrently.
        struct ScriptedRegistry {
            addr: String,
            log: Arc<Mutex<Vec<(std::time::Instant, String)>>>,
        }

        impl ScriptedRegistry {
            fn start<F>(respond: F) -> Self
            where
                F: Fn(&ScriptedRequest) -> String + Send + Sync + 'static,
            {
                use std::io::{BufRead, BufReader, Read, Write};
                use std::net::TcpListener;

                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap().to_string();
                let log = Arc::new(Mutex::new(Vec::new()));
                let (server_log, server_addr, respond) =
                    (log.clone(), addr.clone(), Arc::new(respond));
                thread::spawn(move || {
                    for stream in listener.incoming() {
                        let Ok(stream) = stream else { break };
                        let (log, addr, respond) =
                            (server_log.clone(), server_addr.clone(), respond.clone());
                        thread::spawn(move || {
                            let mut reader = BufReader::new(stream);
                            let mut request_line = String::new();
                            if reader.read_line(&mut request_line).is_err() {
                                return;
                            }
                            let path = request_line.split(' ').nth(1).unwrap_or("").to_string();
                            let (mut auth, mut content_length) = (String::new(), 0);
                            loop {
                                let mut line = String::new();
                                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                                    break;
                                }
                                if let Some((name, value)) = line.trim_end().split_once(':') {
                                    match name.to_ascii_lowercase().as_str() {
                                        "authorization" => auth = value.trim().to_string(),
                                        "content-length" => {
                                            content_length = value.trim().parse().unwrap()
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            let mut body = vec![0u8; content_length];
                            let _ = reader.read_exact(&mut body);
                            log.lock()
                                .unwrap()
                                .push((std::time::Instant::now(), path.clone()));
                            let response = respond(&ScriptedRequest { path, auth, addr });
                            let _ = reader.get_mut().write_all(response.as_bytes());
                        });
                    }
                });
                ScriptedRegistry { addr, log }
            }

            fn requests(&self) -> Vec<String> {
                self.log
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(_, p)| p.clone())
                    .collect()
            }

            fn request_times(&self) -> Vec<std::time::Instant> {
                self.log.lock().unwrap().iter().map(|(t, _)| *t).collect()
            }

            fn host(&self) -> String {
                self.addr.clone()
            }
        }

        fn http_response(status: &str, headers: &[(&str, &str)], body: &str) -> String {
            let mut response = format!("HTTP/1.1 {status}\r\n");
            for (name, value) in headers {
                response.push_str(&format!("{name}: {value}\r\n"));
            }
            response.push_str(&format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ));
            response
        }

        const BLOB: &str = "fake-blob-data!!";

        fn blob_ok() -> String {
            http_response("200 OK", &[], BLOB)
        }

        fn too_many_requests(retry_after: Option<&str>) -> String {
            match retry_after {
                Some(value) => {
                    http_response("429 Too Many Requests", &[("Retry-After", value)], "")
                }
                None => http_response("429 Too Many Requests", &[], ""),
            }
        }

        fn unauthorized(addr: &str) -> String {
            let challenge =
                format!("Bearer realm=\"http://{addr}/token\",service=\"fake-registry\"");
            http_response("401 Unauthorized", &[("WWW-Authenticate", &challenge)], "")
        }

        /// Asserts that each wait between `times` is within the jitter bounds of `policy`'s backoff,
        /// and of a host hold's jitter if `held`.
        fn assert_backoff(times: &[std::time::Instant], policy: RetryPolicy, held: bool) {
            for (n, pair) in times.windows(2).enumerate() {
                let (wait, max) = (pair[1] - pair[0], policy.max_backoff(n as u32));
                let hold_jitter = if held { max / 4 } else { Duration::ZERO };
                assert!(
                    wait >= max / 2 && wait < max + hold_jitter + Duration::from_millis(200),
                    "retry {n} waited {wait:?}, expected {:?} to {max:?}",
                    max / 2
                );
            }
        }

        const TEST_BACKOFF_BASE: Duration = Duration::from_millis(20);
        const TEST_BACKOFF_CAP: Duration = Duration::from_millis(80);

        /// A reader of blob `fake-blob` in `registry`, with no token refresh thread, which backs off
        /// from `TEST_BACKOFF_BASE` up to `TEST_BACKOFF_CAP`.
        fn scripted_reader(id: &str, registry: &ScriptedRegistry, retry_limit: u8) -> TestReader {
            let config = RegistryConfig {
                scheme: "http".to_string(),
                host: registry.addr.clone(),
                repo: "test".to_string(),
                retry_limit,
                ..Default::default()
            };
            let con_config: ConnectionConfig = config.into();
            let request = request::Request::new(
                Connection::new(&con_config).unwrap(),
                con_config.proxy.clone(),
                false,
                id,
            );
            let state = Arc::new(RegistryState {
                id: id.to_string(),
                scheme: Scheme::new(false),
                host: registry.addr.clone(),
                repo: "test".to_string(),
                retry_policy: RetryPolicy {
                    retry_limit,
                    backoff_base: TEST_BACKOFF_BASE,
                    backoff_cap: TEST_BACKOFF_CAP,
                    request_timeout: Duration::ZERO,
                },
                skip_verify: false,
                blob_url_scheme: String::new(),
                blob_redirected_host: String::new(),
                cached_auth_using_http_get: Default::default(),
                cached_auth: Default::default(),
                cached_config_auth: Default::default(),
                cached_redirect: Default::default(),
                token_refresh_at: ArcSwapOption::new(None),
                cached_bearer_auth: ArcSwapOption::new(None),
            });
            TestReader(RegistryReader {
                blob_id: "fake-blob".to_string(),
                request,
                state,
                metrics: BackendMetrics::new(id, "registry"),
                first: First::new(),
            })
        }

        /// A `RegistryReader` that shuts down its connection and releases its metrics when dropped.
        struct TestReader(RegistryReader);

        impl std::ops::Deref for TestReader {
            type Target = RegistryReader;
            fn deref(&self) -> &RegistryReader {
                &self.0
            }
        }

        impl Drop for TestReader {
            fn drop(&mut self) {
                self.0.request.shutdown();
                let _ = self.0.metrics.release();
            }
        }

        /// Answers the first `n` requests with `first`, and the rest with `rest`.
        fn first_n<A, B>(n: usize, first: A, rest: B) -> impl Fn(&ScriptedRequest) -> String
        where
            A: Fn(&ScriptedRequest) -> String,
            B: Fn(&ScriptedRequest) -> String,
        {
            let count = std::sync::atomic::AtomicUsize::new(0);
            move |req| {
                if count.fetch_add(1, Ordering::SeqCst) < n {
                    first(req)
                } else {
                    rest(req)
                }
            }
        }

        #[test]
        fn test_read_fails_fast_on_404_and_403() {
            for (status, id) in [
                ("404 Not Found", "/test-read-fails-fast-404"),
                ("403 Forbidden", "/test-read-fails-fast-403"),
            ] {
                let registry = ScriptedRegistry::start(move |_| http_response(status, &[], ""));
                let reader = scripted_reader(id, &registry, 8);
                let mut buf = [0u8; 16];
                let err = reader.read(&mut buf, 0).unwrap_err();
                assert_eq!(err.classify(), ErrorClass::FailFast, "{status}");
                assert_eq!(registry.requests().len(), 1, "{status}");
            }
        }

        #[test]
        fn test_token_fetch_429_is_rate_limited() {
            let registry = ScriptedRegistry::start(|req| {
                if req.path.starts_with("/token") {
                    too_many_requests(Some("1"))
                } else {
                    unauthorized(&req.addr)
                }
            });
            let reader = scripted_reader("/test-token-fetch-429", &registry, 0);
            let mut buf = [0u8; 16];
            let err = reader.try_read(&mut buf, 0).unwrap_err();
            assert_eq!(
                err.classify(),
                ErrorClass::RateLimited {
                    host: Some(registry.host()),
                    retry_after: Some(Duration::from_secs(1)),
                }
            );
            // The 429 to the POST isn't followed by a GET.
            let tokens = registry
                .requests()
                .iter()
                .filter(|p| p.starts_with("/token"))
                .count();
            assert_eq!(tokens, 1);
        }

        #[test]
        fn test_read_retries_5xx_retry_limit_times_with_backoff() {
            let registry =
                ScriptedRegistry::start(|_| http_response("503 Service Unavailable", &[], ""));
            let reader = scripted_reader("/test-read-retries-5xx", &registry, 3);
            let mut buf = [0u8; 16];
            let err = reader.read(&mut buf, 0).unwrap_err();
            assert_eq!(err.classify(), ErrorClass::Transient);
            let times = registry.request_times();
            assert_eq!(times.len(), 4);
            assert_backoff(&times, reader.retry_policy(), false);
        }

        #[test]
        fn test_read_honors_retry_after_seconds() {
            let registry = ScriptedRegistry::start(first_n(
                1,
                |_| too_many_requests(Some("1")),
                |_| blob_ok(),
            ));
            let reader = scripted_reader("/test-read-retry-after-seconds", &registry, 3);
            let mut buf = [0u8; 16];
            assert_eq!(reader.read(&mut buf, 0).unwrap(), 16);
            assert_eq!(&buf, BLOB.as_bytes());

            // The backoff alone would have waited at most TEST_BACKOFF_BASE.
            let times = registry.request_times();
            assert_eq!(times.len(), 2);
            let wait = times[1] - times[0];
            assert!(
                wait >= Duration::from_secs(1) && wait < Duration::from_millis(1500),
                "{wait:?}"
            );
        }

        #[test]
        fn test_read_honors_retry_after_date() {
            let retry_after = |_: &ScriptedRequest| {
                // HTTP dates have a resolution of a second, so this is 1-2 s away.
                let date = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(2));
                too_many_requests(Some(&date))
            };
            let registry = ScriptedRegistry::start(first_n(1, retry_after, |_| blob_ok()));
            let reader = scripted_reader("/test-read-retry-after-date", &registry, 3);
            let mut buf = [0u8; 16];
            assert_eq!(reader.read(&mut buf, 0).unwrap(), 16);

            let times = registry.request_times();
            assert_eq!(times.len(), 2);
            let wait = times[1] - times[0];
            assert!(
                wait >= Duration::from_millis(900) && wait < Duration::from_millis(2500),
                "{wait:?}"
            );
        }

        #[test]
        fn test_token_fetch_429_is_retried_with_backoff() {
            let token = first_n(
                2,
                |_| too_many_requests(None),
                |_| {
                    let body = r#"{"token":"fake-token","expires_in":3600}"#;
                    http_response("200 OK", &[("Content-Type", "application/json")], body)
                },
            );
            let registry = ScriptedRegistry::start(move |req| {
                if req.path.starts_with("/token") {
                    token(req)
                } else if req.auth == "Bearer fake-token" {
                    blob_ok()
                } else {
                    unauthorized(&req.addr)
                }
            });
            let reader = scripted_reader("/test-token-fetch-429-retried", &registry, 3);
            let mut buf = [0u8; 16];
            assert_eq!(reader.read(&mut buf, 0).unwrap(), 16);
            assert_eq!(&buf, BLOB.as_bytes());

            let log = registry.log.lock().unwrap().clone();
            let token_times: Vec<_> = log
                .iter()
                .filter(|(_, p)| p.starts_with("/token"))
                .map(|(t, _)| *t)
                .collect();
            assert_eq!(token_times.len(), 3);
            assert_backoff(&token_times, reader.retry_policy(), true);
        }

        fn read_blob_16(reader: &RegistryReader) -> BackendResult<Vec<u8>> {
            let mut buf = vec![0u8; 16];
            reader.read(&mut buf, 0).map(|_| buf)
        }

        /// Answers 429 with `retry_after` to the requests in the first `window` after the first
        /// request, and the blob to later ones.
        fn rate_limited_for(
            window: Duration,
            retry_after: Option<&'static str>,
        ) -> impl Fn(&ScriptedRequest) -> String {
            let start = Mutex::new(None);
            move |_| {
                let start = *start
                    .lock()
                    .unwrap()
                    .get_or_insert_with(std::time::Instant::now);
                if start.elapsed() < window {
                    too_many_requests(retry_after)
                } else {
                    blob_ok()
                }
            }
        }

        fn metric(reader: &RegistryReader, name: &str) -> serde_json::Value {
            serde_json::to_value(reader.metrics.as_ref()).unwrap()[name].clone()
        }

        #[test]
        fn test_concurrent_reads_share_host_hold() {
            let window = Duration::from_millis(1500);
            let registry = ScriptedRegistry::start(rate_limited_for(window, Some("2")));
            // Readers of separate backends, which share only the host.
            let readers: Vec<_> = (0..8)
                .map(|i| scripted_reader(&format!("/test-shared-hold-{i}"), &registry, 3))
                .collect();

            thread::scope(|scope| {
                let mut reads = vec![scope.spawn(|| read_blob_16(&readers[0]))];
                // Start the other reads once the first has got its 429 and holds the host.
                while crate::backend::hold::HOST_HOLDS
                    .remaining(&registry.host())
                    .is_none()
                {
                    thread::sleep(Duration::from_millis(5));
                }
                for reader in &readers[1..] {
                    reads.push(scope.spawn(move || read_blob_16(reader)));
                }
                for read in reads {
                    assert_eq!(read.join().unwrap().unwrap(), BLOB.as_bytes());
                }
            });

            // Only the first read sent a request while the registry rate limited; every read sent
            // one request once the hold ended.
            let times = registry.request_times();
            assert_eq!(times.len(), 9);
            let in_window = times.iter().filter(|t| **t - times[0] < window).count();
            assert_eq!(in_window, 1);
            for t in &times[1..] {
                let wait = *t - times[0];
                assert!(
                    wait >= Duration::from_secs(2) && wait < Duration::from_millis(2600),
                    "{wait:?}"
                );
            }

            assert_eq!(metric(&readers[0], "read_rate_limited"), 1);
            for reader in &readers {
                assert_eq!(metric(reader, "read_hold_waits"), 1);
            }
            for reader in &readers[1..] {
                assert_eq!(metric(reader, "read_rate_limited"), 0);
            }
        }

        #[test]
        fn test_concurrent_reads_succeed_after_429_window() {
            // Shorter than the shortest the backoff can wait over the retries (270 ms).
            let window = Duration::from_millis(200);
            let registry = ScriptedRegistry::start(rate_limited_for(window, None));
            let readers: Vec<_> = (0..4)
                .map(|i| scripted_reader(&format!("/test-429-window-{i}"), &registry, 8))
                .collect();

            let start = std::time::Instant::now();
            thread::scope(|scope| {
                let reads: Vec<_> = readers
                    .iter()
                    .map(|reader| scope.spawn(move || read_blob_16(reader)))
                    .collect();
                for read in reads {
                    assert_eq!(read.join().unwrap().unwrap(), BLOB.as_bytes());
                }
            });

            // A read waits at most the sum of its backoffs plus a hold's jitter per retry.
            let policy = readers[0].retry_policy();
            let bound: Duration = (0..8)
                .map(|n| policy.max_backoff(n) + policy.max_backoff(n) / 4)
                .sum();
            let elapsed = start.elapsed();
            assert!(elapsed < bound + Duration::from_millis(500), "{elapsed:?}");
        }

        #[test]
        fn test_read_gives_up_after_retry_limit_429s() {
            let registry = ScriptedRegistry::start(|_| too_many_requests(None));
            let reader = scripted_reader("/test-429-retry-limit", &registry, 3);
            let err = read_blob_16(&reader).unwrap_err();
            assert!(matches!(err.classify(), ErrorClass::RateLimited { .. }));

            let times = registry.request_times();
            assert_eq!(times.len(), 4);
            assert_backoff(&times, reader.retry_policy(), true);
            assert_eq!(metric(&reader, "read_rate_limited"), 4);
            assert_eq!(metric(&reader, "read_hold_waits"), 3);
        }

        #[test]
        fn test_prefetch_gives_up_on_429() {
            let registry = ScriptedRegistry::start(|_| too_many_requests(None));
            let reader = scripted_reader("/test-prefetch-429", &registry, 8);
            let mut buf = [0u8; 16];
            let err = reader
                .read_with_source(&mut buf, 0, RequestSource::Prefetch)
                .unwrap_err();
            assert!(matches!(err.classify(), ErrorClass::RateLimited { .. }));
            assert_eq!(registry.requests().len(), 1);
            // The 429 holds the host for other reads all the same.
            assert!(crate::backend::hold::HOST_HOLDS
                .remaining(&registry.host())
                .is_some());
        }

        #[test]
        fn test_read_waits_for_a_hold_extended_during_its_wait() {
            let registry = ScriptedRegistry::start(|_| blob_ok());
            let reader = scripted_reader("/test-hold-extended", &registry, 8);
            let host = registry.host();
            let start = std::time::Instant::now();
            crate::backend::hold::HOST_HOLDS.hold(&host, start + Duration::from_millis(1000));

            thread::scope(|scope| {
                // A second 429 with the same Retry-After lands 800 ms later, while the read
                // waits, and pushes the hold out to 1.8 s.
                scope.spawn(|| {
                    thread::sleep(Duration::from_millis(800));
                    crate::backend::hold::HOST_HOLDS.hold(
                        &host,
                        std::time::Instant::now() + Duration::from_millis(1000),
                    );
                });
                assert_eq!(read_blob_16(&reader).unwrap(), BLOB.as_bytes());
            });

            // One request, sent after the extended hold, not when the first one ended.
            let times = registry.request_times();
            assert_eq!(times.len(), 1);
            assert!(
                times[0] >= start + Duration::from_millis(1800),
                "{:?}",
                times[0] - start
            );
        }

        /// Reads while `registry`'s host is held for 30 s, stopping the wait after 100 ms with
        /// `stop`, and returns the read's error and how long it took.
        fn read_stopped_during_hold(
            registry: &ScriptedRegistry,
            reader: &RegistryReader,
            stop: impl FnOnce() + Send,
        ) -> (BackendError, Duration) {
            crate::backend::hold::HOST_HOLDS.hold(
                &registry.host(),
                std::time::Instant::now() + Duration::from_secs(30),
            );
            let start = std::time::Instant::now();
            let err = thread::scope(|scope| {
                scope.spawn(|| {
                    thread::sleep(Duration::from_millis(100));
                    stop();
                });
                read_blob_16(reader).unwrap_err()
            });
            (err, start.elapsed())
        }

        #[test]
        fn test_daemon_stop_ends_a_hold_wait() {
            let registry = ScriptedRegistry::start(|_| blob_ok());
            let reader = scripted_reader("/test-stop-ends-hold-wait", &registry, 8);
            let stop = crate::backend::stop::daemon_stop();
            let (err, took) = read_stopped_during_hold(&registry, &reader, || stop.stop());
            assert!(err.is_disconnected(), "{err:?}");
            assert!(took < Duration::from_secs(5), "{took:?}");
            assert!(registry.requests().is_empty());
        }

        #[test]
        fn test_connection_shutdown_ends_a_hold_wait() {
            let registry = ScriptedRegistry::start(|_| blob_ok());
            let reader = scripted_reader("/test-shutdown-ends-hold-wait", &registry, 8);
            let (err, took) =
                read_stopped_during_hold(&registry, &reader, || reader.request.shutdown());
            assert!(err.is_disconnected(), "{err:?}");
            assert!(took < Duration::from_secs(5), "{took:?}");
            assert!(registry.requests().is_empty());
            // Other reads in the daemon go on.
            assert!(!crate::backend::stop::reads_stopped());
        }

        #[test]
        fn test_read_sends_nothing_into_a_hold_extended_past_its_wait() {
            let registry = ScriptedRegistry::start(|_| blob_ok());
            let reader = scripted_reader("/test-hold-extended-past-wait", &registry, 8);
            let host = registry.host();
            // Each request waits at most 300 ms for the hold, instead of 60.25 s.
            request::LONGEST_HOLD_WAIT.with(|l| l.set(Some(Duration::from_millis(300))));
            let start = std::time::Instant::now();
            let end = start + Duration::from_millis(1500);
            crate::backend::hold::HOST_HOLDS.hold(&host, start + Duration::from_millis(200));

            thread::scope(|scope| {
                // 429s keep landing, each pushing the hold out, until 1.5 s.
                scope.spawn(|| {
                    while std::time::Instant::now() + Duration::from_millis(200) < end {
                        crate::backend::hold::HOST_HOLDS.hold(
                            &host,
                            std::time::Instant::now() + Duration::from_millis(200),
                        );
                        thread::sleep(Duration::from_millis(50));
                    }
                });
                assert_eq!(read_blob_16(&reader).unwrap(), BLOB.as_bytes());
            });
            request::LONGEST_HOLD_WAIT.with(|l| l.set(None));

            // Nothing was sent into the hold: one request, after it ended.
            let times = registry.request_times();
            assert_eq!(times.len(), 1);
            assert!(
                times[0] + Duration::from_millis(250) >= end,
                "{:?}",
                times[0] - start
            );
        }

        #[test]
        fn test_429_with_a_cut_off_body_keeps_its_status() {
            // The body is cut off: the connection closes before Content-Length bytes arrive.
            let registry = ScriptedRegistry::start(|_| {
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort".to_string()
            });
            let resp = reqwest::blocking::get(format!("http://{}/v2/", registry.host())).unwrap();
            match crate::backend::connection::respond(resp, true) {
                Err(ConnectionError::Status(e)) => {
                    assert_eq!(e.status, StatusCode::TOO_MANY_REQUESTS);
                    assert_eq!(e.retry_after, Some(Duration::from_secs(7)));
                    assert_eq!(e.host, Some(registry.host()));
                }
                other => panic!("expected a status error, got {other:?}"),
            }
        }

        #[test]
        fn test_prefetch_gives_up_on_held_host() {
            let registry = ScriptedRegistry::start(|_| blob_ok());
            let reader = scripted_reader("/test-prefetch-held-host", &registry, 8);
            crate::backend::hold::HOST_HOLDS.hold(
                &registry.host(),
                std::time::Instant::now() + Duration::from_secs(30),
            );

            let start = std::time::Instant::now();
            let mut buf = [0u8; 16];
            let err = reader
                .read_with_source(&mut buf, 0, RequestSource::Prefetch)
                .unwrap_err();
            assert_eq!(err.classify(), ErrorClass::HostHeld);
            assert!(start.elapsed() < Duration::from_millis(100));
            assert!(registry.requests().is_empty());
        }

        #[test]
        fn test_prefetch_token_fetch_gives_up_on_held_auth_host() {
            // The auth server is a separate host from the registry, and it is held.
            let auth = ScriptedRegistry::start(|_| {
                let body = r#"{"token":"fake-token","expires_in":3600}"#;
                http_response("200 OK", &[("Content-Type", "application/json")], body)
            });
            let auth_addr = auth.host();
            let registry = ScriptedRegistry::start(move |_| unauthorized(&auth_addr));
            let reader = scripted_reader("/test-prefetch-held-auth-host", &registry, 8);
            crate::backend::hold::HOST_HOLDS.hold(
                &auth.host(),
                std::time::Instant::now() + Duration::from_secs(30),
            );

            let mut buf = [0u8; 16];
            let err = reader
                .read_with_source(&mut buf, 0, RequestSource::Prefetch)
                .unwrap_err();
            assert_eq!(err.classify(), ErrorClass::HostHeld);
            assert_eq!(registry.requests().len(), 1);
            assert!(auth.requests().is_empty());
        }

        /// Reads chunk 0 through `map` the way the blob cache does: wait for an in-flight read of
        /// it, and fetch it from `reader` if there is none or the wait times out.
        fn cached_read(
            map: &crate::cache::state::BlobStateMap<crate::cache::state::IndexedChunkMap, u32>,
            reader: &RegistryReader,
        ) {
            use crate::cache::state::ChunkMap;
            let chunk = crate::test::MockChunkInfo::new();
            match map.check_ready_and_mark_pending(&chunk) {
                Ok(true) => {}
                Ok(false) => {
                    read_blob_16(reader).unwrap();
                    map.set_ready_and_clear_pending(&chunk).unwrap();
                }
                Err(crate::StorageError::Timeout) => {
                    read_blob_16(reader).unwrap();
                }
                Err(e) => panic!("{e:?}"),
            }
        }

        /// Two reads of one chunk while the host is held for longer than
        /// `SINGLE_INFLIGHT_WAIT_TIMEOUT`, the first by a prefetch if `prefetch`. Returns the number
        /// of requests sent.
        fn concurrent_reads_of_held_chunk(id: &str, prefetch: bool) -> usize {
            use crate::cache::state::{BlobStateMap, ChunkMap, IndexedChunkMap, PrefetchOwner};

            let registry = ScriptedRegistry::start(|_| blob_ok());
            let reader = scripted_reader(id, &registry, 8);
            let tmp_file = vmm_sys_util::tempfile::TempFile::new().unwrap();
            let map = BlobStateMap::from(
                IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 1, true).unwrap(),
            )
            .with_max_inflight_wait(reader.retry_policy().max_read_time());
            crate::backend::hold::HOST_HOLDS.hold(
                &registry.host(),
                std::time::Instant::now() + Duration::from_millis(2500),
            );

            thread::scope(|scope| {
                let first = scope.spawn(|| {
                    let _owner = PrefetchOwner::enter(prefetch);
                    if prefetch {
                        // A prefetch doesn't send to a held host: it waits out the hold here, as
                        // a slow prefetch would, before fetching.
                        let chunk = crate::test::MockChunkInfo::new();
                        assert!(!map.check_ready_and_mark_pending(&chunk).unwrap());
                        thread::sleep(Duration::from_millis(2600));
                        read_blob_16(&reader).unwrap();
                        map.set_ready_and_clear_pending(&chunk).unwrap();
                    } else {
                        cached_read(&map, &reader);
                    }
                });
                while !map.is_pending(&crate::test::MockChunkInfo::new()).unwrap() {
                    thread::sleep(Duration::from_millis(5));
                }
                let second = scope.spawn(|| cached_read(&map, &reader));
                first.join().unwrap();
                second.join().unwrap();
            });
            registry.requests().len()
        }

        #[test]
        fn test_concurrent_reads_of_held_chunk_send_one_request() {
            assert_eq!(
                concurrent_reads_of_held_chunk("/test-held-chunk-read", false),
                1
            );
        }

        #[test]
        fn test_read_of_chunk_prefetch_holds_past_timeout_fetches_it_too() {
            // As before, a read waits SINGLE_INFLIGHT_WAIT_TIMEOUT for a prefetch, then fetches.
            assert_eq!(
                concurrent_reads_of_held_chunk("/test-held-chunk-prefetch", true),
                2
            );
        }

        #[test]
        fn test_read_retries_408() {
            let registry = ScriptedRegistry::start(first_n(
                2,
                |_| http_response("408 Request Timeout", &[], ""),
                |_| blob_ok(),
            ));
            let reader = scripted_reader("/test-read-retries-408", &registry, 3);
            assert_eq!(read_blob_16(&reader).unwrap(), BLOB.as_bytes());
            let times = registry.request_times();
            assert_eq!(times.len(), 3);
            assert_backoff(&times, reader.retry_policy(), false);
        }
    }
}
