// Copyright 2020 Ant Group. All rights reserved.
// Copyright (C) 2021 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Storage backends to read blob data from Registry, OSS, disk, file system etc.
//!
//! There are several types of storage backend drivers implemented:
//! - [Registry](registry/struct.Registry.html): backend driver to access blobs on container image
//!   registry.
//! - [Oss](oss/struct.Oss.html): backend driver to access blobs on Oss(Object Storage System).
//! - [LocalFs](localfs/struct.LocalFs.html): backend driver to access blobs on local file system.
//!   The [LocalFs](localfs/struct.LocalFs.html) storage backend supports backend level data
//!   prefetching, which is to load data into page cache.
//! - [LocalDisk](localdisk/struct.LocalDisk.html): backend driver to access blobs on local disk.

use std::fmt;
use std::io::Read;
use std::thread::sleep;
use std::time::{Instant, SystemTime};
use std::{sync::Arc, time::Duration};

use fuse_backend_rs::file_buf::FileVolatileSlice;
use nydus_utils::metrics::{BackendMetrics, ERROR_HOLDER};

use crate::utils::{alloc_buf, copyv, AlignedBuf};
use crate::StorageError;

#[cfg(any(
    feature = "backend-oss",
    feature = "backend-registry",
    feature = "backend-s3",
    feature = "backend-http-proxy",
))]
pub mod connection;
#[cfg(feature = "backend-http-proxy")]
pub mod http_proxy;
#[cfg(feature = "backend-localdisk")]
pub mod localdisk;
#[cfg(feature = "backend-localfs")]
pub mod localfs;
#[cfg(any(feature = "backend-oss", feature = "backend-s3"))]
pub mod object_storage;
#[cfg(feature = "backend-oss")]
pub mod oss;
#[cfg(feature = "backend-registry")]
pub mod registry;
#[cfg(feature = "backend-s3")]
pub mod s3;

#[cfg(any(
    feature = "backend-oss",
    feature = "backend-registry",
    feature = "backend-s3",
    feature = "backend-http-proxy",
))]
pub mod hickory;
pub mod hold;
pub mod pauser;
#[cfg(feature = "backend-dragonfly-proxy")]
pub mod proxy;
pub mod qps;
#[cfg(any(
    feature = "backend-oss",
    feature = "backend-registry",
    feature = "backend-s3",
    feature = "backend-http-proxy",
))]
pub mod request;
pub mod stop;
#[cfg(feature = "backend-oss")]
pub mod url_encoding;

/// Source of a backend read request, used for retry policy decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RequestSource {
    /// On-demand read triggered by user I/O.
    #[default]
    OnDemand,
    /// Background prefetch read.
    Prefetch,
}

impl fmt::Display for RequestSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestSource::OnDemand => write!(f, "ondemand"),
            RequestSource::Prefetch => write!(f, "prefetch"),
        }
    }
}

/// Per-request context for proxy-aware backend operations.
///
/// Tracks request source (on-demand vs prefetch), proxy routing state,
/// and error information across retry attempts.
#[derive(Debug, Clone, Default)]
pub struct BackendContext {
    /// Whether this request is on-demand or prefetch.
    pub request_source: RequestSource,
    /// HTTP method of the request (e.g., "GET").
    pub method: String,
    /// Request URL.
    pub url: String,
    /// Whether the current attempt is going through a proxy.
    pub using_proxy: bool,
    /// Set to true to bypass the proxy and request directly from source.
    pub disable_proxy: bool,
    /// Set to true to disable Dragonfly SDK mode and fall back to HTTP proxy.
    pub disable_proxy_sdk: bool,
    /// Whether the current attempt is using Dragonfly SDK.
    pub using_proxy_sdk: bool,
    /// Error message from the last failed attempt.
    pub error: Option<String>,
    /// Time the current attempt waited for its host's hold after a 429.
    pub hold_wait: Duration,
}

lazy_static::lazy_static! {
    /// Global QPS limiter for source backend fallback, limited to 1 QPS.
    pub static ref BACKEND_QPS_LIMITER: self::qps::QpsLimiter = self::qps::QpsLimiter::new(1.0);
    /// Global pauser for backend requests, allows pausing all requests.
    pub static ref BACKEND_PAUSER: self::pauser::Pauser = self::pauser::Pauser::new();
}

/// Error codes related to storage backend operations.
#[derive(Debug)]
pub enum BackendError {
    /// Unsupported operation.
    Unsupported(String),
    /// Failed to copy data from/into blob.
    CopyData(StorageError),
    #[cfg(feature = "backend-localdisk")]
    /// Error from LocalDisk storage backend.
    LocalDisk(self::localdisk::LocalDiskError),
    #[cfg(feature = "backend-registry")]
    /// Error from Registry storage backend.
    Registry(self::registry::RegistryError),
    #[cfg(feature = "backend-localfs")]
    /// Error from LocalFs storage backend.
    LocalFs(self::localfs::LocalFsError),
    #[cfg(any(feature = "backend-oss", feature = "backend-s3"))]
    /// Error from object storage backend.
    ObjectStorage(self::object_storage::ObjectStorageError),
    #[cfg(feature = "backend-http-proxy")]
    /// Error from local http proxy backend.
    HttpProxy(self::http_proxy::HttpProxyError),
    #[cfg(any(
        feature = "backend-oss",
        feature = "backend-registry",
        feature = "backend-s3",
        feature = "backend-http-proxy",
    ))]
    /// Error from the request routing layer.
    Request(self::request::RequestError),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackendError::Unsupported(s) => write!(f, "{s}"),
            BackendError::CopyData(e) => write!(f, "failed to copy data, {e}"),
            #[cfg(feature = "backend-registry")]
            BackendError::Registry(e) => write!(f, "{e:?}"),
            #[cfg(feature = "backend-localfs")]
            BackendError::LocalFs(e) => write!(f, "{e}"),
            #[cfg(any(feature = "backend-oss", feature = "backend-s3"))]
            BackendError::ObjectStorage(e) => write!(f, "{e}"),
            #[cfg(feature = "backend-localdisk")]
            BackendError::LocalDisk(e) => write!(f, "{e:?}"),
            #[cfg(feature = "backend-http-proxy")]
            BackendError::HttpProxy(e) => write!(f, "{}", e),
            #[cfg(any(
                feature = "backend-oss",
                feature = "backend-registry",
                feature = "backend-s3",
                feature = "backend-http-proxy",
            ))]
            BackendError::Request(e) => write!(f, "request error: {:?}", e),
        }
    }
}

/// How `retry_op` treats a failed read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorClass {
    /// Retrying can't help: a 4xx other than 408 and 429, a malformed URL, or a shut-down
    /// connection.
    FailFast,
    /// The server answered 429. `host` is the `host:port` that answered, `retry_after` its
    /// `Retry-After`.
    RateLimited {
        host: Option<String>,
        retry_after: Option<Duration>,
    },
    /// A request wasn't sent because its host is held after a 429: a prefetch's at once, an
    /// on-demand read's after waiting the longest one hold can take.
    HostHeld,
    /// Anything else, such as a connection error, a timeout, a 408, a 5xx or a short read.
    Transient,
}

/// Specialized `Result` for storage backends.
pub type BackendResult<T> = std::result::Result<T, BackendError>;

impl BackendError {
    /// Returns true if this error represents a proxy-forbidden (403) response.
    pub fn is_proxy_forbidden(&self) -> bool {
        #[cfg(all(
            feature = "backend-dragonfly-proxy",
            any(
                feature = "backend-oss",
                feature = "backend-registry",
                feature = "backend-s3",
                feature = "backend-http-proxy"
            )
        ))]
        if let BackendError::Request(self::request::RequestError::Proxy(
            self::proxy::ProxyError::Forbidden(_),
        )) = self
        {
            return true;
        }
        false
    }

    /// Returns true if this error represents a proxy rate-limit (429) response.
    pub fn is_proxy_limited(&self) -> bool {
        #[cfg(all(
            feature = "backend-dragonfly-proxy",
            any(
                feature = "backend-oss",
                feature = "backend-registry",
                feature = "backend-s3",
                feature = "backend-http-proxy"
            )
        ))]
        if let BackendError::Request(self::request::RequestError::Proxy(
            self::proxy::ProxyError::TooManyRequests(_),
        )) = self
        {
            return true;
        }
        false
    }

    /// Returns true if the request found its connection shut down: the backend's filesystem was
    /// unmounted, so every later request fails the same way and a retry only delays the error.
    pub fn is_disconnected(&self) -> bool {
        match self {
            #[cfg(feature = "backend-registry")]
            BackendError::Registry(self::registry::RegistryError::Request(
                self::connection::ConnectionError::Disconnected,
            )) => true,
            #[cfg(feature = "backend-http-proxy")]
            BackendError::HttpProxy(self::http_proxy::HttpProxyError::RemoteRequest(
                self::connection::ConnectionError::Disconnected,
            )) => true,
            #[cfg(any(
                feature = "backend-oss",
                feature = "backend-registry",
                feature = "backend-s3",
                feature = "backend-http-proxy",
            ))]
            BackendError::Request(self::request::RequestError::Connection(
                self::connection::ConnectionError::Disconnected,
            )) => true,
            _ => false,
        }
    }

    /// The network error underneath this error, if it has one.
    #[cfg(any(
        feature = "backend-oss",
        feature = "backend-registry",
        feature = "backend-s3",
        feature = "backend-http-proxy",
    ))]
    fn connection_error(&self) -> Option<&self::connection::ConnectionError> {
        match self {
            #[cfg(feature = "backend-registry")]
            BackendError::Registry(self::registry::RegistryError::Request(e)) => Some(e),
            #[cfg(feature = "backend-http-proxy")]
            BackendError::HttpProxy(self::http_proxy::HttpProxyError::RemoteRequest(e)) => Some(e),
            BackendError::Request(self::request::RequestError::Connection(e)) => Some(e),
            _ => None,
        }
    }

    /// How a read that failed with this error should be retried.
    pub fn classify(&self) -> ErrorClass {
        #[cfg(any(
            feature = "backend-oss",
            feature = "backend-registry",
            feature = "backend-s3",
            feature = "backend-http-proxy",
        ))]
        if let Some(e) = self.connection_error() {
            return e.classify();
        }
        match self {
            #[cfg(feature = "backend-registry")]
            BackendError::Registry(
                self::registry::RegistryError::Url(..) | self::registry::RegistryError::Scheme(_),
            ) => ErrorClass::FailFast,
            _ => ErrorClass::Transient,
        }
    }

    /// Returns true if this is a proxy SDK internal error.
    pub fn is_proxy_sdk_internal(&self) -> bool {
        #[cfg(all(
            feature = "backend-dragonfly-proxy",
            any(
                feature = "backend-oss",
                feature = "backend-registry",
                feature = "backend-s3",
                feature = "backend-http-proxy"
            )
        ))]
        if let BackendError::Request(self::request::RequestError::Proxy(
            self::proxy::ProxyError::Internal(_),
        )) = self
        {
            return true;
        }
        false
    }
}

fn random_duration(min_millis: u64, max_millis: u64) -> Duration {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    Duration::from_millis(rng.gen_range(min_millis..=max_millis))
}

/// Base of the exponential backoff between retries of a read that doesn't use a proxy.
pub const RETRY_BACKOFF_BASE: Duration = Duration::from_millis(500);
/// Longest backoff between two retries of a read that doesn't use a proxy.
pub const RETRY_BACKOFF_CAP: Duration = Duration::from_secs(30);

/// How often, and after how long, `retry_op` retries a read that doesn't use a proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Retries of an on-demand read after a transient error. 0 means no retry.
    pub retry_limit: u8,
    pub backoff_base: Duration,
    pub backoff_cap: Duration,
    /// Longest a single request may take, or zero if the backend doesn't bound it.
    pub request_timeout: Duration,
}

impl RetryPolicy {
    /// The policy for a backend's `retry_limit`, with the default backoff.
    pub fn new(retry_limit: u8) -> Self {
        RetryPolicy {
            retry_limit,
            backoff_base: RETRY_BACKOFF_BASE,
            backoff_cap: RETRY_BACKOFF_CAP,
            request_timeout: Duration::ZERO,
        }
    }

    /// Sets the longest a single request may take.
    pub fn with_request_timeout(mut self, request_timeout: Duration) -> Self {
        self.request_timeout = request_timeout;
        self
    }

    /// The longest an on-demand read can take: its backoffs, and for each attempt the longest
    /// wait for its host's hold and one request. An attempt that sends several requests, such as
    /// one that fetches a token or follows a redirect, can take longer.
    pub fn max_read_time(&self) -> Duration {
        let backoffs: Duration = (0..self.retry_limit as u32)
            .map(|n| self.max_backoff(n))
            .sum();
        let longest_hold =
            self.backoff_cap.max(self::hold::RETRY_AFTER_MAX) + self::hold::HOST_HOLD_JITTER_MAX;
        let attempts = self.retry_limit as u32 + 1;
        backoffs + (longest_hold + self.request_timeout) * attempts
    }

    /// The longest wait before retry `n`, counting from 0: `min(cap, base * 2^n)`.
    pub fn max_backoff(&self, n: u32) -> Duration {
        let factor = 1u32.checked_shl(n).unwrap_or(u32::MAX);
        self.backoff_base
            .saturating_mul(factor)
            .min(self.backoff_cap)
    }

    /// The wait before retry `n`, drawn with equal jitter from `[max / 2, max]`, where `max` is
    /// `max_backoff(n)`.
    pub fn backoff(&self, n: u32) -> Duration {
        let max = self.max_backoff(n);
        let half = max / 2;
        half + random_up_to(max - half)
    }
}

/// A uniformly random duration in `[0, max]`.
pub(crate) fn random_up_to(max: Duration) -> Duration {
    use rand::Rng;
    let nanos = u64::try_from(max.as_nanos()).unwrap_or(u64::MAX);
    Duration::from_nanos(rand::thread_rng().gen_range(0..=nanos))
}

/// Retry loop for backend read operations.
///
/// A read whose first failure went through a Dragonfly proxy is retried as follows:
/// - On-demand requests get 3 retries, prefetch gets 1
/// - Proxy-forbidden (403): return immediately, no retry
/// - Proxy rate-limited (429) + prefetch: return immediately
/// - Proxy rate-limited + on-demand: disable proxy, apply QPS limiter, retry via source
/// - SDK internal error: disable SDK, retry via HTTP proxy
/// - Last retry: disable proxy and apply QPS limiter for source fallback
/// - Prefetch retries: random sleep 100ms-1s between attempts
///
/// Any other read is retried as `retry_direct` describes.
///
/// Neither retries an error that `BackendError::classify` calls `FailFast`.
pub fn retry_op<T, F>(
    metrics: &BackendMetrics,
    context: &mut BackendContext,
    data_len: usize,
    policy: RetryPolicy,
    mut op: F,
) -> BackendResult<T>
where
    F: FnMut(&mut BackendContext) -> BackendResult<T>,
{
    let is_prefetch = context.request_source == RequestSource::Prefetch;
    // Retries left for a read that first failed through the proxy.
    let mut proxy_retry_count: u32 = if is_prefetch { 1 } else { 3 };
    // Retries left, and retries made, for a read that first failed without the proxy.
    let mut retry_count: u32 = if is_prefetch {
        1
    } else {
        policy.retry_limit as u32
    };
    let mut retries: u32 = 0;
    // Whether the first failure went through the proxy, which picks the policy for the rest.
    let mut via_proxy = None;

    loop {
        context.using_proxy_sdk = false;
        context.hold_wait = Duration::ZERO;
        let begin_time = metrics.begin();
        let ret = op(context);
        if !context.hold_wait.is_zero() {
            metrics.hold_waited(context.hold_wait);
        }

        match ret {
            Ok(val) => {
                if let Ok(duration) = SystemTime::elapsed(&begin_time) {
                    let high_latency_ms: u128 = if data_len > (4 << 20) { 1000 } else { 250 };
                    if duration.as_millis() >= high_latency_ms {
                        warn!(
                            "backend request: {} {}, chunk: {} bytes, proxy: {}, proxy sdk: {}, takes {:?}: slow request",
                            context.method,
                            context.url,
                            data_len,
                            context.using_proxy,
                            context.using_proxy_sdk,
                            duration,
                        );
                    }
                }
                context.error = None;
                metrics.end(&begin_time, data_len, false);
                return Ok(val);
            }
            Err(err) => {
                context.error = Some(format!("{:?}", err));
                if let Ok(duration) = SystemTime::elapsed(&begin_time) {
                    error!(
                        "backend request: {} {}, chunk: {} bytes, proxy: {}, proxy sdk: {}, takes {:?}, error: {}",
                        context.method,
                        context.url,
                        data_len,
                        context.using_proxy,
                        context.using_proxy_sdk,
                        duration,
                        context.error.as_deref().unwrap_or("unknown"),
                    );
                }
                metrics.end(&begin_time, data_len, true);

                let class = err.classify();
                if matches!(class, ErrorClass::RateLimited { .. }) {
                    metrics.rate_limited();
                }
                let retry = if *via_proxy.get_or_insert(context.using_proxy) {
                    retry_through_proxy(context, &err, &class, is_prefetch, &mut proxy_retry_count)
                } else {
                    retry_direct(class, is_prefetch, policy, &mut retry_count, &mut retries)
                };
                if !retry {
                    ERROR_HOLDER
                        .lock()
                        .unwrap()
                        .push(&format!("{:?}", err))
                        .unwrap_or_else(|_| error!("Failed when try to hold error"));
                    break Err(err);
                }
            }
        }
    }
}

/// Decides whether to retry a read whose first failure went through the proxy, and prepares the
/// retry. `retry_count` is the number of retries left.
fn retry_through_proxy(
    context: &mut BackendContext,
    err: &BackendError,
    class: &ErrorClass,
    is_prefetch: bool,
    retry_count: &mut u32,
) -> bool {
    let proxy_forbidden = err.is_proxy_forbidden();
    if proxy_forbidden {
        warn!("proxy blocked the request");
    }

    let proxy_limited = err.is_proxy_limited();
    if proxy_limited {
        warn!("proxy rate limited the request");
    }

    let proxy_sdk_internal = err.is_proxy_sdk_internal();
    if proxy_sdk_internal {
        warn!("proxy SDK internal error, fallback to proxy mode");
        context.disable_proxy_sdk = true;
    }

    // SDK retries internally, reduce retry count
    if context.using_proxy_sdk && !proxy_sdk_internal {
        if is_prefetch {
            *retry_count = 0;
        } else if *retry_count > 1 {
            *retry_count = 1;
        }
    }

    // Do not retry for:
    // 1. No remaining retry count
    // 2. Proxy forbidden
    // 3. Proxy limited + prefetch
    // 4. An error a retry can't fix, such as a 404 or a shut-down connection. A shut-down
    //    connection fails every retry too: retrying it only holds the caller (and any lock it
    //    holds) through the QPS limiter's waits.
    // 5. A prefetch not sent because its host is held. An on-demand read gets `HostHeld` only
    //    after waiting out the longest hold, and its retry waits for the hold again.
    let final_error = proxy_forbidden
        || (proxy_limited && is_prefetch)
        || *class == ErrorClass::FailFast
        || (is_prefetch && *class == ErrorClass::HostHeld);
    if *retry_count == 0 || final_error {
        return false;
    }
    *retry_count -= 1;

    // Last retry or rate-limited on-demand: disable proxy, use QPS limiter
    if (*retry_count == 0 || proxy_limited) && !is_prefetch {
        warn!(
            "retry via source backend with QPS limiter, remains: {}",
            retry_count
        );
        context.disable_proxy = true;
        let limited = BACKEND_QPS_LIMITER.acquire();
        if limited {
            warn!("source backend request rate-limited by QPS limiter");
        }
    } else {
        context.disable_proxy = false;
        if is_prefetch {
            let duration = random_duration(100, 1000);
            warn!(
                "retry prefetch, remains: {}, sleep: {:?}",
                retry_count, duration
            );
            sleep(duration);
        } else {
            warn!("retry via proxy, remains: {}", retry_count);
        }
    }
    true
}

/// Decides whether to retry a read that doesn't use the proxy, and waits before the retry.
/// `retry_count` is the number of retries left, `retries` the number made.
///
/// - A `FailFast` error is never retried.
/// - A 429 holds the host that answered for its `Retry-After` if it has one, and otherwise for
///   `RetryPolicy::backoff(n)`, `n` being the retries made. The next request to that host, from any
///   read, waits for the hold to end.
/// - An on-demand read is retried `RetryPolicy::retry_limit` times. After a 429 the retry waits
///   for the hold; after another error it waits `RetryPolicy::backoff(n)`. A request whose host
///   stayed held past the longest hold fails with `HostHeld` without sending, and its retry waits
///   for the hold again.
/// - A prefetch read yields the host's quota to on-demand reads: it gives up on a 429, and on
///   finding its host held, which `Request::call()` reports as `HostHeld` without sending. It
///   retries another error once, after a random 100ms-1s.
fn retry_direct(
    class: ErrorClass,
    is_prefetch: bool,
    policy: RetryPolicy,
    retry_count: &mut u32,
    retries: &mut u32,
) -> bool {
    if class == ErrorClass::FailFast || (is_prefetch && class == ErrorClass::HostHeld) {
        return false;
    }
    let backoff = policy.backoff(*retries);
    let mut hold = None;
    if let ErrorClass::RateLimited { host, retry_after } = &class {
        let wait = retry_after.unwrap_or(backoff);
        match host {
            Some(host) => {
                warn!("{} rate limited the read, holding it for {:?}", host, wait);
                self::hold::HOST_HOLDS.hold(host, Instant::now() + wait);
            }
            None => hold = Some(wait),
        }
    }
    if *retry_count == 0 || (is_prefetch && matches!(class, ErrorClass::RateLimited { .. })) {
        return false;
    }
    *retry_count -= 1;

    let wait = match class {
        _ if is_prefetch => random_duration(100, 1000),
        // Request::call() waits for the host's hold before it sends the retry.
        ErrorClass::RateLimited { host: Some(_), .. } | ErrorClass::HostHeld => Duration::ZERO,
        ErrorClass::RateLimited { .. } => hold.unwrap_or(backoff),
        _ => backoff,
    };
    *retries += 1;
    warn!(
        "retry {} read, remains: {}, sleep: {:?}",
        if is_prefetch { "prefetch" } else { "on-demand" },
        retry_count,
        wait
    );
    // A stopping daemon gives up the retry, and the read fails with the error it has.
    self::stop::sleep(wait, || false)
}

pub trait BlobReader: Send + Sync {
    /// Get size of the blob file.
    fn blob_size(&self) -> BackendResult<u64>;

    /// Try to read a range of data from the blob file into the provided buffer.
    ///
    /// Try to read data of range [offset, offset + buf.len()) from the blob file, and returns:
    /// - bytes of data read, which may be smaller than buf.len()
    /// - error code if error happens
    fn try_read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize>;

    /// Try to read a range of data from the blob file with optional context.
    ///
    /// The context carries proxy routing state for retry decisions.
    /// Default implementation ignores the context and delegates to `try_read`.
    fn try_read_ctx(
        &self,
        buf: &mut [u8],
        offset: u64,
        _ctx: Option<&mut BackendContext>,
    ) -> BackendResult<usize> {
        self.try_read(buf, offset)
    }

    /// Whether `read()` should enforce that the backend returns exactly the
    /// requested number of bytes. Remote backends return `true` (default) so
    /// that short reads are retried as transient errors. Local backends
    /// override this to return `false`, since short reads at EOF are expected.
    fn expect_exact_read(&self) -> bool {
        true
    }

    /// Read a range of data from the blob file into the provided buffer.
    ///
    /// For remote backends, a short read is treated as a transient error and
    /// retried. For local backends (`expect_exact_read() == false`), a short
    /// read is returned as-is.
    ///
    /// It retries as `retry_op()` and `BlobReader::retry_policy()` describe, and returns the first
    /// successfully read data.
    fn read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
        self.read_with_source(buf, offset, RequestSource::OnDemand)
    }

    /// Read with an explicit request source (on-demand vs prefetch).
    ///
    /// The request source propagates to `BackendContext.request_source`, which
    /// controls the Dragonfly priority header: prefetch gets priority 3 (low),
    /// on-demand gets priority 6 (high).
    fn read_with_source(
        &self,
        buf: &mut [u8],
        offset: u64,
        source: RequestSource,
    ) -> BackendResult<usize> {
        let mut ctx = BackendContext {
            request_source: source,
            ..Default::default()
        };
        let buf_len = buf.len();
        let strict = self.expect_exact_read();
        retry_op(
            self.metrics(),
            &mut ctx,
            buf_len,
            self.retry_policy(),
            |ctx| {
                let size = self.try_read_ctx(buf, offset, Some(ctx))?;
                if strict && size != buf_len {
                    return Err(BackendError::CopyData(StorageError::CacheIndex(
                        std::io::Error::other(format!("expected {} bytes, got {}", buf_len, size)),
                    )));
                }
                Ok(size)
            },
        )
    }

    /// Read as much as possible data into buffer.
    fn read_all(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
        self.read_all_with_policy(buf, offset, self.retry_policy())
    }

    /// Like `read_all()`, but retries as `policy` describes.
    fn read_all_with_policy(
        &self,
        buf: &mut [u8],
        offset: u64,
        policy: RetryPolicy,
    ) -> BackendResult<usize> {
        let mut off = 0usize;
        let mut left = buf.len();

        while left > 0 {
            let mut ctx = BackendContext::default();
            let current_off = off;
            let cnt = retry_op(self.metrics(), &mut ctx, left, policy, |ctx| {
                self.try_read_ctx(
                    &mut buf[current_off..],
                    offset + current_off as u64,
                    Some(ctx),
                )
            })?;
            if cnt == 0 {
                break;
            }
            off += cnt;
            left -= cnt;
        }

        Ok(off)
    }

    /// Read a range of data from the blob file into the provided buffers.
    ///
    /// Read data of range [offset, offset + max_size) from the blob file, and returns:
    /// - bytes of data read, which may be smaller than max_size
    /// - error code if error happens
    ///
    /// It retries as `retry_op()` and `BlobReader::retry_policy()` describe, and returns the first
    /// successfully read data.
    fn readv(
        &self,
        bufs: &[FileVolatileSlice],
        offset: u64,
        max_size: usize,
    ) -> BackendResult<usize> {
        if bufs.len() == 1 && max_size >= bufs[0].len() {
            let buf = unsafe { std::slice::from_raw_parts_mut(bufs[0].as_ptr(), bufs[0].len()) };
            self.read(buf, offset)
        } else {
            let size = bufs.iter().fold(0usize, move |size, s| size + s.len());
            let size = std::cmp::min(size, max_size);
            let mut data = alloc_buf(size);

            let result = self.read(&mut data, offset)?;
            copyv(&[&data], bufs, 0, result, 0, 0)
                .map(|r| r.0)
                .map_err(BackendError::CopyData)
        }
    }

    /// Start a streaming read from the blob at the given offset.
    ///
    /// When `offset` is 0, backends that support native streaming (like registry)
    /// send the request WITHOUT a Range header, causing Dragonfly dfdaemon to
    /// download and cache the entire blob. The returned reader streams blob data
    /// from that offset to EOF.
    ///
    /// The default implementation returns `Unsupported` — only backends with
    /// native streaming (registry) override this.
    fn try_stream_read(
        &self,
        _offset: u64,
        _ctx: Option<&mut BackendContext>,
    ) -> BackendResult<Box<dyn Read + Send>> {
        Err(BackendError::Unsupported(
            "streaming read not supported by this backend".to_string(),
        ))
    }

    /// Stream-read with an explicit request source (prefetch vs on-demand).
    fn stream_read(
        &self,
        offset: u64,
        source: RequestSource,
    ) -> BackendResult<Box<dyn Read + Send>> {
        let mut ctx = BackendContext {
            request_source: source,
            ..Default::default()
        };
        self.try_stream_read(offset, Some(&mut ctx))
    }

    /// Get metrics object.
    fn metrics(&self) -> &BackendMetrics;

    /// Get maximum number of times to retry when encountering IO errors.
    fn retry_limit(&self) -> u8 {
        0
    }

    /// How `read()`, `read_all()` and `readv()` retry a failed read.
    fn retry_policy(&self) -> RetryPolicy {
        RetryPolicy::new(self.retry_limit())
    }
}

/// Trait to access blob files on backend storages, such as OSS, registry, local fs etc.
pub trait BlobBackend: Send + Sync {
    /// Destroy the `BlobBackend` storage object.
    fn shutdown(&self);

    /// Get metrics object.
    fn metrics(&self) -> &BackendMetrics;

    /// Get a blob reader object to access blob `blob_id`.
    fn get_reader(&self, blob_id: &str) -> BackendResult<Arc<dyn BlobReader>>;
}

/// A buffered reader for `BlobReader` object.
pub struct BlobBufReader {
    buf: AlignedBuf,
    pos: usize,
    len: usize,
    start: u64,
    size: u64,
    reader: Arc<dyn BlobReader>,
}

impl BlobBufReader {
    /// Create a new instance of `BlobBufReader`.
    pub fn new(buf_size: usize, reader: Arc<dyn BlobReader>, start: u64, size: u64) -> Self {
        Self {
            buf: alloc_buf(buf_size),
            pos: 0,
            len: 0,
            start,
            size,
            reader,
        }
    }
}

impl Read for BlobBufReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut sz = self.len;
        if sz == 0 && self.size == 0 {
            // No more data.
            return Ok(0);
        }

        // Refill the buffer.
        if sz == 0 && self.size > 0 {
            let cnt = std::cmp::min(self.buf.len() as u64, self.size) as usize;
            let ret = self
                .reader
                .read(&mut self.buf[..cnt], self.start)
                .map_err(|e| eio!(format!("failed to read data from backend, {:?}", e)))?;
            self.start += ret as u64;
            self.size -= ret as u64;
            self.pos = 0;
            self.len = ret;
            sz = ret;
        }
        if self.size != 0 && sz == 0 {
            return Err(eio!("unexpected EOF when reading data from backend"));
        }

        let sz = std::cmp::min(sz, buf.len());
        buf[..sz].copy_from_slice(&self.buf[self.pos..self.pos + sz]);
        self.pos += sz;
        self.len -= sz;

        Ok(sz)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    // Mock BlobReader for testing
    struct MockBlobReader {
        data: Vec<u8>,
        metrics: Arc<BackendMetrics>,
    }

    impl MockBlobReader {
        fn new(data: Vec<u8>) -> Self {
            Self {
                data,
                metrics: BackendMetrics::new("mock", "mock-instance"),
            }
        }
    }

    impl BlobReader for MockBlobReader {
        fn blob_size(&self) -> BackendResult<u64> {
            Ok(self.data.len() as u64)
        }

        fn try_read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
            let offset = offset as usize;
            if offset >= self.data.len() {
                return Ok(0);
            }
            let len = std::cmp::min(buf.len(), self.data.len() - offset);
            buf[..len].copy_from_slice(&self.data[offset..offset + len]);
            Ok(len)
        }

        fn metrics(&self) -> &BackendMetrics {
            &self.metrics
        }

        fn retry_limit(&self) -> u8 {
            3
        }
    }

    #[test]
    fn test_backend_error_display() {
        let err = BackendError::Unsupported("test operation".to_string());
        assert_eq!(format!("{}", err), "test operation");

        let err = BackendError::CopyData(StorageError::Unsupported);
        assert!(format!("{}", err).contains("failed to copy data"));
    }

    #[test]
    fn test_blob_reader_try_read() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = MockBlobReader::new(data);

        let mut buf = vec![0u8; 4];
        let sz = reader.try_read(&mut buf, 0).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![1, 2, 3, 4]);

        let sz = reader.try_read(&mut buf, 4).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![5, 6, 7, 8]);
    }

    #[test]
    fn test_blob_reader_read() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = MockBlobReader::new(data);

        let mut buf = vec![0u8; 4];
        let sz = reader.read(&mut buf, 2).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![3, 4, 5, 6]);
    }

    #[test]
    fn test_blob_reader_read_all() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = MockBlobReader::new(data);

        let mut buf = vec![0u8; 10];
        let sz = reader.read_all(&mut buf, 0).unwrap();
        assert_eq!(sz, 8);
        assert_eq!(&buf[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn test_blob_reader_blob_size() {
        let data = vec![1, 2, 3, 4, 5];
        let reader = MockBlobReader::new(data);
        assert_eq!(reader.blob_size().unwrap(), 5);
    }

    #[test]
    fn test_blob_reader_retry_limit() {
        let reader = MockBlobReader::new(vec![]);
        assert_eq!(reader.retry_limit(), 3);
    }

    #[test]
    fn test_blob_buf_reader_read() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let reader = Arc::new(MockBlobReader::new(data));
        let mut buf_reader = BlobBufReader::new(4, reader, 0, 10);

        let mut buf = vec![0u8; 3];
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 3);
        assert_eq!(buf, vec![1, 2, 3]);

        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 1);
        assert_eq!(&buf[..1], &[4]);
    }

    #[test]
    fn test_blob_buf_reader_read_eof() {
        let data = vec![1, 2, 3, 4];
        let reader = Arc::new(MockBlobReader::new(data));
        let mut buf_reader = BlobBufReader::new(8, reader, 0, 4);

        let mut buf = vec![0u8; 10];
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(&buf[..4], &[1, 2, 3, 4]);

        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 0);
    }

    #[test]
    fn test_blob_buf_reader_multiple_refills() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = Arc::new(MockBlobReader::new(data));
        let mut buf_reader = BlobBufReader::new(3, reader, 0, 8);

        let mut buf = vec![0u8; 2];

        // First read
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 2);
        assert_eq!(buf, vec![1, 2]);

        // Second read (still from buffer)
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 1);
        assert_eq!(&buf[..1], &[3]);

        // Third read (refill needed)
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 2);
        assert_eq!(buf, vec![4, 5]);
    }

    #[test]
    fn test_blob_buf_reader_with_offset() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = Arc::new(MockBlobReader::new(data));
        let mut buf_reader = BlobBufReader::new(4, reader, 3, 5);

        let mut buf = vec![0u8; 10];
        let sz = buf_reader.read(&mut buf).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(&buf[..4], &[4, 5, 6, 7]);
    }

    #[test]
    fn test_backend_context_default() {
        let ctx = BackendContext::default();
        assert!(matches!(ctx.request_source, RequestSource::OnDemand));
        assert!(!ctx.disable_proxy);
        assert!(!ctx.disable_proxy_sdk);
        assert!(!ctx.using_proxy_sdk);
        assert!(ctx.error.is_none());
    }

    #[test]
    fn test_request_source_display() {
        assert_eq!(format!("{}", RequestSource::OnDemand), "ondemand");
        assert_eq!(format!("{}", RequestSource::Prefetch), "prefetch");
    }

    #[test]
    fn test_backend_error_is_proxy_forbidden() {
        let err = BackendError::Unsupported("test".to_string());
        assert!(!err.is_proxy_forbidden());
        assert!(!err.is_proxy_limited());
        assert!(!err.is_proxy_sdk_internal());
    }

    /// `RetryPolicy::new(retry_limit)` with a backoff short enough for tests.
    #[test]
    fn test_retry_through_proxy_retries_a_held_host_only_on_demand() {
        let err = BackendError::Unsupported("held".to_string());
        let mut retry_count = 3;
        assert!(retry_through_proxy(
            &mut BackendContext::default(),
            &err,
            &ErrorClass::HostHeld,
            false,
            &mut retry_count,
        ));
        assert_eq!(retry_count, 2);

        let mut retry_count = 1;
        assert!(!retry_through_proxy(
            &mut BackendContext::default(),
            &err,
            &ErrorClass::HostHeld,
            true,
            &mut retry_count,
        ));
        assert_eq!(retry_count, 1);
    }

    fn fast_policy(retry_limit: u8) -> RetryPolicy {
        RetryPolicy {
            retry_limit,
            backoff_base: Duration::from_millis(20),
            backoff_cap: Duration::from_millis(80),
            request_timeout: Duration::ZERO,
        }
    }

    #[test]
    fn test_retry_policy_backoff() {
        let policy = RetryPolicy::new(8);
        let max: Vec<u64> = (0..10)
            .map(|n| policy.max_backoff(n).as_millis() as u64)
            .collect();
        assert_eq!(
            max,
            [500, 1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000, 30000]
        );
        // The worst-case sleep of a read with retry_limit 8.
        let worst: Duration = (0..8).map(|n| policy.max_backoff(n)).sum();
        assert_eq!(worst, Duration::from_millis(91_500));
        // Plus, for each of the 9 attempts, a hold of 60.25 s and a 5 s request.
        assert_eq!(
            policy
                .with_request_timeout(Duration::from_secs(5))
                .max_read_time(),
            Duration::from_millis(91_500 + 9 * 65_250)
        );
        assert_eq!(
            RetryPolicy::new(0).max_read_time(),
            Duration::from_millis(60_250)
        );
        // No overflow however many retries.
        assert_eq!(policy.max_backoff(40), RETRY_BACKOFF_CAP);
        assert_eq!(policy.max_backoff(u32::MAX), RETRY_BACKOFF_CAP);

        for n in 0..10 {
            let max = policy.max_backoff(n);
            for _ in 0..100 {
                let wait = policy.backoff(n);
                assert!(wait >= max / 2 && wait <= max, "retry {n}: {wait:?}");
            }
        }
    }

    #[test]
    fn test_retry_op_retries_transient_errors_retry_limit_times() {
        let metrics = BackendMetrics::new("test-retry-limit", "test");
        let policy = fast_policy(4);
        let mut attempts = Vec::new();
        let result: BackendResult<usize> = retry_op(
            &metrics,
            &mut BackendContext::default(),
            1024,
            policy,
            |_ctx| {
                attempts.push(std::time::Instant::now());
                Err(BackendError::Unsupported("transient".to_string()))
            },
        );
        assert!(result.is_err());
        assert_eq!(attempts.len(), 5);
        for (n, pair) in attempts.windows(2).enumerate() {
            let (wait, max) = (pair[1] - pair[0], policy.max_backoff(n as u32));
            assert!(
                wait >= max / 2 && wait < max + Duration::from_millis(200),
                "retry {n} waited {wait:?}"
            );
        }
        metrics.release().unwrap();
    }

    #[test]
    fn test_daemon_stop_ends_a_backoff() {
        let metrics = BackendMetrics::new("test-stop-ends-backoff", "test");
        let stop = self::stop::daemon_stop();
        let mut attempts = 0;
        let start = std::time::Instant::now();
        let result: BackendResult<usize> = std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(100));
                stop.stop();
            });
            // Backoffs of the default policy, which add up to over a minute at retry_limit 8.
            retry_op(
                &metrics,
                &mut BackendContext::default(),
                1024,
                RetryPolicy::new(8),
                |_ctx| {
                    attempts += 1;
                    Err(BackendError::Unsupported("transient".to_string()))
                },
            )
        });
        assert!(result.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        // The stop gives up the retry it was waiting to make.
        assert!(attempts <= 2, "{attempts}");
        metrics.release().unwrap();
    }

    #[test]
    fn test_retry_op_retry_limit_zero_does_not_retry() {
        let metrics = BackendMetrics::new("test-retry-limit-zero", "test");
        let mut attempts = 0;
        let result: BackendResult<usize> = retry_op(
            &metrics,
            &mut BackendContext::default(),
            1024,
            RetryPolicy::new(0),
            |_ctx| {
                attempts += 1;
                Err(BackendError::Unsupported("transient".to_string()))
            },
        );
        assert!(result.is_err());
        assert_eq!(attempts, 1);
        metrics.release().unwrap();
    }

    #[test]
    fn test_retry_op_success_on_first_try() {
        let metrics = BackendMetrics::new("test-retry-success", "test");
        let mut ctx = BackendContext::default();

        let result = retry_op(&metrics, &mut ctx, 1024, fast_policy(3), |_ctx| Ok(42usize));

        assert_eq!(result.unwrap(), 42);
        assert!(ctx.error.is_none());
    }

    #[test]
    fn test_retry_op_retries_on_failure() {
        let metrics = BackendMetrics::new("test-retry-fail", "test");
        let mut ctx = BackendContext::default();

        let mut attempt = 0;
        let result = retry_op(&metrics, &mut ctx, 1024, fast_policy(3), |_ctx| {
            attempt += 1;
            if attempt < 3 {
                Err(BackendError::Unsupported(format!("attempt {}", attempt)))
            } else {
                Ok(99usize)
            }
        });

        assert_eq!(result.unwrap(), 99);
        assert_eq!(attempt, 3);
    }

    #[test]
    #[cfg(feature = "backend-registry")]
    fn test_retry_op_does_not_retry_a_shut_down_connection() {
        let metrics = BackendMetrics::new("test-retry-disconnected", "test");
        let mut ctx = BackendContext::default();

        let mut attempt = 0;
        let result: BackendResult<usize> =
            retry_op(&metrics, &mut ctx, 1024, fast_policy(3), |_ctx| {
                attempt += 1;
                Err(BackendError::Registry(
                    self::registry::RegistryError::Request(
                        self::connection::ConnectionError::Disconnected,
                    ),
                ))
            });

        assert!(result.unwrap_err().is_disconnected());
        assert_eq!(attempt, 1);
        assert!(!BackendError::Unsupported("test".to_string()).is_disconnected());
    }

    #[test]
    fn test_retry_op_prefetch_fewer_retries() {
        let metrics = BackendMetrics::new("test-retry-prefetch", "test");
        let mut ctx = BackendContext {
            request_source: RequestSource::Prefetch,
            ..Default::default()
        };

        let mut attempt = 0;
        let result: BackendResult<usize> =
            retry_op(&metrics, &mut ctx, 1024, fast_policy(3), |_ctx| {
                attempt += 1;
                Err(BackendError::Unsupported(format!("attempt {}", attempt)))
            });

        assert!(result.is_err());
        // Prefetch gets 1 retry (initial attempt + 1 retry = 2 attempts max)
        assert!(attempt <= 2);
    }

    #[test]
    fn test_blob_reader_try_read_ctx_default() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let reader = MockBlobReader::new(data);

        let mut buf = vec![0u8; 4];
        // With None context, should delegate to try_read
        let sz = reader.try_read_ctx(&mut buf, 0, None).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![1, 2, 3, 4]);

        // With Some context, should also work (default impl ignores context)
        let mut ctx = BackendContext::default();
        let sz = reader.try_read_ctx(&mut buf, 4, Some(&mut ctx)).unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![5, 6, 7, 8]);
    }

    #[test]
    fn test_read_with_source_propagates_request_source() {
        let data = vec![10u8; 16];
        let reader = MockBlobReader::new(data);

        // read() should default to OnDemand
        let mut buf = vec![0u8; 4];
        let sz = reader.read(&mut buf, 0).unwrap();
        assert_eq!(sz, 4);

        // read_with_source() with Prefetch
        let mut buf = vec![0u8; 4];
        let sz = reader
            .read_with_source(&mut buf, 0, RequestSource::Prefetch)
            .unwrap();
        assert_eq!(sz, 4);
        assert_eq!(buf, vec![10, 10, 10, 10]);

        // read_with_source() with OnDemand
        let mut buf = vec![0u8; 8];
        let sz = reader
            .read_with_source(&mut buf, 0, RequestSource::OnDemand)
            .unwrap();
        assert_eq!(sz, 8);
    }
}
