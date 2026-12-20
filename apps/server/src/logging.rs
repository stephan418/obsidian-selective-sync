//! Request and auth-failure logging.
//!
//! Every incoming request is logged by the [`RequestLogger`] fairing with
//! its method, full URI (path + query) and client IP; every failed
//! authentication attempt is logged with the reason, the route and the
//! client IP via [`auth_failure`] (guard-side) or [`RequestInfo::auth_failure`]
//! (handler-side). Lines go to stderr with a UTC timestamp, matching the
//! server's existing `eprintln!` diagnostics — no logging framework is a
//! dependency.
//!
//! Nothing sensitive is ever logged: paths carry content hashes, never
//! tokens or bodies.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use rocket::fairing::{Fairing, Info, Kind};
use rocket::http::{Method, Status};
use rocket::request::{FromRequest, Outcome};
use rocket::{Data, Request, Response};

/// `YYYY-MM-DDTHH:MM:SSZ` (UTC) for `now` — no chrono dependency.
pub fn utc_timestamp(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    format_utc(secs)
}

/// Format unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (Howard Hinnant's
/// days-from-civil algorithm, forward direction). Inputs are always
/// post-epoch, so no negative-era branch is needed.
fn format_utc(secs: u64) -> String {
    let days = secs / 86_400;
    let tod = secs % 86_400;
    let (hh, mm, ss) = (tod / 3_600, (tod % 3_600) / 60, tod % 60);

    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// The client IP for a request: the leftmost `X-Forwarded-For` entry when
/// the deployment's fronting proxy sets it (the Scaleway edge in front of
/// the container), else the peer socket address. Pure core, unit-tested
/// without a `Request`.
pub fn client_ip(xff: Option<&str>, remote: Option<IpAddr>) -> String {
    if let Some(first) = xff
        .and_then(|header| header.split(',').next())
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        return first.to_string();
    }
    remote.map_or_else(|| "unknown".to_string(), |ip| ip.to_string())
}

fn request_ip(req: &Request<'_>) -> String {
    client_ip(
        req.headers().get_one("X-Forwarded-For"),
        req.remote().map(|addr| addr.ip()),
    )
}

/// One log line per incoming request: `[ts] request: GET /api/files?x=1 from 203.0.113.7`.
pub fn format_request(ts: &str, method: Method, uri: &str, ip: &str) -> String {
    format!("[{ts}] request: {method} {uri} from {ip}")
}

/// One log line per outgoing response: `[ts] response: 200 GET /api/files from 203.0.113.7`.
pub fn format_response(ts: &str, status: Status, method: Method, uri: &str, ip: &str) -> String {
    format!("[{ts}] response: {status} {method} {uri} from {ip}")
}

/// One log line per failed authentication attempt:
/// `[ts] AUTH FAILURE: <reason> on POST /api/auth/login/finish from 203.0.113.7`.
pub fn format_auth_failure(ts: &str, reason: &str, method: Method, uri: &str, ip: &str) -> String {
    format!("[{ts}] AUTH FAILURE: {reason} on {method} {uri} from {ip}")
}

/// Fairing: logs every requested path and client IP, at request time and
/// again with the response status. `on_request` runs before routing, so
/// even requests that never match a route (404) or fail a guard are logged.
pub struct RequestLogger;

#[rocket::async_trait]
impl Fairing for RequestLogger {
    fn info(&self) -> Info {
        Info {
            name: "Request Logger",
            kind: Kind::Request | Kind::Response,
        }
    }

    async fn on_request(&self, req: &mut Request<'_>, _data: &mut Data<'_>) {
        let ip = request_ip(req);
        let uri = req.uri().to_string();
        eprintln!(
            "{}",
            format_request(&utc_timestamp(SystemTime::now()), req.method(), &uri, &ip)
        );
    }

    async fn on_response<'r>(&self, req: &'r Request<'_>, res: &mut Response<'r>) {
        let ip = request_ip(req);
        let uri = req.uri().to_string();
        eprintln!(
            "{}",
            format_response(
                &utc_timestamp(SystemTime::now()),
                res.status(),
                req.method(),
                &uri,
                &ip
            )
        );
    }
}

/// Log a failed authentication attempt from a guard (which has the `Request`):
/// the bearer-token and registration-token rejections.
pub fn auth_failure(req: &Request<'_>, reason: &str) {
    let ip = request_ip(req);
    let uri = req.uri().to_string();
    eprintln!(
        "{}",
        format_auth_failure(
            &utc_timestamp(SystemTime::now()),
            reason,
            req.method(),
            &uri,
            &ip
        )
    );
}

/// Request metadata as a handler parameter: purely observational, always
/// succeeds. Lets routes (login, login/finish) log failed auth attempts
/// with the client IP and route — Rocket 0.5 handlers cannot take
/// `&Request` directly.
pub struct RequestInfo {
    pub method: Method,
    pub uri: String,
    pub ip: String,
}

impl RequestInfo {
    /// Log a failed authentication attempt from inside a handler.
    pub fn auth_failure(&self, reason: &str) {
        eprintln!(
            "{}",
            format_auth_failure(
                &utc_timestamp(SystemTime::now()),
                reason,
                self.method,
                &self.uri,
                &self.ip
            )
        );
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for RequestInfo {
    type Error = std::convert::Infallible;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(RequestInfo {
            method: req.method(),
            uri: req.uri().to_string(),
            ip: request_ip(req),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn utc_epoch_is_1970_01_01() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn utc_known_instant() {
        // 1_700_000_000 = 2023-11-14T22:13:20Z
        assert_eq!(format_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn utc_end_of_day_boundary() {
        assert_eq!(format_utc(86_399), "1970-01-01T23:59:59Z");
        assert_eq!(format_utc(86_400), "1970-01-02T00:00:00Z");
    }

    #[test]
    fn xff_leftmost_entry_wins() {
        assert_eq!(
            client_ip(
                Some("203.0.113.7, 10.0.0.1, 10.0.0.2"),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
            ),
            "203.0.113.7"
        );
    }

    #[test]
    fn peer_addr_used_without_xff() {
        assert_eq!(
            client_ip(None, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)))),
            "192.0.2.9"
        );
    }

    #[test]
    fn empty_xff_falls_back_to_peer() {
        assert_eq!(
            client_ip(Some("   "), Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            "127.0.0.1"
        );
        assert_eq!(
            client_ip(Some(", 10.0.0.1"), Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            "127.0.0.1"
        );
    }

    #[test]
    fn unknown_when_neither_xff_nor_peer() {
        assert_eq!(client_ip(None, None), "unknown");
    }

    #[test]
    fn request_line_carries_method_path_and_ip() {
        let line = format_request(
            "2026-01-02T03:04:05Z",
            Method::Get,
            "/api/files?full=1",
            "203.0.113.7",
        );
        assert!(line.contains("2026-01-02T03:04:05Z"));
        assert!(line.contains("GET"));
        assert!(line.contains("/api/files?full=1"));
        assert!(line.contains("203.0.113.7"));
    }

    #[test]
    fn response_line_carries_status_method_path_and_ip() {
        let line = format_response(
            "2026-01-02T03:04:05Z",
            Status::NoContent,
            Method::Put,
            "/api/files/a/b",
            "198.51.100.4",
        );
        assert!(line.contains("204"));
        assert!(line.contains("PUT"));
        assert!(line.contains("/api/files/a/b"));
        assert!(line.contains("198.51.100.4"));
    }

    #[test]
    fn auth_failure_line_carries_reason_route_and_ip() {
        let line = format_auth_failure(
            "2026-01-02T03:04:05Z",
            "bearer token rejected",
            Method::Post,
            "/api/auth/login/finish",
            "203.0.113.7",
        );
        assert!(line.contains("AUTH FAILURE"));
        assert!(line.contains("bearer token rejected"));
        assert!(line.contains("POST /api/auth/login/finish"));
        assert!(line.contains("203.0.113.7"));
    }
}
