use rocket::http::Status;
use rocket::request::Request;
use rocket::response::{self, Responder};
use rocket::serde::json::json;

use object_store::Error as StoreError;

/// Machine-readable API error: `{"error": <code>}` with the given status
/// `throttled` additionally carries a `Retry-After` header.
#[derive(Debug)]
pub struct ApiError {
    pub status: Status,
    pub code: &'static str,
    pub retry_after: Option<u64>,
}

impl ApiError {
    fn simple(status: Status, code: &'static str) -> ApiError {
        ApiError {
            status,
            code,
            retry_after: None,
        }
    }

    pub fn bad_request_with(detail: &str) -> ApiError {
        eprintln!("bad request: {detail}");
        ApiError::simple(Status::BadRequest, "bad-request")
    }

    pub fn bad_handle() -> ApiError {
        ApiError::simple(Status::BadRequest, "bad-handle")
    }

    pub fn registered() -> ApiError {
        ApiError::simple(Status::Forbidden, "registered")
    }

    pub fn not_registered() -> ApiError {
        ApiError::simple(Status::Forbidden, "not-registered")
    }

    pub fn forbidden() -> ApiError {
        ApiError::simple(Status::Unauthorized, "forbidden")
    }

    /// 401 for missing/invalid bearer tokens (independent of OPAQUE login).
    pub fn unauthorized() -> ApiError {
        ApiError::simple(Status::Unauthorized, "unauthorized")
    }

    pub fn not_found() -> ApiError {
        ApiError::simple(Status::NotFound, "not-found")
    }

    /// 400 for a `files/:id` path parameter that is not exactly 64
    /// lowercase hex chars (§3).
    pub fn bad_id() -> ApiError {
        ApiError::simple(Status::BadRequest, "bad-id")
    }

    /// 400 for a `files/:id/:rev` revision parameter that is not exactly
    /// 64 lowercase hex chars, or does not match the sha256 of the
    /// uploaded raw envelope bytes (§3).
    pub fn bad_rev() -> ApiError {
        ApiError::simple(Status::BadRequest, "bad-rev")
    }

    /// 413 on the files routes: raw body over `MAX_FILE_BYTES`, or cut
    /// short by the Rocket limit above it.
    pub fn file_too_large() -> ApiError {
        ApiError::simple(Status::PayloadTooLarge, "file-too-large")
    }

    /// 413 on the files (and manifest) routes: the write would push the
    /// fleet over `QUOTA_BYTES` (§6).
    pub fn quota_exceeded() -> ApiError {
        ApiError::simple(Status::PayloadTooLarge, "quota-exceeded")
    }

    /// 409 on a manifest commit: `base_version` is not the current
    /// version - either the read pre-check or a lost CAS race against a
    /// concurrent commit (or bootstrap).
    pub fn stale_base() -> ApiError {
        ApiError::simple(Status::Conflict, "stale-base")
    }

    /// 413 on `register/finish` (its §3 code for the uniform raw-body cap).
    pub fn too_large() -> ApiError {
        ApiError::simple(Status::PayloadTooLarge, "too-large")
    }

    pub fn bad_registration_token() -> ApiError {
        ApiError::simple(Status::Forbidden, "bad-registration-token")
    }

    /// 429 with `Retry-After` seconds.
    pub fn throttled(retry_after_secs: u64) -> ApiError {
        ApiError {
            status: Status::TooManyRequests,
            code: "throttled",
            retry_after: Some(retry_after_secs),
        }
    }

    /// Startup only: a failure that needs operator action, so the startup
    /// loop must not retry it.
    pub fn misconfigured(detail: &str) -> ApiError {
        eprintln!("configuration error: {detail}");
        ApiError::simple(Status::InternalServerError, "misconfigured")
    }

    pub fn internal(detail: &str) -> ApiError {
        eprintln!("internal error: {detail}");
        ApiError::simple(Status::InternalServerError, "internal")
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> ApiError {
        match e {
            StoreError::NotFound { .. } => ApiError::not_found(),
            StoreError::AlreadyExists { .. } => ApiError::registered(),
            StoreError::Precondition { .. } => ApiError::bad_request_with("stale write"),
            other => ApiError::internal(&other.to_string()),
        }
    }
}

impl<'r> Responder<'r, 'static> for ApiError {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        let body = json!({ "error": self.code });
        let mut response = response::status::Custom(self.status, body).respond_to(req)?;
        if let Some(secs) = self.retry_after {
            response.set_header(rocket::http::Header::new("Retry-After", secs.to_string()));
        }
        Ok(response)
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

// --- catchers -----------------------------------------------------------------------

/// `401` catcher: the machine-readable answer when the `Authenticated`
/// guard rejects a request at routing time. Handler-side 401s are direct
/// `ApiError` responders and never pass through catchers, so this fires
/// only for guard rejections - which happen before a route's data guard
/// reads the body, so an unauthenticated request buffers nothing.
#[rocket::catch(401)]
pub fn unauthorized_catcher() -> ApiError {
    ApiError::unauthorized()
}

/// `403` catcher: the same role for the `RegistrationToken` guard on the
/// registration routes. Handler-side 403s are direct responders, so the
/// bootstrapping-secret rejection is the only routing-time 403 there is.
#[rocket::catch(403)]
pub fn forbidden_catcher() -> ApiError {
    ApiError::bad_registration_token()
}

/// Session-storage saturation uses a fixed short retry because the permit is
/// released as soon as the active read or write completes.
#[rocket::catch(429)]
pub fn throttled_catcher() -> ApiError {
    ApiError::throttled(1)
}
