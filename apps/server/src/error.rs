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
