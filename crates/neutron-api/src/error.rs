use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use neutron_auth::AuthError;
use neutron_db::DbError;
use neutron_policy::PolicyError;
use serde_json::json;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub err_type: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            err_type: "BadRequest",
            message: msg.into(),
        }
    }
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            err_type: "Unauthorized",
            message: msg.into(),
        }
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            err_type: "PolicyNotAuthorized",
            message: msg.into(),
        }
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            err_type: "NotFound",
            message: msg.into(),
        }
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            err_type: "Conflict",
            message: msg.into(),
        }
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            err_type: "HTTPInternalServerError",
            message: msg.into(),
        }
    }
}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Unauthorized(m) => Self::unauthorized(m),
            AuthError::Backend(m) => Self::internal(m),
        }
    }
}

impl From<PolicyError> for ApiError {
    fn from(e: PolicyError) -> Self {
        Self::forbidden(e.to_string())
    }
}

impl From<DbError> for ApiError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::NotFound(m) => Self::not_found(m),
            DbError::Conflict(m) => Self::conflict(m),
            DbError::BadRequest(m) => Self::bad_request(m),
            DbError::Sqlx(err) => Self::internal(format!("Database error: {err}")),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "NeutronError": {
                "type": self.err_type,
                "message": self.message,
                "detail": ""
            }
        });
        (self.status, Json(body)).into_response()
    }
}
