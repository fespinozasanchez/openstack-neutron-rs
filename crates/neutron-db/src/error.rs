use thiserror::Error;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Conflict: {0}")]
    Conflict(String),
    #[error("Bad request: {0}")]
    BadRequest(String),
    #[error("No network available: {0}")]
    NoNetworkAvailable(String),
    #[error("Database error: {0}")]
    Sqlx(#[from] sqlx::Error),
}

pub fn map_conflict(e: sqlx::Error) -> DbError {
    if let sqlx::Error::Database(ref db_err) = e {
        if db_err.code().as_deref() == Some("23000") || db_err.message().contains("Duplicate") {
            return DbError::Conflict(db_err.message().to_string());
        }
    }
    DbError::Sqlx(e)
}
