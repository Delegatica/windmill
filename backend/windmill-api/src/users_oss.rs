#[cfg(feature = "private")]
#[allow(unused)]
pub use crate::users_ee::*;

#[cfg(not(feature = "private"))]
use std::sync::Arc;

#[cfg(not(feature = "private"))]
use crate::db::ApiAuthed;

#[cfg(not(feature = "private"))]
use crate::users::{EditPassword, NewUser};

#[cfg(not(feature = "private"))]
use crate::{db::DB, webhook_util::WebhookShared};

#[cfg(not(feature = "private"))]
use argon2::Argon2;

#[cfg(not(feature = "private"))]
use axum::{extract::Extension, Json};

#[cfg(not(feature = "private"))]
use http::StatusCode;

#[cfg(not(feature = "private"))]
use serde::Deserialize;

#[cfg(not(feature = "private"))]
use windmill_common::error::{Error, Result};

// Delegatica patch: reimplement instance user-creation + password set (OSS stubs are no-ops).
// Uses runtime sqlx::query (not the query! macro) to avoid the SQLX_OFFLINE prepared-cache build step.
#[cfg(not(feature = "private"))]
pub async fn create_user(
    authed: ApiAuthed,
    db: DB,
    _webhook: WebhookShared,
    argon2: Arc<Argon2<'_>>,
    mut nu: NewUser,
) -> Result<(StatusCode, String)> {
    windmill_api_auth::require_super_admin(&db, &authed.email).await?;
    nu.email = nu.email.to_lowercase();
    let password_hash = hash_password(argon2, nu.password)?;
    sqlx::query(
        "INSERT INTO password (email, password_hash, login_type, super_admin, verified, name, company, first_time_user) \
         VALUES ($1, $2, 'password', $3, true, $4, $5, false)",
    )
    .bind(&nu.email)
    .bind(&password_hash)
    .bind(nu.super_admin)
    .bind(nu.name.as_deref())
    .bind(nu.company.as_deref())
    .execute(&db)
    .await?;
    Ok((StatusCode::CREATED, format!("user {} created", nu.email)))
}

#[cfg(not(feature = "private"))]
pub async fn set_password(
    db: DB,
    argon2: Arc<Argon2<'_>>,
    _authed: ApiAuthed,
    user_email: &str,
    ep: EditPassword,
) -> Result<String> {
    let password_hash = hash_password(argon2, ep.password)?;
    sqlx::query("UPDATE password SET password_hash = $1 WHERE email = $2 AND login_type = 'password'")
        .bind(&password_hash)
        .bind(user_email)
        .execute(&db)
        .await?;
    Ok(format!("password updated for {}", user_email))
}

#[cfg(not(feature = "private"))]
pub fn hash_password(argon2: Arc<Argon2<'_>>, password: String) -> Result<String> {
    use argon2::password_hash::{rand_core::OsRng, SaltString};
    use argon2::PasswordHasher;
    let salt = SaltString::generate(&mut OsRng);
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| Error::internal_err(format!("Unable to hash password: {e}")))?
        .to_string();
    Ok(hash)
}

#[cfg(not(feature = "private"))]
#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct OnboardingData {
    pub touch_point: String,
    pub use_case: String,
}

#[cfg(not(feature = "private"))]
pub async fn submit_onboarding_data(
    _authed: ApiAuthed,
    Extension(_db): Extension<DB>,
    Json(_data): Json<OnboardingData>,
) -> Result<String> {
    Err(Error::internal_err(
        "Not implemented in Windmill's Open Source repository".to_string(),
    ))
}
