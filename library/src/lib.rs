//! Embeddable EasyAuth server. Configuration is read explicitly by the host.
#![forbid(unsafe_code)]
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, delete, get, post, put},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use crypto::{Keyset, digest, now, random};
use error::{Error, Result, bad, denied, invalid};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{
    PgPool, Postgres, Row, Transaction,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use uuid::Uuid;
mod account;
mod credentials;
mod crypto;
mod error;
mod index;
mod internal;
mod mail;
mod oauth;
mod proxy;
mod session;
pub use error::Error as AuthError;
pub use oauth::{Exchange, SocialProvider};
pub use session::Session;

pub type Settings = HashMap<String, String>;
mod scylla;
use scylla::Tx;

/// Cheap clone, sharing connection pools, bounded caches and cryptographic keys.
#[derive(Clone)]
pub struct EasyAuth(Arc<Inner>);
struct Inner {
    pool: Option<PgPool>,
    scylla: Option<Arc<scylla::Store>>,
    index: Option<index::Index>,
    keys: Keyset,
    origin: String,
    secure: bool,
    upstream: Option<String>,
    client: reqwest::Client,
    oauth: oauth::OAuth,
    internal: Option<internal::Credentials>,
    mail: mail::Mailer,
    hash_slots: Arc<Semaphore>,
    in_flight: Semaphore,
    events: tokio::sync::broadcast::Sender<Event>,
}
#[derive(Clone, Debug)]
pub enum Event {
    Registered(Uuid),
    SignedIn(Uuid),
    SignedOut,
    Deleted(Uuid),
}

pub(crate) fn required<'a>(
    s: &'a Settings,
    k: &'static str,
) -> std::result::Result<&'a str, String> {
    s.get(k)
        .filter(|v| !v.trim().is_empty())
        .map(String::as_str)
        .ok_or_else(|| format!("Missing {k}"))
}
fn limit(s: &Settings, k: &str, default: usize, max: usize) -> std::result::Result<usize, String> {
    match s.get(k) {
        None => Ok(default),
        Some(v) => v
            .parse()
            .ok()
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(|| format!("{k} must be 1..={max}")),
    }
}
fn origin(url: &str, secure: bool) -> std::result::Result<String, String> {
    let u = url::Url::parse(url).map_err(|_| "Invalid origin")?;
    if u.origin().ascii_serialization() != url
        || !matches!(u.scheme(), "http" | "https")
        || (secure && u.scheme() != "https")
    {
        return Err("Expected one canonical origin without path or trailing slash".into());
    }
    Ok(url.into())
}
impl EasyAuth {
    /// Connect to PostgreSQL (default) or ScyllaDB. The caller must install the schema once.
    pub async fn connect(s: &Settings) -> std::result::Result<Self, String> {
        Self::open(s, false).await
    }
    /// For an isolated, disposable local cluster only. Ignores production mail and identity settings.
    pub async fn demo(
        port: u16,
        password: String,
        schema: &str,
    ) -> std::result::Result<Self, String> {
        let mut s = Settings::new();
        for (k, n) in [
            ("JWT_SECRET", 64),
            ("CSRF_SECRET", 32),
            ("PROFILE_SECRET", 32),
            ("CSRF_SALT", 16),
            ("PROFILE_SALT", 16),
        ] {
            s.insert(k.into(), crypto::random_hex(n));
        }
        s.insert("PUBLIC_ORIGIN".into(), "http://localhost:5173".into());
        s.insert("DB_USER".into(), "eademo".into());
        s.insert("DB_PASSWORD".into(), password);
        s.insert(
            "DB_URL".into(),
            format!("postgres://127.0.0.1:{port}/postgres"),
        );
        let app = Self::open(&s, true).await?;
        sqlx::raw_sql(schema)
            .execute(app.pool())
            .await
            .map_err(|_| "Demo schema failed")?;
        Ok(app)
    }
    async fn open(s: &Settings, demo: bool) -> std::result::Result<Self, String> {
        let origin_url = origin(required(s, "PUBLIC_ORIGIN")?, !demo)?;
        let upstream = s
            .get("API_UPSTREAM")
            .filter(|v| !v.is_empty())
            .map(|v| origin(v, false))
            .transpose()?;
        let keys = Keyset::new(s, &origin_url)?;
        let mail = mail::Mailer::new(s, demo)?;
        let internal = internal::Credentials::new(s)?;
        let oauth = oauth::OAuth::new(s)?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(20))
            .pool_max_idle_per_host(16)
            .tcp_nodelay(true)
            .build()
            .map_err(|_| "HTTP client setup failed")?;
        let (pool, scylla) = match s
            .get("DB_BACKEND")
            .map(String::as_str)
            .unwrap_or("postgres")
        {
            "scylla" => (None, Some(scylla::Store::open(s).await?)),
            "postgres" => {
                let options = required(s, "DB_URL")?
                    .trim_start_matches("jdbc:")
                    .parse::<PgConnectOptions>()
                    .map_err(|_| "Invalid DB_URL")?
                    .username(required(s, "DB_USER")?)
                    .password(required(s, "DB_PASSWORD")?)
                    .options([
                        ("statement_timeout", "10000"),
                        ("lock_timeout", "3000"),
                        ("idle_in_transaction_session_timeout", "30000"),
                    ]);
                let pool = PgPoolOptions::new()
                    .max_connections(limit(s, "DB_POOL_SIZE", 8, 256)? as u32)
                    .min_connections(1)
                    .test_before_acquire(false)
                    .acquire_timeout(Duration::from_secs(4))
                    .idle_timeout(Duration::from_secs(120))
                    .connect_with(options)
                    .await
                    .map_err(|_| "PostgreSQL unavailable. Check DB_URL, DB_USER and DB_PASSWORD")?;
                if !demo {
                    sqlx::query("SELECT u.id,j.session_id,e.verified_address FROM app_user u, jwt_token j, app_email e, login_password p, banned_users b, social s, restore_login_password r, avatar a, role_to_user ru, role ro, authority_to_role ar, authority au, online_info oi, user_avatar_status av, second_factor_entity sf LIMIT 0")
            .execute(&pool).await.map_err(|_|"Missing PostgreSQL schema or privileges. See server/db/postgresql.sql")?;
                }
                (Some(pool), None)
            }
            _ => return Err("DB_BACKEND must be postgres or scylla".into()),
        };
        let (events, _) = tokio::sync::broadcast::channel(256);
        Ok(Self(Arc::new(Inner {
            index: index::Index::load(pool.as_ref(), scylla.as_deref(), s, demo).await?,
            scylla,
            pool,
            keys,
            origin: origin_url,
            secure: !demo,
            upstream,
            client,
            oauth,
            internal,
            mail,
            hash_slots: Arc::new(Semaphore::new(limit(s, "PASSWORD_WORKERS", 2, 64)?)),
            in_flight: Semaphore::new(limit(s, "MAX_IN_FLIGHT", 256, 4096)?),
            events,
        })))
    }
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<Event> {
        self.0.events.subscribe()
    }
    /// Available for PostgreSQL hosts. Use postgres_pool() in backend-independent code.
    /// # Panics
    /// Panics if called on a ScyllaDB instance.
    pub fn pool(&self) -> &PgPool {
        self.postgres_pool()
            .expect("ScyllaDB has no PostgreSQL pool")
    }
    pub fn postgres_pool(&self) -> Option<&PgPool> {
        self.0.pool.as_ref()
    }
    pub async fn close(&self) {
        if let Some(pg) = self.postgres_pool() {
            pg.close().await;
        }
    }
    /// Mount at the root. Strip /auth at your reverse proxy.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/registration", post(account::register))
            .route("/registration_social", post(account::register_social))
            .route("/registration_temporary", post(account::register_temporary))
            .route(
                "/get_registration_temporary_token",
                post(account::temporary),
            )
            .route("/authentication", post(session::login))
            .route("/authentication_social", post(session::social))
            .route("/refresh_token", post(session::refresh))
            .route("/logout", post(session::logout))
            .route("/send_restore_email", post(mail::recover))
            .route("/verify_new_login_password", post(mail::check_code))
            .route("/restore_login_password", post(mail::reset))
            .route("/oauth/providers", get(oauth::providers))
            .route("/oauth/start/{name}", post(oauth::start))
            .route("/oauth/callback/{name}", get(oauth::callback))
            .route("/oauth/finish", post(oauth::finish))
            .merge(internal::routes(self))
            .merge(
                self.protected(
                    Router::new()
                        .route("/get_user_id", get(account::id))
                        .route("/get_user_details", get(account::details))
                        .route("/get_encrypted_user_details", get(account::encrypted))
                        .route("/save_user_details", put(account::save))
                        .route("/save_user_language", put(account::language))
                        .route("/get_user_avatar", get(account::avatar))
                        .route("/upload_user_avatar", post(account::upload))
                        .route("/delete_user_avatar", delete(account::remove_avatar))
                        .route("/delete_current_user", delete(account::remove))
                        .route("/send_validate_email_token", post(mail::send_code))
                        .route("/user_validate_email/{token}", post(mail::verify))
                        .route("/change_email", post(mail::change))
                        .route(
                            "/get_temporary_change_credentials_token",
                            post(credentials::unlock),
                        )
                        .route("/get_credentials_list", get(credentials::list))
                        .route("/add_login_password", post(credentials::add))
                        .route("/delete_login_password", delete(credentials::drop_login))
                        .route("/change_login", post(credentials::change_login))
                        .route("/change_password", post(credentials::change_password))
                        .route("/add_social", post(credentials::link))
                        .route("/delete_social", delete(credentials::unlink))
                        .route("/session/check", get(session::check))
                        .route("/api/", any(proxy::forward))
                        .route("/api/{*path}", any(proxy::forward))
                        .route(
                            "/get_user_details_by_user_id",
                            get(|| async { StatusCode::FORBIDDEN }),
                        )
                        .route(
                            "/get_user_avatar_by_user_id",
                            get(|| async { StatusCode::FORBIDDEN }),
                        ),
                ),
            )
            .layer(DefaultBodyLimit::max(2_097_152))
            .layer(middleware::from_fn_with_state(self.clone(), guard))
            .with_state(self.clone())
    }
    fn protected(&self, r: Router<Self>) -> Router<Self> {
        r.route_layer(middleware::from_fn_with_state(
            self.clone(),
            session::authenticate,
        ))
    }
    /// Secure your own Axum routes. Extract Extension<Session> inside handlers.
    pub fn protect(&self, r: Router) -> Router {
        r.route_layer(middleware::from_fn_with_state(
            self.clone(),
            session::authenticate,
        ))
        .layer(middleware::from_fn_with_state(self.clone(), guard))
    }
    pub async fn clean_expired(&self) -> Result<u64> {
        if self.cql().is_some() {
            return self.0.index.as_ref().map_or(Ok(0), index::Index::expire);
        }
        let ids=sqlx::query_scalar("DELETE FROM jwt_token WHERE id IN (SELECT id FROM jwt_token WHERE expired_date_time < now() AT TIME ZONE 'UTC' ORDER BY expired_date_time LIMIT 1000 FOR UPDATE SKIP LOCKED) AND session_id IS NOT NULL RETURNING session_id").fetch_all(self.pool()).await?;
        self.forget(&ids)?;
        Ok(ids.len() as u64)
    }
}
async fn guard(State(app): State<EasyAuth>, req: Request, next: Next) -> Result<Response> {
    let _slot = app.0.in_flight.try_acquire().map_err(|_| Error::Busy)?;
    if req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|len| len > 2_097_152)
    {
        return Err(Error::Status(StatusCode::PAYLOAD_TOO_LARGE));
    }
    let path = req.uri().path();
    let is_proxy = path.starts_with("/api/");
    if !path.starts_with("/internal/") && !path.starts_with("/oauth/callback/") {
        let h = req.headers();
        if h.get_all("origin")
            .iter()
            .any(|v| v != app.0.origin.as_str())
            || (!matches!(req.method(), &Method::GET | &Method::HEAD)
                && h.get("x-easyauth-request").is_none_or(|v| v != "1"))
        {
            return Err(denied());
        }
    }
    let mut res = tokio::time::timeout(Duration::from_secs(30), next.run(req))
        .await
        .map_err(|_| Error::Busy)?;
    if !is_proxy
        && (res.status() == StatusCode::UNPROCESSABLE_ENTITY
            || res.status() == StatusCode::BAD_REQUEST
                && res.headers().contains_key(header::CONTENT_TYPE)
                && !res
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .is_some_and(|v| v == "application/json"))
    {
        res = bad().into_response();
    }
    let h = res.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    h.insert(
        "x-content-type-options",
        header::HeaderValue::from_static("nosniff"),
    );
    h.insert(
        "referrer-policy",
        header::HeaderValue::from_static("no-referrer"),
    );
    Ok(res)
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|x| !x.trim().is_empty())
        .ok_or_else(bad)
}
fn cookie<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|s| {
            s.trim()
                .split_once('=')
                .filter(|(k, _)| *k == name)
                .map(|(_, v)| v)
        })
}
fn set_cookie(
    r: &mut Response,
    name: &str,
    value: &str,
    seconds: i64,
    secure: bool,
    path: &str,
) -> Result<()> {
    let extra = if secure { "; Secure" } else { "" };
    let text =
        format!("{name}={value}; Path={path}; Max-Age={seconds}; HttpOnly; SameSite=Lax{extra}");
    r.headers_mut()
        .append(header::SET_COOKIE, text.parse().map_err(|_| bad())?);
    Ok(())
}
