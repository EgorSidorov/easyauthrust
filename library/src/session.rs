use super::*;
const ACCESS: &str = "easyauth_access_token_cookie";
const REFRESH: &str = "easyauth_refresh_token_cookie";
const CSRF: &str = "x-easyauth-csrf";
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub roles: Vec<String>,
    pub expires_at: i64,
}

impl EasyAuth {
    pub async fn active(&self, user: Uuid, id: Uuid) -> Result<bool> {
        if let Some(index) = &self.0.index {
            return index.active(user, id);
        }
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM jwt_token j JOIN app_user u ON u.id=j.user_id
      WHERE j.session_id=$1 AND j.user_id=$2 AND j.expired_date_time > now() AT TIME ZONE 'UTC'
      AND NOT EXISTS (SELECT 1 FROM banned_users WHERE user_id=$2))",
        )
        .bind(id)
        .bind(user)
        .fetch_one(self.pool())
        .await
        .map_err(Into::into)
    }
    pub async fn verify(&self, token: &str, csrf: Option<&str>) -> Result<Session> {
        let s = self.0.keys.parse(token)?;
        if csrf.is_some_and(|t| !self.0.keys.check(&s, t, "timeExpiredAt"))
            || !self.active(s.user_id, s.session_id).await?
        {
            return Err(invalid());
        }
        Ok(s)
    }
    pub(crate) async fn lock(&self, s: &Session) -> Result<Tx> {
        let mut t = self.pool().begin().await?;
        lock_user(&mut t, s.user_id).await?;
        let ok:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jwt_token WHERE session_id=$1 AND user_id=$2 AND expired_date_time>now() AT TIME ZONE 'UTC')").bind(s.session_id).bind(s.user_id).fetch_one(&mut *t).await?;
        if !ok || s.expires_at <= now() {
            return Err(invalid());
        }
        Ok(t)
    }
}
pub async fn lock_user(t: &mut Tx, user: Uuid) -> Result<()> {
    sqlx::query("SELECT id FROM app_user WHERE id=$1 FOR UPDATE")
        .bind(user)
        .fetch_one(&mut **t)
        .await?;
    if sqlx::query("SELECT 1 FROM banned_users WHERE user_id=$1")
        .bind(user)
        .fetch_optional(&mut **t)
        .await?
        .is_some()
    {
        return Err(denied());
    }
    Ok(())
}
pub async fn authenticate(
    State(app): State<EasyAuth>,
    mut r: Request,
    next: Next,
) -> Result<Response> {
    let h = r.headers();
    let (token, csrf) = if let Some(v) = h.get(header::AUTHORIZATION) {
        (
            v.to_str()
                .ok()
                .and_then(|v| v.strip_prefix("Bearer "))
                .ok_or_else(invalid)?,
            None,
        )
    } else {
        (
            cookie(h, ACCESS).ok_or_else(invalid)?,
            if matches!(*r.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
                None
            } else {
                Some(
                    h.get(CSRF)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(invalid)?,
                )
            },
        )
    };
    let verified = app.verify(token, csrf).await?;
    r.extensions_mut().insert(verified);
    Ok(next.run(r).await)
}
pub async fn check(Extension(s): Extension<Session>) -> impl IntoResponse {
    (
        StatusCode::NO_CONTENT,
        [
            ("X-Auth-User-Id", s.user_id.to_string()),
            ("X-Auth-Session-Id", s.session_id.to_string()),
            ("X-Auth-Expires-At", s.expires_at.to_string()),
        ],
    )
}
pub async fn issue(app: &EasyAuth, mut tx: Tx, user: Uuid, registered: bool) -> Result<Response> {
    let roles=sqlx::query_scalar("SELECT a.authority FROM role_to_user r JOIN authority_to_role ar ON ar.role_id=r.role_id JOIN authority a ON a.id=ar.authority_id WHERE r.user_id=$1
      UNION ALL SELECT role FROM role JOIN role_to_user r ON r.role_id=role.id WHERE r.user_id=$1")
      .bind(user).fetch_all(&mut *tx).await?;
    let time = now();
    let s = Session {
        user_id: user,
        session_id: Uuid::new_v4(),
        roles,
        expires_at: time + 900000,
    };
    let jwt = app.0.keys.sign(&s)?;
    let refresh = random(50);
    let expiry = time + 86400000;
    sqlx::query("INSERT INTO jwt_token(id,user_id,session_id,refresh_token,expired_date_time) VALUES(nextval('jwt_token_seq'),$1,$2,$3,to_timestamp($4::double precision/1000) AT TIME ZONE 'UTC')")
        .bind(user).bind(s.session_id).bind(digest(&refresh)).bind(expiry as f64).execute(&mut *tx).await?;
    let mut r =
        Json(json!({"accessExpiredAt":s.expires_at,"refreshExpiredAt":expiry})).into_response();
    if registered {
        *r.status_mut() = StatusCode::CREATED;
    }
    set_cookie(&mut r, ACCESS, &jwt, 900, app.0.secure, "/")?;
    set_cookie(&mut r, REFRESH, &refresh, 86400, app.0.secure, "/")?;
    r.headers_mut().insert(CSRF, app.0.keys.csrf(&s)?);
    if let Some(index) = &app.0.index {
        index.reserve(&s)?;
    }
    if let Err(e) = tx.commit().await {
        app.forget(&[s.session_id])?;
        return Err(e.into());
    }
    if let Some(index) = &app.0.index {
        index.commit(s.session_id, expiry)?;
    }
    let _ = app.0.events.send(if registered {
        Event::Registered(user)
    } else {
        Event::SignedIn(user)
    });
    Ok(r)
}
pub async fn password_owner(app: &EasyAuth, v: &Value) -> Result<(Uuid, String)> {
    let login = field(v, "login").map_err(|_| denied())?;
    let password = field(v, "password").map_err(|_| denied())?;
    let rec: Option<(Uuid, String)> =
        sqlx::query_as("SELECT user_id,password FROM login_password WHERE login=$1")
            .bind(login)
            .fetch_optional(app.pool())
            .await?;
    let Some((id, hash)) = rec else {
        // Use the same bounded work queue for unknown accounts.
        app.hash(&random(24)).await?;
        return Err(denied());
    };
    app.verify_password(password, hash.clone()).await?;
    Ok((id, hash))
}
pub async fn login(State(app): State<EasyAuth>, Json(v): Json<Value>) -> Result<Response> {
    let (id, hash) = password_owner(&app, &v).await?;
    let mut tx = app.pool().begin().await?;
    lock_user(&mut tx, id).await?;
    if sqlx::query("SELECT 1 FROM login_password WHERE user_id=$1 AND password=$2 AND login=$3")
        .bind(id)
        .bind(hash)
        .bind(field(&v, "login")?)
        .fetch_optional(&mut *tx)
        .await?
        .is_none()
    {
        return Err(denied());
    }
    issue(&app, tx, id, false).await
}
pub async fn social(State(app): State<EasyAuth>, Json(v): Json<Value>) -> Result<Response> {
    let proof = app.0.oauth.consume(&v).await.map_err(|_| denied())?;
    let mut tx = app.pool().begin().await?;
    let user = proof.owner(&mut tx).await?.ok_or_else(denied)?;
    lock_user(&mut tx, user).await?;
    if proof.owner(&mut tx).await? != Some(user) {
        return Err(denied());
    }
    issue(&app, tx, user, false).await
}
pub async fn refresh(
    State(app): State<EasyAuth>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response> {
    let payload: Value;
    let token = if body.is_empty() || body.as_ref() == b"{}" {
        cookie(&headers, REFRESH).ok_or_else(denied)?
    } else {
        payload = serde_json::from_slice(&body).map_err(|_| denied())?;
        payload["token"].as_str().ok_or_else(denied)?
    };
    let hash = digest(token);
    let mut tx = app.pool().begin().await?;
    let uid: Uuid = sqlx::query_scalar("SELECT user_id FROM jwt_token WHERE refresh_token=$1")
        .bind(&hash)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(denied)?;
    lock_user(&mut tx, uid).await?;
    let old:Uuid=sqlx::query_scalar("DELETE FROM jwt_token WHERE user_id=$1 AND refresh_token=$2 AND expired_date_time > now() AT TIME ZONE 'UTC' RETURNING session_id")
        .bind(uid).bind(hash).fetch_optional(&mut *tx).await?.ok_or_else(denied)?;
    app.forget(&[old])?;
    issue(&app, tx, uid, false).await
}
pub async fn logout(State(app): State<EasyAuth>, h: HeaderMap) -> Result<Response> {
    let id = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "))
        .or_else(|| cookie(&h, ACCESS))
        .and_then(|token| app.0.keys.parse(token).ok())
        .map(|s| s.session_id);
    let hash = cookie(&h, REFRESH).map(digest);
    let mut tx = app.pool().begin().await?;
    let ids = sqlx::query_scalar(
        "DELETE FROM jwt_token WHERE session_id=$1 OR refresh_token=$2 RETURNING session_id",
    )
    .bind(id)
    .bind(hash)
    .fetch_all(&mut *tx)
    .await?;
    app.forget(&ids)?;
    tx.commit().await?;
    let mut r = StatusCode::OK.into_response();
    for k in [ACCESS, REFRESH] {
        set_cookie(&mut r, k, "", 0, app.0.secure, "/")?;
    }
    let _ = app.0.events.send(Event::SignedOut);
    Ok(r)
}
