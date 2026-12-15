use super::*;
pub async fn insert(tx: &mut Tx, user: Uuid, login: &str, hash: String) -> Result<()> {
    if let Some(a) = tx.account() {
        if a.login.is_some() {
            return Err(Error::Code(13));
        }
        a.login = Some(login.into());
        a.password = Some(hash);
        return Ok(());
    }
    sqlx::query("INSERT INTO login_password(id,login,password,user_id) VALUES(nextval('login_password_seq'),$1,$2,$3)").bind(login).bind(hash).bind(user).execute(tx.sql()?).await?;
    Ok(())
}
pub async fn revoke(app: &EasyAuth, tx: &mut Tx, user: Uuid) -> Result<()> {
    if let Some(a) = tx.account() {
        app.forget(&a.sessions.keys().copied().collect::<Vec<_>>())?;
        a.sessions.clear();
        a.recovery = None;
        a.recovery_until = None;
        return Ok(());
    }
    let ids = sqlx::query_scalar("DELETE FROM jwt_token WHERE user_id=$1 RETURNING session_id")
        .bind(user)
        .fetch_all(tx.sql()?)
        .await?;
    app.forget(&ids)?;
    sqlx::query("DELETE FROM restore_login_password WHERE user_id=$1")
        .bind(user)
        .execute(tx.sql()?)
        .await?;
    Ok(())
}
pub async fn prove(app: &EasyAuth, s: &Session, v: &Value) -> Result<Tx> {
    if v["loginPasswordForm"].is_object() {
        let (owner, hash) = session::password_owner(app, &v["loginPasswordForm"])
            .await
            .map_err(|e| match e {
                Error::Status(StatusCode::FORBIDDEN) => Error::WrongProof,
                other => other,
            })?;
        if owner != s.user_id {
            return Err(Error::Code(26));
        }
        let mut tx = app.lock(s).await?;
        if let Some(a) = tx.account() {
            if a.password.as_deref() != Some(&hash) {
                return Err(denied());
            }
        } else if sqlx::query("SELECT 1 FROM login_password WHERE user_id=$1 AND password=$2")
            .bind(owner)
            .bind(hash)
            .fetch_optional(tx.sql()?)
            .await?
            .is_none()
        {
            return Err(denied());
        }
        return Ok(tx);
    }
    if v["socialAuthenticationForm"].is_object() {
        let id = app.0.oauth.consume(&v["socialAuthenticationForm"]).await?;
        let mut tx = app.lock(s).await?;
        if id.owner(&mut tx).await? != Some(s.user_id) {
            return Err(Error::Code(26));
        }
        return Ok(tx);
    }
    Err(Error::Code(10))
}
pub async fn unlock(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    prove(&app, &s, &v).await?.commit().await?;
    let token =
        app.0.keys.proof.seal(
            &json!({"sessionId":s.session_id,"userUUID":s.user_id,"expiredAt":now()+900000}),
        )?;
    Ok(Json(json!({"token":token})))
}
fn check(app: &EasyAuth, s: &Session, v: &Value, key: &str) -> Result<()> {
    let t = field(v, key).map_err(|_| Error::Code(10))?;
    let value = app.0.keys.proof.open(t)?;
    if value["sessionId"] != s.session_id.to_string()
        || value["userUUID"] != s.user_id.to_string()
        || value["expiredAt"].as_i64().is_none_or(|t| t <= now())
    {
        return Err(Error::Code(26));
    }
    Ok(())
}
pub async fn list(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
) -> Result<Json<Value>> {
    if let Some(db) = app.cql() {
        let a = db.get(s.user_id).await?;
        return Ok(Json(
            json!({"loginAndPassword":a.login.is_some(),"socialNetworks":a.social.keys().collect::<Vec<_>>()}),
        ));
    }
    let (has,names):(bool,Vec<String>)=sqlx::query_as("SELECT EXISTS(SELECT 1 FROM login_password WHERE user_id=$1),ARRAY(SELECT social_name::text FROM social WHERE user_id=$1 ORDER BY id)").bind(s.user_id).fetch_one(app.pool()).await?;
    Ok(Json(json!({"loginAndPassword":has,"socialNetworks":names})))
}
pub async fn add(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Json(v): Json<Value>,
) -> Result<()> {
    check(&app, &s, &v, "temporaryToken")?;
    let c = &v["loginPasswordForm"];
    let login = field(c, "login").map_err(|_| Error::Code(12))?;
    let hash = app.hash(field(c, "password")?).await?;
    let mut tx = app.lock(&s).await?;
    insert(&mut tx, s.user_id, login, hash)
        .await
        .map_err(|e| match e {
            Error::Code(11) => Error::Code(13),
            other => other,
        })?;
    tx.commit().await?;
    Ok(())
}
pub async fn drop_login(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Json(v): Json<Value>,
) -> Result<()> {
    check(&app, &s, &v, "token")?;
    let mut tx = app.lock(&s).await?;
    if let Some(a) = tx.account() {
        if a.social.is_empty() {
            return Err(Error::Code(8));
        }
        if a.login.take().is_none() {
            return Err(Error::Code(14));
        }
        a.password = None;
        return tx.commit().await;
    }
    if sqlx::query("SELECT 1 FROM social WHERE user_id=$1")
        .bind(s.user_id)
        .fetch_optional(tx.sql()?)
        .await?
        .is_none()
    {
        return Err(Error::Code(8));
    }
    if sqlx::query("DELETE FROM login_password WHERE user_id=$1")
        .bind(s.user_id)
        .execute(tx.sql()?)
        .await?
        .rows_affected()
        == 0
    {
        return Err(Error::Code(14));
    }
    tx.commit().await?;
    Ok(())
}
pub async fn change_login(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Json(v): Json<Value>,
) -> Result<()> {
    check(&app, &s, &v, "temporaryToken")?;
    let login = field(&v, "newLogin")?;
    let mut tx = app.lock(&s).await?;
    if let Some(a) = tx.account() {
        if a.login.is_none() {
            return Err(Error::Code(14));
        }
        if a.login.as_deref() == Some(login) {
            return Err(Error::Code(11));
        }
        a.login = Some(login.into());
        return tx.commit().await;
    }
    if sqlx::query("SELECT 1 FROM login_password WHERE login=$1")
        .bind(login)
        .fetch_optional(tx.sql()?)
        .await?
        .is_some()
    {
        return Err(Error::Code(11));
    }
    if sqlx::query("UPDATE login_password SET login=$1 WHERE user_id=$2")
        .bind(login)
        .bind(s.user_id)
        .execute(tx.sql()?)
        .await?
        .rows_affected()
        == 0
    {
        return Err(Error::Code(14));
    }
    tx.commit().await?;
    Ok(())
}
pub async fn change_password(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Json(v): Json<Value>,
) -> Result<()> {
    check(&app, &s, &v, "temporaryToken")?;
    let hash = app.hash(field(&v, "newPassword")?).await?;
    let mut tx = app.lock(&s).await?;
    if let Some(a) = tx.account() {
        if a.login.is_none() {
            return Err(Error::Code(14));
        }
        a.password = Some(hash);
    } else if sqlx::query("UPDATE login_password SET password=$1 WHERE user_id=$2")
        .bind(hash)
        .bind(s.user_id)
        .execute(tx.sql()?)
        .await?
        .rows_affected()
        == 0
    {
        return Err(Error::Code(14));
    }
    revoke(&app, &mut tx, s.user_id).await?;
    tx.commit().await?;
    Ok(())
}
pub async fn link(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Json(v): Json<Value>,
) -> Result<()> {
    check(&app, &s, &v, "temporaryToken")?;
    let social = app.0.oauth.consume(&v["socialAuthenticationForm"]).await?;
    let mut tx = app.lock(&s).await?;
    social.insert(&mut tx, s.user_id).await?;
    tx.commit().await?;
    Ok(())
}
pub async fn unlink(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Json(v): Json<Value>,
) -> Result<()> {
    check(&app, &s, &v, "temporaryToken")?;
    let mut tx = app.lock(&s).await?;
    let name = field(&v, "socialName")?;
    if let Some(a) = tx.account() {
        if a.login.is_none() && !a.social.keys().any(|k| k != name) {
            return Err(Error::Code(8));
        }
        if a.social.remove(name).is_none() {
            return Err(Error::Code(21));
        }
        return tx.commit().await;
    }
    let other:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM login_password WHERE user_id=$1) OR EXISTS(SELECT 1 FROM social WHERE user_id=$1 AND social_name<>$2)")
        .bind(s.user_id).bind(name).fetch_one(tx.sql()?).await?;
    if !other {
        return Err(Error::Code(8));
    }
    if sqlx::query("DELETE FROM social WHERE user_id=$1 AND social_name=$2")
        .bind(s.user_id)
        .bind(name)
        .execute(tx.sql()?)
        .await?
        .rows_affected()
        == 0
    {
        return Err(Error::Code(21));
    }
    tx.commit().await?;
    Ok(())
}
