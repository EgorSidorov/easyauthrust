use super::*;
use subtle::ConstantTimeEq;

pub struct Credentials {
    api: Option<String>,
    basic: Option<String>,
}
impl Credentials {
    pub fn new(s: &Settings) -> std::result::Result<Option<Self>, String> {
        match s.get("INTERNAL_ENABLED").map(String::as_str) {
            None | Some("false" | "") => return Ok(None),
            Some("true") => {}
            _ => return Err("Invalid INTERNAL_ENABLED".into()),
        }
        let mode = s
            .get("INTERNAL_MODE")
            .map(String::as_str)
            .unwrap_or("api-key")
            .to_ascii_lowercase();
        let mode = match mode.as_str() {
            "key" | "apikey" => "api-key",
            mode => mode,
        };
        if !matches!(mode, "api-key" | "either" | "basic") {
            return Err("Invalid INTERNAL_MODE".into());
        }
        let api = if mode != "basic" {
            Some(digest(required(s, "INTERNAL_API_KEY")?))
        } else {
            None
        };
        let basic = if mode != "api-key" {
            Some(digest(&format!(
                "Basic {}",
                STANDARD.encode(format!(
                    "{}:{}",
                    required(s, "INTERNAL_USER")?,
                    required(s, "INTERNAL_PASSWORD")?
                ))
            )))
        } else {
            None
        };
        Ok(Some(Self { api, basic }))
    }
    fn accepts(&self, h: &HeaderMap) -> bool {
        [
            ("x-easyauth-api-key", &self.api),
            ("authorization", &self.basic),
        ]
        .iter()
        .any(|(name, expected)| {
            if let (Some(key), Some(s)) = (expected, h.get(*name).and_then(|v| v.to_str().ok())) {
                return bool::from(key.as_bytes().ct_eq(digest(s).as_bytes()));
            }
            false
        })
    }
}
async fn gate(State(app): State<EasyAuth>, req: Request, next: Next) -> Result<Response> {
    if !app
        .0
        .internal
        .as_ref()
        .is_some_and(|c| c.accepts(req.headers()))
    {
        return Err(Error::InternalAuth);
    }
    Ok(next.run(req).await)
}
pub fn routes(app: &EasyAuth) -> Router<EasyAuth> {
    Router::new()
        .route(
            "/internal/health",
            get(|| async { Json(json!({"status":"UP","service":"easy-spring-auth-internal"})) }),
        )
        .route("/internal/introspect", post(introspect))
        .route("/internal/sessions/active", post(active))
        .route("/internal/users/{uid}", get(profile))
        .route("/internal/admin/accounts", get(list))
        .route("/internal/admin/accounts/technical", post(technical))
        .route("/internal/admin/accounts/{uid}/password", post(password))
        .route(
            "/internal/admin/accounts/{uid}/ban",
            post(ban).delete(unban),
        )
        .route_layer(middleware::from_fn_with_state(app.clone(), gate))
}
async fn profile(State(app): State<EasyAuth>, Path(uid): Path<Uuid>) -> Result<Json<Value>> {
    Ok(Json(app.public_profile(uid).await?))
}
async fn active(State(app): State<EasyAuth>, Json(v): Json<Value>) -> Result<Json<bool>> {
    match (
        v["userId"].as_str().and_then(|s| s.parse().ok()),
        v["sessionId"].as_str().and_then(|s| s.parse().ok()),
    ) {
        (Some(u), Some(s)) => Ok(Json(app.active(u, s).await?)),
        _ => Ok(Json(false)),
    }
}
async fn introspect(State(app): State<EasyAuth>, Json(v): Json<Value>) -> Result<Json<Value>> {
    let token = v["token"].as_str().unwrap_or_default();
    let csrf = match v.get("requireCsrf") {
        None | Some(Value::Bool(false)) => None,
        Some(Value::Bool(true)) => Some(v["csrfToken"].as_str().unwrap_or_default()),
        _ => return Err(bad()),
    };
    let result = app
        .verify(token.strip_prefix("Bearer ").unwrap_or(token), csrf)
        .await;
    Ok(Json(match result {
        Ok(s) => {
            json!({"active":true,"userId":s.user_id,"sessionId":s.session_id,"expiresAt":s.expires_at,"roles":s.roles})
        }
        Err(_) => {
            json!({"active":false,"userId":null,"sessionId":null,"expiresAt":null,"roles":[]})
        }
    }))
}
const SUMMARY:&str="SELECT u.id,coalesce(u.technical_account,false) AS tech,lower(trim(u.nick_name)) AS nick,
jsonb_build_object('id',u.id,'firstName',u.first_name,'lastName',u.last_name,'nickName',u.nick_name,
'email',e.email,'login',p.login,'banned',b.id IS NOT NULL,'banReason',b.reason,'technicalAccount',coalesce(u.technical_account,false)) AS doc
FROM app_user u LEFT JOIN app_email e ON u.id=e.user_id LEFT JOIN login_password p ON p.user_id=u.id LEFT JOIN banned_users b ON b.user_id=u.id";
async fn finish(mut tx: Tx, id: Uuid) -> Result<Json<Value>> {
    if let Some(a) = tx.account() {
        let value = a.summary(id);
        tx.commit().await?;
        return Ok(Json(value));
    }
    let row = sqlx::query(&format!("{SUMMARY} WHERE u.id=$1"))
        .bind(id)
        .fetch_one(tx.sql()?)
        .await?;
    tx.commit().await?;
    Ok(Json(row.try_get("doc")?))
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Page {
    query: String,
    page: i32,
    size: Option<i32>,
}
async fn list(State(app): State<EasyAuth>, Query(p): Query<Page>) -> Result<Json<Value>> {
    let page = p.page.max(0);
    let size = p.size.unwrap_or(25).clamp(1, 100);
    if let Some(db) = app.cql() {
        let query = p.query.trim().to_lowercase();
        let mut rows = Vec::new();
        db.scan(|id, a| {
            let item = a.summary(id);
            if query.is_empty()
                || ["id", "firstName", "lastName", "nickName", "email", "login"]
                    .iter()
                    .any(|k| {
                        item[k]
                            .as_str()
                            .is_some_and(|s| s.to_lowercase().contains(&query))
                    })
            {
                rows.push((
                    !a.technical,
                    a.nick_name.map(|s| s.trim().to_lowercase()),
                    id,
                    item,
                ));
            }
        })
        .await?;
        rows.sort_unstable_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
        let total = rows.len();
        let offset = (page as usize).saturating_mul(size as usize);
        let items: Vec<_> = rows
            .into_iter()
            .skip(offset)
            .take(size as usize)
            .map(|row| row.3)
            .collect();
        return Ok(Json(
            json!({"accounts":items,"total":total,"page":page,"size":size}),
        ));
    }
    // Materialize only the requested page as JSON, even for an empty last page.
    let filter = "WHERE $1='' OR strpos(lower(concat_ws(chr(31),u.id::text,u.first_name,u.last_name,u.nick_name,e.email,p.login)),lower($1))>0";
    let query=format!("SELECT (SELECT count(*) FROM app_user u LEFT JOIN app_email e ON u.id=e.user_id LEFT JOIN login_password p ON p.user_id=u.id {filter}) AS total,
    (SELECT coalesce(jsonb_agg(doc),'[]'::jsonb) FROM ({SUMMARY} {filter} ORDER BY tech DESC,nick ASC NULLS FIRST,u.id LIMIT $2 OFFSET $3) x) AS accounts");
    let (total, items): (i64, Value) = sqlx::query_as(&query)
        .bind(p.query.trim())
        .bind(i64::from(size))
        .bind(i64::from(page) * i64::from(size))
        .fetch_one(app.pool())
        .await?;
    Ok(Json(
        json!({"accounts":items,"total":total,"page":page,"size":size}),
    ))
}
async fn technical(
    State(app): State<EasyAuth>,
    Json(v): Json<Value>,
) -> Result<(StatusCode, Json<Value>)> {
    let id = Uuid::new_v4();
    let pw = app.hash(field(&v, "password")?).await?;
    let mut tx = app.new_account(id).await?;
    let language = field(&v, "language").unwrap_or("ru").trim();
    if let Some(a) = tx.account() {
        a.first_name = Some(field(&v, "displayName")?.trim().into());
        a.nick_name = Some(field(&v, "nickName")?.trim().into());
        a.language = Some(language.into());
        a.technical = true;
    } else {
        sqlx::query("INSERT INTO app_user(id,first_name,nick_name,language,technical_account) VALUES($1,$2,$3,$4,true)")
        .bind(id).bind(field(&v,"displayName")?.trim()).bind(field(&v,"nickName")?.trim()).bind(language).execute(tx.sql()?).await?;
    }
    credentials::insert(&mut tx, id, field(&v, "login")?.trim(), pw).await?;
    if let Ok(value) = field(&v, "email") {
        let email = mail::address(value)?;
        if let Some(db) = app.cql() {
            // As in SQL, an admin-created technical account may not take even a pending address.
            let mut used = false;
            db.scan(|_, existing| used |= existing.email.as_ref() == Some(&email))
                .await?;
            if used {
                return Err(bad());
            }
            let a = tx.account().ok_or(Error::Storage)?;
            a.email = Some(email);
            a.verified = true;
        } else {
            if sqlx::query("SELECT 1 FROM app_email WHERE email=$1")
                .bind(&email)
                .fetch_optional(tx.sql()?)
                .await?
                .is_some()
            {
                return Err(bad());
            }
            sqlx::query("INSERT INTO app_email(id,user_id,email,verified_address,validated_email) VALUES(nextval('app_email_seq'),$1,$2,$2,true)").bind(id).bind(email).execute(tx.sql()?).await?;
        }
    }
    Ok((StatusCode::CREATED, finish(tx, id).await?))
}
async fn locked(app: &EasyAuth, id: Uuid) -> Result<Tx> {
    if let Some(db) = app.cql() {
        return db.edit(id).await.map_err(|e| {
            if matches!(e, Error::Code(27)) {
                Error::Status(StatusCode::NOT_FOUND)
            } else {
                e
            }
        });
    }
    let mut tx = Tx::Pg(app.pool().begin().await?);
    sqlx::query("SELECT 1 FROM app_user WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_optional(tx.sql()?)
        .await?
        .ok_or(Error::Status(StatusCode::NOT_FOUND))?;
    Ok(tx)
}
async fn password(
    State(app): State<EasyAuth>,
    Path(uid): Path<Uuid>,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let hash = app.hash(field(&v, "password")?).await?;
    let mut tx = locked(&app, uid).await?;
    if let Some(a) = tx.account() {
        if a.login.is_none() {
            return Err(bad());
        }
        a.password = Some(hash);
    } else if sqlx::query("UPDATE login_password SET password=$1 WHERE user_id=$2")
        .bind(hash)
        .bind(uid)
        .execute(tx.sql()?)
        .await?
        .rows_affected()
        == 0
    {
        return Err(bad());
    }
    credentials::revoke(&app, &mut tx, uid).await?;
    finish(tx, uid).await
}
async fn ban(
    State(app): State<EasyAuth>,
    Path(uid): Path<Uuid>,
    body: axum::body::Bytes,
) -> Result<Json<Value>> {
    let v: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).map_err(|_| bad())?
    };
    let reason = field(&v, "reason")
        .unwrap_or("Заблокировано администратором")
        .trim();
    let mut tx = locked(&app, uid).await?;
    if let Some(a) = tx.account() {
        a.ban = Some(reason.into())
    } else {
        sqlx::query("INSERT INTO banned_users(id,user_id,reason) VALUES(nextval('banned_users_seq'),$1,$2) ON CONFLICT(user_id) DO UPDATE SET reason=excluded.reason").bind(uid).bind(reason).execute(tx.sql()?).await?;
    }
    credentials::revoke(&app, &mut tx, uid).await?;
    finish(tx, uid).await
}
async fn unban(State(app): State<EasyAuth>, Path(uid): Path<Uuid>) -> Result<Json<Value>> {
    let mut tx = locked(&app, uid).await?;
    if let Some(a) = tx.account() {
        a.ban = None
    } else {
        sqlx::query("DELETE FROM banned_users WHERE user_id=$1")
            .bind(uid)
            .execute(tx.sql()?)
            .await?;
    }
    finish(tx, uid).await
}
