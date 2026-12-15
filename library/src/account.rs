use super::*;
use chrono::NaiveDate;
use oauth::Identity;

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    first_name: Option<String>,
    last_name: Option<String>,
    sur_name: Option<String>,
    nick_name: Option<String>,
    birthday: Option<NaiveDate>,
    sex: Option<char>,
    language: Option<String>,
    email: Option<String>,
}
impl Profile {
    fn apply(&self, a: &mut scylla::Account) {
        a.first_name.clone_from(&self.first_name);
        a.last_name.clone_from(&self.last_name);
        a.sur_name.clone_from(&self.sur_name);
        a.nick_name.clone_from(&self.nick_name);
        a.birthday = self.birthday;
        a.sex = self.sex;
        a.language.clone_from(&self.language);
    }
}
fn parse(v: &Value) -> Result<Profile> {
    let p: Profile = serde_json::from_value(v.clone()).map_err(|_| bad())?;
    if p.nick_name.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err(Error::Code(3));
    }
    Ok(p)
}
fn registration_profile(v: &Value) -> Result<Profile> {
    if v.is_null() {
        return Err(Error::Code(18));
    }
    parse(v).map_err(|e| match e {
        Error::Code(3) => Error::Code(33),
        other => other,
    })
}
pub async fn register(State(app): State<EasyAuth>, Json(v): Json<Value>) -> Result<Response> {
    let c = &v["loginPasswordForm"];
    let login = field(c, "login").map_err(|_| Error::Code(12))?;
    let pw = field(c, "password").map_err(|_| Error::Code(32))?;

    if let Some(db) = app.cql() {
        if db.find("login", login).await?.is_some() {
            return Err(Error::Code(11));
        }
    } else if sqlx::query("SELECT 1 FROM login_password WHERE login=$1")
        .bind(login)
        .fetch_optional(app.pool())
        .await?
        .is_some()
    {
        return Err(Error::Code(11));
    }
    let p = registration_profile(&v["userDetailsForm"])?;
    let hash = app.hash(pw).await?;
    register_with(&app, p, MethodOfEntry::Password(login, hash)).await
}
pub async fn register_social(
    State(app): State<EasyAuth>,
    Json(v): Json<Value>,
) -> Result<Response> {
    let p = registration_profile(&v["userDetailsForm"])?;
    let social = app.0.oauth.consume(&v["socialAuthenticationForm"]).await?;
    register_with(&app, p, MethodOfEntry::Provider(social)).await
}
pub async fn temporary(State(app): State<EasyAuth>, Json(v): Json<Value>) -> Result<Json<Value>> {
    let id = app.0.oauth.consume(&v).await?;
    if id.exists(&app).await? {
        return Err(Error::Code(22));
    }
    let token=app.0.keys.proof.seal(&json!({"name":id.name,"socialMethod":"oauth","socialId":id.subject,"expiredAt":now()+900000}))?;
    Ok(Json(json!({"token":token,"userInfo":{}})))
}
pub async fn register_temporary(
    State(app): State<EasyAuth>,
    Json(v): Json<Value>,
) -> Result<Response> {
    let p = registration_profile(&v["userDetailsForm"])?;
    let proof = app.0.keys.proof.open(field(&v, "temporaryToken")?)?;
    let name = field(&proof, "name")?;
    if proof["expiredAt"].as_i64().is_none_or(|t| t <= now())
        || proof["socialMethod"] != "oauth"
        || !app.0.oauth.enabled(name)
    {
        return Err(Error::Code(24));
    }
    register_with(
        &app,
        p,
        MethodOfEntry::Provider(Identity {
            name: name.into(),
            subject: field(&proof, "socialId")?.into(),
        }),
    )
    .await
}
enum MethodOfEntry<'a> {
    Password(&'a str, String),
    Provider(Identity),
}
async fn register_with(app: &EasyAuth, p: Profile, method: MethodOfEntry<'_>) -> Result<Response> {
    let uid = Uuid::new_v4();
    let mut tx = app.new_account(uid).await?;
    if let Some(a) = tx.account() {
        p.apply(a)
    } else {
        sqlx::query("INSERT INTO app_user(id,birthday,first_name,last_name,nick_name,sex,sur_name,language,technical_account) VALUES($1,$2,$3,$4,$5,$6,$7,$8,false)")
        .bind(uid).bind(p.birthday).bind(p.first_name).bind(p.last_name).bind(p.nick_name).bind(p.sex.map(|c|c.to_string())).bind(p.sur_name).bind(p.language)
        .execute(tx.sql()?).await?;
    }
    match method {
        MethodOfEntry::Password(login, hash) => {
            credentials::insert(&mut tx, uid, login, hash).await?
        }
        MethodOfEntry::Provider(id) => id.insert(&mut tx, uid).await?,
    }
    if let Some(email) = p.email.filter(|v| !v.is_empty()) {
        mail::set_email(app, &mut tx, uid, &email).await?
    }
    session::issue(app, tx, uid, true).await
}
pub async fn id(Extension(s): Extension<Session>) -> String {
    s.user_id.to_string()
}
impl EasyAuth {
    /// A public lookup omits the private address and birth date.
    pub async fn public_profile(&self, uid: Uuid) -> Result<Value> {
        self.profile(uid, false).await
    }
    pub async fn public_profiles(&self, ids: &[Uuid]) -> Result<Vec<Value>> {
        if let Some(db) = self.cql() {
            use futures_util::{StreamExt, TryStreamExt, stream};
            let unique = ids
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>();
            return stream::iter(unique)
                .map(|id| async move {
                    match db.get(id).await {
                        Ok(a) => Ok(Some(a.profile(id, false))),
                        Err(Error::Code(27)) => Ok(None),
                        Err(e) => Err(e),
                    }
                })
                .buffered(16)
                .try_filter_map(|item| async move { Ok(item) })
                .try_collect()
                .await;
        }
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('firstName',first_name,'lastName',last_name,'surName',sur_name,'nickName',nick_name,'sex',sex,'language',language,'userId',id,'onlineLastDate',NULL,'email',NULL,'emailValidated',false,'birthday',NULL,'creatingDate',NULL) FROM app_user WHERE id=ANY($1)").bind(ids).fetch_all(self.pool()).await?)
    }
    async fn profile(&self, uid: Uuid, private: bool) -> Result<Value> {
        if let Some(db) = self.cql() {
            return Ok(db.get(uid).await?.profile(uid, private));
        }
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('firstName',u.first_name,'lastName',u.last_name,'surName',u.sur_name,'nickName',u.nick_name,'sex',u.sex,'language',u.language,'userId',u.id,'onlineLastDate',NULL,'email',CASE WHEN $2 THEN e.email END,'emailValidated',($2 AND coalesce(e.validated_email,false)),'birthday',CASE WHEN $2 THEN u.birthday END,'creatingDate',NULL) FROM app_user u LEFT JOIN app_email e ON u.id=e.user_id WHERE u.id=$1")
        .bind(uid).bind(private).fetch_one(self.pool()).await?)
    }
    pub async fn avatar_bytes(&self, uid: Uuid) -> Result<Option<Vec<u8>>> {
        if let Some(db) = self.cql() {
            return db.avatar(uid).await;
        }
        Ok(
            sqlx::query_scalar("SELECT avatar FROM avatar WHERE user_id=$1")
                .bind(uid)
                .fetch_optional(self.pool())
                .await?,
        )
    }
    pub fn decrypt_profile(&self, encrypted: &str) -> Result<Value> {
        self.0.keys.profile.open(encrypted)
    }
}
pub async fn details(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
) -> Result<Response> {
    let mut res = Json(app.profile(s.user_id, true).await?).into_response();
    res.headers_mut()
        .insert("x-easyauth-csrf", app.0.keys.csrf(&s)?);
    Ok(res)
}
pub async fn encrypted(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
) -> Result<String> {
    use chrono::Datelike;
    let mut v = app.profile(s.user_id, true).await?;
    v["creatingDate"] =
        json!(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    if let Some(day) = v["birthday"]
        .as_str()
        .and_then(|d| d.parse::<NaiveDate>().ok())
    {
        v["birthday"] = json!([day.year(), day.month(), day.day()]);
    }
    app.0.keys.profile.seal(&v)
}
pub async fn save(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Json(v): Json<Value>,
) -> Result<()> {
    let p = parse(&v)?;
    if app.cql().is_some() {
        let mut tx = app.lock(&s).await?;
        p.apply(tx.account().ok_or(Error::Storage)?);
        return tx.commit().await;
    }
    sqlx::query("UPDATE app_user SET birthday=$2,first_name=$3,last_name=$4,nick_name=$5,sex=$6,sur_name=$7,language=$8 WHERE id=$1")
        .bind(s.user_id).bind(p.birthday).bind(p.first_name).bind(p.last_name).bind(p.nick_name).bind(p.sex.map(|c|c.to_string())).bind(p.sur_name).bind(p.language)
        .execute(app.pool()).await?;
    Ok(())
}
pub async fn language(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    language: String,
) -> Result<()> {
    if app.cql().is_some() {
        let mut tx = app.lock(&s).await?;
        tx.account().ok_or(Error::Storage)?.language = Some(language);
        return tx.commit().await;
    }
    sqlx::query("UPDATE app_user SET language=$2 WHERE id=$1")
        .bind(s.user_id)
        .bind(language)
        .execute(app.pool())
        .await?;
    Ok(())
}
pub async fn avatar(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
) -> Result<Json<Option<String>>> {
    Ok(Json(
        app.avatar_bytes(s.user_id)
            .await?
            .map(|b| STANDARD.encode(b)),
    ))
}
pub async fn upload(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Json(v): Json<Value>,
) -> Result<()> {
    let image = field(&v, "base64Image")?;
    let data = STANDARD
        .decode(image.split_once(',').map_or(image, |(_, b)| b))
        .map_err(|_| bad())?;
    if data.len() > 1_048_576 {
        return Err(bad());
    }
    if app.cql().is_some() {
        let mut tx = app.lock(&s).await?;
        if let Tx::Scylla(e) = &mut tx {
            e.avatar = Some(Some(data))
        };
        return tx.commit().await;
    }
    sqlx::query("INSERT INTO avatar(id,user_id,avatar) VALUES(nextval('avatar_seq'),$1,$2) ON CONFLICT(user_id) DO UPDATE SET avatar=excluded.avatar")
      .bind(s.user_id).bind(data).execute(app.pool()).await?;
    Ok(())
}
pub async fn remove_avatar(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
) -> Result<()> {
    if app.cql().is_some() {
        let mut tx = app.lock(&s).await?;
        if let Tx::Scylla(e) = &mut tx {
            e.avatar = Some(None)
        };
        return tx.commit().await;
    }
    sqlx::query("DELETE FROM avatar WHERE user_id=$1")
        .bind(s.user_id)
        .execute(app.pool())
        .await?;
    Ok(())
}
pub async fn remove(State(app): State<EasyAuth>, Extension(s): Extension<Session>) -> Result<()> {
    let mut tx = app.lock(&s).await?;
    credentials::revoke(&app, &mut tx, s.user_id).await?;
    if let Tx::Scylla(e) = &mut tx {
        e.delete = true;
    } else {
        for table in [
            "role_to_user",
            "login_password",
            "app_email",
            "avatar",
            "banned_users",
            "online_info",
            "second_factor_entity",
            "social",
            "user_avatar_status",
        ] {
            sqlx::query(&format!("DELETE FROM {table} WHERE user_id=$1"))
                .bind(s.user_id)
                .execute(tx.sql()?)
                .await?;
        }
        sqlx::query("DELETE FROM app_user WHERE id=$1")
            .bind(s.user_id)
            .execute(tx.sql()?)
            .await?;
    }
    tx.commit().await?;
    let _ = app.0.events.send(Event::Deleted(s.user_id));
    Ok(())
}
