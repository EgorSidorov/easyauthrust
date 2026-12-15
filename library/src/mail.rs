use super::*;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor, message::Mailbox,
    transport::smtp::authentication::Credentials,
};

pub struct Mailer {
    sender: Mailbox,
    transport: AsyncSmtpTransport<Tokio1Executor>,
    templates: Settings,
    slots: Semaphore,
}
impl Mailer {
    pub fn new(s: &Settings, demo: bool) -> std::result::Result<Self, String> {
        let (sender, builder) = if demo {
            (
                "auth@example.test",
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("127.0.0.1").port(1025),
            )
        } else {
            (
                required(s, "SMTP_FROM")?,
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(required(s, "SMTP_HOST")?)
                    .map_err(|_| "Invalid SMTP_HOST")?
                    .credentials(Credentials::new(
                        required(s, "SMTP_USER")?.into(),
                        required(s, "SMTP_PASSWORD")?.into(),
                    ))
                    .port(limit(s, "SMTP_PORT", 587, 65535)? as u16),
            )
        };
        let templates = s
            .iter()
            .filter(|(k, _)| k.starts_with("MAIL_VERIFY_") || k.starts_with("MAIL_RESET_"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Ok(Self {
            sender: sender.parse().map_err(|_| "Invalid SMTP_FROM")?,
            transport: builder.timeout(Some(Duration::from_secs(8))).build(),
            templates,
            slots: Semaphore::new(2),
        })
    }
    async fn send(
        &self,
        tx: &mut Tx,
        user: Uuid,
        email: &str,
        token: &str,
        reset: bool,
    ) -> Result<()> {
        let lang: String = if let Some(a) = tx.account() {
            a.language.clone().unwrap_or_default()
        } else {
            sqlx::query_scalar("SELECT coalesce(language,'') FROM app_user WHERE id=$1")
                .bind(user)
                .fetch_one(tx.sql()?)
                .await?
        };
        let (prefix, subject, text, mark) = if reset {
            (
                "MAIL_RESET",
                "Password recovery",
                "Your password recovery code is {restoreToken}",
                "{restoreToken}",
            )
        } else {
            (
                "MAIL_VERIFY",
                "Verify your email",
                "Your email verification code is {validateToken}",
                "{validateToken}",
            )
        };
        let template = |key: &str, default: &str| {
            self.templates
                .get(&format!("{prefix}_{key}_{}", lang.to_ascii_uppercase()))
                .or_else(|| self.templates.get(&format!("{prefix}_{key}")))
                .cloned()
                .unwrap_or_else(|| default.into())
        };
        let body = template("TEXT", text);
        if !body.contains(mark) {
            return Err(Error::Mail);
        }
        let msg = Message::builder()
            .from(self.sender.clone())
            .to(email.parse().map_err(|_| bad())?)
            .subject(template("SUBJECT", subject))
            .body(body.replace(mark, token))
            .map_err(|_| bad())?;
        let _slot = self.slots.try_acquire().map_err(|_| Error::Busy)?;
        tokio::time::timeout(Duration::from_secs(12), self.transport.send(msg))
            .await
            .map_err(|_| Error::Mail)?
            .map_err(|_| Error::Mail)?;
        Ok(())
    }
}
pub fn address(raw: &str) -> Result<String> {
    let s = raw.trim().to_lowercase();
    if s.len() > 255
        || s.contains([',', ';', '<', '>'])
        || s.chars().any(char::is_whitespace)
        || !s.split_once('@').is_some_and(|(_, d)| d.contains('.'))
        || s.parse::<lettre::Address>().is_err()
    {
        return Err(bad());
    }
    Ok(s)
}
pub async fn set_email(app: &EasyAuth, tx: &mut Tx, user: Uuid, raw: &str) -> Result<()> {
    let email = address(raw)?;
    let token = random(32);
    if let Some(a) = tx.account() {
        a.email = Some(email.clone());
        a.verified = false;
        a.code = Some(digest(&token));
        a.code_until = Some(now() + 1800000);
    } else {
        sqlx::query("INSERT INTO app_email(id,user_id,email,token,token_expiry,validated_email)
      VALUES(nextval('app_email_seq'),$1,$2,$3,$4,false) ON CONFLICT(user_id) DO UPDATE SET
      email=excluded.email,token=excluded.token,token_expiry=excluded.token_expiry,validated_email=false,verified_address=NULL")
      .bind(user).bind(&email).bind(digest(&token)).bind(now()+1800000).execute(tx.sql()?).await?;
    }
    app.0.mail.send(tx, user, &email, &token, false).await
}
pub async fn send_code(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
) -> Result<()> {
    let mut tx = app.lock(&s).await?;
    let (email, used): (String, bool) = if let Some(db) = app.cql() {
        let email = tx
            .account()
            .and_then(|a| a.email.clone())
            .ok_or(Error::Code(9))?;
        let used = db.find("email", &email).await?.is_some();
        (email, used)
    } else {
        sqlx::query_as("SELECT email,EXISTS(SELECT 1 FROM app_email v WHERE v.verified_address=e.email) FROM app_email e WHERE e.user_id=$1 AND e.email IS NOT NULL")
        .bind(s.user_id).fetch_optional(tx.sql()?).await?.ok_or(Error::Code(9))?
    };
    if !used {
        set_email(&app, &mut tx, s.user_id, &email).await?
    }
    tx.commit().await?;
    Ok(())
}
pub async fn verify(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Path(t): Path<String>,
) -> Result<()> {
    if app.cql().is_some() {
        let mut tx = app.lock(&s).await?;
        let a = tx.account().ok_or(Error::Storage)?;
        if a.verified
            || a.code.as_deref() != Some(&digest(&t))
            || a.code_until.is_none_or(|t| t <= now())
        {
            return Err(bad());
        }
        a.verified = true;
        a.code = None;
        a.code_until = None;
        return tx.commit().await;
    }
    if sqlx::query("UPDATE app_email SET token=NULL,token_expiry=NULL,validated_email=true,verified_address=email WHERE user_id=$1 AND token=$2 AND token_expiry>$3 AND NOT validated_email")
        .bind(s.user_id).bind(digest(&t)).bind(now()).execute(app.pool()).await?.rows_affected()!=1{return Err(Error::Status(StatusCode::BAD_REQUEST))}
    Ok(())
}
pub async fn change(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    Json(v): Json<Value>,
) -> Result<()> {
    let mut tx = credentials::prove(&app, &s, &v["changeCredentialsAccessForm"]).await?;
    if let Some(a) = tx.account() {
        a.recovery = None;
        a.recovery_until = None;
    } else {
        sqlx::query("DELETE FROM restore_login_password WHERE user_id=$1")
            .bind(s.user_id)
            .execute(tx.sql()?)
            .await?;
    }
    set_email(&app, &mut tx, s.user_id, field(&v, "email")?).await?;
    tx.commit().await?;
    Ok(())
}
pub async fn recover(State(app): State<EasyAuth>, Json(v): Json<Value>) -> Result<()> {
    let Ok(email) = address(v["email"].as_str().unwrap_or_default()) else {
        return Ok(());
    };
    if let Some(db) = app.cql() {
        if let Some((id, _)) = db.find("email", &email).await? {
            let mut tx = db.edit(id).await?;
            let a = tx.account().ok_or(Error::Storage)?;
            if a.verified && a.email.as_ref() == Some(&email) {
                let token = random(50);
                a.recovery = Some(digest(&token));
                a.recovery_until = Some(now() + 3600000);
                app.0.mail.send(&mut tx, id, &email, &token, true).await?;
                tx.commit().await?;
            }
        }
        return Ok(());
    }
    let mut tx = Tx::Pg(app.pool().begin().await?);
    let user:Option<Uuid>=sqlx::query_scalar("SELECT u.id FROM app_user u JOIN app_email e ON u.id=e.user_id WHERE e.verified_address=$1 AND e.validated_email FOR UPDATE OF u").bind(&email).fetch_optional(tx.sql()?).await?;
    if let Some(id) = user {
        let token = random(50);
        let result=sqlx::query("INSERT INTO restore_login_password(id,user_id,token,expired_token_date) SELECT nextval('restore_login_password_seq'),$1,$2,(now() AT TIME ZONE 'UTC')+interval '60 minutes' WHERE EXISTS(SELECT 1 FROM app_email WHERE user_id=$1 AND verified_address=$3 AND validated_email) ON CONFLICT(user_id) DO UPDATE SET token=excluded.token,expired_token_date=excluded.expired_token_date")
        .bind(id).bind(digest(&token)).bind(&email).execute(tx.sql()?).await?;
        if result.rows_affected() == 1 {
            app.0.mail.send(&mut tx, id, &email, &token, true).await?
        }
    }
    tx.commit().await?;
    Ok(())
}
async fn find(app: &EasyAuth, t: &str) -> Result<Option<Uuid>> {
    if let Some(db) = app.cql() {
        return Ok(db.find("recovery", &digest(t)).await?.map(|(id, _)| id));
    }
    Ok(sqlx::query_scalar("SELECT user_id FROM restore_login_password WHERE token=$1 AND expired_token_date>now() AT TIME ZONE 'UTC'").bind(digest(t)).fetch_optional(app.pool()).await?)
}
pub async fn check_code(State(app): State<EasyAuth>, Json(v): Json<Value>) -> Result<Json<bool>> {
    Ok(Json(
        find(&app, field(&v, "token").map_err(|_| Error::Code(27))?)
            .await?
            .is_some(),
    ))
}
pub async fn reset(State(app): State<EasyAuth>, Json(v): Json<Value>) -> Result<()> {
    let token = field(&v, "token").map_err(|_| Error::Code(27))?;
    let uid = find(&app, token).await?.ok_or(Error::Code(27))?;
    let login = field(&v, "login").map_err(|_| Error::Code(12))?;
    let hash = app
        .hash(field(&v, "password").map_err(|_| Error::Code(32))?)
        .await?;
    let mut tx = app.existing(uid).await?;
    session::lock_user(&mut tx, uid).await?;
    if let Some(a) = tx.account() {
        if a.recovery.as_deref() != Some(&digest(token))
            || a.recovery_until.is_none_or(|t| t <= now())
        {
            return Err(Error::Code(27));
        }
        a.login = Some(login.into());
        a.password = Some(hash);
        credentials::revoke(&app, &mut tx, uid).await?;
        return tx.commit().await.map_err(|e| {
            if matches!(e, Error::Code(11)) {
                Error::Code(13)
            } else {
                e
            }
        });
    }
    if sqlx::query("DELETE FROM restore_login_password WHERE token=$1 AND user_id=$2 AND expired_token_date>now() AT TIME ZONE 'UTC'")
        .bind(digest(token)).bind(uid).execute(tx.sql()?).await?.rows_affected()!=1{return Err(Error::Code(27))}
    sqlx::query("INSERT INTO login_password(id,login,password,user_id) VALUES(nextval('login_password_seq'),$1,$2,$3) ON CONFLICT(user_id) DO UPDATE SET login=excluded.login,password=excluded.password")
       .bind(login).bind(hash).bind(uid).execute(tx.sql()?).await.map_err(|e|if e.as_database_error().is_some_and(|e|e.is_unique_violation()){Error::Code(13)}else{e.into()})?;
    credentials::revoke(&app, &mut tx, uid).await?;
    tx.commit().await?;
    Ok(())
}
