//! CQL account aggregate shared with the Java adapter. Each mutation has one
//! linearization point (the account revision). A lookup alone never authorizes.
use super::*;
use ::scylla::{
    client::{
        caching_session::CachingSession, execution_profile::ExecutionProfile,
        session_builder::SessionBuilder,
    },
    policies::load_balancing::DefaultPolicy,
    serialize::row::SerializeRow,
    statement::{Consistency, SerialConsistency},
    value::{CqlValue, Row as CqlRow},
};
use futures_util::TryStreamExt;
use std::collections::BTreeMap;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub refresh: String,
    pub expires: i64,
}

#[derive(Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Account {
    pub nick_name: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub sur_name: Option<String>,
    pub sex: Option<char>,
    pub birthday: Option<chrono::NaiveDate>,
    pub language: Option<String>,
    pub technical: bool,
    pub ban: Option<String>,
    pub login: Option<String>,
    pub password: Option<String>,
    pub email: Option<String>,
    pub verified: bool,
    pub code: Option<String>,
    pub code_until: Option<i64>,
    pub recovery: Option<String>,
    pub recovery_until: Option<i64>,
    pub social: BTreeMap<String, String>,
    pub roles: BTreeMap<String, Vec<String>>,
    pub sessions: BTreeMap<Uuid, Token>,
}
fn key(kind: &str, value: &str) -> String {
    format!("{kind}:{}", digest(value))
}
type Claims = BTreeMap<String, i64>;
impl Account {
    fn claims(&self) -> Claims {
        let mut m = Claims::new();
        if let Some(v) = &self.login {
            m.insert(key("login", v), 0);
        }
        if let Some(v) = &self.nick_name {
            m.insert(key("nick", v), 0);
        }
        if self.verified
            && let Some(v) = &self.email
        {
            m.insert(key("email", v), 0);
        }
        if let (Some(v), Some(until)) = (&self.recovery, self.recovery_until) {
            m.insert(key("recovery", v), until);
        }
        for (provider, id) in &self.social {
            m.insert(key(&format!("social:{provider}"), id), 0);
        }
        for (id, t) in &self.sessions {
            m.insert(key("session", &id.to_string()), t.expires);
            m.insert(key("refresh", &t.refresh), t.expires);
        }
        m
    }
    pub fn active(&self, id: Uuid) -> bool {
        self.ban.is_none() && self.sessions.get(&id).is_some_and(|t| t.expires > now())
    }
    pub fn profile(&self, id: Uuid, private: bool) -> Value {
        json!({"userId":id,"firstName":self.first_name,"lastName":self.last_name,"surName":self.sur_name,
        "nickName":self.nick_name,"sex":self.sex,"language":self.language,"onlineLastDate":null,"creatingDate":null,
        "email":if private{self.email.as_deref()}else{None},"emailValidated":private && self.verified,
        "birthday":if private{self.birthday}else{None}})
    }
    pub fn summary(&self, id: Uuid) -> Value {
        json!({"id":id,"firstName":self.first_name,"lastName":self.last_name,"nickName":self.nick_name,
        "email":self.email,"login":self.login,"banned":self.ban.is_some(),"banReason":self.ban,"technicalAccount":self.technical})
    }
}
pub struct Store(CachingSession);
fn failed<T>(_: T) -> Error {
    Error::Storage
}
impl Store {
    pub async fn open(s: &Settings) -> std::result::Result<Arc<Self>, String> {
        let ks = required(s, "SCYLLA_KEYSPACE")?;
        if ks.len() > 48
            || !ks.starts_with(|c: char| c.is_ascii_lowercase())
            || !ks
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        {
            return Err("Invalid SCYLLA_KEYSPACE".into());
        }
        let nodes = required(s, "SCYLLA_NODES")?
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>();
        for node in &nodes {
            let Some((host, port)) = node.rsplit_once(':') else {
                return Err("Use host:port in SCYLLA_NODES".into());
            };
            if host.is_empty() || port.parse::<u16>().unwrap_or(0) == 0 {
                return Err("Invalid SCYLLA_NODES".into());
            }
        }
        let policy = DefaultPolicy::builder()
            .prefer_datacenter(required(s, "SCYLLA_DC")?.into())
            .build();
        let profile = ExecutionProfile::builder()
            .consistency(Consistency::Quorum)
            .serial_consistency(Some(SerialConsistency::Serial))
            .load_balancing_policy(policy)
            .request_timeout(Some(Duration::from_secs(5)))
            .build();
        let mut builder = SessionBuilder::new()
            .known_nodes(nodes)
            .keyspaces_to_fetch([ks])
            .use_keyspace(ks, false)
            .default_execution_profile_handle(profile.into_handle());
        let anon = s.get("SCYLLA_ALLOW_ANONYMOUS").is_some_and(|v| v == "true");
        if !anon
            || ["SCYLLA_USERNAME", "SCYLLA_PASSWORD"]
                .iter()
                .any(|k| s.get(*k).is_some_and(|v| !v.is_empty()))
        {
            builder = builder.user(
                required(s, "SCYLLA_USERNAME")?,
                required(s, "SCYLLA_PASSWORD")?,
            );
        }
        if let Some(path) = s.get("SCYLLA_CA_CERT").filter(|p| !p.is_empty()) {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            let mut roots = rustls::RootCertStore::empty();
            for cert in
                CertificateDer::pem_file_iter(path).map_err(|_| "Cannot open SCYLLA_CA_CERT")?
            {
                roots
                    .add(cert.map_err(|_| "Invalid PEM in SCYLLA_CA_CERT")?)
                    .map_err(|_| "Invalid CA in SCYLLA_CA_CERT")?;
            }
            if roots.is_empty() {
                return Err("Empty SCYLLA_CA_CERT".into());
            }
            let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| "TLS setup failed")?
            .with_root_certificates(roots)
            .with_no_client_auth();
            builder = builder.tls_context(Some(Arc::new(tls)));
        }
        let session = builder.build().await.map_err(
            |_| "Cannot connect to ScyllaDB. Check nodes, keyspace, datacenter and authentication",
        )?;
        let db = Arc::new(Self(CachingSession::from(session, 32)));
        db.read(Uuid::new_v4())
            .await
            .map_err(|_| "Check server/db/scylla.cql and SELECT permissions")?;
        db.release("probe", Uuid::new_v4())
            .await
            .map_err(|_| "ScyllaDB needs a keyspace with LWT and MODIFY permissions")?;
        Ok(db)
    }
    async fn applied(&self, q: &'static str, params: impl SerializeRow) -> Result<bool> {
        let rows = self
            .0
            .execute_unpaged(q, params)
            .await
            .map_err(failed)?
            .into_rows_result()
            .map_err(failed)?;
        let r = rows.first_row::<CqlRow>().map_err(failed)?;
        match r.columns.first() {
            Some(Some(CqlValue::Boolean(ok))) => Ok(*ok),
            _ => Err(Error::Storage),
        }
    }
    async fn release(&self, k: &str, user: Uuid) -> Result<()> {
        self.applied(
            "DELETE FROM ea_lookup WHERE lookup_key=? IF user_id=?",
            (k, user),
        )
        .await?;
        Ok(())
    }
    async fn read(&self, id: Uuid) -> Result<Option<(Uuid, Account)>> {
        let row = self
            .0
            .execute_unpaged("SELECT rev,doc FROM ea_accounts WHERE user_id=?", (id,))
            .await
            .map_err(failed)?
            .into_rows_result()
            .map_err(failed)?
            .maybe_first_row::<(Uuid, String)>()
            .map_err(failed)?;
        row.map(|(rev, text)| Ok((rev, serde_json::from_str(&text).map_err(failed)?)))
            .transpose()
    }
    pub async fn get(&self, id: Uuid) -> Result<Account> {
        self.read(id).await?.map(|(_, a)| a).ok_or(Error::Code(27))
    }
    pub async fn find(&self, kind: &str, value: &str) -> Result<Option<(Uuid, Account)>> {
        let k = key(kind, value);
        let row = self
            .0
            .execute_unpaged("SELECT user_id FROM ea_lookup WHERE lookup_key=?", (&k,))
            .await
            .map_err(failed)?
            .into_rows_result()
            .map_err(failed)?
            .maybe_first_row::<(Uuid,)>()
            .map_err(failed)?;
        if let Some((id,)) = row
            && let Some((_, a)) = self.read(id).await?
            && a.claims().get(&k).is_some_and(|e| *e == 0 || *e > now())
        {
            return Ok(Some((id, a)));
        }
        Ok(None)
    }
    pub async fn avatar(&self, id: Uuid) -> Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .execute_unpaged("SELECT avatar FROM ea_accounts WHERE user_id=?", (id,))
            .await
            .map_err(failed)?
            .into_rows_result()
            .map_err(failed)?
            .maybe_first_row::<(Option<Vec<u8>>,)>()
            .map_err(failed)?
            .and_then(|v| v.0))
    }
    // Only local bootstrap and protected admin operations iterate over accounts.
    pub async fn scan(&self, mut visit: impl FnMut(Uuid, Account)) -> Result<()> {
        let mut rows = self
            .0
            .execute_iter("SELECT user_id,doc FROM ea_accounts", ())
            .await
            .map_err(failed)?
            .rows_stream::<(Uuid, String)>()
            .map_err(failed)?;
        while let Some((id, text)) = rows.try_next().await.map_err(failed)? {
            visit(id, serde_json::from_str(&text).map_err(failed)?);
        }
        Ok(())
    }
    pub fn create(self: &Arc<Self>, id: Uuid) -> Tx {
        Tx::Scylla(Box::new(Edit {
            db: self.clone(),
            id,
            rev: None,
            before: Account::default(),
            doc: Account::default(),
            delete: false,
            avatar: None,
        }))
    }
    pub async fn edit(self: &Arc<Self>, id: Uuid) -> Result<Tx> {
        let (rev, doc) = self.read(id).await?.ok_or(Error::Code(27))?;
        Ok(Tx::Scylla(Box::new(Edit {
            db: self.clone(),
            id,
            rev: Some(rev),
            before: doc.clone(),
            doc,
            delete: false,
            avatar: None,
        })))
    }
}
pub struct Edit {
    db: Arc<Store>,
    pub id: Uuid,
    rev: Option<Uuid>,
    before: Account,
    pub doc: Account,
    pub delete: bool,
    pub avatar: Option<Option<Vec<u8>>>,
}
impl Edit {
    async fn release(&self, keys: &[&String]) {
        for k in keys {
            if self.db.release(k, self.id).await.is_err() {
                eprintln!("ScyllaDB index cleanup failed. Check stale reservations.");
            }
        }
    }
    async fn apply(mut self) -> Result<()> {
        if self.rev.is_some() && self.doc == self.before && !self.delete && self.avatar.is_none() {
            return Ok(());
        }
        let time = now();
        self.doc.sessions.retain(|_, t| t.expires > time);
        if self.doc.recovery_until.is_some_and(|t| t <= time) {
            self.doc.recovery = None;
            self.doc.recovery_until = None;
        }
        let old = self.before.claims();
        let claims = if self.delete {
            Claims::new()
        } else {
            self.doc.claims()
        };
        let text = serde_json::to_string(&self.doc).map_err(failed)?;
        let mut acquired = Vec::new();
        for (k, until) in &claims {
            if old.contains_key(k) {
                continue;
            }
            // A zero TTL means permanent. Finite claims outlive their token by a small skew allowance.
            let ttl = if *until == 0 {
                0
            } else {
                ((*until - time) / 1000 + 120).clamp(1, i32::MAX as i64) as i32
            };
            let result=self.db.applied(
                "INSERT INTO ea_lookup (lookup_key,user_id) VALUES (?,?) IF NOT EXISTS USING TTL ?",
                (k,self.id,ttl)
            ).await;
            if !matches!(result, Ok(true)) {
                self.release(&acquired).await;
                result?;
                return Err(match k.split(':').next() {
                    Some("login") => Error::Code(11),
                    Some("nick") => Error::Code(33),
                    Some("email") => Error::Code(30),
                    Some("social") => Error::Code(22),
                    _ => Error::Busy,
                });
            }
            acquired.push(k);
        }
        // An ambiguous timeout MUST NOT free a reservation for a possibly committed account.
        let next = Uuid::new_v4();
        let ok = match self.rev {
            None => {
                self.db
                    .applied(
                        "INSERT INTO ea_accounts (user_id,rev,doc) VALUES (?,?,?) IF NOT EXISTS",
                        (self.id, next, text),
                    )
                    .await?
            }
            Some(rev) if self.delete => {
                self.db
                    .applied(
                        "DELETE FROM ea_accounts WHERE user_id=? IF rev=?",
                        (self.id, rev),
                    )
                    .await?
            }
            Some(rev) if self.avatar.is_some() => {
                self.db
                    .applied(
                        "UPDATE ea_accounts SET rev=?,doc=?,avatar=? WHERE user_id=? IF rev=?",
                        (next, text, self.avatar.as_ref().unwrap(), self.id, rev),
                    )
                    .await?
            }
            Some(rev) => {
                self.db
                    .applied(
                        "UPDATE ea_accounts SET rev=?,doc=? WHERE user_id=? IF rev=?",
                        (next, text, self.id, rev),
                    )
                    .await?
            }
        };
        if !ok {
            self.release(&acquired).await;
            return Err(Error::Status(StatusCode::CONFLICT));
        }
        self.release(
            &old.keys()
                .filter(|k| !claims.contains_key(*k))
                .collect::<Vec<_>>(),
        )
        .await;
        Ok(())
    }
}

pub(crate) enum Tx {
    Pg(Transaction<'static, Postgres>),
    Scylla(Box<Edit>),
}
impl Tx {
    pub fn sql(&mut self) -> Result<&mut sqlx::PgConnection> {
        match self {
            Self::Pg(t) => Ok(t),
            _ => Err(Error::Storage),
        }
    }
    pub fn account(&mut self) -> Option<&mut Account> {
        match self {
            Self::Scylla(e) => Some(&mut e.doc),
            _ => None,
        }
    }
    pub async fn commit(self) -> Result<()> {
        match self {
            Self::Pg(tx) => Ok(tx.commit().await?),
            // Let the reservation/CAS/cleanup sequence finish on client disconnect.
            Self::Scylla(e) => tokio::spawn(e.apply()).await.map_err(failed)?,
        }
    }
}
impl EasyAuth {
    pub(crate) fn cql(&self) -> Option<&Arc<Store>> {
        self.0.scylla.as_ref()
    }
    pub(crate) async fn existing(&self, id: Uuid) -> Result<Tx> {
        if let Some(db) = self.cql() {
            db.edit(id).await
        } else {
            Ok(Tx::Pg(self.pool().begin().await?))
        }
    }
    pub(crate) async fn new_account(&self, id: Uuid) -> Result<Tx> {
        if let Some(db) = self.cql() {
            Ok(db.create(id))
        } else {
            Ok(Tx::Pg(self.pool().begin().await?))
        }
    }
}
