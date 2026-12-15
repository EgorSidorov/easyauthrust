use super::*;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, jwk::JwkSet};
use moka::future::Cache;
use sha2::{Digest, Sha256};
use std::{future::Future, pin::Pin};
use url::Url;

/// Implement this only for trusted server-side code. Exchange the code and validate
/// provider signatures, issuer, audience and nonce before returning the provider subject.
pub trait SocialProvider: Send + Sync {
    fn authorize(&self, redirect: &str, state: &str, nonce: &str, challenge: &str) -> Url;
    fn exchange<'a>(
        &'a self,
        flow: Exchange<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>>;
}
pub struct Exchange<'a> {
    pub redirect: &'a str,
    pub state: &'a str,
    pub nonce: &'a str,
    pub verifier: &'a str,
    pub code: &'a str,
    pub device_id: Option<&'a str>,
    pub client: &'a reqwest::Client,
}
#[derive(Clone)]
struct Attempt {
    name: String,
    state: String,
    nonce: String,
    verifier: String,
}
#[derive(Clone)]
pub struct Identity {
    pub name: String,
    pub subject: String,
}
impl Identity {
    pub async fn insert(self, tx: &mut Tx, user: Uuid) -> Result<()> {
        if let Some(a) = tx.account() {
            if a.social.contains_key(&self.name) {
                return Err(Error::Code(22));
            }
            a.social.insert(self.name, self.subject);
            return Ok(());
        }
        sqlx::query("INSERT INTO social(id,user_id,social_name,social_id) VALUES(nextval('social_seq'),$1,$2,$3)").bind(user).bind(self.name).bind(self.subject).execute(tx.sql()?).await?;
        Ok(())
    }
    pub async fn exists(&self, app: &EasyAuth) -> Result<bool> {
        if let Some(db) = app.cql() {
            return Ok(db
                .find(&format!("social:{}", self.name), &self.subject)
                .await?
                .is_some());
        }
        let pool = app.pool();
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM social WHERE social_name=$1 AND social_id=$2)",
        )
        .bind(&self.name)
        .bind(&self.subject)
        .fetch_one(pool)
        .await?)
    }
    pub async fn owner(&self, tx: &mut Tx) -> Result<Option<Uuid>> {
        if let Tx::Scylla(e) = tx {
            return Ok((e.doc.social.get(&self.name) == Some(&self.subject)).then_some(e.id));
        }
        Ok(
            sqlx::query_scalar("SELECT user_id FROM social WHERE social_name=$1 AND social_id=$2")
                .bind(&self.name)
                .bind(&self.subject)
                .fetch_optional(tx.sql()?)
                .await?,
        )
    }
}
enum Provider {
    Google {
        secret: String,
    },
    Apple {
        team: String,
        kid: String,
        key: EncodingKey,
    },
    Vk,
}
struct Builtin {
    id: String,
    kind: Provider,
    jwks: Cache<String, Arc<JwkSet>>,
}
impl Builtin {
    fn new(name: &str, s: &Settings) -> std::result::Result<Self, String> {
        let (id, kind) = match name {
            "google" => (
                required(s, "GOOGLE_CLIENT_ID")?,
                Provider::Google {
                    secret: required(s, "GOOGLE_CLIENT_SECRET")?.into(),
                },
            ),
            "apple" => {
                let pem = std::fs::read(required(s, "APPLE_KEY_FILE")?)
                    .map_err(|_| "Cannot read APPLE_KEY_FILE")?;
                let key = EncodingKey::from_ec_pem(&pem).map_err(|_| "Expected Apple .p8")?;
                (
                    required(s, "APPLE_CLIENT_ID")?,
                    Provider::Apple {
                        team: required(s, "APPLE_TEAM_ID")?.into(),
                        kid: required(s, "APPLE_KEY_ID")?.into(),
                        key,
                    },
                )
            }
            "vk" => (required(s, "VK_CLIENT_ID")?, Provider::Vk),
            _ => return Err("Unsupported provider".into()),
        };
        Ok(Self {
            id: id.into(),
            kind,
            jwks: cache(300),
        })
    }
}
fn apple_secret(team: &str, kid: &str, client: &str, key: &EncodingKey) -> Result<String> {
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some(kid.into());
    let t = now() / 1000;
    jsonwebtoken::encode(
        &h,
        &json!({"iss":team,"sub":client,"iat":t,"exp":t+300,"aud":"https://appleid.apple.com"}),
        key,
    )
    .map_err(|_| denied())
}
fn subject(jwt: &str, jwks: &JwkSet, issuer: &str, client: &str, nonce: &str) -> Result<String> {
    let h = jsonwebtoken::decode_header(jwt).map_err(|_| denied())?;
    if h.alg != Algorithm::RS256 {
        return Err(denied());
    }
    let jwk = jwks.find(&h.kid.ok_or_else(denied)?).ok_or_else(denied)?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| denied())?;
    let mut checks = Validation::new(Algorithm::RS256);
    checks.leeway = 0;
    checks.validate_nbf = true;
    checks.set_issuer(&[issuer]);
    checks.set_audience(&[client]);
    checks.set_required_spec_claims(&["sub", "exp", "iss", "aud"]);
    let claims = jsonwebtoken::decode::<Value>(jwt, &key, &checks)
        .map_err(|_| denied())?
        .claims;
    let t = now() / 1000;
    if claims["nonce"] != nonce
        || (claims["aud"] != client && claims["aud"] != json!([client]))
        || claims.get("azp").is_some_and(|v| v != client)
        || claims["exp"].as_i64().is_none_or(|i| i <= t)
        || claims["iat"].as_i64().is_none_or(|i| i > t + 60)
    {
        return Err(denied());
    }
    Ok(field(&claims, "sub")?.into())
}
fn vk_subject(data: &Value, state: &str) -> Result<String> {
    let id = data["user_id"]
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| data["user_id"].to_string());
    if id.is_empty()
        || id.starts_with('0')
        || !id.bytes().all(|v| v.is_ascii_digit())
        || field(data, "access_token").is_err()
        || data["state"] != state
    {
        return Err(denied());
    }
    Ok(id)
}
impl SocialProvider for Builtin {
    fn authorize(&self, redirect: &str, state: &str, nonce: &str, challenge: &str) -> Url {
        let base = match self.kind {
            Provider::Google { .. } => "https://accounts.google.com/o/oauth2/v2/auth",
            Provider::Apple { .. } => "https://appleid.apple.com/auth/authorize",
            Provider::Vk => "https://id.vk.ru/authorize",
        };
        let mut url = Url::parse(base).expect("constant provider URL");
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("client_id", &self.id)
                .append_pair("redirect_uri", redirect)
                .append_pair("response_type", "code")
                .append_pair("state", state);
            if !matches!(self.kind, Provider::Vk) {
                q.append_pair("nonce", nonce);
            }
            if matches!(self.kind, Provider::Google { .. }) {
                q.append_pair("scope", "openid");
            }
            if matches!(self.kind, Provider::Apple { .. }) {
                q.append_pair("response_mode", "query");
            } else {
                q.append_pair("code_challenge", challenge)
                    .append_pair("code_challenge_method", "S256");
            }
        }
        url
    }
    fn exchange<'a>(
        &'a self,
        f: Exchange<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>> {
        Box::pin(async move {
            let mut params = vec![
                ("client_id", self.id.as_str()),
                ("redirect_uri", f.redirect),
                ("grant_type", "authorization_code"),
            ];
            if !matches!(self.kind, Provider::Apple { .. }) {
                params.push(("code_verifier", f.verifier))
            }
            let signed;
            let (endpoint, issuer, keys) = match &self.kind {
                Provider::Google { secret } => {
                    params.push(("client_secret", secret));
                    (
                        "https://oauth2.googleapis.com/token",
                        "https://accounts.google.com",
                        "https://www.googleapis.com/oauth2/v3/certs",
                    )
                }
                Provider::Apple { team, kid, key } => {
                    signed = apple_secret(team, kid, &self.id, key)?;
                    params.push(("client_secret", &signed));
                    (
                        "https://appleid.apple.com/auth/token",
                        "https://appleid.apple.com",
                        "https://appleid.apple.com/auth/keys",
                    )
                }
                Provider::Vk => {
                    params.push((
                        "device_id",
                        f.device_id.filter(|v| !v.is_empty()).ok_or_else(denied)?,
                    ));
                    params.push(("state", f.state));
                    ("https://id.vk.ru/oauth2/auth", "", "")
                }
            };
            let mut req = f.client.post(endpoint);
            if matches!(self.kind, Provider::Vk) {
                req = req.query(&params);
                params.clear();
            }
            params.push(("code", f.code));
            let data = req
                .form(&params)
                .send()
                .await
                .and_then(|r| r.error_for_status())
                .map_err(|_| denied())?
                .json::<Value>()
                .await
                .map_err(|_| denied())?;
            if data.get("error").is_some() {
                return Err(denied());
            }
            if matches!(self.kind, Provider::Vk) {
                return vk_subject(&data, f.state);
            }
            let token = field(&data, "id_token")?;
            let jwks = self
                .jwks
                .try_get_with(keys.into(), async {
                    let j = f
                        .client
                        .get(keys)
                        .send()
                        .await?
                        .error_for_status()?
                        .json::<JwkSet>()
                        .await?;
                    Ok::<_, reqwest::Error>(Arc::new(j))
                })
                .await
                .map_err(|_| denied())?;
            subject(token, &jwks, issuer, &self.id, f.nonce)
        })
    }
}
fn cache<V: Clone + Send + Sync + 'static>(ttl: u64) -> Cache<String, V> {
    Cache::builder()
        .max_capacity(4096)
        .time_to_live(Duration::from_secs(ttl))
        .build()
}
pub struct OAuth {
    providers: Vec<(String, Arc<dyn SocialProvider>)>,
    attempts: Cache<String, Attempt>,
    completed: Cache<String, Identity>,
    proofs: Cache<String, Identity>,
}
impl OAuth {
    pub fn new(s: &Settings) -> std::result::Result<Self, String> {
        let mut out = Self {
            providers: Vec::new(),
            attempts: cache(600),
            completed: cache(90),
            proofs: cache(300),
        };
        for name in s
            .get("PROVIDERS")
            .into_iter()
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            if !out.enabled(name) {
                out.providers
                    .push((name.into(), Arc::new(Builtin::new(name, s)?)))
            }
        }
        Ok(out)
    }
    fn provider(&self, name: &str) -> Option<&Arc<dyn SocialProvider>> {
        self.providers.iter().find(|(k, _)| k == name).map(|p| &p.1)
    }
    pub fn enabled(&self, name: &str) -> bool {
        self.provider(name).is_some()
    }
    pub async fn consume(&self, v: &Value) -> Result<Identity> {
        let name = field(v, "name")?;
        if !self.enabled(name) || v["socialMethod"] != "oauth" {
            return Err(Error::Code(21));
        }
        self.proofs
            .remove(field(v, "token")?)
            .await
            .filter(|v| v.name == name)
            .ok_or(Error::Code(31))
    }
}
impl EasyAuth {
    pub fn add_provider(
        &mut self,
        name: &str,
        provider: Arc<dyn SocialProvider>,
    ) -> std::result::Result<(), String> {
        let oauth = &mut Arc::get_mut(&mut self.0)
            .ok_or("Register before cloning")?
            .oauth;
        if name.is_empty()
            || name.len() > 40
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || oauth.enabled(name)
        {
            return Err("Invalid or duplicate provider".into());
        }
        oauth.providers.push((name.into(), provider));
        Ok(())
    }
}
fn key() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}
fn callback_url(app: &EasyAuth, name: &str) -> String {
    format!("{}/auth/oauth/callback/{name}", app.0.origin)
}
pub async fn providers(State(app): State<EasyAuth>) -> Json<Vec<String>> {
    Json(app.0.oauth.providers.iter().map(|p| p.0.clone()).collect())
}
pub async fn start(State(app): State<EasyAuth>, Path(name): Path<String>) -> Result<Response> {
    let provider = app
        .0
        .oauth
        .provider(&name)
        .ok_or(Error::Status(StatusCode::NOT_FOUND))?;
    let handle = key();
    let attempt = Attempt {
        name: name.clone(),
        state: key(),
        nonce: key(),
        verifier: key(),
    };
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(attempt.verifier.as_bytes()));
    let url = provider.authorize(
        &callback_url(&app, &name),
        &attempt.state,
        &attempt.nonce,
        &challenge,
    );
    app.0.oauth.attempts.insert(handle.clone(), attempt).await;
    let mut r = Json(json!({"url":url.as_str()})).into_response();
    set_cookie(&mut r, "ea_flow", &handle, 600, app.0.secure, "/auth/oauth")?;
    Ok(r)
}
async fn exchange(
    app: &EasyAuth,
    name: &str,
    h: &HeaderMap,
    query: HashMap<String, String>,
) -> Result<String> {
    let oauth = &app.0.oauth;
    let flow = oauth
        .attempts
        .remove(cookie(h, "ea_flow").ok_or_else(denied)?)
        .await
        .ok_or_else(denied)?;
    if flow.name != name || query.get("state") != Some(&flow.state) || query.contains_key("error") {
        return Err(denied());
    }
    let sub = oauth
        .provider(name)
        .ok_or_else(denied)?
        .exchange(Exchange {
            redirect: &callback_url(app, name),
            state: &flow.state,
            nonce: &flow.nonce,
            verifier: &flow.verifier,
            code: query
                .get("code")
                .filter(|c| !c.is_empty())
                .ok_or_else(denied)?,
            device_id: query.get("device_id").map(String::as_str),
            client: &app.0.client,
        })
        .await?;
    if sub.trim().is_empty() || sub.len() > 255 {
        return Err(denied());
    }
    let receipt = key();
    oauth
        .completed
        .insert(
            receipt.clone(),
            Identity {
                name: name.into(),
                subject: sub,
            },
        )
        .await;
    Ok(receipt)
}
pub async fn callback(
    State(app): State<EasyAuth>,
    Path(name): Path<String>,
    h: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response> {
    let receipt = exchange(&app, &name, &h, query).await;
    let status = if receipt.is_ok() { "ready" } else { "error" };
    let mut r =
        axum::response::Redirect::to(&format!("{}/?ea={status}", app.0.origin)).into_response();
    set_cookie(&mut r, "ea_flow", "", 0, app.0.secure, "/auth/oauth")?;
    if let Ok(value) = receipt {
        set_cookie(&mut r, "ea_result", &value, 90, app.0.secure, "/auth/oauth")?;
    }
    Ok(r)
}
pub async fn finish(State(app): State<EasyAuth>, h: HeaderMap) -> Result<Response> {
    let id = app
        .0
        .oauth
        .completed
        .remove(cookie(&h, "ea_result").ok_or_else(invalid)?)
        .await
        .ok_or_else(invalid)?;
    let registered = id.exists(&app).await?;
    let token = key();
    let mut r=Json(json!({"registered":registered,"social":{"name":id.name,"socialMethod":"oauth","token":token}})).into_response();
    app.0.oauth.proofs.insert(token, id).await;
    set_cookie(&mut r, "ea_result", "", 0, app.0.secure, "/auth/oauth")?;
    Ok(r)
}
#[cfg(test)]
mod tests {
    use super::*;
    use rand08::rngs::OsRng;
    use rsa::{
        RsaPrivateKey,
        pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
        traits::PublicKeyParts,
    };

    #[test]
    fn oidc_checks_signature_nonce_expiry_and_exact_audience() {
        let key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let keyset:JwkSet=serde_json::from_value(json!({"keys":[{
            "kty":"RSA","alg":"RS256","kid":"test","n":URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),"e":URL_SAFE_NO_PAD.encode(key.e().to_bytes_be())
        }]})).unwrap();
        let signer =
            EncodingKey::from_rsa_pem(key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes())
                .unwrap();
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some("test".into());
        for iss in ["https://accounts.google.com", "https://appleid.apple.com"] {
            let t = now() / 1000;
            let good =
                json!({"aud":"example","iat":t,"exp":t+300,"nonce":"n","iss":iss,"sub":"42"});
            let sign = |v: &Value| jsonwebtoken::encode(&h, v, &signer).unwrap();
            let check = |jwt: &str| subject(jwt, &keyset, iss, "example", "n");
            let jwt = sign(&good);
            assert_eq!(check(&jwt).unwrap(), "42");
            let mut forged = jwt.into_bytes();
            let index = forged.len() - 10;
            forged[index] = if forged[index] == b'A' { b'B' } else { b'A' };
            assert!(check(&String::from_utf8(forged).unwrap()).is_err());
            for (k, v) in [
                ("aud", json!(["example", "other"])),
                ("aud", json!("other")),
                ("azp", json!("other")),
                ("nonce", json!("different")),
                ("exp", json!(t - 1)),
                ("iat", json!(t + 300)),
                ("iss", json!("other")),
                ("sub", json!(" ")),
            ] {
                let mut claim = good.clone();
                claim[k] = v;
                assert!(check(&sign(&claim)).is_err(), "{k}");
            }
        }
    }
    #[test]
    fn apple_client_assertion_is_es256() {
        let key = p256::SecretKey::random(&mut OsRng);
        let signing =
            EncodingKey::from_ec_pem(key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes()).unwrap();
        let jwt = apple_secret("team", "kid", "example", &signing).unwrap();
        let mut v = Validation::new(Algorithm::ES256);
        v.set_audience(&["https://appleid.apple.com"]);
        v.set_issuer(&["team"]);
        let public = DecodingKey::from_ec_pem(
            key.public_key()
                .to_public_key_pem(LineEnding::LF)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        let decoded = jsonwebtoken::decode::<Value>(&jwt, &public, &v).unwrap();
        assert_eq!(decoded.header.kid.as_deref(), Some("kid"));
        assert_eq!(decoded.claims["sub"], "example");
    }
    #[test]
    fn vk_requires_matching_state_and_numeric_subject() {
        let v = json!({"state":"s","user_id":42,"access_token":key()});
        assert_eq!(vk_subject(&v, "s").unwrap(), "42");
        assert!(vk_subject(&v, "bad").is_err());
        assert!(
            vk_subject(
                &json!({"state":"s","user_id":"x","access_token":key()}),
                "s"
            )
            .is_err()
        );
        let client = Builtin {
            id: "sample".into(),
            kind: Provider::Vk,
            jwks: cache(1),
        };
        let u = client.authorize(
            "https://app.example.test/auth/oauth/callback/vk",
            "s",
            "n",
            "pkce",
        );
        assert!(u.as_str().contains("code_challenge_method=S256"));
        assert!(u.as_str().contains("code_challenge=pkce"));
    }
    #[tokio::test]
    async fn only_one_consumer_can_use_a_proof() {
        let mut s = Settings::new();
        s.insert("PROVIDERS".into(), "vk".into());
        s.insert("VK_CLIENT_ID".into(), "123".into());
        let oauth = OAuth::new(&s).unwrap();
        let k = key();
        oauth
            .proofs
            .insert(
                k.clone(),
                Identity {
                    name: "vk".into(),
                    subject: "42".into(),
                },
            )
            .await;
        let v = json!({"name":"vk","socialMethod":"oauth","token":k});
        let (a, b) = tokio::join!(oauth.consume(&v), oauth.consume(&v));
        assert_ne!(a.is_ok(), b.is_ok());
    }
}
