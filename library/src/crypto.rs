use super::*;
use aes_gcm::{
    AesGcm, KeyInit,
    aead::{Aead, consts::U16},
    aes::Aes256,
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};
type Cipher = AesGcm<Aes256, U16>;

pub fn random(n: usize) -> String {
    rand::rng()
        .sample_iter(rand::distr::Alphanumeric)
        .take(n)
        .map(char::from)
        .collect()
}
pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}
pub fn digest(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}
pub fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
pub struct Keyset {
    sign: EncodingKey,
    verify: DecodingKey,
    rules: Validation,
    issuer: String,
    pub proof: Sealer,
    pub profile: Sealer,
}
#[derive(Deserialize, Serialize)]
struct Claims {
    sub: Uuid,
    aud: Uuid,
    iss: String,
    exp: i64,
    roles: Vec<String>,
}
pub struct Sealer(Cipher);
impl Sealer {
    fn new(password: &str, salt: &str) -> std::result::Result<Self, String> {
        let salt = hex::decode(salt).map_err(|_| "Expected hex salt")?;
        if password.len() < 32 || salt.len() < 16 {
            return Err("Short secret or salt".into());
        }
        // Spring Encryptors.delux wire compatibility. Derive only once at startup.
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(), &salt, 1024, &mut key);
        Ok(Self(Cipher::new(&key.into())))
    }
    pub fn seal(&self, v: &Value) -> Result<String> {
        let iv = rand::random::<[u8; 16]>();
        let cipher = self
            .0
            .encrypt(&iv.into(), v.to_string().as_bytes())
            .map_err(|_| bad())?;
        Ok(hex::encode([&iv[..], &cipher].concat()))
    }
    pub fn open(&self, text: &str) -> Result<Value> {
        if !(64..=8192).contains(&text.len()) {
            return Err(bad());
        }
        let buf = hex::decode(text).map_err(|_| bad())?;
        let (iv, c) = buf.split_at(16);
        let plain = self.0.decrypt(iv.into(), c).map_err(|_| bad())?;
        serde_json::from_slice(&plain).map_err(|_| bad())
    }
}
impl Keyset {
    pub fn new(s: &Settings, origin: &str) -> std::result::Result<Self, String> {
        let key = required(s, "JWT_SECRET")?.as_bytes();
        if key.len() < 64 {
            return Err("Short JWT_SECRET".into());
        }
        let mut rules = Validation::new(Algorithm::HS512);
        rules.leeway = 0;
        rules.validate_aud = false; // aud is the UUID of the live session, checked in PostgreSQL.
        rules.set_issuer(&[origin]);
        Ok(Self {
            sign: EncodingKey::from_secret(key),
            verify: DecodingKey::from_secret(key),
            rules,
            issuer: origin.into(),
            proof: Sealer::new(required(s, "CSRF_SECRET")?, required(s, "CSRF_SALT")?)?,
            profile: Sealer::new(required(s, "PROFILE_SECRET")?, required(s, "PROFILE_SALT")?)?,
        })
    }
    pub fn sign(&self, s: &Session) -> Result<String> {
        let mut h = Header::new(Algorithm::HS512);
        h.typ = None;
        h.extras.insert("tokenType".into(), "JWT".into());
        jsonwebtoken::encode(
            &h,
            &Claims {
                sub: s.user_id,
                aud: s.session_id,
                exp: s.expires_at / 1000,
                iss: self.issuer.clone(),
                roles: s.roles.clone(),
            },
            &self.sign,
        )
        .map_err(|_| bad())
    }
    pub fn parse(&self, token: &str) -> Result<Session> {
        if token.len() > 8192 {
            return Err(invalid());
        }
        let c = jsonwebtoken::decode::<Claims>(token, &self.verify, &self.rules)
            .map_err(|_| invalid())?
            .claims;
        if c.exp <= now() / 1000 {
            return Err(invalid());
        }
        Ok(Session {
            user_id: c.sub,
            session_id: c.aud,
            expires_at: c.exp * 1000,
            roles: c.roles,
        })
    }
    pub fn csrf(&self, s: &Session) -> Result<header::HeaderValue> {
        self.proof.seal(&json!({"sessionId":s.session_id,"userUUID":s.user_id,"timeExpiredAt":s.expires_at,"randomPath":Uuid::new_v4()}))?.parse().map_err(|_|bad())
    }
    pub fn check(&self, s: &Session, token: &str, expiry: &str) -> bool {
        self.proof.open(token).is_ok_and(|v| {
            v["sessionId"] == s.session_id.to_string()
                && v["userUUID"] == s.user_id.to_string()
                && v[expiry].as_i64().is_some_and(|t| t > now())
        })
    }
}
impl EasyAuth {
    async fn cpu<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let slot = tokio::time::timeout(
            Duration::from_secs(3),
            self.0.hash_slots.clone().acquire_owned(),
        )
        .await
        .map_err(|_| Error::Busy)?
        .map_err(|_| Error::Busy)?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            f()
        })
        .await
        .map_err(|_| Error::Busy)?
    }
    pub(crate) async fn hash(&self, pw: &str) -> Result<String> {
        if pw.trim().is_empty() {
            return Err(Error::Code(32));
        }
        if pw.encode_utf16().count() < 12 || pw.len() > 72 {
            return Err(bad());
        }
        let pw = pw.to_owned();
        self.cpu(move || bcrypt::hash(pw, 12).map_err(|_| bad()))
            .await
    }
    pub(crate) async fn verify_password(&self, pw: &str, hash: String) -> Result<()> {
        if pw.len() > 72 {
            return Err(denied());
        }
        let pw = pw.to_owned();
        self.cpu(move || {
            if bcrypt::verify(pw, &hash).unwrap_or(false) {
                Ok(())
            } else {
                Err(denied())
            }
        })
        .await
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn keys() -> Keyset {
        let mut s = Settings::new();
        for k in [
            "JWT_SECRET",
            "CSRF_SECRET",
            "CSRF_SALT",
            "PROFILE_SECRET",
            "PROFILE_SALT",
        ] {
            s.insert(k.into(), random_hex(32));
        }
        Keyset::new(&s, "https://app.example.test").unwrap()
    }
    fn session() -> Session {
        Session {
            user_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            roles: vec!["reader".into()],
            expires_at: now() + 120000,
        }
    }
    #[test]
    fn csrf_cannot_authorize_a_credential_change_or_different_session() {
        let k = keys();
        let mut s = session();
        let proof = k.csrf(&s).unwrap();
        let token = proof.to_str().unwrap();
        assert!(k.check(&s, token, "timeExpiredAt"));
        assert!(!k.check(&s, token, "expiredAt"));
        assert!(k.profile.open(token).is_err());
        s.session_id = Uuid::new_v4();
        assert!(!k.check(&s, token, "timeExpiredAt"));
    }
    #[test]
    fn expired_and_foreign_tokens_fail() {
        let k = keys();
        let mut s = session();
        let t = k.sign(&s).unwrap();
        assert_eq!(k.parse(&t).unwrap().roles, s.roles);
        assert!(keys().parse(&t).is_err());
        s.expires_at = now() - 1000;
        assert!(k.parse(&k.sign(&s).unwrap()).is_err());
    }
    #[test]
    fn encrypted_data_is_authenticated_and_randomized() {
        let k = keys();
        let v = json!({"nickName":"Observer"});
        let text = k.profile.seal(&v).unwrap();
        assert_ne!(text, k.profile.seal(&v).unwrap());
        assert_eq!(k.profile.open(&text).unwrap(), v);
        let mut raw = hex::decode(text).unwrap();
        raw[17] ^= 1;
        assert!(k.profile.open(&hex::encode(raw)).is_err());
    }
}
