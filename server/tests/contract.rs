//! Uses disposable PostgreSQL by default, or an explicitly configured test keyspace.
#[path = "../src/demo.rs"]
mod demo;
use axum::{Router, body::to_bytes, extract::Request, routing::any};
use easyauthrust::{AuthError, EasyAuth, Exchange, Settings, SocialProvider};
use reqwest::{Client, RequestBuilder, Response};
use serde_json::{Value, json};
use std::{future::Future, pin::Pin, sync::Arc};
use url::Url;

fn random() -> String {
    format!("{:032x}", rand::random::<u128>())
}
struct Synthetic;
impl SocialProvider for Synthetic {
    fn authorize(&self, redirect: &str, state: &str, _: &str, _: &str) -> Url {
        let mut url = Url::parse(redirect).unwrap();
        url.query_pairs_mut()
            .append_pair("state", state)
            .append_pair("code", "sample");
        url
    }
    fn exchange<'a>(
        &'a self,
        f: Exchange<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<String, AuthError>> + Send + 'a>> {
        Box::pin(async move {
            assert_eq!(f.code, "sample");
            Ok("observer".into())
        })
    }
}
async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}
struct Web {
    url: String,
    client: Client,
    cookie: String,
    csrf: String,
    internal: String,
    app: EasyAuth,
    config: Settings,
    _cluster: Option<demo::Cluster>,
}
impl Web {
    async fn new() -> Self {
        let mut cfg = Settings::new();
        let _cluster = if let Ok(nodes) = std::env::var("TEST_SCYLLA_NODES") {
            let name =
                std::env::var("TEST_SCYLLA_KEYSPACE").expect("Use a fresh ea_test_* keyspace");
            assert!(name.starts_with("ea_test_"));
            cfg.insert("DB_BACKEND".into(), "scylla".into());
            cfg.insert("SCYLLA_NODES".into(), nodes);
            cfg.insert("SCYLLA_KEYSPACE".into(), name);
            cfg.insert("SCYLLA_DC".into(), "datacenter1".into());
            cfg.insert("SCYLLA_ALLOW_ANONYMOUS".into(), "true".into());
            for key in ["SCYLLA_USERNAME", "SCYLLA_PASSWORD", "SCYLLA_CA_CERT"] {
                if let Ok(value) = std::env::var(format!("TEST_{key}")) {
                    cfg.insert(key.into(), value);
                }
            }
            None
        } else {
            let (_cluster, port, pw) = demo::start().unwrap();
            let seed = EasyAuth::demo(port, pw.clone(), include_str!("../db/postgresql.sql"))
                .await
                .unwrap();
            seed.close().await;
            cfg.insert(
                "DB_URL".into(),
                format!("postgres://127.0.0.1:{port}/postgres"),
            );
            cfg.insert("DB_USER".into(), "eademo".into());
            cfg.insert("DB_PASSWORD".into(), pw);
            Some(_cluster)
        };
        let upstream = serve(Router::new().fallback(any(|r: Request| async move {
            for k in [
                "authorization",
                "cookie",
                "x-easyauth-api-key",
                "x-auth-extra",
            ] {
                assert!(!r.headers().contains_key(k))
            }
            let id = r.headers()["x-auth-user-id"].to_str().unwrap().to_string();
            let uri = r.uri().to_string();
            let body = to_bytes(r.into_body(), 1024).await.unwrap();
            (
                [("set-cookie", "upstream=bad")],
                format!("{id}|{uri}|{}", String::from_utf8_lossy(&body)),
            )
        })))
        .await;
        let internal = random();
        for (k, v) in [
            ("PUBLIC_ORIGIN", "https://app.example.test".into()),
            ("API_UPSTREAM", upstream),
            ("INTERNAL_ENABLED", "true".into()),
            ("INTERNAL_API_KEY", internal.clone()),
            ("SMTP_FROM", "sender@example.test".into()),
            ("SMTP_USER", "sender@example.test".into()),
            ("SMTP_PASSWORD", random()),
            ("SMTP_HOST", "localhost".into()),
        ] {
            cfg.insert(k.into(), v);
        }
        for k in [
            "JWT_SECRET",
            "CSRF_SECRET",
            "CSRF_SALT",
            "PROFILE_SECRET",
            "PROFILE_SALT",
        ] {
            cfg.insert(k.into(), random() + &random());
        }
        let mut app = EasyAuth::connect(&cfg).await.unwrap();
        app.add_provider("synthetic", Arc::new(Synthetic)).unwrap();
        let url = serve(app.router()).await;
        Self {
            url,
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            cookie: String::new(),
            csrf: String::new(),
            internal,
            app,
            config: cfg,
            _cluster,
        }
    }
    fn req(&self, m: &str, p: &str) -> RequestBuilder {
        self.client
            .request(m.parse().unwrap(), format!("{}/{p}", self.url))
            .header("X-EasyAuth-Request", "1")
            .header("Cookie", &self.cookie)
            .header("X-EasyAuth-CSRF", &self.csrf)
    }
    fn admin(&self, m: &str, p: &str) -> RequestBuilder {
        self.req(m, &format!("internal/{p}"))
            .header("X-EasyAuth-Api-Key", &self.internal)
    }
    async fn login(&mut self, path: &str, data: Value, code: u16) {
        let r = check(self.req("POST", path).json(&data), code).await;
        self.cookie = cookies(&r);
        self.csrf = r.headers()["X-EasyAuth-CSRF"].to_str().unwrap().into();
        let body: Value = r.json().await.unwrap();
        assert_eq!(body.as_object().unwrap().len(), 2);
        assert!(body["accessExpiredAt"].is_number() && body["refreshExpiredAt"].is_number())
    }
    async fn social(&self) -> Value {
        let start = check(self.req("POST", "oauth/start/synthetic"), 200).await;
        let flow = cookies(&start);
        let u: Value = start.json().await.unwrap();
        let url = Url::parse(u["url"].as_str().unwrap()).unwrap();
        let cb = format!("oauth/callback/synthetic?{}", url.query().unwrap());
        let response = check(self.req("GET", &cb).header("Cookie", &flow), 303).await;
        assert_eq!(
            response.headers()["location"],
            "https://app.example.test/?ea=ready"
        );
        let retry = check(self.req("GET", &cb).header("Cookie", flow), 303).await;
        assert_eq!(
            retry.headers()["location"],
            "https://app.example.test/?ea=error"
        );
        let ticket = cookies(&response);
        let finish = || self.req("POST", "oauth/finish").header("Cookie", &ticket);
        let proof = read(finish(), 200).await;
        check(finish(), 401).await;
        proof["social"].clone()
    }
}
fn cookies(r: &Response) -> String {
    r.headers()
        .get_all("set-cookie")
        .iter()
        .map(|h| {
            let text = h.to_str().unwrap();
            assert!(
                text.contains("HttpOnly")
                    && text.contains("SameSite=Lax")
                    && text.contains("Secure")
            );
            text.split(';').next().unwrap()
        })
        .collect::<Vec<_>>()
        .join("; ")
}
async fn check(req: RequestBuilder, code: u16) -> Response {
    let r = req.send().await.unwrap();
    assert_eq!(r.status(), code, "{}", r.url().path());
    r
}
async fn read(req: RequestBuilder, code: u16) -> Value {
    check(req, code).await.json().await.unwrap()
}
fn credentials() -> Value {
    json!({"login":random(),"password":random()})
}

#[tokio::test]
async fn session_proxy_rotation_and_ban() {
    let mut w = Web::new().await;
    check(w.req("GET", "session/check"), 401).await;
    check(
        w.req("GET", "api/items").header("X-Auth-User-Id", "spoof"),
        401,
    )
    .await;
    check(w.req("GET", "internal/health"), 401).await;
    check(w.admin("GET", "health"), 200).await;
    check(w.req("POST", "oauth/start/google"), 404).await;
    check(
        w.req("POST", "registration")
            .header("Origin", "https://different.example.test"),
        403,
    )
    .await;
    let c = credentials();
    let reg = json!({"userDetailsForm":{"nickName":"Rowan"},"loginPasswordForm":c});
    w.login("registration", reg.clone(), 201).await;
    assert_eq!(
        read(w.req("POST", "registration").json(&reg), 400).await["code"],
        11
    );
    let s = check(w.req("GET", "session/check"), 204).await;
    let id = s.headers()["X-Auth-User-Id"].to_str().unwrap();
    let sid = s.headers()["X-Auth-Session-Id"].to_str().unwrap();
    let active = |w: &Web| {
        w.admin("POST", "sessions/active")
            .json(&json!({"userId":id,"sessionId":sid}))
    };
    assert_eq!(read(active(&w), 200).await, true);
    let access = w
        .cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();
    let inspect = |csrf: &str| json!({"token":format!("Bearer {access}"),"requireCsrf":true,"csrfToken":csrf});
    assert_eq!(
        read(w.admin("POST", "introspect").json(&inspect(&w.csrf)), 200).await["active"],
        true
    );
    assert_eq!(
        read(w.admin("POST", "introspect").json(&inspect("wrong")), 200).await["active"],
        false
    );
    let reply = check(
        w.req("POST", "api/items?q=1")
            .header("X-Auth-User-Id", "spoof")
            .header("X-Auth-Extra", "no")
            .header("X-EasyAuth-Api-Key", "no")
            .body("hello"),
        200,
    )
    .await;
    assert!(!reply.headers().contains_key("set-cookie"));
    assert_eq!(
        reply.text().await.unwrap(),
        format!("{id}|/api/items?q=1|hello")
    );
    let old = w.csrf.clone();
    w.csrf.clear();
    check(w.req("POST", "api/items"), 401).await;
    let (a, b) = tokio::join!(
        w.req("POST", "refresh_token").send(),
        w.req("POST", "refresh_token").send()
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    let (a, b) = if a.status() == 200 { (a, b) } else { (b, a) };
    assert_eq!(a.status(), 200);
    assert_eq!(b.status(), 403);
    check(w.req("GET", "session/check"), 401).await;
    assert_eq!(read(active(&w), 200).await, false);
    w.cookie = cookies(&a);
    w.csrf = old;
    check(w.req("POST", "api/items"), 401).await;
    check(w.req("GET", "session/check"), 204).await;
    let ban = format!("admin/accounts/{id}/ban");
    assert_eq!(
        read(w.admin("POST", &ban).json(&json!({"reason":"test"})), 200).await["banned"],
        true
    );
    check(w.req("GET", "api/items"), 401).await;
    check(w.req("POST", "authentication").json(&c), 403).await;
    check(w.admin("DELETE", &ban), 200).await;
    check(w.req("GET", "api/items"), 401).await;
    w.login("authentication", c, 200).await;
    check(w.req("POST", "logout"), 200).await;
    check(w.req("GET", "api/items"), 401).await;
}
#[tokio::test]
async fn oauth_registration_linking_and_last_method() {
    let mut w = Web::new().await;
    let proof = w.social().await;
    let tmp = read(
        w.req("POST", "get_registration_temporary_token")
            .json(&proof),
        200,
    )
    .await;
    check(
        w.req("POST", "get_registration_temporary_token")
            .json(&proof),
        400,
    )
    .await;
    w.login(
        "registration_temporary",
        json!({"userDetailsForm":{"nickName":"Aster"},"temporaryToken":tmp["token"]}),
        201,
    )
    .await;
    let proof = w.social().await;
    let token = read(
        w.req("POST", "get_temporary_change_credentials_token")
            .json(&json!({"socialAuthenticationForm":proof})),
        200,
    )
    .await;
    let unlink = json!({"temporaryToken":token["token"],"socialName":"synthetic"});
    assert_eq!(
        read(w.req("DELETE", "delete_social").json(&unlink), 400).await["code"],
        8
    );
    let c = credentials();
    check(
        w.req("POST", "add_login_password")
            .json(&json!({"temporaryToken":token["token"],"loginPasswordForm":c})),
        200,
    )
    .await;
    check(w.req("DELETE", "delete_social").json(&unlink), 200).await;
    check(
        w.req("POST", "add_social").json(
            &json!({"temporaryToken":token["token"],"socialAuthenticationForm":w.social().await}),
        ),
        200,
    )
    .await;
    check(w.req("DELETE", "delete_login_password").json(&token), 200).await;
    check(w.req("POST", "logout"), 200).await;
    w.login("authentication_social", w.social().await, 200)
        .await;
    check(w.req("DELETE", "delete_current_user"), 200).await;
    w.login(
        "registration_social",
        json!({"userDetailsForm":{"nickName":"Other"},"socialAuthenticationForm":w.social().await}),
        201,
    )
    .await;
}
#[tokio::test]
async fn admin_profiles_and_avatar() {
    let mut w = Web::new().await;
    let c = credentials();
    let account=read(w.admin("POST","admin/accounts/technical").json(&json!({"displayName":"Observer","nickName":"Sky","login":c["login"],"password":c["password"],"email":"observer@example.test"})),201).await;
    let id = account["id"].as_str().unwrap();
    let page = read(
        w.admin("GET", "admin/accounts?query=SKY&page=0&size=300"),
        200,
    )
    .await;
    assert_eq!(page["size"], 100);
    assert_eq!(page["accounts"][0], account);
    assert_eq!(
        read(w.admin("GET", &format!("users/{id}")), 200).await["email"],
        Value::Null
    );
    w.login("authentication", c, 200).await;
    check(w.req("PUT", "save_user_language").body("en"), 200).await;
    assert_eq!(
        read(w.req("GET", "get_user_details"), 200).await["language"],
        "en"
    );
    check(
        w.req("POST", "upload_user_avatar")
            .json(&json!({"base64Image":"data:image/png;base64,SGVsbG8="})),
        200,
    )
    .await;
    assert_eq!(read(w.req("GET", "get_user_avatar"), 200).await, "SGVsbG8=");
    check(w.req("DELETE", "delete_user_avatar"), 200).await;
    assert_eq!(
        read(w.req("GET", "get_user_avatar"), 200).await,
        Value::Null
    );
    check(
        w.admin("POST", &format!("admin/accounts/{id}/password"))
            .json(&json!({"password":random()})),
        200,
    )
    .await;
    check(w.req("GET", "session/check"), 401).await;
}

#[tokio::test]
async fn local_sessions_survive_restart_and_need_no_pool_for_proxy_checks() {
    let mut w = Web::new().await;
    let c = credentials();
    w.login(
        "registration",
        json!({"loginPasswordForm":c,"userDetailsForm":{"nickName":"Sample"}}),
        201,
    )
    .await;
    check(
        w.req("POST", "refresh_token")
            .json(&json!({"invalid":true})),
        403,
    )
    .await;
    w.app.close().await;
    let restarted = EasyAuth::connect(&w.config).await.unwrap();
    w.url = serve(restarted.router()).await;
    restarted.close().await;
    check(w.req("GET", "session/check"), 204).await;
    check(w.req("GET", "api/items"), 200).await;
    check(w.req("POST", "api/items").body("hello"), 200).await;
    w.csrf.clear();
    check(w.req("POST", "api/items"), 401).await;
    w.cookie.clear();
    check(w.req("GET", "api/items"), 401).await;
}
#[tokio::test]
async fn shared_mode_checks_each_revocation() {
    let mut w = Web::new().await;
    w.config.insert("SESSION_MODE".into(), "database".into());
    let first = EasyAuth::connect(&w.config).await.unwrap();
    let second = EasyAuth::connect(&w.config).await.unwrap();
    w.url = serve(first.router()).await;
    w.login(
        "registration",
        json!({"loginPasswordForm":credentials(),"userDetailsForm":{"nickName":"Example"}}),
        201,
    )
    .await;
    let left = w.url.clone();
    w.url = serve(second.router()).await;
    check(w.req("GET", "session/check"), 204).await;
    check(w.req("POST", "logout"), 200).await;
    w.url = left;
    check(w.req("GET", "session/check"), 401).await;
}

#[tokio::test]
async fn duplicate_nickname_race_leaves_no_cookie_or_reserved_login() {
    let w = Web::new().await;
    let nick = random();
    let register = |creds: &Value, name: &str| {
        w.req("POST", "registration")
            .json(&json!({"loginPasswordForm":creds,"userDetailsForm":{"nickName":name}}))
    };
    let (a, b) = (credentials(), credentials());
    let (left, right) = tokio::join!(register(&a, &nick).send(), register(&b, &nick).send());
    let (left, right) = (left.unwrap(), right.unwrap());
    let (winner, loser, retry) = if left.status() == 201 {
        (left, right, b)
    } else {
        (right, left, a)
    };
    assert_eq!(winner.status(), 201);
    assert_eq!(loser.status(), 400);
    assert!(loser.headers().get("set-cookie").is_none());
    assert!(loser.headers().get("x-easyauth-csrf").is_none());
    check(register(&retry, &random()), 201).await;
}

#[tokio::test]
async fn reject_invalid_storage_configuration_before_connecting() {
    let w = Web::new().await;
    let mut settings = w.config.clone();
    settings.insert("DB_BACKEND".into(), "unknown".into());
    assert_eq!(
        EasyAuth::connect(&settings).await.err().as_deref(),
        Some("DB_BACKEND must be postgres or scylla")
    );
    settings.insert("DB_BACKEND".into(), "scylla".into());
    settings.remove("SCYLLA_KEYSPACE");
    assert_eq!(
        EasyAuth::connect(&settings).await.err().as_deref(),
        Some("Missing SCYLLA_KEYSPACE")
    );
    for name in ["shared.users", "my-keyspace", "other; USE other", "1a"] {
        settings.insert("SCYLLA_KEYSPACE".into(), name.into());
        assert_eq!(
            EasyAuth::connect(&settings).await.err().as_deref(),
            Some("Invalid SCYLLA_KEYSPACE")
        );
    }
}
