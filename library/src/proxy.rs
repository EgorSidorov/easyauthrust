use super::*;
pub async fn forward(
    State(app): State<EasyAuth>,
    Extension(s): Extension<Session>,
    r: Request,
) -> Result<Response> {
    let Some(origin) = &app.0.upstream else {
        return Err(Error::Status(StatusCode::NOT_FOUND));
    };
    let (parts, body) = r.into_parts();
    if !matches!(
        parts.method,
        Method::GET | Method::POST | Method::HEAD | Method::PUT | Method::DELETE | Method::PATCH
    ) {
        return Err(bad());
    }
    let path = parts.uri.path_and_query().ok_or_else(bad)?.as_str();
    let url = url::Url::parse(&format!("{origin}{path}")).map_err(|_| bad())?;
    if !url.path().starts_with("/api/")
        || url.path() != parts.uri.path()
        || url.origin().ascii_serialization() != *origin
        || path.contains('\\')
    {
        return Err(bad());
    }
    let body = axum::body::to_bytes(body, 2_097_152)
        .await
        .map_err(|_| Error::Status(StatusCode::PAYLOAD_TOO_LARGE))?;
    let mut request = app
        .0
        .client
        .request(parts.method, url)
        .header("X-Auth-User-Id", s.user_id.to_string())
        .header("X-Auth-Session-Id", s.session_id.to_string());
    for name in ["accept", "content-type", "if-match", "idempotency-key"] {
        if let Some(value) = parts.headers.get(name) {
            request = request.header(name, value)
        }
    }
    let upstream = request
        .body(body)
        .send()
        .await
        .map_err(|_| Error::Status(StatusCode::BAD_GATEWAY))?;
    if upstream.status().is_redirection() {
        return Err(Error::Status(StatusCode::BAD_GATEWAY));
    }
    let mut response = Response::builder()
        .status(upstream.status())
        .header("content-security-policy", "default-src 'none'; sandbox");
    for name in ["content-type", "etag", "retry-after"] {
        if let Some(value) = upstream.headers().get(name) {
            response = response.header(name, value)
        }
    }
    // Backpressure instead of a second full copy of the response.
    response
        .body(Body::from_stream(upstream.bytes_stream()))
        .map_err(|_| Error::Status(StatusCode::BAD_GATEWAY))
}
