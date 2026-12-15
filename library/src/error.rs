use super::*;
const CODES: [(&str, &str); 34] = [
    ("FirstNameIsEmpty", "User field invalid error"),
    ("LastNameIsEmpty", "User field invalid error"),
    ("SurnameIsEmpty", "User field invalid error"),
    ("NicknameIsEmpty", "User field invalid error"),
    ("BirthdayIsInvalid", "User field invalid error"),
    ("SexIsEmpty", "User field invalid error"),
    ("LanguageIsEmpty", "User field invalid error"),
    ("EmailIsEmpty", "User field invalid error"),
    (
        "DeleteLastAuthMethod",
        "Last authentication method cannot be deleted",
    ),
    ("EmailNotFound", "Email was not found"),
    (
        "EmptyChangeCredentialsAccessForm",
        "ChangeCredentialsAccessForm is empty",
    ),
    ("LoginAlreadyExists", "Login already exists"),
    ("LoginIsEmpty", "Login is empty"),
    (
        "LoginPasswordWasFound",
        "Login password authentication method was found",
    ),
    (
        "LoginPasswordNotFound",
        "Login password authentication method was not found",
    ),
    (
        "OldLoginPasswordNotEquals",
        "Old login password not equals the one sent",
    ),
    (
        "OldPasswordNotEquals",
        "Old password not equals the one sent",
    ),
    (
        "OldSocialIdNotEquals",
        "Old social id not equals the one sent",
    ),
    (
        "RegistrationSaveUserError",
        "Error save user in registration",
    ),
    (
        "RestoreLoginPasswordTokenExpired",
        "Restore login password token was expired",
    ),
    ("SocialMapNotDefined", "Social map not defined"),
    ("SocialNotFound", "Social was not found"),
    ("SocialUserAlreadyExists", "Social user already exists"),
    (
        "SocialUserIdentificationWasNotSuccess",
        "Social user identification process was not success",
    ),
    (
        "SocialUserRegistrationFormExpired",
        "Social user registration form was expired",
    ),
    ("UserIsBanned", "User is banned"),
    ("UserNotEquals", "User not equals"),
    ("UserNotFound", "User was not found"),
    ("UserRefreshTokenExpired", "User refresh token was expired"),
    (
        "UserRefreshTokenNotFound",
        "User refresh token was not found",
    ),
    ("EmailNotUnique", "Email already exists"),
    ("SocialIdNotFound", "Social user was not found"),
    ("PasswordIsEmpty", "Password is empty"),
    ("NicknameAlreadyExists", "Nickname already exists"),
];
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
pub enum Error {
    Status(StatusCode),
    Code(usize),
    Input,
    Mail,
    Busy,
    Storage,
    InternalAuth,
    WrongProof,
}
pub fn bad() -> Error {
    Error::Input
}
pub fn denied() -> Error {
    Error::Status(StatusCode::FORBIDDEN)
}
pub fn invalid() -> Error {
    Error::Status(StatusCode::UNAUTHORIZED)
}
impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        if let Some(db) = e.as_database_error() {
            if db.is_unique_violation() {
                return match db.constraint().unwrap_or("") {
                    "login_password_login_key" => Self::Code(11),
                    "app_user_nick_name_key" => Self::Code(33),
                    "app_email_verified_address_key" => Self::Code(30),
                    "login_password_user_id_key" => Self::Code(13),
                    c if c.starts_with("social_") => Self::Code(22),
                    _ => bad(),
                };
            }
            if db.code().is_some_and(|s| s.starts_with("22")) {
                return bad();
            }
        }
        match e {
            sqlx::Error::RowNotFound => Error::Code(27),
            _ => Self::Storage,
        }
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        match self {
            Self::Status(s) => s.into_response(),
            Self::Code(c) => {
                let Some((reason, message)) = CODES.get(c) else {
                    return bad().into_response();
                };
                let s = match c {
                    9 => StatusCode::NOT_ACCEPTABLE,
                    13..=17 | 28 | 29 => StatusCode::FORBIDDEN,
                    27 => StatusCode::UNAUTHORIZED,
                    _ => StatusCode::BAD_REQUEST,
                };
                (
                    s,
                    Json(json!({"message":message,"code":c,"codeReason":reason})),
                )
                    .into_response()
            }
            Self::WrongProof => (StatusCode::FORBIDDEN,Json(json!({"message":"User was not found by login and password","code":-1,"codeReason":null}))).into_response(),
            Self::Input => (
                StatusCode::BAD_REQUEST,
                Json(json!({"message":"Invalid or duplicate input"})),
            )
                .into_response(),
            Self::Mail => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"message":"Email transport unavailable. Try again later."})),
            )
                .into_response(),
            Self::Busy | Self::Storage => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Self::InternalAuth => (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error":"invalid_internal_credentials"})),
            )
                .into_response(),
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
