//! Interpret identity challenges without logging the token response or its secrets.
use anyhow::{Result, bail};
use reqwest::StatusCode;
use serde_json::Value;

use super::field;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LoginChallenge {
    #[error(
        "new device verification required; enter the code sent to your Bitwarden account email in an interactive terminal (or retry login with --email-code)"
    )]
    NewDevice,
    #[error(
        "two-factor authentication required; enter a TOTP code in an interactive terminal (or retry login with --totp)"
    )]
    Totp,
}

impl LoginChallenge {
    pub fn code(self) -> &'static str {
        match self {
            Self::NewDevice => "new_device_verification_required",
            Self::Totp => "totp_required",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "new_device_verification_required" => Some(Self::NewDevice),
            "totp_required" => Some(Self::Totp),
            _ => None,
        }
    }
}

pub(super) fn check(status: StatusCode, value: &Value) -> Result<()> {
    if status.is_success() {
        return Ok(());
    }
    let message = field(value, "errorModel")
        .and_then(|model| field(model, "message"))
        .and_then(Value::as_str);
    let description = value.get("error_description").and_then(Value::as_str);
    let error = value.get("error").and_then(Value::as_str);

    if status == StatusCode::BAD_REQUEST {
        if field(value, "hCaptcha_SiteKey")
            .and_then(Value::as_str)
            .is_some_and(|key| !key.is_empty())
            || field(value, "captchaRequired").and_then(Value::as_bool) == Some(true)
        {
            bail!("server requires CAPTCHA; headless CAPTCHA login is unsupported");
        }
        // The official client recognizes ErrorModel.Message. Also accept the
        // OAuth description used by servers that omit ErrorModel.
        if [message, description].into_iter().flatten().any(|text| {
            text.trim()
                .eq_ignore_ascii_case("new device verification required")
        }) {
            return Err(LoginChallenge::NewDevice.into());
        }
        let providers = field(value, "twoFactorProviders").and_then(Value::as_array);
        let providers2 = field(value, "twoFactorProviders2").and_then(Value::as_object);
        if providers.is_some_and(|p| {
            p.iter()
                .any(|v| v.as_u64() == Some(0) || v.as_str() == Some("0"))
        }) || providers2.is_some_and(|p| p.contains_key("0"))
        {
            return Err(LoginChallenge::Totp.into());
        }
        if providers.is_some_and(|p| !p.is_empty()) || providers2.is_some_and(|p| !p.is_empty()) {
            bail!(
                "account requires an unsupported two-factor method; bw-agent supports authenticator TOTP; use an official client for other methods"
            );
        }
    }

    // Only diagnostic fields are displayed: never serialize the response body,
    // tokens, verification session tokens, provider data, or validation payloads.
    let detail = message
        .or(description)
        .unwrap_or("no error description returned");
    let hint = if error == Some("invalid_grant") {
        "; check your email, master password, verification code, and --server (us/eu/custom)"
    } else {
        ""
    };
    bail!(
        "Bitwarden authentication failed (HTTP {}, {}): {}{}",
        status.as_u16(),
        display_text(error.unwrap_or("unknown_error")),
        display_text(detail),
        hint
    );
}

fn display_text(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(400)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recognizes_official_new_device_responses_and_casing() {
        for body in [
            json!({"error":"device_error","ErrorModel":{"Message":"new device verification required"}}),
            json!({"error":"device_error","errorModel":{"message":"new device verification required"}}),
            json!({"error":"device_error","error_description":"New device verification required"}),
        ] {
            let error = check(StatusCode::BAD_REQUEST, &body).unwrap_err();
            assert_eq!(
                error.downcast_ref::<LoginChallenge>(),
                Some(&LoginChallenge::NewDevice)
            );
        }
    }

    #[test]
    fn only_supported_nonempty_providers_trigger_a_totp_prompt() {
        for body in [
            json!({"TwoFactorProviders":[0]}),
            json!({"twoFactorProviders":["0"]}),
            json!({"TwoFactorProviders2":{"0":null,"7":{}}}),
        ] {
            assert_eq!(
                check(StatusCode::BAD_REQUEST, &body)
                    .unwrap_err()
                    .downcast_ref::<LoginChallenge>(),
                Some(&LoginChallenge::Totp)
            );
        }
        let error = check(
            StatusCode::BAD_REQUEST,
            &json!({"TwoFactorProviders2":{"1":{"Email":"hidden@example.test"}}}),
        )
        .unwrap_err();
        assert!(error.to_string().contains("unsupported two-factor method"));
        assert!(error.downcast_ref::<LoginChallenge>().is_none());
        let body = json!({"TwoFactorProviders":null,"TwoFactorProviders2":{},"captchaRequired":false,"HCaptcha_SiteKey":null,"error":"invalid_grant","error_description":"Username or password is incorrect. Try again."});
        let error = check(StatusCode::BAD_REQUEST, &body).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Username or password is incorrect")
        );
        assert!(error.to_string().contains("--server"));
        assert!(error.downcast_ref::<LoginChallenge>().is_none());
    }

    #[test]
    fn reports_captcha_only_when_required_and_never_challenges_success_or_server_errors() {
        for body in [
            json!({"HCaptcha_SiteKey":"public-site-key"}),
            json!({"captchaRequired":true}),
        ] {
            assert!(
                check(StatusCode::BAD_REQUEST, &body)
                    .unwrap_err()
                    .to_string()
                    .contains("CAPTCHA")
            );
        }
        let body = json!({"TwoFactorProviders2":{"0":null}});
        assert!(check(StatusCode::OK, &body).is_ok());
        assert!(
            check(StatusCode::SERVICE_UNAVAILABLE, &body)
                .unwrap_err()
                .downcast_ref::<LoginChallenge>()
                .is_none()
        );
    }

    #[test]
    fn displays_bounded_diagnostics_without_tokens_or_terminal_controls() {
        let body = json!({"error":"invalid_client","error_description":"description fallback","ErrorModel":{"Message":format!("Client authentication failed.\n\u{1b}\u{202e}{}", "x".repeat(500))},"access_token":"ACCESS-SECRET","refresh_token":"REFRESH-SECRET","SsoEmail2FaSessionToken":"SESSION-SECRET"});
        let error = check(StatusCode::BAD_REQUEST, &body)
            .unwrap_err()
            .to_string();
        assert!(error.contains("HTTP 400, invalid_client"));
        assert!(error.contains("Client authentication failed."));
        assert!(!error.contains("description fallback"));
        assert!(!error.contains("SECRET"));
        assert!(!error.contains(['\n', '\u{1b}', '\u{202e}']));
        assert!(error.len() < 500);
    }
}
