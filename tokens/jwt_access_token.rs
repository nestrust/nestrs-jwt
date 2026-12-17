//! Verify ES256 access tokens signed by a configured external issuer.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, errors::ErrorKind};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use super::JwtServiceError;

/// Trusted verification settings configured by the resource server, not the token.
#[derive(Debug, Clone)]
pub struct JwtEs256AccessTokenOptions {
    pub issuer: String,
    pub audience: String,
}

#[derive(Deserialize)]
struct ProtectedHeader {
    alg: Algorithm,
    typ: String,
    kid: String,
    #[serde(flatten)]
    extensions: Map<String, Value>,
}

pub(super) fn verify<T: DeserializeOwned>(
    token: &str,
    jwks: &Value,
    options: &JwtEs256AccessTokenOptions,
) -> Result<T, JwtServiceError> {
    let invalid_token = || jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken);
    let invalid_key = || jsonwebtoken::errors::Error::from(ErrorKind::InvalidEcdsaKey);
    if options.issuer.trim().is_empty() || options.audience.trim().is_empty() {
        return Err(invalid_token().into());
    }

    let compact_header = token.split_once('.').ok_or_else(invalid_token)?.0;
    let header: ProtectedHeader = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(compact_header)
            .map_err(|_| invalid_token())?,
    )
    .map_err(|_| invalid_token())?;
    if header.alg != Algorithm::ES256 {
        return Err(jsonwebtoken::errors::Error::from(ErrorKind::InvalidAlgorithm).into());
    }
    if header.kid.is_empty()
        || !(header.typ.eq_ignore_ascii_case("at+jwt")
            || header.typ.eq_ignore_ascii_case("application/at+jwt"))
        || header.extensions.contains_key("crit")
        || header.extensions.contains_key("b64")
    {
        return Err(invalid_token().into());
    }

    let mut matching = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(invalid_key)?
        .iter()
        .filter(|entry| entry.get("kid").and_then(Value::as_str) == Some(header.kid.as_str()));
    let entry = matching.next().ok_or_else(invalid_key)?;
    if matching.next().is_some()
        || entry.get("kty").and_then(Value::as_str) != Some("EC")
        || entry.get("crv").and_then(Value::as_str) != Some("P-256")
        || entry.get("d").is_some()
        || entry
            .get("alg")
            .is_some_and(|v| v.as_str() != Some("ES256"))
        || entry.get("use").is_some_and(|v| v.as_str() != Some("sig"))
        || entry.get("key_ops").is_some_and(|v| {
            !v.as_array()
                .is_some_and(|ops| ops.len() == 1 && ops[0].as_str() == Some("verify"))
        })
    {
        return Err(invalid_key().into());
    }
    let component = |name| -> Result<&str, jsonwebtoken::errors::Error> {
        let value = entry
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(invalid_key)?;
        let bytes = URL_SAFE_NO_PAD.decode(value).map_err(|_| invalid_key())?;
        if bytes.len() != 32 {
            return Err(invalid_key());
        }
        Ok(value)
    };
    let key = DecodingKey::from_ec_components(component("x")?, component("y")?)?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.leeway = 5;
    validation.validate_nbf = true;
    validation.set_issuer(&[&options.issuer]);
    validation.set_audience(&[&options.audience]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

    let claims = decode::<Value>(token, &key, &validation)?.claims;
    if claims.get("iss").and_then(Value::as_str) != Some(options.issuer.as_str())
        || claims.get("exp").and_then(Value::as_u64).is_none()
        || !claims
            .get("sub")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
    {
        return Err(invalid_token().into());
    }
    if ["nbf", "iat"].iter().any(|claim| {
        claims
            .get(claim)
            .is_some_and(|value| value.as_u64().is_none())
    }) {
        return Err(invalid_token().into());
    }
    Ok(serde_json::from_value(claims)?)
}
