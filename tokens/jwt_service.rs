//! Port map for upstream `lib/jwt.service.ts`.

use crate::tokens::interfaces::{
    GetSecretKeyResult, JwtModuleOptions, JwtRuntimeOptions, JwtSecretRequestType, JwtSignOptions,
    JwtVerifyOptions,
};
use crate::tokens::jwt_access_token::{self, JwtEs256AccessTokenOptions};
use crate::tokens::jwt_errors::JwtServiceError;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, decode, decode_header, encode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

pub type JwtPayload = Value;

#[derive(Debug, Clone, Default)]
pub struct JwtService {
    options: JwtModuleOptions,
}

impl JwtService {
    pub fn new(options: JwtModuleOptions) -> Self {
        Self { options }
    }

    pub fn sign<T: Serialize>(
        &self,
        payload: T,
        options: Option<JwtSignOptions>,
    ) -> Result<String, JwtServiceError> {
        let payload = serde_json::to_value(payload)?;
        let sign_options = self.mergeJwtSignOptions(options.clone());
        self.ensure_string_payload_options_allowed(&payload, &sign_options)?;
        let secret = self.getSecretKey(
            &payload,
            options
                .as_ref()
                .map(|options| JwtRuntimeOptions::Sign(options.clone())),
            "privateKey",
            JwtSecretRequestType::SIGN,
        )?;

        encode(
            &self.header_from_sign_options(&sign_options),
            &self.payload_with_registered_claims(payload, &sign_options),
            &self.encoding_key(&secret)?,
        )
        .map_err(Into::into)
    }

    pub async fn signAsync<T: Serialize>(
        &self,
        payload: T,
        options: Option<JwtSignOptions>,
    ) -> Result<String, JwtServiceError> {
        self.sign(payload, options)
    }

    pub fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
        options: Option<JwtVerifyOptions>,
    ) -> Result<T, JwtServiceError> {
        let verify_options = self.mergeJwtVerifyOptions(options.clone());
        let token_value = Value::String(token.to_string());
        let secret = self.getSecretKey(
            &token_value,
            options
                .as_ref()
                .map(|options| JwtRuntimeOptions::Verify(options.clone())),
            "publicKey",
            JwtSecretRequestType::VERIFY,
        )?;

        decode::<T>(
            token,
            &self.decoding_key(&secret)?,
            &verify_options.validation,
        )
        .map(|data| data.claims)
        .map_err(Into::into)
    }

    pub async fn verifyAsync<T: DeserializeOwned>(
        &self,
        token: &str,
        options: Option<JwtVerifyOptions>,
    ) -> Result<T, JwtServiceError> {
        self.verify(token, options)
    }

    /// Verify an ES256 access token using the trusted issuer's public JWKS.
    ///
    /// Configure the expected issuer and audience independently of the token.
    /// Fetch or rotate the JWKS from a configured source; this method never
    /// follows token-supplied URLs. It verifies the token, not a user's live
    /// session or the caller's authorization policy.
    pub fn verifyAccessTokenEs256<T: DeserializeOwned>(
        &self,
        token: &str,
        jwks: &Value,
        options: &JwtEs256AccessTokenOptions,
    ) -> Result<T, JwtServiceError> {
        jwt_access_token::verify(token, jwks, options)
    }

    pub fn decode<T: DeserializeOwned>(&self, token: &str) -> Result<T, JwtServiceError> {
        let mut parts = token.split('.');
        let Some(header) = parts.next() else {
            return Err(jsonwebtoken::errors::Error::from(
                jsonwebtoken::errors::ErrorKind::InvalidToken,
            )
            .into());
        };
        let Some(claims) = parts.next() else {
            return Err(jsonwebtoken::errors::Error::from(
                jsonwebtoken::errors::ErrorKind::InvalidToken,
            )
            .into());
        };
        let Some(signature) = parts.next() else {
            return Err(jsonwebtoken::errors::Error::from(
                jsonwebtoken::errors::ErrorKind::InvalidToken,
            )
            .into());
        };
        if parts.next().is_some() || header.is_empty() || claims.is_empty() || signature.is_empty()
        {
            return Err(jsonwebtoken::errors::Error::from(
                jsonwebtoken::errors::ErrorKind::InvalidToken,
            )
            .into());
        }

        let header = decode_header(token)?;
        let mut validation =
            crate::tokens::interfaces::jwt_module_options_interface::default_validation(header.alg);
        validation.insecure_disable_signature_validation();
        let decoded = decode::<T>(token, &DecodingKey::from_secret(&[]), &validation)?;
        Ok(decoded.claims)
    }

    fn mergeJwtSignOptions(&self, options: Option<JwtSignOptions>) -> JwtSignOptions {
        let mut merged = self.options.signOptions.clone().unwrap_or_default();
        if let Some(options) = options {
            if options.algorithm != JwtSignOptions::default().algorithm {
                merged.algorithm = options.algorithm;
            }
            if options.key_id.is_some() {
                merged.key_id = options.key_id;
            }
            if options.typ.is_some() {
                merged.typ = options.typ;
            }
            if options.content_type.is_some() {
                merged.content_type = options.content_type;
            }
            if options.expiresIn.is_some() {
                merged.expiresIn = options.expiresIn;
            }
            if options.notBefore.is_some() {
                merged.notBefore = options.notBefore;
            }
            if options.audience.is_some() {
                merged.audience = options.audience;
            }
            if options.issuer.is_some() {
                merged.issuer = options.issuer;
            }
            if options.subject.is_some() {
                merged.subject = options.subject;
            }
            if options.jwtid.is_some() {
                merged.jwtid = options.jwtid;
            }
        }
        merged.secret = None;
        merged.privateKey = None;
        merged
    }

    fn mergeJwtVerifyOptions(&self, options: Option<JwtVerifyOptions>) -> JwtVerifyOptions {
        let mut merged = self.options.verifyOptions.clone().unwrap_or_default();
        if let Some(options) = options {
            merged.validation = options.validation;
        }
        merged.secret = None;
        merged.publicKey = None;
        merged
    }

    fn overrideSecretFromOptions(&self, mut secret: GetSecretKeyResult) -> GetSecretKeyResult {
        if let Some(secret_or_private_key) = &self.options.secretOrPrivateKey {
            secret = secret_or_private_key.clone();
        }
        secret
    }

    fn getSecretKey(
        &self,
        token_or_payload: &Value,
        options: Option<JwtRuntimeOptions>,
        key: &str,
        secret_request_type: JwtSecretRequestType,
    ) -> Result<GetSecretKeyResult, JwtServiceError> {
        let from_provider = self
            .options
            .secretOrKeyProvider
            .map(|provider| provider(secret_request_type, token_or_payload, options.as_ref()));

        let secret = from_provider
            .or_else(|| match &options {
                Some(JwtRuntimeOptions::Sign(options)) => options.secret.clone(),
                Some(JwtRuntimeOptions::Verify(options)) => options.secret.clone(),
                None => None,
            })
            .or_else(|| self.options.secret.clone())
            .or_else(|| match (&options, key) {
                (Some(JwtRuntimeOptions::Sign(options)), "privateKey") => {
                    options.privateKey.clone()
                }
                (Some(JwtRuntimeOptions::Verify(options)), "publicKey") => {
                    options.publicKey.clone()
                }
                _ => None,
            })
            .or_else(|| match key {
                "privateKey" => self.options.privateKey.clone(),
                "publicKey" => self.options.publicKey.clone(),
                _ => None,
            })
            .ok_or(JwtServiceError::MissingSecret)?;

        Ok(self.overrideSecretFromOptions(secret))
    }

    fn ensure_string_payload_options_allowed(
        &self,
        payload: &Value,
        sign_options: &JwtSignOptions,
    ) -> Result<(), JwtServiceError> {
        if !payload.is_string() {
            return Ok(());
        }

        let disallowed = sign_options.option_keys();
        if disallowed.is_empty() {
            Ok(())
        } else {
            Err(JwtServiceError::PayloadStringWithSignOptions(
                disallowed.join(", "),
            ))
        }
    }

    fn header_from_sign_options(&self, sign_options: &JwtSignOptions) -> Header {
        let mut header = Header::new(sign_options.algorithm);
        header.kid = sign_options.key_id.clone();
        header.typ = sign_options.typ.clone();
        header.cty = sign_options.content_type.clone();
        header
    }

    fn payload_with_registered_claims(
        &self,
        payload: Value,
        sign_options: &JwtSignOptions,
    ) -> Value {
        let mut object = match payload {
            Value::Object(object) => object,
            other => {
                let mut object = Map::new();
                object.insert("payload".to_string(), other);
                object
            }
        };

        if let Some(exp) = sign_options.expiresIn {
            object.insert("exp".to_string(), Value::from(exp));
        }
        if let Some(nbf) = sign_options.notBefore {
            object.insert("nbf".to_string(), Value::from(nbf));
        }
        if let Some(aud) = &sign_options.audience {
            object.insert("aud".to_string(), aud.clone());
        }
        if let Some(iss) = &sign_options.issuer {
            object.insert("iss".to_string(), Value::String(iss.clone()));
        }
        if let Some(sub) = &sign_options.subject {
            object.insert("sub".to_string(), Value::String(sub.clone()));
        }
        if let Some(jti) = &sign_options.jwtid {
            object.insert("jti".to_string(), Value::String(jti.clone()));
        }

        Value::Object(object)
    }

    fn encoding_key(&self, secret: &GetSecretKeyResult) -> Result<EncodingKey, JwtServiceError> {
        match secret {
            GetSecretKeyResult::Secret(value) => Ok(EncodingKey::from_secret(value)),
            GetSecretKeyResult::PrivateKey(value) => {
                EncodingKey::from_rsa_pem(value).map_err(Into::into)
            }
            GetSecretKeyResult::PublicKey(value) => {
                EncodingKey::from_rsa_pem(value).map_err(Into::into)
            }
        }
    }

    fn decoding_key(&self, secret: &GetSecretKeyResult) -> Result<DecodingKey, JwtServiceError> {
        match secret {
            GetSecretKeyResult::Secret(value) => Ok(DecodingKey::from_secret(value)),
            GetSecretKeyResult::PrivateKey(value) => {
                DecodingKey::from_rsa_pem(value).map_err(Into::into)
            }
            GetSecretKeyResult::PublicKey(value) => {
                DecodingKey::from_rsa_pem(value).map_err(Into::into)
            }
        }
    }
}
