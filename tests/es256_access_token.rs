use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, get_current_timestamp};
use nest_core::{
    Module, NestFactory, NestFactoryOptions, injector::instance_wrapper::InjectionToken,
    interfaces::NativeModule,
};
use nest_jwt::{JwtEs256AccessTokenOptions, JwtModule, JwtService};
use serde_json::{Value, json};

use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};

struct Fixture {
    current: Vec<u8>,
    rotated: Vec<u8>,
    jwks: Value,
}

fn fixture() -> Fixture {
    fn make_key(kid: &str) -> (Vec<u8>, Value) {
        let random = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .unwrap();
        let public = key.public_key().as_ref();
        assert_eq!(public.len(), 65);
        assert_eq!(public[0], 4);
        (
            pkcs8.as_ref().to_vec(),
            json!({
                "kty":"EC", "crv":"P-256", "kid":kid, "alg":"ES256", "use":"sig",
                "key_ops":["verify"], "x": URL_SAFE_NO_PAD.encode(&public[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&public[33..])
            }),
        )
    }
    let (current, key1) = make_key("test-k1");
    let (rotated, key2) = make_key("test-k2");
    Fixture {
        current,
        rotated,
        jwks: json!({"keys":[key1,key2]}),
    }
}

fn opts() -> JwtEs256AccessTokenOptions {
    JwtEs256AccessTokenOptions {
        issuer: "https://issuer.example.test/realms/demo".into(),
        audience: "urn:business-api".into(),
    }
}

fn claims() -> Value {
    let now = get_current_timestamp();
    json!({"iss": opts().issuer, "aud": opts().audience, "sub": "demo-user",
           "iat": now, "nbf": now, "exp": now + 360, "client_id": "demo-ui"})
}

fn token(payload: &Value, typ: &str, kid: Option<&str>, der: &[u8]) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some(typ.into());
    header.kid = kid.map(str::to_owned);
    encode(&header, payload, &EncodingKey::from_ec_der(der)).unwrap()
}

fn verify(compact: &str, jwks: &Value, options: &JwtEs256AccessTokenOptions) -> bool {
    JwtService::default()
        .verifyAccessTokenEs256::<Value>(compact, jwks, options)
        .is_ok()
}

#[test]
fn valid_es256_access_token_uses_matching_active_key_after_rotation() {
    let fixture = fixture();
    let current = fixture.current.as_slice();
    let payload = claims();
    for (typ, kid, pem) in [
        ("at+jwt", "test-k1", current),
        ("Application/AT+JWT", "test-k2", fixture.rotated.as_slice()),
    ] {
        let decoded: Value = JwtService::default()
            .verifyAccessTokenEs256(
                &token(&payload, typ, Some(kid), pem),
                &fixture.jwks,
                &opts(),
            )
            .unwrap();
        assert_eq!(decoded, payload);
    }
    let mut multiple_audiences = payload;
    multiple_audiences["aud"] = json!(["urn:other", opts().audience]);
    assert!(verify(
        &token(&multiple_audiences, "at+jwt", Some("test-k1"), current),
        &fixture.jwks,
        &opts()
    ));
}

#[test]
fn wrong_issuer_audience_type_key_or_algorithm_are_rejected() {
    let fixture = fixture();
    let current = fixture.current.as_slice();
    let payload = claims();
    for (typ, kid, pem) in [
        ("JWT", Some("test-k1"), current),
        ("at+jwt", None, current),
        ("at+jwt", Some("unknown"), current),
        ("at+jwt", Some("test-k2"), current),
    ] {
        assert!(!verify(
            &token(&payload, typ, kid, pem),
            &fixture.jwks,
            &opts()
        ));
    }
    let compact = token(&payload, "at+jwt", Some("test-k1"), current);
    let mut settings = opts();
    settings.issuer = "https://other.example.test".into();
    assert!(!verify(&compact, &fixture.jwks, &settings));
    let mut settings = opts();
    settings.audience = "urn:other-api".into();
    assert!(!verify(&compact, &fixture.jwks, &settings));
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some("at+jwt".into());
    header.kid = Some("test-k1".into());
    let non_es256 = encode(&header, &payload, &EncodingKey::from_secret(b"test only")).unwrap();
    assert!(!verify(&non_es256, &fixture.jwks, &opts()));
}

#[test]
fn invalid_claims_and_unusable_jwks_fail_closed() {
    let fixture = fixture();
    let current = fixture.current.as_slice();
    let now = get_current_timestamp();
    for (name, value) in [
        ("exp", json!(now - 60)),
        ("nbf", json!(now + 60)),
        ("nbf", json!("not-a-date")),
        ("sub", json!("")),
        ("iat", Value::Null),
    ] {
        let mut payload = claims();
        payload[name] = value;
        assert!(
            !verify(
                &token(&payload, "at+jwt", Some("test-k1"), current),
                &fixture.jwks,
                &opts()
            ),
            "{name}"
        );
    }
    for name in ["iss", "aud", "exp", "sub"] {
        let mut payload = claims();
        payload.as_object_mut().unwrap().remove(name);
        assert!(
            !verify(
                &token(&payload, "at+jwt", Some("test-k1"), current),
                &fixture.jwks,
                &opts()
            ),
            "{name}"
        );
    }
    let compact = token(&claims(), "at+jwt", Some("test-k1"), current);
    for (name, value) in [
        ("kty", json!("RSA")),
        ("crv", json!("P-384")),
        ("x", json!("AA")),
        ("alg", json!("ES384")),
        ("use", json!("enc")),
        ("key_ops", json!(["sign"])),
        ("d", Value::Null),
    ] {
        let mut jwks = fixture.jwks.clone();
        jwks["keys"][0][name] = value;
        assert!(!verify(&compact, &jwks, &opts()), "{name}");
    }
    let jwks = fixture.jwks;
    let duplicated = json!({"keys":[jwks["keys"][0],jwks["keys"][0]]});
    assert!(!verify(&compact, &duplicated, &opts()));
}

#[Module(imports = [JwtModule])]
#[derive(Default)]
struct JwtTestApp;

#[tokio::test]
async fn verify_es256_through_native_jwt_module() {
    let context = NestFactory::createApplicationContext(
        &JwtTestApp::definition(),
        NestFactoryOptions::default(),
    )
    .await
    .unwrap();
    let jwt = context
        .get(&InjectionToken::of::<JwtService>(), None)
        .unwrap()
        .one()
        .unwrap()
        .downcast::<JwtService>()
        .unwrap();
    let fixture = fixture();
    let compact = token(&claims(), "at+jwt", Some("test-k1"), &fixture.current);
    let result: Value = jwt
        .verifyAccessTokenEs256(&compact, &fixture.jwks, &opts())
        .unwrap();
    assert_eq!(result["sub"], "demo-user");
    context.close(None).await.unwrap();
}
