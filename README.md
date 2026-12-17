# nestrs-jwt

JWT service registration for Nest Rust.

[Workspace and examples](../../README.md)

## Module imports

Use `#[Module(imports = [JwtModule])]` to inject an unconfigured `JwtService` and
supply keys per sign/verify call. No signing secret is installed by the bare import.
For a module-level secret or key supplier, use `JwtModule::register(options)` in
the same `imports` list instead.

## Verify a third-party ES256 access token

Call `JwtService::verifyAccessTokenEs256` with the compact token, a trusted
issuer's public JWKS as `serde_json::Value`, and
`JwtEs256AccessTokenOptions { issuer, audience }`. The method requires
an ES256 access-token header, a unique matching P-256 signing key, a valid
signature, and valid issuer, audience, subject, and expiration claims.
It checks `nbf` if present and uses five seconds of clock tolerance.

Configure the issuer, audience and JWKS source independently of the token.
The caller is responsible for obtaining and refreshing the JWKS, handling
active key rotation, and checking application authorization or live sessions.
Existing `sign`, `verify` and provider behavior is unchanged.
