//! Rust port of `@nestjs/jwt`.
//!
//! Source baseline: `jwt-upstream` package `@nestjs/jwt` 11.0.2.
//!
//! Upstream NestJS delegates JWT signing, verification, and decoding to the npm
//! `jsonwebtoken` package. This crate keeps the same module/provider/service
//! surface traceable while replacing that dependency with Rust's established
//! `jsonwebtoken` crate.

#![allow(non_snake_case, non_camel_case_types)]

pub mod interfaces;
mod jwt_access_token;
pub mod jwt_constants;
pub mod jwt_errors;
pub mod jwt_module;
pub mod jwt_providers;
pub mod jwt_service;

pub use interfaces::{
    GetSecretKeyResult, JwtModuleAsyncOptions, JwtModuleOptions, JwtOptionsFactory,
    JwtSecretRequestType, JwtSignOptions, JwtVerifyOptions,
};
pub use jsonwebtoken::errors::{Error as JsonWebTokenError, ErrorKind};
pub use jwt_access_token::JwtEs256AccessTokenOptions;
pub use jwt_constants::JWT_MODULE_OPTIONS;
pub use jwt_errors::{JwtServiceError, WrongSecretProviderError};
pub use jwt_module::{DynamicModule, JwtModule, Provider, ProviderKind};
pub use jwt_providers::createJwtProvider;
pub use jwt_service::{JwtPayload, JwtService};
