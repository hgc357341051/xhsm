//! Swappable crypto engines. Bindings and apps use keys + free functions;
//! engines exist so tests / future backends can inject alternate implementations
//! without changing the PHP surface.

mod sm2;
mod sm3;
mod sm4;

pub use sm2::{DefaultSm2Engine, Sm2Engine};
pub use sm3::{DefaultSm3Engine, Sm3Engine};
pub use sm4::{DefaultSm4Engine, Sm4Engine};
