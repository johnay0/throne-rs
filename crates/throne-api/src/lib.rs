//! The Throne API of Throne 1.4.5 (`src/api/remote`): wire protocol v1 ([`protocol`]), the JSON request and
//! response ([`message`]) and the TCP server ([`server`]). thronectl and ThroneForAndroid talk to it.

pub mod message;
pub mod protocol;
pub mod server;

pub use message::{Request, Response};
pub use server::{Handler, ServerConfig, serve};
