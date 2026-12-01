pub(crate) mod buffer;
pub mod capsule;
pub mod cli;
pub mod cloudflare;
pub mod config;
pub mod dns;
pub mod egress;
pub mod h2;
pub mod h3;
pub mod hooks;
pub mod http1;
pub mod http_proxy;
pub mod huffman;
pub mod keys;
pub mod logging;
pub mod masque;
pub mod portfw;
pub mod qpack;
pub mod socks5;
pub mod tcp;
pub mod tun;
pub mod tunnel;
pub mod udp;
pub mod varint;

use std::error::Error;

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub const USER_AGENT: &str = "carp/0.1.0";
