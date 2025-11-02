//! Shadowsocks 核心库
//! 
//! 本 crate 提供了 Shadowsocks 协议的核心功能，包括配置、中继、管理器等

#![crate_type = "lib"]

pub use self::{
    config::{ManagerAddr, ServerAddr, ServerConfig},
    manager::{ManagerClient, ManagerListener},
    relay::{
        tcprelay::{proxy_listener::ProxyListener, proxy_stream::ProxyClientStream},
        udprelay::proxy_socket::ProxySocket,
    },
};

pub use shadowsocks_crypto as crypto;

pub mod config;
pub mod context;
pub mod dns_resolver;
pub mod manager;
pub mod net;
pub mod plugin;
pub mod relay;
mod security;
