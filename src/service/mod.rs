//! Service launchers
//! 
//! 本模块提供了 Shadowsocks 各种服务的启动器，包括本地客户端、服务器和管理器

pub mod genkey;
#[cfg(feature = "local")]
pub mod local;
#[cfg(feature = "manager")]
pub mod manager;
#[cfg(feature = "server")]
pub mod server;
