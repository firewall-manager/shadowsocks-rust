//! Shadowsocks 服务器管理器
//!
//! 用于管理多个中继服务器的服务
//! 
//! 参考文档：[Manage Multiple Users](https://github.com/shadowsocks/shadowsocks/wiki/Manage-Multiple-Users)

pub use self::{client::ManagerClient, listener::ManagerListener};

pub mod client;
pub mod datagram;
pub mod error;
pub mod listener;
pub mod protocol;
