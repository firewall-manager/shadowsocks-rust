//! Command line argument validator
//! 
//! 本模块提供了命令行参数的验证和解析功能，用于将字符串参数转换为相应的类型

#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};

#[cfg(any(feature = "local-tun", feature = "local-fake-dns"))]
use ipnet::IpNet;
#[cfg(feature = "local-redir")]
use shadowsocks_service::config::RedirType;
#[cfg(feature = "local-dns")]
use shadowsocks_service::local::dns::NameServerAddr;
use shadowsocks_service::{
    config::{ManagerServerHost, ManagerServerMode},
    shadowsocks::{ManagerAddr, ServerAddr, ServerConfig, crypto::CipherKind, relay::socks5::Address},
};

/// 宏定义：创建参数解析函数
/// 
/// 为给定的类型生成一个解析函数，用于将字符串参数转换为目标类型
/// 
/// # 参数
/// - `$name`: 函数名称
/// - `$ty`: 目标类型
/// - `$help`: 解析失败时的帮助信息
macro_rules! value_parser_type {
    ($name:ident, $ty:ty, $help:expr) => {
        /// 解析字符串为指定类型
        /// 
        /// # 参数
        /// - `v`: 待解析的字符串
        /// 
        /// # 返回值
        /// - `Ok($ty)`: 解析成功
        /// - `Err(String)`: 解析失败，返回帮助信息
        pub fn $name(v: &str) -> Result<$ty, String> {
            match v.parse::<$ty>() {
                Ok(t) => Ok(t),
                Err(..) => Err($help.to_owned()),
            }
        }
    };
}

/// 解析服务器地址（ip:port 或 domain:port）
value_parser_type!(parse_server_addr, ServerAddr, "should be either ip:port or domain:port");
/// 解析 IP 地址（IPv4 或 IPv6）
value_parser_type!(parse_ip_addr, IpAddr, "should be a valid IPv4 or IPv6 address");
/// 解析套接字地址（ip:port）
value_parser_type!(parse_socket_addr, SocketAddr, "should be ip:port");
/// 解析地址（ip:port 或 domain:port）
value_parser_type!(parse_address, Address, "should be either ip:port or domain:port");
/// 解析管理器地址（ip:port, domain:port 或 unix socket 路径）
value_parser_type!(
    parse_manager_addr,
    ManagerAddr,
    "should be either ip:port, domain:port or /path/to/unix.sock"
);
/// 解析管理器服务器主机
value_parser_type!(parse_manager_server_host, ManagerServerHost, "invalid server-host");
/// 解析管理器服务器模式（builtin 或 standalone）
value_parser_type!(
    parse_manager_server_mode,
    ManagerServerMode,
    "should be \"builtin\" or \"standalone\""
);
/// 解析名称服务器地址（ip:port 或 unix socket 路径）
#[cfg(feature = "local-dns")]
value_parser_type!(
    parse_name_server_addr,
    NameServerAddr,
    "should be either ip:port or a path to unix domain socket"
);
/// 解析加密方法类型
value_parser_type!(parse_cipher_kind, CipherKind, "invalid cipher");

/// 解析服务器 URL（SIP002 格式）
/// 
/// # 参数
/// - `v`: SIP002 格式的 URL 字符串
/// 
/// # 返回值
/// - `Ok(ServerConfig)`: 解析成功
/// - `Err(String)`: 解析失败，返回错误信息
/// 
/// # 逻辑
/// 使用 `ServerConfig::from_url` 解析 SIP002 格式的 URL
pub fn parse_server_url(v: &str) -> Result<ServerConfig, String> {
    match ServerConfig::from_url(v) {
        Ok(t) => Ok(t),
        Err(..) => Err("should be SIP002 (https://shadowsocks.org/doc/sip002.html) format".to_owned()),
    }
}

/// 解析 IP 网络地址（CIDR 格式）
/// 
/// # 参数
/// - `v`: CIDR 格式的 IP 网络地址字符串，如 "10.1.2.3/24"
/// 
/// # 返回值
/// - `Ok(IpNet)`: 解析成功
/// - `Err(String)`: 解析失败，返回错误信息
#[cfg(any(feature = "local-tun", feature = "local-fake-dns"))]
pub fn parse_ipnet(v: &str) -> Result<IpNet, String> {
    match v.parse::<IpNet>() {
        Err(..) => Err("should be a CIDR address like 10.1.2.3/24".to_owned()),
        Ok(n) => Ok(n),
    }
}

/// 解析重定向类型
#[cfg(feature = "local-redir")]
value_parser_type!(parse_redir_type, RedirType, "invalid redir-type");
