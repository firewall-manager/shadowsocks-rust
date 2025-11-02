//! 网络封装模块
//!
//! 为满足 Shadowsocks 特定需求而封装的网络类型和功能

use std::net::SocketAddr;

#[cfg(unix)]
pub use self::sys::uds::{UnixListener, UnixStream};
pub use self::{
    option::{AcceptOpts, ConnectOpts, TcpSocketOpts, UdpSocketOpts},
    sys::{IpStackCapabilities, get_ip_stack_capabilities, set_tcp_fastopen, socket_bind_dual_stack},
    tcp::{TcpListener, TcpStream},
    udp::UdpSocket,
};

mod option;
mod sys;
pub mod tcp;
pub mod udp;

/// 地址族类型
/// 
/// 对应 `AF_INET` 和 `AF_INET6`
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddrFamily {
    /// IPv4 地址族 (`AF_INET`)
    Ipv4,
    /// IPv6 地址族 (`AF_INET6`)
    Ipv6,
}

impl From<&SocketAddr> for AddrFamily {
    fn from(addr: &SocketAddr) -> Self {
        match *addr {
            SocketAddr::V4(..) => Self::Ipv4,
            SocketAddr::V6(..) => Self::Ipv6,
        }
    }
}

impl From<SocketAddr> for AddrFamily {
    fn from(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(..) => Self::Ipv4,
            SocketAddr::V6(..) => Self::Ipv6,
        }
    }
}

/// 检查 `SocketAddr` 是否可用于创建双栈套接字
/// 
/// 双栈套接字可以同时处理 IPv4 和 IPv6 连接
/// 
/// # 参数
/// - `addr`: 要检查的套接字地址
/// 
/// # 返回值
/// - `true`: 可用于创建双栈套接字（IPv6 未指定地址或 IPv4 映射地址）
/// - `false`: 不可用于创建双栈套接字
/// 
/// # 逻辑
/// 只有 IPv6 的未指定地址（::）或 IPv4 映射的 IPv6 地址（::ffff:x.x.x.x）可以创建双栈套接字
pub fn is_dual_stack_addr(addr: &SocketAddr) -> bool {
    if let SocketAddr::V6(ref v6) = *addr {
        let ip = v6.ip();
        ip.is_unspecified() || ip.to_ipv4_mapped().is_some()
    } else {
        false
    }
}
