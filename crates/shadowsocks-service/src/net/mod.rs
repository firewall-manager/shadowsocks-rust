//! Shadowsocks 服务网络工具
//! 
//! 本模块提供了网络相关的工具和抽象，包括流量统计、监控套接字等

pub use self::{flow::FlowStat, mon_socket::MonProxySocket, mon_stream::MonProxyStream};

pub mod flow;
#[cfg(target_os = "macos")]
pub mod launch_activate_socket;
pub mod mon_socket;
pub mod mon_stream;
pub mod packet_window;
pub mod utils;

/// UDP 关联的发送队列包大小
/// 
/// 用于控制每个 UDP 关联的发送缓冲区大小
pub const UDP_ASSOCIATION_SEND_CHANNEL_SIZE: usize = 1024;

/// UDP 关联管理器的保活通道大小
/// 
/// 用于管理 UDP 关联的保活信号通道
pub const UDP_ASSOCIATION_KEEP_ALIVE_CHANNEL_SIZE: usize = 64;
