//! Shadowsocks service command line utilities
//! 
//! 本模块提供了 Shadowsocks 服务端的命令行工具入口和公共模块定义

pub mod allocator;
pub mod config;
#[cfg(unix)]
pub mod daemonize;
pub mod error;
#[cfg(feature = "logging")]
pub mod logging;
pub mod monitor;
pub mod password;
pub mod service;
pub mod sys;
pub mod vparser;

/// Build timestamp in UTC
/// 构建时间戳（UTC 时间）
pub const BUILD_TIME: &str = build_time::build_time_utc!();

/// shadowsocks version
/// Shadowsocks 版本号
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
