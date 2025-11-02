//! Signal monitor
//! 
//! 本模块提供了信号监控功能，用于监听系统信号并优雅地关闭服务

#[cfg(unix)]
#[path = "unix.rs"]
mod imp;

#[cfg(windows)]
#[path = "windows.rs"]
mod imp;

#[cfg(not(any(windows, unix)))]
#[path = "other.rs"]
mod imp;

pub use self::imp::create_signal_monitor;
