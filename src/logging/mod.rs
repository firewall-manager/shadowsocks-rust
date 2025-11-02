//! Logging facilities
//! 
//! 本模块提供了日志初始化功能，支持 log4rs 和 tracing 两种日志框架

use std::path::Path;

use log::warn;

use crate::config::LogConfig;

mod log4rs;
mod tracing;

/// Initialize [log4rs](https://crates.io/crates/log4rs) from yaml configuration file
/// 
/// 从 YAML 配置文件初始化 log4rs 日志系统
/// 
/// # 参数
/// - `path`: YAML 配置文件路径
/// 
/// # 注意
/// 此函数会显示警告信息，提示 log4rs 不支持 tracing 框架，将来可能会被移除
pub fn init_with_file<P>(path: P)
where
    P: AsRef<Path>,
{
    log4rs::init_with_file(path);

    warn!(
        "log4rs doesn't support the tracing (https://crates.io/crates/tracing) framework, 
         so it would be removed in the future. Consider configure logging with RUST_LOG environment variable. 
         Check more configuration detail in https://docs.rs/tracing-subscriber/latest/tracing_subscriber/fmt/index.html#filtering-events-with-environment-variables ."
    );
}

/// Initialize logger with provided configuration
/// 
/// 使用提供的配置初始化日志系统
/// 
/// # 参数
/// - `bin_name`: 二进制文件名，用于日志过滤
/// - `config`: 日志配置对象
/// 
/// # 逻辑
/// 使用 tracing 框架初始化日志系统
pub fn init_with_config(bin_name: &str, config: &LogConfig) {
    tracing::init_with_config(bin_name, config);
}

/// Init a default logger
/// 
/// 使用默认配置初始化日志系统
/// 
/// # 参数
/// - `bin_name`: 二进制文件名，用于日志过滤
/// 
/// # 逻辑
/// 创建默认的 LogConfig 并使用它初始化日志系统
pub fn init_with_default(bin_name: &str) {
    init_with_config(bin_name, &LogConfig::default());
}
