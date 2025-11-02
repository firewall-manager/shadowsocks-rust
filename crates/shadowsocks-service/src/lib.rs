//! Shadowsocks 服务库
//!
//! <https://shadowsocks.org/>
//!
//! Shadowsocks 是一个帮助您绕过防火墙的快速隧道代理
//!
//! ## 使用方法
//!
//! 构建 shadowsocks 后，您将获得至少 2 个二进制文件：`sslocal` 和 `ssserver`
//!
//! 在配置文件中编写服务器配置。格式定义在
//! [shadowsocks 文档](https://github.com/shadowsocks/shadowsocks/wiki) 中
//!
//! 例如：
//!
//! ```json
//! {
//!    "server": "my_server_ip",
//!    "server_port": 8388,
//!    "local_address": "127.0.0.1",
//!    "local_port": 1080,
//!    "password": "mypassword",
//!    "timeout": 300,
//!    "method": "aes-256-cfb"
//! }
//! ```
//!
//! 将其保存在文件 `shadowsocks.json` 中，然后运行本地代理服务器：
//!
//! ```bash
//! cargo run --bin sslocal -- -c shadowsocks.json
//! ```
//!
//! 现在您可以使用 SOCKS5 协议来代理您的请求，例如：
//!
//! ```bash
//! curl --socks5-hostname 127.0.0.1:1080 https://www.google.com
//! ```
//!
//! 在服务器端，您可以运行服务器：
//!
//! ```bash
//! cargo run --bin ssserver -- -c shadowsocks.json
//! ```
//!
//! 服务器应使用与本地相同的配置文件，但服务器的监听地址必须是套接字地址
//!
//! 当然，您也可以使用 `cargo install` 来安装二进制文件

use std::time::Duration;

#[cfg(feature = "local")]
pub use self::local::run as run_local;

#[cfg(feature = "manager")]
pub use self::manager::run as run_manager;
#[cfg(feature = "server")]
pub use self::server::run as run_server;
pub use shadowsocks;

pub mod acl;
pub mod config;
mod dns;
#[cfg(feature = "local")]
pub mod local;
#[cfg(feature = "manager")]
pub mod manager;
pub mod net;
#[cfg(feature = "server")]
pub mod server;
mod sys;
mod utils;

/// UDP 关联的默认过期时长
/// 
/// 设置为 5 分钟
#[allow(dead_code)]
const DEFAULT_UDP_EXPIRY_DURATION: Duration = Duration::from_secs(5 * 60);

/// 提示是否支持默认系统解析器
/// 
/// # 返回值
/// - `true`: 支持使用系统默认解析器
/// - `false`: 不支持
/// 
/// # 逻辑
/// 几乎所有 *nix 系统都有 /etc/resolv.conf，除了 Android
/// macOS 必须使用系统提供的解析器
#[cfg(feature = "hickory-dns")]
fn hint_support_default_system_resolver() -> bool {
    cfg!(all(
        unix,
        not(target_os = "android"),
        // macOS 和 iOS 也需要使用系统解析器
        // not(target_os = "macos"),
        // not(target_os = "ios")
    ))
}
