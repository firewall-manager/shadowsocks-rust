//! 插件系统 (SIP003)
//!
//! 插件用于在 Shadowsocks 客户端和服务器之间插入额外的处理层（如混淆、加密转换等）
//!
//! 架构图：
//! ```plain
//! +------------+                    +---------------------------+
//! |  SS Client +-- Local Loopback --+  Plugin Client (Tunnel)   +--+
//! +------------+                    +---------------------------+  |
//!                                                                  |
//!             Public Internet (Obfuscated/Transformed traffic) ==> |
//!                                                                  |
//! +------------+                    +---------------------------+  |
//! |  SS Server +-- Local Loopback --+  Plugin Server (Tunnel)   +--+
//! +------------+                    +---------------------------+
//! ```

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener},
    process::ExitStatus,
    time::{Duration, Instant},
};

use log::{debug, error};
use tokio::{net::TcpStream, process::Child, time};

use crate::config::{Mode, ServerAddr};

mod obfs_proxy;
mod ss_plugin;

/// 插件配置
/// 
/// 定义了插件的名称、选项、参数和运行模式
#[derive(Debug, Clone)]
pub struct PluginConfig {
    /// 插件程序名称
    pub plugin: String,
    /// 插件选项（可选）
    pub plugin_opts: Option<String>,
    /// 插件命令行参数
    pub plugin_args: Vec<String>,
    /// 插件支持的传输模式（TCP/UDP）
    pub plugin_mode: Mode,
}

/// 插件运行模式
#[derive(Debug, Clone, Copy)]
pub enum PluginMode {
    /// 服务器端插件
    ///
    /// 数据流：```plain
    /// LOCAL -> PLUGIN -> SERVER -> REMOTE
    /// ```
    ///
    /// 插件监听服务器的入站地址
    Server,
    /// 本地端（客户端）插件
    ///
    /// 数据流：```plain
    /// CLIENT -> LOCAL -> PLUGIN -> SERVER -> ...
    /// ```
    ///
    /// 插件将数据发送到服务器的出站地址
    Client,
}

/// Shadowsocks SIP003 插件
/// 
/// 表示一个运行中的插件子进程
#[derive(Debug)]
pub struct Plugin {
    /// 插件子进程句柄
    process: Child,
    /// 插件监听地址（本地回环地址）
    local_addr: SocketAddr,
    /// 插件支持的传输模式
    mode: Mode,
}

impl Plugin {
    /// 启动插件子进程
    ///
    /// # 参数
    /// - `c`: 插件配置
    /// - `remote_addr`: 远程地址（服务器地址）
    /// - `mode`: 插件模式
    /// 
    /// # 返回值
    /// - `Ok(Plugin)`: 启动成功
    /// - `Err(io::Error)`: 启动失败
    /// 
    /// # 逻辑说明
    /// - `PluginMode::Client`: 插件监听 `local_addr` 并将数据发送到 `remote_addr`，客户端应连接到 `local_addr`
    /// - `PluginMode::Server`: 插件监听 `remote_addr` 并将数据发送到 `local_addr`，服务器应监听 `local_addr`
    /// 
    /// # 流程
    /// 1. 根据远程地址的 IP 版本确定本地回环地址（IPv4 或 IPv6）
    /// 2. 获取一个可用的本地端口
    /// 3. 启动插件子进程
    /// 4. 返回 Plugin 实例
    pub fn start(c: &PluginConfig, remote_addr: &ServerAddr, mode: PluginMode) -> io::Result<Self> {
        let loop_ip = match remote_addr {
            ServerAddr::SocketAddr(sa) => match sa.ip() {
                IpAddr::V4(..) => Ipv4Addr::LOCALHOST.into(),
                IpAddr::V6(..) => Ipv6Addr::LOCALHOST.into(),
            },
            ServerAddr::DomainName(..) => Ipv4Addr::LOCALHOST.into(),
        };

        let local_addr = get_local_port(loop_ip)?;

        match start_plugin(c, remote_addr, &local_addr, mode) {
            Err(err) => {
                error!(
                    "failed to start plugin \"{}\" for server {}, err: {}",
                    c.plugin, remote_addr, err
                );
                Err(err)
            }
            Ok(process) => {
                match mode {
                    PluginMode::Client => {
                        debug!(
                            "started plugin \"{}\" on {} <-> {} ({}) {}",
                            c.plugin,
                            local_addr,
                            remote_addr,
                            process.id().unwrap_or(0),
                            c.plugin_mode
                        );
                    }
                    PluginMode::Server => {
                        debug!(
                            "started plugin \"{}\" on {} <-> {} ({}) {}",
                            c.plugin,
                            remote_addr,
                            local_addr,
                            process.id().unwrap_or(0),
                            c.plugin_mode
                        );
                    }
                }

                Ok(Self {
                    process,
                    local_addr,
                    mode: c.plugin_mode,
                })
            }
        }
    }

    /// 等待插件进程退出
    /// 
    /// # 返回值
    /// - `Ok(ExitStatus)`: 插件退出状态
    /// - `Err(io::Error)`: 等待过程中发生错误
    pub async fn join(mut self) -> io::Result<ExitStatus> {
        self.process.wait().await
    }

    /// 检查插件是否已启动
    /// 
    /// 通过尝试连接到插件的监听端口来检查插件是否已就绪
    /// 
    /// # 参数
    /// - `timeout`: 超时时间
    /// 
    /// # 返回值
    /// - `true`: 插件已启动并可以接受连接
    /// - `false`: 超时或插件未启动
    /// 
    /// # 逻辑
    /// 1. 如果插件不支持 TCP，直接返回 true（无法检测 UDP 端口是否在监听）
    /// 2. 在超时时间内循环尝试 TCP 连接
    /// 3. 连接成功则返回 true，超时则返回 false
    /// 
    /// 注意：目前只通过 TCP 连接测试，UDP 端口监听状态难以检测（没有 ICMP）
    pub async fn wait_started(&self, timeout: Duration) -> bool {
        // 仅通过 TCP connect() 测试启动状态
        // XXX: 是否有简单方法检测 UDP 端口是否在监听？（没有 ICMP！）
        if !self.mode.enable_tcp() {
            return true;
        }

        let start_time = Instant::now();

        loop {
            let now_time = Instant::now();
            let elapsed_time = now_time - start_time;
            if elapsed_time >= timeout {
                return false;
            }

            let remain_time = timeout - elapsed_time;

            match time::timeout(remain_time, TcpStream::connect(self.local_addr)).await {
                Ok(Ok(..)) => {
                    return true;
                }
                Ok(Err(..)) => {}
                Err(..) => {
                    return false;
                }
            }
        }
    }

    /// 获取插件的监听地址
    /// 
    /// # 返回值
    /// 插件在本地回环地址上监听的 SocketAddr
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for Plugin {
    // 注意：即使设置了 `Command.kill_on_drop(true)`，当 `Child` 句柄被 drop 时，进程也可能不会被杀死
    // 参考：https://github.com/tokio-rs/tokio/issues/2685

    #[cfg(not(unix))]
    fn drop(&mut self) {
        debug!(
            "killing plugin process {:?}, local_addr: {}",
            self.process.id(),
            self.local_addr
        );
        let _ = self.process.start_kill();
    }

    #[cfg(unix)]
    fn drop(&mut self) {
        debug!(
            "terminating plugin process {:?}, local_addr: {}",
            self.process.id(),
            self.local_addr
        );

        let mut terminated = false;

        if let Some(id) = self.process.id() {
            unsafe {
                let ret = libc::kill(id as libc::pid_t, libc::SIGTERM);
                if ret != 0 {
                    let err = io::Error::last_os_error();
                    error!("terminating plugin process {}, error: {}", id, err);
                }
            }

            const MAX_WAIT_DURATION: Duration = Duration::from_millis(10);

            let start_wait = Instant::now();
            loop {
                match self.process.try_wait() {
                    Ok(Some(status)) => {
                        // subprocess is finished
                        debug!(
                            "plugin process {} is terminated gracefully with status: {:?}",
                            id, status
                        );
                        terminated = true;
                        break;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        error!("plugin process waitpid error: {}", err);
                        break;
                    }
                }

                let elapsed = Instant::now() - start_wait;
                if elapsed > MAX_WAIT_DURATION {
                    debug!("plugin process {} isn't terminated in {:?}", id, MAX_WAIT_DURATION);
                    break;
                }

                std::thread::yield_now();
            }
        }

        if !terminated && self.process.start_kill().is_ok() {
            debug!("killed plugin process {:?}", self.process.id());
        }
    }
}

/// 启动插件进程
/// 
/// # 参数
/// - `plugin`: 插件配置
/// - `remote`: 远程地址
/// - `local`: 本地监听地址
/// - `mode`: 插件模式
/// 
/// # 返回值
/// - `Ok(Child)`: 插件进程句柄
/// - `Err(io::Error)`: 启动失败
/// 
/// # 逻辑
/// 根据插件名称选择相应的命令生成函数（obfsproxy 或标准 SIP003 插件）
fn start_plugin(plugin: &PluginConfig, remote: &ServerAddr, local: &SocketAddr, mode: PluginMode) -> io::Result<Child> {
    let mut cmd = if plugin.plugin == "obfsproxy" {
        obfs_proxy::plugin_cmd(plugin, remote, local, mode)
    } else {
        ss_plugin::plugin_cmd(plugin, remote, local, mode)
    };
    cmd.spawn()
}

/// 获取本地可用端口
/// 
/// # 参数
/// - `loop_ip`: 回环地址（IPv4 或 IPv6）
/// 
/// # 返回值
/// - `Ok(SocketAddr)`: 绑定到可用端口的地址
/// - `Err(io::Error)`: 绑定失败
/// 
/// # 逻辑
/// 在指定的回环地址上绑定端口 0，让系统自动分配可用端口
fn get_local_port(loop_ip: IpAddr) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(SocketAddr::new(loop_ip, 0))?;
    listener.local_addr()
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn generate_random_port() {
        let loop_ip = Ipv4Addr::LOCALHOST.into();
        let addr = get_local_port(loop_ip).unwrap();
        println!("{addr:?}");
    }
}
