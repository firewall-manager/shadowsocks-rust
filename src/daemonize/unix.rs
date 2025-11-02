use std::{env::current_dir, path::Path};

use super::daemonize::Daemonize;
use log::error;

/// Daemonize a server process in a *nix standard way
///
/// 以 Unix 标准方式将服务器进程守护进程化
///
/// This function will redirect `stdout`, `stderr` to `/dev/null`,
/// and follow the exact behavior in shadowsocks-libev
/// 此函数会将 `stdout` 和 `stderr` 重定向到 `/dev/null`，
/// 并遵循 shadowsocks-libev 的精确行为
///
/// # 参数
/// - `pid_path`: PID 文件路径（可选），如果提供则会在文件中写入进程 ID
///
/// # 逻辑
/// 1. 获取当前工作目录
/// 2. 创建 Daemonize 对象，设置 umask 和工作目录
/// 3. 如果提供了 PID 文件路径，则设置 PID 文件
/// 4. 调用 start 方法执行守护进程化
pub fn daemonize<F: AsRef<Path>>(pid_path: Option<F>) {
    let pwd = current_dir()
        .unwrap_or_else(|err| panic!("cannot get current working directory, {err:?}"))
        .canonicalize()
        .unwrap_or_else(|err| panic!("cannot get absolute path to working directory, {err:?}"));
    let mut d = Daemonize::new().umask(0).working_directory(pwd);

    if let Some(p) = pid_path {
        d = d.pid_file(p);
    }

    if let Err(err) = d.start() {
        error!("failed to daemonize, {:?} ({})", err, err);
    }
}
