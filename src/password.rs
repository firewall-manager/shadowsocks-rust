//! Common password utilities
//! 
//! 本模块提供了服务器密码读取的公共工具函数

use std::{env, io};

use log::debug;

/// Read server's password from environment variable or TTY
/// 
/// 从环境变量或终端（TTY）读取服务器密码
/// 
/// # 参数
/// - `server_name`: 服务器名称，用于提示信息
/// 
/// # 返回值
/// - `Ok(String)`: 成功读取到密码
/// - `Err(io::Error)`: 读取失败
/// 
/// # 逻辑
/// 1. 首先尝试从环境变量 `SS_SERVER_PASSWORD` 读取
/// 2. 如果环境变量不存在，则从终端交互式读取
/// 3. 如果都失败，返回错误
pub fn read_server_password(server_name: &str) -> io::Result<String> {
    // 优先从环境变量读取密码
    if let Ok(pwd) = env::var("SS_SERVER_PASSWORD") {
        debug!(
            "got server {} password from environment variable SS_SERVER_PASSWORD",
            server_name
        );
        return Ok(pwd);
    }

    // 从终端交互式读取密码
    let tty_prompt = format!("({server_name}) Password: ");
    if let Ok(pwd) = rpassword::prompt_password(tty_prompt) {
        debug!("got server {} password from tty prompt", server_name);
        return Ok(pwd);
    }

    Err(io::Error::other("no server password found"))
}
