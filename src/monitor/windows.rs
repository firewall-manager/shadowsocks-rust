use log::info;
use std::io;
use tokio::signal::ctrl_c;

/// Create a monitor future for signals
///
/// 创建信号监控 Future（Windows 平台实现）
///
/// It will exit when received Ctrl-C.
/// 当收到 Ctrl-C 时会退出
///
/// # 返回值
/// - `Ok(())`: 成功接收到 Ctrl-C 信号
/// - `Err(io::Error)`: 创建信号监听器失败
///
/// # 逻辑
/// 等待 Ctrl-C 信号，接收到后记录日志并返回
pub async fn create_signal_monitor() -> io::Result<()> {
    let _ = ctrl_c().await;
    info!("received CTRL-C, exiting");

    Ok(())
}
