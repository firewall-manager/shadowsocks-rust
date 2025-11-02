use futures::future::{self, Either, FutureExt};
use log::info;
use std::io;
use tokio::signal::unix::{SignalKind, signal};

/// Create a monitor future for signals
///
/// 创建信号监控 Future，用于监听系统信号
///
/// It will exit when received `SIGTERM` or `SIGINT`.
/// 当收到 `SIGTERM` 或 `SIGINT` 信号时会退出
///
/// # 返回值
/// - `Ok(())`: 成功接收到信号
/// - `Err(io::Error)`: 创建信号监听器失败
///
/// # 逻辑
/// 1. 创建 SIGTERM 和 SIGINT 信号监听器
/// 2. 使用 future::select 等待任一信号
/// 3. 记录接收到的信号并返回
pub async fn create_signal_monitor() -> io::Result<()> {
    // Future resolving to two signal streams. Can fail if setting up signal monitoring fails
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    let signal_name = match future::select(sigterm.recv().boxed(), sigint.recv().boxed()).await {
        Either::Left(..) => "SIGTERM",
        Either::Right(..) => "SIGINT",
    };

    info!("received {}, exiting", signal_name);

    Ok(())
}
