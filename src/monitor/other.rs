use futures;
use std::io;

/// Create a monitor future for signals
///
/// 创建信号监控 Future（其他平台实现）
///
/// This is a dummy future in the current platform.
/// 这是一个在当前平台上的占位实现
///
/// # 返回值
/// 永久阻塞，不会返回
///
/// # 注意
/// 此实现会永久阻塞，因为当前平台不支持信号监控
pub async fn create_signal_monitor() -> io::Result<()> {
    // FIXME: What can I do ...
    // 永久阻塞
    futures::empty::<(), io::Error>().await
}
