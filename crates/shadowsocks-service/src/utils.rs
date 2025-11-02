//! 服务工具模块
//! 
//! 本模块提供了服务运行所需的通用工具类型

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use futures::ready;
use tokio::task::JoinHandle;

/// `tokio::task::JoinHandle` 的包装器，关联到服务器实例
///
/// `ServerHandle` 实现了 `Future` trait，可以 join `JoinHandle` 并获取结果
/// 当 `ServerHandle` 被 drop 时，会中止关联的任务
/// 
/// # 用途
/// 用于管理服务器任务的生命周期，确保在服务器实例被销毁时，关联的异步任务也会被正确终止
pub struct ServerHandle(pub JoinHandle<io::Result<()>>);

impl Drop for ServerHandle {
    /// Drop 时中止关联的任务
    #[inline]
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Future for ServerHandle {
    type Output = io::Result<()>;

    /// 轮询任务完成状态
    /// 
    /// # 返回值
    /// - `Poll::Ready(Ok(()))`: 任务成功完成
    /// - `Poll::Ready(Err(io::Error))`: 任务执行出错或被中止
    /// - `Poll::Pending`: 任务仍在运行
    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match ready!(Pin::new(&mut self.0).poll(cx)) {
            Ok(res) => res.into(),
            Err(err) => Err(io::Error::other(err)).into(),
        }
    }
}
