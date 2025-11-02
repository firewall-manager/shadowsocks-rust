//! Shadowsocks-specific error encoding.
//! 
//! 本模块定义了 Shadowsocks 特定的错误类型和错误处理逻辑

/// A result with a shadowsocks-specific error.
/// 使用 Shadowsocks 特定错误类型的结果类型
pub type ShadowsocksResult<T = ()> = Result<T, ShadowsocksError>;

/// A generic error class which encodes all possible ways the application can
/// fail, along with debug information.
/// 
/// 通用错误类型，编码了应用程序可能失败的所有方式，以及调试信息
#[derive(Clone, Debug)]
pub enum ShadowsocksError {
    /// 服务器意外退出
    ServerExitUnexpectedly(String),
    /// 服务器中止
    ServerAborted(String),
    /// 加载配置失败
    LoadConfigFailure(String),
    /// 加载 ACL（访问控制列表）失败
    LoadAclFailure(String),
    /// 参数不足
    InsufficientParams(String),
}

impl ShadowsocksError {
    /// The corresponding `sysexits::ExitCode` for this error.
    /// 
    /// 获取该错误对应的系统退出代码
    /// 返回值：
    /// - ServerExitUnexpectedly/ServerAborted -> Software (70)
    /// - LoadConfigFailure/LoadAclFailure -> Config (78)
    /// - InsufficientParams -> Usage (64)
    pub fn exit_code(&self) -> sysexits::ExitCode {
        match self {
            Self::ServerExitUnexpectedly(_) | Self::ServerAborted(_) => sysexits::ExitCode::Software,
            Self::LoadConfigFailure(_) | Self::LoadAclFailure(_) => sysexits::ExitCode::Config,
            Self::InsufficientParams(_) => sysexits::ExitCode::Usage,
        }
    }
}

impl std::fmt::Display for ShadowsocksError {
    /// 实现 Display trait，用于格式化错误信息
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ServerExitUnexpectedly(msg)
            | Self::ServerAborted(msg)
            | Self::LoadConfigFailure(msg)
            | Self::LoadAclFailure(msg)
            | Self::InsufficientParams(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for ShadowsocksError {}
