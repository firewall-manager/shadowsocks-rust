//! Shadowsocks 服务上下文
//! 
//! 本模块定义了服务运行时上下文，包括重放攻击防护、DNS 解析等功能

use std::{io, net::SocketAddr, sync::Arc};

use byte_string::ByteStr;
use log::warn;

use crate::{
    config::{ReplayAttackPolicy, ServerType},
    crypto::CipherKind,
    dns_resolver::DnsResolver,
    security::replay::ReplayProtector,
};

/// 服务上下文
/// 
/// 包含服务的共享状态和配置，可在多个服务实例间共享
#[derive(Debug)]
pub struct Context {
    /// 重放攻击防护器
    /// 实际的重放检测行为由 ReplayProtector 实现
    replay_protector: ReplayProtector,
    /// 重放攻击防护策略
    replay_policy: ReplayAttackPolicy,

    /// DNS 解析器
    /// 使用 hickory-dns，支持真正的异步解析，且可自定义
    dns_resolver: Arc<DnsResolver>,

    /// 是否优先连接 IPv6 地址
    /// 当主机名可解析为 IPv4 和 IPv6 时，优先尝试 IPv6
    ipv6_first: bool,
}

/// 用于在服务间共享的上下文类型
pub type SharedContext = Arc<Context>;

impl Context {
    /// 创建新的上下文
    /// 
    /// # 参数
    /// - `config_type`: 服务器类型（客户端或服务器）
    /// 
    /// # 返回值
    /// 新创建的 Context 实例，使用默认配置
    pub fn new(config_type: ServerType) -> Self {
        Self {
            replay_protector: ReplayProtector::new(config_type),
            replay_policy: ReplayAttackPolicy::Default,
            dns_resolver: Arc::new(DnsResolver::system_resolver()),
            ipv6_first: false,
        }
    }

    /// 创建新的共享上下文
    /// 
    /// # 参数
    /// - `config_type`: 服务器类型（客户端或服务器）
    /// 
    /// # 返回值
    /// 包装在 Arc 中的 Context，可以在多线程间共享
    pub fn new_shared(config_type: ServerType) -> SharedContext {
        SharedContext::new(Self::new(config_type))
    }

    /// 检查 nonce（随机数）是否已存在
    /// 
    /// 如果不存在，将其设置到当前的布隆过滤器中
    /// 
    /// # 参数
    /// - `method`: 加密方法
    /// - `nonce`: 要检查的随机数（IV 或 SALT）
    /// 
    /// # 返回值
    /// - `true`: nonce 已存在（可能是重放攻击）
    /// - `false`: nonce 不存在（首次出现）
    #[cfg(any(feature = "stream-cipher", feature = "aead-cipher", feature = "aead-cipher-2022"))]
    #[inline(always)]
    fn check_nonce_and_set(&self, method: CipherKind, nonce: &[u8]) -> bool {
        match self.replay_policy {
            ReplayAttackPolicy::Ignore => false,
            _ => self.replay_protector.check_nonce_and_set(method, nonce),
        }
    }

    /// 生成 nonce（IV 或 SALT）
    /// 
    /// # 参数
    /// - `method`: 加密方法
    /// - `nonce`: 用于存储生成的随机数的缓冲区
    /// - `unique`: 是否要求唯一（如果为 true，会检查并确保生成的 nonce 未被使用过）
    /// 
    /// # 逻辑
    /// 1. 如果缓冲区为空，直接返回
    /// 2. 生成随机 IV 或 SALT
    /// 3. 如果要求唯一性，检查是否已存在，如果存在则重新生成
    pub fn generate_nonce(&self, method: CipherKind, nonce: &mut [u8], unique: bool) {
        if nonce.is_empty() {
            return;
        }

        #[cfg(any(feature = "stream-cipher", feature = "aead-cipher", feature = "aead-cipher-2022"))]
        loop {
            use crate::crypto::utils::random_iv_or_salt;

            random_iv_or_salt(nonce);

            // 如果 SALT 已存在，生成一个新的
            if unique && self.check_nonce_and_set(method, nonce) {
                continue;
            }

            break;
        }

        #[cfg(not(any(feature = "stream-cipher", feature = "aead-cipher", feature = "aead-cipher-2022")))]
        if !nonce.is_empty() {
            let _ = unique;
            panic!("{method} don't know how to generate nonce");
        }
    }

    /// 检查 nonce 重放攻击
    /// 
    /// # 参数
    /// - `method`: 加密方法
    /// - `nonce`: 要检查的随机数（IV 或 SALT）
    /// 
    /// # 返回值
    /// - `Ok(())`: 通过检查（未检测到重放）
    /// - `Err(io::Error)`: 检测到重放攻击（根据策略可能返回错误）
    /// 
    /// # 逻辑
    /// 根据重放攻击防护策略进行处理：
    /// - Ignore/Default: 忽略重放检测，直接返回成功
    /// - Detect: 检测并记录警告，但不拒绝
    /// - Reject: 检测到重放时返回错误
    /// 
    /// 注意：AEAD-2022 方法必须使用 Reject 策略
    pub fn check_nonce_replay(&self, method: CipherKind, nonce: &[u8]) -> io::Result<()> {
        if nonce.is_empty() {
            return Ok(());
        }

        #[allow(unused_mut)]
        let mut replay_policy = self.replay_policy;

        #[cfg(feature = "aead-cipher-2022")]
        if method.is_aead_2022() {
            // AEAD-2022 不能忽略重放检测，必须拒绝
            replay_policy = ReplayAttackPolicy::Reject;
        }

        match replay_policy {
            ReplayAttackPolicy::Default | ReplayAttackPolicy::Ignore => Ok(()),
            ReplayAttackPolicy::Detect => {
                if self.replay_protector.check_nonce_and_set(method, nonce) {
                    warn!("detected repeated nonce (iv/salt) {:?}", ByteStr::new(nonce));
                }
                Ok(())
            }
            ReplayAttackPolicy::Reject => {
                if self.replay_protector.check_nonce_and_set(method, nonce) {
                    let err = io::Error::other("detected repeated nonce (iv/salt)");
                    Err(err)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// 设置 DNS 解析器
    ///
    /// 解析器应该包装在 `Arc` 中，因为它可以与其他服务器共享
    /// 
    /// # 参数
    /// - `resolver`: 包装在 Arc 中的 DNS 解析器
    pub fn set_dns_resolver(&mut self, resolver: Arc<DnsResolver>) {
        self.dns_resolver = resolver;
    }

    /// 获取 DNS 解析器
    /// 
    /// # 返回值
    /// DNS 解析器的引用
    pub fn dns_resolver(&self) -> &Arc<DnsResolver> {
        &self.dns_resolver
    }

    /// 解析 DNS 地址为 `SocketAddr` 列表
    /// 
    /// # 参数
    /// - `addr`: 主机名或域名
    /// - `port`: 端口号
    /// 
    /// # 返回值
    /// - `Ok(Iterator<SocketAddr>)`: 解析成功，返回 SocketAddr 迭代器
    /// - `Err(io::Error)`: 解析失败
    /// 
    /// # 逻辑
    /// 使用配置的 DNS 解析器解析地址，返回所有可能的 IP 地址
    pub async fn dns_resolve<'a>(
        &self,
        addr: &'a str,
        port: u16,
    ) -> io::Result<impl Iterator<Item = SocketAddr> + 'a + use<'a>> {
        self.dns_resolver.resolve(addr, port).await
    }

    /// 设置是否优先连接 IPv6 地址
    /// 
    /// 如果主机名可解析为 IPv4 和 IPv6，优先尝试 IPv6
    /// 
    /// # 参数
    /// - `ipv6_first`: 是否优先 IPv6
    pub fn set_ipv6_first(&mut self, ipv6_first: bool) {
        self.ipv6_first = ipv6_first;
    }

    /// 获取是否优先 IPv6 的配置
    /// 
    /// # 返回值
    /// - `true`: 优先连接 IPv6 地址
    /// - `false`: 使用默认顺序
    pub fn ipv6_first(&self) -> bool {
        self.ipv6_first
    }

    /// 设置重放攻击防护策略
    /// 
    /// # 参数
    /// - `replay_policy`: 重放攻击防护策略
    pub fn set_replay_attack_policy(&mut self, replay_policy: ReplayAttackPolicy) {
        self.replay_policy = replay_policy;
    }

    /// 获取重放攻击防护策略
    /// 
    /// # 返回值
    /// 当前的重放攻击防护策略
    pub fn replay_attack_policy(&self) -> ReplayAttackPolicy {
        self.replay_policy
    }
}
