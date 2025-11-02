//! 重放攻击防护模块
//! 
//! 本模块提供了基于布隆过滤器的重放攻击防护功能

use std::fmt;

#[cfg(feature = "aead-cipher-2022")]
use std::time::Duration;

use cfg_if::cfg_if;
#[cfg(feature = "aead-cipher-2022")]
use lru_time_cache::LruCache;

#[cfg(feature = "aead-cipher-2022")]
use crate::relay::tcprelay::proxy_stream::protocol::v2::SERVER_STREAM_TIMESTAMP_MAX_DIFF;
use crate::{config::ServerType, crypto::CipherKind};

#[cfg(feature = "security-replay-attack-detect")]
use self::ppbloom::PingPongBloom;

#[cfg(feature = "security-replay-attack-detect")]
mod ppbloom;

/// 基于布隆过滤器的重放攻击防护器
/// 
/// 用于检测和防止重放攻击，通过记录已使用的 nonce（IV/SALT）来实现
pub struct ReplayProtector {
    /// 检查重复的 IV/Nonce，用于防止重放攻击
    /// 参考：https://github.com/shadowsocks/shadowsocks-org/issues/44
    #[cfg(feature = "security-replay-attack-detect")]
    nonce_ppbloom: spin::Mutex<PingPongBloom>,

    /// AEAD 2022 特定的过滤器
    /// AEAD 2022 TCP 协议有一个时间戳，已经可以拒绝大部分重放请求
    /// 因此我们只需要记住在有效时间范围内的 nonce
    #[cfg(feature = "aead-cipher-2022")]
    nonce_set: spin::Mutex<LruCache<Vec<u8>, ()>>,
}

impl fmt::Debug for ReplayProtector {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("ReplayProtector").finish()
    }
}

impl ReplayProtector {
    /// 创建新的重放攻击防护器
    /// 
    /// # 参数
    /// - `config_type`: 服务器类型（客户端或服务器）
    /// 
    /// # 返回值
    /// 新创建的 ReplayProtector 实例
    /// 
    /// # 逻辑
    /// - 如果启用了重放攻击检测，创建 PingPong 布隆过滤器
    /// - 如果启用了 AEAD-2022，创建基于 LRU 缓存的 nonce 集合
    #[allow(unused_variables)]
    pub fn new(config_type: ServerType) -> Self {
        Self {
            #[cfg(feature = "security-replay-attack-detect")]
            nonce_ppbloom: spin::Mutex::new(PingPongBloom::new(config_type)),
            #[cfg(feature = "aead-cipher-2022")]
            nonce_set: spin::Mutex::new(LruCache::with_expiry_duration(Duration::from_secs(
                SERVER_STREAM_TIMESTAMP_MAX_DIFF * 2,
            ))),
        }
    }

    /// 检查 nonce 是否存在
    /// 
    /// 如果不存在，将其添加到过滤器中；如果存在，返回 true（可能是重放攻击）
    /// 
    /// # 参数
    /// - `method`: 加密方法
    /// - `nonce`: 要检查的随机数（IV 或 SALT）
    /// 
    /// # 返回值
    /// - `true`: nonce 已存在（可能是重放攻击）
    /// - `false`: nonce 不存在（首次出现，已添加到过滤器）
    /// 
    /// # 逻辑
    /// 1. 如果 nonce 为空（明文密码不需要 nonce），返回 false
    /// 2. 如果是 AEAD-2022 方法，使用 LRU 缓存检查
    /// 3. 否则使用 PingPong 布隆过滤器检查（如果启用）
    #[inline(always)]
    pub fn check_nonce_and_set(&self, method: CipherKind, nonce: &[u8]) -> bool {
        // 明文密码没有 nonce
        // 始终视为非重复
        if nonce.is_empty() {
            return false;
        }

        #[cfg(feature = "aead-cipher-2022")]
        if method.is_aead_2022() {
            let mut set = self.nonce_set.lock();
            if set.get(nonce).is_some() {
                return true;
            }
            set.insert(nonce.to_vec(), ());
            return false;
        }

        let _ = method;

        cfg_if! {
            if #[cfg(feature = "security-replay-attack-detect")] {
                let mut ppbloom = self.nonce_ppbloom.lock();
                ppbloom.check_and_set(nonce)
            } else {
                false
            }
        }
    }
}
