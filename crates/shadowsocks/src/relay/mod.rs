//! 中继服务器实现
//! 
//! 本模块提供了本地端和服务器端的中继服务器实现，包括 TCP 和 UDP 中继

pub use self::socks5::Address;

pub mod socks5;
pub mod tcprelay;
pub mod udprelay;

/// AEAD 2022 最大填充长度
/// 
/// 用于流量混淆，随机填充数据包以隐藏流量模式
#[cfg(feature = "aead-cipher-2022")]
const AEAD2022_MAX_PADDING_SIZE: usize = 900;

/// 根据负载长度获取适当的 AEAD 2022 填充大小
/// 
/// # 参数
/// - `payload`: 数据负载
/// 
/// # 返回值
/// 填充字节数
/// 
/// # 逻辑
/// - 如果负载为空，返回 0 到最大填充长度的随机值
/// - 如果负载不为空，不进行填充（返回 0）
/// 
/// 填充用于流量混淆，特别是空数据包，以隐藏流量模式
#[cfg(feature = "aead-cipher-2022")]
fn get_aead_2022_padding_size(payload: &[u8]) -> usize {
    use std::cell::RefCell;

    use rand::{Rng, SeedableRng, rngs::SmallRng};

    thread_local! {
        static PADDING_RNG: RefCell<SmallRng> = RefCell::new(SmallRng::from_os_rng());
    }

    if payload.is_empty() {
        PADDING_RNG.with(|rng| rng.borrow_mut().random_range::<usize, _>(0..=AEAD2022_MAX_PADDING_SIZE))
    } else {
        0
    }
}
