//! Memory allocator
//! 
//! 本模块定义了全局内存分配器，支持多种高性能内存分配器选项
//! 根据编译时的 feature 标志选择使用不同的分配器实现

/// jemalloc 内存分配器
/// 适用于多线程环境，提供良好的内存碎片管理和性能
#[cfg(feature = "jemalloc")]
#[global_allocator]
static ALLOC: jemallocator::Jemalloc = jemallocator::Jemalloc;

/// tcmalloc 内存分配器
/// Google 开发的线程缓存内存分配器，适用于多线程应用
#[cfg(feature = "tcmalloc")]
#[global_allocator]
static ALLOC: tcmalloc::TCMalloc = tcmalloc::TCMalloc;

/// mimalloc 内存分配器
/// Microsoft 开发的高性能内存分配器，具有低内存开销
#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// snmalloc 内存分配器
/// 微软研究院开发的快速内存分配器
#[cfg(feature = "snmalloc")]
#[global_allocator]
static ALLOC: snmalloc_rs::SnMalloc = snmalloc_rs::SnMalloc;

/// rpmalloc 内存分配器
/// 跨平台的高性能内存分配器，专为多线程设计
#[cfg(feature = "rpmalloc")]
#[global_allocator]
static ALLOC: rpmalloc::RpMalloc = rpmalloc::RpMalloc;
