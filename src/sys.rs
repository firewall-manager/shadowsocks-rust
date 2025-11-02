//! System related APIs
//! 
//! 本模块提供了与系统相关的 API，包括文件描述符限制调整和用户权限切换等功能

/// Some systems set an artificially low soft limit on open file count, for compatibility
/// with code that uses select and its hard-coded maximum file descriptor
/// (limited by the size of fd_set).
///
/// Tokio (Mio) doesn't use select.
///
/// 某些系统为了兼容使用 select 的代码，会设置一个人为较低的文件描述符软限制
/// （受 fd_set 大小限制）。但 Tokio (Mio) 不使用 select，因此可以安全地提高这个限制。
///
/// http://0pointer.net/blog/file-descriptor-limits.html
/// https://github.com/golang/go/issues/46279
/// 
/// # 功能
/// 调整进程可打开的文件描述符数量限制，将软限制提高到硬限制
/// 
/// # 逻辑
/// 1. 获取当前的 NOFILE 资源限制
/// 2. 如果软限制小于硬限制，则将软限制设置为硬限制
/// 3. 在 macOS 系统上，使用 sysctlbyname 获取系统限制
/// 4. 使用 setrlimit 设置新的限制值
#[cfg(all(unix, not(target_os = "android")))]
pub fn adjust_nofile() {
    use log::{debug, trace};
    use std::{io::Error, mem};

    unsafe {
        let mut lim: libc::rlimit = mem::zeroed();
        let ret = libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim);
        if ret < 0 {
            debug!("getrlimit NOFILE failed, {}", Error::last_os_error());
            return;
        }

        if lim.rlim_cur != lim.rlim_max {
            trace!("rlimit NOFILE {:?} require adjustion", lim);
            lim.rlim_cur = lim.rlim_max;

            // On older macOS, setrlimit with rlim_cur = infinity will fail.
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "watchos", target_os = "tvos"))]
            {
                use std::ptr;

                unsafe extern "C" {
                    fn sysctlbyname(
                        name: *const libc::c_char,
                        oldp: *mut libc::c_void,
                        oldlenp: *mut libc::size_t,
                        newp: *mut libc::c_void,
                        newlen: libc::size_t,
                    ) -> libc::c_int;
                }

                // CTL_KERN
                //
                // Name                         Type                    Changeable
                // kern.maxfiles                int32_t                 yes
                // kern.maxfilesperproc         int32_t                 yes

                let name = b"kern.maxfilesperproc\0";
                let mut nfile: i32 = 0;
                let mut nfile_len: libc::size_t = mem::size_of_val(&nfile);

                let ret = sysctlbyname(
                    name.as_ptr() as *const _,
                    &mut nfile as *mut _ as *mut _,
                    &mut nfile_len,
                    ptr::null_mut(),
                    0,
                );

                if ret < 0 {
                    debug!("sysctlbyname kern.maxfilesperproc failed, {}", Error::last_os_error());
                } else {
                    lim.rlim_cur = nfile as libc::rlim_t;
                }
            }

            let ret = libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
            if ret < 0 {
                debug!("setrlimit NOFILE {:?} failed, {}", lim, Error::last_os_error());
            } else {
                debug!("rlimit NOFILE adjusted {:?}", lim);
            }
        }
    }
}

/// setuid(), setgid() for a specific user or uid
/// 
/// 切换进程的用户和组权限
/// 
/// # 参数
/// - `uname`: 用户名或用户 ID（字符串格式）
/// 
/// # 返回值
/// - `Ok(())`: 成功切换用户权限
/// - `Err(io::Error)`: 切换失败，返回错误信息
/// 
/// # 逻辑
/// 1. 解析用户名或用户 ID，获取对应的 passwd 结构
/// 2. 先设置组 ID（setgid），因为 setuid 后可能无法再设置组
/// 3. 初始化补充组列表（initgroups）
/// 4. 最后设置用户 ID（setuid）
/// 
/// # 注意
/// 此函数必须在具有足够权限的进程中调用（通常是 root）
#[cfg(unix)]
pub fn run_as_user(uname: &str) -> std::io::Result<()> {
    use log::error;
    use std::{
        ffi::{CStr, CString},
        io::{Error, ErrorKind},
    };

    unsafe {
        // 尝试将输入解析为用户 ID，如果失败则作为用户名处理
        let pwd = match uname.parse::<libc::uid_t>() {
            Ok(uid) => {
                // 先通过用户 ID 查找
                let mut pwd = libc::getpwuid(uid);
                if pwd.is_null() {
                    // 如果通过 ID 找不到，再尝试通过用户名查找
                    let uname = CString::new(uname).expect("username");
                    pwd = libc::getpwnam(uname.as_ptr())
                }
                pwd
            }
            Err(..) => {
                // 输入是用户名，直接通过用户名查找
                let uname = CString::new(uname).expect("username");
                libc::getpwnam(uname.as_ptr())
            }
        };

        if pwd.is_null() {
            return Err(Error::new(ErrorKind::InvalidInput, format!("user {} not found", uname)));
        }

        let pwd = &*pwd;

        // 先设置组 ID，因为在 setuid 之后可能无法再设置组 ID
        if libc::setgid(pwd.pw_gid as libc::gid_t) != 0 {
            let err = Error::last_os_error();

            error!(
                "could not change group id to user {:?}'s gid: {}, uid: {}, error: {}",
                CStr::from_ptr(pwd.pw_name),
                pwd.pw_gid,
                pwd.pw_uid,
                err
            );
            return Err(err);
        }

        if libc::initgroups(pwd.pw_name, pwd.pw_gid as _) != 0 {
            let err = Error::last_os_error();
            error!(
                "could not change supplementary groups to user {:?}'s gid: {}, uid: {}, error: {}",
                CStr::from_ptr(pwd.pw_name),
                pwd.pw_gid,
                pwd.pw_uid,
                err
            );
            return Err(err);
        }

        if libc::setuid(pwd.pw_uid) != 0 {
            let err = Error::last_os_error();
            error!(
                "could not change user id to user {:?}'s gid: {}, uid: {}, error: {}",
                CStr::from_ptr(pwd.pw_name),
                pwd.pw_gid,
                pwd.pw_uid,
                err
            );
            return Err(err);
        }
    }

    Ok(())
}
