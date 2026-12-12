//! 守护进程共享状态与协议服务生命周期
//!
//! [`AppState`] 汇聚共享层句柄（配置/用户/日志）与运行状态记账；
//! FTP/SFTP 服务实例与运行句柄存活在专用生命周期线程里，经 mpsc 请求驱动：
//! `SftpService::start` 内部的主机密钥生成 future 非 `Send`（russh 持有
//! `ThreadRng` 跨 await），无法在 IPC 分发的 `Send` future 中直接 await，
//! 故生命周期操作统一在该线程的专用运行时内执行，外部只做请求/应答。
//!
//! FTP/SFTP 各自持有独立配置、用户库、配额、Fail2Ban 与连接数治理实例，
//! 数据目录也按协议隔离；只有日志设施由同一进程共享。

use fftp_common::sync::RwLockExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};

use tokio::sync::{broadcast, mpsc, oneshot, watch};

use fftp_common::config::Config;
use fftp_common::fail2ban::Fail2BanManager;
use fftp_common::logging::Logging;
use fftp_common::quota::QuotaManager;
use fftp_common::rate_limit::ConnectionLimiter;
use fftp_common::users::UserManager;
use fftp_ftp::{FtpService, RunningFtpService};
use fftp_ipc::protocol::{Event, ServiceAction, ServiceTarget};
use fftp_sftp::{RunningService, SftpService};

/// 服务生命周期请求（生命周期线程内执行，统一返回应答）
enum LifecycleRequest {
    /// 启动（已在运行时幂等成功）
    Start {
        which: ServiceTarget,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// 停止（未运行时幂等成功）
    Stop {
        which: ServiceTarget,
        reply: oneshot::Sender<()>,
    },
    /// 重启：先停后启（未运行时等价于直接启动）
    Restart {
        which: ServiceTarget,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// 配置热重载：重启指定协议中在跑的服务，使监听参数变更生效
    Reload {
        which: ServiceTarget,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// 查询真实运行状态（服务自身标志）并回写状态字段
    Status {
        reply: oneshot::Sender<(bool, bool)>,
    },
}

/// 生命周期请求的应答超时：服务重启卡住时避免后续管理请求无限挂起
const LIFECYCLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// 守护进程共享状态
pub struct AppState {
    /// FTP 独立运行时配置（含 FTP 安全策略）
    pub ftp_config: Arc<StdRwLock<Config>>,
    /// SFTP 独立运行时配置（含 SFTP 安全策略）
    pub sftp_config: Arc<StdRwLock<Config>>,
    /// FTP 用户库（认证时热加载；`SaveUsers` 后整体替换）
    pub ftp_users: Arc<StdMutex<UserManager>>,
    /// SFTP 用户库（认证时热加载；`SaveUsers` 后整体替换）
    pub sftp_users: Arc<StdMutex<UserManager>>,
    /// 日志设施（环形缓冲 + 文件管理 + 审计写入，两协议共享）
    pub logging: Arc<Logging>,
    /// ftp-users.json 路径（`GetUsers`/`SaveUsers` 的落盘位置）
    pub ftp_users_path: PathBuf,
    /// sftp-users.json 路径
    pub sftp_users_path: PathBuf,
    /// FTP 运行状态（生命周期线程记账）
    pub ftp_running: Arc<AtomicBool>,
    /// SFTP 运行状态（同上）
    pub sftp_running: Arc<AtomicBool>,
    lifecycle: mpsc::Sender<LifecycleRequest>,
    shutdown_tx: watch::Sender<bool>,
    /// IPC 广播发送端：FTP/SFTP 状态变更后推送 `Event::ServiceStateChanged`
    broadcast_tx: Option<broadcast::Sender<Event>>,
}

impl AppState {
    /// 组装共享状态：拉起服务生命周期线程（不启动监听）
    #[must_use]
    pub fn new(
        ftp_config: Config,
        sftp_config: Config,
        ftp_users: UserManager,
        sftp_users: UserManager,
        logging: Arc<Logging>,
        shutdown_tx: watch::Sender<bool>,
        broadcast_tx: Option<broadcast::Sender<Event>>,
    ) -> Arc<Self> {
        let ftp_config = Arc::new(StdRwLock::new(ftp_config));
        let sftp_config = Arc::new(StdRwLock::new(sftp_config));
        let ftp_users = Arc::new(StdMutex::new(ftp_users));
        let sftp_users = Arc::new(StdMutex::new(sftp_users));
        let ftp_running = Arc::new(AtomicBool::new(false));
        let sftp_running = Arc::new(AtomicBool::new(false));

        let lifecycle = spawn_lifecycle_thread(
            Arc::clone(&ftp_config),
            Arc::clone(&sftp_config),
            Arc::clone(&ftp_users),
            Arc::clone(&sftp_users),
            Arc::clone(&logging),
            Arc::clone(&ftp_running),
            Arc::clone(&sftp_running),
        );

        Arc::new(Self {
            ftp_config,
            sftp_config,
            ftp_users,
            sftp_users,
            logging,
            ftp_users_path: fftp_common::paths::ftp_users_path(),
            sftp_users_path: fftp_common::paths::sftp_users_path(),
            ftp_running,
            sftp_running,
            lifecycle,
            shutdown_tx,
            broadcast_tx,
        })
    }

    /// 向 IPC 订阅者广播协议服务状态变更事件
    ///
    /// 操作失败（如无订阅者）静默忽略；调用方保证调用时机：
    /// 生命周期操作成功且状态字段已更新。
    pub fn broadcast_service_state(&self, target: ServiceTarget, action: ServiceAction) {
        let Some(tx) = self.broadcast_tx.as_ref() else {
            return;
        };
        let ftp_running = self.ftp_running.load(Ordering::SeqCst);
        let sftp_running = self.sftp_running.load(Ordering::SeqCst);
        let event = Event::ServiceStateChanged {
            target,
            action,
            ftp_running,
            sftp_running,
        };
        // 广播通道无接收者时 send 返回 Err，此处忽略（连接数变化属正常）
        let _ = tx.send(event);
    }

    /// 请求进程退出（保留 main 的 watch 机制）
    pub fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// 当前 FTP 配置快照（含 FTP 安全策略）
    #[must_use]
    pub fn current_ftp_config(&self) -> Config {
        self.ftp_config.read_recover().clone()
    }

    /// 当前 SFTP 配置快照（含 SFTP 安全策略）
    #[must_use]
    pub fn current_sftp_config(&self) -> Config {
        self.sftp_config.read_recover().clone()
    }

    /// 写入 FTP 配置（协议服务持同一句柄，下次 `start()` 生效）
    pub fn store_ftp_config(&self, config: Config) {
        *self.ftp_config.write_recover() = config;
    }

    /// 写入 SFTP 配置
    pub fn store_sftp_config(&self, config: Config) {
        *self.sftp_config.write_recover() = config;
    }

    /// 运行状态（以服务自身标志为准，并回写 `ftp_running`/`sftp_running`）
    ///
    /// 生命周期线程不可用时回退到状态字段
    pub async fn service_status(&self) -> (bool, bool) {
        let (reply, rx) = oneshot::channel();
        if self
            .lifecycle
            .send(LifecycleRequest::Status { reply })
            .await
            .is_ok()
            && let Ok(status) = rx.await
        {
            return status;
        }
        (
            self.ftp_running.load(Ordering::SeqCst),
            self.sftp_running.load(Ordering::SeqCst),
        )
    }

    /// 启动指定服务（已在运行时幂等成功）
    ///
    /// # Errors
    /// 服务组装/监听失败或生命周期线程不可用时返回错误文本；
    /// `which = all` 时逐个尝试，已成功启动的保持运行，错误合并返回
    pub async fn start_service(&self, which: ServiceTarget) -> Result<(), String> {
        let (reply, rx) = oneshot::channel();
        tokio::time::timeout(LIFECYCLE_TIMEOUT, async {
            self.lifecycle
                .send(LifecycleRequest::Start { which, reply })
                .await
                .map_err(|_| "服务生命周期线程已退出".to_string())?;
            rx.await.map_err(|_| "服务生命周期线程未应答".to_string())?
        })
        .await
        .map_err(|_| "服务生命周期线程响应超时".to_string())?
    }

    /// 停止指定服务（未运行时幂等成功）
    ///
    /// # Errors
    /// 生命周期线程不可用时返回错误文本
    pub async fn stop_service(&self, which: ServiceTarget) -> Result<(), String> {
        let (reply, rx) = oneshot::channel();
        tokio::time::timeout(LIFECYCLE_TIMEOUT, async {
            self.lifecycle
                .send(LifecycleRequest::Stop { which, reply })
                .await
                .map_err(|_| "服务生命周期线程已退出".to_string())?;
            rx.await.map_err(|_| "服务生命周期线程未应答".to_string())
        })
        .await
        .map_err(|_| "服务生命周期线程响应超时".to_string())?
    }

    /// 重启指定服务：先停后启（未运行时等价于直接启动）
    ///
    /// # Errors
    /// 启动失败或生命周期线程不可用时返回错误文本
    pub async fn restart_service(&self, which: ServiceTarget) -> Result<(), String> {
        let (reply, rx) = oneshot::channel();
        tokio::time::timeout(LIFECYCLE_TIMEOUT, async {
            self.lifecycle
                .send(LifecycleRequest::Restart { which, reply })
                .await
                .map_err(|_| "服务生命周期线程已退出".to_string())?;
            rx.await.map_err(|_| "服务生命周期线程未应答".to_string())?
        })
        .await
        .map_err(|_| "服务生命周期线程响应超时".to_string())?
    }

    /// 配置热重载：重启指定协议中仍在运行的服务（`SaveConfig` 落盘后调用）
    ///
    /// # Errors
    /// 生命周期线程不可用，或服务按新配置重启失败时返回错误文本
    pub async fn reload_services(&self, which: ServiceTarget) -> Result<(), String> {
        let (reply, rx) = oneshot::channel();
        tokio::time::timeout(LIFECYCLE_TIMEOUT, async {
            self.lifecycle
                .send(LifecycleRequest::Reload { which, reply })
                .await
                .map_err(|_| "服务生命周期线程已退出".to_string())?;
            rx.await.map_err(|_| "服务生命周期线程未应答".to_string())?
        })
        .await
        .map_err(|_| "服务生命周期线程响应超时".to_string())?
    }

    /// 启动流程：按各自配置启动启用的协议服务（单个失败不致命，仅记 error）
    pub async fn start_enabled_services(&self) {
        if self.current_ftp_config().ftp.enabled
            && let Err(e) = self.start_service(ServiceTarget::Ftp).await
        {
            tracing::error!("FTP 服务启动失败: {e}");
        }
        if self.current_sftp_config().sftp.enabled
            && let Err(e) = self.start_service(ServiceTarget::Sftp).await
        {
            tracing::error!("SFTP 服务启动失败: {e}");
        }
    }

    /// 进程退出前停止全部协议服务
    pub async fn stop_all(&self) {
        if let Err(e) = self.stop_service(ServiceTarget::All).await {
            tracing::warn!("停止协议服务失败: {e}");
        }
    }
}

/// `which = all` 展开为 ftp + sftp 两个目标
fn expand_target(which: ServiceTarget) -> Vec<ServiceTarget> {
    match which {
        ServiceTarget::All => vec![ServiceTarget::Ftp, ServiceTarget::Sftp],
        target => vec![target],
    }
}

/// 生命周期线程内的服务运行时：服务实例 + 运行句柄 + 状态记账
struct ServiceRuntime {
    ftp: FtpService,
    sftp: SftpService,
    ftp_handle: Option<RunningFtpService>,
    sftp_handle: Option<RunningService>,
    ftp_running: Arc<AtomicBool>,
    sftp_running: Arc<AtomicBool>,
}

impl ServiceRuntime {
    fn new(
        ftp_config: Arc<StdRwLock<Config>>,
        sftp_config: Arc<StdRwLock<Config>>,
        ftp_users: Arc<StdMutex<UserManager>>,
        sftp_users: Arc<StdMutex<UserManager>>,
        logging: Arc<Logging>,
        ftp_running: Arc<AtomicBool>,
        sftp_running: Arc<AtomicBool>,
    ) -> Self {
        // 两类协议各自拥有独立的配额/封禁/连接数状态，数据目录也彼此隔离；
        // 日志设施仍由同一进程共享。
        let ftp_security = ftp_config.read_recover().security.clone();
        let sftp_security = sftp_config.read_recover().security.clone();

        let ftp_data_dir = fftp_common::paths::ftp_state_dir();
        let sftp_data_dir = fftp_common::paths::sftp_state_dir();

        let ftp_quota = Arc::new(QuotaManager::new(&ftp_data_dir));
        let ftp_fail2ban = Arc::new(Fail2BanManager::new(&ftp_data_dir, &ftp_security));
        let ftp_connections = Arc::new(ConnectionLimiter::new(&ftp_security));

        let ftp = FtpService::new(ftp_config, ftp_users, Arc::clone(&logging))
            .with_quota(ftp_quota)
            .with_fail2ban(ftp_fail2ban)
            .with_connection_limiter(ftp_connections);

        let sftp_quota = Arc::new(QuotaManager::new(&sftp_data_dir));
        let sftp_fail2ban = Arc::new(Fail2BanManager::new(&sftp_data_dir, &sftp_security));
        let sftp_connections = Arc::new(ConnectionLimiter::new(&sftp_security));

        let sftp = SftpService::new(sftp_config, sftp_users)
            .with_logging(logging)
            .with_quota(sftp_quota)
            .with_fail2ban(sftp_fail2ban)
            .with_connection_limiter(sftp_connections);

        Self {
            ftp,
            sftp,
            ftp_handle: None,
            sftp_handle: None,
            ftp_running,
            sftp_running,
        }
    }

    /// 启动指定服务：逐个尝试，错误合并返回（单个失败不影响另一个）
    async fn start(&mut self, which: ServiceTarget) -> Result<(), String> {
        let mut errors = Vec::new();
        for target in expand_target(which) {
            let result = match target {
                ServiceTarget::Ftp => self.start_ftp().await,
                ServiceTarget::Sftp => self.start_sftp().await,
                ServiceTarget::All => continue,
            };
            if let Err(e) = result {
                tracing::error!("{e}");
                errors.push(e);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// 停止指定服务（未运行时幂等）
    async fn stop(&mut self, which: ServiceTarget) {
        for target in expand_target(which) {
            match target {
                ServiceTarget::Ftp => self.stop_ftp().await,
                ServiceTarget::Sftp => self.stop_sftp().await,
                ServiceTarget::All => {}
            }
        }
    }

    /// 重启指定服务：先停后启
    async fn restart(&mut self, which: ServiceTarget) -> Result<(), String> {
        self.stop(which).await;
        self.start(which).await
    }

    /// 配置热重载：只重启指定协议中在跑的服务
    async fn reload(&mut self, which: ServiceTarget) -> Result<(), String> {
        let mut errors = Vec::new();
        if matches!(which, ServiceTarget::All | ServiceTarget::Ftp) && self.ftp.is_running() {
            self.stop_ftp().await;
            if let Err(e) = self.start_ftp().await {
                tracing::error!("FTP 服务按新配置重启失败: {e}");
                errors.push(format!("FTP: {e}"));
            }
        }
        if matches!(which, ServiceTarget::All | ServiceTarget::Sftp)
            && self
                .sftp_handle
                .as_ref()
                .is_some_and(RunningService::is_running)
        {
            self.stop_sftp().await;
            if let Err(e) = self.start_sftp().await {
                tracing::error!("SFTP 服务按新配置重启失败: {e}");
                errors.push(format!("SFTP: {e}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// 真实运行状态（以服务自身标志为准），并回写状态字段
    fn status(&self) -> (bool, bool) {
        let ftp = self.ftp.is_running();
        let sftp = self
            .sftp_handle
            .as_ref()
            .is_some_and(RunningService::is_running);
        self.ftp_running.store(ftp, Ordering::SeqCst);
        self.sftp_running.store(sftp, Ordering::SeqCst);
        (ftp, sftp)
    }

    async fn start_ftp(&mut self) -> Result<(), String> {
        if self
            .ftp_handle
            .as_ref()
            .is_some_and(RunningFtpService::is_running)
        {
            self.ftp_running.store(true, Ordering::SeqCst);
            return Ok(()); // 已在运行：幂等成功
        }
        self.ftp_handle = None; // 清理监听任务已退出的失效句柄

        match self.ftp.start().await {
            Ok(running) => {
                self.ftp_handle = Some(running);
                self.ftp_running.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(e) => {
                self.ftp_running.store(false, Ordering::SeqCst);
                Err(format!("FTP 服务启动失败: {e:#}"))
            }
        }
    }

    async fn start_sftp(&mut self) -> Result<(), String> {
        if self
            .sftp_handle
            .as_ref()
            .is_some_and(RunningService::is_running)
        {
            self.sftp_running.store(true, Ordering::SeqCst);
            return Ok(());
        }
        self.sftp_handle = None;

        match self.sftp.start().await {
            Ok(running) => {
                self.sftp_handle = Some(running);
                self.sftp_running.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(e) => {
                self.sftp_running.store(false, Ordering::SeqCst);
                Err(format!("SFTP 服务启动失败: {e:#}"))
            }
        }
    }

    async fn stop_ftp(&mut self) {
        if let Some(running) = self.ftp_handle.take() {
            running.stop().await;
        }
        self.ftp_running.store(false, Ordering::SeqCst);
    }

    async fn stop_sftp(&mut self) {
        if let Some(running) = self.sftp_handle.take() {
            running.stop().await;
        }
        self.sftp_running.store(false, Ordering::SeqCst);
    }
}

/// 拉起服务生命周期线程：专用 current-thread 运行时驱动非 `Send` 的服务 future
fn spawn_lifecycle_thread(
    ftp_config: Arc<StdRwLock<Config>>,
    sftp_config: Arc<StdRwLock<Config>>,
    ftp_users: Arc<StdMutex<UserManager>>,
    sftp_users: Arc<StdMutex<UserManager>>,
    logging: Arc<Logging>,
    ftp_running: Arc<AtomicBool>,
    sftp_running: Arc<AtomicBool>,
) -> mpsc::Sender<LifecycleRequest> {
    let (tx, mut rx) = mpsc::channel(32);
    std::thread::Builder::new()
        .name("fftpd-services".to_string())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("构建服务生命周期运行时失败");
            runtime.block_on(async move {
                let mut services = ServiceRuntime::new(
                    ftp_config,
                    sftp_config,
                    ftp_users,
                    sftp_users,
                    logging,
                    ftp_running,
                    sftp_running,
                );
                while let Some(req) = rx.recv().await {
                    match req {
                        LifecycleRequest::Start { which, reply } => {
                            let _ = reply.send(services.start(which).await);
                        }
                        LifecycleRequest::Stop { which, reply } => {
                            services.stop(which).await;
                            let _ = reply.send(());
                        }
                        LifecycleRequest::Restart { which, reply } => {
                            let _ = reply.send(services.restart(which).await);
                        }
                        LifecycleRequest::Reload { which, reply } => {
                            let _ = reply.send(services.reload(which).await);
                        }
                        LifecycleRequest::Status { reply } => {
                            let _ = reply.send(services.status());
                        }
                    }
                }
                tracing::debug!("服务生命周期线程退出");
            });
        })
        .expect("启动服务生命周期线程失败");
    tx
}
