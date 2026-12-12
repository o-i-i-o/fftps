//! IPC 协议类型定义
//!
//! 线上格式为 JSON（外层 4 字节大端长度前缀，见 [`crate::framing`]）：
//!
//! ```jsonc
//! { "type": "request", "id": 1, "cmd": "save_config", "content": "..." }
//! { "type": "response", "id": 1, "status": "ok", "data": { } }
//! { "type": "response", "id": 1, "status": "error", "code": "validation", "message": "..." }
//! { "type": "notification", "event": "log", "entry": { ... } }
//! ```
//!
//! 设计约定（沿用 wftpd.proto 的策略）：配置/用户以原文字符串传输，
//! 由 fftp-common 的共享类型解析校验，保证前后端对 schema 的理解一致。

use serde::{Deserialize, Serialize};
use serde_json::Value;

// 日志线格式与共享层一致：直接复用 fftp-common 的定义，避免逐字段拷贝。
pub use fftp_common::logging::{FileOpLogEntry, LogEntry, LogFileInfo};

/// 单帧载荷上限（4 MiB）：防止损坏/恶意帧导致内存耗尽
pub const MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

/// 一帧 = 一条 [`Message`]
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    /// 握手：客户端在首帧提交共享令牌
    Hello(Hello),
    /// 握手成功应答（服务端在令牌校验通过后回送）
    HelloAck,
    Request(Request),
    Response(Response),
    Notification(Notification),
}

/// 握手帧：本机 IPC 的共享令牌
#[derive(Debug, Serialize, Deserialize)]
pub struct Hello {
    pub token: String,
}

/// 请求：`id` 由客户端分配，响应原样回带
#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub cmd: Command,
}

/// 响应：结果内联（`status` 判别成功/失败）
#[derive(Debug, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(flatten)]
    pub result: OpResult,
}

/// 操作结果
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OpResult {
    Ok {
        #[serde(default)]
        data: Value,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

impl Response {
    #[must_use]
    pub fn ok(id: u64, data: Value) -> Self {
        Self {
            id,
            result: OpResult::Ok { data },
        }
    }

    #[must_use]
    pub fn error(id: u64, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            id,
            result: OpResult::Error {
                code,
                message: message.into(),
            },
        }
    }
}

/// 服务端主动推送（日志订阅等），不与任何请求 id 关联
#[derive(Debug, Serialize, Deserialize)]
pub struct Notification {
    #[serde(flatten)]
    pub event: Event,
}

/// 推送事件
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Log {
        entry: LogEntry,
    },
    /// 文件操作审计实时推送
    FileOp {
        entry: FileOpLogEntry,
    },
    /// 协议服务状态变更（FTP/SFTP 启停/重启/重载后广播）
    ServiceStateChanged {
        /// 本次变更影响的目标服务
        target: ServiceTarget,
        /// 触发变更的动作
        action: ServiceAction,
        ftp_running: bool,
        sftp_running: bool,
    },
}

/// 服务状态变更动作
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
}

/// 控制命令面：wftpd.proto 全量操作 ∪ Windows reload 通道
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    // ---- 服务生命周期 ----
    GetStatus,
    StartService {
        which: ServiceTarget,
    },
    StopService {
        which: ServiceTarget,
    },
    RestartService {
        which: ServiceTarget,
    },
    /// 停止守护进程自身
    Shutdown,
    // ---- 配置与用户（FTP/SFTP 各自独立，日志为共享配置） ----
    GetConfig {
        which: ConfigTarget,
    },
    SaveConfig {
        which: ConfigTarget,
        content: String,
    },
    GetUsers {
        which: ServiceTarget,
    },
    SaveUsers {
        which: ServiceTarget,
        content: String,
    },
    GetInitialState,
    // ---- 目录辅助（后端是配置/用户数据的唯一写入者） ----
    EnsureUserDirectories,
    CreateUserDirectory {
        path: String,
    },
    SetupDirectoryPermissions {
        path: String,
    },
    // ---- 日志 ----
    GetRecentLogs {
        #[serde(default)]
        count: u32,
    },
    /// 最近文件操作审计条目（内存缓冲尾部），形状 `{"entries": [FileOpLogEntry, ...]}`
    GetRecentFileOps {
        #[serde(default)]
        count: u32,
    },
    /// 订阅实时日志：先由服务端补推 `tail_count` 条历史，随后持续推送
    SubscribeLogs {
        #[serde(default)]
        tail_count: u32,
    },
    UnsubscribeLogs,
    /// 订阅文件操作审计：先由服务端补推 `tail_count` 条历史，随后持续推送
    ///
    /// 与 [`Command::SubscribeLogs`] 一样按 IPC 连接记账，每个 SSE 流独占一条连接，
    /// 由服务端按事件类型分流，避免程序日志流与审计流互相串流。
    SubscribeFileOps {
        #[serde(default)]
        tail_count: u32,
    },
    UnsubscribeFileOps,
    /// 订阅协议服务状态变更（FTP/SFTP 启停/重启/重载事件）
    SubscribeServiceState,
    UnsubscribeServiceState,
    GetLogFiles,
    GetLogFileContent {
        path: String,
        count: u32,
    },
    GetFileOpLogFiles,
    GetFileOpLogContent {
        path: String,
        count: u32,
    },
    SaveLogConfig {
        log_dir: String,
        log_level: String,
        max_log_size: u64,
        max_log_files: u32,
        enable_gui_logging: bool,
    },
    WriteAuditLog {
        user: String,
        action: String,
        target: String,
        details: String,
    },
    /// GUI 触发的文件操作审计（如创建用户主目录），写入 file-ops 审计日志
    WriteFileOpLog {
        username: String,
        operation: String,
        file_path: String,
        details: String,
    },
}

/// 服务操作目标
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceTarget {
    #[default]
    All,
    Ftp,
    Sftp,
}

/// 配置读写目标：FTP/SFTP 各自的独立文件，或共享日志配置
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigTarget {
    Ftp,
    Sftp,
    Logging,
}

/// 错误类别（序列化为 `snake_case` 字符串）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// 本地 IO / 连接失败
    Io,
    /// 帧或 JSON 不合法
    Protocol,
    /// 参数/配置校验失败
    Validation,
    /// 目标不存在
    NotFound,
    /// 状态冲突（如用户已存在）
    Conflict,
    /// 服务端内部错误
    Internal,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(msg: &Message) -> Message {
        serde_json::from_str(&serde_json::to_string(msg).unwrap()).unwrap()
    }

    #[test]
    fn request_roundtrip_flattens_cmd() {
        let msg = Message::Request(Request {
            id: 7,
            cmd: Command::SaveConfig {
                which: ConfigTarget::Ftp,
                content: "[ftp]".into(),
            },
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains(r#""cmd":"save_config""#));
        assert!(json.contains(r#""id":7"#));
        match roundtrip(&msg) {
            Message::Request(req) => {
                assert_eq!(req.id, 7);
                assert!(matches!(req.cmd, Command::SaveConfig { .. }));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn unit_variant_command_roundtrip() {
        let msg = Message::Request(Request {
            id: 1,
            cmd: Command::GetStatus,
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains(r#""cmd":"get_status""#));
        match roundtrip(&msg) {
            Message::Request(req) => assert!(matches!(req.cmd, Command::GetStatus)),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn response_roundtrip() {
        let ok = Message::Response(Response::ok(3, serde_json::json!({"ftp_running": true})));
        match roundtrip(&ok) {
            Message::Response(resp) => {
                assert_eq!(resp.id, 3);
                assert!(matches!(resp.result, OpResult::Ok { .. }));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let err = Message::Response(Response::error(4, ErrorCode::Validation, "bad"));
        match roundtrip(&err) {
            Message::Response(resp) => match resp.result {
                OpResult::Error { code, message } => {
                    assert_eq!(code, ErrorCode::Validation);
                    assert_eq!(message, "bad");
                }
                OpResult::Ok { .. } => panic!("unexpected: ok"),
            },
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn file_op_subscription_commands_roundtrip() {
        let subscribe = Message::Request(Request {
            id: 9,
            cmd: Command::SubscribeFileOps { tail_count: 25 },
        });
        let json = serde_json::to_string(&subscribe).unwrap();
        assert!(json.contains(r#""cmd":"subscribe_file_ops""#));
        assert!(json.contains(r#""tail_count":25"#));
        match roundtrip(&subscribe) {
            Message::Request(req) => match req.cmd {
                Command::SubscribeFileOps { tail_count } => assert_eq!(tail_count, 25),
                other => panic!("unexpected: {other:?}"),
            },
            other => panic!("unexpected: {other:?}"),
        }

        let unsubscribe = Message::Request(Request {
            id: 10,
            cmd: Command::UnsubscribeFileOps,
        });
        match roundtrip(&unsubscribe) {
            Message::Request(req) => assert!(matches!(req.cmd, Command::UnsubscribeFileOps)),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn file_op_notification_roundtrip() {
        let msg = Message::Notification(Notification {
            event: Event::FileOp {
                entry: FileOpLogEntry {
                    timestamp: "t".into(),
                    username: "alice".into(),
                    client_ip: "127.0.0.1".into(),
                    operation: "UPLOAD".into(),
                    file_path: "/Desktop/a.txt".into(),
                    file_size: 12,
                    protocol: "FTP".into(),
                    success: true,
                    message: String::new(),
                },
            },
        });
        assert!(
            serde_json::to_string(&msg)
                .unwrap()
                .contains(r#""event":"file_op""#)
        );
        match roundtrip(&msg) {
            Message::Notification(Notification {
                event: Event::FileOp { entry },
            }) => {
                assert_eq!(entry.username, "alice");
                assert_eq!(entry.operation, "UPLOAD");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn notification_roundtrip() {
        let msg = Message::Notification(Notification {
            event: Event::Log {
                entry: LogEntry {
                    timestamp: "t".into(),
                    level: "info".into(),
                    source: "fftpd".into(),
                    message: "hello".into(),
                    client_ip: String::new(),
                    username: String::new(),
                    action: String::new(),
                },
            },
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains(r#""type":"notification""#));
        assert!(json.contains(r#""event":"log""#));
        match roundtrip(&msg) {
            Message::Notification(Notification {
                event: Event::Log { entry },
            }) => assert_eq!(entry.message, "hello"),
            other => panic!("unexpected: {other:?}"),
        }
    }
}
