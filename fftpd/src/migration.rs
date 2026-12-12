//! 旧版统一数据的一次性迁移（≤ 0.1.7）
//!
//! 拆分后 FTP/SFTP 分别使用：
//! - `ftp.toml` / `sftp.toml`（各自协议段 + `[security]`）；
//! - `ftp-users.json` / `sftp-users.json`；
//! - `<state>/ftp/` 与 `<state>/sftp/` 下的配额、Fail2Ban 数据。
//!
//! 旧版只有 `config.toml`、`users.json` 和状态目录根下的 `quota.json` /
//! `fail2ban.json`。首次启动新版本时把旧数据复制到尚不存在的新位置，
//! 已存在的新文件绝不覆盖；随后把旧文件改名为 `*.pre-split` 归档，
//! 避免用户主动删除某个新文件后又被旧数据重新填充。

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use fftp_common::config::{Config, FtpConfigFile, SftpConfigFile, SharedConfig};

/// 迁移结果（供 main 在日志设施初始化后记录）
#[derive(Debug, Default, Clone, Copy)]
pub struct MigrationReport {
    pub config: bool,
    pub users: bool,
    pub state: bool,
}

/// 按当前平台路径执行一次性迁移
///
/// # Errors
/// 旧配置无法读取/解析、新配置落盘失败或旧文件归档失败时返回错误。
/// 用户库与状态文件的复制/归档 I/O 失败同样返回错误，避免在数据未完整
/// 复制时删除旧文件。
pub fn migrate_legacy_data() -> Result<MigrationReport> {
    let config = migrate_config(
        &fftp_common::paths::config_path(),
        &fftp_common::paths::ftp_config_path(),
        &fftp_common::paths::sftp_config_path(),
    )?;

    let users = migrate_users(
        &fftp_common::paths::legacy_users_path(),
        &fftp_common::paths::ftp_users_path(),
        &fftp_common::paths::sftp_users_path(),
    )?;

    let state_dir = fftp_common::paths::state_dir();
    let state = migrate_state_files(
        &state_dir,
        &fftp_common::paths::ftp_state_dir(),
        &fftp_common::paths::sftp_state_dir(),
    )?;

    Ok(MigrationReport {
        config,
        users,
        state,
    })
}

/// 迁移旧 `config.toml`：拆出 FTP/SFTP 独立文件，并把共享文件收敛为
/// 仅含 `[logging]`。
fn migrate_config(legacy_path: &Path, ftp_path: &Path, sftp_path: &Path) -> Result<bool> {
    if !legacy_path.exists() {
        return Ok(false);
    }

    let raw = std::fs::read_to_string(legacy_path)
        .with_context(|| format!("读取旧配置失败: {}", legacy_path.display()))?;
    let value: toml::Value =
        toml::from_str(&raw).with_context(|| format!("解析配置失败: {}", legacy_path.display()))?;
    let has_protocol_sections = value.as_table().is_some_and(|table| {
        ["ftp", "sftp", "security"]
            .iter()
            .any(|key| table.contains_key(*key))
    });
    if !has_protocol_sections {
        // 已是拆分后的共享配置（仅 [logging]，或不含协议段的未知字段）。
        return Ok(false);
    }

    // 安装脚本可能已先放入默认模板。与默认值完全一致的目标视为尚未
    // 自定义，允许旧配置覆盖；任何用户改动过的文件都优先保留。
    let replace_ftp = needs_legacy_values::<FtpConfigFile>(ftp_path);
    let replace_sftp = needs_legacy_values::<SftpConfigFile>(sftp_path);
    let legacy = (replace_ftp || replace_sftp)
        .then(|| -> Result<Config> {
            toml::from_str::<Config>(&raw)
                .with_context(|| format!("解析旧版统一配置失败: {}", legacy_path.display()))
        })
        .transpose()?;

    if let Some(legacy) = &legacy {
        if replace_ftp {
            FtpConfigFile::from_runtime(legacy)
                .save(ftp_path)
                .with_context(|| format!("生成 FTP 配置失败: {}", ftp_path.display()))?;
        }
        if replace_sftp {
            SftpConfigFile::from_runtime(legacy)
                .save(sftp_path)
                .with_context(|| format!("生成 SFTP 配置失败: {}", sftp_path.display()))?;
        }
    }

    // 两个独立文件都已存在时不再需要旧协议段；优先从旧配置提取日志，
    // 即使协议文件均已自定义（此时没有构造 legacy）也保留原日志设置。
    let shared = match &legacy {
        Some(legacy) => SharedConfig {
            logging: legacy.logging.clone(),
        },
        None => toml::from_str::<Config>(&raw)
            .map(|legacy| SharedConfig {
                logging: legacy.logging,
            })
            .or_else(|_| toml::from_str::<SharedConfig>(&raw))
            .with_context(|| format!("解析共享日志配置失败: {}", legacy_path.display()))?,
    };

    // 先完整保留旧文件副本，再把原路径原子收敛为共享配置；即使随后写
    // 共享文件失败，旧协议配置仍在原路径与 `.pre-split` 副本中。
    preserve_copy(legacy_path)?;
    shared
        .save(legacy_path)
        .with_context(|| format!("收敛共享配置失败: {}", legacy_path.display()))?;
    Ok(true)
}

/// 旧统一用户库复制到两个协议（仅填充不存在的目标），随后归档旧文件。
fn migrate_users(legacy_path: &Path, ftp_path: &Path, sftp_path: &Path) -> Result<bool> {
    if !legacy_path.exists() {
        return Ok(false);
    }

    copy_if_missing(legacy_path, ftp_path)?;
    copy_if_missing(legacy_path, sftp_path)?;
    archive_once(legacy_path)?;
    Ok(true)
}

/// 旧配额/封禁数据分别复制到两个协议状态目录（仅填充不存在的目标）。
fn migrate_state_files(state_dir: &Path, ftp_dir: &Path, sftp_dir: &Path) -> Result<bool> {
    let mut migrated = false;
    for name in ["quota.json", "fail2ban.json"] {
        let source = state_dir.join(name);
        if !source.exists() {
            continue;
        }
        copy_if_missing(&source, &ftp_dir.join(name))?;
        copy_if_missing(&source, &sftp_dir.join(name))?;
        archive_once(&source)?;
        migrated = true;
    }
    Ok(migrated)
}

/// 目标缺失，或内容恰好等于内置默认值（例如安装脚本预置的模板）时，
/// 才允许用旧统一配置填充。解析失败/已自定义的文件保持原样。
fn needs_legacy_values<T>(path: &Path) -> bool
where
    T: serde::de::DeserializeOwned + serde::Serialize + Default,
{
    if !path.exists() {
        return true;
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(value) = toml::from_str::<T>(&raw) else {
        return false;
    };
    let Ok(value) = toml::Value::try_from(value) else {
        return false;
    };
    let Ok(default) = toml::Value::try_from(T::default()) else {
        return false;
    };
    value == default
}

/// 目标不存在时复制（保留权限位）；目标已存在则视为用户/新版本数据优先。
fn copy_if_missing(source: &Path, target: &Path) -> Result<()> {
    if target.exists() {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建目录失败: {}", parent.display()))?;
    }
    std::fs::copy(source, target).with_context(|| {
        format!(
            "复制旧数据失败: {} -> {}",
            source.display(),
            target.display()
        )
    })?;
    Ok(())
}

/// 把已迁移的旧文件改名为 `<file>.pre-split`；归档名已存在时删除源文件，
/// 保证迁移只执行一次。
fn archive_once(path: &Path) -> Result<()> {
    let archive = pre_split_path(path);
    if archive.exists() {
        std::fs::remove_file(path)
            .with_context(|| format!("清理已迁移旧文件失败: {}", path.display()))?;
        return Ok(());
    }
    std::fs::rename(path, &archive).with_context(|| {
        format!(
            "归档旧数据失败: {} -> {}",
            path.display(),
            archive.display()
        )
    })?;
    Ok(())
}

/// 保留一份旧文件副本但不移除原文件（用于原路径还要写入新内容的场景）。
/// 已存在归档时保留首次迁移的副本，不覆盖。
fn preserve_copy(path: &Path) -> Result<()> {
    let archive = pre_split_path(path);
    if archive.exists() {
        return Ok(());
    }
    std::fs::copy(path, &archive).with_context(|| {
        format!(
            "备份旧配置失败: {} -> {}",
            path.display(),
            archive.display()
        )
    })?;
    Ok(())
}

/// `config.toml` → `config.toml.pre-split`（其他文件同理追加后缀）
fn pre_split_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().map_or_else(
        || "legacy".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    name.push_str(".pre-split");
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_legacy_config() -> Config {
        let mut config = Config::default();
        config.ftp.port = 2121;
        config.ftp.welcome_message = "old-ftp".to_string();
        config.sftp.port = 2222;
        config.security.max_connections = 42;
        config.logging.log_level = "debug".to_string();
        config
    }

    #[test]
    fn config_splits_once_and_preserves_existing_protocol_file() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("config.toml");
        let ftp = dir.path().join("ftp.toml");
        let sftp = dir.path().join("sftp.toml");

        let old = sample_legacy_config();
        old.save(&legacy).unwrap();

        // 已存在的 FTP 配置优先，不能被旧统一配置覆盖。
        let mut existing_ftp = FtpConfigFile::from_runtime(&old);
        existing_ftp.ftp.welcome_message = "new-ftp".to_string();
        existing_ftp.save(&ftp).unwrap();

        assert!(migrate_config(&legacy, &ftp, &sftp).unwrap());

        let ftp_after = FtpConfigFile::load(&ftp).unwrap();
        assert_eq!(ftp_after.ftp.welcome_message, "new-ftp");
        assert_eq!(ftp_after.security.max_connections, 42);

        let sftp_after = SftpConfigFile::load(&sftp).unwrap();
        assert_eq!(sftp_after.sftp.port, 2222);
        assert_eq!(sftp_after.security.max_connections, 42);

        let shared = SharedConfig::load(&legacy).unwrap();
        assert_eq!(shared.logging.log_level, "debug");
        let raw = std::fs::read_to_string(&legacy).unwrap();
        assert!(!raw.contains("[ftp]"));
        assert!(!raw.contains("[security]"));
        assert!(pre_split_path(&legacy).exists());

        // 再次调用不应重复迁移；删除 SFTP 文件也不会从归档旧文件恢复。
        std::fs::remove_file(&sftp).unwrap();
        assert!(!migrate_config(&legacy, &ftp, &sftp).unwrap());
        assert!(!sftp.exists());
    }

    #[test]
    fn default_templates_are_replaced_but_custom_values_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("config.toml");
        let ftp = dir.path().join("ftp.toml");
        let sftp = dir.path().join("sftp.toml");

        let old = sample_legacy_config();
        old.save(&legacy).unwrap();
        // 安装脚本预置的默认 FTP 模板应继承旧配置。
        FtpConfigFile::default().save(&ftp).unwrap();
        // 用户已自定义的 SFTP 文件不能被覆盖。
        let mut custom_sftp = SftpConfigFile::from_runtime(&old);
        custom_sftp.sftp.port = 2022;
        custom_sftp.save(&sftp).unwrap();

        assert!(migrate_config(&legacy, &ftp, &sftp).unwrap());

        let ftp_after = FtpConfigFile::load(&ftp).unwrap();
        assert_eq!(ftp_after.ftp.welcome_message, "old-ftp");
        let sftp_after = SftpConfigFile::load(&sftp).unwrap();
        assert_eq!(sftp_after.sftp.port, 2022);
    }

    #[test]
    fn shared_only_config_is_left_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("config.toml");
        let ftp = dir.path().join("ftp.toml");
        let sftp = dir.path().join("sftp.toml");
        SharedConfig::default().save(&legacy).unwrap();
        let before = std::fs::read_to_string(&legacy).unwrap();

        assert!(!migrate_config(&legacy, &ftp, &sftp).unwrap());
        assert_eq!(std::fs::read_to_string(&legacy).unwrap(), before);
        assert!(!pre_split_path(&legacy).exists());
    }

    #[test]
    fn users_and_state_are_copied_to_both_protocols_once() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_users = dir.path().join("users.json");
        let ftp_users = dir.path().join("ftp-users.json");
        let sftp_users = dir.path().join("sftp-users.json");
        std::fs::write(&legacy_users, r#"{"users":{}}"#).unwrap();

        assert!(migrate_users(&legacy_users, &ftp_users, &sftp_users).unwrap());
        assert_eq!(
            std::fs::read_to_string(&ftp_users).unwrap(),
            r#"{"users":{}}"#
        );
        assert_eq!(
            std::fs::read_to_string(&sftp_users).unwrap(),
            r#"{"users":{}}"#
        );
        assert!(!legacy_users.exists());
        assert!(pre_split_path(&legacy_users).exists());
        assert!(!migrate_users(&legacy_users, &ftp_users, &sftp_users).unwrap());

        let state = dir.path().join("state");
        let ftp_state = state.join("ftp");
        let sftp_state = state.join("sftp");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("quota.json"), "{}").unwrap();
        std::fs::write(state.join("fail2ban.json"), "{}").unwrap();

        assert!(migrate_state_files(&state, &ftp_state, &sftp_state).unwrap());
        for protocol_dir in [&ftp_state, &sftp_state] {
            assert_eq!(
                std::fs::read_to_string(protocol_dir.join("quota.json")).unwrap(),
                "{}"
            );
            assert_eq!(
                std::fs::read_to_string(protocol_dir.join("fail2ban.json")).unwrap(),
                "{}"
            );
        }
        assert!(!state.join("quota.json").exists());
        assert!(!state.join("fail2ban.json").exists());
        assert!(pre_split_path(&state.join("quota.json")).exists());
    }
}
