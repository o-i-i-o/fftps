#!/usr/bin/env bash
# fftps Linux 通用 tar.gz 安装脚本（用户级，无需 root）
#
# 安装位置（默认 PREFIX=~/.local）：
#   $PREFIX/bin/fftpd
#   $PREFIX/bin/fftp-http
#   $PREFIX/share/fftps/          配置模板与图标
#   ~/.config/systemd/user/       fftpd.service / fftp-http.service
#   ~/.local/share/applications/  fftps.desktop
#   ~/.local/share/icons/...      fftps.svg
#   ~/.config/fftpd/              config.toml / ftp.toml / sftp.toml / fftp-http.toml（已存在则不覆盖）
#
# 用法：
#   ./install.sh                  # 安装并启动 fftpd
#   ./install.sh --no-start       # 只安装，不启动服务
#   ./install.sh --prefix DIR     # 自定义安装前缀（需当前用户可写）
#
# 卸载：./uninstall.sh [--purge]

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_success() { echo -e "${GREEN}[OK]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1" >&2; }

show_help() {
    cat << EOF
用法: $0 [选项]

选项:
    --prefix DIR    安装前缀 [默认: ~/.local]
    --no-start      安装后不启动 fftpd 用户服务
    -h, --help      显示此帮助

环境变量:
    PREFIX          同 --prefix
    XDG_CONFIG_HOME / XDG_DATA_HOME / XDG_STATE_HOME  遵循 XDG 规范
EOF
}

PREFIX="${PREFIX:-$HOME/.local}"
START=1

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2 ;;
        --no-start) START=0; shift ;;
        -h|--help) show_help; exit 0 ;;
        *) log_error "未知选项: $1"; show_help; exit 1 ;;
    esac
done

case "$PREFIX" in
    "~") PREFIX="$HOME" ;;
    "~/"*) PREFIX="$HOME/${PREFIX#\~/}" ;;
esac

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

BIN_DIR="${PREFIX}/bin"
SHARE_DIR="${PREFIX}/share/fftps"
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
UNIT_DIR="${CONFIG_HOME}/systemd/user"
DESKTOP_DIR="${DATA_HOME}/applications"
ICON_DIR="${DATA_HOME}/icons/hicolor/scalable/apps"
CONFIG_DIR="${CONFIG_HOME}/fftpd"

for bin in fftpd fftp-http; do
    if [ ! -f "${SRC_DIR}/${bin}" ]; then
        log_error "缺少可执行文件: ${SRC_DIR}/${bin}"
        log_info "请在解压后的目录中运行本脚本"
        exit 1
    fi
done

if ! mkdir -p "$BIN_DIR" 2> /dev/null || [ ! -w "$BIN_DIR" ]; then
    log_error "安装目录不可写: $BIN_DIR"
    log_info "可指定其它前缀，例如: $0 --prefix \"\$HOME/.local\""
    exit 1
fi

# sed 替换串转义（路径可能包含 & 或 |）
sed_escape() { printf '%s' "$1" | sed 's/[&|]/\\&/g'; }
BIN_DIR_ESC="$(sed_escape "$BIN_DIR")"

log_info "安装 fftps 到 ${PREFIX}"

install -Dm755 "${SRC_DIR}/fftpd" "${BIN_DIR}/fftpd"
install -Dm755 "${SRC_DIR}/fftp-http" "${BIN_DIR}/fftp-http"

install -Dm644 "${SRC_DIR}/config.toml" "${SHARE_DIR}/config.toml"
install -Dm644 "${SRC_DIR}/ftp.toml" "${SHARE_DIR}/ftp.toml"
install -Dm644 "${SRC_DIR}/sftp.toml" "${SHARE_DIR}/sftp.toml"
install -Dm644 "${SRC_DIR}/fftp-http.toml" "${SHARE_DIR}/fftp-http.toml"
install -Dm644 "${SRC_DIR}/fftps.svg" "${SHARE_DIR}/fftps.svg"
install -Dm644 "${SRC_DIR}/fftps.svg" "${ICON_DIR}/fftps.svg"

# systemd 用户单元：把包内 /usr/bin 路径替换为实际安装位置
install -Dm644 "${SRC_DIR}/fftpd.service" "${UNIT_DIR}/fftpd.service"
install -Dm644 "${SRC_DIR}/fftp-http.service" "${UNIT_DIR}/fftp-http.service"
sed -i "s|/usr/bin/fftpd|${BIN_DIR_ESC}/fftpd|g" "${UNIT_DIR}/fftpd.service" "${UNIT_DIR}/fftp-http.service"
sed -i "s|/usr/bin/fftp-http|${BIN_DIR_ESC}/fftp-http|g" "${UNIT_DIR}/fftpd.service" "${UNIT_DIR}/fftp-http.service"

# 桌面入口：指向当前安装的 fftp-http
install -Dm644 "${SRC_DIR}/fftps.desktop" "${DESKTOP_DIR}/fftps.desktop"
sed -i "s|^Exec=.*|Exec=${BIN_DIR_ESC}/fftp-http launch|" "${DESKTOP_DIR}/fftps.desktop"

# 首次安装预置配置；已有配置绝不覆盖
seed_config() {
    local src="$1" name="$2" dest="${CONFIG_DIR}/$2"
    [ -f "$src" ] || return 0
    if [ -e "$dest" ]; then
        log_info "保留已有配置: ${dest}"
        return 0
    fi
    mkdir -p "$CONFIG_DIR"
    local home_esc
    home_esc="$(sed_escape "$HOME")"
    sed "s|~|${home_esc}|g" "$src" > "$dest"
    chmod 600 "$dest"
    log_info "已生成配置: ${dest}"
}

seed_config "${SRC_DIR}/config.toml" config.toml
seed_config "${SRC_DIR}/ftp.toml" ftp.toml
seed_config "${SRC_DIR}/sftp.toml" sftp.toml
seed_config "${SRC_DIR}/fftp-http.toml" fftp-http.toml

# 刷新桌面数据库与图标缓存（失败不影响安装）
if command -v update-desktop-database > /dev/null 2>&1; then
    update-desktop-database -q "$DESKTOP_DIR" 2> /dev/null || true
fi
if command -v gtk-update-icon-cache > /dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f "${DATA_HOME}/icons/hicolor" 2> /dev/null || true
fi

# systemd 用户服务：仅 fftpd 常驻；fftp-http 由桌面入口按需启动
if command -v systemctl > /dev/null 2>&1 && systemctl --user show-environment > /dev/null 2>&1; then
    systemctl --user daemon-reload
    if [ "$START" -eq 1 ]; then
        if systemctl --user is-active --quiet fftpd; then
            # 覆盖安装：重启以加载新二进制
            if systemctl --user restart fftpd; then
                log_success "已重启 fftpd 用户服务"
            else
                log_warn "重启 fftpd 失败，请检查 systemctl --user status fftpd"
            fi
        elif systemctl --user enable --now fftpd; then
            log_success "已启用并启动 fftpd 用户服务"
        else
            log_warn "启动 fftpd 失败，请检查 systemctl --user status fftpd"
        fi
        # fftp-http 平时按需启动；若正在运行则重启以加载新前端
        if systemctl --user is-active --quiet fftp-http; then
            if systemctl --user restart fftp-http; then
                log_info "已重启正在运行的 fftp-http 用户服务"
            else
                log_warn "重启 fftp-http 失败，可从桌面入口重新启动"
            fi
        fi
    else
        if systemctl --user enable fftpd; then
            log_info "已启用 fftpd，未启动（--no-start）"
        else
            log_warn "启用 fftpd 失败，请手动执行 systemctl --user enable fftpd"
        fi
    fi
else
    log_warn "未检测到可用的 systemd 用户会话，跳过服务注册"
    log_info "登录桌面后手动执行："
    log_info "  systemctl --user daemon-reload"
    log_info "  systemctl --user enable --now fftpd"
fi

log_success "安装完成"
echo
echo "启动 Web 管理界面："
echo "  从应用菜单打开「fftps」，或执行："
echo "    ${BIN_DIR}/fftp-http launch"
echo
echo "首次启动会自动进入本机 setup 引导页（默认 http://127.0.0.1:8080）"
echo "卸载：${SRC_DIR}/uninstall.sh [--purge]"
