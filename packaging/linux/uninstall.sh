#!/usr/bin/env bash
# fftps Linux 通用 tar.gz 卸载脚本（用户级，无需 root）
#
# 用法：
#   ./uninstall.sh            # 删除程序、服务单元与桌面入口，保留配置
#   ./uninstall.sh --purge    # 同时删除 ~/.config/fftpd 与运行状态
#   ./uninstall.sh --prefix DIR
#
# 环境变量：PREFIX / XDG_CONFIG_HOME / XDG_DATA_HOME / XDG_STATE_HOME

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
    --purge         同时删除配置与运行状态
    -h, --help      显示此帮助
EOF
}

PREFIX="${PREFIX:-$HOME/.local}"
PURGE=0

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2 ;;
        --purge) PURGE=1; shift ;;
        -h|--help) show_help; exit 0 ;;
        *) log_error "未知选项: $1"; show_help; exit 1 ;;
    esac
done

case "$PREFIX" in
    "~") PREFIX="$HOME" ;;
    "~/"*) PREFIX="$HOME/${PREFIX#\~/}" ;;
esac

BIN_DIR="${PREFIX}/bin"
SHARE_DIR="${PREFIX}/share/fftps"
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
STATE_HOME="${XDG_STATE_HOME:-$HOME/.local/state}"
UNIT_DIR="${CONFIG_HOME}/systemd/user"
DESKTOP_DIR="${DATA_HOME}/applications"
ICON_DIR="${DATA_HOME}/icons/hicolor/scalable/apps"
CONFIG_DIR="${CONFIG_HOME}/fftpd"
STATE_DIR="${STATE_HOME}/fftpd"

log_info "从 ${PREFIX} 卸载 fftps"

if command -v systemctl > /dev/null 2>&1 && systemctl --user show-environment > /dev/null 2>&1; then
    systemctl --user disable --now fftp-http 2> /dev/null || true
    systemctl --user disable --now fftpd 2> /dev/null || true
fi

rm -f \
    "${UNIT_DIR}/fftpd.service" \
    "${UNIT_DIR}/fftp-http.service" \
    "${DESKTOP_DIR}/fftps.desktop" \
    "${ICON_DIR}/fftps.svg" \
    "${BIN_DIR}/fftpd" \
    "${BIN_DIR}/fftp-http"

# 清理 enable 留下的悬空 wants 符号链接（systemctl disable 已处理，兜底）
rm -f \
    "${UNIT_DIR}/default.target.wants/fftpd.service" \
    "${UNIT_DIR}/default.target.wants/fftp-http.service" 2> /dev/null || true

rm -rf "$SHARE_DIR"

if command -v systemctl > /dev/null 2>&1 && systemctl --user show-environment > /dev/null 2>&1; then
    systemctl --user daemon-reload || true
fi

if command -v update-desktop-database > /dev/null 2>&1; then
    update-desktop-database -q "$DESKTOP_DIR" 2> /dev/null || true
fi
if command -v gtk-update-icon-cache > /dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f "${DATA_HOME}/icons/hicolor" 2> /dev/null || true
fi

if [ "$PURGE" -eq 1 ]; then
    rm -rf "$CONFIG_DIR" "$STATE_DIR"
    log_info "已删除配置与运行状态: ${CONFIG_DIR}, ${STATE_DIR}"
else
    log_info "已保留配置与运行状态: ${CONFIG_DIR}, ${STATE_DIR}"
    log_info "如需彻底删除，请执行: $0 --purge"
fi

log_success "卸载完成"
