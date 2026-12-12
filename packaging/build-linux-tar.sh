#!/usr/bin/env bash
# fftps Linux 通用 tar.gz 打包脚本（x86_64 / aarch64）
#
# 产出统一放到 dist/：
#   dist/fftps-<version>-linux-x86_64.tar.gz
#   dist/fftps-<version>-linux-aarch64.tar.gz
#
# 归档内容（扁平结构，解压后执行 ./install.sh 即装）：
#   fftpd / fftp-http
#   install.sh / uninstall.sh（用户级安装，无需 root）
#   config.toml / ftp.toml / sftp.toml / fftp-http.toml（配置模板，安装时仅首次预置）
#   fftps.desktop / fftps.svg / fftpd.service / fftp-http.service
#   README.txt
#
# 与 deb/rpm/flatpak 的差异：不依赖发行版包管理器，直接把二进制与
# systemd 用户单元安装到 ~/.local（可通过 --prefix 覆盖）。
#
# 示例:
#   ./packaging/build-linux-tar.sh -a x86_64 -b dist/x86_64-unknown-linux-gnu
#   ./packaging/build-linux-tar.sh -a aarch64 -b dist/aarch64-unknown-linux-gnu

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1" >&2; }

show_help() {
    cat << EOF
用法: $0 [选项]

选项:
    -a, --arch ARCH      目标架构 (x86_64, aarch64) [默认: 宿主架构]
    -b, --bin-dir DIR    预编译产物目录 [默认: dist/<linux-target>]
    -o, --output DIR     产物输出目录 [默认: dist]
    -v, --version VER    包版本 [默认: 读取 Cargo.toml]
    -h, --help           显示此帮助
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
PACKAGING_DIR="${PROJECT_DIR}/packaging"
DIST_DIR="${PROJECT_DIR}/dist"

ARCH=""
BIN_DIR=""
OUTPUT_DIR="$DIST_DIR"
CUSTOM_VERSION=""

while [ $# -gt 0 ]; do
    case "$1" in
        -a|--arch) ARCH="$2"; shift 2 ;;
        -b|--bin-dir) BIN_DIR="$2"; shift 2 ;;
        -o|--output) OUTPUT_DIR="$2"; shift 2 ;;
        -v|--version) CUSTOM_VERSION="$2"; shift 2 ;;
        -h|--help) show_help; exit 0 ;;
        *) log_error "未知选项: $1"; show_help; exit 1 ;;
    esac
done

if [ -z "$ARCH" ]; then
    case "$(uname -m)" in
        x86_64|amd64) ARCH=x86_64 ;;
        aarch64|arm64) ARCH=aarch64 ;;
        *) log_error "无法识别宿主架构: $(uname -m)；请用 -a 指定"; exit 1 ;;
    esac
fi

case "$ARCH" in
    x86_64|amd64) ARCH=x86_64; TARGET=x86_64-unknown-linux-gnu ;;
    aarch64|arm64) ARCH=aarch64; TARGET=aarch64-unknown-linux-gnu ;;
    *) log_error "不支持的架构: $ARCH（仅支持 x86_64 / aarch64）"; exit 1 ;;
esac

if [ -n "$CUSTOM_VERSION" ]; then
    VERSION="$CUSTOM_VERSION"
else
    VERSION=$(grep -m1 '^version = ' "${PROJECT_DIR}/Cargo.toml" | cut -d'"' -f2)
fi

[ -z "$BIN_DIR" ] && BIN_DIR="${DIST_DIR}/${TARGET}"

for bin in fftpd fftp-http; do
    if [ ! -f "${BIN_DIR}/${bin}" ]; then
        log_error "缺少可执行文件: ${BIN_DIR}/${bin}"
        log_info "先执行 packaging/build.sh ${TARGET}"
        exit 1
    fi
done

for mat in install.sh uninstall.sh; do
    if [ ! -f "${PACKAGING_DIR}/linux/${mat}" ]; then
        log_error "缺少打包物料: packaging/linux/${mat}"
        exit 1
    fi
done

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

install -m 0755 "${BIN_DIR}/fftpd" "${BIN_DIR}/fftp-http" "$STAGE/"
install -m 0755 "${PACKAGING_DIR}/linux/install.sh" "${PACKAGING_DIR}/linux/uninstall.sh" "$STAGE/"
install -m 0644 \
    "${PACKAGING_DIR}/common/config.toml" \
    "${PACKAGING_DIR}/common/ftp.toml" \
    "${PACKAGING_DIR}/common/sftp.toml" \
    "${PACKAGING_DIR}/common/fftp-http.toml" \
    "${PACKAGING_DIR}/common/fftps.desktop" \
    "${PACKAGING_DIR}/common/fftps.svg" \
    "${PACKAGING_DIR}/common/fftpd.service" \
    "${PACKAGING_DIR}/common/fftp-http.service" \
    "$STAGE/"

cat > "${STAGE}/README.txt" << EOF
fftps ${VERSION} Linux 通用版（${ARCH}）
========================================

解压后在终端执行安装脚本（用户级，无需 root）：

    ./install.sh

默认安装到 ~/.local：
    ~/.local/bin/fftpd
    ~/.local/bin/fftp-http
    ~/.config/systemd/user/{fftpd,fftp-http}.service
    ~/.local/share/applications/fftps.desktop
    ~/.config/fftpd/{config,fftp-http}.toml（已存在则不覆盖）

启动 Web 管理界面：
    从应用菜单打开「fftps」，或执行：
    ~/.local/bin/fftp-http launch

卸载：
    ./uninstall.sh            # 保留 ~/.config/fftpd 配置
    ./uninstall.sh --purge    # 同时删除配置与运行状态

安装到其它位置：
    ./install.sh --prefix /opt/fftps
EOF
chmod 0644 "${STAGE}/README.txt"

TAR_FILE="${OUTPUT_DIR}/fftps-${VERSION}-linux-${ARCH}.tar.gz"
# 只打包文件本身，不写入 ./ 目录条目，避免解压时改动目标目录权限
(cd "$STAGE" && tar --sort=name --owner=0 --group=0 --numeric-owner \
    -czf "$TAR_FILE" ./*)

log_success "构建成功: ${TAR_FILE} ($(du -h "$TAR_FILE" | cut -f1))"
