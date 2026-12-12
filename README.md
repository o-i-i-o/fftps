fftps 专用于办公室文件共享、打印机扫描服务器等用途，追求小而美：ftp/sftp 后台独立驻守，管理用 fftp-http 进程隔离，支持网络访问。
本程序对 uos、麒麟等系统友好。

## 构建

```sh
cargo build --release -p fftpd -p fftp-http
```

交叉编译与各平台安装包由 `packaging/` 下的脚本调用 cargo 完成，例如：

```sh
./packaging/build.sh x86_64-unknown-linux-gnu
./packaging/build-deb.sh -a amd64
./packaging/build-rpm.sh -a x86_64 -b dist/x86_64-unknown-linux-gnu
```

Debian 源码包使用标准 debhelper + cargo 流程：

```sh
dpkg-buildpackage -b -us -uc
```

## 安装

发布页提供 deb / rpm / flatpak / Linux 通用 tar.gz / Windows 安装包。

Linux 通用 tar.gz 解压后执行 `./install.sh`，即可以当前用户身份安装到 `~/.local`（无需 root）；
执行 `./uninstall.sh` 卸载，`./uninstall.sh --purge` 同时删除配置。

发布资产统一采用 `fftps-<version>-<platform>-<arch>.<ext>` 命名：Linux 平台为
`fftps-<version>-linux-<x86_64|aarch64>.*`，Windows 平台为
`fftps-<version>-windows-<x64|arm64>.*`。deb 包内部 `Architecture` 字段仍为
`amd64` / `arm64`。

