# fftps RPM 规格（fftps 套件：fftpd + fftp-http）
#
# 由 packaging/build-rpm.sh 调用，使用预编译的 fftpd / fftp-http：
#   rpmbuild -bb --target aarch64 \
#       --define "_fftp_version 0.1.1" \
#       --define "_fftp_bin_dir $PWD/dist/aarch64-unknown-linux-gnu" \
#       --define "_fftp_project_dir $PWD" \
#       packaging/rpm/fftps.spec

%global debug_package %{nil}
# 交叉打包 aarch64 时宿主 strip 无法处理目标 ELF；二进制在 Cargo 构建时已 strip
%global __strip /bin/true
%global __objcopy /bin/true

%{!?_fftp_version:%global _fftp_version 0.1.1}
%{!?_fftp_bin_dir:%global _fftp_bin_dir %{_sourcedir}}
%{!?_fftp_project_dir:%global _fftp_project_dir .}

Name:           fftps
Version:        %{_fftp_version}
Release:        1
Summary:        SFTP/FTP(FTPS) server suite with Web management frontend
License:        GPL-3.0
URL:            https://github.com/fftps/fftps
Conflicts:      fftp-http
Conflicts:      fftp-gui
Requires:       glibc
# 交叉架构打包时关闭宿主依赖扫描，依赖已显式声明
AutoReqProv:    no

%description
Contains the fftpd FTP(FTPS)/SFTP server backend and the fftp-http
Web (HTTP/HTTPS) management frontend, each with its own systemd user
service unit. A desktop entry starts the Web service on demand and
opens it in the default browser.

%install
rm -rf %{buildroot}
install -d %{buildroot}/usr/bin
install -m 0755 %{_fftp_bin_dir}/fftpd %{buildroot}/usr/bin/fftpd
install -m 0755 %{_fftp_bin_dir}/fftp-http %{buildroot}/usr/bin/fftp-http

install -d %{buildroot}/usr/lib/systemd/user
install -m 0644 %{_fftp_project_dir}/packaging/common/fftpd.service %{buildroot}/usr/lib/systemd/user/fftpd.service
install -m 0644 %{_fftp_project_dir}/packaging/common/fftp-http.service %{buildroot}/usr/lib/systemd/user/fftp-http.service

install -d %{buildroot}/usr/share/applications
install -m 0644 %{_fftp_project_dir}/packaging/common/fftps.desktop %{buildroot}/usr/share/applications/fftps.desktop

install -d %{buildroot}/usr/share/icons/hicolor/scalable/apps
install -m 0644 %{_fftp_project_dir}/packaging/common/fftps.svg \
    %{buildroot}/usr/share/icons/hicolor/scalable/apps/fftps.svg
install -d %{buildroot}/usr/share/pixmaps
install -m 0644 %{_fftp_project_dir}/packaging/common/fftps.svg %{buildroot}/usr/share/pixmaps/fftps.svg

install -d %{buildroot}/usr/share/fftpd
install -m 0644 %{_fftp_project_dir}/packaging/common/config.toml %{buildroot}/usr/share/fftpd/config.toml
install -m 0644 %{_fftp_project_dir}/packaging/common/ftp.toml %{buildroot}/usr/share/fftpd/ftp.toml
install -m 0644 %{_fftp_project_dir}/packaging/common/sftp.toml %{buildroot}/usr/share/fftpd/sftp.toml
install -m 0644 %{_fftp_project_dir}/packaging/common/fftp-http.toml \
    %{buildroot}/usr/share/fftpd/fftp-http.toml

install -d %{buildroot}/usr/share/licenses/fftps
install -m 0644 %{_fftp_project_dir}/LICENSE %{buildroot}/usr/share/licenses/fftps/LICENSE

%post
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q || :
fi
for runtime_dir in /run/user/[0-9]*; do
    [ -d "$runtime_dir" ] || continue
    uid="${runtime_dir##*/}"
    user_name=$(getent passwd "$uid" | cut -d: -f1)
    [ -n "$user_name" ] || continue
    XDG_RUNTIME_DIR="$runtime_dir" su -s /bin/sh "$user_name" \
        -c "systemctl --user daemon-reload" >/dev/null 2>&1 || :
    # $1 == 1 首次安装：开启 linger（登出后服务持续驻守）并启用启动 fftpd；
    # 升级：重启所有正在运行的服务（含 active 但未 enabled 的 fftp-http，
    # 否则升级后浏览器仍由旧进程提供旧版界面）；未运行的服务保持原状。
    if [ "$1" -eq 1 ]; then
        if command -v loginctl >/dev/null 2>&1 \
            && loginctl enable-linger "$user_name" >/dev/null 2>&1; then
            mkdir -p /var/lib/fftpd
            grep -qxF "$uid" /var/lib/fftpd/linger.list 2>/dev/null \
                || echo "$uid" >> /var/lib/fftpd/linger.list
        fi
        XDG_RUNTIME_DIR="$runtime_dir" su -s /bin/sh "$user_name" \
            -c "systemctl --user enable --now fftpd" >/dev/null 2>&1 || :
    else
        for service in fftpd fftp-http; do
            if XDG_RUNTIME_DIR="$runtime_dir" su -s /bin/sh "$user_name" \
                -c "systemctl --user is-active --quiet $service" >/dev/null 2>&1; then
                XDG_RUNTIME_DIR="$runtime_dir" su -s /bin/sh "$user_name" \
                    -c "systemctl --user restart $service" >/dev/null 2>&1 || :
            fi
        done
    fi
done
exit 0

%preun
if [ "$1" -eq 0 ]; then
    for runtime_dir in /run/user/[0-9]*; do
        [ -d "$runtime_dir" ] || continue
        uid="${runtime_dir##*/}"
        user_name=$(getent passwd "$uid" | cut -d: -f1)
        [ -n "$user_name" ] || continue
        for service in fftpd fftp-http; do
            XDG_RUNTIME_DIR="$runtime_dir" su -s /bin/sh "$user_name" \
                -c "systemctl --user disable --now $service" >/dev/null 2>&1 || :
        done
    done
fi
exit 0

%postun
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q || :
fi
# 卸载（$1 == 0）时回收安装时开启的 linger（仅限本包记录的 uid）
if [ "$1" -eq 0 ] && [ -f /var/lib/fftpd/linger.list ] && command -v loginctl >/dev/null 2>&1; then
    while read -r linger_uid; do
        [ -n "$linger_uid" ] || continue
        loginctl disable-linger "$linger_uid" >/dev/null 2>&1 || :
    done < /var/lib/fftpd/linger.list
    rm -f /var/lib/fftpd/linger.list
    rmdir /var/lib/fftpd 2>/dev/null || :
fi
for runtime_dir in /run/user/[0-9]*; do
    [ -d "$runtime_dir" ] || continue
    uid="${runtime_dir##*/}"
    user_name=$(getent passwd "$uid" | cut -d: -f1)
    [ -n "$user_name" ] || continue
    XDG_RUNTIME_DIR="$runtime_dir" su -s /bin/sh "$user_name" \
        -c "systemctl --user daemon-reload" >/dev/null 2>&1 || :
done
exit 0

%files
%defattr(-,root,root,-)
%license /usr/share/licenses/fftps/LICENSE
/usr/bin/fftpd
/usr/bin/fftp-http
/usr/lib/systemd/user/fftpd.service
/usr/lib/systemd/user/fftp-http.service
/usr/share/applications/fftps.desktop
/usr/share/icons/hicolor/scalable/apps/fftps.svg
/usr/share/pixmaps/fftps.svg
/usr/share/fftpd/config.toml
/usr/share/fftpd/ftp.toml
/usr/share/fftpd/sftp.toml
/usr/share/fftpd/fftp-http.toml
