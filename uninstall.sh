#!/bin/bash
# Keycloak Auth Manager 卸载脚本

set -e

SERVICE_NAME="keycloak-auth-manager"
INSTALL_DIR="/opt/keycloak-auth-manager"
BACKUP_DIR="/var/lib/keycloak-auth-manager/uninstall_backup"

echo "=== 卸载 Keycloak Auth Manager ==="

# 停止服务
echo "停止服务..."
systemctl stop $SERVICE_NAME || true
systemctl disable $SERVICE_NAME || true

# 删除服务文件
echo "删除 systemd 服务..."
rm -f /etc/systemd/system/$SERVICE_NAME.service
systemctl daemon-reload

prompt_input() {
    local prompt_text="$1"
    local var_name="$2"
    local default_val="$3"
    local user_val=""

    if [ -t 0 ]; then
        read -p "$prompt_text" user_val || true
    elif [ -e /dev/tty ]; then
        read -p "$prompt_text" user_val < /dev/tty || true
    else
        user_val=""
    fi
    printf -v "$var_name" '%s' "${user_val:-$default_val}"
}

# 删除安装目录（保留配置与密钥）
echo "删除安装目录..."
prompt_input "是否保留配置、站点与 OIDC 元数据及密钥? (y/n) [y]: " keep_config "y"
if [ "$keep_config" = "y" ]; then
    (
        umask 077
        rm -rf "$BACKUP_DIR"
        mkdir -p "$BACKUP_DIR"
        chmod 700 "$BACKUP_DIR"
        [ -f "$INSTALL_DIR/data.json" ] && cp "$INSTALL_DIR/data.json" "$BACKUP_DIR/"
        [ -f "$INSTALL_DIR/config.json" ] && cp "$INSTALL_DIR/config.json" "$BACKUP_DIR/"
        [ -f "$INSTALL_DIR/encryption.key" ] && cp "$INSTALL_DIR/encryption.key" "$BACKUP_DIR/"
        [ -f "$INSTALL_DIR/secret.key" ] && cp "$INSTALL_DIR/secret.key" "$BACKUP_DIR/"
        [ -f "$INSTALL_DIR/oidc_clients.json" ] && cp "$INSTALL_DIR/oidc_clients.json" "$BACKUP_DIR/"
        chmod 600 "$BACKUP_DIR"/* 2>/dev/null || true
    )
fi
rm -rf "$INSTALL_DIR"

echo ""
echo "=== 卸载完成 ==="
if [ "$keep_config" = "y" ]; then
    echo "全套配置文件与加密密钥已备份到: $BACKUP_DIR"
    echo "（下次重新安装时，脚本将自动还原密钥，以确保旧数据能够被正常解密）"
fi
