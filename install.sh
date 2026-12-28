#!/usr/bin/env bash
set -e

REPO_URL="https://github.com/mehranpng/IKE-UI.git"
APP_VERSION="2.0.2"
INSTALL_DIR="/opt/ike-ui"
PANEL_DIR="${INSTALL_DIR}/panel"
DB_DIR="/etc/strongswan-panel"
DB_PATH="${DB_DIR}/panel.db"
SECRETS_PATH="/etc/ipsec.secrets"
SWANCTL_CONF_DIR="/etc/swanctl/conf.d"
SWANCTL_CONF_PATH="${SWANCTL_CONF_DIR}/ikev2-vpn.conf"
SWANCTL_SECRETS_PATH="${SWANCTL_CONF_DIR}/secrets.conf"
SECRET_KEY_PATH="${DB_DIR}/secret.key"
BIN_PATH="/usr/local/bin/ike-ui"
ALT_BIN_PATH="/usr/bin/ike-ui"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

is_reserved_path() {
    local p
    p=$(echo "$1" | sed -e 's|^/*||' -e 's|/*$||' | tr '[:upper:]' '[:lower:]')
    case "$p" in
        login|logout|settings|user|users|admin|api|api-docs|proxies|proxy|backup|restore|static|sub|subscription|health)
            return 0
            ;;
    esac
    local cur_sub
    cur_sub=$(get_current_sub_path 2>/dev/null | tr '[:upper:]' '[:lower:]' || echo "sub")
    if [ -n "$cur_sub" ] && [ "$p" = "$cur_sub" ]; then
        return 0
    fi
    return 1
}

generate_rand_user() {
    tr -dc 'a-z' < /dev/urandom 2>/dev/null | head -c 8 || python3 -c "import secrets, string; print(''.join(secrets.choice(string.ascii_lowercase) for _ in range(8)))"
}

generate_rand_pass() {
    tr -dc 'a-zA-Z0-9' < /dev/urandom 2>/dev/null | head -c 12 || python3 -c "import secrets, string; print(''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(12)))"
}

generate_rand_path() {
    tr -dc 'a-zA-Z0-9' < /dev/urandom 2>/dev/null | head -c 16 || python3 -c "import secrets, string; print(''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16)))"
}

is_port_in_use() {
    local p="$1"
    if [ -z "$p" ]; then
        return 1
    fi
    local proc=""
    if command -v ss >/dev/null 2>&1; then
        proc=$(ss -tulpn 2>/dev/null | grep -E "[: ]${p}\b" || true)
    elif command -v netstat >/dev/null 2>&1; then
        proc=$(netstat -tulpn 2>/dev/null | grep -E "[: ]${p}\b" || true)
    elif command -v lsof >/dev/null 2>&1; then
        proc=$(lsof -iTCP:"${p}" -sTCP:LISTEN 2>/dev/null || true)
    fi

    if [ -n "$proc" ]; then
        if echo "$proc" | grep -qv "nginx"; then
            return 0
        fi
        return 1
    fi

    python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', int('$p')))
    s.close()
    sys.exit(1)
except Exception:
    sys.exit(0)
" 2>/dev/null && return 0

    return 1
}

get_current_domain() {
    local d=""
    if [ -f /etc/nginx/sites-available/ike-ui ]; then
        d=$(grep -oP 'server_name\s+\K[^;]+' /etc/nginx/sites-available/ike-ui 2>/dev/null | head -n1 | tr -d ' ' || true)
    fi
    if [ -z "$d" ] && [ -f "${DB_PATH}" ]; then
        d=$(sqlite3 "${DB_PATH}" "SELECT value FROM system_config WHERE key='server_domain';" 2>/dev/null || true)
    fi
    if [ -z "$d" ] && [ -f /etc/systemd/system/ike-ui.service ]; then
        d=$(grep -oP 'Environment="SERVER_DOMAIN=\K[^"]+' /etc/systemd/system/ike-ui.service 2>/dev/null || true)
    fi
    echo "$d"
}

get_current_port() {
    local p=""
    if [ -f /etc/nginx/sites-available/ike-ui ]; then
        p=$(grep -oP 'listen\s+\K[0-9]+(?=\s+ssl)' /etc/nginx/sites-available/ike-ui 2>/dev/null | head -n1 || true)
    fi
    if [ -z "$p" ] && [ -f "${DB_PATH}" ]; then
        p=$(sqlite3 "${DB_PATH}" "SELECT value FROM system_config WHERE key='panel_port';" 2>/dev/null || true)
    fi
    echo "${p:-443}"
}

get_current_path() {
    local path=""
    if [ -f /etc/nginx/sites-available/ike-ui ]; then
        path=$(grep -oP 'location\s+/\K[^/{\s]+(?=/\s*\{)' /etc/nginx/sites-available/ike-ui 2>/dev/null | head -n1 || true)
    fi
    if [ -z "$path" ] && [ -f "${DB_PATH}" ]; then
        path=$(sqlite3 "${DB_PATH}" "SELECT value FROM system_config WHERE key='panel_path';" 2>/dev/null || true)
    fi
    echo "$path"
}

get_current_sub_path() {
    local sp=""
    if [ -f "${DB_PATH}" ]; then
        sp=$(sqlite3 "${DB_PATH}" "SELECT value FROM system_config WHERE key='sub_path';" 2>/dev/null || true)
    fi
    sp=$(echo "$sp" | sed -e 's|^/*||' -e 's|/*$||' | tr -cd 'a-zA-Z0-9_-')
    echo "${sp:-sub}"
}

detect_vpn_backend() {
    if command -v swanctl >/dev/null 2>&1; then
        if [ -f "${SWANCTL_CONF_PATH}" ]; then
            echo "swanctl"
            return 0
        fi
        if systemctl is-active --quiet strongswan.service 2>/dev/null && ! systemctl is-active --quiet strongswan-starter.service 2>/dev/null; then
            echo "swanctl"
            return 0
        fi
    fi
    if [ -f /etc/ipsec.conf ] && command -v ipsec >/dev/null 2>&1; then
        echo "ipsec"
        return 0
    fi
    if command -v swanctl >/dev/null 2>&1; then
        echo "swanctl"
        return 0
    fi
    echo "ipsec"
}

nginx_http2_listen_block() {
    local port="$1"
    local ver_line major minor patch
    ver_line=$(nginx -v 2>&1 || true)
    if [[ "$ver_line" =~ nginx/([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
        major="${BASH_REMATCH[1]}"
        minor="${BASH_REMATCH[2]}"
        patch="${BASH_REMATCH[3]}"
        if [ "$major" -gt 1 ] || { [ "$major" -eq 1 ] && [ "$minor" -gt 25 ]; } || { [ "$major" -eq 1 ] && [ "$minor" -eq 25 ] && [ "$patch" -ge 1 ]; }; then
            printf '    listen %s ssl;\n    http2 on;' "$port"
            return 0
        fi
    fi
    printf '    listen %s ssl http2;' "$port"
}

find_esp4_modprobe_blocks() {
    local d
    for d in /etc/modprobe.d /lib/modprobe.d /run/modprobe.d; do
        [ -d "$d" ] || continue
        grep -rnE '^[[:space:]]*(install[[:space:]]+(esp4|xfrm_user|xfrm_algo)[[:space:]]+.*(false|true)|blacklist[[:space:]]+(esp4|xfrm_user|xfrm_algo)\b)' "$d" 2>/dev/null || true
    done
}

kernel_esp4_available() {
    if [ -d /sys/module/esp4 ] || grep -qE '^esp4 ' /proc/modules 2>/dev/null; then
        return 0
    fi
    local kver
    kver=$(uname -r 2>/dev/null || true)
    if [ -n "$kver" ] && [ -f "/lib/modules/${kver}/modules.builtin" ]; then
        if grep -qE '(^|/)esp4\.ko(\.|$)' "/lib/modules/${kver}/modules.builtin" 2>/dev/null; then
            return 0
        fi
    fi
    if command -v modprobe >/dev/null 2>&1; then
        if modprobe esp4 >/dev/null 2>&1; then
            if [ -d /sys/module/esp4 ] || grep -qE '^esp4 ' /proc/modules 2>/dev/null; then
                return 0
            fi
        fi
    fi
    return 1
}

esp4_module_file_exists() {
    command -v modinfo >/dev/null 2>&1 && modinfo -n esp4 >/dev/null 2>&1
}

kernel_libipsec_so_exists() {
    local p
    for p in /usr/lib/ipsec/plugins/libstrongswan-kernel-libipsec.so \
             /usr/lib/*/ipsec/plugins/libstrongswan-kernel-libipsec.so \
             /usr/local/lib/ipsec/plugins/libstrongswan-kernel-libipsec.so; do
        if [ -f "$p" ]; then
            return 0
        fi
    done
    return 1
}

kernel_libipsec_available() {
    if [ ! -c /dev/net/tun ]; then
        if command -v modprobe >/dev/null 2>&1; then
            modprobe tun >/dev/null 2>&1 || true
        fi
    fi
    [ -c /dev/net/tun ] || return 1
    [ -f "/etc/strongswan.d/charon/kernel-libipsec.conf" ] || return 1
    kernel_libipsec_so_exists || return 1
    return 0
}

set_charon_plugin_load() {
    local plugin="$1"
    local target="$2"
    local conf="/etc/strongswan.d/charon/${plugin}.conf"
    [ -f "$conf" ] || return 1

    local prev="unset"
    if grep -qE '^[[:space:]]*load[[:space:]]*=' "$conf" 2>/dev/null; then
        prev=$(grep -E '^[[:space:]]*load[[:space:]]*=' "$conf" | head -n1 | sed -E 's/.*=[[:space:]]*([^[:space:]#]+).*/\1/')
    fi

    if [ "$prev" = "$target" ]; then
        return 0
    fi

    if grep -qE '^[[:space:]]*load[[:space:]]*=' "$conf" 2>/dev/null; then
        sed -i -E "s/^[[:space:]]*load[[:space:]]*=.*/    load = ${target}/" "$conf" 2>/dev/null || return 1
    elif grep -qE '^[[:space:]]*#[[:space:]]*load[[:space:]]*=' "$conf" 2>/dev/null; then
        sed -i -E "s/^[[:space:]]*#[[:space:]]*load[[:space:]]*=.*/    load = ${target}/" "$conf" 2>/dev/null || return 1
    elif grep -qE '^[[:space:]]*\}' "$conf" 2>/dev/null; then
        sed -i -E "0,/^[[:space:]]*\}/s/^[[:space:]]*\}/    load = ${target}\n}/" "$conf" 2>/dev/null || return 1
    else
        printf '\n%s {\n    load = %s\n}\n' "$plugin" "$target" >> "$conf"
    fi
    STRONGSWAN_PLUGINS_CHANGED=1
    return 0
}

configure_strongswan_plugins() {
    local mode="${1:-strict}"
    local allow_apt="${2:-0}"
    local restart_if_changed="${3:-0}"
    local charon_dir="/etc/strongswan.d/charon"
    STRONGSWAN_PLUGINS_CHANGED=0
    local selected_mode=""

    if kernel_esp4_available; then
        selected_mode="kernel-netlink"
    else
        local blocks
        blocks=$(find_esp4_modprobe_blocks)

        if [ -z "$blocks" ] && ! esp4_module_file_exists && [ "$allow_apt" = "1" ] && command -v apt-get >/dev/null 2>&1; then
            local kver
            kver=$(uname -r 2>/dev/null || true)
            if [ -n "$kver" ] && apt-cache show "linux-modules-extra-${kver}" >/dev/null 2>&1; then
                echo -e "${YELLOW}[*] Kernel esp4 module not found; attempting to install linux-modules-extra-${kver}...${NC}"
                apt-get install -y "linux-modules-extra-${kver}" >/dev/null 2>&1 || true
            fi
            if kernel_esp4_available; then
                selected_mode="kernel-netlink"
            fi
        fi

        if [ -z "$selected_mode" ]; then
            if kernel_libipsec_available; then
                selected_mode="kernel-libipsec"
                if [ -n "$blocks" ]; then
                    echo -e "${YELLOW}[!] Kernel ESP module (esp4) is blocked by system modprobe policy:${NC}"
                    echo "$blocks" | sed 's/^/    /'
                    echo -e "${YELLOW}[!] Keeping modprobe policy untouched and enabling userspace 'kernel-libipsec' fallback.${NC}"
                elif ! esp4_module_file_exists; then
                    echo -e "${YELLOW}[!] Kernel ESP module (esp4) is missing for kernel $(uname -r).${NC}"
                    echo -e "${YELLOW}[!] Enabling userspace 'kernel-libipsec' fallback.${NC}"
                else
                    echo -e "${YELLOW}[!] Kernel ESP module (esp4) could not be loaded on this server.${NC}"
                    echo -e "${YELLOW}[!] Enabling userspace 'kernel-libipsec' fallback.${NC}"
                fi
            else
                echo ""
                echo -e "${RED}${BOLD}[X] Error: No usable IPsec data plane found on this server.${NC}"
                echo -e "${YELLOW}    Kernel IPsec (esp4 / kernel-netlink) failed:${NC}"
                if [ -n "$blocks" ]; then
                    echo -e "      • Blocked by modprobe policy:"
                    echo "$blocks" | sed 's/^/        /'
                elif ! esp4_module_file_exists; then
                    echo -e "      • Kernel module 'esp4' is not installed for $(uname -r)."
                else
                    echo -e "      • 'modprobe esp4' failed (restricted kernel or container)."
                fi
                echo -e "${YELLOW}    Userspace fallback (kernel-libipsec) failed:${NC}"
                if [ ! -c /dev/net/tun ]; then
                    echo -e "      • '/dev/net/tun' device is missing or unavailable."
                fi
                if [ ! -f "${charon_dir}/kernel-libipsec.conf" ]; then
                    echo -e "      • '${charon_dir}/kernel-libipsec.conf' not found (install libcharon-extra-plugins)."
                elif ! kernel_libipsec_so_exists; then
                    echo -e "      • 'libstrongswan-kernel-libipsec.so' not found (install libcharon-extra-plugins)."
                fi
                echo ""
                echo -e "${YELLOW}    How to fix:${NC}"
                if [ -n "$blocks" ]; then
                    echo -e "      • Verify your kernel is patched for the referenced CVE, then remove/comment"
                    echo -e "        the blocking line(s) in /etc/modprobe.d/ and re-run installation."
                else
                    echo -e "      • Ask your VPS provider to enable kernel IPsec (esp4 / xfrm_user) or /dev/net/tun,"
                    echo -e "        or use a KVM VPS with full kernel module support."
                fi
                echo ""
                if [ "$mode" = "strict" ]; then
                    return 1
                fi
            fi
        fi
    fi

    if [ "$selected_mode" = "kernel-netlink" ]; then
        if [ -f "${charon_dir}/kernel-libipsec.conf" ]; then
            set_charon_plugin_load "kernel-libipsec" "no"
        fi
        echo -e "${GREEN}[+] IPsec data plane: kernel-netlink (esp4 active).${NC}"
    elif [ "$selected_mode" = "kernel-libipsec" ]; then
        set_charon_plugin_load "kernel-libipsec" "yes"
        echo -e "${GREEN}[+] IPsec data plane: kernel-libipsec (userspace TUN fallback).${NC}"
    fi

    local p
    for p in eap-mschapv2 eap-identity md4 des; do
        if [ -f "${charon_dir}/${p}.conf" ] && grep -qE '^[[:space:]]*load[[:space:]]*=[[:space:]]*no' "${charon_dir}/${p}.conf"; then
            set_charon_plugin_load "$p" "yes"
        fi
    done

    if [ "$restart_if_changed" = "1" ] && [ "$STRONGSWAN_PLUGINS_CHANGED" -eq 1 ]; then
        if systemctl is-active --quiet strongswan.service 2>/dev/null || systemctl is-active --quiet strongswan-starter.service 2>/dev/null; then
            echo -e "${CYAN}[*] StrongSwan plugin settings changed; restarting VPN service...${NC}"
            manage_vpn_service restart
        fi
    fi
    return 0
}

_split_pem_chain() {
    local src="$1"
    local dest_dir="$2"
    rm -f "${dest_dir}"/* 2>/dev/null || true
    if [ -f "$src" ]; then
        python3 - "$src" "$dest_dir" << 'PY_EOF' 2>/dev/null || cp "$src" "${dest_dir}/chain.pem"
import os, re, sys
src, dest_dir = sys.argv[1], sys.argv[2]
with open(src, "r") as f:
    text = f.read()
certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.DOTALL)
if certs:
    for i, c in enumerate(certs):
        with open(os.path.join(dest_dir, f"chain_{i}.pem"), "w") as out:
            out.write(c.strip() + "\n")
else:
    with open(os.path.join(dest_dir, "chain.pem"), "w") as out:
        out.write(text)
PY_EOF
    fi
}

deploy_vpn_certs() {
    local domain="$1"
    local le_dir="/etc/letsencrypt/live/${domain}"
    if [ ! -d "$le_dir" ]; then
        return 1
    fi

    local cert_src="${le_dir}/fullchain.pem"
    if [ ! -f "$cert_src" ]; then
        cert_src="${le_dir}/cert.pem"
    fi

    local backend
    backend=$(detect_vpn_backend)

    if [ -d /etc/swanctl ] || [ "$backend" = "swanctl" ]; then
        mkdir -p /etc/swanctl/x509 /etc/swanctl/x509ca /etc/swanctl/private
        cp "$cert_src" /etc/swanctl/x509/cert.pem
        cp "${le_dir}/privkey.pem" /etc/swanctl/private/privkey.pem
        _split_pem_chain "${le_dir}/chain.pem" /etc/swanctl/x509ca
        chmod 600 /etc/swanctl/private/privkey.pem 2>/dev/null || true
        chmod 644 /etc/swanctl/x509/cert.pem /etc/swanctl/x509ca/* 2>/dev/null || true
    fi

    if [ -d /etc/ipsec.d ] || [ -f /etc/ipsec.conf ]; then
        mkdir -p /etc/ipsec.d/certs /etc/ipsec.d/cacerts /etc/ipsec.d/private
        cp "$cert_src" /etc/ipsec.d/certs/cert.pem
        cp "${le_dir}/privkey.pem" /etc/ipsec.d/private/privkey.pem
        _split_pem_chain "${le_dir}/chain.pem" /etc/ipsec.d/cacerts
        chmod 600 /etc/ipsec.d/private/privkey.pem 2>/dev/null || true
        chmod 644 /etc/ipsec.d/certs/cert.pem /etc/ipsec.d/cacerts/* 2>/dev/null || true
    fi
}

write_certbot_deploy_hook() {
    mkdir -p /etc/letsencrypt/renewal-hooks/deploy
    cat > /etc/letsencrypt/renewal-hooks/deploy/strongswan.sh << 'RENEW_EOF'
#!/usr/bin/env bash
split_chain() {
    local src="$1"
    local dest_dir="$2"
    rm -f "${dest_dir}"/* 2>/dev/null || true
    if [ -f "$src" ]; then
        python3 - "$src" "$dest_dir" << 'PY_EOF' 2>/dev/null || cp "$src" "${dest_dir}/chain.pem"
import os, re, sys
src, dest_dir = sys.argv[1], sys.argv[2]
with open(src, "r") as f:
    text = f.read()
certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.DOTALL)
if certs:
    for i, c in enumerate(certs):
        with open(os.path.join(dest_dir, f"chain_{i}.pem"), "w") as out:
            out.write(c.strip() + "\n")
else:
    with open(os.path.join(dest_dir, "chain.pem"), "w") as out:
        out.write(text)
PY_EOF
    fi
}

for domain_dir in /etc/letsencrypt/live/*; do
    if [ -d "$domain_dir" ] && { [ -f "$domain_dir/fullchain.pem" ] || [ -f "$domain_dir/cert.pem" ]; }; then
        cert_src="$domain_dir/fullchain.pem"
        [ -f "$cert_src" ] || cert_src="$domain_dir/cert.pem"

        if [ -d /etc/swanctl ]; then
            mkdir -p /etc/swanctl/x509 /etc/swanctl/x509ca /etc/swanctl/private
            cp "$cert_src" /etc/swanctl/x509/cert.pem
            cp "$domain_dir/privkey.pem" /etc/swanctl/private/privkey.pem
            split_chain "$domain_dir/chain.pem" /etc/swanctl/x509ca
            chmod 600 /etc/swanctl/private/privkey.pem 2>/dev/null || true
            chmod 644 /etc/swanctl/x509/cert.pem /etc/swanctl/x509ca/* 2>/dev/null || true
        fi

        if [ -d /etc/ipsec.d ] || [ -f /etc/ipsec.conf ]; then
            mkdir -p /etc/ipsec.d/certs /etc/ipsec.d/cacerts /etc/ipsec.d/private
            cp "$cert_src" /etc/ipsec.d/certs/cert.pem
            cp "$domain_dir/privkey.pem" /etc/ipsec.d/private/privkey.pem
            split_chain "$domain_dir/chain.pem" /etc/ipsec.d/cacerts
            chmod 600 /etc/ipsec.d/private/privkey.pem 2>/dev/null || true
            chmod 644 /etc/ipsec.d/certs/cert.pem /etc/ipsec.d/cacerts/* 2>/dev/null || true
        fi

        if command -v swanctl >/dev/null 2>&1 && [ -f /etc/swanctl/conf.d/ikev2-vpn.conf ]; then
            swanctl --load-creds --clear --noprompt 2>/dev/null || true
            swanctl --load-conns --noprompt 2>/dev/null || true
        else
            ipsec rereadall 2>/dev/null || true
            ipsec restart 2>/dev/null || systemctl restart strongswan-starter.service 2>/dev/null || systemctl restart strongswan.service 2>/dev/null || true
        fi
        systemctl reload nginx 2>/dev/null || true
        break
    fi
done
RENEW_EOF
    chmod +x /etc/letsencrypt/renewal-hooks/deploy/strongswan.sh
}

generate_swanctl_config() {
    local domain="$1"
    mkdir -p "${SWANCTL_CONF_DIR}"
    cat > "${SWANCTL_CONF_PATH}" << CONF_EOF
connections {
    ikev2-vpn {
        version = 2
        send_cert = always
        unique = never
        dpd_delay = 30s
        dpd_timeout = 120s
        rekey_time = 0s
        proposals = aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-ecp256,aes256gcm16-prfsha256-x25519,aes256gcm16-prfsha256-modp2048,aes256-sha256-modp2048,aes256-sha1-modp2048,aes128-sha256-modp2048,aes128-sha1-modp2048,aes256-sha256-modp1024,aes256-sha1-modp1024
        pools = ikev2-pool

        local {
            auth = pubkey
            certs = cert.pem
            id = ${domain}
        }

        remote {
            auth = eap-mschapv2
            eap_id = %any
        }

        children {
            ikev2-vpn {
                local_ts = 0.0.0.0/0
                dpd_action = clear
                esp_proposals = aes256gcm16-ecp384,aes256gcm16-ecp256,aes256gcm16-x25519,aes256gcm16-modp2048,aes256gcm16,aes256-sha256-modp2048,aes256-sha256,aes256-sha1,aes128-sha256,aes128-sha1
            }
        }
    }
}

pools {
    ikev2-pool {
        addrs = 10.10.10.0/24
        dns = 10.10.11.1, 10.10.11.2
    }
}
CONF_EOF

    if [ ! -f "${SWANCTL_SECRETS_PATH}" ]; then
        cat > "${SWANCTL_SECRETS_PATH}" << 'SEC_EOF'
secrets {
}
SEC_EOF
        chmod 600 "${SWANCTL_SECRETS_PATH}"
    fi
}

manage_vpn_service() {
    local action="$1"
    local backend
    backend=$(detect_vpn_backend)

    if [ "$backend" = "swanctl" ]; then
        if [ "$action" = "enable" ]; then
            systemctl enable strongswan.service 2>/dev/null || systemctl enable strongswan-swanctl.service 2>/dev/null || true
            return 0
        fi
        systemctl "$action" strongswan.service 2>/dev/null || systemctl "$action" strongswan-swanctl.service 2>/dev/null || true
        if [ "$action" = "start" ] || [ "$action" = "restart" ]; then
            sleep 1
            swanctl --load-all --noprompt 2>/dev/null || true
        fi
    else
        if [ "$action" = "enable" ]; then
            systemctl enable strongswan-starter.service 2>/dev/null || systemctl enable strongswan.service 2>/dev/null || true
            return 0
        fi
        systemctl "$action" strongswan-starter.service 2>/dev/null || systemctl "$action" strongswan.service 2>/dev/null || ipsec "$action" 2>/dev/null || true
    fi
}

generate_nginx_config() {
    local domain="$1"
    local port="${2:-443}"
    local path="$3"
    local sub_path="${4:-$(get_current_sub_path)}"

    path=$(echo "$path" | sed -e 's|^/*||' -e 's|/*$||')
    sub_path=$(echo "$sub_path" | sed -e 's|^/*||' -e 's|/*$||' | tr -cd 'a-zA-Z0-9_-')
    sub_path="${sub_path:-sub}"

    local redirect_port=""
    if [ "$port" != "443" ]; then
        redirect_port=":${port}"
    fi

    local listen_ssl_block
    listen_ssl_block=$(nginx_http2_listen_block "$port")

    cat > /etc/nginx/sites-available/ike-ui << NGINX_EOF
server {
    listen 80;
    server_name ${domain};
    return 301 https://\$host${redirect_port}\$request_uri;
}

server {
${listen_ssl_block}
    server_name ${domain};

    client_max_body_size 50M;

    ssl_certificate /etc/letsencrypt/live/${domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${domain}/privkey.pem;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
NGINX_EOF

    if [ -n "$path" ]; then
        cat >> /etc/nginx/sites-available/ike-ui << NGINX_EOF

    location = /${path} {
        return 301 /${path}/;
    }

    location ^~ /${path}/${sub_path} {
        return 444;
    }

    location /${path}/ {
        proxy_pass http://127.0.0.1:8000/;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Port \$server_port;
        proxy_set_header X-Forwarded-Prefix /${path};
        proxy_set_header CF-Connecting-IP "";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 86400s;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;
    }

    location /${sub_path} {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Port \$server_port;
        proxy_set_header X-Forwarded-Prefix "";
        proxy_set_header CF-Connecting-IP "";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 86400s;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;
    }

    location /static {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Port \$server_port;
        proxy_set_header X-Forwarded-Prefix "";
        proxy_set_header CF-Connecting-IP "";
    }

    location / {
        return 444;
    }
}
NGINX_EOF
    else
        cat >> /etc/nginx/sites-available/ike-ui << NGINX_EOF

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Port \$server_port;
        proxy_set_header X-Forwarded-Prefix "";
        proxy_set_header CF-Connecting-IP "";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 86400s;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;
    }
}
NGINX_EOF
    fi

    rm -f /etc/nginx/sites-enabled/default
    ln -sf /etc/nginx/sites-available/ike-ui /etc/nginx/sites-enabled/ike-ui
}

show_banner() {
    clear 2>/dev/null || true
    # A steady input cursor keeps the logo refresh from looking like cursor flicker.
    [ -t 1 ] && printf '\033[?12l' > /dev/tty 2>/dev/null || true
    local cur_ver="$APP_VERSION"
    if [ -f "${INSTALL_DIR}/install.sh" ]; then
        local disk_ver
        disk_ver=$(grep -oP '^APP_VERSION=["\x27]?\K[^"\x27\s]+' "${INSTALL_DIR}/install.sh" 2>/dev/null || true)
        if [ -n "$disk_ver" ]; then
            cur_ver="$disk_ver"
            APP_VERSION="$disk_ver"
        fi
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$cur_ver" << 'PY_EOF'
import math, sys

cur_ver = sys.argv[1] if len(sys.argv) > 1 else ""

BANNER_LOGO = [
    "  ██╗██╗  ██╗███████╗      ██╗   ██╗██╗",
    "  ██║██║ ██╔╝██╔════╝      ██║   ██║██║",
    "  ██║█████╔╝ █████╗  █████╗██║   ██║██║",
    "  ██║██╔═██╗ ██╔══╝  ╚════╝██║   ██║██║",
    "  ██║██║  ██╗███████╗      ╚██████╔╝██║",
    "  ╚═╝╚═╝  ╚═╝╚══════╝       ╚═════╝ ╚═╝",
]

SUBTITLES = [
    f"        IKE-UI Manager v{cur_ver}",
    "   https://github.com/mehranpng/IKE-UI",
]

COLOR_VIOLET     = (165, 60, 150)
COLOR_ROSE       = (235, 65, 140)
COLOR_LIGHT_PINK = (255, 175, 215)
COLOR_SUB        = (250, 140, 190)

def lerp(c1, c2, factor):
    f = max(0.0, min(1.0, factor))
    return int(c1[0] + (c2[0] - c1[0]) * f), int(c1[1] + (c2[1] - c1[1]) * f), int(c1[2] + (c2[2] - c1[2]) * f)

def smoothstep(x):
    x = max(0.0, min(1.0, x))
    return x * x * (3.0 - 2.0 * x)

lines = []
for y, line in enumerate(BANNER_LOGO):
    chars = []
    for x, char in enumerate(line):
        if char == " ":
            chars.append(" ")
            continue
        u = x * 0.11
        v = y * 0.32
        fb = math.sin(u * 0.95 + math.cos(v * 1.15) * 0.85) * 0.5 + 0.5
        fg = math.cos(u * 0.80 - math.sin(v * 0.95) * 0.75) * 0.5 + 0.5
        base = lerp(COLOR_VIOLET, COLOR_ROSE, smoothstep(fb))
        col = lerp(base, COLOR_LIGHT_PINK, smoothstep(fg) * 0.88)
        chars.append(f"\033[1;38;2;{col[0]};{col[1]};{col[2]}m{char}")
    lines.append("".join(chars) + "\033[0m")
for sub in SUBTITLES:
    lines.append(f"\033[38;2;{COLOR_SUB[0]};{COLOR_SUB[1]};{COLOR_SUB[2]}m{sub}\033[0m")
sys.stdout.write("\n".join(lines) + "\n")
PY_EOF
    else
        echo -e "${PURPLE}${BOLD}"
        cat << BANNER
  ██╗██╗  ██╗███████╗      ██╗   ██╗██╗
  ██║██║ ██╔╝██╔════╝      ██║   ██║██║
  ██║█████╔╝ █████╗  █████╗██║   ██║██║
  ██║██╔═██╗ ██╔══╝  ╚════╝██║   ██║██║
  ██║██║  ██╗███████╗      ╚██████╔╝██║
  ╚═╝╚═╝  ╚═╝╚══════╝       ╚═════╝ ╚═╝
        IKE-UI Manager v${cur_ver}
   https://github.com/mehranpng/IKE-UI
BANNER
    fi
    echo -e "${CYAN}====================================================${NC}"

    local panel_domain
    panel_domain=$(get_current_domain)
    local panel_port
    panel_port=$(get_current_port)
    local panel_path
    panel_path=$(get_current_path)

    if [ -n "$panel_domain" ]; then
        local status_badge="${GREEN}● Online${NC}"
        if ! systemctl is-active --quiet ike-ui 2>/dev/null && ! systemctl is-active --quiet ikev2-panel 2>/dev/null; then
            status_badge="${RED}○ Stopped${NC}"
        fi
        local port_display=""
        if [ "$panel_port" != "443" ] && [ -n "$panel_port" ]; then
            port_display=":${panel_port}"
        fi
        local path_display=""
        if [ -n "$panel_path" ] && [ "$panel_path" != "/" ]; then
            path_display="/${panel_path#/}"
        fi
        echo -e " ${BOLD}Panel URL:${NC} ${CYAN}https://${panel_domain}${port_display}${path_display}${NC} [${status_badge}]"
        echo -e "${CYAN}====================================================${NC}"
    fi
    echo -e "${NC}"
}

# The menu keeps accepting input while this process repaints only the logo area.
# Saving and restoring the cursor around every frame means the prompt is never
# redrawn, so its cursor timing is not tied to the logo animation.
LOGO_ANIMATION_PID=""

start_logo_animation() {
    [ -t 1 ] && [ -w /dev/tty ] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    stop_logo_animation

    python3 - /dev/tty << 'PY_EOF' &
import math
import sys
import time

tty_path = sys.argv[1]
BANNER_LOGO = [
    "  ██╗██╗  ██╗███████╗      ██╗   ██╗██╗",
    "  ██║██║ ██╔╝██╔════╝      ██║   ██║██║",
    "  ██║█████╔╝ █████╗  █████╗██║   ██║██║",
    "  ██║██╔═██╗ ██╔══╝  ╚════╝██║   ██║██║",
    "  ██║██║  ██╗███████╗      ╚██████╔╝██║",
    "  ╚═╝╚═╝  ╚═╝╚══════╝       ╚═════╝ ╚═╝",
]

COLOR_VIOLET = (165, 60, 150)
COLOR_ROSE = (235, 65, 140)
COLOR_LIGHT_PINK = (255, 175, 215)

def lerp(c1, c2, factor):
    factor = max(0.0, min(1.0, factor))
    return tuple(int(a + (b - a) * factor) for a, b in zip(c1, c2))

def smoothstep(value):
    value = max(0.0, min(1.0, value))
    return value * value * (3.0 - 2.0 * value)

with open(tty_path, "w", encoding="utf-8", buffering=1) as terminal:
    started = time.monotonic()
    while True:
        phase = (time.monotonic() - started) * 1.8
        frame = ["\0337"]  # Save the input cursor before touching the logo.
        for y, line in enumerate(BANNER_LOGO, start=1):
            chars = []
            for x, char in enumerate(line):
                if char == " ":
                    chars.append(" ")
                    continue
                wave = math.sin(x * 0.22 - phase + y * 0.45) * 0.5 + 0.5
                glow = math.cos(x * 0.16 - phase * 0.72 - y * 0.38) * 0.5 + 0.5
                base = lerp(COLOR_VIOLET, COLOR_ROSE, smoothstep(wave))
                color = lerp(base, COLOR_LIGHT_PINK, smoothstep(glow) * 0.82)
                chars.append(f"\033[1;38;2;{color[0]};{color[1]};{color[2]}m{char}")
            frame.append(f"\033[{y};1H{''.join(chars)}\033[0m")
        frame.append("\0338")  # Return to the input cursor without printing a newline.
        terminal.write("".join(frame))
        terminal.flush()
        time.sleep(0.12)
PY_EOF
    LOGO_ANIMATION_PID=$!
}

stop_logo_animation() {
    if [ -n "${LOGO_ANIMATION_PID:-}" ] && kill -0 "$LOGO_ANIMATION_PID" 2>/dev/null; then
        kill "$LOGO_ANIMATION_PID" 2>/dev/null || true
        wait "$LOGO_ANIMATION_PID" 2>/dev/null || true
    fi
    LOGO_ANIMATION_PID=""
}

restore_terminal_cursor() {
    stop_logo_animation
    # Restore the terminal's normal cursor blinking when the CLI exits.
    [ -t 1 ] && printf '\033[?12h' > /dev/tty 2>/dev/null || true
}

# All prompts use the same lifecycle, including prompts in submenus such as
# Update, Panel Access, and Domain & SSL.  `builtin` avoids recursively calling
# this wrapper while preserving every regular `read` option used below.
read() {
    start_logo_animation
    builtin read "$@"
    local read_status=$?
    stop_logo_animation
    return "$read_status"
}

trap restore_terminal_cursor EXIT

check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo -e "${RED}[X] Error: This script must be run as root (or with sudo).${NC}" >&2
        exit 1
    fi
}

check_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS=$ID
    else
        echo -e "${RED}[X] Unsupported Linux distribution. Debian/Ubuntu is required.${NC}" >&2
        exit 1
    fi

    if [[ "$OS" != "ubuntu" && "$OS" != "debian" && "$OS" != "raspbian" && "$OS" != "kali" && "$OS" != "pop" && "$OS" != "linuxmint" ]]; then
        echo -e "${YELLOW}[!] Warning: Your OS ($OS) is not Debian/Ubuntu based.${NC}"
        echo -e "${YELLOW}    IKE-UI relies on apt-get for strongSwan and system services.${NC}"
        read -rp "Do you want to continue anyway? [y/N]: " confirm
        if [[ ! "$confirm" =~ ^[yY]([eE][sS])?$ ]]; then
            echo -e "${RED}Installation cancelled.${NC}"
            exit 1
        fi
    fi
}

detect_network() {
    NET_IFACE=$(ip route get 1.1.1.1 2>/dev/null | awk '{print $5; exit}')
    if [ -z "$NET_IFACE" ]; then
        NET_IFACE=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
    fi
    if [ -z "$NET_IFACE" ]; then
        NET_IFACE="eth0"
    fi

    SERVER_IP=$(curl -s4 --max-time 5 https://api.ipify.org || curl -s4 --max-time 5 https://ifconfig.me || echo "Unknown")
}

setup_cli_shortcut() {
    mkdir -p "$(dirname "$BIN_PATH")"
    cat > "$BIN_PATH" << 'CLI_EOF'
#!/usr/bin/env bash
exec /opt/ike-ui/install.sh "$@"
CLI_EOF
    chmod +x "$BIN_PATH"
    ln -sf "$BIN_PATH" "$ALT_BIN_PATH" 2>/dev/null || true
}

is_installed() {
    if [ -f /etc/systemd/system/ike-ui.service ] || [ -f "${DB_PATH}" ]; then
        return 0
    fi
    return 1
}

bootstrap_environment() {
    SCRIPT_SOURCE="${BASH_SOURCE[0]}"
    if [ -f "$SCRIPT_SOURCE" ]; then
        CURRENT_DIR="$(cd "$(dirname "$SCRIPT_SOURCE")" && pwd)"
    else
        CURRENT_DIR=""
    fi

    if [ "$CURRENT_DIR" != "$INSTALL_DIR" ]; then
        check_root
        check_os

        local is_first_install=0
        if ! is_installed; then
            is_first_install=1
        else
            show_banner
        fi

        echo -e "${CYAN}[*] Installing base dependencies (git, curl, ca-certificates)...${NC}"
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -y
        apt-get install -y curl git ca-certificates tar iptables sudo

        echo -e "${CYAN}[*] Setting up IKE-UI in ${INSTALL_DIR}...${NC}"
        mkdir -p "$(dirname "$INSTALL_DIR")"

        if [ -f "$CURRENT_DIR/install.sh" ]; then
            mkdir -p "$INSTALL_DIR"
            cp -a "$CURRENT_DIR"/. "$INSTALL_DIR"/ 2>/dev/null || cp -rf "$CURRENT_DIR"/* "$INSTALL_DIR"/ 2>/dev/null || true
        elif [ -d "$INSTALL_DIR/.git" ]; then
            cd "$INSTALL_DIR"
            git remote set-url origin "$REPO_URL" 2>/dev/null || true
            git fetch --all --tags --prune --force
            git reset --hard origin/main
        else
            if [ -d "$INSTALL_DIR" ]; then
                rm -rf "${INSTALL_DIR:?}"/*
            fi
            git clone -b main "$REPO_URL" "$INSTALL_DIR"
        fi

        chmod +x "${INSTALL_DIR}/install.sh"
        setup_cli_shortcut

        echo -e "${GREEN}[+] Initialization complete.${NC}"
        echo ""

        if [ -f "$CURRENT_DIR/install.sh" ]; then
            exec "${INSTALL_DIR}/install.sh" "$@"
        elif [ "$is_first_install" -eq 1 ] && [ -z "$1" ]; then
            exec "${INSTALL_DIR}/install.sh" --first-install
        else
            exec "${INSTALL_DIR}/install.sh" "$@"
        fi
    fi
}

install_sing_box() {
    local sb_ver="1.11.4"
    local bin_dir="${INSTALL_DIR}/bin"
    local sb_bin="${bin_dir}/sing-box"
    if [ -x "${sb_bin}" ]; then
        return 0
    fi

    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *)
            echo -e "${YELLOW}[!] Unsupported architecture (${arch}) for sing-box; skipping proxy engine install.${NC}"
            return 0
            ;;
    esac

    echo -e "${CYAN}[*] Installing sing-box v${sb_ver} (${arch}) for per-user proxy routing...${NC}"
    mkdir -p "${bin_dir}"
    local tmp_dir
    tmp_dir=$(mktemp -d)
    local url="https://github.com/SagerNet/sing-box/releases/download/v${sb_ver}/sing-box-${sb_ver}-linux-${arch}.tar.gz"
    if curl -fsSL --max-time 60 -o "${tmp_dir}/sing-box.tar.gz" "${url}" \
        && tar -xzf "${tmp_dir}/sing-box.tar.gz" -C "${tmp_dir}" >/dev/null 2>&1; then
        local extracted
        extracted=$(find "${tmp_dir}" -type f -name "sing-box" | head -n 1)
        if [ -n "${extracted}" ] && [ -f "${extracted}" ]; then
            mv "${extracted}" "${sb_bin}"
            chmod 755 "${sb_bin}"
            echo -e "${GREEN}[+] sing-box v${sb_ver} installed at ${sb_bin}.${NC}"
        else
            echo -e "${YELLOW}[!] sing-box binary not found in archive; you can install it later from the Proxies page.${NC}"
        fi
    else
        echo -e "${YELLOW}[!] Could not download sing-box v${sb_ver}; you can install it later from the Proxies page.${NC}"
    fi
    rm -rf "${tmp_dir}"
    return 0
}

IKE_UI_BIN="${INSTALL_DIR}/bin/ike-ui"

install_ike_ui_binary() {
    local target_tag="${1:-}"
    local bin_dir="${INSTALL_DIR}/bin"
    local bin_path="${bin_dir}/ike-ui"
    mkdir -p "$bin_dir"

    local arch
    arch=$(uname -m)
    local bin_arch=""
    case "$arch" in
        x86_64|amd64) bin_arch="amd64" ;;
        aarch64|arm64) bin_arch="arm64" ;;
        *)
            echo -e "${RED}[X] Unsupported architecture (${arch}) for IKE-UI binary.${NC}"
            return 1
            ;;
    esac

    if [ -z "$target_tag" ]; then
        local rel_json
        rel_json=$(curl -fsSL --max-time 15 -H "Accept: application/vnd.github.v3+json" "https://api.github.com/repos/mehranpng/IKE-UI/releases/latest" 2>/dev/null || true)
        target_tag=$(echo "$rel_json" | grep -oE '"tag_name"\s*:\s*"[^"]+"' | head -n1 | sed -E 's/.*"([^"]+)"$/\1/' || true)
    fi
    if [ -z "$target_tag" ]; then
        target_tag="v${APP_VERSION}"
    fi

    local asset="ike-ui-linux-${bin_arch}"
    local base_url="https://github.com/mehranpng/IKE-UI/releases/download/${target_tag}"
    local tmp_dir
    tmp_dir=$(mktemp -d "${INSTALL_DIR}/.ike-bin.XXXXXX")

    echo -e "${CYAN}[*] Downloading IKE-UI ${target_tag} (${asset})...${NC}"
    if ! curl -fsSL --max-time 120 -o "${tmp_dir}/${asset}" "${base_url}/${asset}"; then
        rm -rf "$tmp_dir"
        echo -e "${RED}[X] Failed to download ${asset} from ${base_url}.${NC}"
        return 1
    fi

    if curl -fsSL --max-time 20 -o "${tmp_dir}/checksums.txt" "${base_url}/checksums.txt" 2>/dev/null; then
        local expected actual
        expected=$(grep -E "[[:space:]]${asset}$" "${tmp_dir}/checksums.txt" | awk '{print $1}' | head -n1 || true)
        if [ -n "$expected" ] && command -v sha256sum >/dev/null 2>&1; then
            actual=$(sha256sum "${tmp_dir}/${asset}" | awk '{print $1}')
            if [ "$expected" != "$actual" ]; then
                rm -rf "$tmp_dir"
                echo -e "${RED}[X] SHA256 checksum mismatch for ${asset}.${NC}"
                return 1
            fi
            echo -e "${GREEN}[+] SHA256 checksum verified.${NC}"
        fi
    fi

    chmod 755 "${tmp_dir}/${asset}"
    if ! "${tmp_dir}/${asset}" --version >/dev/null 2>&1; then
        rm -rf "$tmp_dir"
        echo -e "${RED}[X] Downloaded binary failed self-check (--version).${NC}"
        return 1
    fi

    mv -f "${tmp_dir}/${asset}" "$bin_path"
    rm -rf "$tmp_dir"
    echo -e "${GREEN}[+] IKE-UI Rust binary installed at ${bin_path}.${NC}"
    return 0
}

migrate_service_to_rust() {
    local bin_path="${INSTALL_DIR}/bin/ike-ui"
    if [ ! -x "$bin_path" ]; then
        install_ike_ui_binary "v${APP_VERSION}" || install_ike_ui_binary || return 1
    fi

    SERVER_DOMAIN="$(get_current_domain)" DB_PATH="${DB_PATH}" SECRETS_PATH="${SECRETS_PATH}" \
    SWANCTL_SECRETS_PATH="${SWANCTL_SECRETS_PATH}" SECRET_KEY_PATH="${SECRET_KEY_PATH}" \
    "$bin_path" --init-db 2>/dev/null || true

    # Update systemd unit directly when writable (CLI / fresh / unlocked updates).
    if [ -f /etc/systemd/system/ike-ui.service ] && [ -w /etc/systemd/system/ike-ui.service ] && [ -w /etc/systemd/system ]; then
        cp -f /etc/systemd/system/ike-ui.service /etc/systemd/system/ike-ui.service.py.bak 2>/dev/null || true
        sed -i "s|^WorkingDirectory=.*|WorkingDirectory=${INSTALL_DIR}|g" /etc/systemd/system/ike-ui.service 2>/dev/null || true
        sed -i "s|^ExecStart=.*|ExecStart=${bin_path}|g" /etc/systemd/system/ike-ui.service 2>/dev/null || true
        if ! grep -q "SWANCTL_SECRETS_PATH=" /etc/systemd/system/ike-ui.service; then
            sed -i '/SECRETS_PATH=/a Environment="SWANCTL_SECRETS_PATH=/etc/swanctl/conf.d/secrets.conf"' /etc/systemd/system/ike-ui.service 2>/dev/null || true
        fi
        if ! grep -q "CapabilityBoundingSet=.*CAP_NET_RAW" /etc/systemd/system/ike-ui.service; then
            sed -i 's|^CapabilityBoundingSet=.*|& CAP_NET_RAW|' /etc/systemd/system/ike-ui.service 2>/dev/null || true
        fi
        if grep -q "^ReadWritePaths=" /etc/systemd/system/ike-ui.service && ! grep -q "/var/log/nginx" /etc/systemd/system/ike-ui.service; then
            sed -i 's|^ReadWritePaths=.*|& -/var/log/nginx|' /etc/systemd/system/ike-ui.service 2>/dev/null || true
        fi
        systemctl daemon-reload 2>/dev/null || true
    fi

    # Fallback for sandboxed v1.x web updaters (ProtectSystem=strict prevents editing /etc/systemd/system):
    # Replace venv/bin/gunicorn with a lightweight exec wrapper pointing to the Rust binary.
    if [ -f "${INSTALL_DIR}/venv/bin/gunicorn" ] && ! grep -q "exec ${bin_path}" "${INSTALL_DIR}/venv/bin/gunicorn" 2>/dev/null; then
        cp -f "${INSTALL_DIR}/venv/bin/gunicorn" "${INSTALL_DIR}/venv/bin/gunicorn.py.bak" 2>/dev/null || true
        cat > "${INSTALL_DIR}/venv/bin/gunicorn" << WRAP_EOF
#!/usr/bin/env bash
exec ${bin_path}
WRAP_EOF
        chmod 755 "${INSTALL_DIR}/venv/bin/gunicorn"
        echo -e "${GREEN}[+] Bridged legacy gunicorn entrypoint to Rust binary.${NC}"
    fi
    return 0
}

set_db_config() {
    local cfg_key="$1"
    local cfg_val="$2"
    if [ -x "${INSTALL_DIR}/bin/ike-ui" ] && [ -f "${DB_PATH}" ]; then
        DB_PATH="${DB_PATH}" "${INSTALL_DIR}/bin/ike-ui" --set-config "$cfg_key" "$cfg_val" 2>/dev/null && return 0
    fi
    if [ -f "${DB_PATH}" ] && command -v sqlite3 >/dev/null 2>&1; then
        local esc_val="${cfg_val//\'/\'\'}"
        sqlite3 "${DB_PATH}" "INSERT INTO system_config (key, value) VALUES ('${cfg_key}', '${esc_val}') ON CONFLICT(key) DO UPDATE SET value = excluded.value;" 2>/dev/null && return 0
    fi
    if [ -f "${DB_PATH}" ] && command -v python3 >/dev/null 2>&1; then
        DB_PATH="${DB_PATH}" CFG_KEY="${cfg_key}" CFG_VAL="${cfg_val}" python3 -c "import os, sqlite3; conn=sqlite3.connect(os.environ['DB_PATH']); cursor=conn.cursor(); cursor.execute('INSERT INTO system_config (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', (os.environ['CFG_KEY'], os.environ['CFG_VAL'])); conn.commit(); conn.close()" 2>/dev/null || true
    fi
}

ABUSE_CHAIN="IKE_ABUSE_GUARD"

remove_abuse_protection() {
    while iptables -D FORWARD -s 10.10.10.0/24 -j "$ABUSE_CHAIN" 2>/dev/null; do :; done
    iptables -F "$ABUSE_CHAIN" 2>/dev/null || true
    iptables -X "$ABUSE_CHAIN" 2>/dev/null || true
}

apply_abuse_protection() {
    remove_abuse_protection
    iptables -N "$ABUSE_CHAIN" 2>/dev/null || true
    iptables -F "$ABUSE_CHAIN" 2>/dev/null || true

    # 1. Always allow established/related traffic so active connections are never interrupted
    iptables -A "$ABUSE_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN 2>/dev/null || \
        iptables -A "$ABUSE_CHAIN" -m state --state ESTABLISHED,RELATED -j RETURN 2>/dev/null || true

    # 2. Block internal/private datacenter network probing (no public port blocked)
    local cidr
    for cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16; do
        iptables -A "$ABUSE_CHAIN" -d "$cidr" -j DROP 2>/dev/null || true
    done

    # 3. Anti brute-force rate limit on sensitive TCP ports (NEW SYN only; normal work allowed)
    iptables -A "$ABUSE_CHAIN" -p tcp --syn \
        -m multiport --dports 22,23,25,445,3389,3306,5432,6379,27017 \
        -m hashlimit --hashlimit-name ike_sens_ports --hashlimit-mode srcip \
        --hashlimit-above 6/min --hashlimit-burst 10 -j DROP 2>/dev/null || true

    # 4. Anti port-scan global TCP SYN rate limit
    iptables -A "$ABUSE_CHAIN" -p tcp --syn \
        -m hashlimit --hashlimit-name ike_syn_scan --hashlimit-mode srcip \
        --hashlimit-above 50/sec --hashlimit-burst 100 -j DROP 2>/dev/null || true

    # 5. Anti connection-flood concurrent TCP connection limit per client IP
    iptables -A "$ABUSE_CHAIN" -p tcp --syn \
        -m connlimit --connlimit-above 250 --connlimit-mask 32 -j DROP 2>/dev/null || true

    # 6. Anti UDP-flood on non-DNS/non-QUIC flows
    iptables -A "$ABUSE_CHAIN" -p udp \
        -m multiport ! --dports 53,443 \
        -m hashlimit --hashlimit-name ike_udp_flood --hashlimit-mode srcip \
        --hashlimit-above 150/sec --hashlimit-burst 300 -j DROP 2>/dev/null || true

    iptables -A "$ABUSE_CHAIN" -j RETURN 2>/dev/null || true
    iptables -I FORWARD 1 -s 10.10.10.0/24 -j "$ABUSE_CHAIN" 2>/dev/null || true
}

apply_firewall() {
    detect_network
    iptables -t nat -C POSTROUTING -s 10.10.10.0/24 -o "$NET_IFACE" -j MASQUERADE 2>/dev/null || \
        iptables -t nat -A POSTROUTING -s 10.10.10.0/24 -o "$NET_IFACE" -j MASQUERADE

    # Fallback DNS DNAT for non-DoH-auto-upgrade pool DNS IPs (10.10.11.1 -> 1.1.1.1, 10.10.11.2 -> 8.8.8.8)
    # IKE_DNS_SHIELD is inserted at PREROUTING 1, so users with ads_scam/family match first.
    local pair virt_ip real_ip proto
    for pair in "10.10.11.1:1.1.1.1" "10.10.11.2:8.8.8.8"; do
        virt_ip="${pair%%:*}"
        real_ip="${pair##*:}"
        for proto in udp tcp; do
            iptables -t nat -C PREROUTING -s 10.10.10.0/24 -d "${virt_ip}/32" -p "$proto" --dport 53 -j DNAT --to-destination "${real_ip}:53" 2>/dev/null || \
                iptables -t nat -A PREROUTING -s 10.10.10.0/24 -d "${virt_ip}/32" -p "$proto" --dport 53 -j DNAT --to-destination "${real_ip}:53"
        done
    done

    # Drop traffic to cloud instance metadata service (IMDS)
    iptables -C FORWARD -s 10.10.10.0/24 -d 169.254.169.254/32 -j DROP 2>/dev/null || \
        iptables -I FORWARD 1 -s 10.10.10.0/24 -d 169.254.169.254/32 -j DROP
    iptables -C INPUT -s 10.10.10.0/24 -d 169.254.169.254/32 -j DROP 2>/dev/null || \
        iptables -I INPUT 1 -s 10.10.10.0/24 -d 169.254.169.254/32 -j DROP

    # Client-to-client isolation within the VPN subnet
    iptables -C FORWARD -s 10.10.10.0/24 -d 10.10.10.0/24 -j DROP 2>/dev/null || \
        iptables -I FORWARD 1 -s 10.10.10.0/24 -d 10.10.10.0/24 -j DROP

    iptables -C FORWARD -s 10.10.10.0/24 -j ACCEPT 2>/dev/null || \
        iptables -A FORWARD -s 10.10.10.0/24 -j ACCEPT

    if ! iptables -C FORWARD -d 10.10.10.0/24 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; then
        iptables -A FORWARD -d 10.10.10.0/24 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
            iptables -C FORWARD -d 10.10.10.0/24 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
            iptables -A FORWARD -d 10.10.10.0/24 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    fi

    iptables -t mangle -C FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360 2>/dev/null || \
        iptables -t mangle -A FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360

    local current_port
    current_port=$(get_current_port)

    if command -v ufw >/dev/null 2>&1; then
        ufw allow 500/udp >/dev/null 2>&1 || true
        ufw allow 4500/udp >/dev/null 2>&1 || true
        ufw allow 80/tcp >/dev/null 2>&1 || true
        ufw allow 443/tcp >/dev/null 2>&1 || true
        if [ -n "$current_port" ] && [ "$current_port" != "443" ] && [ "$current_port" != "80" ]; then
            ufw allow "${current_port}/tcp" >/dev/null 2>&1 || true
        fi
    fi

    if [ -n "$current_port" ] && [ "$current_port" != "443" ] && [ "$current_port" != "80" ]; then
        iptables -C INPUT -p tcp --dport "${current_port}" -j ACCEPT 2>/dev/null || \
            iptables -A INPUT -p tcp --dport "${current_port}" -j ACCEPT 2>/dev/null || true
    fi

    local abuse_enabled="1"
    if [ -f "${DB_PATH}" ] && command -v sqlite3 >/dev/null 2>&1; then
        local db_val
        db_val=$(sqlite3 "${DB_PATH}" "SELECT value FROM system_config WHERE key='abuse_protection_enabled';" 2>/dev/null || true)
        if [ "$db_val" = "0" ]; then
            abuse_enabled="0"
        fi
    fi
    if [ "$abuse_enabled" = "1" ]; then
        apply_abuse_protection
    else
        remove_abuse_protection
    fi
}

install_all() {
    show_banner
    detect_network

    local is_first=0
    local target_domain=""

    for arg in "$@"; do
        if [ "$arg" = "--first-install" ]; then
            is_first=1
        elif [ -z "$target_domain" ] && [ -n "$arg" ] && [[ "$arg" != -* ]]; then
            target_domain="$arg"
        fi
    done

    if [ "$is_first" -eq 0 ] && { [ -f /etc/systemd/system/ike-ui.service ] || [ -f "${DB_PATH}" ]; }; then
        echo -e "${YELLOW}[!] Warning: IKE-UI is already installed on this server.${NC}"
        read -rp "Are you sure you want to reinstall / re-deploy? [y/N]: " confirm_reinstall
        if [[ ! "$confirm_reinstall" =~ ^[yY]([eE][sS])?$ ]]; then
            echo -e "${YELLOW}[*] Reinstallation cancelled.${NC}"
            return 0 2>/dev/null || exit 0
        fi
        echo ""
    fi

    echo -e "${YELLOW}[*] Primary Network Interface:${NC} ${BOLD}${NET_IFACE}${NC}"
    echo -e "${YELLOW}[*] Public IP Address:${NC} ${BOLD}${SERVER_IP}${NC}"
    echo ""

    if [ -n "$target_domain" ]; then
        DOMAIN="$target_domain"
    else
        read -rp "Enter Domain Name (e.g. vpn.example.com): " DOMAIN
    fi
    DOMAIN=$(echo "$DOMAIN" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' | sed -e 's|^https\?://||' -e 's|/.*$||')

    if [ -z "$DOMAIN" ] || [[ "$DOMAIN" == --* ]]; then
        echo -e "${RED}[X] Error: Domain name cannot be empty or a flag.${NC}"
        exit 1
    fi

    echo ""
    while true; do
        read -rp "Enter Panel Web Port [default: 443]: " PANEL_PORT
        PANEL_PORT=${PANEL_PORT:-443}
        if [[ ! "$PANEL_PORT" =~ ^[0-9]+$ ]] || [ "$PANEL_PORT" -lt 1 ] || [ "$PANEL_PORT" -gt 65535 ]; then
            echo -e "${RED}[X] Invalid port number. Must be between 1 and 65535.${NC}"
            continue
        fi
        if [ "$PANEL_PORT" -eq 500 ] || [ "$PANEL_PORT" -eq 4500 ]; then
            echo -e "${RED}[X] Port ${PANEL_PORT} is reserved for StrongSwan IKEv2 VPN.${NC}"
            continue
        fi
        if [ "$PANEL_PORT" -eq 80 ]; then
            echo -e "${RED}[X] Port 80 is reserved for Let's Encrypt / HTTP validation.${NC}"
            continue
        fi
        if [ "$PANEL_PORT" -ne 443 ] && is_port_in_use "$PANEL_PORT"; then
            echo -e "${RED}[X] Port ${PANEL_PORT} is currently in use by another service! Please choose a different port.${NC}"
            continue
        fi
        break
    done

    echo ""
    while true; do
        local rand_path
        rand_path=$(generate_rand_path)
        read -rp "Enter Panel Secret Path [default: random 16-chars (${rand_path})]: " PANEL_PATH
        PANEL_PATH=${PANEL_PATH:-$rand_path}
        PANEL_PATH=$(echo "$PANEL_PATH" | sed -e 's|^/*||' -e 's|/*$||' | tr -cd 'a-zA-Z0-9_-')
        if [ -z "$PANEL_PATH" ]; then
            PANEL_PATH="$rand_path"
        fi
        if is_reserved_path "$PANEL_PATH"; then
            echo -e "${RED}[X] Error: '/${PANEL_PATH}' is a reserved system path and cannot be used as secret path.${NC}"
            echo -e "${YELLOW}[!] Reserved paths: login, logout, settings, user, admin, api, backup, restore, static, sub, subscription.${NC}"
        else
            break
        fi
    done

    echo ""
    local rand_user
    rand_user=$(generate_rand_user)
    read -rp "Enter Admin Username [default: random 8-letters (${rand_user})]: " ADMIN_USER
    ADMIN_USER=${ADMIN_USER:-$rand_user}
    ADMIN_USER=$(echo "$ADMIN_USER" | tr -cd 'a-zA-Z0-9_@.-')
    if [ -z "$ADMIN_USER" ]; then
        ADMIN_USER="$rand_user"
    fi

    local rand_pass
    rand_pass=$(generate_rand_pass)
    read -rp "Enter Admin Password [default: random 12-chars (${rand_pass})]: " ADMIN_PASS
    ADMIN_PASS=${ADMIN_PASS:-$rand_pass}
    if [ -z "$ADMIN_PASS" ]; then
        ADMIN_PASS="$rand_pass"
    fi

    local port_str=""
    if [ "$PANEL_PORT" != "443" ]; then
        port_str=":${PANEL_PORT}"
    fi
    local path_str=""
    if [ -n "$PANEL_PATH" ] && [ "$PANEL_PATH" != "/" ]; then
        path_str="/${PANEL_PATH}"
    fi
    local full_panel_url="https://${DOMAIN}${port_str}${path_str}"

    echo ""
    echo -e "${YELLOW}[*] Installation Summary:${NC}"
    echo -e "  • Domain:      ${CYAN}${DOMAIN}${NC}"
    echo -e "  • Web Port:    ${CYAN}${PANEL_PORT}${NC}"
    echo -e "  • Secret Path: ${CYAN}/${PANEL_PATH}${NC}"
    echo -e "  • Panel URL:   ${CYAN}${full_panel_url}${NC}"
    echo -e "  • Admin User:  ${CYAN}${ADMIN_USER}${NC}"
    echo -e "  • Admin Pass:  ${CYAN}${ADMIN_PASS}${NC}"
    echo -e "  • IP/Iface:    ${CYAN}${SERVER_IP} (${NET_IFACE})${NC}"
    echo ""
    read -rp "Ready to proceed with installation? [y/N]: " confirm_install
    if [[ ! "$confirm_install" =~ ^[yY]([eE][sS])?$ ]]; then
        echo -e "${YELLOW}[*] Installation cancelled.${NC}"
        return 0 2>/dev/null || exit 0
    fi

    echo ""
    echo -e "${CYAN}[1/7] Installing dependencies...${NC}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y \
        charon-systemd \
        strongswan-swanctl \
        strongswan-pki \
        libcharon-extra-plugins \
        libcharon-extauth-plugins \
        libstrongswan-extra-plugins \
        libstrongswan-standard-plugins \
        certbot \
        nginx \
        sqlite3 \
        curl \
        git \
        iptables

    # Prevent legacy strongswan-starter daemon from conflicting with charon-systemd on UDP 500/4500
    systemctl disable --now strongswan-starter.service 2>/dev/null || true

    echo -e "${CYAN}[*] Verifying IPsec data plane support (esp4 / kernel-libipsec)...${NC}"
    if ! configure_strongswan_plugins strict 1 0; then
        echo -e "${RED}${BOLD}[X] Installation stopped because this server cannot run IKEv2/IPsec.${NC}"
        exit 1
    fi

    setup_cli_shortcut

    echo -e "${CYAN}[2/7] Checking Let's Encrypt SSL for ${DOMAIN}...${NC}"
    systemctl stop nginx 2>/dev/null || true

    if [ -d "/etc/letsencrypt/live/${DOMAIN}" ] && [ -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]; then
        echo -e "${GREEN}[+] Existing certificate found for ${DOMAIN}.${NC}"
    else
        certbot certonly --standalone \
            --agree-tos \
            --no-eff-email \
            -m "admin@${DOMAIN}" \
            -d "${DOMAIN}" \
            --key-type rsa \
            --rsa-key-size 2048 \
            --non-interactive
    fi

    echo -e "${CYAN}[3/7] Setting up certificates and auto-renewal hook...${NC}"
    deploy_vpn_certs "$DOMAIN"
    write_certbot_deploy_hook

    echo -e "${CYAN}[4/7] Generating StrongSwan (swanctl) configs...${NC}"
    configure_strongswan_plugins strict 0 0 || exit 1
    generate_swanctl_config "$DOMAIN"

    mkdir -p "${DB_DIR}"
    chmod 700 "${DB_DIR}" 2>/dev/null || true
    if [ -f "${DB_PATH}" ]; then
        chmod 600 "${DB_PATH}" 2>/dev/null || true
    fi

    echo -e "${CYAN}[5/7] Configuring network, forwarding and firewall rules...${NC}"
    cat > /etc/sysctl.d/99-ikev2-vpn.conf << 'SYSCTL_EOF'
net.ipv4.ip_forward = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
SYSCTL_EOF
    sysctl -p /etc/sysctl.d/99-ikev2-vpn.conf >/dev/null 2>&1 || true

    apply_firewall

    cat > /etc/systemd/system/ike-rules.service << 'RULES_EOF'
[Unit]
Description=IKE-UI Firewall & NAT Rules
After=network.target

[Service]
Type=oneshot
ExecStart=/opt/ike-ui/install.sh --apply-firewall
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
RULES_EOF

    systemctl daemon-reload
    systemctl enable ike-rules.service

    echo -e "${CYAN}[6/7] Installing IKE-UI Rust binary & proxy engine...${NC}"
    install_ike_ui_binary "v${APP_VERSION}" || install_ike_ui_binary
    install_sing_box

    SERVER_DOMAIN="${DOMAIN}" DB_PATH="${DB_PATH}" SECRETS_PATH="${SECRETS_PATH}" SWANCTL_SECRETS_PATH="${SWANCTL_SECRETS_PATH}" SECRET_KEY_PATH="${SECRET_KEY_PATH}" \
    "${INSTALL_DIR}/bin/ike-ui" --setup-initial "$DOMAIN" "$PANEL_PORT" "$PANEL_PATH" "$ADMIN_USER" "$ADMIN_PASS"

    cat > /etc/systemd/system/ike-ui.service << SERVICE_EOF
[Unit]
Description=IKE-UI Management Panel
After=network.target strongswan.service strongswan-starter.service

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
Environment="SERVER_DOMAIN=${DOMAIN}"
Environment="DB_PATH=${DB_PATH}"
Environment="SECRETS_PATH=${SECRETS_PATH}"
Environment="SWANCTL_SECRETS_PATH=${SWANCTL_SECRETS_PATH}"
Environment="SECRET_KEY_PATH=${SECRET_KEY_PATH}"
Environment="HOME=${INSTALL_DIR}"
ExecStart=${INSTALL_DIR}/bin/ike-ui
Restart=always
RestartSec=3
TimeoutStopSec=5s
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=${INSTALL_DIR} ${DB_DIR} -${SWANCTL_CONF_DIR} -/etc/ipsec.secrets /etc/nginx/sites-available /etc/nginx/sites-enabled -/var/log/nginx
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_KILL
ProtectKernelModules=true
ProtectKernelTunables=true
ProtectControlGroups=true
ProtectKernelLogs=true
RestrictRealtime=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
SERVICE_EOF

    ln -sf /etc/systemd/system/ike-ui.service /etc/systemd/system/ikev2-panel.service 2>/dev/null || true

    echo -e "${CYAN}[7/7] Configuring Nginx reverse proxy...${NC}"
    generate_nginx_config "$DOMAIN" "$PANEL_PORT" "$PANEL_PATH"

    systemctl daemon-reload
    manage_vpn_service enable
    systemctl enable ike-ui.service
    systemctl enable nginx.service

    manage_vpn_service restart
    if ! systemctl is-active --quiet strongswan.service 2>/dev/null && ! systemctl is-active --quiet strongswan-starter.service 2>/dev/null; then
        echo -e "${YELLOW}[!] Warning: StrongSwan service did not report active state.${NC}"
        echo -e "${YELLOW}    Check logs with: journalctl -u strongswan -u strongswan-starter -n 50${NC}"
    fi
    systemctl restart ike-ui.service
    systemctl restart nginx.service

    show_banner
    echo -e "${GREEN}${BOLD}====================================================================${NC}"
    echo -e "${GREEN}${BOLD}       IKE-UI Server & Panel Successfully Deployed!        ${NC}"
    echo -e "${GREEN}${BOLD}====================================================================${NC}"
    echo ""
    echo -e "  ${BOLD}Server Domain:${NC}    ${CYAN}https://${DOMAIN}${NC}"
    echo -e "  ${BOLD}Server IP:${NC}        ${YELLOW}${SERVER_IP}${NC}"
    echo -e "  ${BOLD}VPN Protocol:${NC}     ${GREEN}IKEv2 / IPsec (UDP 500 / 4500)${NC}"
    echo ""
    echo -e "  ${BOLD}Panel Access Details:${NC}"
    echo -e "     • Full URL:  ${CYAN}${full_panel_url}${NC}"
    echo -e "     • Web Port:  ${BOLD}${PANEL_PORT}${NC}"
    echo -e "     • Path:      ${BOLD}/${PANEL_PATH}${NC}"
    echo -e "     • Username:  ${BOLD}${ADMIN_USER}${NC}"
    echo -e "     • Password:  ${BOLD}${ADMIN_PASS}${NC}"
    echo ""
    echo -e "  ${BOLD}VPN Users:${NC}        ${YELLOW}None created yet; add users from the panel.${NC}"
    echo ""
    echo -e "${CYAN}====================================================================${NC}"
    echo -e "${YELLOW}Zero-Cert Setup: No certificates or profiles needed on clients.${NC}"
    echo -e "Enter Server: ${BOLD}${DOMAIN}${NC}, Username, and Password on iOS, Windows, Android, macOS."
    echo -e "${CYAN}====================================================================${NC}"
    echo ""
}

is_newer_version() {
    local cur="${1#v}"
    local target="${2#v}"
    if [ "$cur" = "$target" ] || [ -z "$target" ]; then
        return 1
    fi
    local higher
    higher=$(printf "%s\n%s\n" "$cur" "$target" | sort -V | tail -n 1)
    if [ "$higher" = "$target" ]; then
        return 0
    else
        return 1
    fi
}

update_ike_ui() {
    local target_channel="$1"
    local auto_confirm=0

    if [[ "$2" == "-y" || "$2" == "--yes" || "$1" == "-y" || "$1" == "--yes" || "$NON_INTERACTIVE" == "1" ]]; then
        auto_confirm=1
    fi
    if [[ "$target_channel" == "-y" || "$target_channel" == "--yes" ]]; then
        target_channel="release"
    fi

    show_banner
    echo -e "${CYAN}${BOLD}[*] IKE-UI Update Manager${NC}"
    echo ""

    if [ -z "$target_channel" ]; then
        echo -e "${BOLD}Select Update Channel:${NC}"
        echo -e "  ${CYAN}1)${NC}  Latest Tagged Release (Stable) [Recommended]"
        echo -e "  ${CYAN}2)${NC}  Latest Commit (Dev / main branch)"
        echo -e "  ${CYAN}0)${NC}  Cancel"
        echo ""
        read -rp "Enter choice [1-2, default=1]: " update_choice
        case "$update_choice" in
            1|"") target_channel="release" ;;
            2)    target_channel="dev" ;;
            0)    echo -e "${YELLOW}[*] Update cancelled.${NC}"; return 0 ;;
            *)    echo -e "${RED}[X] Invalid option.${NC}"; return 1 ;;
        esac
    fi

    echo ""
    local channel_name="Latest Tagged Release (Stable)"
    if [[ "$target_channel" == "dev" || "$target_channel" == "main" || "$target_channel" == "commit" || "$target_channel" == "2" ]]; then
        channel_name="Latest Commit (Dev / main branch)"
    fi
    echo -e "${YELLOW}[*] Target Update Channel:${NC} ${CYAN}${channel_name}${NC}"
    echo ""

    if ! command -v git >/dev/null 2>&1; then
        echo -e "${YELLOW}[*] Installing git...${NC}"
        apt-get update -y && apt-get install -y git
    fi

    mkdir -p "$INSTALL_DIR"
    cd "$INSTALL_DIR"

    if [ -d "$INSTALL_DIR/.git" ]; then
        git remote set-url origin "$REPO_URL" 2>/dev/null || true
        echo -e "${CYAN}[*] Checking for updates from GitHub...${NC}"
        git fetch --all --tags --prune --force
        git fetch origin "+refs/tags/*:refs/tags/*" --prune --force 2>/dev/null || true
    else
        echo -e "${YELLOW}[*] Initializing Git repository in ${INSTALL_DIR}...${NC}"
        TEMP_CLONE=$(mktemp -d /tmp/ike-ui-clone.XXXXXX)
        git clone "$REPO_URL" "$TEMP_CLONE"
        cp -r "$TEMP_CLONE/.git" "$INSTALL_DIR/"
        rm -rf "$TEMP_CLONE"
        git fetch --all --tags --prune --force
        git fetch origin "+refs/tags/*:refs/tags/*" --prune --force 2>/dev/null || true
        echo -e "${GREEN}[+] Converted to tracked Git repository.${NC}"
    fi

    local cur_ver="$APP_VERSION"
    if [ -f "${INSTALL_DIR}/install.sh" ]; then
        local disk_ver
        disk_ver=$(grep -oP '^APP_VERSION=["\x27]?\K[^"\x27\s]+' "${INSTALL_DIR}/install.sh" 2>/dev/null || true)
        if [ -n "$disk_ver" ]; then
            cur_ver="$disk_ver"
        fi
    fi
    if [ -z "$cur_ver" ] && [ -f "${INSTALL_DIR}/panel/app.py" ]; then
        local app_ver
        app_ver=$(grep -oP '^APP_VERSION\s*=\s*["\x27]?\K[^"\x27\s]+' "${INSTALL_DIR}/panel/app.py" 2>/dev/null || true)
        if [ -n "$app_ver" ]; then
            cur_ver="$app_ver"
        fi
    fi
    local cur_ver_clean="${cur_ver#v}"

    local latest_tag=""
    case "$target_channel" in
        release|stable|tag|1)
            latest_tag=$(git tag -l --sort=-v:refname | grep -E '^v?[0-9]+\.[0-9]+' | head -n 1)
            local latest_tag_clean="${latest_tag#v}"

            local has_new_version=0
            local update_reason="version"
            local cur_commit=""
            local tag_commit=""

            if [ -n "$latest_tag" ]; then
                cur_commit=$(git rev-parse HEAD 2>/dev/null || true)
                tag_commit=$(git rev-parse "${latest_tag}^{commit}" 2>/dev/null || true)

                if is_newer_version "$cur_ver_clean" "$latest_tag_clean"; then
                    has_new_version=1
                    update_reason="version"
                elif [ "$cur_ver_clean" = "$latest_tag_clean" ] && [ -n "$tag_commit" ] && [ -n "$cur_commit" ] && [ "$tag_commit" != "$cur_commit" ]; then
                    has_new_version=1
                    update_reason="commit"
                fi
            fi

            if [ "$has_new_version" -eq 0 ]; then
                echo ""
                echo -e "${YELLOW}[*] No new version exists.${NC}"
                if [ -n "$cur_commit" ]; then
                    echo -e "    You are already running the latest version: ${GREEN}${BOLD}v${cur_ver_clean}${NC} (${cur_commit:0:7})"
                else
                    echo -e "    You are already running the latest version: ${GREEN}${BOLD}v${cur_ver_clean}${NC}"
                fi
                echo ""
                if [ "$auto_confirm" -eq 0 ]; then
                    read -rp "Press Enter to return..." _dummy
                fi
                return 0 2>/dev/null || exit 0
            fi

            echo ""
            if [ "$update_reason" = "commit" ]; then
                echo -e "${GREEN}[+] A new build is available for version: ${BOLD}${latest_tag}${NC}"
                echo -e "    Current commit: ${YELLOW}${cur_commit:0:7}${NC} -> Latest build: ${GREEN}${tag_commit:0:7}${NC}"
            else
                echo -e "${GREEN}[+] A new version is available: ${BOLD}${latest_tag}${NC} (Current: ${YELLOW}v${cur_ver_clean}${NC})"
            fi
            if [ "$auto_confirm" -eq 0 ]; then
                read -rp "Do you want to update to this version? [y/N]: " confirm_update
                if [[ ! "$confirm_update" =~ ^[yY]([eE][sS])?$ ]]; then
                    echo -e "${YELLOW}[*] Update cancelled.${NC}"
                    return 0 2>/dev/null || exit 0
                fi
            fi

            echo ""
            echo -e "${CYAN}[1/4] Updating to latest release tag: ${GREEN}${BOLD}${latest_tag}${NC}..."
            git checkout -B main origin/main 2>/dev/null || true
            git reset --hard "$latest_tag"
            echo -e "${GREEN}[+] Reset repository to release tag ${latest_tag}.${NC}"
            ;;
        dev|main|commit|2)
            local head_hash origin_hash
            head_hash=$(git rev-parse HEAD 2>/dev/null || true)
            origin_hash=$(git rev-parse origin/main 2>/dev/null || true)

            if [ -n "$origin_hash" ] && [ "$head_hash" = "$origin_hash" ]; then
                echo ""
                echo -e "${YELLOW}[*] No new updates exist.${NC}"
                echo -e "    You are already on the latest commit: ${GREEN}${head_hash:0:7}${NC}"
                echo ""
                if [ "$auto_confirm" -eq 0 ]; then
                    read -rp "Press Enter to return..." _dummy
                fi
                return 0 2>/dev/null || exit 0
            fi

            echo ""
            echo -e "${GREEN}[+] New updates available on main branch!${NC}"
            echo -e "    Current: ${YELLOW}${head_hash:0:7}${NC} -> Latest: ${GREEN}${origin_hash:0:7}${NC}"
            if [ "$auto_confirm" -eq 0 ]; then
                read -rp "Do you want to update to this version? [y/N]: " confirm_update
                if [[ ! "$confirm_update" =~ ^[yY]([eE][sS])?$ ]]; then
                    echo -e "${YELLOW}[*] Update cancelled.${NC}"
                    return 0 2>/dev/null || exit 0
                fi
            fi

            echo ""
            echo -e "${CYAN}[1/4] Pulling latest development commits from main branch...${NC}"
            git checkout -B main origin/main 2>/dev/null || true
            git reset --hard origin/main
            echo -e "${GREEN}[+] Git repository updated to latest development commit.${NC}"
            ;;
        *)
            echo -e "${RED}[X] Unknown update target: $target_channel${NC}"
            return 1
            ;;
    esac

    chmod +x "${INSTALL_DIR}/install.sh" 2>/dev/null || true
    setup_cli_shortcut

    echo -e "${CYAN}[2/4] Downloading IKE-UI Rust binary...${NC}"
    if [[ "$target_channel" == "dev" || "$target_channel" == "main" || "$target_channel" == "commit" || "$target_channel" == "2" ]] && command -v cargo >/dev/null 2>&1 && [ -f "${INSTALL_DIR}/panel/Cargo.toml" ]; then
        (cd "${INSTALL_DIR}/panel" && cargo build --release) && mkdir -p "${INSTALL_DIR}/bin" && cp -f "${INSTALL_DIR}/panel/target/release/ike-ui" "${INSTALL_DIR}/bin/ike-ui" && chmod 755 "${INSTALL_DIR}/bin/ike-ui"
    else
        install_ike_ui_binary "${latest_tag}" || install_ike_ui_binary
    fi
    echo -e "${GREEN}[+] IKE-UI binary updated.${NC}"

    echo -e "${CYAN}[3/4] Running database migrations...${NC}"
    SERVER_DOMAIN="$(get_current_domain)" DB_PATH="${DB_PATH}" SECRETS_PATH="${SECRETS_PATH}" \
    SWANCTL_SECRETS_PATH="${SWANCTL_SECRETS_PATH}" SECRET_KEY_PATH="${SECRET_KEY_PATH}" \
    "${INSTALL_DIR}/bin/ike-ui" --init-db
    set_db_config update_available 0
    set_db_config is_newer_commit 0
    set_db_config last_update_check 0
    echo -e "${GREEN}[+] Database schema verified and updated.${NC}"

    if [ -x "${INSTALL_DIR}/install.sh" ]; then
        "${INSTALL_DIR}/install.sh" --configure-strongswan || true
    else
        configure_strongswan_plugins warn 0 1 || true
    fi

    local cur_dom
    cur_dom=$(get_current_domain)
    if [ -n "$cur_dom" ] && [ -d "/etc/letsencrypt/live/${cur_dom}" ]; then
        deploy_vpn_certs "$cur_dom"
        write_certbot_deploy_hook
        if [ "$(detect_vpn_backend)" = "swanctl" ]; then
            swanctl --load-creds --clear --noprompt 2>/dev/null || true
            swanctl --load-conns --noprompt 2>/dev/null || true
        else
            ipsec rereadall 2>/dev/null || true
        fi
    fi

    echo -e "${CYAN}[4/4] Updating Nginx configuration and restarting services...${NC}"
    local cur_dom cur_port cur_path
    cur_dom=$(get_current_domain)
    cur_port=$(get_current_port)
    cur_path=$(get_current_path)
    if [ -n "$cur_dom" ]; then
        generate_nginx_config "$cur_dom" "$cur_port" "$cur_path"
        if nginx -t >/dev/null 2>&1; then
            systemctl reload nginx 2>/dev/null || systemctl restart nginx 2>/dev/null || true
            echo -e "${GREEN}[+] Nginx configuration updated and reloaded.${NC}"
        fi
    fi

    apply_firewall >/dev/null 2>&1 || true

    # Migrate strongSwan/legacy IPsec DNS to non-DoH-auto-upgrade IPs (after fallback DNAT is active)
    if [ -f "${SWANCTL_CONF_PATH}" ] && grep -q "dns = 1.1.1.1, 8.8.8.8" "${SWANCTL_CONF_PATH}" 2>/dev/null; then
        sed -i 's|dns = 1\.1\.1\.1, 8\.8\.8\.8|dns = 10.10.11.1, 10.10.11.2|g' "${SWANCTL_CONF_PATH}"
        if command -v swanctl >/dev/null 2>&1; then
            swanctl --load-pools --noprompt 2>/dev/null || true
            swanctl --load-conns --noprompt 2>/dev/null || true
        fi
    fi
    if [ -f /etc/ipsec.conf ] && grep -q "rightdns=1.1.1.1,8.8.8.8" /etc/ipsec.conf 2>/dev/null; then
        sed -i 's|rightdns=1\.1\.1\.1,8\.8\.8\.8|rightdns=10.10.11.1,10.10.11.2|g' /etc/ipsec.conf
        if command -v ipsec >/dev/null 2>&1; then
            ipsec update 2>/dev/null || true
        fi
    fi

    install_sing_box

    if [ -f /etc/sysctl.d/99-ikev2-vpn.conf ]; then
        grep -q "^net.ipv4.conf.all.rp_filter" /etc/sysctl.d/99-ikev2-vpn.conf || echo "net.ipv4.conf.all.rp_filter = 2" >> /etc/sysctl.d/99-ikev2-vpn.conf
        grep -q "^net.ipv4.conf.default.rp_filter" /etc/sysctl.d/99-ikev2-vpn.conf || echo "net.ipv4.conf.default.rp_filter = 2" >> /etc/sysctl.d/99-ikev2-vpn.conf
        sysctl -p /etc/sysctl.d/99-ikev2-vpn.conf >/dev/null 2>&1 || true
    fi

    if [ -f "${DB_PATH}" ] && [ -n "$cur_port" ]; then
        set_db_config panel_port "$cur_port"
    fi

    if [ -d "${DB_DIR}" ]; then
        chmod 700 "${DB_DIR}" 2>/dev/null || true
    fi
    if [ -f "${DB_PATH}" ]; then
        chmod 600 "${DB_PATH}" 2>/dev/null || true
    fi

    migrate_service_to_rust || true
    systemctl daemon-reload
    systemctl restart ike-ui.service

    sleep 1

    local new_ver=""
    if [ -f "${INSTALL_DIR}/install.sh" ]; then
        new_ver=$(grep -oP '^APP_VERSION=["\x27]?\K[^"\x27\s]+' "${INSTALL_DIR}/install.sh" 2>/dev/null || true)
    fi
    if [ -z "$new_ver" ] && [ -f "${INSTALL_DIR}/panel/app.py" ]; then
        new_ver=$(grep -oP '^APP_VERSION\s*=\s*["\x27]?\K[^"\x27\s]+' "${INSTALL_DIR}/panel/app.py" 2>/dev/null || true)
    fi
    if [ -n "$new_ver" ]; then
        APP_VERSION="$new_ver"
    fi

    if systemctl is-active --quiet ike-ui.service; then
        echo ""
        echo -e "${GREEN}${BOLD}====================================================================${NC}"
        echo -e "${GREEN}${BOLD}       IKE-UI Successfully Updated to Version v${APP_VERSION}!      ${NC}"
        echo -e "${GREEN}${BOLD}====================================================================${NC}"
        local commit_info
        commit_info=$(cd "$INSTALL_DIR" && git log -1 --pretty=format:"%h - %s (%cr)" 2>/dev/null || echo "Latest")
        echo -e "  ${BOLD}Version:${NC}  ${GREEN}${BOLD}v${APP_VERSION}${NC} (${CYAN}${commit_info}${NC})"
        echo -e "  ${BOLD}Status:${NC}   ${GREEN}Active & Running${NC}"
        echo -e "${GREEN}${BOLD}====================================================================${NC}"
        echo ""
    else
        echo -e "${RED}[X] Error: Service failed to start after update. Check logs with 'ike-ui logs'.${NC}"
    fi
}

start_services() {
    echo -e "${YELLOW}[*] Starting all services...${NC}"
    manage_vpn_service start
    systemctl start ike-ui 2>/dev/null || systemctl start ikev2-panel 2>/dev/null || true
    systemctl start nginx
    echo -e "${GREEN}[+] All services started.${NC}"
}

stop_services() {
    echo -e "${YELLOW}[*] Stopping all services...${NC}"
    systemctl stop ike-ui 2>/dev/null || systemctl stop ikev2-panel 2>/dev/null || true
    systemctl stop nginx
    manage_vpn_service stop
    echo -e "${GREEN}[+] All services stopped.${NC}"
}

restart_services() {
    echo -e "${YELLOW}[*] Restarting all services...${NC}"
    manage_vpn_service restart
    systemctl restart ike-ui 2>/dev/null || systemctl restart ikev2-panel 2>/dev/null || true
    systemctl restart nginx
    echo -e "${GREEN}[+] All services restarted successfully.${NC}"
}

check_status() {
    show_banner
    echo -e "${CYAN}=== StrongSwan IPsec VPN Status ===${NC}"
    if [ "$(detect_vpn_backend)" = "swanctl" ]; then
        swanctl --stats 2>/dev/null || true
        echo ""
        swanctl --list-sas 2>/dev/null || true
    else
        ipsec statusall 2>/dev/null || true
    fi
    echo ""
    echo -e "${CYAN}=== IKE-UI Panel Status ===${NC}"
    systemctl status ike-ui --no-pager -l 2>/dev/null || systemctl status ikev2-panel --no-pager -l 2>/dev/null || true
    echo ""
    echo -e "${CYAN}=== Nginx Web Server Status ===${NC}"
    systemctl status nginx --no-pager -l || true
}

view_logs() {
    show_banner
    echo -e "${BOLD}Select log stream to view:${NC}"
    echo -e "  ${CYAN}1)${NC} IKE-UI Panel Logs (Live journalctl)"
    echo -e "  ${CYAN}2)${NC} StrongSwan VPN Logs"
    echo -e "  ${CYAN}3)${NC} Nginx Access & Error Logs"
    echo -e "  ${CYAN}4)${NC} Back to Main Menu"
    echo ""
    read -rp "Enter choice [1-4]: " log_choice
    case $log_choice in
        1) journalctl -u ike-ui -n 50 -f ;;
        2) journalctl -u strongswan-starter -u strongswan -n 50 -f ;;
        3) tail -n 50 -f /var/log/nginx/access.log /var/log/nginx/error.log ;;
        *) return ;;
    esac
}

reset_admin_credentials() {
    show_banner
    echo -e "${BOLD}Administrator Credentials Manager${NC}"
    echo ""
    echo -e "${CYAN}[*] Existing Administrators:${NC}"
    if [ -f "${DB_PATH}" ] && command -v sqlite3 >/dev/null 2>&1; then
        sqlite3 "${DB_PATH}" "SELECT '   • ' || username || ' (ID: ' || id || ')' FROM admin ORDER BY id ASC;" 2>/dev/null || true
    elif [ -x "${INSTALL_DIR}/bin/ike-ui" ]; then
        DB_PATH="${DB_PATH}" "${INSTALL_DIR}/bin/ike-ui" --get-admin 2>/dev/null | sed 's/^/   • /' || true
    fi
    echo ""
    read -rp "Enter Admin Username to add/reset [default: admin]: " NEW_USER
    NEW_USER=${NEW_USER:-admin}

    read -rp "Enter new Admin Password: " NEW_PASS
    if [ -z "$NEW_PASS" ]; then
        echo -e "${RED}[X] Password cannot be empty.${NC}"
        return
    fi
    DB_PATH="${DB_PATH}" "${INSTALL_DIR}/bin/ike-ui" --reset-admin "$NEW_USER" "$NEW_PASS"
    echo -e "${GREEN}[+] Administrator credentials for '${NEW_USER}' updated successfully.${NC}"
}

change_panel_path() {
    show_banner
    echo -e "${BOLD}Change Panel Secret Path${NC}"
    echo ""
    local cur_domain cur_port cur_path
    cur_domain=$(get_current_domain)
    cur_port=$(get_current_port)
    cur_path=$(get_current_path)

    if [ -z "$cur_domain" ]; then
        echo -e "${RED}[X] Error: IKE-UI is not fully installed or domain not found.${NC}"
        return 1
    fi

    local port_str=""
    if [ "$cur_port" != "443" ] && [ -n "$cur_port" ]; then
        port_str=":${cur_port}"
    fi
    local path_str=""
    if [ -n "$cur_path" ] && [ "$cur_path" != "/" ]; then
        path_str="/${cur_path#/}"
    fi

    echo -e "  ${BOLD}Current Path:${NC}      ${CYAN}${path_str:-/(root)}${NC}"
    echo -e "  ${BOLD}Current Panel URL:${NC} ${CYAN}https://${cur_domain}${port_str}${path_str}${NC}"
    echo ""

    while true; do
        local rand_path
        rand_path=$(generate_rand_path)
        read -rp "Enter new Secret Path [default: random 16-chars (${rand_path}), or '/' for root]: " NEW_PATH
        NEW_PATH=${NEW_PATH:-$rand_path}
        if [[ "$NEW_PATH" == "/" || "$NEW_PATH" == "root" ]]; then
            NEW_PATH=""
            break
        else
            NEW_PATH=$(echo "$NEW_PATH" | sed -e 's|^/*||' -e 's|/*$||' | tr -cd 'a-zA-Z0-9_-')
            if [ -z "$NEW_PATH" ]; then
                NEW_PATH="$rand_path"
            fi
            if is_reserved_path "$NEW_PATH"; then
                echo -e "${RED}[X] Error: '/${NEW_PATH}' is a reserved system path and cannot be used.${NC}"
                echo -e "${YELLOW}[!] Reserved paths: login, logout, settings, user, admin, api, backup, restore, static, sub, subscription.${NC}"
            else
                break
            fi
        fi
    done

    echo ""
    echo -e "${CYAN}[*] Updating Nginx configuration...${NC}"
    generate_nginx_config "$cur_domain" "$cur_port" "$NEW_PATH"

    if ! nginx -t >/dev/null 2>&1; then
        echo -e "${RED}[X] Error: Nginx configuration test failed. Reverting to previous path...${NC}"
        generate_nginx_config "$cur_domain" "$cur_port" "$cur_path"
        systemctl reload nginx 2>/dev/null || true
        return 1
    fi

    systemctl reload nginx

    if [ -f "${DB_PATH}" ]; then
        set_db_config panel_path "$NEW_PATH"
    fi

    local new_path_str=""
    if [ -n "$NEW_PATH" ]; then
        new_path_str="/${NEW_PATH}"
    fi
    local new_full_url="https://${cur_domain}${port_str}${new_path_str}"

    echo ""
    echo -e "${GREEN}[+] Panel secret path updated successfully!${NC}"
    echo -e "  ${BOLD}New Panel URL:${NC} ${CYAN}${new_full_url}${NC}"
}

change_panel_port() {
    show_banner
    echo -e "${BOLD}Change Panel Web Port${NC}"
    echo ""
    local cur_domain cur_port cur_path
    cur_domain=$(get_current_domain)
    cur_port=$(get_current_port)
    cur_path=$(get_current_path)

    if [ -z "$cur_domain" ]; then
        echo -e "${RED}[X] Error: IKE-UI is not fully installed or domain not found.${NC}"
        return 1
    fi

    local port_str=""
    if [ "$cur_port" != "443" ] && [ -n "$cur_port" ]; then
        port_str=":${cur_port}"
    fi
    local path_str=""
    if [ -n "$cur_path" ] && [ "$cur_path" != "/" ]; then
        path_str="/${cur_path#/}"
    fi

    echo -e "  ${BOLD}Current Port:${NC}      ${CYAN}${cur_port}${NC}"
    echo -e "  ${BOLD}Current Panel URL:${NC} ${CYAN}https://${cur_domain}${port_str}${path_str}${NC}"
    echo ""

    local NEW_PORT
    while true; do
        read -rp "Enter new Panel Web Port [1-65535, default: 443]: " NEW_PORT
        NEW_PORT=${NEW_PORT:-443}
        if [[ ! "$NEW_PORT" =~ ^[0-9]+$ ]] || [ "$NEW_PORT" -lt 1 ] || [ "$NEW_PORT" -gt 65535 ]; then
            echo -e "${RED}[X] Invalid port number. Must be between 1 and 65535.${NC}"
            continue
        fi
        if [ "$NEW_PORT" -eq 500 ] || [ "$NEW_PORT" -eq 4500 ]; then
            echo -e "${RED}[X] Port ${NEW_PORT} is reserved for StrongSwan IKEv2 VPN.${NC}"
            continue
        fi
        if [ "$NEW_PORT" -eq 80 ]; then
            echo -e "${RED}[X] Port 80 is reserved for Let's Encrypt / HTTP validation.${NC}"
            continue
        fi
        if [ "$NEW_PORT" != "$cur_port" ] && is_port_in_use "$NEW_PORT"; then
            echo -e "${RED}[X] Port ${NEW_PORT} is currently in use by another service! Please choose a different port.${NC}"
            continue
        fi
        break
    done

    echo ""
    echo -e "${CYAN}[*] Updating Nginx configuration & firewall rules...${NC}"
    generate_nginx_config "$cur_domain" "$NEW_PORT" "$cur_path"

    if ! nginx -t >/dev/null 2>&1; then
        echo -e "${RED}[X] Error: Nginx configuration test failed. Reverting to previous port...${NC}"
        generate_nginx_config "$cur_domain" "$cur_port" "$cur_path"
        systemctl reload nginx 2>/dev/null || true
        return 1
    fi

    if [ "$NEW_PORT" != "443" ] && [ "$NEW_PORT" != "80" ]; then
        if command -v ufw >/dev/null 2>&1; then
            ufw allow "${NEW_PORT}/tcp" >/dev/null 2>&1 || true
        fi
        iptables -C INPUT -p tcp --dport "${NEW_PORT}" -j ACCEPT 2>/dev/null || \
            iptables -A INPUT -p tcp --dport "${NEW_PORT}" -j ACCEPT 2>/dev/null || true
    fi

    systemctl reload nginx

    if [ -f "${DB_PATH}" ]; then
        set_db_config panel_port "$NEW_PORT"
    fi

    local new_port_str=""
    if [ "$NEW_PORT" != "443" ]; then
        new_port_str=":${NEW_PORT}"
    fi
    local new_full_url="https://${cur_domain}${new_port_str}${path_str}"

    echo ""
    echo -e "${GREEN}[+] Panel web port updated successfully!${NC}"
    echo -e "  ${BOLD}New Panel URL:${NC} ${CYAN}${new_full_url}${NC}"
}

manage_panel_access() {
    while true; do
        show_banner
        echo -e "${BOLD}Panel Access & Administrator Settings${NC}"
        echo ""
        echo -e "  ${CYAN}1)${NC}  Change Admin Username & Password"
        echo -e "  ${CYAN}2)${NC}  Change Panel Secret Path"
        echo -e "  ${CYAN}3)${NC}  Change Panel Web Port"
        echo -e "  ${CYAN}0)${NC}  Back to Main Menu"
        echo ""
        read -rp "Enter choice [0-3]: " access_choice
        case "$access_choice" in
            1)
                reset_admin_credentials
                echo ""
                read -rp "Press Enter to continue..."
                ;;
            2)
                change_panel_path
                echo ""
                read -rp "Press Enter to continue..."
                ;;
            3)
                change_panel_port
                echo ""
                read -rp "Press Enter to continue..."
                ;;
            0)
                return 0
                ;;
            *)
                echo -e "${RED}Invalid option.${NC}"
                sleep 1
                ;;
        esac
    done
}

renew_ssl() {
    echo -e "${YELLOW}[*] Testing and renewing Let's Encrypt certificates...${NC}"
    certbot renew --deploy-hook "/etc/letsencrypt/renewal-hooks/deploy/strongswan.sh"
    echo -e "${GREEN}[+] SSL renewal completed.${NC}"
}

change_server_domain() {
    show_banner
    echo -e "${BOLD}Change Server Domain / Subdomain${NC}"
    echo ""
    local cur_domain cur_port cur_path
    cur_domain=$(get_current_domain)
    cur_port=$(get_current_port)
    cur_path=$(get_current_path)

    if [ -z "$cur_domain" ]; then
        echo -e "${RED}[X] Error: IKE-UI is not fully installed or current domain is missing.${NC}"
        return 1
    fi

    echo -e "  ${BOLD}Current Domain:${NC} ${CYAN}https://${cur_domain}${NC}"
    echo ""
    echo -e "${RED}${BOLD}[!] WARNING: Changing the domain will issue a new SSL certificate and update StrongSwan IPsec.${NC}"
    echo -e "${YELLOW}[!] All active VPN client connections will be disconnected, and users must update the server domain in their client settings.${NC}"
    echo ""
    read -rp "Do you want to proceed with domain migration? [y/N]: " confirm_1
    if [[ ! "$confirm_1" =~ ^[yY]([eE][sS])?$ ]]; then
        echo -e "${YELLOW}[*] Domain change cancelled.${NC}"
        return 0
    fi

    echo ""
    read -rp "Enter New Domain Name (e.g. vpn2.example.com): " NEW_DOMAIN
    NEW_DOMAIN=$(echo "$NEW_DOMAIN" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
    if [ -z "$NEW_DOMAIN" ]; then
        echo -e "${RED}[X] Error: New domain cannot be empty.${NC}"
        return 1
    fi
    if [ "$NEW_DOMAIN" == "$cur_domain" ]; then
        echo -e "${YELLOW}[*] The entered domain is the same as current domain.${NC}"
        return 0
    fi

    echo ""
    echo -e "${RED}${BOLD}[!] Step 2: Final Confirmation${NC}"
    echo -e "  • Old Domain: ${YELLOW}${cur_domain}${NC}"
    echo -e "  • New Domain: ${GREEN}${NEW_DOMAIN}${NC}"
    read -rp "Are you sure you want to apply domain migration now? [y/N]: " confirm_2
    if [[ ! "$confirm_2" =~ ^[yY]([eE][sS])?$ ]]; then
        echo -e "${YELLOW}[*] Domain change cancelled.${NC}"
        return 0
    fi

    echo ""
    echo -e "${CYAN}[1/5] Stopping Nginx for SSL certificate provisioning...${NC}"
    systemctl stop nginx 2>/dev/null || true

    echo -e "${CYAN}[2/5] Obtaining SSL certificate for ${NEW_DOMAIN}...${NC}"
    if [ -d "/etc/letsencrypt/live/${NEW_DOMAIN}" ] && [ -f "/etc/letsencrypt/live/${NEW_DOMAIN}/fullchain.pem" ]; then
        echo -e "${GREEN}[+] Existing certificate found for ${NEW_DOMAIN}.${NC}"
    else
        if ! certbot certonly --standalone \
            --agree-tos \
            --no-eff-email \
            -m "admin@${NEW_DOMAIN}" \
            -d "${NEW_DOMAIN}" \
            --key-type rsa \
            --rsa-key-size 2048 \
            --non-interactive; then
            echo -e "${RED}[X] Failed to obtain SSL certificate for ${NEW_DOMAIN}.${NC}"
            echo -e "${YELLOW}[*] Restoring Nginx with existing configuration...${NC}"
            systemctl start nginx 2>/dev/null || true
            return 1
        fi
    fi

    echo -e "${CYAN}[3/5] Updating certificate files for StrongSwan...${NC}"
    deploy_vpn_certs "$NEW_DOMAIN"
    write_certbot_deploy_hook

    echo -e "${CYAN}[4/5] Updating StrongSwan, Systemd, and Nginx configurations...${NC}"
    if [ -f "${SWANCTL_CONF_PATH}" ]; then
        sed -i -E "s|^([[:space:]]*id[[:space:]]*=[[:space:]]*).*|\\1${NEW_DOMAIN}|" "${SWANCTL_CONF_PATH}"
    fi
    if [ -f /etc/ipsec.conf ]; then
        sed -i "s|leftid=@.*|leftid=@${NEW_DOMAIN}|g" /etc/ipsec.conf
    fi
    if [ -f /etc/systemd/system/ike-ui.service ]; then
        sed -i "s|Environment=\"SERVER_DOMAIN=.*\"|Environment=\"SERVER_DOMAIN=${NEW_DOMAIN}\"|g" /etc/systemd/system/ike-ui.service
    fi
    if [ -f "${DB_PATH}" ]; then
        set_db_config server_domain "$NEW_DOMAIN"
    fi

    generate_nginx_config "$NEW_DOMAIN" "$cur_port" "$cur_path"

    echo -e "${CYAN}[5/5] Restarting services...${NC}"
    systemctl daemon-reload
    manage_vpn_service restart
    systemctl restart ike-ui.service
    systemctl restart nginx.service

    local port_str=""
    if [ "$cur_port" != "443" ] && [ -n "$cur_port" ]; then
        port_str=":${cur_port}"
    fi
    local path_str=""
    if [ -n "$cur_path" ] && [ "$cur_path" != "/" ]; then
        path_str="/${cur_path#/}"
    fi
    local new_panel_url="https://${NEW_DOMAIN}${port_str}${path_str}"

    echo ""
    echo -e "${GREEN}${BOLD}====================================================================${NC}"
    echo -e "${GREEN}${BOLD}       Server Domain Successfully Migrated to: ${NEW_DOMAIN}       ${NC}"
    echo -e "${GREEN}${BOLD}====================================================================${NC}"
    echo ""
    echo -e "  ${BOLD}New Domain:${NC}    ${CYAN}https://${NEW_DOMAIN}${NC}"
    echo -e "  ${BOLD}New Panel URL:${NC} ${CYAN}${new_panel_url}${NC}"
    echo ""
    echo -e "${YELLOW}Please inform clients to update their VPN server address to: ${BOLD}${NEW_DOMAIN}${NC}"
    echo -e "${GREEN}${BOLD}====================================================================${NC}"
}

manage_domain_ssl() {
    while true; do
        show_banner
        echo -e "${BOLD}Domain & SSL Certificate Management${NC}"
        echo ""
        echo -e "  ${CYAN}1)${NC}  Renew Let's Encrypt SSL Certificate"
        echo -e "  ${CYAN}2)${NC}  Change Server Domain / Subdomain (Full Migration)"
        echo -e "  ${CYAN}0)${NC}  Back to Main Menu"
        echo ""
        read -rp "Enter choice [0-2]: " domain_choice
        case "$domain_choice" in
            1)
                renew_ssl
                echo ""
                read -rp "Press Enter to continue..."
                ;;
            2)
                change_server_domain
                echo ""
                read -rp "Press Enter to continue..."
                ;;
            0)
                return 0
                ;;
            *)
                echo -e "${RED}Invalid option.${NC}"
                sleep 1
                ;;
        esac
    done
}

uninstall_all() {
    show_banner
    echo -e "${RED}${BOLD}[!] WARNING: You are about to uninstall IKE-UI!${NC}"
    echo -e "    ${RED}All IKE-UI files, services, and user database will be permanently deleted.${NC}"
    echo ""
    read -rp "Are you sure you want to completely uninstall IKE-UI? [y/N]: " confirm
    if [[ ! "$confirm" =~ ^[yY]([eE][sS])?$ ]]; then
        echo -e "${YELLOW}Uninstallation cancelled.${NC}"
        return 0 2>/dev/null || exit 0
    fi

    echo ""
    echo -e "${CYAN}[*] Stopping and disabling services...${NC}"
    systemctl stop ike-ui 2>/dev/null || true
    systemctl disable ike-ui 2>/dev/null || true
    rm -f /etc/systemd/system/ike-ui.service /etc/systemd/system/ikev2-panel.service

    systemctl stop ike-rules 2>/dev/null || true
    systemctl disable ike-rules 2>/dev/null || true
    rm -f /etc/systemd/system/ike-rules.service
    remove_abuse_protection
    while iptables -t nat -D PREROUTING -s 10.10.10.0/24 -j IKE_DNS_SHIELD 2>/dev/null; do :; done
    iptables -t nat -F IKE_DNS_SHIELD 2>/dev/null || true
    iptables -t nat -X IKE_DNS_SHIELD 2>/dev/null || true
    while iptables -D FORWARD -s 10.10.10.0/24 -j IKE_DNS_SHIELD_FWD 2>/dev/null; do :; done
    iptables -F IKE_DNS_SHIELD_FWD 2>/dev/null || true
    iptables -X IKE_DNS_SHIELD_FWD 2>/dev/null || true
    iptables -F IKE_DNS_BLOCK_DOH 2>/dev/null || true
    iptables -X IKE_DNS_BLOCK_DOH 2>/dev/null || true
    local pair virt_ip real_ip proto
    for pair in "10.10.11.1:1.1.1.1" "10.10.11.2:8.8.8.8"; do
        virt_ip="${pair%%:*}"
        real_ip="${pair##*:}"
        for proto in udp tcp; do
            while iptables -t nat -D PREROUTING -s 10.10.10.0/24 -d "${virt_ip}/32" -p "$proto" --dport 53 -j DNAT --to-destination "${real_ip}:53" 2>/dev/null; do :; done
        done
    done

    systemctl daemon-reload

    rm -f /etc/nginx/sites-enabled/ike-ui /etc/nginx/sites-available/ike-ui
    systemctl reload nginx 2>/dev/null || true

    if [ -f "${SWANCTL_CONF_PATH}" ] || [ -f "${SWANCTL_SECRETS_PATH}" ]; then
        rm -f "${SWANCTL_CONF_PATH}" "${SWANCTL_SECRETS_PATH}"
        swanctl --load-all --clear --noprompt 2>/dev/null || true
        systemctl stop strongswan.service 2>/dev/null || true
    fi

    rm -rf "$INSTALL_DIR"
    rm -f "$BIN_PATH" "$ALT_BIN_PATH"
    rm -rf "$DB_DIR"

    echo -e "${YELLOW}[*] Database and credentials removed.${NC}"
    echo -e "${GREEN}${BOLD}[+] IKE-UI has been completely uninstalled.${NC}"
    exit 0
}

show_version() {
    local cur_ver="$APP_VERSION"
    if [ -f "${INSTALL_DIR}/install.sh" ]; then
        local disk_ver
        disk_ver=$(grep -oP '^APP_VERSION=["\x27]?\K[^"\x27\s]+' "${INSTALL_DIR}/install.sh" 2>/dev/null || true)
        if [ -n "$disk_ver" ]; then
            cur_ver="$disk_ver"
        fi
    fi
    if [ -d "$INSTALL_DIR/.git" ]; then
        COMMIT=$(cd "$INSTALL_DIR" && git log -1 --pretty=format:"%h (%ci)" 2>/dev/null || echo "git")
        echo -e "${CYAN}IKE-UI Version:${NC} ${BOLD}v${cur_ver}${NC} (${COMMIT})"
    else
        echo -e "${CYAN}IKE-UI Version:${NC} ${BOLD}v${cur_ver}${NC}"
    fi
}

show_help() {
    echo -e "${BOLD}IKE-UI Management CLI${NC}"
    echo ""
    echo -e "Usage: ${CYAN}ike-ui${NC} [command]"
    echo ""
    echo -e "Commands:"
    echo -e "  ${CYAN}(no arg)${NC}            Open interactive management menu"
    echo -e "  ${CYAN}install, -i${NC}         Install Panel / Reinstall"
    echo -e "  ${CYAN}update, -u${NC} [1|2]    Update IKE-UI"
    echo -e "  ${CYAN}restart, -r${NC}         Restart all services (StrongSwan, Panel, Nginx)"
    echo -e "  ${CYAN}start${NC}               Start all services"
    echo -e "  ${CYAN}stop${NC}                Stop all services"
    echo -e "  ${CYAN}status, -s${NC}          Check service status and active VPN connections"
    echo -e "  ${CYAN}logs, -l${NC}            View live service logs"
    echo -e "  ${CYAN}access, -a, -p${NC}      Panel Access & Admin Settings"
    echo -e "  ${CYAN}domain, -d, ssl${NC}     Domain & SSL Management"
    echo -e "  ${CYAN}uninstall${NC}           Uninstall IKE-UI and clean up"
    echo -e "  ${CYAN}version, -v${NC}         Show current installed version"
    echo -e "  ${CYAN}help, -h${NC}            Show this help message"
    echo ""
}

menu() {
    while true; do
        show_banner
        echo -e "${BOLD}Select an action:${NC}"
        echo -e "  ${CYAN}1)${NC}  Install Panel / Reinstall"
        echo -e "  ${CYAN}2)${NC}  Update IKE-UI"
        echo -e "  ${CYAN}3)${NC}  Restart All Services (StrongSwan, Panel, Nginx)"
        echo -e "  ${CYAN}4)${NC}  Stop All Services"
        echo -e "  ${CYAN}5)${NC}  Start All Services"
        echo -e "  ${CYAN}6)${NC}  Check Status & Active VPN Connections"
        echo -e "  ${CYAN}7)${NC}  View Live Logs"
        echo -e "  ${CYAN}8)${NC}  Panel Access & Admin Settings"
        echo -e "  ${CYAN}9)${NC}  Domain & SSL Management"
        echo -e "  ${CYAN}10)${NC} Uninstall IKE-UI"
        echo -e "  ${CYAN}0)${NC}  Exit"
        echo ""
        read -rp "Enter your choice [0-10]: " choice
        case $choice in
            1)
                install_all
                echo ""
                read -rp "Press Enter to continue..."
                ;;
            2)
                update_ike_ui
                echo ""
                read -rp "Press Enter to return to menu..."
                if [ -x "${INSTALL_DIR}/install.sh" ]; then
                    exec "${INSTALL_DIR}/install.sh"
                elif [ -f "${INSTALL_DIR}/install.sh" ]; then
                    exec bash "${INSTALL_DIR}/install.sh"
                fi
                ;;
            3) restart_services; read -rp "Press Enter to continue..." ;;
            4) stop_services; read -rp "Press Enter to continue..." ;;
            5) start_services; read -rp "Press Enter to continue..." ;;
            6) check_status; read -rp "Press Enter to continue..." ;;
            7) view_logs ;;
            8) manage_panel_access ;;
            9) manage_domain_ssl ;;
            10)
                uninstall_all
                echo ""
                read -rp "Press Enter to continue..."
                ;;
            0) exit 0 ;;
            *) echo -e "${RED}Invalid option.${NC}"; sleep 1 ;;
        esac
    done
}

case "$1" in
    version|-v|--version)
        show_version
        exit 0
        ;;
    help|-h|--help)
        show_help
        exit 0
        ;;
    --migrate-rust)
        migrate_service_to_rust
        exit $?
        ;;
    --configure-strongswan)
        check_root
        configure_strongswan_plugins warn 0 1
        exit $?
        ;;
    --apply-firewall)
        apply_firewall
        if [ -f /etc/systemd/system/ike-ui.service ] && { [ ! -x "${INSTALL_DIR}/bin/ike-ui" ] || grep -q "gunicorn" /etc/systemd/system/ike-ui.service 2>/dev/null; }; then
            if [ "${IKE_SKIP_MIGRATE_RUST:-0}" != "1" ]; then
                migrate_service_to_rust || true
            fi
        fi
        exit 0
        ;;
esac

bootstrap_environment "$@"

check_root

case "$1" in
    --first-install)
        install_all --first-install "$2"
        echo ""
        read -rp "Press Enter to continue..."
        menu
        ;;
    install|-i|--install)
        install_all "$2"
        ;;
    update|-u|--update)
        update_ike_ui "$2" "$3"
        ;;
    restart|-r|--restart)
        restart_services
        ;;
    start)
        start_services
        ;;
    stop)
        stop_services
        ;;
    status|-s|--status)
        check_status
        ;;
    logs|-l|--logs)
        view_logs
        ;;
    access|-a|--access|password|-p|--password)
        manage_panel_access
        ;;
    domain|-d|--domain|ssl|--ssl)
        manage_domain_ssl
        ;;
    uninstall|--uninstall)
        uninstall_all
        ;;
    menu|--menu)
        menu
        ;;
    "")
        menu
        ;;
    *)
        echo -e "${RED}Unknown command: $1${NC}"
        show_help
        exit 1
        ;;
esac
