#!/bin/bash
# Install or upgrade GoBoardNode, and add a panel to its configuration when parameters are given.

set -euo pipefail

REPO=https://github.com/vaxilu/GoBoardNode
RULES=https://github.com/Loyalsoldier/v2ray-rules-dat
BIN_DIR=/usr/local/goboard-node
CONF=/etc/goboard-node/config.toml
UNIT=/etc/systemd/system/goboard-node.service

die() {
    echo "Error: $*" >&2
    exit 1
}

usage() {
    cat >&2 <<'EOF'
Usage: install.sh [name=value ...]

  type        goboard, xboard or v2board
  webapi_url  address of the panel
  webapi_key  key of the panel
  nodes       nodes to run, such as 'vless:1,2,3;trojan:2,3', quotes are required
  cert_file   certificate, only needed by nodes with TLS
  key_file    private key of the certificate
  proxy_protocol
              true if a relay in front of the nodes sends PROXY protocol headers, default false
  force_proxy_protocol
              true to reject connections without the headers, default false

Example:
  install.sh type=xboard webapi_url=https://xboard.example.com/ webapi_key=KEY nodes='vless:1,2;trojan:3'

Running it again with the same webapi_url replaces that panel, with another one adds a panel.
Without parameters, an installed GoBoardNode is upgraded.
EOF
    exit 1
}

# Turn the parameters into a [[panels]] table, the program checks the rest
parse_params() {
    local param name value
    panel=$'[[panels]]\n'
    panel_url=
    for param in "$@"; do
        name=${param%%=*}
        value=${param#*=}
        case $param in
            type=* | webapi_key=* | nodes=*) ;;
            webapi_url=*) panel_url=$value ;;
            cert_file=* | key_file=*)
                [[ $value == /* && -f $value ]] || die "$name must be the absolute path of an existing file: $value"
                ;;
            proxy_protocol=true | proxy_protocol=false | force_proxy_protocol=true | force_proxy_protocol=false)
                panel+="$name = $value"$'\n'
                continue
                ;;
            proxy_protocol=* | force_proxy_protocol=*) die "$name must be true or false: $value" ;;
            *)
                echo "Unknown parameter: $param" >&2
                usage
                ;;
        esac
        [[ $value != *[\"\\[:cntrl:]]* ]] || die "$name must not contain \", \\ or control characters"
        panel+="$name = \"$value\""$'\n'
    done
    [[ $panel_url ]] || die "webapi_url is missing"
}

# The configuration without the panel at the given address
other_panels() {
    awk -v removed="$1" '
        function flush() {
            sub(/\n+$/, "", block)
            if (url != removed && block != "") printf "%s\n\n", block
            block = ""
            url = ""
        }
        /^[ \t]*\[\[[ \t]*panels[ \t]*\]\]/ { flush() }
        { block = block $0 "\n" }
        /^[ \t]*webapi_url[ \t]*=/ {
            split($0, part, /["\047]/)
            url = part[2]
            sub(/\/+$/, "", url)
        }
        BEGIN { sub(/\/+$/, "", removed) }
        END { flush() }
    ' "$CONF"
}

# Unpack next to the target: /tmp may be mounted noexec
download() {
    local arch file
    case $(uname -m) in
        x86_64 | amd64) arch=amd64 ;;
        aarch64 | arm64) arch=arm64 ;;
        *) die "unsupported architecture $(uname -m), only amd64 and arm64 are supported" ;;
    esac
    tmp=$(mktemp -d /usr/local/.goboard-node.XXXXXX)
    trap 'rm -rf "$tmp"' EXIT
    echo "Downloading GoBoardNode ($arch)..."
    curl -fL --retry 3 -o "$tmp/goboard-node.tar.gz" "$REPO/releases/latest/download/goboard-node-linux-$arch.tar.gz" ||
        die "download failed, check that this server can reach GitHub"
    tar -xzf "$tmp/goboard-node.tar.gz" -C "$tmp" --no-same-owner
    for file in geosite.dat geoip.dat; do
        echo "Downloading $file..."
        curl -fL --retry 3 -o "$tmp/goboard-node/$file" "$RULES/releases/latest/download/$file" ||
            die "download failed, check that this server can reach GitHub"
    done
}

# Replace only the released files, the directory may also hold files of the user
install_files() {
    local file
    mkdir -p "$BIN_DIR"
    for file in "$tmp"/goboard-node/*; do
        chmod 644 "$file"
        [[ $file != */goboard-node ]] || chmod 755 "$file"
        mv -f "$file" "$BIN_DIR/"
    done
    [[ -e $UNIT ]] || install -m 644 "$BIN_DIR/goboard-node.service" "$UNIT"
}

# start_service <number of nodes>
start_service() {
    local since log started
    since=$(date '+%F %T')
    systemctl daemon-reload
    systemctl enable --quiet goboard-node
    systemctl restart goboard-node
    echo "Waiting for the nodes to start..."
    for _ in {1..30}; do
        sleep 1
        if ! systemctl is-active --quiet goboard-node; then
            journalctl -u goboard-node -n 20 --no-pager >&2
            die "GoBoardNode failed to start, see the log above"
        fi
        log=$(journalctl -u goboard-node --since "$since" --no-pager -o cat)
        # A node logs this line again after it restarts
        started=$(grep '节点已启动' <<<"$log" | grep -oE 'webapi_url=.* node_id=[0-9]+' | sort -u | wc -l) || started=0
        ((started < $1)) || break
    done
    # Errors are repeated with a new time on every retry
    grep -E ' ERROR |已忽略' <<<"$log" | cut -d ' ' -f 3- | sort -u || true
    ((started >= $1)) ||
        die "only $started of $1 nodes have started. GoBoardNode keeps retrying, follow the log with: journalctl -u goboard-node -f"
}

main() {
    local nodes
    [[ $EUID -eq 0 ]] || die "please run this script as root"
    [[ -d /run/systemd/system ]] || die "only systems running systemd are supported"
    if [[ $# -gt 0 ]]; then
        parse_params "$@"
    elif [[ ! -e $CONF ]]; then
        usage
    fi

    download
    if [[ $# -gt 0 ]]; then
        (
            umask 077
            [[ ! -e $CONF ]] || other_panels "$panel_url" >"$tmp/config.toml"
            printf %s "$panel" >>"$tmp/config.toml"
        )
    else
        cp -p "$CONF" "$tmp/config.toml"
    fi
    nodes=$("$tmp/goboard-node/goboard-node" -check -config "$tmp/config.toml") ||
        die "the configuration is not correct, nothing was changed"

    install_files
    if [[ $# -gt 0 ]]; then
        [[ ! -e $CONF ]] || cp -p "$CONF" "$CONF.bak"
        install -D -m 600 "$tmp/config.toml" "$CONF"
    fi
    start_service "$(wc -l <<<"$nodes")"

    cat <<EOF
GoBoardNode $("$BIN_DIR/goboard-node" -version) is running:

$nodes

Configuration: $CONF
Log:           journalctl -u goboard-node -f

Remember to open the ports of the nodes in the firewall.
EOF
}

main "$@"
