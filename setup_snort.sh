#!/bin/bash

set -Ee -o pipefail

LOG_FILE="/var/log/snort_setup.log"
mkdir -p "$(dirname "$LOG_FILE")"
touch "$LOG_FILE" 2>/dev/null || true
exec > >(tee -a "$LOG_FILE") 2>&1

on_error()
{
    local exit_code=$?
    local line_no=$1
    local cmd=${2:-unknown}
    echo -e "\n\033[0;31m[✘] Error at line ${line_no}: ${cmd} (exit ${exit_code})\033[0m"
    echo -e "\033[1;33m[!] Check log: ${LOG_FILE}\033[0m"
    exit "$exit_code"
}

trap 'on_error ${LINENO} "${BASH_COMMAND}"' ERR

AUTO_MODE=false
RULE_MODE="guided"
RULES_FILE=""
SNORT_DIR="/etc/snort"

usage()
{
    cat <<EOF
Usage: sudo bash setup_snort.sh [options]

Options:
  --auto                   Full non-interactive automation mode
  --iface <name>           Network interface to monitor (example: eth0)
  --home-net <cidr>        HOME_NET value (example: 192.168.1.0/24)
  --mode <guided|expert>   Rule mode (default: guided)
  --rules-file <path>      File with full Snort rules (expert mode automation)
  --snort-dir <path>       Snort config base directory (default: /etc/snort)
  --help                   Show this help

Examples:
  sudo bash setup_snort.sh --auto
  sudo bash setup_snort.sh --auto --iface eth0 --home-net 10.0.0.0/24
  sudo bash setup_snort.sh --auto --mode expert --rules-file /etc/snort/custom.rules
EOF
}

parse_args()
{
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --auto)
                AUTO_MODE=true
                ;;
            --iface)
                shift
                IFACE="$1"
                ;;
            --home-net)
                shift
                HOME_NET="$1"
                ;;
            --mode)
                shift
                RULE_MODE="$1"
                ;;
            --rules-file)
                shift
                RULES_FILE="$1"
                ;;
            --snort-dir)
                shift
                SNORT_DIR="$1"
                ;;
            --help|-h)
                usage
                exit 0
                ;;
            *)
                print_error "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
        shift
    done

    if [[ "$RULE_MODE" != "guided" && "$RULE_MODE" != "expert" ]]; then
        print_error "Invalid --mode value: $RULE_MODE (allowed: guided|expert)"
        exit 1
    fi
}

detect_default_interface()
{
    local d_if
    d_if=$(ip route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}')
    if [ -z "$d_if" ]; then
        d_if=$(ip -o link show | awk -F': ' '{print $2}' | grep -v lo | head -1)
    fi
    echo "$d_if"
}

detect_home_net()
{
    local iface="$1"
    local detected network
    detected=$(ip -4 addr show "$iface" 2>/dev/null | grep -oP '(?<=inet\s)\d+\.\d+\.\d+\.\d+/\d+' | head -1)
    if [ -z "$detected" ]; then
        echo ""
        return
    fi
    network=$(python3 -c "import ipaddress; print(ipaddress.IPv4Interface('$detected').network)" 2>/dev/null || true)
    echo "$network"
}

discover_snort_file()
{
    local target_name="$1"
    shift

    local raw_path expanded
    local -a search_dirs=()

    for raw_path in "$@"; do
        if [[ "$raw_path" == *"*"* || "$raw_path" == *"?"* || "$raw_path" == *"["* ]]; then
            for expanded in $raw_path; do
                if [ -d "$expanded" ]; then
                    search_dirs+=("$expanded")
                fi
            done
        else
            if [ -d "$raw_path" ]; then
                search_dirs+=("$raw_path")
            fi
        fi
    done

    if [ "${#search_dirs[@]}" -eq 0 ]; then
        echo ""
        return 0
    fi

    find "${search_dirs[@]}" -name "$target_name" 2>/dev/null | head -1 || true
}

run_snort_validation()
{
    local output
    local rc

    set +e
    output=$(snort -c "$SNORT_LUA" --warn-all 2>&1)
    rc=$?
    set -e

    echo "$output"
    return "$rc"
}

validate_rules_file_expert()
{
    local file_path="$1"
    local rules_target="$2"
    local line rule_count=0 bad_count=0

    if [ ! -f "$file_path" ]; then
        print_error "Rules file not found: $file_path"
        exit 1
    fi

    print_step "Validating expert rules file: $file_path"

    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        if [[ -z "$line" ]] || [[ "$line" =~ ^[[:space:]]*# ]]; then
            continue
        fi

        if ! validate_rule_syntax_basic "$line"; then
            print_warning "Invalid rule syntax in rules file: $line"
            bad_count=$((bad_count + 1))
            continue
        fi

        if ! validate_rule_with_snort "$line"; then
            print_warning "Snort parser rejected rule from file: $line"
            bad_count=$((bad_count + 1))
            continue
        fi

        echo "$line" >> "$rules_target"
        rule_count=$((rule_count + 1))
    done < "$file_path"

    if [ "$bad_count" -gt 0 ]; then
        print_error "Expert rules validation failed for $bad_count rule(s)."
        exit 1
    fi

    print_success "Added $rule_count validated expert rule(s) from $file_path"
}

#=====================================================
# Snort 3 Automated Setup Script for Kali Linux
# Author: agentZer0
#=====================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

print_banner()
{
    echo -e "${RED}"
    echo '  ____  _   _  ___  ____ _____   ____  _____ _____ _   _ ____  '
    echo ' / ___|| \ | |/ _ \|  _ \_   _| / ___|| ____|_   _| | | |  _ \ '
    echo ' \___ \|  \| | | | | |_) || |   \___ \|  _|   | | | | | | |_) |'
    echo '  ___) | |\  | |_| |  _ < | |    ___) | |___  | | | |_| |  __/ '
    echo ' |____/|_| \_|\___/|_| \_\|_|   |____/|_____| |_|  \___/|_|    '
    echo -e "${NC}"
    echo -e "${CYAN}         Snort 3 Automated Configuration Script${NC}"
    echo -e "${CYAN}                  Kali Linux Edition${NC}"
    echo ""
}

print_step()
{
    echo -e "\n${BLUE}${BOLD}[*] $1${NC}"
}

print_success()
{
    echo -e "${GREEN}[✔] $1${NC}"
}

print_error()
{
    echo -e "${RED}[✘] $1${NC}"
}

print_warning()
{
    echo -e "${YELLOW}[!] $1${NC}"
}

print_info()
{
    echo -e "${CYAN}[i] $1${NC}"
}

backup_file()
{
    local file="$1"
    if [ -f "$file" ]; then
        local backup="${file}.bak.$(date +%Y%m%d_%H%M%S)"
        if cp -a "$file" "$backup"; then
            print_info "Backup created: $backup"
        else
            print_warning "Could not backup $file"
        fi
    fi
}

validate_rule_syntax_basic()
{
    local rule="$1"

    if [[ ! "$rule" =~ ^(alert|log|pass|drop|reject|sdrop)[[:space:]]+(ip|icmp|tcp|udp) ]]; then
        print_warning "Rule must start with action and protocol (example: alert tcp ...)"
        return 1
    fi

    if [[ "$rule" != *"("* ]] || [[ "$rule" != *")"* ]]; then
        print_warning "Rule options must be enclosed in parentheses: (...)"
        return 1
    fi

    if [[ ! "$rule" =~ msg:\"[^\"]+\"\; ]]; then
        print_warning "Rule is missing msg:\"...\";"
        return 1
    fi

    if [[ ! "$rule" =~ sid:[0-9]+\; ]]; then
        print_warning "Rule is missing sid:<number>;"
        return 1
    fi

    if [[ ! "$rule" =~ rev:[0-9]+\; ]]; then
        print_warning "Rule is missing rev:<number>;"
        return 1
    fi

    if [[ ! "$rule" =~ \)[[:space:]]*$ ]]; then
        print_warning "Rule should end with ')'"
        return 1
    fi

    return 0
}

normalize_rule_format()
{
    local rule="$1"

    # Snort 3 expects rule ending with ')' not ');'
    rule=$(echo "$rule" | sed -E 's/\)[[:space:]]*;[[:space:]]*$/)/')

    # collapse excessive spaces
    rule=$(echo "$rule" | sed -E 's/[[:space:]]+/ /g; s/^[[:space:]]+//; s/[[:space:]]+$//')

    echo "$rule"
}

suggest_rule_fix()
{
    local rule="$1"
    local fixed="$rule"

    if [[ "$fixed" != *"("* ]]; then
        fixed="$fixed (msg:\"Custom Alert\"; sid:1000200; rev:1;)"
    fi

    if [[ ! "$fixed" =~ msg:\"[^\"]+\"\; ]]; then
        fixed="${fixed/(/(msg:\"Custom Alert\"; }"
    fi

    if [[ ! "$fixed" =~ sid:[0-9]+\; ]]; then
        fixed="${fixed/)/ sid:1000200;)}"
    fi

    if [[ ! "$fixed" =~ rev:[0-9]+\; ]]; then
        fixed="${fixed/)/ rev:1;)}"
    fi

    if [[ ! "$fixed" =~ \)[[:space:]]*$ ]]; then
        fixed="${fixed%;}"
    fi

    echo "$fixed"
}

validate_rule_with_snort()
{
    local rule="$1"
    local parse_rule="$rule"
    local temp_rule_file="/tmp/snort_rule_check_$$.rules"

    if [ -n "${HOME_NET:-}" ]; then
        parse_rule="${parse_rule//\$HOME_NET/$HOME_NET}"
    fi
    parse_rule="${parse_rule//\$EXTERNAL_NET/any}"

    parse_rule=$(normalize_rule_format "$parse_rule")

    echo "$parse_rule" > "$temp_rule_file"

    if snort -c "$SNORT_LUA" -R "$temp_rule_file" -T -q >/tmp/snort_rule_check_$$.log 2>&1; then
        rm -f "$temp_rule_file" "/tmp/snort_rule_check_$$.log"
        return 0
    fi

    print_warning "Snort parser reported errors for this rule:"
    grep -E "ERROR|FATAL|error|fatal" /tmp/snort_rule_check_$$.log || tail -n 20 /tmp/snort_rule_check_$$.log
    rm -f "$temp_rule_file" "/tmp/snort_rule_check_$$.log"
    return 1
}

build_guided_rule()
{
    local action proto src_ip src_port direction dst_ip dst_port msg sid rev extra_opts rule

    print_info "Guided mode explains each field before generating your rule."
    print_info "Action decides what Snort does when traffic matches (alert/log/pass/drop/reject/sdrop)."
    read -p "$(echo -e ${YELLOW}Choose action [default: alert]: ${NC})" action
    action=${action:-alert}

    print_info "Protocol defines traffic type to inspect: ip, icmp, tcp, or udp."
    read -p "$(echo -e ${YELLOW}Choose protocol [default: tcp]: ${NC})" proto
    proto=${proto:-tcp}

    print_info "Source IP is where traffic starts (use any or a subnet like 10.0.0.0/24)."
    read -p "$(echo -e ${YELLOW}Source IP [default: any]: ${NC})" src_ip
    src_ip=${src_ip:-any}

    print_info "Source port is the sending port (use any unless you need a specific one)."
    read -p "$(echo -e ${YELLOW}Source port [default: any]: ${NC})" src_port
    src_port=${src_port:-any}

    print_info "Direction controls flow: '->' one-way, '<>' both directions."
    read -p "$(echo -e ${YELLOW}Direction [default: ->]: ${NC})" direction
    direction="${direction//[[:space:]]/}"
    if [ -z "$direction" ]; then
        direction="->"
    elif [ "$direction" = ">" ]; then
        direction="->"
    elif [ "$direction" != "->" ] && [ "$direction" != "<>" ]; then
        print_warning "Invalid direction '$direction'. Using default '->'."
        direction="->"
    fi

    print_info "Destination IP is where traffic goes (default is Snort HOME_NET variable)."
    read -p "$(echo -e ${YELLOW}Destination IP [default: \$HOME_NET]: ${NC})" dst_ip
    dst_ip=${dst_ip:-$HOME_NET}

    print_info "Destination port is the target service port (for example 22, 80, 443, any)."
    read -p "$(echo -e ${YELLOW}Destination port [default: any]: ${NC})" dst_port
    dst_port=${dst_port:-any}

    print_info "Message appears in alerts to describe what was detected."
    read -p "$(echo -e ${YELLOW}Alert message: ${NC})" msg
    msg=${msg:-Custom Snort Alert}
    msg=${msg//\"/\\\"}

    print_info "SID is a unique rule ID. Use 1000000+ for local custom rules."
    read -p "$(echo -e ${YELLOW}SID [default: 1000200]: ${NC})" sid
    sid=${sid:-1000200}

    print_info "REV is rule revision and should increase when editing the rule."
    read -p "$(echo -e ${YELLOW}REV [default: 1]: ${NC})" rev
    rev=${rev:-1}

    print_info "Optional extra options can improve detection (example: flags:S; detection_filter:track by_src, count 5, seconds 60;)."
    read -p "$(echo -e "${YELLOW}Extra options (optional): ${NC}")" extra_opts
    extra_opts=${extra_opts%;}
    if [ -n "$extra_opts" ]; then
        extra_opts=" $extra_opts;"
    fi

    rule="$action $proto $src_ip $src_port $direction $dst_ip $dst_port (msg:\"$msg\"; sid:$sid; rev:$rev;$extra_opts)"
    BUILT_RULE="$rule"
}

interactive_rule_wizard()
{
    print_step "Interactive Rule Builder"
    print_info "You can add custom rules now in one of two modes: guided or expert."
    print_info "Guided mode explains every field before building a rule."
    print_info "Expert mode accepts a full rule and validates syntax before saving."

    while true; do
        local add_choice mode rule candidate
        read -p "$(echo -e ${YELLOW}Do you want to add a custom rule? [y/N]: ${NC})" add_choice
        if [[ ! "$add_choice" =~ ^[Yy]$ ]]; then
            break
        fi

        read -p "$(echo -e ${YELLOW}Choose mode: guided/expert [default: guided]: ${NC})" mode
        mode=${mode:-guided}

        if [[ "$mode" =~ ^[Gg]uided$ ]]; then
            build_guided_rule
            rule="$BUILT_RULE"
        else
            print_info "Expert mode: paste your full Snort rule exactly as you want it stored."
            print_info "Example: alert tcp any any -> \$HOME_NET 22 (msg:\"SSH probe\"; sid:1000301; rev:1; flags:S;);"
            read -r -p "$(echo -e ${YELLOW}Enter full rule: ${NC})" rule
        fi

        echo ""
        print_info "Proposed rule:"
        rule=$(normalize_rule_format "$rule")
        echo "$rule"

        if ! validate_rule_syntax_basic "$rule"; then
            print_warning "Basic syntax check failed."
            candidate=$(suggest_rule_fix "$rule")
            print_info "Suggested fixed rule:"
            echo "$candidate"
            read -p "$(echo -e ${YELLOW}Use suggested fix and continue validation? [Y/n]: ${NC})" use_fix
            if [[ ! "$use_fix" =~ ^[Nn]$ ]]; then
                rule="$candidate"
            else
                print_warning "Rule skipped. Please retry with corrected syntax."
                continue
            fi
        fi

        if ! validate_rule_with_snort "$rule"; then
            print_warning "Rule failed Snort parser validation and was not added."
            continue
        fi

        echo "$rule" >> "$LOCAL_RULES"
        print_success "Rule added to $LOCAL_RULES"
    done
}

# ─────────────────────────────────────────
# STEP 0: Root check
# ─────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    print_error "Please run as root: sudo bash setup_snort.sh"
    exit 1
fi

parse_args "$@"

RULES_DIR="$SNORT_DIR/rules"
SNORT_LUA="$SNORT_DIR/snort.lua"
LOCAL_RULES="$RULES_DIR/local.rules"
SNORT_LOG_DIR="/var/log/snort"
RUN_SCRIPT="/usr/local/bin/snort-run"
SYSTEMD_SERVICE="/etc/systemd/system/snort3-local.service"

print_banner
print_info "Setup log: $LOG_FILE"
print_info "Snort directory: $SNORT_DIR"
if [ "$AUTO_MODE" = true ]; then
    print_info "Mode: FULL AUTOMATION"
fi

# ─────────────────────────────────────────
# STEP 1: Get network interface
# ─────────────────────────────────────────
print_step "Detecting network interfaces..."
INTERFACES=$(ip -o link show | awk -F': ' '{print $2}' | grep -v lo)
echo -e "${CYAN}Available interfaces:${NC}"
echo "$INTERFACES"
echo ""

if [ -z "${IFACE:-}" ]; then
    if [ "$AUTO_MODE" = true ]; then
        IFACE=$(detect_default_interface)
        IFACE=${IFACE:-wlan0}
        print_info "Auto-selected interface: $IFACE"
    else
        read -p "$(echo -e ${YELLOW}Enter interface to monitor [default: wlan0]: ${NC})" IFACE
        IFACE=${IFACE:-wlan0}
    fi
fi

if ! ip link show "$IFACE" >/dev/null 2>&1; then
    print_warning "Interface '$IFACE' not found."
    if [ "$AUTO_MODE" = true ]; then
        print_error "Automation mode requires a valid interface. Use --iface <name>."
        exit 1
    else
        while true; do
            read -p "$(echo -e ${YELLOW}Enter a valid interface from the list above: ${NC})" IFACE
            if ip link show "$IFACE" >/dev/null 2>&1; then
                break
            fi
            print_warning "Invalid interface: $IFACE"
        done
    fi
fi
print_success "Using interface: $IFACE"

# ─────────────────────────────────────────
# STEP 2: Get network IP/subnet
# ─────────────────────────────────────────
print_step "Detecting your IP address..."
DETECTED_IP=$(ip -4 addr show "$IFACE" 2>/dev/null | grep -oP '(?<=inet\s)\d+\.\d+\.\d+\.\d+/\d+' | head -1)

if [ -n "${HOME_NET:-}" ]; then
    print_info "Using HOME_NET from argument: $HOME_NET"
elif [ -z "$DETECTED_IP" ]; then
    print_warning "Could not auto-detect IP for $IFACE"
    if [ "$AUTO_MODE" = true ]; then
        HOME_NET="any"
        print_warning "Falling back to HOME_NET=any in automation mode"
    else
        read -p "$(echo -e ${YELLOW}Enter your HOME_NET \(e.g. 192.168.1.0/24\): ${NC})" HOME_NET
    fi
else
    # Convert host IP to network address
    NETWORK=$(python3 -c "import ipaddress; print(ipaddress.IPv4Interface('$DETECTED_IP').network)" 2>/dev/null)
    print_info "Detected IP: $DETECTED_IP"
    print_info "Network:     $NETWORK"
    if [ "$AUTO_MODE" = true ]; then
        HOME_NET="$NETWORK"
        print_info "Auto-selected HOME_NET: $HOME_NET"
    else
        read -p "$(echo -e ${YELLOW}Use $NETWORK as HOME_NET? [Y/n]: ${NC})" CONFIRM
        if [[ "$CONFIRM" =~ ^[Nn]$ ]]; then
            read -p "$(echo -e ${YELLOW}Enter your HOME_NET: ${NC})" HOME_NET
        else
            HOME_NET="$NETWORK"
        fi
    fi
fi
print_success "HOME_NET set to: $HOME_NET"

# ─────────────────────────────────────────
# STEP 3: Check Snort installation
# ─────────────────────────────────────────
print_step "Checking Snort installation..."
if ! command -v snort &>/dev/null; then
    print_warning "Snort not found. Installing..."
    if ! apt update -qq; then
        print_error "apt update failed. Check network/repositories and retry."
        exit 1
    fi
    if ! apt install -y snort; then
        print_error "Snort package installation failed."
        exit 1
    fi
    if ! command -v snort &>/dev/null; then
        print_error "Snort installation failed. Install manually: sudo apt install snort"
        exit 1
    fi
fi
SNORT_VER=$(snort --version 2>&1 | grep -oP '\d+\.\d+\.\d+\.\d+' | head -1)
print_success "Snort version: $SNORT_VER"

# ─────────────────────────────────────────
# STEP 4: Find important paths
# ─────────────────────────────────────────
print_step "Finding Snort paths..."

# snort_defaults.lua
DEFAULTS_LUA=$(discover_snort_file "snort_defaults.lua" "$SNORT_DIR" "/usr/share/snort*" "/usr/local/share/snort*")
if [ -z "$DEFAULTS_LUA" ]; then
    print_warning "snort_defaults.lua not found — will use $SNORT_DIR/snort_defaults.lua"
    DEFAULTS_LUA="$SNORT_DIR/snort_defaults.lua"
else
    print_success "snort_defaults.lua: $DEFAULTS_LUA"
fi
DEFAULTS_DIR=$(dirname "$DEFAULTS_LUA")

# file_magic.rules
FILE_MAGIC=$(discover_snort_file "file_magic.rules" "$SNORT_DIR" "/usr/share/snort*")
if [ -z "$FILE_MAGIC" ]; then
    print_warning "file_magic.rules not found — file_id will be disabled"
    FILE_ID_LINE="-- file_id = { rules_file = 'file_magic.rules' }"
else
    print_success "file_magic.rules: $FILE_MAGIC"
    FILE_ID_LINE="file_id = { rules_file = 'file_magic.rules' }"
fi

# ─────────────────────────────────────────
# STEP 5: Create directories
# ─────────────────────────────────────────
print_step "Creating required directories..."
mkdir -p "$RULES_DIR"
mkdir -p "$SNORT_LOG_DIR"
mkdir -p "$SNORT_DIR/logs"
chmod 755 "$SNORT_LOG_DIR"
print_success "Directories created"

# ─────────────────────────────────────────
# STEP 6: Write local.rules
# ─────────────────────────────────────────
print_step "Writing local.rules..."
backup_file "$LOCAL_RULES"
cat > "$LOCAL_RULES" << RULES
#-------------------------------------------------
# LOCAL RULES - Snort 3 IDS
# Network: $HOME_NET
#-------------------------------------------------

# ICMP Detection
alert icmp $HOME_NET any -> any any (msg:"ICMP Packet Detected"; sid:1000001; rev:1)

# Port Scan Detection
alert tcp any any -> $HOME_NET any (msg:"Possible Port Scan Detected"; flags:S; detection_filter:track by_src, count 5, seconds 3; sid:1000002; rev:1)

# SSH Brute Force
alert tcp any any -> $HOME_NET 22 (msg:"SSH Brute Force Attempt"; flags:S; detection_filter:track by_src, count 5, seconds 60; sid:1000003; rev:1)

# HTTP Request
alert tcp any any -> $HOME_NET 80 (msg:"HTTP Request Detected"; flags:S; sid:1000004; rev:1)

# DNS Query
alert udp any any -> any 53 (msg:"DNS Query Detected"; sid:1000005; rev:1)

# FTP Connection
alert tcp any any -> $HOME_NET 21 (msg:"FTP Connection Attempt"; flags:S; sid:1000006; rev:1)

# Telnet Detection
alert tcp any any -> $HOME_NET 23 (msg:"Telnet Connection Attempt - Insecure Protocol"; flags:S; sid:1000007; rev:1)

# Nmap Scan Detection
alert tcp any any -> $HOME_NET any (msg:"Nmap Scan Detected"; flags:SF; sid:1000008; rev:1)

# HTTPS Traffic
alert tcp any any -> $HOME_NET 443 (msg:"HTTPS Traffic Detected"; flags:S; sid:1000009; rev:1)

# RDP Attempt
alert tcp any any -> $HOME_NET 3389 (msg:"RDP Connection Attempt"; flags:S; sid:1000010; rev:1)
RULES
print_success "local.rules written with 10 detection rules"

# ─────────────────────────────────────────
# STEP 7: Write snort.lua
# ─────────────────────────────────────────
print_step "Writing snort.lua..."
backup_file "$SNORT_LUA"
cat > "$SNORT_LUA" << LUA
---------------------------------------------------------------------------
-- Snort++ configuration
-- Auto-generated by setup_snort.sh
-- Interface : $IFACE
-- Network   : $HOME_NET
---------------------------------------------------------------------------

---------------------------------------------------------------------------
-- 1. configure defaults
---------------------------------------------------------------------------

-- Network address we are protecting
HOME_NET = "$HOME_NET"

-- External network (leave as any in most situations)
EXTERNAL_NET = 'any'

include 'snort_defaults.lua'

---------------------------------------------------------------------------
-- 2. configure inspection
---------------------------------------------------------------------------

stream = { }
stream_ip = { }
stream_icmp = { }
stream_tcp = { }
stream_udp = { }
stream_user = { }
stream_file = { }

arp_spoof = { }
back_orifice = { }
dns = { }
imap = { }
netflow = { }
normalizer = { }
pop = { }
rpc_decode = { }
sip = { }
socks = { }
ssh = { }
ssl = { }
telnet = { }

cip = { }
dnp3 = { }
iec104 = { }
mms = { }
modbus = { }
opcua = { }
s7commplus = { }

dce_smb = { }
dce_tcp = { }
dce_udp = { }
dce_http_proxy = { }
dce_http_server = { }

gtp_inspect = default_gtp
port_scan = default_med_port_scan
smtp = default_smtp

ftp_server = default_ftp_server
ftp_client = { }
ftp_data = { }

http_inspect = { }
http2_inspect = { }

$FILE_ID_LINE
file_policy = { }

js_norm = default_js_norm

appid =
{
    --app_detector_dir = 'directory to load appid detectors from'
}

---------------------------------------------------------------------------
-- 3. configure bindings
---------------------------------------------------------------------------

wizard = default_wizard

binder =
{
    { when = { proto = 'udp', ports = '53',        role = 'server' }, use = { type = 'dns' } },
    { when = { proto = 'tcp', ports = '53',        role = 'server' }, use = { type = 'dns' } },
    { when = { proto = 'tcp', ports = '111',       role = 'server' }, use = { type = 'rpc_decode' } },
    { when = { proto = 'tcp', ports = '502',       role = 'server' }, use = { type = 'modbus' } },
    { when = { proto = 'tcp', ports = '2123 2152 3386', role = 'server' }, use = { type = 'gtp_inspect' } },
    { when = { proto = 'tcp', ports = '2404',      role = 'server' }, use = { type = 'iec104' } },
    { when = { proto = 'udp', ports = '2222',      role = 'server' }, use = { type = 'cip' } },
    { when = { proto = 'tcp', ports = '44818',     role = 'server' }, use = { type = 'cip' } },
    { when = { proto = 'tcp', service = 'dcerpc'  }, use = { type = 'dce_tcp' } },
    { when = { proto = 'udp', service = 'dcerpc'  }, use = { type = 'dce_udp' } },
    { when = { proto = 'udp', service = 'netflow' }, use = { type = 'netflow' } },
    { when = { service = 'netbios-ssn'     }, use = { type = 'dce_smb' } },
    { when = { service = 'dce_http_server' }, use = { type = 'dce_http_server' } },
    { when = { service = 'dce_http_proxy'  }, use = { type = 'dce_http_proxy' } },
    { when = { service = 'cip'      }, use = { type = 'cip' } },
    { when = { service = 'dnp3'     }, use = { type = 'dnp3' } },
    { when = { service = 'dns'      }, use = { type = 'dns' } },
    { when = { service = 'ftp'      }, use = { type = 'ftp_server' } },
    { when = { service = 'ftp-data' }, use = { type = 'ftp_data' } },
    { when = { service = 'gtp'      }, use = { type = 'gtp_inspect' } },
    { when = { service = 'imap'     }, use = { type = 'imap' } },
    { when = { service = 'http'     }, use = { type = 'http_inspect' } },
    { when = { service = 'http2'    }, use = { type = 'http2_inspect' } },
    { when = { service = 'iec104'   }, use = { type = 'iec104' } },
    { when = { service = 'mms'      }, use = { type = 'mms' } },
    { when = { service = 'modbus'   }, use = { type = 'modbus' } },
    { when = { service = 'opcua'    }, use = { type = 'opcua' } },
    { when = { service = 'pop3'     }, use = { type = 'pop' } },
    { when = { service = 'ssh'      }, use = { type = 'ssh' } },
    { when = { service = 'sip'      }, use = { type = 'sip' } },
    { when = { service = 'smtp'     }, use = { type = 'smtp' } },
    { when = { service = 'socks'    }, use = { type = 'socks' } },
    { when = { service = 'ssl'      }, use = { type = 'ssl' } },
    { when = { service = 'sunrpc'   }, use = { type = 'rpc_decode' } },
    { when = { service = 's7commplus' }, use = { type = 's7commplus' } },
    { when = { service = 'telnet'   }, use = { type = 'telnet' } },
    { use = { type = 'wizard' } }
}

---------------------------------------------------------------------------
-- 4. configure performance
---------------------------------------------------------------------------

--latency = { }
--profiler = { }
--perf_monitor = { }

---------------------------------------------------------------------------
-- 5. configure detection
---------------------------------------------------------------------------

references = default_references
classifications = default_classifications

ips =
{
    -- Load Snort default variables like \$HOME_NET, \$HTTP_PORTS etc.
    variables = default_variables,

    -- Load our custom rules file which contains what traffic to detect
    rules = [[ include $LOCAL_RULES ]]
}

---------------------------------------------------------------------------
-- 6. configure filters
---------------------------------------------------------------------------

--[[ suppress = { { gid = 1, sid = 1 } } --]]
--[[ event_filter = { { gid = 1, sid = 1, type = 'limit', track = 'by_src', count = 2, seconds = 10 } } --]]

---------------------------------------------------------------------------
-- 7. configure outputs
---------------------------------------------------------------------------

alert_fast =
{
    file = true,    -- Save alerts to a file at the path specified by -l flag in the run command.
    packet = false  -- Do not save raw packet data in the log file.
}

---------------------------------------------------------------------------
-- 8. configure tweaks
---------------------------------------------------------------------------

if ( tweaks ~= nil ) then
    include(tweaks .. '.lua')
end
LUA
print_success "snort.lua written"

# ─────────────────────────────────────────
# STEP 8: Enable promiscuous mode
# ─────────────────────────────────────────
print_step "Enabling promiscuous mode on $IFACE..."
ip link set "$IFACE" promisc on 2>/dev/null && print_success "Promiscuous mode enabled on $IFACE" || print_warning "Could not enable promiscuous mode"

# ─────────────────────────────────────────
# STEP 9: Validate config
# ─────────────────────────────────────────
print_step "Validating Snort configuration..."
cd "$DEFAULTS_DIR" || cd "$SNORT_DIR"
if VALIDATE=$(run_snort_validation); then
    VALIDATE_RC=0
else
    VALIDATE_RC=$?
fi
if [ "$VALIDATE_RC" -ne 0 ]; then
    if echo "$VALIDATE" | grep -Eiq "ERROR|FATAL"; then
        print_error "Config validation failed:"
        echo "$VALIDATE" | grep -Ei "ERROR|FATAL"
        exit 1
    else
        print_warning "Snort returned non-zero exit ($VALIDATE_RC) without fatal parser errors."
        print_warning "Continuing, but please review output in $LOG_FILE"
    fi
else
    print_success "Config validation passed!"
fi

# ─────────────────────────────────────────
# STEP 9.1: Optional guided/expert custom rules
# ─────────────────────────────────────────
if [ "$AUTO_MODE" = true ]; then
    if [ "$RULE_MODE" = "expert" ] && [ -n "$RULES_FILE" ]; then
        validate_rules_file_expert "$RULES_FILE" "$LOCAL_RULES"
    else
        print_info "Automation mode: no interactive custom rules requested."
    fi
else
    interactive_rule_wizard
fi

print_step "Re-validating configuration after custom rules..."
if VALIDATE_CUSTOM=$(run_snort_validation); then
    VALIDATE_CUSTOM_RC=0
else
    VALIDATE_CUSTOM_RC=$?
fi
if [ "$VALIDATE_CUSTOM_RC" -ne 0 ]; then
    if echo "$VALIDATE_CUSTOM" | grep -Eiq "ERROR|FATAL"; then
        print_error "Validation failed after adding custom rules:"
        echo "$VALIDATE_CUSTOM" | grep -Ei "ERROR|FATAL"
        exit 1
    else
        print_warning "Post-rule validation returned non-zero exit ($VALIDATE_CUSTOM_RC) without fatal parser errors."
        print_warning "Continuing, but please review output in $LOG_FILE"
    fi
else
    print_success "Custom rules validated successfully!"
fi

# ─────────────────────────────────────────
# STEP 10: Create run script
# ─────────────────────────────────────────
print_step "Creating run script..."
backup_file "$RUN_SCRIPT"
cat > "$RUN_SCRIPT" << RUNSCRIPT
#!/bin/bash
# Snort 3 IDS Run Script - Auto-generated
echo "[*] Starting Snort IDS on $IFACE..."
echo "[*] Logs will be saved to $SNORT_LOG_DIR/"
echo "[*] Press Ctrl+C to stop"
echo ""
cd "$SNORT_DIR"
sudo snort -A fast -l "$SNORT_LOG_DIR" -c "$SNORT_LUA" -i "$IFACE"
RUNSCRIPT
chmod +x "$RUN_SCRIPT"
print_success "Run script created: $RUN_SCRIPT"

# ─────────────────────────────────────────
# STEP 11: Create and start systemd service
# ─────────────────────────────────────────
print_step "Configuring systemd service for Snort..."
backup_file "$SYSTEMD_SERVICE"
cat > "$SYSTEMD_SERVICE" << SERVICE
[Unit]
Description=Snort 3 Local IDS Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/snort -A fast -l $SNORT_LOG_DIR -c $SNORT_LUA -i $IFACE
Restart=on-failure
RestartSec=5
User=root
Group=root
WorkingDirectory=$SNORT_DIR
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
SERVICE

print_info "Reloading systemd daemon..."
systemctl daemon-reload

print_info "Enabling snort3-local service..."
systemctl enable snort3-local.service

print_info "Starting snort3-local service..."
systemctl restart snort3-local.service

if systemctl is-active --quiet snort3-local.service; then
    print_success "snort3-local.service is active and running"
else
    print_warning "snort3-local.service did not start successfully"
    print_info "Inspect logs with: journalctl -u snort3-local.service -n 100 --no-pager"
fi

# ─────────────────────────────────────────
# DONE
# ─────────────────────────────────────────
echo ""
echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}${BOLD}║        SNORT 3 SETUP COMPLETE! ✔            ║${NC}"
echo -e "${GREEN}${BOLD}╚══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${CYAN}Files created:${NC}"
echo -e "  ${YELLOW}$SNORT_LUA${NC}          - Main config"
echo -e "  ${YELLOW}$LOCAL_RULES${NC}  - Detection rules"
echo -e "  ${YELLOW}$SNORT_LOG_DIR/${NC}               - Log directory"
echo -e "  ${YELLOW}$RUN_SCRIPT${NC}      - Quick run script"
echo -e "  ${YELLOW}$SYSTEMD_SERVICE${NC}  - systemd service"
echo ""
echo -e "${CYAN}To start Snort:${NC}"
echo -e "  ${GREEN}sudo snort-run${NC}"
echo -e "  ${GREEN}# OR${NC}"
echo -e "  ${GREEN}sudo snort -A fast -l $SNORT_LOG_DIR -c $SNORT_LUA -i $IFACE${NC}"
echo -e "  ${GREEN}# OR (systemd)${NC}"
echo -e "  ${GREEN}sudo systemctl start snort3-local.service${NC}"
echo ""
echo -e "${CYAN}To watch alerts in real-time:${NC}"
echo -e "  ${GREEN}sudo tail -f $SNORT_LOG_DIR/alert_fast.txt${NC}"
echo -e "  ${GREEN}sudo journalctl -u snort3-local.service -f${NC}"
echo ""
echo -e "${CYAN}To test IDS:${NC}"
echo -e "  ${GREEN}ping $HOME_NET${NC}"
echo -e "  ${GREEN}nmap -sS $HOME_NET${NC}"
echo ""
