#!/usr/bin/env bash
###############################################################################
# Project : VULNER - Automated Network Vulnerability Scanner
# Program : ZX301 - Penetration Testing
# Course  : Cyberium Academy
#
# Description:
#   An automated network security assessment tool. Takes a target (single IP
#   or CIDR), an output directory and a scan mode (Basic / Full).
#     - Basic : TCP + UDP scan with service/version detection, then weak-password
#               checks against any discovered SSH / FTP / TELNET / RDP.
#     - Full  : Everything in Basic + Nmap NSE (vuln scripts) and Searchsploit
#               lookups against detected service versions.
#   After scanning, an interactive menu lets the user browse the raw output
#   files, grep for keywords, and export the whole run as a single zip.
#
#   Every scan/brute-force step runs under a time budget, so one slow or hung
#   service (telnet is the classic offender) can never freeze the whole run.
#
# Usage:
#   sudo ./vulner.sh                         # interactive
#   sudo ./vulner.sh -t 192.168.1.0/24 -o run1 -m full   # flag-driven
#   ./vulner.sh --help                       # full option list
#
# External tools: nmap, hydra (or medusa), searchsploit, sshpass/ssh, zip.
###############################################################################

# --- Shell safety flags ------------------------------------------------------
# -u : treat unset vars as errors (catches typos early)
# -o pipefail : if any command in a pipe fails, the whole pipe fails
# We intentionally do NOT use -e because nmap/hydra returning non-zero on
# "nothing found" is normal and would otherwise abort the whole script.
set -u -o pipefail

# --- Colours (terminal only) -------------------------------------------------
# Colour is only emitted when stdout is a real terminal, so anything we write
# to the OUTPUT FILES stays plain text. When piped/redirected these are empty
# strings, which makes every colour reference a harmless no-op.
if [[ -t 1 ]]; then
    C_RESET="\033[0m"
    C_INFO="\033[1;34m"    # blue  - progress / stage banners
    C_OK="\033[1;32m"      # green - success / found
    C_WARN="\033[1;33m"    # yellow- warnings
    C_ERR="\033[1;31m"     # red   - errors
    C_HDR="\033[1;36m"     # cyan  - headers / titles
    C_DIM="\033[2m"        # dim   - secondary text
else
    C_RESET=""; C_INFO=""; C_OK=""; C_WARN=""; C_ERR=""; C_HDR=""; C_DIM=""
fi

# Width of the thin rule under each stage header (kept deliberately plain).
HR_W=56

# --- Run configuration (overridable by flags / environment) ------------------
TARGET=""            # 192.168.1.10 or 192.168.1.0/24
OUTDIR=""            # output directory name
MODE=""              # "Basic" or "Full" (resolved from MODE_RAW)
MODE_RAW=""          # as supplied on the command line, before validation
USER_PASSLIST=""     # optional user-supplied password list
PASSLIST=""          # the password list actually used
USER_USERLIST=""     # optional user-supplied user list
USERLIST=""          # the user list actually used

# Stage toggles (1 = run, 0 = skip). Set by the flags below.
DO_UDP=1
DO_CREDS=1
DO_NSE=1
DO_SS=1
DO_MENU=1
SKIP_TELNET=0
ASSUME_YES=0         # -y : don't prompt for optional inputs, skip end menu
SERVICES="ssh,ftp,telnet,rdp"   # which services weak_creds will try

# Per-operation time budgets (seconds). Any single scan or credential check
# that exceeds its budget is terminated (SIGTERM, then SIGKILL) so a hung
# target cannot stall the run. Override from the environment, e.g.
#   TELNET_TIMEOUT=30 HYDRA_TIMEOUT=120 ./vulner.sh ...
TCP_TIMEOUT="${TCP_TIMEOUT:-600}"            # nmap TCP + version detection
UDP_TIMEOUT="${UDP_TIMEOUT:-180}"            # nmap UDP top-20
NSE_TIMEOUT="${NSE_TIMEOUT:-900}"            # nmap NSE vuln scripts
HYDRA_TIMEOUT="${HYDRA_TIMEOUT:-180}"        # one hydra/medusa run
TELNET_TIMEOUT="${TELNET_TIMEOUT:-60}"       # telnet is flaky: shorter hard cap
SSHLEGACY_TIMEOUT="${SSHLEGACY_TIMEOUT:-300}" # whole sshpass legacy sweep

# Output files (filled in once OUTDIR is known).
TCP_FILE=""; UDP_FILE=""; NSE_FILE=""
CREDS_FILE=""; VULN_FILE=""; SUMMARY_FILE=""

# Tracks whether a spinner is currently on screen (so the cleanup trap can
# wipe it and restore the cursor on Ctrl-C).
SPIN_ACTIVE=0

# --- Output helpers ----------------------------------------------------------

# say <level> <message>
#   Consistent, colourised progress output. Everything goes to stderr so that
#   stdout stays clean if the script is ever piped/redirected.
say() {
    local level="$1"; shift
    case "$level" in
        info)  printf "${C_INFO}[*]${C_RESET} %s\n"  "$*" >&2 ;;
        ok)    printf "${C_OK}[+]${C_RESET} %s\n"    "$*" >&2 ;;
        found) printf "${C_OK}[>] %s${C_RESET}\n"    "$*" >&2 ;;  # a positive hit
        warn)  printf "${C_WARN}[!]${C_RESET} %s\n"  "$*" >&2 ;;
        err)   printf "${C_ERR}[X]${C_RESET} %s\n"   "$*" >&2 ;;
        *)     printf "%s\n" "$*" >&2 ;;
    esac
}

# _rep <char> <count>  -> prints <char> repeated <count> times (for rules)
_rep() {
    local ch="$1" n="$2" out=""
    while (( n-- > 0 )); do out+="$ch"; done
    printf '%s' "$out"
}

# stage_hdr <title>
#   A plain, low-noise stage banner: a labelled line plus one thin rule.
#   (Replaces the old Unicode box art.)
stage_hdr() {
    printf '\n' >&2
    printf "${C_HDR}== %s${C_RESET}\n" "$1" >&2
    printf "${C_DIM}%s${C_RESET}\n" "$(_rep '-' "$HR_W")" >&2
}

# prompt <text> -> consistent prompt string for `read -p`
prompt() { printf "${C_HDR}>${C_RESET} %s" "$1"; }

# print_logo
#   Compact startup banner (kept small on purpose - no big figlet art).
print_logo() {
    printf "${C_HDR}%s${C_RESET}\n" "$(_rep '=' "$HR_W")" >&2
    printf "${C_HDR}  VULNER${C_RESET}  Automated Network Vulnerability Scanner\n" >&2
    printf "${C_DIM}  ZX301 - Penetration Testing Project${C_RESET}\n" >&2
    printf "${C_HDR}%s${C_RESET}\n" "$(_rep '=' "$HR_W")" >&2
}

# colorize
#   Filter that highlights RESULT text for on-screen reading only. It is driven
#   by whether colour is enabled at all (C_RESET non-empty), NOT by its own
#   stdout, so it still colours output piped into `less -R`. We never write its
#   output to the result files - those are always saved plain.
colorize() {
    if [[ -z "$C_RESET" ]]; then cat; return; fi
    local g=$'\e[1;32m' c=$'\e[1;36m' r=$'\e[1;31m' y=$'\e[1;33m' z=$'\e[0m'
    sed -E \
        -e "s/.*(login:|password:|ACCOUNT FOUND|valid password).*/${g}&${z}/I" \
        -e "s/^([0-9]+\/(tcp|udp)[[:space:]]+open.*)/${c}\1${z}/" \
        -e "s/.*(VULNERABLE|CVE-[0-9]{4}-[0-9]+).*/${r}&${z}/" \
        -e "s/^(-- .* --)$/${y}\1${z}/"
}

# spin <pid> <label>
#   Loading animation while a background job runs. Falls back to a plain wait
#   when stderr is not a terminal (or colour is disabled), so logs stay clean.
#   Returns the background job's exit status (124 = killed by its time budget).
spin() {
    local pid="$1" label="$2" start=$SECONDS
    if [[ ! -t 2 || -z "$C_RESET" ]]; then
        wait "$pid"; return $?
    fi
    local frames='|/-\' n=4 i=0
    SPIN_ACTIVE=1
    printf '\e[?25l' >&2                     # hide cursor
    while kill -0 "$pid" 2>/dev/null; do
        printf "\r  ${C_INFO}%s${C_RESET} %s ${C_DIM}(%ds)${C_RESET}\e[K" \
               "${frames:i++%n:1}" "$label" "$(( SECONDS - start ))" >&2
        sleep 0.12
    done
    printf '\r\e[K\e[?25h' >&2                # clear line, restore cursor
    SPIN_ACTIVE=0
    wait "$pid"
}

# --- Signal handling ---------------------------------------------------------

# _kill_tree <signal> <pid>
#   Recursively signal all descendants of <pid>, deepest first, WITHOUT
#   signalling ourselves. This is what stops a hydra/nmap from being orphaned
#   when the user hits Ctrl-C mid-scan.
_kill_tree() {
    local sig="$1" parent="$2" child
    for child in $(pgrep -P "$parent" 2>/dev/null); do
        _kill_tree "$sig" "$child"
        kill "-$sig" "$child" 2>/dev/null
    done
}

cleanup() {
    trap - INT TERM
    (( SPIN_ACTIVE )) && printf '\r\e[K\e[?25h' >&2
    printf '\n' >&2
    say warn "Interrupted - stopping any running scan/brute-force..."
    _kill_tree TERM $$
    sleep 1
    _kill_tree KILL $$
    exit 130
}
trap cleanup INT TERM

# --- Small utilities ---------------------------------------------------------

have_tool() { command -v "$1" >/dev/null 2>&1; }
is_root()   { [[ "$(id -u)" -eq 0 ]]; }

# run_timed <seconds> <command...>
#   Runs an EXTERNAL command under a time budget. SIGTERM at <seconds>, then
#   SIGKILL 10s later if it refuses to die (hydra's telnet module sometimes
#   does). Exit 124 means "budget exceeded". If `timeout` is unavailable we
#   just run the command unbounded rather than failing.
run_timed() {
    local secs="$1"; shift
    if have_tool timeout; then
        timeout -k 10s "$secs" "$@"
    else
        "$@"
    fi
}

# want_service <name> -> 0 if this service should be brute-forced
want_service() {
    local s="$1"
    [[ "$SKIP_TELNET" == 1 && "$s" == telnet ]] && return 1
    case ",$SERVICES," in *",$s,"*) return 0 ;; *) return 1 ;; esac
}

# count_lines <regex> <file> -> number of matching lines (0 if file missing)
count_lines() {
    [[ -f "$2" ]] || { echo 0; return; }
    local n; n=$(grep -Eci -- "$1" "$2" 2>/dev/null); echo "${n:-0}"
}

# --- Help --------------------------------------------------------------------

show_help() {
    cat <<EOF
VULNER - Automated Network Vulnerability Scanner (ZX301)

USAGE
  ./vulner.sh                         Interactive run
  sudo ./vulner.sh                    Interactive, with root (UDP + full NSE)
  ./vulner.sh -t TARGET -o DIR -m MODE [options]   Flag-driven run
  ./vulner.sh -h | --help             Show this help and exit

Any required value you do not pass as a flag is still asked for interactively,
so flags and prompts can be mixed freely.

CORE OPTIONS
  -t, --target <ip|cidr>    Target, e.g. 192.168.1.10 or 192.168.1.0/24
  -o, --outdir <name>       Output directory (letters/digits/._- only)
  -m, --mode  <basic|full>  Scan depth (default asked if omitted)
  -P, --passlist <file>     Custom password list (else built-in lab list)
  -U, --userlist <file>     Custom user list (else built-in lab list)

STAGE / SERVICE FLAGS
      --no-udp              Skip the UDP scan
      --no-creds            Skip weak-credential checks entirely
      --services <list>     Comma list of services to brute-force
                            (default: ssh,ftp,telnet,rdp)
      --skip-telnet         Shortcut: drop telnet from the service list
      --no-nse              Full mode: skip the Nmap NSE vuln scan
      --no-searchsploit     Full mode: skip the searchsploit lookups
      --no-menu             Don't open the interactive results menu at the end
  -y, --yes                 Non-interactive: use built-in lists, skip the menu

TIME BUDGETS (seconds, via environment - a hung step is killed, never hangs)
  TCP_TIMEOUT=$TCP_TIMEOUT  UDP_TIMEOUT=$UDP_TIMEOUT  NSE_TIMEOUT=$NSE_TIMEOUT
  HYDRA_TIMEOUT=$HYDRA_TIMEOUT  TELNET_TIMEOUT=$TELNET_TIMEOUT  SSHLEGACY_TIMEOUT=$SSHLEGACY_TIMEOUT

OUTPUT FILES (inside your chosen output directory)
  tcp_scan.txt  udp_scan.txt  weak_credentials.txt  nse_scan.txt
  vulnerabilities.txt  summary.txt  (+ password.lst / users.lst if built-in)

DEPENDENCIES (Kali/Debian)
  sudo apt install -y nmap hydra medusa exploitdb zip sshpass openssh-client

EXAMPLES
  sudo ./vulner.sh -t 192.168.101.193 -o lab_full -m full
  ./vulner.sh -t 172.17.0.2 -o quick -m basic --skip-telnet -y
  HYDRA_TIMEOUT=90 ./vulner.sh -t 10.0.0.5 -o box -m basic --services ssh,ftp
EOF
}

# --- Argument parsing --------------------------------------------------------

parse_args() {
    while (( $# )); do
        case "$1" in
            -h|--help)         show_help; exit 0 ;;
            -t|--target)       TARGET="${2-}"; shift 2 ;;
            --target=*)        TARGET="${1#*=}"; shift ;;
            -o|--outdir)       OUTDIR="${2-}"; shift 2 ;;
            --outdir=*)        OUTDIR="${1#*=}"; shift ;;
            -m|--mode)         MODE_RAW="${2-}"; shift 2 ;;
            --mode=*)          MODE_RAW="${1#*=}"; shift ;;
            -P|--passlist)     USER_PASSLIST="${2-}"; shift 2 ;;
            --passlist=*)      USER_PASSLIST="${1#*=}"; shift ;;
            -U|--userlist)     USER_USERLIST="${2-}"; shift 2 ;;
            --userlist=*)      USER_USERLIST="${1#*=}"; shift ;;
            --services)        SERVICES="${2-}"; shift 2 ;;
            --services=*)      SERVICES="${1#*=}"; shift ;;
            --skip-telnet)     SKIP_TELNET=1; shift ;;
            --no-udp)          DO_UDP=0; shift ;;
            --no-creds)        DO_CREDS=0; shift ;;
            --no-nse)          DO_NSE=0; shift ;;
            --no-searchsploit) DO_SS=0; shift ;;
            --no-menu)         DO_MENU=0; shift ;;
            -y|--yes)          ASSUME_YES=1; DO_MENU=0; shift ;;
            --)                shift; break ;;
            -*)                say err "Unknown option: $1"; echo >&2; show_help; exit 2 ;;
            *)                 say err "Unexpected argument: $1"; exit 2 ;;
        esac
    done
}

# --- 1. INPUT & VALIDATION ---------------------------------------------------

# valid_target <string> : single IPv4 (a.b.c.d) or IPv4 CIDR (a.b.c.d/nn).
# Credit: octet range idea adapted from https://stackoverflow.com/a/13778973
valid_target() {
    local input="$1"
    local ip="${input%%/*}" prefix=""
    [[ "$input" == */* ]] && prefix="${input#*/}"

    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1

    local IFS='.' o
    local octets=( $ip )
    for o in "${octets[@]}"; do
        # 10#$o forces base-10 so an octet like 08/09 is not read as octal
        # (which would make the arithmetic test error out under `set -u`).
        (( 10#$o >= 0 && 10#$o <= 255 )) || return 1
    done

    if [[ -n "$prefix" ]]; then
        [[ "$prefix" =~ ^[0-9]+$ ]] && (( prefix >= 0 && prefix <= 32 )) || return 1
    fi
    return 0
}

# valid_dirname <string> : non-empty, safe characters only.
valid_dirname() {
    [[ -n "$1" && "$1" =~ ^[A-Za-z0-9._-]+$ ]]
}

# resolve_mode : turn whatever was passed/typed into "Basic" or "Full".
resolve_mode() {
    case "${1,,}" in
        basic) MODE="Basic"; return 0 ;;
        full)  MODE="Full";  return 0 ;;
        *)     return 1 ;;
    esac
}

# get_input : validate flags, then interactively ask ONLY for what's missing.
get_input() {
    stage_hdr "STAGE 1 - Input"

    # 1.1 Target
    if [[ -n "$TARGET" ]]; then
        valid_target "$TARGET" || { say err "Invalid --target: '$TARGET'"; exit 2; }
        say ok "Target: $TARGET"
    else
        while :; do
            read -r -p "$(prompt 'Target IP or CIDR (e.g. 192.168.1.10 or 192.168.1.0/24): ')" TARGET
            valid_target "$TARGET" && { say ok "Target accepted: $TARGET"; break; }
            say err "Invalid target. Expected a.b.c.d or a.b.c.d/NN."
        done
    fi

    # 1.2 Output directory
    if [[ -n "$OUTDIR" ]]; then
        valid_dirname "$OUTDIR" || { say err "Invalid --outdir: '$OUTDIR'"; exit 2; }
        mkdir -p "$OUTDIR"      || { say err "Could not create '$OUTDIR'."; exit 1; }
    else
        while :; do
            read -r -e -p "$(prompt 'Output directory name: ')" OUTDIR
            if valid_dirname "$OUTDIR"; then
                mkdir -p "$OUTDIR" && break
                say err "Could not create '$OUTDIR'. Try another name."
            else
                say err "Invalid name. Use letters, digits, dot, dash, underscore only."
            fi
        done
    fi
    say ok "Results will be written to: $(readlink -f "$OUTDIR")"

    # 1.3 Mode
    if [[ -n "$MODE_RAW" ]]; then
        resolve_mode "$MODE_RAW" || { say err "Invalid --mode: '$MODE_RAW' (use Basic or Full)"; exit 2; }
    else
        while :; do
            read -r -p "$(prompt 'Scan mode [Basic/Full]: ')" MODE_RAW
            resolve_mode "$MODE_RAW" && break
            say err "Please type 'Basic' or 'Full'."
        done
    fi
    say ok "Mode: $MODE"

    # 1.4 Optional custom lists (skipped under -y, which uses the built-ins).
    if [[ -z "$USER_PASSLIST" && "$ASSUME_YES" == 0 ]]; then
        read -r -e -p "$(prompt 'Path to custom password list (Enter = built-in): ')" USER_PASSLIST
    fi
    if [[ -n "$USER_PASSLIST" ]]; then
        if [[ -r "$USER_PASSLIST" ]]; then
            PASSLIST="$USER_PASSLIST"; say ok "Using custom password list: $PASSLIST"
        else
            say warn "Cannot read '$USER_PASSLIST'. Falling back to built-in list."
            PASSLIST=""
        fi
    fi

    if [[ -z "$USER_USERLIST" && "$ASSUME_YES" == 0 ]]; then
        read -r -e -p "$(prompt 'Path to custom user list (Enter = built-in): ')" USER_USERLIST
    fi
    if [[ -n "$USER_USERLIST" ]]; then
        if [[ -r "$USER_USERLIST" ]]; then
            USERLIST="$USER_USERLIST"; say ok "Using custom user list: $USERLIST"
        else
            say warn "Cannot read '$USER_USERLIST'. Falling back to built-in list."
            USERLIST=""
        fi
    fi

    # Now that OUTDIR exists, fix all the output file paths.
    TCP_FILE="$OUTDIR/tcp_scan.txt"
    UDP_FILE="$OUTDIR/udp_scan.txt"
    NSE_FILE="$OUTDIR/nse_scan.txt"
    CREDS_FILE="$OUTDIR/weak_credentials.txt"
    VULN_FILE="$OUTDIR/vulnerabilities.txt"
    SUMMARY_FILE="$OUTDIR/summary.txt"
}

# ensure_passlist / ensure_userlist : guarantee a real, readable list exists.
# Ordering matters: the creds you actually see on lab boxes (Metasploitable's
# msfadmin/service/user/postgres/tomcat) go FIRST so hydra -f and the
# sequential SSH loop hit a valid credential on the first attempts.
ensure_passlist() {
    [[ -n "$PASSLIST" && -r "$PASSLIST" ]] && return 0
    PASSLIST="$OUTDIR/password.lst"
    cat > "$PASSLIST" <<'EOF'
msfadmin
service
user
postgres
tomcat
admin
root
toor
password
123456
12345
12345678
1234
qwerty
letmein
welcome
changeme
password1
p@ssw0rd
guest
default
test
raspberry
EOF
    say info "Built-in password list created at $PASSLIST"
}

ensure_userlist() {
    [[ -n "$USERLIST" && -r "$USERLIST" ]] && return 0
    USERLIST="$OUTDIR/users.lst"
    cat > "$USERLIST" <<'EOF'
msfadmin
service
user
postgres
tomcat
root
admin
administrator
test
guest
user1
sys
pi
ubnt
oracle
EOF
    say info "Built-in user list created at $USERLIST"
}

# --- 2. SCANNING -------------------------------------------------------------

# tcp_scan : TCP connect/SYN scan + service/version detection, under a budget.
tcp_scan() {
    stage_hdr "STAGE 2a - TCP Scan"
    if ! have_tool nmap; then
        say err "nmap is not installed - skipping TCP scan. (apt install nmap)"
        return 1
    fi

    local scan_type="-sT"
    is_root && scan_type="-sS"   # SYN scan is faster/stealthier but needs root

    say info "nmap $scan_type -sV -T4 -Pn $TARGET  (budget ${TCP_TIMEOUT}s)"
    { run_timed "$TCP_TIMEOUT" nmap $scan_type -sV -T4 -Pn "$TARGET" \
        -oN "$TCP_FILE" >/dev/null 2>&1; } &
    spin $! "scanning TCP ports on $TARGET"
    local rc=$?
    (( rc == 124 )) && say warn "TCP scan hit its ${TCP_TIMEOUT}s budget - keeping partial output."

    # Finish summary: how many ports, and which.
    if [[ -f "$TCP_FILE" ]]; then
        local n ports
        n=$(grep -Ec '^[0-9]+/tcp[[:space:]]+open' "$TCP_FILE"); n=${n:-0}
        ports=$(awk '$2=="open" && $1 ~ /\/tcp$/ {split($1,p,"/"); printf "%s%s",s,p[1]; s=","}' "$TCP_FILE")
        say ok "TCP scan done - ${n} open port(s): ${ports:-none}"
    else
        say warn "No TCP output produced."
    fi
}

# udp_scan : top-20 UDP, root only, capped hard (UDP is inherently slow).
udp_scan() {
    stage_hdr "STAGE 2b - UDP Scan"
    if ! have_tool nmap; then
        say err "nmap is not installed - skipping UDP scan."
        return 1
    fi
    if ! is_root; then
        say warn "UDP scan needs root - skipping. Re-run with sudo for UDP results."
        echo "UDP scan skipped: root privileges required." > "$UDP_FILE"
        return 0
    fi

    say info "nmap -sU --top-ports 20 -T4 -Pn (max-retries 1, host-timeout 90s)  (budget ${UDP_TIMEOUT}s)"
    { run_timed "$UDP_TIMEOUT" nmap -sU --top-ports 20 -T4 -Pn \
        --max-retries 1 --host-timeout 90s --min-rate 100 \
        "$TARGET" -oN "$UDP_FILE" >/dev/null 2>&1; } &
    spin $! "scanning top-20 UDP ports on $TARGET"
    local rc=$?
    (( rc == 124 )) && say warn "UDP scan hit its ${UDP_TIMEOUT}s budget - keeping partial output."

    if [[ -f "$UDP_FILE" ]]; then
        local n
        n=$(grep -Ec '^[0-9]+/udp[[:space:]]+open' "$UDP_FILE"); n=${n:-0}
        say ok "UDP scan done - ${n} open/open|filtered port(s). See $UDP_FILE"
    fi
}

# --- 3. WEAK CREDENTIALS -----------------------------------------------------

# extract_service_hosts <service_regex> : emit "host:port" for each matching
# open TCP service found in the TCP scan output. We only brute-force what the
# scan actually found, per the spec.
extract_service_hosts() {
    local svc_regex="$1"
    [[ -f "$TCP_FILE" ]] || return 0
    awk -v svc="$svc_regex" '
        /^Nmap scan report for / { host=$NF; gsub(/[()]/,"",host); next }
        $2 == "open" && $1 ~ /\/tcp$/ && $3 ~ svc { split($1,p,"/"); print host ":" p[1] }
    ' "$TCP_FILE"
}

# run_hydra <service> <host> <port>
#   One time-bounded hydra run. Telnet is forced single-threaded with a
#   shorter budget because Metasploitable's telnetd desyncs hydra's parser
#   (and can hang) when hit concurrently. Found creds are echoed to the
#   terminal in green as well as appended (plain) to the results file.
run_hydra() {
    local service="$1" host="$2" port="$3"
    local threads=4 budget="$HYDRA_TIMEOUT"
    local -a extra=()
    if [[ "$service" == "telnet" ]]; then
        threads=1; budget="$TELNET_TIMEOUT"; extra=(-w 10)
    fi

    say info "hydra -> $service://$host:$port (threads=$threads, budget ${budget}s)"
    local tmp; tmp="$(mktemp)"
    # -f stop at first valid cred per host, -I ignore any restore file,
    # </dev/null so hydra never consumes the loop's stdin or blocks on input.
    { run_timed "$budget" hydra -L "$USERLIST" -P "$PASSLIST" \
        -t "$threads" -f -I "${extra[@]}" -s "$port" "$host" "$service" \
        </dev/null 2>&1; } > "$tmp" &
    spin $! "hydra $service $host:$port"
    local rc=$?

    {
        echo "----- $service $host:$port -----"
        grep -E "login:|[0-9]+ valid password|valid password found|\[ERROR\]|no match for" "$tmp" || true
        (( rc == 124 )) && echo "[timed out after ${budget}s - moved on]"
        echo
    } >> "$CREDS_FILE"

    # Surface actual hits live, coloured, on the terminal.
    local hits
    hits=$(grep -E "\]\s*host:|login: .* password:" "$tmp" || true)
    if [[ -n "$hits" ]]; then
        while IFS= read -r l; do say found "$l"; done <<< "$hits"
    elif (( rc == 124 )); then
        say warn "$service $host:$port timed out - moved on."
    fi
    rm -f "$tmp"
}

# run_medusa <service> <host> <port> : fallback engine when hydra is absent.
run_medusa() {
    local service="$1" host="$2" port="$3"
    local budget="$HYDRA_TIMEOUT"
    [[ "$service" == "telnet" ]] && budget="$TELNET_TIMEOUT"

    say info "medusa -> $service://$host:$port (budget ${budget}s)"
    local tmp; tmp="$(mktemp)"
    { run_timed "$budget" medusa -h "$host" -n "$port" \
        -U "$USERLIST" -P "$PASSLIST" -M "$service" -f </dev/null 2>&1; } > "$tmp" &
    spin $! "medusa $service $host:$port"
    local rc=$?
    {
        echo "----- $service $host:$port -----"
        grep -E "ACCOUNT (FOUND|CHECK)" "$tmp" || true
        (( rc == 124 )) && echo "[timed out after ${budget}s - moved on]"
        echo
    } >> "$CREDS_FILE"
    local hits; hits=$(grep -E "ACCOUNT FOUND" "$tmp" || true)
    [[ -n "$hits" ]] && while IFS= read -r l; do say found "$l"; done <<< "$hits"
    rm -f "$tmp"
}

# run_ssh_legacy <host> <port>
#   Fallback for OLD SSH servers (Metasploitable 2's OpenSSH 4.7p1) whose
#   MAC/KEX/cipher algorithms modern hydra/libssh refuse to negotiate. We shell
#   out to the system ssh with every legacy algorithm re-enabled and use
#   sshpass to feed passwords. Sequential and slow, so it is bounded by an
#   overall deadline (SSHLEGACY_TIMEOUT) as well as a short per-attempt
#   connect timeout.
run_ssh_legacy() {
    local host="$1" port="$2"
    if ! have_tool sshpass; then
        say err "sshpass missing - can't run legacy SSH fallback. (apt install sshpass)"
        return 1
    fi
    if ! have_tool ssh; then
        say err "ssh client missing - can't run legacy SSH fallback."
        return 1
    fi

    local -a sshopts=(
        -o "StrictHostKeyChecking=no"
        -o "UserKnownHostsFile=/dev/null"
        -o "PreferredAuthentications=password"
        -o "PubkeyAuthentication=no"
        -o "NumberOfPasswordPrompts=1"
        -o "ConnectTimeout=3"
        -o "ServerAliveInterval=3"
        -o "ServerAliveCountMax=1"
        -o "KexAlgorithms=+diffie-hellman-group1-sha1,diffie-hellman-group14-sha1"
        # ssh-dss is gone from modern OpenSSH; adding it would make ssh reject
        # the whole options list. ssh-rsa (SHA1 RSA) is what Metasploitable has.
        -o "HostKeyAlgorithms=+ssh-rsa"
        -o "PubkeyAcceptedAlgorithms=+ssh-rsa"
        -o "MACs=+hmac-md5,hmac-sha1,hmac-sha1-96,hmac-md5-96"
        -o "Ciphers=+aes128-cbc,3des-cbc,aes192-cbc,aes256-cbc"
    )

    local dbg="$OUTDIR/ssh_legacy_debug.log"
    : > "$dbg"
    say info "legacy-ssh -> ssh://$host:$port (sshpass + system ssh, budget ${SSHLEGACY_TIMEOUT}s)"

    local deadline=$(( SECONDS + SSHLEGACY_TIMEOUT ))
    local -a hits=()
    local user pass rc err
    while IFS= read -r user; do
        [[ -z "$user" ]] && continue
        if (( SECONDS >= deadline )); then
            say warn "legacy-ssh hit its ${SSHLEGACY_TIMEOUT}s budget - stopping."
            break
        fi
        say info "  trying user '$user'..."
        while IFS= read -r pass; do
            [[ -z "$pass" ]] && continue
            if (( SECONDS >= deadline )); then
                say warn "legacy-ssh hit its ${SSHLEGACY_TIMEOUT}s budget - stopping."
                break 2
            fi
            rc=0
            # </dev/null is important: without it ssh would read from the
            # enclosing loop's stdin (the password file) and corrupt the loop.
            err="$(sshpass -p "$pass" ssh "${sshopts[@]}" -p "$port" \
                   "${user}@${host}" "exit" </dev/null 2>&1)" || rc=$?
            printf '[%s:%s] rc=%d  %s\n' "$user" "$pass" "$rc" \
                   "$(printf '%s' "$err" | head -n1)" >> "$dbg"
            if (( rc == 0 )); then
                hits+=("[$port][ssh] host: $host   login: $user   password: $pass")
                say found "[$port][ssh] host: $host   login: $user   password: $pass"
                continue 2   # one password per user is enough; next user
            fi
        done < "$PASSLIST"
    done < "$USERLIST"

    {
        echo "----- ssh (legacy) $host:$port -----"
        if (( ${#hits[@]} > 0 )); then
            printf '%s\n' "${hits[@]}"
        else
            echo "No valid credential found. See $dbg for per-attempt details."
            echo "Last few attempts:"; tail -n 5 "$dbg" | sed 's/^/  /'
        fi
        echo
    } >> "$CREDS_FILE"
}

# weak_creds : brute-force the requested services on the hosts/ports the TCP
# scan actually found them on.
weak_creds() {
    stage_hdr "STAGE 3 - Weak Credential Check"
    ensure_passlist
    ensure_userlist

    local engine=""
    if   have_tool hydra;  then engine="hydra"
    elif have_tool medusa; then engine="medusa"; say warn "hydra not found, using medusa."
    else
        say err "Neither hydra nor medusa installed - skipping credential check."
        echo "Skipped: hydra/medusa not installed." > "$CREDS_FILE"
        return 1
    fi

    : > "$CREDS_FILE"
    say info "Services in scope: $SERVICES$( [[ $SKIP_TELNET == 1 ]] && echo ' (telnet skipped)')"

    # module | nmap service regex
    local -a jobs=( "ssh|^ssh" "ftp|^ftp" "telnet|^telnet" "rdp|^ms-wbt-server" )

    local found_any=0 job svc regex target host port
    for job in "${jobs[@]}"; do
        svc="${job%%|*}"; regex="${job#*|}"
        want_service "$svc" || continue
        while IFS= read -r target; do
            [[ -z "$target" ]] && continue
            host="${target%%:*}"; port="${target##*:}"
            found_any=1
            if [[ "$engine" == "hydra" ]]; then
                run_hydra "$svc" "$host" "$port"
                # Legacy-SSH detection: if hydra couldn't negotiate crypto with
                # an old sshd, retry that host with the sshpass fallback.
                if [[ "$svc" == "ssh" ]] && \
                   tail -n 20 "$CREDS_FILE" | grep -q "no match for method"; then
                    say warn "SSH on $host looks legacy (kex/mac mismatch) - using fallback."
                    run_ssh_legacy "$host" "$port"
                fi
            else
                run_medusa "$svc" "$host" "$port"
            fi
        done < <(extract_service_hosts "$regex")
    done

    local total; total=$(count_lines 'login:|ACCOUNT FOUND' "$CREDS_FILE")
    if (( found_any == 0 )); then
        say warn "No in-scope services detected - nothing to brute-force."
        echo "No target services open on the scanned hosts." > "$CREDS_FILE"
    else
        say ok "Credential check done - ${total} credential line(s) found. See $CREDS_FILE"
    fi
}

# --- 4. VULNERABILITY MAPPING (Full mode only) -------------------------------

nse_scan() {
    stage_hdr "STAGE 4a - Nmap NSE (vuln)"
    if ! have_tool nmap; then say err "nmap missing - skipping NSE."; return 1; fi
    is_root || say warn "Some NSE vuln scripts need root - running with reduced coverage."

    # Only scan ports we already know are open (huge NSE speed-up).
    local open_ports=""
    [[ -f "$TCP_FILE" ]] && open_ports="$(awk '
        $2=="open" && $1 ~ /\/tcp$/ {split($1,p,"/"); printf "%s,",p[1]}' \
        "$TCP_FILE" | sed 's/,$//')"

    local -a port_arg=()
    if [[ -n "$open_ports" ]]; then
        port_arg=(-p "$open_ports"); say info "Targeting discovered ports: $open_ports"
    else
        say warn "No open ports parsed - using nmap's default port set."
    fi

    say info "nmap -sV --script=vuln ${open_ports:+-p $open_ports} --script-timeout=45s  (budget ${NSE_TIMEOUT}s)"
    { run_timed "$NSE_TIMEOUT" nmap -sV --script=vuln "${port_arg[@]}" \
        --script-timeout=45s --host-timeout=10m \
        -Pn "$TARGET" -oN "$NSE_FILE" >/dev/null 2>&1; } &
    spin $! "running NSE vuln scripts on $TARGET"
    local rc=$?
    (( rc == 124 )) && say warn "NSE hit its ${NSE_TIMEOUT}s budget - keeping partial output."

    local n; n=$(count_lines 'VULNERABLE|CVE-' "$NSE_FILE")
    say ok "NSE done - ${n} VULNERABLE/CVE line(s). See $NSE_FILE"
}

searchsploit_lookup() {
    stage_hdr "STAGE 4b - Searchsploit"
    if ! have_tool searchsploit; then
        say err "searchsploit not installed - skipping. (apt install exploitdb)"
        echo "Skipped: searchsploit not installed." > "$VULN_FILE"
        return 1
    fi
    if [[ ! -f "$TCP_FILE" ]]; then
        say warn "No TCP scan output to analyse - skipping."; return 0
    fi
    : > "$VULN_FILE"

    # Pull unique "product version" pairs from nmap's version column ($4 $5).
    local queries
    queries="$(awk '$2=="open" && $1 ~ /\/tcp$/ && NF>=5 {print $4, $5}' "$TCP_FILE" | sort -u)"
    if [[ -z "$queries" ]]; then
        echo "No versioned services detected to look up." >> "$VULN_FILE"
        say warn "No product+version info in the TCP scan - nothing to look up."
        return 0
    fi

    local q hits=0 total=0
    { while IFS= read -r q; do
        [[ -z "$q" ]] && continue
        total=$(( total + 1 ))
        echo "===== searchsploit '$q' ====="
        # sed strips any ANSI/CSI escapes (incl. erase-line) that would show
        # up as garbage in the file / in `less`.
        searchsploit "$q" 2>/dev/null | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | head -n 40
        echo
    done <<< "$queries"; } >> "$VULN_FILE"

    hits=$(grep -Ec 'Exploit Title|\| https?://' "$VULN_FILE"); hits=${hits:-0}
    say ok "Searchsploit done - ${total} product(s) queried, ${hits} result row(s). See $VULN_FILE"
}

vuln_map() {
    if [[ "$MODE" != "Full" ]]; then
        say info "Basic mode - skipping vulnerability mapping (NSE + searchsploit)."
        return 0
    fi
    if (( DO_NSE )); then nse_scan; else say info "NSE disabled (--no-nse)."; fi
    if (( DO_SS  )); then searchsploit_lookup; else say info "Searchsploit disabled (--no-searchsploit)."; fi
}

# --- 5. SUMMARY + RESULTS MENU -----------------------------------------------

# build_summary : write a plain-text one-pager to the file, then echo it to
# screen through `colorize` so the on-screen copy is highlighted while the
# saved file stays plain.
build_summary() {
    stage_hdr "STAGE 5 - Summary"
    {
        echo "VULNER scan summary"
        echo "==================="
        echo "Date       : $(date)"
        echo "Target     : $TARGET"
        echo "Mode       : $MODE"
        echo "Output dir : $(readlink -f "$OUTDIR")"
        echo

        echo "-- Open TCP ports --"
        if [[ -f "$TCP_FILE" ]]; then
            grep -E "^[0-9]+/tcp[[:space:]]+open" "$TCP_FILE" || echo "(none)"
        else echo "(no TCP scan output)"; fi
        echo

        echo "-- Open UDP ports --"
        if [[ -f "$UDP_FILE" ]]; then
            grep -E "^[0-9]+/udp[[:space:]]+open" "$UDP_FILE" || echo "(none / scan skipped)"
        else echo "(no UDP scan output)"; fi
        echo

        echo "-- Weak credentials found --"
        if [[ -f "$CREDS_FILE" ]]; then
            grep -E "login:|ACCOUNT FOUND" "$CREDS_FILE" || echo "(none)"
        else echo "(no credential check ran)"; fi
        echo

        if [[ "$MODE" == "Full" ]]; then
            echo "-- Notable NSE findings --"
            if [[ -f "$NSE_FILE" ]]; then
                nse_hits="$(grep -E "VULNERABLE|CVE-" "$NSE_FILE" | head -n 20)"
                [[ -n "$nse_hits" ]] && printf '%s\n' "$nse_hits" || echo "(none)"
            else echo "(no NSE output)"; fi
            echo
            echo "-- Searchsploit hits (top rows per query) --"
            if [[ -f "$VULN_FILE" ]]; then head -n 60 "$VULN_FILE"; else echo "(no vulnerability lookups)"; fi
        fi
    } > "$SUMMARY_FILE"

    colorize < "$SUMMARY_FILE" >&2
    say ok "Full summary written to $SUMMARY_FILE"
}

# view_file <file> <label> : page a result file with colour, or warn if empty.
view_file() {
    if [[ -s "$1" ]]; then colorize < "$1" | less -R; else say warn "No $2 output."; fi
}

results_menu() {
    if (( DO_MENU == 0 )); then
        say info "Results menu disabled. Everything is in: $(readlink -f "$OUTDIR")"
        return 0
    fi
    while :; do
        printf '\n' >&2
        printf "${C_HDR}== Results Menu${C_RESET}  ${C_DIM}(%s)${C_RESET}\n" "$OUTDIR" >&2
        printf "${C_DIM}%s${C_RESET}\n" "$(_rep '-' "$HR_W")" >&2
        cat >&2 <<'EOF'
  1) View TCP scan          5) View searchsploit (Full)
  2) View UDP scan          6) View summary
  3) View credentials       7) Search a keyword (all files)
  4) View NSE / vuln (Full) 8) Save everything to a zip
                            9) Quit
EOF
        read -r -p "$(prompt 'Selection [1-9]: ')" choice
        case "$choice" in
            1) view_file "$TCP_FILE"     "TCP" ;;
            2) view_file "$UDP_FILE"     "UDP" ;;
            3) view_file "$CREDS_FILE"   "credential" ;;
            4) view_file "$NSE_FILE"     "NSE (Full mode only)" ;;
            5) view_file "$VULN_FILE"    "searchsploit (Full mode only)" ;;
            6) view_file "$SUMMARY_FILE" "summary" ;;
            7)
                read -r -p "$(prompt 'Keyword: ')" kw
                if [[ -z "$kw" ]]; then
                    say warn "Empty keyword."
                else
                    grep -Rni --color=always -- "$kw" "$OUTDIR" 2>/dev/null \
                        || say warn "No matches for '$kw'."
                fi
                ;;
            8) save_zip ;;
            9) say ok "Bye."; break ;;
            *) say warn "Please pick 1-9." ;;
        esac
    done
}

# save_zip : bundle the output dir into <outdir>.zip (tar.gz fallback).
save_zip() {
    local base; base="$(basename "$OUTDIR")"
    if have_tool zip; then
        local out="${base}.zip"
        ( cd "$(dirname "$OUTDIR")" && zip -r "$out" "$base" ) >/dev/null \
            && say ok "Saved: $(readlink -f "$(dirname "$OUTDIR")/$out")" \
            || say err "zip failed."
    else
        say warn "zip not installed - creating a tar.gz instead."
        local out="${base}.tar.gz"
        ( cd "$(dirname "$OUTDIR")" && tar -czf "$out" "$base" ) \
            && say ok "Saved: $(readlink -f "$(dirname "$OUTDIR")/$out")" \
            || say err "tar failed."
    fi
}

# --- MAIN --------------------------------------------------------------------

main() {
    parse_args "$@"
    print_logo

    if ! is_root; then
        say warn "Not running as root. UDP scan and some NSE scripts will be limited."
        say warn "For best results:  sudo $0 ..."
    fi

    get_input                                   # 1. input + validation

    tcp_scan                                    # 2a. TCP + version detection
    if (( DO_UDP )); then
        udp_scan                                # 2b. UDP (root only)
    else
        say info "UDP scan disabled (--no-udp)."
        echo "UDP scan disabled by flag." > "$UDP_FILE"
    fi

    if (( DO_CREDS )); then
        weak_creds                              # 3. hydra/medusa vs discovered services
    else
        say info "Credential check disabled (--no-creds)."
        echo "Credential check disabled by flag." > "$CREDS_FILE"
    fi

    vuln_map                                    # 4. NSE + searchsploit (Full mode)
    build_summary                               # 5. write + show summary
    results_menu                                # 6. interactive browse / grep / zip
}

main "$@"
