#!/usr/bin/env bash
# ============================================================================
# SMTP Open Relay Misconfiguration Scanner
# ============================================================================
# A security auditing tool to test whether SMTP servers are configured as
# open relays. Open relays allow unauthenticated users to send email through
# the server to arbitrary destinations — a serious misconfiguration that
# enables spam abuse and can lead to IP/domain blacklisting.
#
# Usage:
#   ./smtp-relay-scanner.sh [OPTIONS] <target>
#   ./smtp-relay-scanner.sh [OPTIONS] -f <targets-file>
#
# DISCLAIMER: Only use this tool on servers you own or have explicit
# authorization to test. Unauthorized testing may violate laws and policies.
# ============================================================================

set -euo pipefail

# ── Defaults ─────────────────────────────────────────────────────────────────
VERSION="1.0.0"
TIMEOUT=10
PORT=25
VERBOSE=0
OUTPUT_FILE=""
FROM_DOMAIN="test-relay.example.com"
FROM_USER="relaytest"
TO_DOMAIN="external-probe.example.net"
TO_USER="relaytest"
TARGETS=()
TARGETS_FILE=""
COLOR=1
TLS_MODE="auto"  # auto | smtps | starttls | none
TESTS_RUN=0
TESTS_VULNERABLE=0
TESTS_SAFE=0
TESTS_ERROR=0

# ── Colors ───────────────────────────────────────────────────────────────────
setup_colors() {
    if [[ "$COLOR" -eq 1 ]] && [[ -t 1 ]]; then
        RED='\033[0;31m'
        GREEN='\033[0;32m'
        YELLOW='\033[0;33m'
        BLUE='\033[0;34m'
        CYAN='\033[0;36m'
        BOLD='\033[1m'
        DIM='\033[2m'
        NC='\033[0m'
    else
        RED='' GREEN='' YELLOW='' BLUE='' CYAN='' BOLD='' DIM='' NC=''
    fi
}

# ── Logging ──────────────────────────────────────────────────────────────────
log_info()  { echo -e "${BLUE}[*]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[✓]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
log_fail()  { echo -e "${RED}[✗]${NC} $*"; }
log_verb()  { [[ "$VERBOSE" -ge 1 ]] && echo -e "${DIM}    $*${NC}" || true; }
log_debug() { [[ "$VERBOSE" -ge 2 ]] && echo -e "${DIM}    [debug] $*${NC}" || true; }

# ── Output file helpers ──────────────────────────────────────────────────────
out_init() {
    [[ -z "$OUTPUT_FILE" ]] && return
    cat > "$OUTPUT_FILE" <<-EOF
# SMTP Open Relay Scan Report
# Generated: $(date -u '+%Y-%m-%d %H:%M:%S UTC')
# Scanner Version: $VERSION
# ──────────────────────────────────────────────
EOF
}

out_write() {
    [[ -n "$OUTPUT_FILE" ]] && echo "$*" >> "$OUTPUT_FILE"
}

# ── Usage / Help ─────────────────────────────────────────────────────────────
usage() {
    cat <<EOF
${BOLD}SMTP Open Relay Scanner v${VERSION}${NC}

${BOLD}USAGE${NC}
    $(basename "$0") [OPTIONS] <target> [target2 ...]
    $(basename "$0") [OPTIONS] -f <targets-file>

${BOLD}OPTIONS${NC}
    -p, --port PORT         SMTP port (default: 25)
    -t, --timeout SECS      Connection timeout in seconds (default: 10)
    -f, --file FILE         Read targets from file (one per line)
    -o, --output FILE       Write results to a report file
    --tls MODE              TLS mode: auto, smtps, starttls, none (default: auto)
                              auto     = smtps on 465, starttls on 587, none on 25
                              smtps    = implicit TLS (wraps entire connection)
                              starttls = upgrade plaintext via STARTTLS command
                              none     = plaintext only (no TLS)
    --from-domain DOMAIN    Sender domain for relay tests (default: test-relay.example.com)
    --to-domain DOMAIN      Recipient domain for relay tests (default: external-probe.example.net)
    -v, --verbose           Increase verbosity (-v info, -vv debug)
    --no-color              Disable colored output
    -h, --help              Show this help message
    -V, --version           Show version

${BOLD}RELAY TESTS PERFORMED${NC}
    1. Direct relay          MAIL FROM:<user@external> → RCPT TO:<user@external>
    2. Source-routed relay    MAIL FROM:<user@external> → RCPT TO:<@server:user@external>
    3. Percent-hack relay    MAIL FROM:<user@external> → RCPT TO:<user%external@server>
    4. Bang-path relay       MAIL FROM:<user@external> → RCPT TO:<external!user@server>
    5. UUCP-style relay      MAIL FROM:<user@external> → RCPT TO:<external!user>
    6. Null sender relay     MAIL FROM:<>             → RCPT TO:<user@external>
    7. IP-literal relay      MAIL FROM:<user@[IP]>    → RCPT TO:<user@external>
    8. Double-bounce relay   MAIL FROM:<user@server>  → RCPT TO:<user@external>
    9. VRFY/EXPN probe       Check if VRFY/EXPN commands are enabled

${BOLD}EXAMPLES${NC}
    $(basename "$0") mail.example.com
    $(basename "$0") -p 587 -v mail.example.com
    $(basename "$0") -p 465 mail.example.com                   # auto-detects SMTPS
    $(basename "$0") --tls starttls -p 587 mail.example.com    # explicit STARTTLS
    $(basename "$0") --tls smtps -p 465 mail.example.com       # explicit implicit-TLS
    $(basename "$0") -f smtp-servers.txt -o report.txt
    $(basename "$0") --from-domain myco.com --to-domain probe.net mail.example.com

${BOLD}DISCLAIMER${NC}
    Only use on servers you own or have written authorization to test.
EOF
    exit 0
}

# ── Argument parsing ─────────────────────────────────────────────────────────
parse_args() {
    setup_colors
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -p|--port)      PORT="$2"; shift 2 ;;
            -t|--timeout)   TIMEOUT="$2"; shift 2 ;;
            -f|--file)      TARGETS_FILE="$2"; shift 2 ;;
            -o|--output)    OUTPUT_FILE="$2"; shift 2 ;;
            --tls)          TLS_MODE="$2"; shift 2 ;;
            --from-domain)  FROM_DOMAIN="$2"; shift 2 ;;
            --to-domain)    TO_DOMAIN="$2"; shift 2 ;;
            -v|--verbose)   ((VERBOSE+=1)); shift ;;
            -vv)            VERBOSE=2; shift ;;
            --no-color)     COLOR=0; shift ;;
            -h|--help)      usage ;;
            -V|--version)   echo "smtp-relay-scanner v${VERSION}"; exit 0 ;;
            -*)             echo "Unknown option: $1" >&2; exit 1 ;;
            *)              TARGETS+=("$1"); shift ;;
        esac
    done

    # Load targets from file
    if [[ -n "$TARGETS_FILE" ]]; then
        if [[ ! -r "$TARGETS_FILE" ]]; then
            echo "Error: Cannot read targets file: $TARGETS_FILE" >&2
            exit 1
        fi
        while IFS= read -r line; do
            line="${line%%#*}"          # strip comments
            line="${line// /}"          # strip spaces
            [[ -z "$line" ]] && continue
            TARGETS+=("$line")
        done < "$TARGETS_FILE"
    fi

    if [[ ${#TARGETS[@]} -eq 0 ]]; then
        echo "Error: No targets specified. Use -h for help." >&2
        exit 1
    fi
}

# ── Dependency check ─────────────────────────────────────────────────────────
check_deps() {
    local missing=()
    for cmd in nc timeout; do
        command -v "$cmd" &>/dev/null || missing+=("$cmd")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        echo "Error: Missing required commands: ${missing[*]}" >&2
        echo "Install with: sudo apt-get install netcat-openbsd coreutils" >&2
        exit 1
    fi
    # openssl is optional but needed for TLS
    if ! command -v openssl &>/dev/null; then
        if [[ "$TLS_MODE" != "none" ]]; then
            log_warn "openssl not found — TLS modes (smtps/starttls) will be unavailable"
            log_warn "Falling back to plaintext only. Install openssl for TLS support."
            TLS_MODE="none"
        fi
    fi
}

# ── TLS mode resolution ─────────────────────────────────────────────────────
# Resolves "auto" into a concrete mode based on port number.
# Returns: "smtps", "starttls", or "none"
resolve_tls_mode() {
    local port="$1"
    if [[ "$TLS_MODE" == "auto" ]]; then
        case "$port" in
            465)  echo "smtps" ;;
            587)  echo "starttls" ;;
            *)    echo "none" ;;
        esac
    else
        echo "$TLS_MODE"
    fi
}

# ── Transport layer ─────────────────────────────────────────────────────────
# Sends raw SMTP commands through the appropriate transport (plain/TLS).
#
# Arguments:
#   $1 = host
#   $2 = port
#   $3 = SMTP commands string (with \r\n line endings)
#
# Outputs server response on stdout. Returns 0 on success, non-zero on failure.
smtp_send() {
    local host="$1" port="$2" smtp_cmds="$3"
    local effective_tls
    effective_tls=$(resolve_tls_mode "$port")

    case "$effective_tls" in
        smtps)
            # Implicit TLS — entire session wrapped in TLS from connection start
            log_debug "  Transport: SMTPS (implicit TLS on port ${port})"
            echo -e "$smtp_cmds" | \
                timeout "$TIMEOUT" openssl s_client \
                    -connect "${host}:${port}" \
                    -quiet \
                    -verify_quiet \
                    -no_ign_eof \
                    2>/dev/null
            ;;
        starttls)
            # Explicit TLS — connect plaintext, then upgrade via STARTTLS
            # openssl s_client -starttls smtp handles the EHLO + STARTTLS
            # handshake automatically, then passes our commands over TLS
            log_debug "  Transport: STARTTLS (explicit TLS upgrade on port ${port})"
            echo -e "$smtp_cmds" | \
                timeout "$TIMEOUT" openssl s_client \
                    -connect "${host}:${port}" \
                    -starttls smtp \
                    -quiet \
                    -verify_quiet \
                    -no_ign_eof \
                    2>/dev/null
            ;;
        none|*)
            # Plaintext — classic netcat
            log_debug "  Transport: Plaintext (port ${port})"
            echo -e "$smtp_cmds" | \
                timeout "$TIMEOUT" nc -w "$TIMEOUT" "$host" "$port" 2>&1
            ;;
    esac
}

# ── SMTP response parser ────────────────────────────────────────────────────
# Analyzes the server response from an SMTP relay test.
# Returns 0 if relay accepted (vulnerable), 1 if rejected (safe).
parse_smtp_relay_response() {
    local response="$1"

    log_debug "  Server response (last 5 lines):"
    if [[ "$VERBOSE" -ge 2 ]]; then
        echo "$response" | tail -5 | while IFS= read -r line; do
            log_debug "    > $line"
        done
    fi

    # Check for explicit recipient-accepted patterns
    if echo "$response" | grep -qE '^(250|251|252).*[Rr]ecipient|^250 2\.1\.5'; then
        return 0
    fi

    # Count 2xx acceptance codes
    # For plaintext: banner(220) + EHLO(250s) + MAIL(250) + RCPT(250) + QUIT(221)
    # For STARTTLS: openssl handles EHLO+STARTTLS, then we send EHLO+MAIL+RCPT+QUIT
    # For SMTPS: banner(220) + EHLO(250s) + MAIL(250) + RCPT(250) + QUIT(221)
    # In all cases, if we see 3+ accept codes (250/251/252), RCPT was likely accepted
    local accept_count
    accept_count=$(echo "$response" | grep -cE '^(250|251|252)' || true)

    if [[ "$accept_count" -ge 3 ]]; then
        return 0
    fi

    # Check for explicit rejection
    if echo "$response" | grep -qE '^(550|553|554|521|451|452|503)'; then
        return 1
    fi

    # Ambiguous — treat as safe
    log_debug "  Ambiguous response, treating as rejected"
    return 1
}

# ── SMTP conversation engine ────────────────────────────────────────────────
# Sends a relay test through the transport layer and parses the result.
# Returns 0 if server accepted (vulnerable), 1 if rejected (safe),
# 2 on connection/timeout error.
#
# Arguments:
#   $1 = host
#   $2 = port
#   $3 = MAIL FROM value  (e.g. "<user@domain>")
#   $4 = RCPT TO value    (e.g. "<user@domain>")
#   $5 = test label       (for logging)
smtp_test() {
    local host="$1" port="$2" mail_from="$3" rcpt_to="$4" label="$5"
    local response rc

    log_verb "Test: ${label}"
    log_debug "  MAIL FROM:${mail_from}  →  RCPT TO:${rcpt_to}"

    # Build the SMTP commands
    local smtp_cmds
    smtp_cmds=$(printf 'EHLO relay-scanner.local\r\nMAIL FROM:%s\r\nRCPT TO:%s\r\nQUIT\r\n' \
        "$mail_from" "$rcpt_to")

    # Send through the transport layer
    response=$(smtp_send "$host" "$port" "$smtp_cmds") || {
        rc=$?
        if [[ $rc -eq 124 ]]; then
            log_debug "  Connection timed out"
        else
            log_debug "  Connection failed (rc=$rc)"
        fi
        return 2
    }

    # Empty response = connection failed silently (common with TLS errors)
    if [[ -z "$response" ]]; then
        log_debug "  Empty response (TLS handshake failure or connection refused)"
        return 2
    fi

    parse_smtp_relay_response "$response"
}

# ── VRFY / EXPN probe ───────────────────────────────────────────────────────
smtp_vrfy_expn_test() {
    local host="$1" port="$2"
    local response vrfy_enabled=0 expn_enabled=0

    log_verb "Test: VRFY/EXPN information disclosure"

    local smtp_cmds
    smtp_cmds=$(printf 'EHLO relay-scanner.local\r\nVRFY root\r\nEXPN postmaster\r\nQUIT\r\n')

    response=$(smtp_send "$host" "$port" "$smtp_cmds") || return 2
    [[ -z "$response" ]] && return 2

    if echo "$response" | grep -qE '^(250|251|252).*root|^250 2\.1\.5.*root'; then
        vrfy_enabled=1
    fi
    if echo "$response" | grep -qE '^(250|251|252).*postmaster|^250 2\.0\.0'; then
        expn_enabled=1
    fi

    if [[ $vrfy_enabled -eq 1 ]] || [[ $expn_enabled -eq 1 ]]; then
        local detail=""
        [[ $vrfy_enabled -eq 1 ]] && detail+="VRFY "
        [[ $expn_enabled -eq 1 ]] && detail+="EXPN "
        echo "$detail"
        return 0
    fi
    return 1
}

# ── Banner grab ──────────────────────────────────────────────────────────────
smtp_banner() {
    local host="$1" port="$2"
    local banner effective_tls
    effective_tls=$(resolve_tls_mode "$port")

    case "$effective_tls" in
        smtps)
            # For SMTPS, the banner comes through the TLS tunnel
            banner=$(echo -e "QUIT\r\n" | \
                timeout "$TIMEOUT" openssl s_client \
                    -connect "${host}:${port}" \
                    -quiet -verify_quiet -no_ign_eof \
                    2>/dev/null | grep -E '^220' | head -1) || {
                echo "UNREACHABLE (SMTPS)"
                return 1
            }
            ;;
        starttls)
            # For STARTTLS, grab plaintext banner before the upgrade
            banner=$(echo -e "QUIT\r\n" | \
                timeout "$TIMEOUT" nc -w "$TIMEOUT" "$host" "$port" 2>&1 | head -1) || {
                echo "UNREACHABLE (STARTTLS)"
                return 1
            }
            ;;
        none|*)
            banner=$(echo -e "QUIT\r\n" | \
                timeout "$TIMEOUT" nc -w "$TIMEOUT" "$host" "$port" 2>&1 | head -1) || {
                echo "UNREACHABLE"
                return 1
            }
            ;;
    esac

    if [[ -z "$banner" ]]; then
        echo "UNREACHABLE (empty response)"
        return 1
    fi
    echo "$banner"
    return 0
}

# ── Resolve target to IP (for IP-literal test) ──────────────────────────────
resolve_ip() {
    local host="$1"
    # If already an IP, return as-is
    if [[ "$host" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "$host"
        return
    fi
    # Try getent first, fall back to dig
    if command -v getent &>/dev/null; then
        getent ahosts "$host" 2>/dev/null | awk 'NR==1{print $1}' && return
    fi
    if command -v dig &>/dev/null; then
        dig +short "$host" 2>/dev/null | head -1 && return
    fi
    # Fallback: use the hostname as-is
    echo "$host"
}

# ── Run all relay tests against a single target ─────────────────────────────
scan_target() {
    local target="$1"
    local host port_override
    local vulns=0

    # Support host:port syntax
    if [[ "$target" == *:* ]]; then
        host="${target%%:*}"
        port_override="${target##*:}"
    else
        host="$target"
        port_override="$PORT"
    fi

    echo ""
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    local effective_tls
    effective_tls=$(resolve_tls_mode "$port_override")
    local tls_label
    case "$effective_tls" in
        smtps)    tls_label="${CYAN}SMTPS${NC}" ;;
        starttls) tls_label="${CYAN}STARTTLS${NC}" ;;
        none)     tls_label="${DIM}plaintext${NC}" ;;
    esac
    echo -e "${BOLD}  Target: ${CYAN}${host}:${port_override}${NC}  (${tls_label}${BOLD})${NC}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    out_write ""
    out_write "TARGET: ${host}:${port_override} (${effective_tls})"
    out_write "$(printf '%.0s─' {1..60})"

    # Banner grab
    log_info "Grabbing SMTP banner..."
    local banner
    banner=$(smtp_banner "$host" "$port_override") || {
        log_fail "Cannot connect to ${host}:${port_override}"
        out_write "  STATUS: UNREACHABLE"
        ((TESTS_ERROR+=1))
        return
    }
    log_verb "Banner: ${banner}"
    out_write "  BANNER: ${banner}"

    # Sender/recipient values for tests
    local ext_from="<${FROM_USER}@${FROM_DOMAIN}>"
    local ext_to="<${TO_USER}@${TO_DOMAIN}>"
    local null_from="<>"
    local srv_from="<${FROM_USER}@${host}>"
    local target_ip
    target_ip=$(resolve_ip "$host")
    local ip_from="<${FROM_USER}@[${target_ip}]>"

    # Source-routed recipient
    local srcroute_to="<@${host}:${TO_USER}@${TO_DOMAIN}>"

    # Percent-hack recipient
    local percent_to="<${TO_USER}%${TO_DOMAIN}@${host}>"

    # Bang-path recipients
    local bang_to="<${TO_DOMAIN}!${TO_USER}@${host}>"
    local uucp_to="<${TO_DOMAIN}!${TO_USER}>"

    # ── Define test matrix ───────────────────────────────────────────────
    #   Format: "label|MAIL_FROM|RCPT_TO"
    local -a tests=(
        "1. Direct relay (external→external)|${ext_from}|${ext_to}"
        "2. Source-routed relay|${ext_from}|${srcroute_to}"
        "3. Percent-hack relay|${ext_from}|${percent_to}"
        "4. Bang-path relay|${ext_from}|${bang_to}"
        "5. UUCP-style relay|${ext_from}|${uucp_to}"
        "6. Null sender relay|${null_from}|${ext_to}"
        "7. IP-literal sender relay|${ip_from}|${ext_to}"
        "8. Double-bounce (local→external)|${srv_from}|${ext_to}"
    )

    echo ""
    log_info "Running ${#tests[@]} relay tests + VRFY/EXPN probe..."
    echo ""

    for test_entry in "${tests[@]}"; do
        IFS='|' read -r label mail_from rcpt_to <<< "$test_entry"
        ((TESTS_RUN+=1))

        smtp_test "$host" "$port_override" "$mail_from" "$rcpt_to" "$label"
        local result=$?

        if [[ $result -eq 0 ]]; then
            log_fail "${RED}VULNERABLE${NC} — ${label}"
            out_write "  [VULN]  ${label}"
            ((vulns+=1))
            ((TESTS_VULNERABLE+=1))
        elif [[ $result -eq 1 ]]; then
            log_ok "${GREEN}SAFE${NC}       — ${label}"
            out_write "  [SAFE]  ${label}"
            ((TESTS_SAFE+=1))
        else
            log_warn "${YELLOW}ERROR${NC}      — ${label} (connection issue)"
            out_write "  [ERR]   ${label}"
            ((TESTS_ERROR+=1))
        fi
    done

    # VRFY/EXPN test
    ((TESTS_RUN+=1))
    local vrfy_result
    vrfy_result=$(smtp_vrfy_expn_test "$host" "$port_override")
    local vrfy_rc=$?
    if [[ $vrfy_rc -eq 0 ]]; then
        log_warn "${YELLOW}INFO LEAK${NC}  — VRFY/EXPN enabled (${vrfy_result})"
        out_write "  [WARN]  VRFY/EXPN enabled: ${vrfy_result}"
    elif [[ $vrfy_rc -eq 1 ]]; then
        log_ok "${GREEN}SAFE${NC}       — VRFY/EXPN disabled"
        out_write "  [SAFE]  VRFY/EXPN disabled"
        ((TESTS_SAFE+=1))
    else
        log_warn "${YELLOW}ERROR${NC}      — VRFY/EXPN test (connection issue)"
        out_write "  [ERR]   VRFY/EXPN test"
        ((TESTS_ERROR+=1))
    fi

    # Per-target summary
    echo ""
    if [[ $vulns -gt 0 ]]; then
        log_fail "${RED}${BOLD}${host} — ${vulns} relay vulnerability(ies) found!${NC}"
        out_write "  RESULT: VULNERABLE (${vulns} test(s) accepted relay)"
    else
        log_ok "${GREEN}${BOLD}${host} — No open relay detected${NC}"
        out_write "  RESULT: NOT VULNERABLE"
    fi
}

# ── Summary report ───────────────────────────────────────────────────────────
print_summary() {
    echo ""
    echo -e "${BOLD}══════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}  SCAN SUMMARY${NC}"
    echo -e "${BOLD}══════════════════════════════════════════════════════════════${NC}"
    echo -e "  Targets scanned : ${#TARGETS[@]}"
    echo -e "  Total tests run : ${TESTS_RUN}"
    echo -e "  ${RED}Vulnerable${NC}      : ${TESTS_VULNERABLE}"
    echo -e "  ${GREEN}Safe${NC}            : ${TESTS_SAFE}"
    echo -e "  ${YELLOW}Errors${NC}          : ${TESTS_ERROR}"
    echo -e "${BOLD}══════════════════════════════════════════════════════════════${NC}"

    out_write ""
    out_write "$(printf '%.0s═' {1..60})"
    out_write "SUMMARY"
    out_write "  Targets: ${#TARGETS[@]}  Tests: ${TESTS_RUN}  Vulnerable: ${TESTS_VULNERABLE}  Safe: ${TESTS_SAFE}  Errors: ${TESTS_ERROR}"
    out_write "$(printf '%.0s═' {1..60})"

    if [[ -n "$OUTPUT_FILE" ]]; then
        echo ""
        log_info "Report saved to: ${OUTPUT_FILE}"
    fi
}

# ── Main ─────────────────────────────────────────────────────────────────────
main() {
    parse_args "$@"
    check_deps
    out_init

    echo ""
    echo -e "${BOLD}SMTP Open Relay Scanner v${VERSION}${NC}"
    echo -e "${DIM}Scanning ${#TARGETS[@]} target(s) on port ${PORT}...${NC}"

    for target in "${TARGETS[@]}"; do
        scan_target "$target"
    done

    print_summary

    # Exit code: 1 if any vulnerabilities found, 0 otherwise
    [[ $TESTS_VULNERABLE -gt 0 ]] && exit 1
    exit 0
}

main "$@"
