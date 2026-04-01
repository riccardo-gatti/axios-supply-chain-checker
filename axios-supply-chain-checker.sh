#!/usr/bin/env bash
# ============================================================
#  axios Compromise Checker — UNC1069 / WAVESHAPER.V2
#  Based on: Google Threat Intelligence Group advisory (2026-03-31)
# ============================================================
set -uo pipefail

# ── Parameters ───────────────────────────────────────────────
SCAN_DOCKER_IMAGES=0
DEEP_SCAN=0

usage() {
  echo "Usage: $0 [--scan-docker-images] [--deep-scan]"
  echo ""
  echo "  --scan-docker-images  Enable section 13c (Docker image scanning)."
  echo "                        Skipped by default because it spins up a temporary"
  echo "                        container per image and can be slow with many large"
  echo "                        images. Running and stopped containers are always"
  echo "                        scanned regardless of this flag."
  echo ""
  echo "  --deep-scan           Enable section 15 (hash-based file discovery)."
  echo "                        Computes SHA256 on files in /tmp, /var/tmp,"
  echo "                        npm caches, and home dirs, then compares against"
  echo "                        all known IOC hashes. Catches renamed malware"
  echo "                        that path-based checks miss."
  exit 0
}

for arg in "$@"; do
  case "$arg" in
    --scan-docker-images) SCAN_DOCKER_IMAGES=1 ;;
    --deep-scan)   DEEP_SCAN=1 ;;
    --help|-h)     usage ;;
    *) echo "Unknown option: $arg"; usage ;;
  esac
done

# ── Colors ───────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

FINDINGS=0
WARNINGS=0

log()     { echo -e "${CYAN}[*]${RESET} $*"; }
ok()      { echo -e "${GREEN}[✓]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; WARNINGS=$((WARNINGS+1)); }
alert()   { echo -e "${RED}[✗] ALERT:${RESET} $*"; FINDINGS=$((FINDINGS+1)); }
section() { echo -e "\n${BOLD}── $* ──${RESET}"; }

OS=$(uname -s)

# ── IOCs ─────────────────────────────────────────────────────
MALICIOUS_PKG="plain-crypto-js"
C2_DOMAIN="sfrclak.com"
C2_IP="142.11.206.73"
C2_IP2="23.254.167.216"
# Dot-escaped versions for use with grep -wE (prevents partial-octet false positives)
C2_IP_RE="${C2_IP//./\\.}"
C2_IP2_RE="${C2_IP2//./\\.}"

HASH_PLAIN_CRYPTO_TGZ="58401c195fe0a6204b42f5f90995ece5fab74ce7c69c67a24c61a057325af668"
HASH_SETUP_JS="e10b1fa84f1d6481625f741b69892780140d4e0e7769e7491e5f4d894c2e0e09"
HASH_WAVESHAPER_LINUX="fcb81618bb15edfdedfb638b4c08a2af9cac9ecfa551af135a8402bf980375cf"
HASH_WAVESHAPER_MACOS="92ff08773995ebc8d55ec4b8e1a225d0d1e51efa4ef88b8849d0071230c9645a"
HASH_WAVESHAPER_WIN="617b67a8e1210e4fc87c92d1d1da45a2f311c08d26e89b12307cf583c900d101"
HASH_SYSTEM_BAT="f7d335205b8d7b20208fb3ef93ee6dc817905dc3ae0c10a0b164f4e7d07121cd"

# ── Known Limitations ────────────────────────────────────────
# 1. fnm: node versions managed by fnm are not auto-discovered.
#    See the NOTE above find_npm_bins() for the workaround.
# 2. In-memory payloads (peinject): no disk artifact is left; a reboot
#    clears them when no persistence (section 12) is detected.
# 3. Self-deletion: setup.js removes itself; sections 9-11 hunt for
#    traces (shell history, npm logs, system logs) left after cleanup.
# 4. Custom persistence: section 12 matches known IOC patterns only;
#    fully custom implant filenames will not be caught.
# 5. Docker image scan (section 13c): skipped by default — spins up a container
#    per image and can be slow. Pass --scan-docker-images to enable it.
# 6. Hash verification is integrated inline (sections 2, 3, 5) via
#    check_hash(); there is no separate standalone section for it.
# 7. False positive — npm list log: running this script causes npm to write
#    a debug log containing "plain-crypto-js" (from the section-4 query).
#    Section 10 filters out lines matching "argv.*list" / "title.*npm list"
#    to avoid flagging that log as a hit.
# 8. IP matching uses grep -Fw / grep -wE with escaped dots to prevent
#    partial-octet false positives (e.g. 1142.11.206.73 or 142.11.206.730).
# 9. C2 domain is not checked in socket output (ss/netstat) — domain names
#    do not appear there. Domain is checked via DNS resolution (section 8)
#    and text-log grep (section 11).
# ─────────────────────────────────────────────────────────────

# ── Helpers ──────────────────────────────────────────────────
sha256() {
  if command -v sha256sum &>/dev/null; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum &>/dev/null;  then shasum -a 256 "$1" | awk '{print $1}'
  else echo ""; fi
}

check_hash() {
  local file="$1" label="$2" expected="$3"
  [[ -f "$file" ]] || return 0
  local got; got=$(sha256 "$file")
  if [[ "$got" == "$expected" ]]; then
    alert "Hash match ($label): $file"
  else
    warn "File exists but unexpected hash — manual review: $file"
  fi
}

version_is_bad() {
  [[ "$1" == "1.14.1" || "$1" == "0.30.4" ]]
}

# Collect all npm binaries from nvm across all users
# NOTE: fnm (~/.local/share/fnm/node-versions/) is NOT covered here.
#       If your environment uses fnm, locate its npm manually and pass it
#       to the relevant checks, or run the script after adding the fnm
#       node bin directory to PATH.
find_npm_bins() {
  local bins=()
  # System npm
  for p in /usr/bin/npm /usr/local/bin/npm; do
    [[ -x "$p" ]] && bins+=("$p")
  done
  # nvm installs for all users
  while IFS= read -r -d '' bin; do
    [[ -x "$bin" ]] && bins+=("$bin")
  done < <(find /home /root -maxdepth 7 \
    -path "*/.nvm/versions/node/*/bin/npm" -print0 2>/dev/null)
  # volta
  for p in /home/*/.volta/bin/npm /root/.volta/bin/npm; do
    [[ -x "$p" ]] && bins+=("$p")
  done
  # deduplicate and print
  printf '%s\n' "${bins[@]}" | sort -u
}

# ════════════════════════════════════════════════════════════
echo -e "${BOLD}"
echo "╔══════════════════════════════════════════════════════╗"
echo "║     axios Supply-Chain Compromise Checker            ║"
echo "║     UNC1069 / WAVESHAPER.V2  —  GTIG 2026-03-31     ║"
echo "╚══════════════════════════════════════════════════════╝"
echo -e "${RESET}"
log "OS detected : $OS"
log "Running as  : $(whoami)"
log "Start time  : $(date)"

# ════════════════════════════════════════════════════════════
section "1 · Discover npm binaries"
# ════════════════════════════════════════════════════════════
mapfile -t NPM_BINS < <(find_npm_bins)

if [[ ${#NPM_BINS[@]} -eq 0 ]]; then
  warn "No npm binaries found — skipping npm-specific checks"
else
  for b in "${NPM_BINS[@]}"; do log "Found npm: $b"; done
fi

# ════════════════════════════════════════════════════════════
section "2 · npm Caches — plain-crypto-js tarballs"
# ════════════════════════════════════════════════════════════
CACHE_DIRS=()

# Ask each npm binary for its cache path
for npm_bin in "${NPM_BINS[@]}"; do
  c=$("$npm_bin" config get cache 2>/dev/null || true)
  [[ -n "$c" && -d "$c" ]] && CACHE_DIRS+=("$c")
done

# Read .npmrc files for custom cache paths
while IFS= read -r -d '' npmrc; do
  c=$(grep '^cache=' "$npmrc" 2>/dev/null | cut -d= -f2- | tr -d ' ' || true)
  [[ -n "$c" && -d "$c" ]] && CACHE_DIRS+=("$c")
done < <(find /home /root -maxdepth 3 -name ".npmrc" -print0 2>/dev/null)

# Fallback: default ~/.npm for every user
while IFS= read -r homedir; do
  [[ -d "$homedir/.npm" ]] && CACHE_DIRS+=("$homedir/.npm")
done < <(awk -F: '$3 >= 1000 && $3 < 65534 {print $6}' /etc/passwd)
[[ -d "/root/.npm" ]] && CACHE_DIRS+=("/root/.npm")

# Deduplicate
mapfile -t CACHE_DIRS < <(printf '%s\n' "${CACHE_DIRS[@]}" | sort -u)

if [[ ${#CACHE_DIRS[@]} -eq 0 ]]; then
  warn "No npm cache directories found"
else
  for cache in "${CACHE_DIRS[@]}"; do
    log "Scanning cache: $cache"
    while IFS= read -r -d '' tgz; do
      alert "Malicious tarball in cache: $tgz"
      check_hash "$tgz" "plain-crypto-js tarball" "$HASH_PLAIN_CRYPTO_TGZ"
    done < <(find "$cache" -name "${MALICIOUS_PKG}*" -print0 2>/dev/null)
  done
  ok "Cache scan complete (${#CACHE_DIRS[@]} dirs)"
fi

# ════════════════════════════════════════════════════════════
section "3 · Lockfiles — compromised axios + plain-crypto-js"
# ════════════════════════════════════════════════════════════
SEARCH_ROOTS=()

# All real users' home dirs
while IFS= read -r homedir; do
  [[ -d "$homedir" ]] && SEARCH_ROOTS+=("$homedir")
done < <(awk -F: '$3 >= 1000 && $3 < 65534 {print $6}' /etc/passwd | sort -u)
[[ -d "/root" ]] && SEARCH_ROOTS+=("/root")

# Common server / project roots
for d in /srv /opt /var/www /var/lib /code /projects /workspace /app /apps /docker; do
  [[ -d "$d" ]] && SEARCH_ROOTS+=("$d")
done

# System node_modules
for d in /usr/local/lib/node_modules /usr/lib/node_modules /usr/share/nodejs; do
  [[ -d "$d" ]] && SEARCH_ROOTS+=("$d")
done

log "Searching ${#SEARCH_ROOTS[@]} root(s) for lockfiles..."
LOCKFILES_FOUND=0

for root in "${SEARCH_ROOTS[@]}"; do
  [[ -d "$root" ]] || continue
  while IFS= read -r -d '' lockfile; do
    LOCKFILES_FOUND=$((LOCKFILES_FOUND+1))
    dir=$(dirname "$lockfile")

    # Check for plain-crypto-js in lockfile
    if grep -q "$MALICIOUS_PKG" "$lockfile" 2>/dev/null; then
      alert "plain-crypto-js in lockfile: $lockfile"
    fi

    # Check axios version entries
    if grep -q '"axios"' "$lockfile" 2>/dev/null; then
      while IFS= read -r line; do
        ver=$(echo "$line" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        if [[ -n "$ver" ]] && version_is_bad "$ver"; then
          alert "Compromised axios $ver in: $lockfile"
        fi
      done < <(grep -A2 '"axios"' "$lockfile" | grep '"version"')
    fi

    # Check installed node_modules in the same dir
    AX_PKG="$dir/node_modules/axios/package.json"
    if [[ -f "$AX_PKG" ]]; then
      inst_ver=$(grep '"version"' "$AX_PKG" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
      if [[ -n "$inst_ver" ]] && version_is_bad "$inst_ver"; then
        alert "Compromised axios $inst_ver installed in: $dir/node_modules/axios"
      fi
    fi

    # Check for plain-crypto-js in node_modules
    PC_DIR="$dir/node_modules/$MALICIOUS_PKG"
    if [[ -d "$PC_DIR" ]]; then
      alert "plain-crypto-js installed: $PC_DIR"
      check_hash "$PC_DIR/setup.js" "setup.js (SILKBELL)" "$HASH_SETUP_JS"
    fi

  done < <(find "$root" \
    \( -path "*/.git" \
       -o -path "*/.cache" \
       -o -path "*/node_modules/.cache" \) -prune \
    -o \( -name "package-lock.json" \
       -o -name "yarn.lock" \
       -o -name "pnpm-lock.yaml" \) -print0 2>/dev/null)
done

log "Lockfiles scanned: $LOCKFILES_FOUND"
[[ $LOCKFILES_FOUND -gt 0 ]] && ok "Lockfile scan complete"

# ════════════════════════════════════════════════════════════
section "4 · Global npm packages (all nvm versions)"
# ════════════════════════════════════════════════════════════
if [[ ${#NPM_BINS[@]} -eq 0 ]]; then
  warn "Skipping — no npm binaries found"
else
  for npm_bin in "${NPM_BINS[@]}"; do
    gax=$("$npm_bin" list -g axios --depth=0 2>/dev/null | grep axios || true)
    if [[ -n "$gax" ]]; then
      gver=$(echo "$gax" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
      if [[ -n "$gver" ]]; then
        if version_is_bad "$gver"; then
          alert "Compromised global axios $gver via $npm_bin"
        else
          ok "Global axios $gver is safe ($npm_bin)"
        fi
      fi
    fi
    gbad=$("$npm_bin" list -g "$MALICIOUS_PKG" --depth=0 2>/dev/null \
           | grep "$MALICIOUS_PKG" || true)
    [[ -n "$gbad" ]] && alert "plain-crypto-js in global packages: $npm_bin → $gbad"
  done
fi

# ════════════════════════════════════════════════════════════
section "5 · Backdoor Artifacts on Disk"
# ════════════════════════════════════════════════════════════
ARTIFACT_FOUND=0

check_artifact() {
  local path="$1" label="$2" hash="$3"
  if [[ -f "$path" ]]; then
    alert "$label found: $path"
    check_hash "$path" "$label" "$hash"
    ARTIFACT_FOUND=1
  fi
}

check_artifact "/Library/Caches/com.apple.act.mond" "WAVESHAPER.V2 macOS binary" "$HASH_WAVESHAPER_MACOS"
check_artifact "/tmp/ld.py"      "WAVESHAPER.V2 Linux Python RAT" "$HASH_WAVESHAPER_LINUX"
check_artifact "/tmp/6202033"    "Dropper script"                 "$HASH_WAVESHAPER_WIN"
check_artifact "/tmp/6202033.ps1" "PowerShell dropper"            "$HASH_WAVESHAPER_WIN"
check_artifact "/var/tmp/6202033" "Dropper script (var/tmp)"      "$HASH_WAVESHAPER_WIN"

[[ $ARTIFACT_FOUND -eq 0 ]] && ok "No backdoor artifacts found"

# ════════════════════════════════════════════════════════════
section "6 · Running Processes"
# ════════════════════════════════════════════════════════════
PROC_FOUND=0
for proc in "ld.py" "act.mond" "wt.exe" "6202033" "setup.js"; do
  pids=$(pgrep -f "$proc" 2>/dev/null | tr '\n' ' ' || true)
  if [[ -n "$pids" ]]; then
    alert "Suspicious process running: $proc  (PID: $pids)"
    PROC_FOUND=1
  fi
done
[[ $PROC_FOUND -eq 0 ]] && ok "No suspicious processes found"

# ════════════════════════════════════════════════════════════
section "7 · Network — Active Connections to C2"
# ════════════════════════════════════════════════════════════
NET_OUT=""
if command -v ss &>/dev/null;       then NET_OUT=$(ss -tnp 2>/dev/null || true)
elif command -v netstat &>/dev/null; then NET_OUT=$(netstat -an 2>/dev/null || true)
fi

NET_FOUND=0
# IPs only — domain names do not appear in ss/netstat output (only resolved IPs do).
# Use -Fw (fixed-string + whole-word) to prevent partial-octet false positives.
# C2 domain resolution is checked separately in section 8.
for ioc in "$C2_IP" "$C2_IP2"; do
  if echo "$NET_OUT" | grep -qFw "$ioc"; then
    alert "Active connection to C2: $ioc"
    NET_FOUND=1
  fi
done

# Port 8000 (WAVESHAPER.V2 beacon port)
PORT8000=$(echo "$NET_OUT" | grep -E ':8000\s' || true)
if [[ -n "$PORT8000" ]]; then
  warn "Active connection on port 8000 — manual review:"
  echo "$PORT8000"
  NET_FOUND=1
fi
[[ $NET_FOUND -eq 0 ]] && ok "No active C2 connections found"

# ════════════════════════════════════════════════════════════
section "8 · DNS Indicators"
# ════════════════════════════════════════════════════════════
if grep -q "$C2_DOMAIN" /etc/hosts 2>/dev/null; then
  warn "$C2_DOMAIN entry in /etc/hosts (already blocked, or suspicious)"
fi
if command -v host &>/dev/null; then
  resolved=$(host "$C2_DOMAIN" 2>/dev/null | grep "has address" || true)
  if echo "$resolved" | grep -q "$C2_IP"; then
    warn "C2 domain $C2_DOMAIN resolves — add to firewall/DNS blocklist"
  fi
fi
ok "DNS check complete"

# ════════════════════════════════════════════════════════════
section "9 · Shell History — Past Installs of Compromised Versions"
# ════════════════════════════════════════════════════════════
# Covers self-deleted malware: even if setup.js removed itself,
# the shell command that triggered the install may still be in history.
HIST_FOUND=0
HIST_FILES=()
while IFS= read -r -d '' f; do
  HIST_FILES+=("$f")
done < <(find /home /root -maxdepth 3 \
  \( -name ".bash_history" -o -name ".zsh_history" \
  -o -name ".sh_history"  -o -name ".history" \) \
  -print0 2>/dev/null)

for hf in "${HIST_FILES[@]}"; do
  # zsh stores timestamps as ": 1234567890:0;command" — strip them
  matches=$(grep -aE "axios.*(1\.14\.1|0\.30\.4)|plain-crypto-js" "$hf" \
            | sed 's/^: [0-9]*:[0-9]*;//' 2>/dev/null || true)
  if [[ -n "$matches" ]]; then
    alert "Compromised package referenced in shell history: $hf"
    echo "$matches" | head -10 | while IFS= read -r line; do
      echo -e "    ${RED}→${RESET} $line"
    done
    HIST_FOUND=1
  fi
done
[[ $HIST_FOUND -eq 0 ]] && ok "No compromised versions found in shell histories"

# ════════════════════════════════════════════════════════════
section "10 · npm Logs — Install Window (2026-03-31 00:21–03:20 UTC)"
# ════════════════════════════════════════════════════════════
# Attack window: 00:21 to 03:20 UTC on March 31 2026.
# Any npm install that ran during this window is suspicious even
# if the lockfile was later cleaned up by the malware.
LOG_FOUND=0
NPM_LOG_DIRS=()
for homedir in /home/* /root; do
  [[ -d "$homedir/.npm/_logs" ]] && NPM_LOG_DIRS+=("$homedir/.npm/_logs")
done

for logdir in "${NPM_LOG_DIRS[@]}"; do
  log "Checking npm logs: $logdir"
  # Logs named YYYY-MM-DDTHH-MM-SS-* — look for March 31 00:xx to 03:xx UTC
  while IFS= read -r -d '' lf; do
    alert "npm install log inside attack window: $lf"
    # Check if it mentions axios or plain-crypto-js
    hits=$(grep -aE "axios|plain-crypto-js" "$lf" 2>/dev/null | head -5 || true)
    if [[ -n "$hits" ]]; then
      echo "$hits" | while IFS= read -r line; do
        echo -e "    ${RED}→${RESET} $line"
      done
    fi
    LOG_FOUND=1
  done < <(find "$logdir" -maxdepth 1 \
    -name "2026-03-31T0[0-3]-*" -print0 2>/dev/null)

  # Also scan all logs for plain-crypto-js regardless of time.
  # Filter out lines where the package name appears only as a query argument
  # (e.g. "npm list plain-crypto-js") to avoid false positives from this
  # script's own section-4 invocation being recorded in the debug log.
  while IFS= read -r -d '' lf; do
    hits=$(grep -aE "plain-crypto-js|axios.*(1\.14\.1|0\.30\.4)" "$lf" 2>/dev/null \
           | grep -vE "argv.*\"list\"|title.*npm list" || true)
    if [[ -n "$hits" ]]; then
      alert "Compromised package referenced in npm log: $lf"
      LOG_FOUND=1
    fi
  done < <(find "$logdir" -maxdepth 1 -name "*.log" -print0 2>/dev/null)
done

[[ $LOG_FOUND -eq 0 ]] && ok "No suspicious npm install logs found"

# ════════════════════════════════════════════════════════════
section "11 · Historical C2 Connections in System Logs"
# ════════════════════════════════════════════════════════════
# Covers past C2 comms that are no longer active.
C2_LOG_FOUND=0
LOG_SEARCH_PATHS=()
while IFS= read -r -d '' f; do
  LOG_SEARCH_PATHS+=("$f")
done < <(find /var/log -maxdepth 3 -type f \
  \( -name "*.log" -o -name "syslog" -o -name "messages" \
  -o -name "ufw.log" -o -name "kern.log" \
  -o -name "auth.log" -o -name "firewalld" \) \
  -print0 2>/dev/null)

for lf in "${LOG_SEARCH_PATHS[@]}"; do
  # Use -wE with escaped dots for IPs (prevents partial-octet matches);
  # use -F for domain (literal string match, domains can appear in text logs).
  if grep -wEq "$C2_IP_RE|$C2_IP2_RE" "$lf" 2>/dev/null || \
     grep -qF  "$C2_DOMAIN"            "$lf" 2>/dev/null; then
    alert "C2 indicator found in system log: $lf"
    { grep -wE "$C2_IP_RE|$C2_IP2_RE" "$lf" 2>/dev/null
      grep -F  "$C2_DOMAIN"            "$lf" 2>/dev/null; } \
      | head -5 | while IFS= read -r line; do
      echo -e "    ${RED}→${RESET} $line"
    done
    C2_LOG_FOUND=1
  fi
done

# Also check journald if available.
# --since anchored to 2026-03-30 (day before attack) to catch pre-staging activity.
if command -v journalctl &>/dev/null; then
  jmatches=$(journalctl --since "2026-03-30" --no-pager 2>/dev/null \
    | grep -wE "$C2_IP_RE|$C2_IP2_RE" || true)
  jmatches+=$(journalctl --since "2026-03-30" --no-pager 2>/dev/null \
    | grep -F "$C2_DOMAIN" || true)
  if [[ -n "$jmatches" ]]; then
    alert "C2 indicator found in journald:"
    echo "$jmatches" | head -5 | while IFS= read -r line; do
      echo -e "    ${RED}→${RESET} $line"
    done
    C2_LOG_FOUND=1
  fi
fi

[[ $C2_LOG_FOUND -eq 0 ]] && ok "No historical C2 connections in system logs"

# ════════════════════════════════════════════════════════════
section "12 · Persistence Mechanisms"
# ════════════════════════════════════════════════════════════
# WAVESHAPER.V2 can execute arbitrary commands — check for
# any persistence it may have planted even after self-cleanup.
PERSIST_FOUND=0

# Shell init files
INIT_FILES=()
while IFS= read -r -d '' f; do
  INIT_FILES+=("$f")
done < <(find /home /root -maxdepth 3 \
  \( -name ".bashrc" -o -name ".zshrc" -o -name ".profile" \
  -o -name ".bash_profile" -o -name ".zprofile" \
  -o -name ".bash_login" \) -print0 2>/dev/null)

PERSIST_PATTERN="sfrclak|plain-crypto|act\.mond|ld\.py|6202033|WAVESHAPER|MicrosoftUpdate"
for f in "${INIT_FILES[@]}"; do
  if grep -qaE "$PERSIST_PATTERN" "$f" 2>/dev/null; then
    alert "Suspicious entry in shell init file: $f"
    grep -aE "$PERSIST_PATTERN" "$f" | while IFS= read -r line; do
      echo -e "    ${RED}→${RESET} $line"
    done
    PERSIST_FOUND=1
  fi
done

# User crontabs
while IFS= read -r user; do
  ctab=$(crontab -u "$user" -l 2>/dev/null || true)
  if echo "$ctab" | grep -qaE "$PERSIST_PATTERN"; then
    alert "Suspicious crontab entry for user: $user"
    echo "$ctab" | grep -aE "$PERSIST_PATTERN" | while IFS= read -r line; do
      echo -e "    ${RED}→${RESET} $line"
    done
    PERSIST_FOUND=1
  fi
done < <(awk -F: '$3 >= 0 && $3 < 65534 {print $1}' /etc/passwd)

# System cron directories
for crondir in /etc/cron.d /etc/cron.daily /etc/cron.hourly \
               /etc/cron.weekly /var/spool/cron /var/spool/cron/crontabs; do
  [[ -d "$crondir" ]] || continue
  while IFS= read -r -d '' cf; do
    if grep -qaE "$PERSIST_PATTERN" "$cf" 2>/dev/null; then
      alert "Suspicious entry in cron file: $cf"
      PERSIST_FOUND=1
    fi
  done < <(find "$crondir" -maxdepth 1 -type f -print0 2>/dev/null)
done

# systemd user units
while IFS= read -r -d '' unit; do
  if grep -qaE "$PERSIST_PATTERN" "$unit" 2>/dev/null; then
    alert "Suspicious systemd unit: $unit"
    grep -aE "$PERSIST_PATTERN" "$unit" | while IFS= read -r line; do
      echo -e "    ${RED}→${RESET} $line"
    done
    PERSIST_FOUND=1
  fi
done < <(find /home /root /etc/systemd /usr/lib/systemd -maxdepth 5 \
  -name "*.service" -o -name "*.timer" 2>/dev/null | tr '\n' '\0' \
  | xargs -0 grep -laE "$PERSIST_PATTERN" 2>/dev/null \
  | tr '\n' '\0')

# git hooks — can re-trigger malicious installs on next pull/commit
while IFS= read -r -d '' hook; do
  if grep -qaE "$PERSIST_PATTERN" "$hook" 2>/dev/null; then
    alert "Suspicious git hook: $hook"
    grep -aE "$PERSIST_PATTERN" "$hook" | while IFS= read -r line; do
      echo -e "    ${RED}→${RESET} $line"
    done
    PERSIST_FOUND=1
  fi
done < <(find /home /root /srv /opt /var/www /code /projects /workspace /app /apps \
  -maxdepth 10 -path "*/.git/hooks/*" -type f -print0 2>/dev/null)

# npm postinstall / install / preinstall scripts in package.json
# Malware may have planted a lifecycle hook to re-download itself on next install.
while IFS= read -r -d '' pkg; do
  if grep -qaE '"(pre|post)?install"\s*:\s*"[^"]*'"($PERSIST_PATTERN|$C2_DOMAIN)" "$pkg" 2>/dev/null; then
    alert "Suspicious npm lifecycle script in: $pkg"
    grep -aE '"(pre|post)?install"' "$pkg" | while IFS= read -r line; do
      echo -e "    ${RED}→${RESET} $line"
    done
    PERSIST_FOUND=1
  fi
done < <(find /home /root /srv /opt /var/www /code /projects /workspace /app /apps \
  \( -path "*/node_modules" -o -path "*/.git" -o -path "*/.cache" \) -prune \
  -o -name "package.json" -print0 2>/dev/null)

# macOS LaunchAgents / LaunchDaemons (launchd persistence)
if [[ "$OS" == "Darwin" ]]; then
  for launchdir in /Library/LaunchAgents /Library/LaunchDaemons \
                   /System/Library/LaunchAgents /System/Library/LaunchDaemons; do
    [[ -d "$launchdir" ]] || continue
    while IFS= read -r -d '' plist; do
      if grep -qaE "$PERSIST_PATTERN" "$plist" 2>/dev/null; then
        alert "Suspicious launchd plist: $plist"
        grep -aE "$PERSIST_PATTERN" "$plist" | while IFS= read -r line; do
          echo -e "    ${RED}→${RESET} $line"
        done
        PERSIST_FOUND=1
      fi
    done < <(find "$launchdir" -maxdepth 1 -name "*.plist" -print0 2>/dev/null)
  done
  # User LaunchAgents for all home dirs
  while IFS= read -r homedir; do
    [[ -d "$homedir/Library/LaunchAgents" ]] || continue
    while IFS= read -r -d '' plist; do
      if grep -qaE "$PERSIST_PATTERN" "$plist" 2>/dev/null; then
        alert "Suspicious user launchd plist: $plist"
        grep -aE "$PERSIST_PATTERN" "$plist" | while IFS= read -r line; do
          echo -e "    ${RED}→${RESET} $line"
        done
        PERSIST_FOUND=1
      fi
    done < <(find "$homedir/Library/LaunchAgents" -maxdepth 1 \
      -name "*.plist" -print0 2>/dev/null)
  done < <(awk -F: '$3 >= 500 && $3 < 65534 {print $6}' /etc/passwd | sort -u)
fi

[[ $PERSIST_FOUND -eq 0 ]] && ok "No suspicious persistence mechanisms found"

# ════════════════════════════════════════════════════════════
section "13 · Docker — Containers & Images"
# ════════════════════════════════════════════════════════════
if ! command -v docker &>/dev/null; then
  log "Docker not found — skipping"
else
  DOCKER_FOUND=0

  # ── 13a: Running containers via docker exec ──────────────
  log "Checking running containers..."
  while IFS= read -r container_id; do
    name=$(docker inspect --format '{{.Name}}' "$container_id" 2>/dev/null | tr -d '/')

    # Check for plain-crypto-js in node_modules
    pc=$(docker exec "$container_id" \
      find / -path "*/node_modules/plain-crypto-js" -maxdepth 10 \
      2>/dev/null | head -5 || true)
    if [[ -n "$pc" ]]; then
      alert "plain-crypto-js in running container [$name]: $pc"
      DOCKER_FOUND=1
    fi

    # Check lockfiles for compromised axios
    while IFS= read -r lockfile; do
      [[ -z "$lockfile" ]] && continue
      result=$(docker exec "$container_id" \
        grep -l "\"axios\"" "$lockfile" 2>/dev/null || true)
      if [[ -n "$result" ]]; then
        ver=$(docker exec "$container_id" \
          grep -A2 '"axios"' "$lockfile" 2>/dev/null \
          | grep '"version"' \
          | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
        if [[ -n "$ver" ]] && version_is_bad "$ver"; then
          alert "Compromised axios $ver in container [$name]: $lockfile"
          DOCKER_FOUND=1
        fi
      fi
    done < <(docker exec "$container_id" \
      find / \( -path "*/\.git" -o -path "*/.cache" \) -prune \
      -o \( -name "package-lock.json" \
         -o -name "yarn.lock" \
         -o -name "pnpm-lock.yaml" \) -print \
      2>/dev/null || true)

    # Check for backdoor artifacts
    for artifact in \
      "/Library/Caches/com.apple.act.mond" \
      "/tmp/ld.py" \
      "/tmp/6202033" \
      "/tmp/6202033.ps1"
    do
      exists=$(docker exec "$container_id" \
        test -f "$artifact" && echo "yes" || true 2>/dev/null)
      if [[ "$exists" == "yes" ]]; then
        alert "Backdoor artifact in container [$name]: $artifact"
        DOCKER_FOUND=1
      fi
    done

    # Check for C2 connections from within the container (IPs only, not domain)
    c2_conn=$(docker exec "$container_id" \
      sh -c "ss -tnp 2>/dev/null || netstat -an 2>/dev/null" \
      | grep -wE "$C2_IP_RE|$C2_IP2_RE" || true)
    if [[ -n "$c2_conn" ]]; then
      alert "Active C2 connection inside container [$name]"
      echo "$c2_conn" | while IFS= read -r line; do
        echo -e "    ${RED}→${RESET} $line"
      done
      DOCKER_FOUND=1
    fi

    # Scan container log directories for WAVESHAPER.V2 User-Agent and C2 indicators
    c2_log_hits=$(docker exec "$container_id" \
      sh -c 'find /var/log /tmp /app /usr/src/app /home -maxdepth 5 \
             \( -name "*.log" -o -name "access.log" -o -name "*.txt" \) 2>/dev/null \
             | xargs grep -liE "msie 8\.0.*trident|'"$C2_IP"'|'"$C2_IP2"'|'"$C2_DOMAIN"'" \
             2>/dev/null | head -5' 2>/dev/null || true)
    if [[ -n "$c2_log_hits" ]]; then
      alert "C2/UA indicator found in container [$name] log files:"
      echo "$c2_log_hits" | while IFS= read -r line; do
        echo -e "    ${RED}→${RESET} $line"
      done
      DOCKER_FOUND=1
    fi

    # Check for suspicious running processes inside the container
    for proc in "ld.py" "act.mond" "6202033" "setup.js"; do
      procs=$(docker exec "$container_id" \
        sh -c "ps aux 2>/dev/null | grep -v grep | grep '$proc'" \
        2>/dev/null || true)
      if [[ -n "$procs" ]]; then
        alert "Suspicious process in running container [$name]: $proc"
        DOCKER_FOUND=1
      fi
    done

    # Check installed axios version via node_modules/axios/package.json
    while IFS= read -r pkg_json; do
      [[ -z "$pkg_json" ]] && continue
      ver=$(docker exec "$container_id" \
        grep '"version"' "$pkg_json" 2>/dev/null \
        | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
      if [[ -n "$ver" ]] && version_is_bad "$ver"; then
        alert "Compromised axios $ver installed in container [$name]: $pkg_json"
        DOCKER_FOUND=1
      fi
    done < <(docker exec "$container_id" \
      find / -path "*/node_modules/axios/package.json" -maxdepth 12 \
      2>/dev/null || true)

    [[ $DOCKER_FOUND -eq 0 ]] && ok "Container [$name] — clean"

  done < <(docker ps -q 2>/dev/null)

  # ── 13b: Stopped containers via overlay2 filesystem ──────
  log "Checking stopped container filesystems (overlay2)..."
  OVERLAY_BASE="/var/lib/docker/overlay2"

  if [[ -d "$OVERLAY_BASE" ]]; then
    # Get overlay2 IDs for ALL containers (running + stopped)
    while IFS= read -r container_id; do
      name=$(docker inspect --format '{{.Name}}' "$container_id" \
             2>/dev/null | tr -d '/')
      status=$(docker inspect --format '{{.State.Status}}' \
               "$container_id" 2>/dev/null)

      # Only process stopped/exited containers here
      # (running ones were already handled above)
      [[ "$status" == "running" ]] && continue

      # Get the merged filesystem path from overlay2
      merged=$(docker inspect \
        --format '{{.GraphDriver.Data.MergedDir}}' \
        "$container_id" 2>/dev/null || true)

      # Fallback: find the upperdir
      if [[ -z "$merged" || ! -d "$merged" ]]; then
        upper=$(docker inspect \
          --format '{{.GraphDriver.Data.UpperDir}}' \
          "$container_id" 2>/dev/null || true)
        merged="$upper"
      fi

      [[ -z "$merged" || ! -d "$merged" ]] && continue

      log "Scanning stopped container [$name] at: $merged"

      # Scan for plain-crypto-js
      pc=$(find "$merged" -path "*/node_modules/plain-crypto-js" \
           -maxdepth 12 2>/dev/null | head -5 || true)
      if [[ -n "$pc" ]]; then
        alert "plain-crypto-js in stopped container [$name]: $pc"
        DOCKER_FOUND=1
      fi

      # Scan lockfiles
      while IFS= read -r -d '' lf; do
        if grep -q "plain-crypto-js" "$lf" 2>/dev/null; then
          alert "plain-crypto-js in stopped container [$name] lockfile: $lf"
          DOCKER_FOUND=1
        fi
        if grep -q '"axios"' "$lf" 2>/dev/null; then
          ver=$(grep -A2 '"axios"' "$lf" | grep '"version"' \
                | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
          if [[ -n "$ver" ]] && version_is_bad "$ver"; then
            alert "Compromised axios $ver in stopped container [$name]: $lf"
            DOCKER_FOUND=1
          fi
        fi
      done < <(find "$merged" \
        \( -path "*/.git" -o -path "*/.cache" \) -prune \
        -o \( -name "package-lock.json" \
           -o -name "yarn.lock" \
           -o -name "pnpm-lock.yaml" \) -print0 2>/dev/null)

      # Check for backdoor artifacts in stopped container filesystem
      for artifact in \
        "Library/Caches/com.apple.act.mond" \
        "tmp/ld.py" \
        "tmp/6202033" \
        "tmp/6202033.ps1"
      do
        if [[ -f "$merged/$artifact" ]]; then
          alert "Backdoor artifact in stopped container [$name]: /$artifact"
          DOCKER_FOUND=1
        fi
      done

      # Check installed axios version via node_modules/axios/package.json
      while IFS= read -r -d '' pkg_json; do
        ver=$(grep '"version"' "$pkg_json" 2>/dev/null \
              | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
        if [[ -n "$ver" ]] && version_is_bad "$ver"; then
          alert "Compromised axios $ver installed in stopped container [$name]: $pkg_json"
          DOCKER_FOUND=1
        fi
      done < <(find "$merged" -path "*/node_modules/axios/package.json" \
        -maxdepth 14 -print0 2>/dev/null)

      [[ $DOCKER_FOUND -eq 0 ]] && ok "Stopped container [$name] — clean"

    done < <(docker ps -aq 2>/dev/null)
  else
    if [[ $EUID -ne 0 ]]; then
      warn "overlay2 dir not accessible (permission denied) — re-run with sudo -E to scan stopped containers"
    else
      warn "overlay2 dir not found — stopped container scan skipped"
    fi
  fi

  # ── 13c: Docker images ────────────────────────────────────
  if [[ $SCAN_DOCKER_IMAGES -eq 0 ]]; then
    log "Image scan skipped by default — pass --scan-docker-images to enable"
  else
  log "Checking Docker images..."
  while IFS= read -r image_id; do
    IMG_FOUND=0
    image_name=$(docker inspect --format \
      '{{index .RepoTags 0}}' "$image_id" 2>/dev/null || echo "$image_id")

    # Spin up a temporary read-only container and scan
    pc=$(docker run --rm --entrypoint="" "$image_id" \
      find / -path "*/node_modules/plain-crypto-js" -maxdepth 10 \
      2>/dev/null | head -3 || true)
    if [[ -n "$pc" ]]; then
      alert "plain-crypto-js baked into image [$image_name]: $pc"
      IMG_FOUND=1
      DOCKER_FOUND=1
    fi

    ax=$(docker run --rm --entrypoint="" "$image_id" \
      sh -c 'find / \( -name "package-lock.json" -o -name "yarn.lock" \
             -o -name "pnpm-lock.yaml" \) -maxdepth 10 2>/dev/null \
             | xargs grep -lE "\"axios\"|axios@[0-9]" 2>/dev/null \
             | head -5' 2>/dev/null || true)
    if [[ -n "$ax" ]]; then
      while IFS= read -r lf; do
        ver=$(docker run --rm --entrypoint="" "$image_id" \
          sh -c "grep -A2 '\"axios\"' $lf | grep '\"version\"'" \
          2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
        if [[ -n "$ver" ]] && version_is_bad "$ver"; then
          alert "Compromised axios $ver in image [$image_name] lockfile: $lf"
          IMG_FOUND=1
          DOCKER_FOUND=1
        fi
      done <<< "$ax"
    fi

    # Check installed axios version via node_modules/axios/package.json
    ax_pkg=$(docker run --rm --entrypoint="" "$image_id" \
      sh -c 'find / -path "*/node_modules/axios/package.json" \
             -maxdepth 12 2>/dev/null | head -5' 2>/dev/null || true)
    if [[ -n "$ax_pkg" ]]; then
      while IFS= read -r pkg_json; do
        ver=$(docker run --rm --entrypoint="" "$image_id" \
          sh -c "grep '\"version\"' '$pkg_json'" 2>/dev/null \
          | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
        if [[ -n "$ver" ]] && version_is_bad "$ver"; then
          alert "Compromised axios $ver installed in image [$image_name]: $pkg_json"
          IMG_FOUND=1
          DOCKER_FOUND=1
        fi
      done <<< "$ax_pkg"
    fi

    # Check /etc/hosts inside image for baked-in C2 entries
    hosts_hit=$(docker run --rm --entrypoint="" "$image_id" \
      grep -F "$C2_DOMAIN" /etc/hosts 2>/dev/null || true)
    if [[ -n "$hosts_hit" ]]; then
      alert "C2 domain in /etc/hosts inside image [$image_name]"
      echo "$hosts_hit" | while IFS= read -r line; do
        echo -e "    ${RED}→${RESET} $line"
      done
      IMG_FOUND=1
      DOCKER_FOUND=1
    fi

    [[ $IMG_FOUND -eq 0 ]] && ok "Image [$image_name] — clean"

  done < <(docker images -q 2>/dev/null | sort -u)

  [[ $DOCKER_FOUND -eq 0 ]] && ok "All Docker containers and images clean"
  fi  # end --scan-docker-images guard
fi

# ════════════════════════════════════════════════════════════
section "14 · WAVESHAPER.V2 Beacon User-Agent in Logs"
# ════════════════════════════════════════════════════════════
UA_PATTERN="msie 8.0; windows nt 5.1; trident/4.0"
UA_FOUND=0
for logdir in /var/log /tmp "$HOME/Library/Logs"; do
  [[ -d "$logdir" ]] || continue
  while IFS= read -r -d '' f; do
    if grep -qil "$UA_PATTERN" "$f" 2>/dev/null; then
      alert "WAVESHAPER.V2 User-Agent in log: $f"
      UA_FOUND=1
    fi
  done < <(find "$logdir" -maxdepth 4 -type f \
    \( -name "*.log" -o -name "*.txt" \) -print0 2>/dev/null)
done
[[ $UA_FOUND -eq 0 ]] && ok "No WAVESHAPER.V2 User-Agent in logs"

# ════════════════════════════════════════════════════════════
section "15 · Deep Hash Scan (--deep-scan)"
# ════════════════════════════════════════════════════════════
if [[ $DEEP_SCAN -eq 0 ]]; then
  log "Skipped — pass --deep-scan to enable hash-based file discovery"
else
  # Build hash → label lookup table (bash 4+ associative array)
  declare -A KNOWN_HASHES=(
    ["$HASH_PLAIN_CRYPTO_TGZ"]="plain-crypto-js tarball"
    ["$HASH_SETUP_JS"]="setup.js (SILKBELL dropper)"
    ["$HASH_WAVESHAPER_LINUX"]="WAVESHAPER.V2 Linux"
    ["$HASH_WAVESHAPER_MACOS"]="WAVESHAPER.V2 macOS"
    ["$HASH_WAVESHAPER_WIN"]="WAVESHAPER.V2 Windows Stage 1"
    ["$HASH_SYSTEM_BAT"]="system.bat"
  )

  # ── Scan roots ───────────────────────────────────────────
  # 1. Temp dirs — primary malware drop zones
  HASH_ROOTS=("/tmp" "/var/tmp")
  [[ -d "/dev/shm" ]] && HASH_ROOTS+=("/dev/shm")

  # 2. npm cache dirs (already enumerated in section 2)
  for c in "${CACHE_DIRS[@]}"; do
    [[ -d "$c" ]] && HASH_ROOTS+=("$c")
  done

  # 3. Home dirs — scripts and executables only, node_modules excluded
  while IFS= read -r homedir; do
    [[ -d "$homedir" ]] && HASH_ROOTS+=("$homedir")
  done < <(awk -F: '$3 >= 1000 && $3 < 65534 {print $6}' /etc/passwd | sort -u)
  [[ -d "/root" ]] && HASH_ROOTS+=("/root")

  log "Hashing files in ${#HASH_ROOTS[@]} root(s) — this may take a moment..."
  HASHED=0
  HASH_FOUND=0

  while IFS= read -r -d '' f; do
    [[ -f "$f" ]] || continue
    got=$(sha256 "$f")
    [[ -z "$got" ]] && continue
    HASHED=$((HASHED+1))
    if [[ -n "${KNOWN_HASHES[$got]+x}" ]]; then
      alert "Hash match — ${KNOWN_HASHES[$got]}: $f  [$got]"
      HASH_FOUND=1
    fi
  done < <(find "${HASH_ROOTS[@]}" \
    \( -path "*/node_modules" -o -path "*/.git" -o -path "*/.cache" \) -prune \
    -o \( -name "*.tgz" -o -name "*.js"  -o -name "*.py" \
       -o -name "*.sh"  -o -name "*.bat" -o -name "*.ps1" \
       -o -perm /111 \) \
    -type f -print0 2>/dev/null)

  log "Files hashed: $HASHED"
  [[ $HASH_FOUND -eq 0 ]] && ok "No IOC hash matches found"
fi

# ════════════════════════════════════════════════════════════
#  SUMMARY
# ════════════════════════════════════════════════════════════
echo ""
echo -e "${BOLD}════════════════════════════════════════════════════════${RESET}"
echo -e "${BOLD}  SCAN SUMMARY${RESET}"
echo -e "${BOLD}════════════════════════════════════════════════════════${RESET}"
echo -e "  npm binaries found : ${#NPM_BINS[@]}"
echo -e "  Cache dirs scanned : ${#CACHE_DIRS[@]}"
echo -e "  Lockfiles scanned  : $LOCKFILES_FOUND"
if [[ $DEEP_SCAN -eq 1 ]]; then
echo -e "  Files hashed       : $HASHED"
fi
echo -e "  Alerts  (HIGH)     : ${RED}${BOLD}$FINDINGS${RESET}"
echo -e "  Warnings (MEDIUM)  : ${YELLOW}$WARNINGS${RESET}"
echo ""

if [[ $FINDINGS -gt 0 ]]; then
  echo -e "${RED}${BOLD}  ⚠ COMPROMISE INDICATORS FOUND — IMMEDIATE ACTION REQUIRED${RESET}"
  echo ""
  echo -e "  1. Isolate this machine from the network now"
  echo -e "  2. Rotate ALL credentials, tokens & API keys"
  echo -e "  3. Block C2:  $C2_DOMAIN  /  $C2_IP  /  $C2_IP2"
  echo -e "  4. Downgrade axios:  npm install axios@1.14.0"
  echo -e "  5. Clear all caches: npm cache clean --force"
  echo -e "  6. Restore from a known-good snapshot if possible"
elif [[ $WARNINGS -gt 0 ]]; then
  echo -e "${YELLOW}  ⚠ Warnings found — manual review recommended${RESET}"
  echo -e "  Pin axios ≤ 1.14.0 / ≤ 0.30.3 as a precaution"
  echo -e "  Run: npm cache clean --force"
else
  echo -e "${GREEN}${BOLD}  ✓ No indicators of compromise detected${RESET}"
  echo -e "  Recommendation: pin axios ≤ 1.14.0 / ≤ 0.30.3 in all lockfiles"
fi

echo ""
echo -e "  Domains/IPs to block in firewall/DNS:"
echo -e "    $C2_DOMAIN  |  $C2_IP  |  $C2_IP2"
echo -e "${BOLD}════════════════════════════════════════════════════════${RESET}"
echo ""
