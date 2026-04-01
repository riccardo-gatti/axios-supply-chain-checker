# axios-supply-chain-checker

A forensic shell script to detect indicators of compromise (IOCs) from the **UNC1069 / WAVESHAPER.V2** supply chain attack that targeted the `axios` npm package on March 31, 2026.

> Based on the [Google Threat Intelligence Group advisory](https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package) published 2026-03-31.

---

## Background

On March 31, 2026 (00:21–03:20 UTC), a North Korea-nexus threat actor (UNC1069) compromised the npm maintainer account for `axios` — the most popular JavaScript HTTP library with over 100 million weekly downloads — and introduced a malicious dependency called `plain-crypto-js` into versions **1.14.1** and **0.30.4**.

The malicious dependency deployed the **WAVESHAPER.V2** backdoor across Windows, macOS, and Linux, capable of:
- Exfiltrating system information and credentials
- Enumerating the file system
- Executing arbitrary in-memory payloads (PE injection)
- Establishing persistent access

The malware self-destructs after execution, making forensic detection non-trivial.

**Compromised versions:** `axios@1.14.1`, `axios@0.30.4`  
**Safe versions:** `axios@1.14.0` or earlier, `axios@0.30.3` or earlier

---

## What the Script Checks

| # | Section | Description |
|---|---|---|
| 1 | npm binary discovery | Finds all npm installs including nvm and volta across all users (fnm not yet covered) |
| 2 | npm caches | Scans all npm cache dirs for `plain-crypto-js` tarballs |
| 3 | Lockfiles | Recursively scans all `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` across the entire system |
| 4 | Global packages | Checks global npm packages for all installed node versions |
| 5 | Backdoor artifacts | Looks for WAVESHAPER.V2 files on disk (`/Library/Caches/com.apple.act.mond`, `/tmp/ld.py`, etc.) |
| 6 | Running processes | Detects active malicious process names |
| 7 | Active network connections | Checks live socket connections to C2 IPs (exact word-boundary matching) and port 8000 beacon activity; C2 domain resolution is checked separately in section 8 |
| 8 | DNS indicators | Checks `/etc/hosts`, DNS cache, and C2 domain resolution |
| 9 | Shell history | Finds past installs of compromised versions even after self-deletion |
| 10 | npm install logs | Checks `~/.npm/_logs/` for activity during the attack window |
| 11 | Historical C2 in logs | Searches system logs and journald for past C2 connections |
| 12 | Persistence mechanisms | Shell init files, crontabs (user + system), systemd units, **git hooks** (`.git/hooks/`), **npm lifecycle scripts** (`postinstall`/`install`/`preinstall` in `package.json`), **macOS launchd** (`LaunchAgents`/`LaunchDaemons` — Darwin only) |
| 13 | Docker containers & images | Per running container: `plain-crypto-js` in node_modules, compromised axios in lockfiles, installed `node_modules/axios/package.json` version, backdoor artifact paths, active C2 connections, suspicious processes, **log files scanned for C2 IPs and WAVESHAPER.V2 User-Agent**. Per stopped container (overlay2): same file-based checks including backdoor artifacts and installed axios. Per image *(requires `--scan-docker-images`, skipped by default)*: `plain-crypto-js`, all lockfile types, installed axios version, **`/etc/hosts` checked for baked-in C2 entries** |
| 14 | Beacon User-Agent | Detects WAVESHAPER.V2's hardcoded User-Agent in log files |
| 15 | Deep hash scan *(optional)* | Computes SHA256 on files in `/tmp`, `/var/tmp`, npm caches, and home dirs; matches against all 6 known IOC hashes — catches renamed malware that path-based checks miss. Enabled with `--deep-scan` |

### Known Limitations

- **In-memory payloads** (`peinject`): If WAVESHAPER.V2 executed a payload entirely in RAM, no disk artifact exists and no section of this script will detect it. **A full system reboot is the only way to evict an in-memory payload.** Once the scan reports no persistence (section 12) and no active C2 connections (section 7), reboot the machine as the final cleanup step to ensure nothing lingers in RAM.
- **Self-deletion**: The malware removes `setup.js` and reverts `package.json` after execution. Sections 9–11 are specifically designed to detect traces left behind even after this cleanup.
- **Custom persistence**: `runscript` and `peinject` can plant persistence with arbitrary filenames. Section 12 covers all known IOC patterns but cannot detect fully custom implants.
- **fnm not covered**: Node version managers installed via [fnm](https://github.com/Schniz/fnm) are not discovered. If your environment uses fnm, manually check `~/.local/share/fnm/node-versions/*/installation/bin/npm` or run the relevant npm binary directly.
- **npm log false positive (mitigated)**: Running this script causes npm to write a debug log containing `plain-crypto-js` (from the section 4 `npm list` query). Section 10 filters out lines where the package name appears only as a list/query argument so that the script's own audit log is not flagged as a hit.
- **C2 domain not in socket output**: `sfrclak.com` is checked via DNS resolution (section 8) and text log grep (section 11), but not in `ss`/`netstat` output — domain names do not appear there. Only IPs are checked for live socket connections.

---

## Requirements

- Linux or macOS
- `bash` 4.0+
- `sudo` access recommended for full system scan
- Docker (optional) — required only for container/image scanning
- No external dependencies — uses only standard system tools (`find`, `grep`, `ss`/`netstat`, `journalctl`, `pgrep`, `docker`)

---

## Usage

### Clone the repository

```bash
git clone https://github.com/riccardo-gatti/axios-supply-chain-checker
cd axios-supply-chain-checker
```

### Make the script executable

```bash
chmod +x axios-supply-chain-checker.sh
```

### Run (recommended: with sudo for full system access)

```bash
sudo -E ./axios-supply-chain-checker.sh
```

> The `-E` flag preserves your user environment so the script can locate nvm-managed npm installations alongside system paths. `sudo` is also required to access Docker's `overlay2` filesystem for stopped container scanning.

### Run as current user only (no sudo)

```bash
./axios-supply-chain-checker.sh
```

Without `sudo`, directories belonging to other users will be silently skipped.

### Enable Docker image scanning (section 13c)

Image scanning is skipped by default because it spins up a temporary read-only container per image and can be slow with many large images. Pass `--scan-docker-images` to enable it:

```bash
sudo -E ./axios-supply-chain-checker.sh --scan-docker-images
```

Running containers (13a) and stopped container filesystems (13b) are always scanned — `--scan-docker-images` only controls the per-image spin-up.

### Enable deep hash scan (section 15)

Hash-based file discovery computes SHA256 on every relevant file in `/tmp`, `/var/tmp`, npm caches, and home directories, then matches against all 6 known IOC hashes. This catches **renamed malware** that path-based checks miss. It is disabled by default and scoped to avoid slowness (excludes `node_modules`, `.git`, `.cache`):

```bash
sudo -E ./axios-supply-chain-checker.sh --deep-scan
```

All optional flags can be combined:

```bash
sudo -E ./axios-supply-chain-checker.sh --deep-scan --scan-docker-images
```

### Help

```bash
./axios-supply-chain-checker.sh --help
```

---

## Understanding the Output

```
[*]  Informational — scan progress
[✓]  Clean — no threat found
[!]  Warning — requires manual review
[✗]  ALERT — confirmed IOC, action required
```

### Example clean output
```
── SCAN SUMMARY ──
  npm binaries found : 1
  Cache dirs scanned : 1
  Lockfiles scanned  : 47
  Alerts  (HIGH)     : 0
  Warnings (MEDIUM)  : 0

  ✓ No indicators of compromise detected
  Recommendation: pin axios ≤ 1.14.0 / ≤ 0.30.3 in all lockfiles
```

With `--deep-scan`:
```
── SCAN SUMMARY ──
  npm binaries found : 1
  Cache dirs scanned : 1
  Lockfiles scanned  : 47
  Files hashed       : 312
  Alerts  (HIGH)     : 0
  Warnings (MEDIUM)  : 0

  ✓ No indicators of compromise detected
  Recommendation: pin axios ≤ 1.14.0 / ≤ 0.30.3 in all lockfiles
```

### If alerts are found

1. **Isolate** the machine from the network immediately
2. **Rotate** all credentials, API keys, and secrets accessible from this machine
3. **Block** C2 infrastructure in your firewall/DNS:
   - `sfrclak.com`
   - `142.11.206.73`
   - `23.254.167.216`
4. **Downgrade** axios: `npm install axios@1.14.0`
5. **Clear** all package caches: `npm cache clean --force`
6. **Restore** from a known-good snapshot if available
7. **Reboot** the machine — once disk artifacts and persistence are removed, a reboot evicts any in-memory payload that may still be running in RAM and cannot be detected by static scanning

---

## Indicators of Compromise (IOCs)

### Network

| Indicator | Type |
|---|---|
| `sfrclak.com` | C2 domain |
| `142.11.206.73` | C2 IP |
| `23.254.167.216` | Suspected UNC1069 infrastructure |
| Port `8000` | WAVESHAPER.V2 beacon port |
| UA: `mozilla/4.0 (compatible; msie 8.0; windows nt 5.1; trident/4.0)` | Hardcoded beacon User-Agent |

### Files

| File | SHA256 |
|---|---|
| `plain-crypto-js-4.2.1.tgz` | `58401c195fe0a6204b42f5f90995ece5fab74ce7c69c67a24c61a057325af668` |
| `setup.js` (SILKBELL dropper) | `e10b1fa84f1d6481625f741b69892780140d4e0e7769e7491e5f4d894c2e0e09` |
| WAVESHAPER.V2 Linux | `fcb81618bb15edfdedfb638b4c08a2af9cac9ecfa551af135a8402bf980375cf` |
| WAVESHAPER.V2 macOS | `92ff08773995ebc8d55ec4b8e1a225d0d1e51efa4ef88b8849d0071230c9645a` |
| WAVESHAPER.V2 Windows Stage 1 | `617b67a8e1210e4fc87c92d1d1da45a2f311c08d26e89b12307cf583c900d101` |
| `system.bat` | `f7d335205b8d7b20208fb3ef93ee6dc817905dc3ae0c10a0b164f4e7d07121cd` |

---

## Recommended Hardening (Post-Scan)

Regardless of scan results, apply these going forward:

**Pin axios in all projects**
```bash
# package.json — add an exact version
"dependencies": {
  "axios": "1.14.0"
}

# Regenerate lockfile
npm install
```

**Block C2 at the DNS/firewall level**
```bash
# /etc/hosts quick block
echo "0.0.0.0 sfrclak.com" | sudo tee -a /etc/hosts
```

**Enable npm audit in CI/CD**
```bash
npm audit --audit-level=high
```

**Consider private npm registry mirroring** so your builds only pull from versions you have explicitly approved.

---

## References

- [Google Threat Intelligence Group Advisory](https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package)
- [Wiz Blog — Axios NPM Distribution Compromised](https://www.wiz.io/blog/axios-npm-compromised-in-supply-chain-attack)

---

## License

MIT — free to use, modify, and distribute. Attribution appreciated.

---

## Disclaimer

This script is provided for defensive security purposes only. It performs read-only forensic checks and makes no changes to your system. Always review scripts before running them with elevated privileges.
