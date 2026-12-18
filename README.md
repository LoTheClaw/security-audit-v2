# Security Audit Toolkit 2.0

Audit first. Collect evidence, review it, then decide whether to remediate. No clean/infected verdict, automatic quarantine, removal, reboot, firewall edits, or app changes. Intended for systems you own or administer. Two main entry points, with identical embedded OpenWrt payloads. Use a trusted host to investigate suspected devices; local malware can falsify results.

## Platform coverage

| Capability | Bash (Ubuntu/Debian/DietPi) | PowerShell (Windows 5.1 / 7 on Windows) |
|---|---|---|
| Host audit | Linux | Windows |
| Services, persistence, processes, network | Linux | Windows |
| Accounts, groups and privilege checks | Linux | Windows |
| Firewall rules and status | Linux | Windows |
| Package/update audit | APT cache; optional refresh | Installed patches/history; optional online search |
| Malware checks | Installed ClamAV, RKHunter, Chkrootkit, Lynis; opt-in full disk scan | Defender status and past detections; no full filesystem scan |
| Android via ADB | Not implemented | USB ADB, no root |
| OpenWrt over SSH | Yes | Yes, identical payload |
| Local reports and ZIP export | Yes | Yes |

### Linux

Extract the ZIP. From the extracted directory:

```bash
bash audit.sh                 # menu, some checks may be restricted
sudo bash audit.sh            # broader visibility; reports under /var/tmp by default
sudo bash audit.sh --full     # audit only; no whole-disk ClamAV scan
sudo bash audit.sh --quick    # initial live triage
bash audit.sh --router root@192.168.1.1
```

`--output DIR` overrides report destination; use a directory you trust and can access. `--timeout SECONDS` controls ordinary Linux check timeout, not long scans or router connections. On Debian-based servers, menu 7 is the complete baseline, menu 8 is an optional targeted or root filesystem malware scan. ClamAV scans do not remove or quarantine files; its default limits and mount boundaries can cause exclusions. Menu 11 explicitly installs tools; menu 12 explicitly updates ClamAV signatures if the updater is not already running; menu 15 explicitly refreshes APT metadata and lists available updates without upgrading. These network operations should be used only on trusted hosts. Rootkit tools may write their own normal local logs. NetHogs and packet capture require explicit confirmation and may contain sensitive traffic information.

### Windows

Open a trusted 64-bit PowerShell session, ideally as administrator. Navigate to the extracted folder:

```powershell
.\audit.ps1
.\audit.ps1 -Mode Windows
.\audit.ps1 -Mode Android
.\audit.ps1 -Mode Android -Serial YOUR_USB_SERIAL
.\audit.ps1 -Mode Router -Router root@192.168.1.1
```

Optional `-OutputDir` specifies destination. `START-WINDOWS.cmd` opens the menu using Windows PowerShell and honors execution policy. If execution policy blocks the script, review the source, follow your organization's policy, and use a permitted process-scoped policy; do not globally disable script protections. Administrator access is helpful for security events and other checks. Windows Defender might not be installed/enabled; unavailable checks remain visible. Windows Update history and hotfixes do not establish whether every required patch is installed. Menu 11 makes an explicitly confirmed online search (no installation). Native commands have deadlines; some Windows CIM/COM and PowerShell providers can take longer or hang, especially online Windows Update. No Windows filesystem-wide scanner is launched.

### Android

1. Use a trusted Windows PC, not the suspected Linux server. Install Google's official SDK Platform Tools: https://developer.android.com/tools/releases/platform-tools
2. Extract `platform-tools` next to `audit.ps1`, put `adb.exe` on PATH, or use `-AdbPath C:\path\to\adb.exe`.
3. On Android, Settings > About phone > tap Build number seven times. In Developer options, turn on USB debugging and turn off wireless debugging. Use a data cable; unlock and accept the PC fingerprint only if trusted.
4. Windows menu 8, then Android menu 6. Alternatively `-Mode Android`. Common emulator/TCP/mDNS serial formats are rejected; USB debugging and device selection are not a forensic guarantee. When multiple devices are attached, use `-Serial` or the menu selection. Disconnect other devices to avoid confusion.
5. Run Google Play Protect on the phone independently. Check special app access and compare behavior in Safe Mode. ADB cannot fully read other apps' private storage or detect all malware.
6. Revoke USB debugging authorizations and disable debugging after the audit.

### Router

Both scripts send the same read-only BusyBox-compatible shell payload through SSH stdin, without storing it on the router. Requires an installed OpenSSH client, a previously verified host key, and key/agent authentication (BatchMode). Verify the host fingerprint via a trusted channel before adding it to known_hosts; never disable host-key checks. No passwords are captured or accepted as CLI arguments. Use hostname, IPv4 or `user@host`; custom port and literal IPv6 are not currently supported (an SSH config alias can be used for a custom port). Router check records board, leases, firewall config/runtime, users/groups, dropbear config, DNS, services/startup, cron, installed packages, logs, limited conntrack sample. The router check makes no firmware update or remote changes. A missing command or nonzero subsection marks the router output `review`; missing completion marker marks it `incomplete`. Some commands may be absent in particular OpenWrt releases. An attacker controlling the router can forge output.

Windows menu 12 grants temporary key access for a router that otherwise only allows password login: it creates a dedicated passphrase-less key `~\.ssh\security-audit-router` (comment `security-audit-toolkit`), asks for the router password once through ssh's own prompt, and appends only that key to `/etc/dropbear/authorized_keys`. Menu 9 then uses it automatically. Menu 13 removes exactly that key line from the router and deletes the key from the PC; other authorized keys are untouched. Both require an already-trusted host key and are recorded in the report. These are the only menu items that change the router. Not available in `audit.sh`.

## Reports and interpretation

Each session creates a timestamped randomized directory and sibling ZIP. The ZIP is produced on normal exit or explicit export; abrupt power loss or forced process kill may leave the directory only. Reports are plaintext and archives are not encrypted. Linux uses restrictive permissions, Windows inherits destination ACLs. Do not use a public/shared folder. Default Windows and non-root Linux path is `~/security-audit-reports`; sudo Linux defaults to `/var/tmp` with ownership returned to the invoking user. If choosing a custom directory, create it as your ordinary user first. Never give an untrusted directory to a root process.

- `manifest.txt`: toolkit/platform/time/mode/privilege level.
- `status.tsv`: check, collection status, exit code (where applicable), report filename. Repeated checks produce unique numbered files. Collection status is not a security verdict.
- `0001-*.txt`: raw outputs, including error text, timestamps and native exit codes. Review permission denials even if exit code is zero. Device serials, service arguments, IP addresses, usernames, file paths, package inventory, scheduled tasks, and logs may be sensitive.
- `review.txt`: status counts and manual-review guidance; Linux includes ClamAV detection lines when present.

Status vocabulary: `ok` means collection succeeded, not that the system is safe; `review` means review required (including some tool failures); `missing`, `error`, `timeout`, `timeout_or_killed`, `incomplete` mean coverage gaps; `detection` is specifically ClamAV exit 1. ClamAV exit 2 is error. Do not equate warnings with confirmed malware. Analyze output in context. Process command lines and scheduled tasks may contain credentials: redact before sharing, do not upload raw reports blindly. No automatic uploads or telemetry.

## Tests

```bash
python3 tests/test_audit.py
```

```powershell
.\tests\test-windows.ps1
```

Linux test suite uses isolated PATH mocks for external audit tools; no live scanner installations or SSH connections. Tests exercise CLI, menu, repeat runs, timeout, missing command, ClamAV exit semantics, mutation confirmation, router validation, router partial results, archive integrity and permissions, cross-platform router payload parity and POSIX syntax. One actual quick audit was performed in the build container. Windows runner parses the script and exercises native process handling, formatting, synthetic ADB output, device selection, mocked ADB collection and archive export. Run it on an actual Windows PC. It does not require a phone or router. Hardware integration testing still required. See TESTING.md for exact results and next steps.

## Suggested workflow for suspected Mozi infection

Isolate the suspect device; preserve router/IDS alert (direction, IPs and timestamp). Audit router from a clean computer and inspect local Linux machine while isolated. Run Windows baseline on a trusted PC before connecting Android. Compare report findings; avoid reconnecting an infected server merely to install tools. If root compromise is confirmed, use trusted installation media and rotate keys/passwords from a clean system. For high-confidence forensics, capture evidence using a trusted offline environment. No scanner can prove absence of compromise.
