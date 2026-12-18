# Verification record — v2.0

## Executed in the build environment

- Linux Bash syntax check: passed (also part of automated tests).
- Embedded OpenWrt script POSIX shell syntax and exact source parity across Bash/PowerShell: passed (part of test suite).
- Automated offline Linux tests: 26 passed, 0 failures. Actual output: `tests/linux-test-results.txt`.
- Native Linux quick audit: exit 0, eight checks recorded `ok`; report ZIP passed unzip integrity check. Host report not included for privacy. This tests execution and collection, not detection accuracy.

## Included, not executed here

Windows PowerShell test runner `tests/test-windows.ps1` contains offline test cases. No PowerShell runtime or physical Android/Windows/OpenWrt target available in build environment. PowerShell syntax and runtime must be verified using the supplied runner; do not assume passing Windows tests. No live antivirus scan, rootkit test, router SSH session or Android connection performed. No claim of exhaustive platform compatibility.

## Real integration acceptance checklist

1. On a disposable Ubuntu/Debian VM, run tests, then native `--full` as ordinary user and as root. Check statuses and access permissions; install scanner packages only on trusted VM. Test ClamAV with its official harmless EICAR test file if desired, following antivirus vendor instructions; do not use live malware. Check stale/missing signature database, missing tools, mounted shares, and limited disk space.
2. On trusted Windows 10/11 x64, run tests in Windows PowerShell 5.1 and optionally PowerShell 7. Run native Windows baseline, verify service inventory contains executable paths and startup account, firewall profiles and rules, local administrator membership, patch history, and ZIP. Repeat unelevated; denied checks must remain visible. Validate Defender off/third-party AV environments.
3. Test authorized Android with USB; then unplug during collection, deny debugging, connect two devices, use an OEM-restricted command, and verify statuses. Check no apps were changed; review reports for privacy.
4. Test OpenWrt over trusted SSH from both platforms. Compare subsection headers and output. Test an unreachable router, unknown host key, unavailable SSH key and missing optional packages. Never bypass SSH host verification.
5. Inspect ZIP contents and report status; confirm no report files are uploaded automatically. Verify enough free storage before whole-disk scans or packet capture.

## Known limitations

Not a forensic or remediation product. Root-level malware can hide from in-OS commands. Offline mocks exercise orchestration, not actual detection efficacy. Windows native provider operations are not all time-bounded. Native output and filesystem scans may be large. Report permissions and underlying system privileges differ by platform. No cryptographic signing or guaranteed tamper-proof logs; archives are unencrypted. Android profiles and app-private data may not be accessible. Router commands vary by firmware. Update checks do not cover all third-party software, firmware, containers or drivers. No direct Windows auditing from Bash, no Android auditing from Bash, no direct Linux host auditing from PowerShell; router audit is shared.
