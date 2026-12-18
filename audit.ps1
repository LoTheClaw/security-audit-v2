# Windows PowerShell 5.1+ / PowerShell 7 on Windows. No automatic remediation.
[CmdletBinding()]
param([ValidateSet('Menu','Windows','Android','Router')][string]$Mode='Menu', [string]$Router, [string]$Serial, [string]$AdbPath, [string]$OutputDir=(Join-Path $HOME 'security-audit-reports'), [switch]$Library)
$ErrorActionPreference='Stop'
$script:Report=$null; $script:N=0; $script:Adb=$null; $script:Device=$null
function New-Report {
    $base=New-Item -ItemType Directory -Path $OutputDir -Force
    $script:Report=Join-Path $base.FullName ('audit-windows-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $script:Report | Out-Null
    $script:N=0
    "check`tstatus`texit_code`tfile" | Set-Content -LiteralPath (Join-Path $script:Report 'status.tsv') -Encoding UTF8
    $admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    @('toolkit=2.0','platform=windows',"utc=$([DateTime]::UtcNow.ToString('o'))","admin=$admin","mode=$Mode") | Set-Content -LiteralPath (Join-Path $script:Report 'manifest.txt') -Encoding UTF8
    if (!$admin) { Write-Warning 'Not elevated; some checks may be denied. Run as administrator on a trusted PC for fuller coverage.' }
}
function Save-Result([string]$Name,[string]$State,[string]$Code,[string[]]$Lines) {
    $script:N++; $file='{0:D4}-{1}.txt' -f $script:N,$Name
    @("UTC: $([DateTime]::UtcNow.ToString('o'))"; $Lines; "`nStatus: $State; Exit code: $Code") | Set-Content -LiteralPath (Join-Path $script:Report $file) -Encoding UTF8
    "$Name`t$State`t$Code`t$file" | Add-Content -LiteralPath (Join-Path $script:Report 'status.tsv') -Encoding UTF8
    Write-Host "${Name}: $State"
}
# Windows native command-line quoting, including spaces, quotes and trailing backslashes.
function Quote-Native([AllowEmptyString()][string]$Value) {
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $v=[regex]::Replace($Value,'(\\*)"','$1$1\"')
    $v=[regex]::Replace($v,'(\\+)$','$1$1')
    return '"'+$v+'"'
}
function Invoke-Native([string]$Exe,[string[]]$Arguments,[int]$Seconds=60,[AllowEmptyString()][string]$InputText='') {
    $p=$null
    try {
        $info=New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName=$Exe; $info.Arguments=(@($Arguments | ForEach-Object { Quote-Native $_ }) -join ' ')
        $info.UseShellExecute=$false; $info.CreateNoWindow=$true; $info.RedirectStandardOutput=$true; $info.RedirectStandardError=$true; $info.RedirectStandardInput=$true
        $p=New-Object System.Diagnostics.Process; $p.StartInfo=$info
        if (!$p.Start()) { throw 'Process did not start' }
        $stdout=$p.StandardOutput.ReadToEndAsync(); $stderr=$p.StandardError.ReadToEndAsync()
        # Router payload is short. Close stdin for all native commands.
        if ($InputText) { $p.StandardInput.Write($InputText) }; $p.StandardInput.Close()
        if (!$p.WaitForExit($Seconds*1000)) { try { $p.Kill() } catch {}; return @{State='timeout';Code='124';Text='Command timed out; output may be incomplete.'} }
        if (!$stdout.Wait(3000) -or !$stderr.Wait(3000)) { return @{State='incomplete';Code='-';Text='Output streams did not close.'} }
        $rc=$p.ExitCode; $state=if ($rc -eq 0) {'ok'} else {'error'}
        return @{State=$state;Code=[string]$rc;Text=($stdout.Result+"`n"+$stderr.Result)}
    } catch { return @{State='error';Code='-';Text=[string]$_} } finally { if ($p) { $p.Dispose() } }
}
function Collect-Native([string]$Name,[string]$Exe,[string[]]$Arguments,[int]$Seconds=60,[string]$InputText='',[switch]$RouterCheck) {
    if (!$Exe) { Save-Result $Name 'missing' '-' @('Executable unavailable.'); return }
    $r=Invoke-Native $Exe $Arguments $Seconds $InputText
    if ($RouterCheck -and $r.State -eq 'ok') {
        if ($r.Text -notmatch '(?m)^ROUTER_AUDIT_END\r?$') { $r.State='incomplete' }
        elseif ($r.Text -match '(?m)^STATUS (?:missing:|[^:]+: [1-9][0-9]*)') { $r.State='review' }
    }
    if ($r.State -eq 'ok' -and $r.Text -match '(?im)^(?:error:|permission denied|security exception|java\.lang\.SecurityException|unknown command|can.t find service|operation not permitted)') { $r.State='review' }
    Save-Result $Name $r.State $r.Code @('Command: '+$Exe+' '+($Arguments -join ' '); $r.Text)
}
function Collect-PS([string]$Name,[scriptblock]$Check) {
    $lines=New-Object 'System.Collections.Generic.List[string]'; $state='ok'
    try { & $Check 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { $state='review'; [string]$_ } else { $_ } } | Out-String -Stream -Width 300 | ForEach-Object { $lines.Add($_) } } catch { $state='error'; $lines.Add([string]$_) }
    Save-Result $Name $state '-' ($lines.ToArray())
}
function Windows-Host {
    Collect-PS 'win-host' { Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 30 | Select-Object Caption,Version,BuildNumber,LastBootUpTime,OSArchitecture | Format-List; Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 30 | Select-Object Manufacturer,Model,TotalPhysicalMemory | Format-List }
    Collect-PS 'win-processes' { Get-CimInstance Win32_Process -OperationTimeoutSec 30 | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | Format-List }
    Collect-PS 'win-performance' { Get-Process | Sort-Object CPU -Descending | Select-Object -First 40 Id,ProcessName,CPU,WorkingSet,Path | Format-Table -AutoSize }
    Collect-PS 'win-defender' { Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,QuickScanEndTime,FullScanEndTime,IsTamperProtected | Format-List }
    Collect-PS 'win-defender-detections' { Get-MpThreatDetection | Format-List * }
    Collect-PS 'win-antivirus-products' { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -OperationTimeoutSec 30 | Select-Object displayName,productState | Format-List }
}
function Windows-Services {
    Collect-PS 'win-services' { Get-CimInstance Win32_Service -OperationTimeoutSec 30 | Sort-Object Name | Select-Object Name,DisplayName,State,StartMode,StartName,PathName,ProcessId | Format-List }
    Collect-PS 'win-drivers' { Get-CimInstance Win32_SystemDriver -OperationTimeoutSec 30 | Select-Object Name,State,StartMode,PathName | Format-List }
    Collect-PS 'win-service-review' { Get-CimInstance Win32_Service -OperationTimeoutSec 30 | ForEach-Object { $p=$_.PathName; if ($p -and ($p -match '(?i)\\(Users|Temp|AppData)\\' -or ($p -notmatch '^\s*"' -and $p -match '(?i)^\s*[A-Z]:\\[^\r\n]*\s[^\r\n]*?\.exe'))) { [pscustomobject]@{Name=$_.Name;Path=$p;Reason='Review user-writable location or potentially unquoted path; not proof of vulnerability'} } } | Format-List }
    Collect-PS 'win-scheduled-tasks' { Get-ScheduledTask | Select-Object TaskName,TaskPath,State,@{n='User';e={$_.Principal.UserId}},@{n='RunLevel';e={$_.Principal.RunLevel}},@{n='Actions';e={($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '}} | Format-List }
    Collect-PS 'win-startup' { Get-CimInstance Win32_StartupCommand -OperationTimeoutSec 30 | Select-Object Name,Command,Location,User | Format-List }
}
function Windows-Permissions {
    Collect-PS 'win-users' { Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet,SID | Format-List }
    Collect-PS 'win-groups' { Get-LocalGroup | Select-Object Name,SID | Format-Table -AutoSize }
    Collect-PS 'win-privileged-groups' { foreach ($sid in 'S-1-5-32-544','S-1-5-32-555','S-1-5-32-551','S-1-5-32-580') { Write-Output "Group SID: $sid"; try { Get-LocalGroupMember -SID $sid | Select-Object Name,ObjectClass,PrincipalSource,SID | Format-List } catch { Write-Error -ErrorRecord $_ -ErrorAction Continue } } }
    Collect-PS 'win-token-privileges' { whoami.exe /all; if ($LASTEXITCODE -ne 0) { throw "whoami exit $LASTEXITCODE" } }
    Collect-PS 'win-uac' { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' | Select-Object EnableLUA,ConsentPromptBehaviorAdmin,PromptOnSecureDesktop | Format-List }
    Collect-PS 'win-shares' { Get-SmbShare | Select-Object Name,Path,Description,EncryptData | Format-List; Get-SmbShare | ForEach-Object { Get-SmbShareAccess -Name $_.Name -ErrorAction Continue } | Format-Table -AutoSize }
    Collect-PS 'win-remote-access' { Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections | Select-Object fDenyTSConnections | Format-List; Get-Service WinRM,TermService,sshd -ErrorAction Continue | Format-Table }
}
function Windows-Network {
    Collect-PS 'win-tcp' { Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | Format-Table -AutoSize }
    Collect-PS 'win-udp' { Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize }
    Collect-PS 'win-firewall-profiles' { Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,AllowInboundRules,LogAllowed,LogBlocked | Format-List }
    Collect-PS 'win-firewall-rules' { Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True | Select-Object DisplayName,Name,Direction,Action,Profile,PolicyStoreSource | Format-List }
    Collect-PS 'win-firewall-inbound-ports' { Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow | ForEach-Object { $r=$_; $r | Get-NetFirewallPortFilter | Select-Object @{n='Rule';e={$r.DisplayName}},Protocol,LocalPort,RemotePort } | Format-List }
    Collect-PS 'win-network' { Get-NetIPConfiguration | Format-List; Get-DnsClientServerAddress | Format-Table -AutoSize; Get-NetNeighbor | Format-Table -AutoSize }
}
function Windows-Updates {
    Collect-PS 'win-hotfixes' { Get-HotFix | Sort-Object InstalledOn -Descending | Format-Table -AutoSize }
    Collect-PS 'win-update-history' { $s=New-Object -ComObject Microsoft.Update.Session; $q=$s.CreateUpdateSearcher(); $n=[Math]::Min(100,$q.GetTotalHistoryCount()); if ($n -gt 0) { $q.QueryHistory(0,$n) | Select-Object Date,Title,ResultCode | Format-List } else { 'No update history returned.' } }
    Collect-PS 'win-reboot-pending' { foreach ($p in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { "$p : $(Test-Path $p)" }; Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue | Select-Object PendingFileRenameOperations | Format-List }
}
function Windows-OnlineUpdates {
    if ((Read-Host 'Trusted PC ONLY: contact configured Windows Update service to search, not install. Type YES') -cne 'YES') { return }
    Collect-PS 'win-online-missing-updates' { $s=New-Object -ComObject Microsoft.Update.Session; $q=$s.CreateUpdateSearcher(); $q.Online=$true; $r=$q.Search('IsInstalled=0 and IsHidden=0'); $r.Updates | Select-Object Title,IsDownloaded,MsrcSeverity,KBArticleIDs | Format-List }
}
function Windows-Events {
    Collect-PS 'win-security-events' { Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4720,4728,4732,4756,1102;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 500 | Select-Object TimeCreated,Id,Message | Format-List }
    Collect-PS 'win-service-events' { Get-WinEvent -FilterHashtable @{LogName='System';Id=7045,7040;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 300 | Select-Object TimeCreated,Id,Message | Format-List }
}
function Windows-All { Windows-Host; Windows-Services; Windows-Permissions; Windows-Network; Windows-Updates; Windows-Events }
function Find-Adb {
    if ($AdbPath) { if (Test-Path -LiteralPath $AdbPath -PathType Leaf) { return (Resolve-Path -LiteralPath $AdbPath).Path }; return $null }
    $candidates=@((Join-Path $PSScriptRoot 'platform-tools\adb.exe'))
    if ($env:LOCALAPPDATA) { $candidates+=Join-Path $env:LOCALAPPDATA 'Android\Sdk\platform-tools\adb.exe' }
    foreach ($c in $candidates) { if (Test-Path -LiteralPath $c -PathType Leaf) { return $c } }
    $cmd=Get-Command adb.exe -CommandType Application -ErrorAction SilentlyContinue; if ($cmd) { return $cmd.Source }; return $null
}
function Parse-Devices([string]$Text) {
    foreach ($line in ($Text -split '\r?\n')) { if ($line -match '^([A-Za-z0-9_-]+)\s+device(?:\s|$)' -and $Matches[1] -notmatch '^emulator-') { $Matches[1] } }
}
function Select-Device {
    $script:Device=$null; $script:Adb=Find-Adb
    if (!$script:Adb) { Save-Result 'adb-discovery' 'missing' '-' @('Download official Android SDK Platform Tools.'); return $false }
    $r=Invoke-Native $script:Adb @('devices','-l') 20
    Save-Result 'adb-discovery' $r.State $r.Code @($r.Text)
    if ($r.State -ne 'ok') { return $false }
    $devices=@(Parse-Devices $r.Text)
    if ($Serial) { if ($devices -contains $Serial) { $script:Device=$Serial; return $true }; Write-Warning 'Requested authorized USB serial not found.'; return $false }
    if ($devices.Count -eq 1) { $script:Device=$devices[0]; return $true }
    if ($devices.Count -eq 0) { Write-Warning 'No authorized USB device; check cable, debugging prompt, and device state.'; return $false }
    if ($Mode -ne 'Menu') { Write-Warning 'Multiple devices; rerun with -Serial.'; return $false }
    for ($i=0;$i -lt $devices.Count;$i++) { Write-Host "$($i+1)) $($devices[$i])" }
    $n=0; if ([int]::TryParse((Read-Host 'Device number'),[ref]$n) -and $n -ge 1 -and $n -le $devices.Count) { $script:Device=$devices[$n-1]; return $true }; return $false
}
function Android-Check([string]$Name,[string[]]$ArgsList,[int]$Seconds=60) { Collect-Native ('android-'+$Name) $script:Adb (@('-s',$script:Device)+$ArgsList) $Seconds }
function Android-Info {
    foreach ($p in 'ro.product.model','ro.build.version.release','ro.build.version.security_patch','ro.build.fingerprint','ro.boot.verifiedbootstate','ro.boot.flash.locked','ro.boot.vbmeta.device_state','ro.debuggable','ro.secure') { Android-Check $p @('shell','getprop',$p) }
    Android-Check 'users' @('shell','pm','list','users'); Android-Check 'storage' @('shell','df','-h')
}
function Android-Apps {
    Android-Check 'third-party-apps' @('shell','pm','list','packages','-3','-i','-f','-U'); Android-Check 'all-apps' @('shell','pm','list','packages','-i','-U'); Android-Check 'disabled-apps' @('shell','pm','list','packages','-d'); Android-Check 'packages' @('shell','dumpsys','-t','30','package')
}
function Android-Permissions {
    foreach ($s in 'enabled_accessibility_services','accessibility_enabled','enabled_notification_listeners','enabled_input_methods','default_input_method','always_on_vpn_app','always_on_vpn_lockdown') { Android-Check $s @('shell','settings','get','secure',$s) }
    Android-Check 'device-policy' @('shell','dumpsys','-t','20','device_policy')
    foreach ($op in 'REQUEST_INSTALL_PACKAGES','SYSTEM_ALERT_WINDOW','GET_USAGE_STATS','MANAGE_EXTERNAL_STORAGE','WRITE_SETTINGS') { Android-Check $op @('shell','cmd','appops','query-op',$op,'allow') }
}
function Android-Performance {
    Android-Check 'processes' @('shell','ps','-A'); foreach ($s in 'cpuinfo','meminfo','battery','batterystats','thermalservice') { Android-Check $s @('shell','dumpsys','-t','30',$s) }
}
function Android-Network {
    foreach ($s in 'connectivity','netstats') { Android-Check $s @('shell','dumpsys','-t','30',$s) }
    Android-Check 'sockets' @('shell','ss','-tun'); Android-Check 'interfaces' @('shell','ip','addr'); Android-Check 'private-dns-mode' @('shell','settings','get','global','private_dns_mode'); Android-Check 'private-dns-host' @('shell','settings','get','global','private_dns_specifier')
}
function Android-All { Android-Info; Android-Apps; Android-Permissions; Android-Performance; Android-Network }
function Valid-Router([string]$Target) { return ($Target -cmatch '\A(?:[A-Za-z0-9][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*\z') }
function Router-Payload { @'
# Read-only OpenWrt audit; compatible with BusyBox ash.
export LC_ALL=C
section() {
  name=$1; shift
  printf '\n===== %s =====\n' "$name"
  if ! command -v "$1" >/dev/null 2>&1; then printf 'STATUS missing: %s\n' "$1"; return; fi
  "$@" 2>&1; rc=$?
  printf 'STATUS %s: %s\n' "$name" "$rc"
}
section board ubus call system board
section uptime uptime
section processes ps w
section leases cat /tmp/dhcp.leases
section neighbors ip neigh
section routes ip route
section interfaces ip -s link
section sockets netstat -lntup
section firewall-config uci show firewall
section firewall-runtime nft list ruleset
section firewall-legacy iptables-save
section dns sh -c 'uci show dhcp | grep -E "\.server=|\.address=|\.noresolv=|\.resolvfile="'
section dns-resolvers cat /etc/resolv.conf
section ssh-config uci show dropbear
section users cat /etc/passwd
section groups cat /etc/group
section startup ls -la /etc/rc.d /etc/crontabs /etc/init.d /etc/rc.local /etc/dropbear/authorized_keys
section cron sh -c 'for f in /etc/crontabs/*; do [ -f "$f" ] && { printf "\n%s\n" "$f"; cat "$f"; }; done; true'
section packages sh -c 'if command -v apk >/dev/null; then apk info -v; elif command -v opkg >/dev/null; then opkg list-installed; else exit 127; fi'
section conntrack sh -c 'if [ -r /proc/net/nf_conntrack ]; then head -n 300 /proc/net/nf_conntrack; elif command -v conntrack >/dev/null; then conntrack -L 2>&1 | head -n 300; else echo unavailable; fi'
section logs logread
printf '\nROUTER_AUDIT_END\n'
'@
}
function Router-Audit([string]$Target) {
    if (!(Valid-Router $Target)) { Write-Warning 'Invalid router target. Use hostname, IPv4, or user@hostname.'; return $false }
    if ($Target -notmatch '@') { $Target='root@'+$Target }
    $ssh=Get-Command ssh.exe -CommandType Application -ErrorAction SilentlyContinue
    if (!$ssh) { Save-Result 'router' 'missing' '-' @('Install Windows OpenSSH Client separately.'); return $false }
    Write-Host 'Requires previously trusted SSH host key and key/agent authentication. No host-key bypass.'
    $payload=((Router-Payload) -replace '\r\n',"`n")+"`n"
    $key=Router-KeyPath; $identity=if (Test-Path -LiteralPath $key) { @('-i',$key) } else { @() }
    Collect-Native 'router' $ssh.Source (@('-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=10')+$identity+@($Target,'sh -s')) 180 $payload -RouterCheck
    return $true
}
function Router-KeyPath { return (Join-Path $HOME '.ssh\security-audit-router') }
# The public key is embedded in single quotes in the remote command, so only this exact shape is accepted.
function Valid-RouterKey([string]$Line) { return ($Line -cmatch '\Assh-ed25519 [A-Za-z0-9+/]+={0,2} security-audit-toolkit\z') }
# Console is inherited so ssh can prompt for the router password; the password never passes through this script.
function Invoke-Interactive([string]$Exe,[string[]]$Arguments) {
    return (Start-Process -FilePath $Exe -ArgumentList (@($Arguments | ForEach-Object { Quote-Native $_ }) -join ' ') -NoNewWindow -Wait -PassThru).ExitCode
}
function Router-Access([string]$Target,[ValidateSet('Enable','Disable')][string]$Action) {
    $name='router-access-'+$Action.ToLowerInvariant()
    if (!(Valid-Router $Target)) { Write-Warning 'Invalid router target. Use hostname, IPv4, or user@hostname.'; return }
    if ($Target -notmatch '@') { $Target='root@'+$Target }
    $ssh=Get-Command ssh.exe -CommandType Application -ErrorAction SilentlyContinue
    if (!$ssh) { Save-Result $name 'missing' '-' @('Install Windows OpenSSH Client separately.'); return }
    $key=Router-KeyPath; $f='/etc/dropbear/authorized_keys'
    try {
        if ($Action -eq 'Enable' -and !(Test-Path -LiteralPath $key)) {
            $gen=Get-Command ssh-keygen.exe -CommandType Application -ErrorAction SilentlyContinue
            if (!$gen) { Save-Result $name 'missing' '-' @('ssh-keygen.exe unavailable.'); return }
            New-Item -ItemType Directory -Force -Path (Split-Path $key) | Out-Null
            $rc=Invoke-Interactive $gen.Source @('-q','-t','ed25519','-N','','-C','security-audit-toolkit','-f',$key)
            if ($rc -ne 0) { Save-Result $name 'error' ([string]$rc) @('Key generation failed.'); return }
        }
        if (!(Test-Path -LiteralPath "$key.pub")) { Save-Result $name 'missing' '-' @("No toolkit key at $key.pub; nothing to remove. Use the router web interface to review authorized keys."); return }
        $pub=(Get-Content -LiteralPath "$key.pub" -Raw).Trim()
        if (!(Valid-RouterKey $pub)) { Save-Result $name 'error' '-' @("Unexpected key format in $key.pub; not sent to router."); return }
        if ($Action -eq 'Enable') {
            Write-Host 'Adds only the toolkit key to the router. Enter the router password if asked. Use menu 13 to remove it when finished.'
            $remote="umask 077; touch {0}; grep -qxF '{1}' {0} || echo '{1}' >> {0}; chmod 600 {0}; grep -qxF '{1}' {0}" -f $f,$pub
        } else {
            Write-Host 'Removes only the toolkit key from the router. Enter the router password if asked.'
            $remote="[ ! -f {0} ] || {{ grep -vxF '{1}' {0} > {0}.new; mv {0}.new {0}; chmod 600 {0}; }}; ! grep -qxF '{1}' {0} 2>/dev/null" -f $f,$pub
        }
        $rc=Invoke-Interactive $ssh.Source @('-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=10','-i',$key,$Target,$remote)
        if ($rc -ne 0) { Save-Result $name 'error' ([string]$rc) @("Target: $Target","Key: $pub",'Router unchanged or not verified. Host key must already be trusted.'); return }
        if ($Action -eq 'Disable') { Remove-Item -LiteralPath $key,"$key.pub" -Force }
        Save-Result $name 'ok' '0' @("Target: $Target","Key: $pub",$(if ($Action -eq 'Enable') { 'Toolkit key present on router.' } else { 'Toolkit key removed from router and deleted from this PC.' }))
    } catch { Save-Result $name 'error' '-' @([string]$_) }
}
function Export-Report {
    if (!$script:Report) { return }
    $status=Import-Csv -LiteralPath (Join-Path $script:Report 'status.tsv') -Delimiter "`t"
    @('AUDIT FIRST: no clean/infected verdict. Review status.tsv and raw outputs.','Windows update history is not a live missing-patch check. Android ADB cannot inspect private app storage. Run Play Protect separately.','Service path flags are heuristics; rootkit and antivirus results can be false positives.','Reports may contain private data. Review before sharing.','',($status | Group-Object status | Select-Object Name,Count | Out-String)) | Set-Content -LiteralPath (Join-Path $script:Report 'review.txt') -Encoding UTF8
    $dest=$script:Report+'.zip'; $tmp=$script:Report+'.'+[guid]::NewGuid().ToString('N')+'.zip'
    try { Compress-Archive -Path (Join-Path $script:Report '*') -DestinationPath $tmp -ErrorAction Stop; Move-Item -LiteralPath $tmp -Destination $dest -Force; Write-Host "ZIP: $dest" } catch { Write-Warning "ZIP failed; reports retained: $_" } finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force } }
}
function Android-Menu {
    if (!(Select-Device)) { return }
    while ($true) {
        Write-Host @'
ANDROID USB AUDIT
 1) Device and patch information
 2) Applications and installers
 3) Permissions, administrators, accessibility, VPN
 4) Performance and battery
 5) Network activity
 6) Complete Android audit
 7) Optional recent logcat (sensitive)
 8) Inspect one application
 9) Select device again
 0) Back
'@
        switch (Read-Host 'Choice') {
            '1' { Android-Info } '2' { Android-Apps } '3' { Android-Permissions } '4' { Android-Performance } '5' { Android-Network } '6' { Android-All }
            '7' { if ((Read-Host 'Logs may be private. Type YES') -ceq 'YES') { Android-Check 'logcat' @('logcat','-d','-t','1500') } }
            '8' { $pkg=Read-Host 'Package ID'; if ($pkg -cmatch '\A[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+\z') { Android-Check 'single-package' @('shell','dumpsys','-t','20','package',$pkg) } else { Write-Warning 'Invalid package ID.' } }
            '9' { if (!(Select-Device)) { return } } '0' { return } default { Write-Host 'Invalid choice.' }
        }
    }
}
if ($Library) { return }
if ($env:OS -ne 'Windows_NT') { throw 'Run audit.ps1 on Windows; use audit.sh on Linux.' }
if ($Mode -eq 'Router' -and !(Valid-Router $Router)) { throw 'Invalid or missing -Router target.' }
New-Report
try {
    switch ($Mode) {
        'Windows' { Windows-All }
        'Android' { if (Select-Device) { Android-All } }
        'Router' { $null=Router-Audit $Router }
        'Menu' { while ($true) {
            Write-Host @'
SECURITY AUDIT 2.0 - Windows / Android / OpenWrt
 1) Windows processes, performance, antivirus status/detections
 2) Windows services, drivers, scheduled tasks and startup
 3) Windows users, privileged groups and permission audit
 4) Windows firewall and network audit
 5) Windows update history and reboot indicators
 6) Windows recent security and service events (sensitive)
 7) Complete Windows audit (no filesystem scan)
 8) Android USB audit menu
 9) OpenWrt router over SSH
10) Export report ZIP
11) Optional online Windows Update search (no installation)
12) Enable router SSH key access for menu 9 (asks router password)
13) Disable router SSH key access
 0) Exit and export ZIP
'@
            $choice=Read-Host 'Choice'; if ($choice -eq '0' -or $null -eq $choice) { break }
            switch ($choice) { '1' { Windows-Host } '2' { Windows-Services } '3' { Windows-Permissions } '4' { Windows-Network } '5' { Windows-Updates } '6' { Windows-Events } '7' { Windows-All } '8' { Android-Menu } '9' { $null=Router-Audit (Read-Host 'Router hostname or root@IP') } '10' { Export-Report } '11' { Windows-OnlineUpdates } '12' { Router-Access (Read-Host 'Router hostname or root@IP') 'Enable' } '13' { Router-Access (Read-Host 'Router hostname or root@IP') 'Disable' } default { Write-Host 'Invalid choice.' } }
        } }
    }
} finally { Export-Report; Write-Host "Reports: $script:Report"; Write-Host 'After Android audit, disconnect and disable/revoke USB debugging.' }
