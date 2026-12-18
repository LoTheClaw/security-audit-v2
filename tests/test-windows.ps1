# Run from a trusted Windows machine. No network, no Android device, no changes beyond temp files.
$ErrorActionPreference='Stop'
$path=Join-Path (Split-Path $PSScriptRoot -Parent) 'audit.ps1'
$tokens=$null; $errors=$null
$null=[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
if ($errors.Count) { $errors | Format-List; throw 'PowerShell parser errors' }
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('audit-test-'+[guid]::NewGuid().ToString('N'))
$passed=0; $failed=0
function Test-Case([string]$Name,[scriptblock]$Body) {
    try { & $Body; $script:passed++; Write-Host "PASS: $Name" } catch { $script:failed++; Write-Host "FAIL: ${Name}: $_" }
}
function Assert($Condition,[string]$Message='Assertion failed') { if (!$Condition) { throw $Message } }
try {
    . $path -Library -OutputDir $tmp
    Test-Case 'PowerShell parse' { Assert ($errors.Count -eq 0) }
    Test-Case 'Router validation' { foreach ($x in 'router','root@192.168.1.1','root@router.local') { Assert (Valid-Router $x) $x }; foreach ($x in '-oBad','root@host;id','host:22',"host`n",'root@','host name','') { Assert (!(Valid-Router $x)) $x } }
    Test-Case 'Router toolkit key validation' { Assert (Valid-RouterKey 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGx+/9Q= security-audit-toolkit'); foreach ($x in "ssh-ed25519 AAAA' ; rm -f x security-audit-toolkit",'ssh-ed25519 AAAAC3Nz bailey@FRAME','ssh-rsa AAAAB3Nz security-audit-toolkit',"ssh-ed25519 AAAAC3Nz security-audit-toolkit`nx",'') { Assert (!(Valid-RouterKey $x)) $x } }
    Test-Case 'ADB single authorized device' { $d=@(Parse-Devices "List of devices attached`r`nABC123 device product:pixel`r`n"); Assert ($d.Count -eq 1 -and $d[0] -eq 'ABC123') }
    Test-Case 'ADB excludes unauthorized/offline/emulator/TCP/mDNS' { $d=@(Parse-Devices "ABC unauthorized`nDEF offline`nemulator-5554 device`n192.168.1.1:5555 device`nadb-ABC._adb-tls-connect._tcp device"); Assert ($d.Count -eq 0) }
    Test-Case 'ADB multiple devices' { Assert (@(Parse-Devices "ABC device`nDEF device").Count -eq 2) }
    Test-Case 'ADB empty output' { Assert (@(Parse-Devices '').Count -eq 0) }
    Test-Case 'Native quoting spaces' { Assert ((Quote-Native 'path with space') -ceq '"path with space"') }
    Test-Case 'Native quoting empty' { Assert ((Quote-Native '') -ceq '""') }
    Test-Case 'Native quoting embedded quote' { Assert ((Quote-Native 'a"b') -ceq '"a\"b"') }
    Test-Case 'Native quoting trailing backslash' { Assert ((Quote-Native 'a b\') -ceq '"a b\\"') }
    Test-Case 'Native success and stderr' { $r=Invoke-Native $env:ComSpec @('/d','/c','echo hello') 10; Assert ($r.State -eq 'ok' -and $r.Text -match 'hello') }
    Test-Case 'Native failure' { $r=Invoke-Native $env:ComSpec @('/d','/c','exit 7') 10; Assert ($r.State -eq 'error' -and $r.Code -eq '7') }
    Test-Case 'Native missing executable' { $r=Invoke-Native (Join-Path $tmp 'missing.exe') @() 1; Assert ($r.State -eq 'error') }
    Test-Case 'Native timeout' { $exe=(Get-Process -Id $PID).Path; $r=Invoke-Native $exe @('-NoProfile','-Command','Start-Sleep -Seconds 20') 1; Assert ($r.State -eq 'timeout') }
    Test-Case 'New report and status' { New-Report; Assert (Test-Path (Join-Path $script:Report 'manifest.txt')); Assert (Test-Path (Join-Path $script:Report 'status.tsv')) }
    Test-Case 'Repeated collection retains both files' { Save-Result 'repeat' 'ok' '0' @('first'); Save-Result 'repeat' 'error' '1' @('second'); $r=@(Import-Csv (Join-Path $script:Report 'status.tsv') -Delimiter "`t" | Where-Object check -eq 'repeat'); Assert ($r.Count -eq 2 -and $r[0].file -ne $r[1].file) }
    Test-Case 'PowerShell exception captured' { Collect-PS 'failure' { throw 'simulated failure' }; $r=Import-Csv (Join-Path $script:Report 'status.tsv') -Delimiter "`t" | Select-Object -Last 1; Assert ($r.status -eq 'error') }
    Test-Case 'Formatted PowerShell output retained' { Collect-PS 'formatted' { [pscustomobject]@{Name='sample-service';State='Running'} | Format-List }; $r=Import-Csv (Join-Path $script:Report 'status.tsv') -Delimiter "`t" | Select-Object -Last 1; Assert ($r.status -eq 'ok'); Assert ((Get-Content -Raw (Join-Path $script:Report $r.file)) -match 'sample-service') }
    Test-Case 'Missing native dependency recorded' { Collect-Native 'missing-tool' '' @(); $r=Import-Csv (Join-Path $script:Report 'status.tsv') -Delimiter "`t" | Select-Object -Last 1; Assert ($r.status -eq 'missing') }
    # Mock the native boundary from now on; never call ADB/SSH.
    function Invoke-Native { param($Exe,$Arguments,$Seconds,$InputText); $script:lastArgs=$Arguments; return $script:mock }
    function Find-Adb { return 'mock-adb.exe' }
    $script:mock=@{State='ok';Code='0';Text="ABC device`n"}
    Test-Case 'Select one authorized device' { Assert (Select-Device); Assert ($script:Device -eq 'ABC') }
    Test-Case 'ADB all checks pinned to selected serial' { $script:mock=@{State='ok';Code='0';Text='sample'}; Android-All; Assert ($script:lastArgs[0] -eq '-s' -and $script:lastArgs[1] -eq 'ABC'); $r=@(Import-Csv (Join-Path $script:Report 'status.tsv') -Delimiter "`t" | Where-Object check -like 'android-*'); Assert ($r.Count -ge 30) }
    Test-Case 'ADB denied despite exit zero' { $script:mock=@{State='ok';Code='0';Text='Permission denied'}; Android-Check 'denied' @('shell','ss'); $r=Import-Csv (Join-Path $script:Report 'status.tsv') -Delimiter "`t" | Select-Object -Last 1; Assert ($r.status -eq 'review') }
    Test-Case 'ADB disconnect clears serial' { $script:mock=@{State='ok';Code='0';Text='ABC offline'}; Assert (!(Select-Device)); Assert (!$script:Device) }
    Test-Case 'Router missing end marker' { $script:mock=@{State='ok';Code='0';Text='partial'}; Collect-Native 'router-test' 'mock-ssh' @() 1 '' -RouterCheck; $r=Import-Csv (Join-Path $script:Report 'status.tsv') -Delimiter "`t" | Select-Object -Last 1; Assert ($r.status -eq 'incomplete') }
    Test-Case 'Router section failure flagged' { $script:mock=@{State='ok';Code='0';Text="STATUS missing: nft`nROUTER_AUDIT_END`n"}; Collect-Native 'router-test' 'mock-ssh' @() 1 '' -RouterCheck; $r=Import-Csv (Join-Path $script:Report 'status.tsv') -Delimiter "`t" | Select-Object -Last 1; Assert ($r.status -eq 'review') }
    Test-Case 'ZIP contents and repeat export' { Export-Report; Export-Report; Assert (Test-Path ($script:Report+'.zip')); Add-Type -AssemblyName System.IO.Compression.FileSystem; $z=[IO.Compression.ZipFile]::OpenRead($script:Report+'.zip'); try { Assert (@($z.Entries | Where-Object Name -eq 'status.tsv').Count -eq 1); Assert (@($z.Entries | Where-Object Name -eq 'review.txt').Count -eq 1) } finally { $z.Dispose() } }
    Write-Host "Passed: $passed; Failed: $failed"
} finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force } }
if ($failed -gt 0) { exit 1 }
