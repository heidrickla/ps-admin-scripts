<#
.SYNOPSIS
  Run every ADAdmin suite and report one verdict.

.DESCRIPTION
  Plain scripts, not Pester: the toolkit has to be verifiable on a target PC where nothing is
  installed, and requiring a module the box may not have would defeat the point. Each suite
  prints PASS/FAIL per check and exits non-zero on any failure.

  EVERY SUITE HERE IS OFFLINE, AND THAT IS DELIBERATE. This has to work on a target PC with no
  directory in reach; a suite needing a domain controller would turn "the toolkit is broken" and
  "you are not on the network" into the same red line. The handful of claims that genuinely
  cannot be made without a live directory -- chiefly that a real DirectorySearcher returns
  SizeLimit+1 rows when more exist -- live in `tests\live\Invoke-AdmLiveTests.ps1`, which is run
  by hand against a real forest and is NOT in the list below.

  RUN THIS UNDER WINDOWS POWERSHELL 5.1, not only PowerShell 7. Two real bugs found on
  2026-08-26 -- `Split-Path -LiteralPath -Parent` (invalid parameter-set combination) and member
  enumeration over an empty property collection -- are accepted by 7 and fail on 5.1. Testing
  only on 7 tests a laxer world than the one this ships into.
#>
[CmdletBinding()]
param(
    # 'both' needs pwsh on PATH; it is skipped with a notice if absent.
    [ValidateSet('current', 'both')][string]$On = 'current'
)

$ErrorActionPreference = 'Continue'
# ENUMERATED, not hand-listed. A written-out list means a new suite is silently not run, and a
# check that never runs is worth less than no check -- it reads as coverage. GuiAccessibility was
# added 2026-08-28 and was the first suite the old list missed. tests\live\ is a separate tree and
# stays out by construction: it needs a directory, so it must never make "not on the network" look
# like "broken".
$suites = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.Tests.ps1' |
            Sort-Object Name | ForEach-Object { $_.Name -replace '\.Tests\.ps1$', '' })

# A control that cannot legitimately be empty: an enumeration can succeed at finding nothing and
# then report that everything passed.
if ($suites.Count -lt 10) {
    Write-Host "suite discovery found only $($suites.Count) suites in $PSScriptRoot -- that is the discovery breaking, not the tests passing." -ForegroundColor Red
    exit 2
}
$engines = [ordered]@{ '5.1' = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" }
if ($On -eq 'both') {
    $pwsh = (Get-Command pwsh -ErrorAction SilentlyContinue)
    if ($pwsh) { $engines['7'] = $pwsh.Source }
    else { Write-Host "`npwsh not found -- skipped the PowerShell 7 pass." -ForegroundColor Yellow }
}

# One process per suite and engine, as many at once as the machine has processors. No suite may
# depend on another, and each keeps its store and logs in its own folder. The two that spawn
# adm.ps1 per command start first because they take longest; the order changes nothing else.
$slow = 'LifecycleCli', 'CliGui'
$queue = New-Object System.Collections.Queue
foreach ($s in (@($suites | Where-Object { $slow -contains $_ }) + @($suites | Where-Object { $slow -notcontains $_ }))) {
    foreach ($label in $engines.Keys) { $queue.Enqueue([pscustomobject]@{ Name = $s; Label = $label }) }
}
$out = Join-Path ([System.IO.Path]::GetTempPath()) ("admtests-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $out -Force | Out-Null

function Start-Suite {
    param($Run)
    $path = Join-Path $PSScriptRoot "$($Run.Name).Tests.ps1"
    $log = Join-Path $out "$($Run.Name)-$($Run.Label)"
    $p = Start-Process -FilePath $engines[$Run.Label] -PassThru -NoNewWindow `
        -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$path`"" `
        -RedirectStandardOutput "$log.out" -RedirectStandardError "$log.err"
    $null = $p.Handle   # held open, or 5.1 loses the exit code
    [pscustomobject]@{ Name = $Run.Name; Label = $Run.Label; Process = $p; Log = $log; Started = Get-Date }
}

$failed = @()
$running = @()
while ($queue.Count -or $running.Count) {
    while ($queue.Count -and $running.Count -lt [Environment]::ProcessorCount) { $running += Start-Suite $queue.Dequeue() }
    $done = @($running | Where-Object { $_.Process.HasExited })
    if (-not $done.Count) { Start-Sleep -Milliseconds 100; continue }
    $running = @($running | Where-Object { $done -notcontains $_ })
    foreach ($r in $done) {
        $title = "--- $($r.Name)  [$($r.Label)]  $([int]((Get-Date) - $r.Started).TotalSeconds) s "
        Write-Host ""
        Write-Host $title.PadRight(60, '-') -ForegroundColor Cyan
        Get-Content -LiteralPath "$($r.Log).out", "$($r.Log).err" | ForEach-Object { Write-Host $_ }
        if ($r.Process.ExitCode -ne 0) { $failed += "$($r.Name) [$($r.Label)]" }
    }
}
Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ""
if ($failed.Count) {
    Write-Host "FAILED: $($failed -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host "all suites passed" -ForegroundColor Green
exit 0
