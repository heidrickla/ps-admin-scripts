# Setup.Tests.ps1 -- `adm setup`: the questions it asks, and what each answer leaves in the store.
#
# Read-Host is replaced by a list of answers, so a question asked out of turn takes the wrong
# answer and fails. The directory is a stand-in whose verdict each check sets.

$repo = Split-Path -Parent $PSScriptRoot
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$fail = 0
. (Join-Path $PSScriptRoot 'Check.ps1')

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("admsetup-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
[void](New-Item -ItemType Directory -Path $work -Force)
$env:ADADMIN_STORE    = Join-Path $work 'adadmin-store.json'
$env:ADADMIN_PROVIDER = 'mock'
$env:ADADMIN_LOG_DIR  = Join-Path $work 'logs'
$env:USERDNSDOMAIN    = ''
Import-Module (Join-Path $repo 'ADAdmin\ADAdmin.psd1') -Force
$mod = Get-Module ADAdmin

$global:SetupAnswers = New-Object System.Collections.Queue
$global:SetupAsked   = New-Object System.Collections.ArrayList
function global:Read-Host {
    param([string]$Prompt, [switch]$AsSecureString)
    [void]$global:SetupAsked.Add($Prompt)
    if ($global:SetupAnswers.Count -eq 0) { throw "asked with no answer left: $Prompt" }
    $a = [string]$global:SetupAnswers.Dequeue()
    if (-not $AsSecureString) { return $a }
    $s = New-Object System.Security.SecureString
    foreach ($c in $a.ToCharArray()) { $s.AppendChar($c) }
    $s
}

# Replies are the results the directory gives, oldest first; with none left it accepts.
$global:SetupReplies = New-Object System.Collections.Queue
& $mod {
    function script:Get-AdmSetupChannel { param([string]$Server) if ($Server -notlike 'down*') { 'ssl' } }
    function script:Test-AdmDomainContext {
        param($Context, [string]$Target, [switch]$Deep)
        $code = if ($global:SetupReplies.Count) { $global:SetupReplies.Dequeue() } else { '' }
        [pscustomobject]@{ Reachable = -not $code; Status = 'bound'; Detail = "stand-in $code"
                           Diagnosis = [pscustomobject]@{ Code = $code; Fix = @('try something') } }
    }
}

function Setup {
    param([string[]]$Answers, [string[]]$Replies = @())
    $global:SetupAnswers.Clear(); $global:SetupReplies.Clear(); $global:SetupAsked.Clear()
    foreach ($a in $Answers) { $global:SetupAnswers.Enqueue($a) }
    foreach ($r in $Replies) { $global:SetupReplies.Enqueue($r) }
    Start-AdmSetup 6>$null
    if ($global:SetupAnswers.Count) { throw "$($global:SetupAnswers.Count) answer(s) were never asked for" }
}
function Domain { param([string]$Name) @(Get-AdmDomain) | Where-Object { $_.Name -eq $Name } }

"== setup: the store =="
Check 'three passphrases that do not match create nothing' {
    $threw = $false
    try { Setup @('ann', 'Aa1', 'aa1', 'x', 'y', '', '') } catch { $threw = $_.Exception.Message -like '*nothing was created*' }
    $threw -and -not (Test-Path -LiteralPath $env:ADADMIN_STORE)
}
Check 'a first run creates and opens the store' {
    Setup @('ann', 'Aa1', 'Aa1', '')
    $i = Get-AdmStoreInfo
    $i.Exists -and $i.UnlockedAs -eq 'ann'
}
Check 'a second run opens the same store, after one wrong passphrase' {
    [void](Lock-AdmStore)
    $before = (Get-FileHash -LiteralPath $env:ADADMIN_STORE).Hash
    Setup @('wrong', 'Aa1', '')
    (Get-AdmStoreInfo).Unlocked -and (Get-FileHash -LiteralPath $env:ADADMIN_STORE).Hash -eq $before
}

"== setup: a forest =="
Check 'a forest and both accounts are saved' {
    Setup @('Corp.Example.com.', 'dc01.corp.example.com', '', 'reader', 'p1', 'CORP\writer', 'p2', '')
    $d = Domain 'corp'
    $d.DnsDomain -eq 'corp.example.com' -and $d.NetbiosName -eq 'CORP' -and $d.UseSsl -and
    (@($d.CredentialTiers | Sort-Object) -join ',') -eq 'read,write' -and $d.DefaultCredential -eq 'read'
}
Check 'a name with no domain in front gets the short name' {
    (& $mod { (Get-AdmDomainRecord -Name 'corp').Credentials.read.UserName }) -eq 'CORP\reader'
}
Check 'no password is ever part of a question' { -not (@($global:SetupAsked) -match 'p1|p2') }
Check 'a server that does not answer is asked for again' {
    Setup @('two.example.com', 'down.two.example.com', 'dc.two.example.com', '', 'r', 'p', '', '')
    [bool](Domain 'two')
}
Check 'an account that does not sign in is not saved' {
    Setup @('three.example.com', 'dc.three.example.com', '', 'r', 'bad', 'n', 'n', '') @('BAD-CREDENTIALS')
    -not (Domain 'three')
}
Check 'an account that does not sign in is saved when asked for' {
    Setup @('three.example.com', 'dc.three.example.com', '', 'r', 'bad', 'n', 'y', '', '') @('BAD-CREDENTIALS')
    [bool](Domain 'three')
}
Check 'a certificate problem offers port 389, and saves it' {
    Setup @('four.example.com', 'dc.four.example.com', '', 'r', 'p', 'y', '', '') @('LDAPS-HANDSHAKE-FAILED')
    $d = Domain 'four'
    -not $d.UseSsl -and $d.Port -eq 389
}
Check 'two forests with the same first label both fit' {
    Setup @('corp.other.example', 'dc.corp.other.example', 'OTHER', 'r', 'p', '', '')
    [bool](Domain 'corp') -and (Domain 'corp.other.example').NetbiosName -eq 'OTHER'
}
Check 'entering a forest again keeps its aliases and its other account' {
    [void](Register-AdmDomain -Name corp -DnsDomain corp.example.com -NetbiosName CORP -Aliases old.example.com `
              -DomainControllers dc01.corp.example.com -Force -Confirm:$false)
    Setup @('corp.example.com', 'y', '', '', 'reader2', 'p3', '', '')
    $d = Domain 'corp'
    @($d.Aliases) -contains 'old.example.com' -and (@($d.CredentialTiers | Sort-Object) -join ',') -eq 'read,write' -and
    (& $mod { (Get-AdmDomainRecord -Name 'corp').Credentials.read.UserName }) -eq 'CORP\reader2'
}

Remove-Item -Path Function:\Read-Host -ErrorAction SilentlyContinue
[void](Lock-AdmStore)
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
if ($fail -gt 0) { "`nFAILURES: $fail"; exit 1 } else { "`nall setup checks passed"; exit 0 }
