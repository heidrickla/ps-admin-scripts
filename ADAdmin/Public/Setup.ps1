# Public/Setup.ps1 -- the guided first run: create the store, then add and test each forest.

function Read-AdmSetupText {
    param([string]$Prompt, [string]$Default)
    $shown = if ($Default) { "$Prompt [$Default]" } else { $Prompt }
    $v = ([string](Read-Host -Prompt $shown)).Trim()
    if ($v) { $v } else { $Default }
}

function Read-AdmSetupYes {
    param([string]$Prompt, [bool]$Default = $true)
    $hint = if ($Default) { 'Y/n' } else { 'y/N' }
    while ($true) {
        $a = ([string](Read-Host -Prompt "$Prompt [$hint]")).Trim()
        if (-not $a) { return $Default }
        if ($a -match '^(y|yes)$') { return $true }
        if ($a -match '^(n|no)$') { return $false }
        Write-Host '  Answer y or n.' -ForegroundColor Yellow
    }
}

function Read-AdmSetupPassphrase {
    for ($i = 0; $i -lt 3; $i++) {
        $p = Read-Host -Prompt 'New passphrase (hidden)' -AsSecureString
        if (-not $p -or $p.Length -eq 0) { Write-Host '  It cannot be empty.' -ForegroundColor Yellow; continue }
        $again = Read-Host -Prompt 'The same passphrase again' -AsSecureString
        # -ceq: -eq ignores case, and would confirm a passphrase that opens nothing.
        if ((ConvertFrom-AdmSecureString -Secure $p) -ceq (ConvertFrom-AdmSecureString -Secure $again)) { return $p }
        Write-Host '  The two do not match.' -ForegroundColor Yellow
    }
    throw 'No passphrase was chosen; nothing was created. Run adm setup again.'
}

# The domain controllers a forest publishes in DNS, first the ones it prefers.
function Find-AdmDomainController {
    param([Parameter(Mandatory)][string]$DnsDomain)
    if ((Get-AdmProviderName) -eq 'mock') { return }
    if (-not (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)) { return }
    try {
        Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$DnsDomain" -Type SRV -DnsOnly -ErrorAction Stop |
            Where-Object { $_.PSObject.Properties['NameTarget'] } |
            Sort-Object Priority, @{ e = 'Weight'; Descending = $true } |
            ForEach-Object { $_.NameTarget }
    } catch { }
}

# 'ssl', 'signed', or nothing when the server answers on neither LDAPS nor LDAP.
function Get-AdmSetupChannel {
    param([Parameter(Mandatory)][string]$Server)
    if ((Get-AdmProviderName) -eq 'mock') { return 'ssl' }
    $probe = [pscustomobject]@{ DnsDomain = $Server; DomainControllers = @($Server) }
    if (@(Test-AdmDomainPort -Domain $probe -Port 636)[0].Open) { return 'ssl' }
    if (@(Test-AdmDomainPort -Domain $probe -Port 389)[0].Open) { return 'signed' }
}

# Ask for one account and prove it signs in. Returns the credential, or nothing when it is left out.
# $Record.UseSsl and .Port change when the person chooses the signed port instead of LDAPS.
function Read-AdmSetupAccount {
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][string]$Purpose, [switch]$Optional)
    $prefix = $Record.NetbiosName
    $ask = "Account for $Purpose, such as $prefix\name"
    if ($Optional) { $ask += ' (Enter to leave it out)' }
    while ($true) {
        $user = Read-AdmSetupText $ask
        if (-not $user) {
            if ($Optional -or -not (Read-AdmSetupYes 'An account is needed. Try again?')) { return }
            continue
        }
        if ($user -notmatch '[\\@]') { $user = "$prefix\$user" }
        $pw = Read-Host -Prompt "Password for $user (hidden)" -AsSecureString
        if (-not $pw -or $pw.Length -eq 0) { Write-Host '  It cannot be empty.' -ForegroundColor Yellow; continue }
        $cred = New-Object System.Management.Automation.PSCredential($user, $pw)

        while ($true) {
            $context = [pscustomobject]@{ Domain = $Record; Credential = $cred }
            $t = Test-AdmDomainContext -Context $context -Target $Record.DnsDomain
            if ($t.Reachable) {
                $note = if ($t.Status -eq 'mock') { ' (mock directory: nothing was tested)' } else { '' }
                Write-Host "  OK: $user signs in to $($Record.DnsDomain)$note" -ForegroundColor Green
                return $cred
            }
            Write-Host "  $($t.Detail)" -ForegroundColor Yellow
            foreach ($f in @($t.Diagnosis.Fix)) { Write-Host "    - $f" -ForegroundColor DarkGray }
            if ($Record.UseSsl -and $t.Diagnosis.Code -like 'LDAPS-*' -and
                (Read-AdmSetupYes 'Use port 389 instead? It is signed and encrypted, but cannot reset passwords.')) {
                $Record.UseSsl = $false; $Record.Port = 389
                continue
            }
            break
        }
        if (Read-AdmSetupYes 'Enter the account again?') { continue }
        if (Read-AdmSetupYes 'Save it although it did not sign in?' $false) { return $cred }
        return
    }
}

function Add-AdmSetupDomain {
    param([Parameter(Mandatory)][string]$DnsDomain)
    $known = @(@((Get-AdmSession).Data.domains) | Where-Object { $_.DnsDomain -eq $DnsDomain })
    if ($known.Count -and -not (Read-AdmSetupYes "$DnsDomain is already set up. Enter its accounts again?" $false)) { return }

    $found = @(Find-AdmDomainController -DnsDomain $DnsDomain)
    if ($known.Count -and @($known[0].DomainControllers).Count) { $found = @($known[0].DomainControllers) }
    $default = ''
    foreach ($dc in @($found | Select-Object -First 5)) { if (Get-AdmSetupChannel -Server $dc) { $default = $dc; break } }
    if (-not $default) { Write-Host "  No domain controller for $DnsDomain was found from here." -ForegroundColor Yellow }
    while ($true) {
        $dc = Read-AdmSetupText "Domain controller, by its full name$(if (-not $default) { ' (Enter to skip this forest)' })" $default
        if (-not $dc) { return }
        $channel = Get-AdmSetupChannel -Server $dc
        if ($channel) { break }
        Write-Host "  $dc does not answer on port 636 or 389. Check the name, the VPN and the firewall." -ForegroundColor Yellow
        $default = ''
    }

    $label = $DnsDomain.Split('.')[0]
    $netbios = if ($known.Count -and $known[0].NetbiosName) { $known[0].NetbiosName } else { $label.ToUpperInvariant() }
    $netbios = Read-AdmSetupText "Short name, the part before the \ in $netbios\name" $netbios
    $name = $label
    if ($known.Count) { $name = $known[0].Name }
    elseif (@(@((Get-AdmSession).Data.domains) | Where-Object { $_.Name -eq $label }).Count) { $name = $DnsDomain }

    $record = New-AdmDomainRecord -Name $name -DnsDomain $DnsDomain -NetbiosName $netbios `
        -DomainControllers @($dc) -UseSsl ($channel -eq 'ssl')
    $read = Read-AdmSetupAccount -Record $record -Purpose 'looking things up'
    if (-not $read) { Write-Host "  $DnsDomain was left as it was." -ForegroundColor Yellow; return }
    $write = Read-AdmSetupAccount -Record $record -Purpose 'making changes' -Optional

    $splat = @{ Name = $name; DnsDomain = $DnsDomain; NetbiosName = $netbios; DomainControllers = @($dc)
                Port = $record.Port; UseSsl = $record.UseSsl; Force = $true; Confirm = $false }
    if ($known.Count) { $splat.Aliases = @($known[0].Aliases); $splat.Hosts = @($known[0].Hosts) }
    [void](Register-AdmDomain @splat)
    [void](Set-AdmDomainCredential -Domain $name -Credential $read -Tier 'read' -SetDefault -Confirm:$false)
    if ($write) { [void](Set-AdmDomainCredential -Domain $name -Credential $write -Tier 'write' -Confirm:$false) }
    Write-Host "  Saved $DnsDomain." -ForegroundColor Green
}

function Start-AdmSetup {
    <#
    .SYNOPSIS
      Ask for what a first run needs: a store passphrase, then each forest and its accounts.
    .DESCRIPTION
      Creates the encrypted store when there is none, and opens it when there is. Each account is
      tested against its domain controller before it is saved, and a forest is saved only once all
      its answers are in, so stopping part way keeps what was already finished. Nothing in any
      directory is changed. Run it again to add a forest or to replace an account.
    .EXAMPLE
      Start-AdmSetup
    #>
    [CmdletBinding()]
    param()
    $info = Get-AdmStoreInfo
    Write-Host ''
    if ($info.Exists) {
        Write-Host "The credential store is $($info.Path)."
        for ($i = 0; -not (Get-AdmStoreInfo).Unlocked; $i++) {
            $p = Read-Host -Prompt 'Store passphrase (hidden)' -AsSecureString
            try { if ($p -and $p.Length) { [void](Unlock-AdmStore -Passphrase $p) } } catch {
                if ($i -ge 2) { throw }
                Write-Host "  $($_.Exception.Message)" -ForegroundColor Yellow
            }
            if ($i -ge 2 -and -not (Get-AdmStoreInfo).Unlocked) { throw 'The store was not opened; nothing was changed.' }
        }
        foreach ($d in @(Get-AdmDomain)) { Write-Host "  set up: $($d.DnsDomain)" }
    } else {
        Write-Host 'ADAdmin keeps the accounts it uses in one encrypted file:'
        Write-Host "  $($info.Path)"
        Write-Host 'Choose a passphrase for it. Nobody can recover it for you.'
        $me = Read-AdmSetupText 'Your name in the store' ([Environment]::UserName)
        $p = Read-AdmSetupPassphrase
        [void](Initialize-AdmStore -RecipientName $me -Passphrase $p -Confirm:$false)
        [void](Unlock-AdmStore -Passphrase $p)
        Write-Host '  Store created.' -ForegroundColor Green
    }

    # A joined computer knows its own forest; offer that one first.
    $own = if (-not $info.Exists -and $env:USERDNSDOMAIN) { $env:USERDNSDOMAIN.ToLowerInvariant() } else { '' }
    while ($true) {
        Write-Host ''
        $dns = if ($own) { Read-AdmSetupText 'Forest or domain to add (none to finish)' $own }
               else { Read-AdmSetupText 'Forest or domain to add, such as corp.example.com (Enter to finish)' }
        $own = ''
        if (-not $dns -or $dns -eq 'none') { break }
        $dns = $dns.TrimEnd('.').ToLowerInvariant()
        if ($dns -notmatch '^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$') {
            Write-Host "  '$dns' is not a full DNS name such as corp.example.com." -ForegroundColor Yellow
            continue
        }
        Add-AdmSetupDomain -DnsDomain $dns
    }
    Write-Host ''
    Write-Host "Setup is finished: $(@(Get-AdmDomain).Count) forest(s) in the store. Run adm setup again to add more." -ForegroundColor Green
}
