# Replaces the suite's store with an empty one at the lowest key-derivation count the module takes.
# Every adm.ps1 a suite spawns derives the key again; at the default count that is about two seconds
# under Windows PowerShell 5.1. `adm store init` itself is checked before this, at the default.
Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'ADAdmin\ADAdmin.psd1') -Force
Initialize-AdmStore -RecipientName tester -Iterations 100000 -Force -Confirm:$false `
    -Passphrase (ConvertTo-SecureString $env:ADADMIN_PASSPHRASE -AsPlainText -Force) | Out-Null
Remove-Module ADAdmin
