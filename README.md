# ps-admin-scripts (ADAdmin)

A portable PowerShell toolkit for administering several Active Directory forests that have no trusts between them. It runs from a USB stick, an SMB share or a local folder, and installs nothing.

Every action needs the credential of the right domain, and using the wrong one either fails or succeeds against a domain you did not mean to touch. You give ADAdmin a hostname, FQDN, UPN or NetBIOS name, and it works out which registered forest that is and uses that forest's stored credential.

## Quick start

1. Download the [ZIP](https://github.com/heidrickla/ps-admin-scripts/archive/refs/heads/main.zip). Right-click it, choose Properties, tick Unblock, and extract it where you want to keep it: a folder, a USB stick or a share. Nothing is installed.
2. Double-click `Start ADAdmin.cmd`.
3. Answer its questions: a passphrase for the encrypted credential store, then each forest's DNS name, a domain controller (found through DNS where it can be) and the accounts to use. Each account is tested against its domain controller before it is saved.

The window then opens over the store, and asks for the passphrase. The next time, the launcher opens it straight away. Scripts are allowed for that window only; the computer's own setting is not changed.

You need an account in each forest, one for looking things up and optionally another for making changes; ADAdmin does not create them. Setup changes nothing in any directory, only the store.

To use the command line, open PowerShell in the folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass; Set-Alias adm "$PWD\adm.ps1"
adm setup                                 # the same questions; run it again to add a forest
adm user list -Target corp.example.com
adm help
```

To start over, delete the store, `adadmin-store.json`, from the folder. To remove ADAdmin, delete the folder.

[Try it against the built-in mock directory](docs/usage.md#trying-it-without-a-directory) if you have no forest at hand. [Setting up by hand](docs/usage.md#setting-up-by-hand) covers the separate commands, which a script can run.

## Components

| Component | Description |
|---|---|
| Library | `ADAdmin/`, a PowerShell module of `*-Adm*` cmdlets: `Resolve-AdmDomain`, `Get-AdmUser`, `Set-AdmUser`, `Get-AdmGroupMember` and others |
| CLI | `adm.ps1`: tables and prompts for a person, or `-Json`, `-NonInteractive` and defined exit codes for a script |
| GUI | `adm gui`: a WPF window for the primary interactions |
| Scripts | `scripts/`: stand-alone administration scripts built on the module |
| Tools | `tools/`: packaging (`New-AdmPackage.ps1`) and an interactive shell (`Start-AdmShell.ps1`) |
| Launcher | `Start ADAdmin.cmd`: runs `adm setup` the first time, then opens the window |

## Requirements

- Windows with Windows PowerShell 5.1, or PowerShell 7 on Windows. The GUI needs WPF.
- Network access to a domain controller of each forest you manage. RSAT is used when present and is not required.
- Some scripts that change a machine (`Set-UacGoldenPolicy.ps1`, `Set-ComputerDomainMembership.ps1`, `RemoveVeeamAgent.ps1`) need an elevated session.

## Administration

| Task | What ADAdmin provides |
|---|---|
| Resolve a target | Select a registered forest from a hostname, FQDN, UPN or NetBIOS name. |
| Manage directory objects | List and update users, groups, computers and OUs. Inspect group membership, move or rename objects, and work with the recycle bin. |
| Import users | Validate a CSV and preview every planned change with `-WhatIf`. Save successful writes to a rollback CSV. |
| Help desk | Retrieve LAPS and BitLocker details with the appropriate directory credential. Retrieval is logged without recording the secret. |
| Audit a forest | Read trusts, sites, subnets and GPO links. Check duplicates, delegation, privileged membership and account lockouts. |
| Inspect or repair settings | Run `adm scan` for findings and `adm fix` to review the supported repairs. |
| Reuse scripts | Preview conversion of a PowerShell script and import it with ADAdmin targeting and logging. |

The encrypted credential store uses a passphrase per administrator and separates read and write credentials.

## JSON output

With `-Json`, parse the last line of stdout that begins with `{`. Every response includes `ok` and `command`. Success adds `data`, `note` and `truncated`. A true `truncated` value means the directory returned an incomplete result. Failure adds `error`, `exitCode` and `diagnosis`. The `exitCode` matches the process exit status, and `diagnosis` is `null` on usage errors (exit code 2).

An empty registry returns this result for `adm domain list -Json`.

```json
{"ok":true,"command":"domain list","note":"","data":null,"truncated":false}
```

For example, omitting the value of `-Target` returns this usage error.

```json
{"ok":false,"command":"user list","error":"-target was given without a value. Try: adm help","exitCode":2,"diagnosis":null}
```

See the [usage reference](docs/usage.md) for real-directory setup, command examples, JSON examples and the individual scripts.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `adm : The term 'adm' is not recognized` | `adm` is the toolkit's `adm.ps1`, not an installed command | `Set-Alias adm <toolkit folder>\adm.ps1`, or call `.\adm.ps1` directly |
| `adm.ps1 cannot be loaded because running scripts is disabled on this system` | The execution policy blocks unsigned scripts | Scope a bypass to the run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\adm.ps1 store status`. If `Start ADAdmin.cmd` says it too, Group Policy sets the policy, and whoever manages the computer has to allow it |
| `adm.ps1 is not digitally signed` after a download or from a share | Mark of the Web on the files | `Get-ChildItem <toolkit folder> -Recurse -File \| Unblock-File` once; see [docs/deployment-usb-and-smb.md](docs/deployment-usb-and-smb.md) |

## Tests

```powershell
tests\Invoke-AdmTests.ps1 -On both
```

The offline suites use the mock provider. GitHub Actions runs them under Windows PowerShell 5.1 and PowerShell 7. To run both locally, make sure `pwsh` is on your path.

The [development guide](docs/development.md#test-authoring) covers the separate live checks and the release package exclusions.

## Documentation

- [Usage reference](docs/usage.md) for the CLI, scripts and packaging.
- [docs/deployment-usb-and-smb.md](docs/deployment-usb-and-smb.md): carrying it, execution policy, Mark of the Web, multi-admin use on shared media
- [docs/object-lifecycle.md](docs/object-lifecycle.md): creating, editing, moving and deleting objects; membership as a search; LAPS and BitLocker retrieval
- [docs/script-import.md](docs/script-import.md): bringing existing scripts in
- [docs/active-directory-traps.md](docs/active-directory-traps.md): directory behavior measured against a real domain controller
- [docs/error-catalog.md](docs/error-catalog.md): every recognized failure, generated from the code
- [docs/powershell-51-traps.md](docs/powershell-51-traps.md): failures that differ between PowerShell 5.1 and 7, by symptom
- [docs/gui-conventions.md](docs/gui-conventions.md): interface rules for the window, the CLI and cmdlet output shapes
- [docs/development.md](docs/development.md): contributing, layout, tests, environment variables and design rules

## Contributing

See [docs/development.md](docs/development.md) for the checks a change passes and the conventions it follows.

## License

MIT. See [LICENSE](LICENSE).
