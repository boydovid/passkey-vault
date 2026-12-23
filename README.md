# Passkey Vault

A native Windows desktop passkey viewer and manager built with Rust, [Rune](https://github.com/anomalyco/rune), and the Win32 Windows Hello WebAuthn API (`webauthn.dll`).

![Passkey Vault main window: sidebar with passkey list and detail panel](assets/screenshot.png)

## Features

- **Inspect Windows Hello passkeys:** View Relying Party domain, username, display name, sync status (`Synced` / `Device-only`), removability, and Base64URL / Hex cryptographic IDs.
- **Search, Filter, Sort & Group:** Filter by `All`, `Synced`, or `Device`, sort by domain/account/sync status, and group credentials by domain.
- **Single & Bulk Delete:** 2-step confirmation modal for removable credentials; non-removable credentials are protected.
- **Responsive Shell:** Connected sidebar + floating island layout that collapses into a slide-over drawer on narrow windows.
- **Dark & Light Modes:** Switchable from the App Icon Dropdown.
- **In-App Self-Updater:** Checks `boydovid/passkey-vault` GitHub Releases, verifies `SHA256SUMS.txt`, swaps the `.exe`, and relaunches.

## Installation

Get the latest Windows installer from the [Releases page](https://github.com/boydovid/passkey-vault/releases/latest) (currently [v0.1.2](https://github.com/boydovid/passkey-vault/releases/tag/v0.1.2)):

1. Open the [latest release](https://github.com/boydovid/passkey-vault/releases/latest).
2. Under **Assets**, download `PasskeyVault-<version>-Setup.exe` — e.g. [PasskeyVault-0.1.2-Setup.exe](https://github.com/boydovid/passkey-vault/releases/download/v0.1.2/PasskeyVault-0.1.2-Setup.exe).
3. Run the installer. It installs per-user (no admin required) into `%LOCALAPPDATA%\Programs\Passkey Vault` and adds a Start Menu shortcut.
4. Launch **Passkey Vault** from the Start Menu — the in-app self-updater checks for new releases automatically.

## Usage

```powershell
# Launch with live Windows Hello passkeys
.\passkey-vault.exe

# Launch with sample demo passkeys
.\passkey-vault.exe --demo

# Print passkey count to terminal
.\passkey-vault.exe --list-count
.\passkey-vault.exe --demo --list-count
```

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl + F` | Focus search |
| `Ctrl + B` | Toggle sidebar / drawer |
| `Up / Down` | Select previous / next passkey |
| `Ctrl + Shift + C` | Copy Credential ID |
| `F5` | Refresh passkeys |
| `Delete` | Delete selected passkey(s) |
| `?` | Show keyboard shortcuts |
| `Escape` | Close modal, dropdown, drawer, or search |

## Building from Source

```powershell
cargo test
cargo build --release
```

The compiled binary is written to `target\release\passkey-vault.exe`.

### Building the installer

The Windows installer is built with [Inno Setup](https://jrsoftware.org/isinfo.php) from [installer/windows.iss](installer/windows.iss). It installs per-user (no admin) into `%LOCALAPPDATA%\Programs\Passkey Vault`, which keeps the install directory user-writable so the in-app self-updater can swap the `.exe` in place.

```powershell
# After `cargo build --release`, with Inno Setup installed:
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\windows.iss
```

The installer is written to `target\installer\PasskeyVault-<version>-Setup.exe`.

## Releasing

Pushing a version tag (`v*`, e.g. `v0.2.0`) triggers [release.yml](.github/workflows/release.yml) on `windows-latest`, which runs `cargo test`, builds `passkey-vault.exe`, generates `SHA256SUMS.txt`, builds the Inno Setup installer, and publishes all three to a GitHub Release:

- `passkey-vault.exe` — bare binary (used by the in-app self-updater together with `SHA256SUMS.txt`)
- `SHA256SUMS.txt` — SHA-256 checksum the self-updater verifies before swapping the `.exe`
- `PasskeyVault-<version>-Setup.exe` — the Windows installer
