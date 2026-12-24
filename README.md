# Passkey Vault

A native Windows desktop passkey viewer and manager built with Rust, [Rune](https://github.com/anomalyco/rune), and the Win32 Windows Hello WebAuthn API (`webauthn.dll`).

![Passkey Vault main window: sidebar with passkey list and detail panel](assets/screenshot.png)

## Features

- **Inspect Windows Hello passkeys:** View Relying Party domain, username, display name, sync status (`Synced` / `Device-only`), removability, and Base64URL / Hex cryptographic IDs.
- **Search, Filter, Sort & Group:** Filter by `All`, `Synced`, or `Device`, sort by domain/account/sync status, and group credentials by domain.
- **Single & Bulk Delete:** 2-step confirmation modal for removable credentials; non-removable credentials are protected.
- **Responsive Shell:** Connected sidebar + floating island layout that collapses into a slide-over drawer on narrow windows.
- **Dark & Light Modes:** Switchable from the App Icon Dropdown.
- **Optional Passcode Lock:** Lock the vault with an app-set passcode (Argon2-hashed, stored in Windows Credential Manager) and unlock with Windows Hello biometrics or the passcode as fallback.
- **In-App Self-Updater:** Checks `boydovid/passkey-vault` GitHub Releases, downloads the new `Setup.exe`, and re-runs it silently to upgrade in place.

## Screenshots

|  |  |
| --- | --- |
| ![Light mode](assets/screens/light.png) | ![Credentials grouped by domain](assets/screens/grouped.png) |
| ![Search filtering](assets/screens/search.png) | ![Synced filter](assets/screens/filter-synced.png) |
| ![Delete confirmation](assets/screens/delete-confirm.png) | ![Bulk selection](assets/screens/bulk.png) |
| ![Keyboard shortcuts](assets/screens/shortcuts.png) | ![App menu](assets/screens/app-menu.png) |
| ![Compact drawer layout](assets/screens/compact-drawer.png) | ![Vault locked](assets/screens/lock.png) |
| ![Passcode setup](assets/screens/lock-setup.png) | ![Refreshing passkeys](assets/screens/loading.png) |

<sub>Screenshots regenerate with `scripts/capture-screenshots.ps1` (runs the app with `--demo --scene <name>` and captures the window).</sub>

## Installation

Get the latest Windows installer from the [Releases page](https://github.com/boydovid/passkey-vault/releases/latest) (currently [v1.1.0](https://github.com/boydovid/passkey-vault/releases/tag/v1.1.0)):

1. Open the [latest release](https://github.com/boydovid/passkey-vault/releases/latest).
2. Under **Assets**, download `PasskeyVault-<version>-Setup.exe` — e.g. [PasskeyVault-1.1.0-Setup.exe](https://github.com/boydovid/passkey-vault/releases/download/v1.1.0/PasskeyVault-1.1.0-Setup.exe).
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
| `Ctrl + L` | Lock vault |
| `Ctrl + ,` | Open settings |
| `?` | Show keyboard shortcuts |
| `Escape` | Close modal, dropdown, drawer, or search |

## Building from Source

```powershell
cargo test
cargo build --release
```

The compiled binary is written to `target\release\passkey-vault.exe`.

### Building the installer

The Windows installer is built with [Inno Setup](https://jrsoftware.org/isinfo.php) from [installer/windows.iss](installer/windows.iss). It installs per-user (no admin) into `%LOCALAPPDATA%\Programs\Passkey Vault`, which keeps the install directory user-writable so the in-app self-updater can re-run a new `Setup.exe` over the existing install without elevation.

```powershell
# After `cargo build --release`, with Inno Setup installed:
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\windows.iss
```

The installer is written to `target\installer\PasskeyVault-<version>-Setup.exe`.

## Releasing

Pushing a version tag (`v*`, e.g. `v1.1.0`) triggers [release.yml](.github/workflows/release.yml) on `windows-latest`, which runs `cargo test`, builds `passkey-vault.exe`, builds the Inno Setup installer, and publishes a single asset to a GitHub Release:

- `PasskeyVault-<version>-Setup.exe` — the Windows installer; the only shipped artifact. The in-app self-updater downloads this very file and re-runs it with `/VERYSILENT`, so upgrades and the uninstall entry can never drift apart.
