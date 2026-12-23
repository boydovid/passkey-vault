# Capture screenshots of every Passkey Vault scene via the --scene flag.
# Launches the release exe per scene, waits for its main window, and
# BitBlts it from the screen (CopyFromScreen) so GPU-composited content is
# captured correctly. NOTE: FindWindow($null, ...) misbehaves from PowerShell
# ($null marshals as an empty class name), so we use Process.MainWindowHandle.
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class Win32 {
    public struct RECT { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hh, bool repaint);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern IntPtr SetProcessDpiAwarenessContext(IntPtr ctx);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
    [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h, int attr, out RECT r, int size);
}
"@

# Force a window to the foreground despite the Windows foreground lock:
# attach our thread to the current foreground thread, focus the target,
# detach. Retries and verifies via GetForegroundWindow.
function Set-Foreground($hwnd) {
    $curTid = [Win32]::GetCurrentThreadId()
    for ($i = 0; $i -lt 12; $i++) {
        $fg = [Win32]::GetForegroundWindow()
        if ($fg -eq $hwnd) { return $true }
        $fgPid = 0
        $fgTid = [Win32]::GetWindowThreadProcessId($fg, [ref]$fgPid)
        if ($fgTid -ne 0 -and $fgTid -ne $curTid) {
            [Win32]::AttachThreadInput($curTid, $fgTid, $true) | Out-Null
        }
        # Alt keypress unlocks SetForegroundWindow for this caller.
        [Win32]::keybd_event(0x12, 0, 0, [UIntPtr]::Zero)
        [Win32]::keybd_event(0x12, 0, 0x0002, [UIntPtr]::Zero)
        [Win32]::SetForegroundWindow($hwnd) | Out-Null
        # Also bump z-order unconditionally.
        [Win32]::SetWindowPos($hwnd, [IntPtr]::Zero, 0, 0, 0, 0,
            0x0001 -bor 0x0002 -bor 0x0040) | Out-Null  # NOSIZE|NOMOVE|ABOVE
        if ($fgTid -ne 0 -and $fgTid -ne $curTid) {
            [Win32]::AttachThreadInput($curTid, $fgTid, $false) | Out-Null
        }
        Start-Sleep -Milliseconds 200
        if ([Win32]::GetForegroundWindow() -eq $hwnd) { return $true }
    }
    return $false
}

# Per-monitor DPI aware v2 so rects are in physical pixels.
[Win32]::SetProcessDpiAwarenessContext([IntPtr]-4) | Out-Null

$Exe = (Resolve-Path (Join-Path $PSScriptRoot "..\target\release\passkey-vault.exe")).Path
$OutDir = Join-Path $PSScriptRoot "..\assets\screens"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Scenes to capture. Compact-drawer needs a narrow window (<760 logical px).
$Scenes = @(
    @{ Name = "default";        Size = $null },
    @{ Name = "light";          Size = $null },
    @{ Name = "grouped";        Size = $null },
    @{ Name = "search";         Size = $null },
    @{ Name = "filter-synced";  Size = $null },
    @{ Name = "loading";        Size = $null },
    @{ Name = "delete-confirm"; Size = $null },
    @{ Name = "bulk";           Size = $null },
    @{ Name = "shortcuts";      Size = $null },
    @{ Name = "app-menu";       Size = $null },
    @{ Name = "compact-drawer"; Size = @{ W = 930; H = 1140 } },  # 620x760 logical @150%
    @{ Name = "lock";           Size = $null },
    @{ Name = "lock-setup";     Size = $null }
)

$Screen = [System.Windows.Forms.SystemInformation]::VirtualScreen
"Screen: $($Screen.Width)x$($Screen.Height)"

# Make sure no stale instances are running.
Get-Process passkey-vault -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 400

foreach ($scene in $Scenes) {
    $name = $scene.Name
    $out = Join-Path $OutDir "$name.png"

    $proc = Start-Process -FilePath $Exe -ArgumentList @("--demo", "--scene", $name) -PassThru
    try {
        # Wait for the main window handle to appear (up to 15s).
        $hwnd = [IntPtr]::Zero
        $deadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 250
            $proc.Refresh()
            if ($proc.MainWindowHandle -ne [IntPtr]::Zero -and [Win32]::IsWindow($proc.MainWindowHandle)) {
                $hwnd = $proc.MainWindowHandle
                break
            }
            if ($proc.HasExited) { throw "process exited early for scene '$name'" }
        }
        if ($hwnd -eq [IntPtr]::Zero) { throw "window never appeared for scene '$name'" }

        # Place the window explicitly, away from the taskbar: winit
        # cascades new windows and the default placement can put the
        # window's bottom edge under the taskbar, which leaks taskbar
        # pixels (icons, running-app pill) into the capture.
        $cur = New-Object Win32+RECT
        if ([Win32]::DwmGetWindowAttribute($hwnd, 9, [ref]$cur, [Runtime.InteropServices.Marshal]::SizeOf($cur)) -ne 0) {
            [Win32]::GetWindowRect($hwnd, [ref]$cur) | Out-Null
        }
        $mw = $cur.Right - $cur.Left
        $mh = $cur.Bottom - $cur.Top
        if ($scene.Size) { $mw = $scene.Size.W; $mh = $scene.Size.H }  # compact-drawer resize
        [Win32]::MoveWindow($hwnd, $Screen.Left + 40, $Screen.Top + 40,
            [Math]::Min($mw, $Screen.Width - 80),
            [Math]::Min($mh, $Screen.Height - 120), $true) | Out-Null
        Start-Sleep -Milliseconds 600

        # Bring to front (verified) and let render/animation settle.
        if (-not (Set-Foreground $hwnd)) { throw "could not bring window '$name' to foreground" }
        Start-Sleep -Milliseconds 1400

        # Prefer DWM frame bounds (excludes drop shadow margin).
        $rect = New-Object Win32+RECT
        $hr = [Win32]::DwmGetWindowAttribute($hwnd, 9, [ref]$rect, [Runtime.InteropServices.Marshal]::SizeOf($rect))
        if ($hr -ne 0) { [Win32]::GetWindowRect($hwnd, [ref]$rect) | Out-Null }

        $w = $rect.Right - $rect.Left
        $hh = $rect.Bottom - $rect.Top
        if ($w -le 0 -or $hh -le 0) { throw "bad window rect for '$name'" }

        $bmp = New-Object System.Drawing.Bitmap $w, $hh
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($rect.Left, $rect.Top, 0, 0, (New-Object System.Drawing.Size $w, $hh))
        $g.Dispose()
        $bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
        "$name -> $w x $hh"
    }
    finally {
        if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Milliseconds 350
    }
}
"DONE"