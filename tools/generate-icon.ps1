# Generates a multi-resolution assets/app-icon.ico from assets/app-icon.png.
# Classic ICO layout: BMP (DIB) entries for <256px, PNG-compressed for 256px.
# Run from repo root: powershell -ExecutionPolicy Bypass -File tools\generate-icon.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$repoRoot = Split-Path -Parent $PSScriptRoot
$src = Join-Path $repoRoot 'assets\app-icon.png'
$out = Join-Path $repoRoot 'assets\app-icon.ico'
$sizes = 16, 24, 32, 48, 64, 128, 256

function New-ResizedBitmap([System.Drawing.Image]$image, [int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.DrawImage($image, 0, 0, $size, $size)
    $g.Dispose()
    return $bmp
}

function Get-PngBytes([System.Drawing.Bitmap]$bmp) {
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()
    $ms.Dispose()
    return ,$bytes   # comma prevents the pipeline from unrolling byte[] into object[]
}
function Get-DibBytes([System.Drawing.Bitmap]$bmp) {
    # 32bpp BGRA DIB: BITMAPINFOHEADER + bottom-up pixel rows + all-zero AND mask.
    $w = $bmp.Width; $h = $bmp.Height
    $rect = New-Object System.Drawing.Rectangle 0, 0, $w, $h
    $locked = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $stride = $locked.Stride
    $topDown = New-Object byte[] ($stride * $h)
    [System.Runtime.InteropServices.Marshal]::Copy($locked.Scan0, $topDown, 0, $topDown.Length)
    $bmp.UnlockBits($locked)

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter $ms
    $hdr = New-Object byte[] 40
    [BitConverter]::GetBytes([int]40).CopyTo($hdr, 0)
    [BitConverter]::GetBytes([int]$w).CopyTo($hdr, 4)
    [BitConverter]::GetBytes([int]($h * 2)).CopyTo($hdr, 8)   # doubled height (XOR + AND mask)
    [BitConverter]::GetBytes([int16]1).CopyTo($hdr, 12)       # planes
    [BitConverter]::GetBytes([int16]32).CopyTo($hdr, 14)      # bit count
    $bw.Write($hdr)
    # Bottom-up pixel rows (DIB row 0 = image bottom).
    for ($y = $h - 1; $y -ge 0; $y--) {
        $bw.Write($topDown, $y * $stride, $w * 4)
    }
    # AND mask: 1bpp, rows padded to 4 bytes, all zero (alpha channel carries transparency).
    $andRow = [int][Math]::Ceiling($w / 32.0) * 4
    $andMask = New-Object byte[] ($andRow * $h)
    $bw.Write($andMask)
    $bw.Dispose()
    return ,$ms.ToArray()   # comma prevents the pipeline from unrolling byte[] into object[]
}

$srcImg = [System.Drawing.Image]::FromFile($src)
$entries = @()
foreach ($size in $sizes) {
    $bmp = New-ResizedBitmap $srcImg $size
    if ($size -ge 256) {
        $data = Get-PngBytes $bmp
        $dim = 0   # 0 encodes 256 in the 1-byte directory field
    } else {
        $data = Get-DibBytes $bmp
        $dim = $size
    }
    $bmp.Dispose()
    $entries += [pscustomobject]@{ Dim = $dim; Data = $data }
}
$srcImg.Dispose()

$outMs = New-Object System.IO.MemoryStream
$outW = New-Object System.IO.BinaryWriter $outMs
$outW.Write([uint16]0)                      # reserved
$outW.Write([uint16]1)                      # type = icon
$outW.Write([uint16]$entries.Count)         # count
$offset = 6 + 16 * $entries.Count
foreach ($e in $entries) {
    $d = $e.Dim
    $outW.Write([byte]$d)                   # width (0 = 256)
    $outW.Write([byte]$d)                   # height (0 = 256)
    $outW.Write([byte]0)                    # color count
    $outW.Write([byte]0)                    # reserved
    $outW.Write([uint16]1)                  # color planes
    $outW.Write([uint16]32)                 # bits per pixel
    $outW.Write([uint32]$e.Data.Length)     # bytes of image data
    $outW.Write([uint32]$offset)            # offset from file start
    $offset += $e.Data.Length
}
foreach ($e in $entries) { $outW.Write([byte[]]$e.Data) }
$outW.Dispose()
[System.IO.File]::WriteAllBytes($out, $outMs.ToArray())
$outMs.Dispose()
Write-Output ("Wrote {0} ({1} bytes, {2} sizes)" -f $out, (Get-Item $out).Length, $entries.Count)