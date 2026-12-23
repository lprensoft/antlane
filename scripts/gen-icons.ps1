using namespace System.Windows.Media
using namespace System.Windows.Media.Imaging

# Regenerate the checked-in Windows and dashboard assets from the two C1 masters.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName WindowsBase, PresentationCore
$root = Split-Path -Parent $PSScriptRoot
$icons = Join-Path $root 'src-tauri\icons'
$public = Join-Path $root 'ui\public'
$standard = [xml](Get-Content -Raw (Join-Path $icons 'icon.svg'))
$small = [xml](Get-Content -Raw (Join-Path $public 'app-icon-small.svg'))

function New-AntlanePng([int]$size) {
    # Both masters use solid paths on a 100-unit canvas. The small master
    # opens the gaps around the curve so they survive at notification sizes.
    $source = if ($size -le 24) { $small } else { $standard }
    $factor = if ($size -le 64) { 8 } else { 4 }
    $pixels = $size * $factor
    $visual = [DrawingVisual]::new()
    $context = $visual.RenderOpen()
    $context.PushTransform([ScaleTransform]::new($pixels / 100, $pixels / 100))
    foreach ($path in $source.svg.path) {
        $context.DrawGeometry([Brush]$path.fill, $null, [Geometry]::Parse($path.d))
    }
    $context.Pop()
    $context.Close()

    $bitmap = [RenderTargetBitmap]::new($pixels, $pixels, 96, 96, [PixelFormats]::Pbgra32)
    $bitmap.Render($visual)
    $scaled = [TransformedBitmap]::new($bitmap, [ScaleTransform]::new(1 / $factor, 1 / $factor))
    $encoder = [PngBitmapEncoder]::new()
    $encoder.Frames.Add([BitmapFrame]::Create($scaled))
    $stream = [System.IO.MemoryStream]::new()
    try {
        $encoder.Save($stream)
        return ,$stream.ToArray()
    } finally {
        $stream.Dispose()
    }
}

# Windows uses different native sizes for the tray and taskbar at each DPI.
$sizes = 16, 20, 24, 28, 32, 40, 48, 56, 64, 96, 128, 256
$frames = @{}
foreach ($size in $sizes) {
    $frames[$size] = New-AntlanePng $size
}
$stream = [System.IO.MemoryStream]::new()
$writer = [System.IO.BinaryWriter]::new($stream)
try {
    $writer.Write([uint16]0)
    $writer.Write([uint16]1)
    $writer.Write([uint16]$frames.Count)
    $offset = 6 + 16 * $frames.Count
    foreach ($size in $sizes) {
        # ICO encodes 256 as zero in the one-byte width and height fields.
        $side = $size % 256
        $writer.Write([byte[]]@($side, $side, 0, 0))
        $writer.Write([uint16]1)
        $writer.Write([uint16]32)
        $writer.Write([uint32]$frames[$size].Length)
        $writer.Write([uint32]$offset)
        $offset += $frames[$size].Length
    }
    foreach ($size in $sizes) { $writer.Write($frames[$size]) }
    $writer.Flush()
    [System.IO.File]::WriteAllBytes((Join-Path $icons 'icon.ico'), $stream.ToArray())
} finally {
    $writer.Dispose()
}

[System.IO.File]::WriteAllBytes((Join-Path $icons '32x32.png'), $frames[32])
[System.IO.File]::WriteAllBytes((Join-Path $icons '128x128.png'), $frames[128])
[System.IO.File]::WriteAllBytes((Join-Path $icons '128x128@2x.png'), $frames[256])
[System.IO.File]::WriteAllBytes((Join-Path $icons 'icon.png'), (New-AntlanePng 512))
[System.IO.File]::WriteAllBytes((Join-Path $public 'app-icon.png'), $frames[128])
