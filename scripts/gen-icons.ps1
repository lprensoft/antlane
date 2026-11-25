Add-Type -AssemblyName System.Drawing
$dir = Join-Path (Split-Path -Parent $PSScriptRoot) "src-tauri\icons"
New-Item -ItemType Directory -Force -Path $dir | Out-Null

function Make-Png([int]$sz, [string]$out) {
    $bmp = New-Object System.Drawing.Bitmap($sz, $sz, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.Clear([System.Drawing.Color]::Transparent)
    $rect = New-Object System.Drawing.Rectangle(1, 1, ($sz - 2), ($sz - 2))
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        $rect,
        [System.Drawing.Color]::FromArgb(255, 16, 185, 129),
        [System.Drawing.Color]::FromArgb(255, 14, 165, 233),
        45.0
    )
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $r = [int]($sz * 0.22)
    $d = $r * 2
    $path.AddArc(1, 1, $d, $d, 180, 90)
    $path.AddArc($sz - $d - 1, 1, $d, $d, 270, 90)
    $path.AddArc($sz - $d - 1, $sz - $d - 1, $d, $d, 0, 90)
    $path.AddArc(1, $sz - $d - 1, $d, $d, 90, 90)
    $path.CloseFigure()
    $g.FillPath($brush, $path)
    $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, [Math]::Max(2, [int]($sz * 0.09)))
    $g.DrawEllipse($pen, [int]($sz * 0.28), [int]($sz * 0.28), [int]($sz * 0.44), [int]($sz * 0.44))
    $g.Dispose()
    $bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
}

Make-Png 32 (Join-Path $dir "32x32.png")
Make-Png 128 (Join-Path $dir "128x128.png")

$pngBytes = [System.IO.File]::ReadAllBytes((Join-Path $dir "128x128.png"))
$ms = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($ms)
$bw.Write([uint16]0)
$bw.Write([uint16]1)
$bw.Write([uint16]1)
$bw.Write([byte]128)
$bw.Write([byte]128)
$bw.Write([byte]0)
$bw.Write([byte]0)
$bw.Write([uint16]1)
$bw.Write([uint16]32)
$bw.Write([uint32]$pngBytes.Length)
$bw.Write([uint32]22)
$bw.Write($pngBytes)
$bw.Flush()
[System.IO.File]::WriteAllBytes((Join-Path $dir "icon.ico"), $ms.ToArray())
$bw.Dispose()
Write-Host "Icons generated in $dir"
