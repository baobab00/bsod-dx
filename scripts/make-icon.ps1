# Generates assets/icon.png (256x256), a BSOD-themed icon. Run with Windows
# PowerShell 5.1 (powershell.exe) which ships the full GDI+ System.Drawing.
param([string]$OutPath = "$PSScriptRoot\..\icon.png")
Add-Type -AssemblyName System.Drawing
$S = 256
$bmp = New-Object System.Drawing.Bitmap $S, $S
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
$bg = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(0, 120, 215))
$g.FillRectangle($bg, 0, 0, $S, $S)
$white = [System.Drawing.Brushes]::White
$face = New-Object System.Drawing.Font 'Segoe UI', 150, ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Pixel)
$sf = New-Object System.Drawing.StringFormat
$sf.Alignment = [System.Drawing.StringAlignment]::Center
$sf.LineAlignment = [System.Drawing.StringAlignment]::Center
$g.DrawString(':(', $face, $white, (New-Object System.Drawing.RectangleF 0, -18, $S, $S), $sf)
$label = New-Object System.Drawing.Font 'Segoe UI', 38, ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Pixel)
$sf2 = New-Object System.Drawing.StringFormat
$sf2.Alignment = [System.Drawing.StringAlignment]::Center
$g.DrawString('BSOD-DX', $label, $white, (New-Object System.Drawing.RectangleF 0, 190, $S, 60), $sf2)
$g.Dispose()
$full = [System.IO.Path]::GetFullPath($OutPath)
$bmp.Save($full, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
Write-Output "wrote $full"
