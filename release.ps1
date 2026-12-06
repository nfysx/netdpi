# NetDPI 发布打包脚本（Windows）
# 用法： powershell -ExecutionPolicy Bypass -File release.ps1   （或双击 release.bat）
# 产物： dist\NetDPI-1.2-windows-x64.zip / NetDPI-1.2-linux-x64.tar.gz / NetDPI-1.2-source.zip / SHA256SUMS.txt

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$ver = "1.2"
$name = "NetDPI-$ver"
$dist = Join-Path $root "dist"
$stage = Join-Path $dist "stage"
$build = Join-Path $dist ".build"

Write-Host "== NetDPI $ver 发布打包 ==" -ForegroundColor Cyan
if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
New-Item -ItemType Directory -Force -Path $stage, $build | Out-Null

# 1) 编译（一次编译，两个平台共用同一套 class）
$classes = Join-Path $build "classes"
New-Item -ItemType Directory -Force -Path $classes | Out-Null
$srcList = Join-Path $build "src_list.txt"
Get-ChildItem -Recurse -Filter *.java (Join-Path $root "src\main\java") |
    ForEach-Object { $_.FullName } | Set-Content -Encoding ascii $srcList
Write-Host "编译中..."
& javac -Xlint:all -encoding UTF-8 -d $classes "@$srcList"
if ($LASTEXITCODE -ne 0) { throw "编译失败" }
$classCount = (Get-ChildItem -Recurse -Filter *.class $classes | Measure-Object).Count
Write-Host "  编译完成：$classCount 个 class" -ForegroundColor Green

# 2) 公共内容
function Copy-Common($target) {
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    Copy-Item (Join-Path $root "README.md"), (Join-Path $root "LICENSE"),
              (Join-Path $root "RELEASE-NOTES.md") -Destination $target
    foreach ($d in @("web", "rules", "samples", "docs")) {
        Copy-Item (Join-Path $root $d) -Destination $target -Recurse
    }
    Get-ChildItem (Join-Path $target "samples") -File |
        Where-Object { $_.Name -ne "demo.pcap" } | Remove-Item -Force
}

# 3) Windows 包
$win = Join-Path $stage "win\$name"
Copy-Common $win
Copy-Item (Join-Path $root "windows") -Destination $win -Recurse
Remove-Item (Join-Path $win "windows\out") -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $win "windows\src_list.txt") -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path (Join-Path $win "windows\out") | Out-Null
Copy-Item "$classes\*" (Join-Path $win "windows\out") -Recurse
Write-Host "  暂存 Windows 包完成" -ForegroundColor Green

# 4) Linux 包
$lin = Join-Path $stage "linux\$name"
Copy-Common $lin
Copy-Item (Join-Path $root "linux") -Destination $lin -Recurse
Remove-Item (Join-Path $lin "linux\out") -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $lin "linux\src_list.txt") -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path (Join-Path $lin "linux\out") | Out-Null
Copy-Item "$classes\*" (Join-Path $lin "linux\out") -Recurse
Write-Host "  暂存 Linux 包完成" -ForegroundColor Green

# 5) 源码包（按 git 索引导出，自动排除 out/ data/ dist/）
$srcStage = Join-Path $stage "source\$name-source"
New-Item -ItemType Directory -Force -Path $srcStage | Out-Null
$tracked = @(& git ls-files)
if ($LASTEXITCODE -ne 0 -or $tracked.Count -eq 0) { throw "需要先 git add，才能按索引导出源码包" }
foreach ($f in $tracked) {
    $dst = Join-Path $srcStage $f
    $dir = Split-Path -Parent $dst
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    Copy-Item (Join-Path $root $f) -Destination $dst -Force
}
Write-Host "  暂存源码包完成（$($tracked.Count) 个文件）" -ForegroundColor Green

# 6) 打压缩包
$zipWin = Join-Path $dist "$name-windows-x64.zip"
$tgzLin = Join-Path $dist "$name-linux-x64.tar.gz"
$zipSrc = Join-Path $dist "$name-source.zip"

Compress-Archive -Path $win -DestinationPath $zipWin -CompressionLevel Optimal
Compress-Archive -Path $srcStage -DestinationPath $zipSrc -CompressionLevel Optimal
& tar -czf $tgzLin -C (Join-Path $stage "linux") $name
if ($LASTEXITCODE -ne 0) { Write-Warning "tar 打包失败，可改用 7z 手动打包" }

# 7) 校验和 + 清理中间目录
$sums = Join-Path $dist "SHA256SUMS.txt"
Get-ChildItem $dist -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } |
    Sort-Object Name | ForEach-Object {
        $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
        "{0}  {1}" -f $h, $_.Name
    } | Set-Content -Encoding ascii $sums
Remove-Item -Recurse -Force $stage, $build -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "== 产物 ==" -ForegroundColor Cyan
Get-ChildItem $dist -File | Sort-Object Name |
    ForEach-Object { "{0,-34} {1,8} KB" -f $_.Name, [math]::Round($_.Length / 1KB) }
Write-Host ""
Write-Host "校验： sha256sum -c SHA256SUMS.txt（Windows 用 Get-FileHash）" -ForegroundColor DarkGray
