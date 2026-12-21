# Official PowerShell installer for veil (Windows x86_64)
# Usage: irm https://raw.githubusercontent.com/qinghuanandejiangshi/veil/main/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = "qinghuanandejiangshi/veil"
$Target = "x86_64-pc-windows-msvc"
$InstallDir = if ($env:VEIL_INSTALL_DIR) { $env:VEIL_INSTALL_DIR } else { Join-Path $HOME ".local\bin" }

if ($env:VEIL_VERSION) {
    $Tag = $env:VEIL_VERSION
} else {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
    $Tag = $Release.tag_name
}

$Archive = "veil-$Tag-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("veil-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    Write-Host "Installing veil $Tag ($Target)..."
    $ArchivePath = Join-Path $TmpDir $Archive
    $ChecksumsPath = Join-Path $TmpDir "checksums.txt"
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath

    $ExpectedLine = Select-String -Path $ChecksumsPath -Pattern ([regex]::Escape($Archive)) | Select-Object -First 1
    if ($ExpectedLine) {
        $Expected = ($ExpectedLine.Line -split "\s+")[0].ToLower()
        $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLower()
        if ($Expected -ne $Actual) {
            throw "SHA256 verification failed! expected=$Expected actual=$Actual"
        }
        Write-Host "Verified SHA256 checksum."
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -Path (Join-Path $TmpDir "veil.exe") -Destination (Join-Path $InstallDir "veil.exe") -Force

    Write-Host "Installed veil to $(Join-Path $InstallDir 'veil.exe')"
    if (-not ($env:PATH -split ";" | Where-Object { $_ -eq $InstallDir })) {
        Write-Host "Add $InstallDir to your PATH, then run: veil doctor"
    } else {
        Write-Host "Run 'veil doctor' to verify installation."
    }
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
