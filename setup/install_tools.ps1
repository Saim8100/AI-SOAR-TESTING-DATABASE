# Downloads portable (no-admin, no-installer) PostgreSQL 16, JDK 21 and Neo4j 5.26 into .tools/
# Usage (from adb_assignment4/):  powershell -ExecutionPolicy Bypass -File setup\install_tools.ps1
$ErrorActionPreference = "Stop"
$root  = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $root ".tools"
$dl    = Join-Path $tools "downloads"
New-Item -ItemType Directory -Force $dl | Out-Null

$items = @(
  @{ name = "pgsql";  check = "pgsql\bin\pg_ctl.exe";
     url  = "https://get.enterprisedb.com/postgresql/postgresql-16.6-1-windows-x64-binaries.zip";
     zip  = "postgresql-16.6-binaries.zip" },
  @{ name = "jdk";    check = "jdk\bin\java.exe";
     url  = "https://api.adoptium.net/v3/binary/latest/21/ga/windows/x64/jdk/hotspot/normal/eclipse?project=jdk";
     zip  = "jdk21.zip" },
  @{ name = "neo4j";  check = "neo4j\bin\neo4j.bat";
     url  = "https://dist.neo4j.org/neo4j-community-5.26.0-windows.zip";
     zip  = "neo4j-community-5.26.0.zip" }
)

foreach ($it in $items) {
  if (Test-Path (Join-Path $tools $it.check)) { Write-Host "[skip] $($it.name) already installed"; continue }
  $zip = Join-Path $dl $it.zip
  if (-not (Test-Path $zip)) {
    Write-Host "[download] $($it.name) ..."
    curl.exe -L --fail --retry 3 -o $zip $it.url
    if ($LASTEXITCODE -ne 0) { throw "download failed: $($it.url)" }
  }
  Write-Host "[extract] $($it.name) ..."
  $tmp = Join-Path $tools "_extract_$($it.name)"
  if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
  New-Item -ItemType Directory -Force $tmp | Out-Null
  tar.exe -xf $zip -C $tmp
  if ($LASTEXITCODE -ne 0) { throw "extract failed: $zip" }
  # Each archive has a single top-level folder; move it to .tools/<name>
  $inner = Get-ChildItem $tmp -Directory | Select-Object -First 1
  $dest = Join-Path $tools $it.name
  if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
  Move-Item $inner.FullName $dest
  Remove-Item -Recurse -Force $tmp
  Write-Host "[ok] $($it.name) -> $dest"
}
Write-Host "All tools installed in $tools"
