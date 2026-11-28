# The hosted Windows Server images do not always attach the Cloud Files driver
# to their temporary volume. The server-key integration test needs a real
# registered sync root and its neighbor on a local NTFS volume.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or -not $env:GITHUB_ENV) {
    throw 'This setup is only for disposable GitHub-hosted runners.'
}
$tempPath = [IO.Path]::GetTempPath()
$volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($tempPath))
if ($volume.DriveFormat -ne 'NTFS' -or $volume.DriveType -ne 'Fixed') {
    $tempPath = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Temp'
    $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($tempPath))
    if ($volume.DriveFormat -ne 'NTFS' -or $volume.DriveType -ne 'Fixed') {
        throw 'The Cloud Files integration test needs a local NTFS volume.'
    }
    [IO.Directory]::CreateDirectory($tempPath) | Out-Null
    "TEMP=$tempPath", "TMP=$tempPath" | Out-File -Append -Encoding utf8 $env:GITHUB_ENV
}

$driver = Get-CimInstance Win32_SystemDriver -Filter "Name='CldFlt'"
if (-not $driver) { throw 'The Windows Cloud Files filter is not installed on this runner.' }
if ($driver.StartMode -eq 'Disabled') {
    sc.exe config CldFlt start= demand
    if ($LASTEXITCODE -ne 0) { throw 'Could not enable the Cloud Files test driver.' }
}
if ($driver.State -ne 'Running') {
    fltmc.exe load CldFlt
    if ($LASTEXITCODE -ne 0) { throw 'Could not load the Cloud Files test driver.' }
}
$drive = $volume.Name.TrimEnd('\')
$instances = fltmc.exe instances -v $drive
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect filter instances on the test volume.' }
if (-not ($instances -match '^\s*CldFlt\s')) {
    fltmc.exe attach CldFlt $drive
    if ($LASTEXITCODE -ne 0) { throw 'Could not attach the Cloud Files test driver to the NTFS volume.' }
}
