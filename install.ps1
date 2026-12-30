# Installs the latest egrix release on Windows:
#   irm https://raw.githubusercontent.com/juninmd/egrix/main/install.ps1 | iex
# The binary goes to %LOCALAPPDATA%\Programs\egrix, or to $env:EGRIX_INSTALL_DIR
# when it is set, and that directory is added to your user PATH.
# Works in Windows PowerShell 5.1 and later. It throws instead of calling exit,
# which would close the terminal it was pasted into.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    if (-not [Environment]::Is64BitOperatingSystem) {
        throw 'egrix install: there is no 32-bit binary; use: cargo install --locked egrix'
    }
    $asset = 'egrix-windows-x86_64.exe'
    $base = 'https://github.com/juninmd/egrix/releases/latest/download'
    $dir = if ($env:EGRIX_INSTALL_DIR) { $env:EGRIX_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\egrix' }
    $target = Join-Path $dir 'egrix.exe'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $tmp = Join-Path $dir "egrix_install_$PID.exe"
    $sums = Join-Path $dir "egrix_install_$PID.txt"

    try {
        Write-Host "Downloading $asset"
        Invoke-WebRequest -UseBasicParsing "$base/$asset" -OutFile $tmp
        Invoke-WebRequest -UseBasicParsing "$base/sha256sums.txt" -OutFile $sums
        $want = Get-Content $sums | ForEach-Object { $hash, $name = -split $_; if ($name -eq $asset) { $hash } }
        if (-not $want) { throw "egrix install: sha256sums.txt has no entry for $asset" }
        if ((Get-FileHash -Algorithm SHA256 $tmp).Hash -ne $want) {
            throw "egrix install: SHA-256 mismatch for $asset; nothing was installed"
        }
        $version = & $tmp --version
        if ($LASTEXITCODE -ne 0) { throw 'egrix install: the binary does not run on this system' }

        # A running egrix.exe cannot be overwritten, but it can be renamed away.
        # egrix deletes the .old file itself after a later update.
        if (Test-Path $target) {
            $old = "$target.old.$PID"
            Move-Item -Force $target $old
            try { Move-Item $tmp $target } catch { Move-Item $old $target; throw }
            Remove-Item -Force $old -ErrorAction SilentlyContinue
        } else {
            Move-Item $tmp $target
        }
    } finally {
        Remove-Item -Force $tmp, $sums -ErrorAction SilentlyContinue
    }
    Write-Host "Installed $version to $target"

    # Read the raw value: entries like %USERPROFILE%\bin must stay unexpanded.
    $key = Get-Item 'HKCU:\Environment'
    $path = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    if (($path -split ';') -notcontains $dir) {
        $new = (@($path.TrimEnd(';'), $dir) | Where-Object { $_ }) -join ';'
        Set-ItemProperty 'HKCU:\Environment' -Name Path -Value $new -Type ExpandString
        # Setting any variable through .NET tells open programs to reload PATH.
        [Environment]::SetEnvironmentVariable('EGRIX_INSTALL_REFRESH', $null, 'User')
        Write-Host "Added $dir to your user PATH"
    }
    if (($env:Path -split ';') -notcontains $dir) { $env:Path = "$env:Path;$dir" }

    $found = (Get-Command egrix -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if ($found -and $found -ne $target) {
        Write-Host "Note: egrix still runs $found, which comes first on your PATH."
    }
}
