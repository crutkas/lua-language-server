param(
    [string] $Root = (Join-Path $PSScriptRoot '..\..'),
    [string[]] $PePath = @(),
    [switch] $SkipRuntimeSmoke,
    [switch] $RequireArm64SetjmpObject
)

$ErrorActionPreference = 'Stop'
$expectedMachine = 0xAA64
$rootPath = (Resolve-Path $Root).Path

if ($env:PROCESSOR_ARCHITECTURE -ne 'ARM64' -or $env:PROCESSOR_ARCHITEW6432) {
    throw "Expected a native ARM64 process, got PROCESSOR_ARCHITECTURE=$env:PROCESSOR_ARCHITECTURE PROCESSOR_ARCHITEW6432=$env:PROCESSOR_ARCHITEW6432"
}

function Get-PeMachine {
    param([Parameter(Mandatory)] [string] $Path)

    $stream = [IO.File]::OpenRead($Path)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        if ($reader.ReadUInt16() -ne 0x5A4D) {
            throw "$Path is not a PE file"
        }
        $stream.Position = 0x3c
        $peOffset = $reader.ReadInt32()
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x00004550) {
            throw "$Path has an invalid PE signature"
        }
        return $reader.ReadUInt16()
    }
    finally {
        $reader.Dispose()
        $stream.Dispose()
    }
}

function Get-DisplayPath {
    param([Parameter(Mandatory)] [string] $Path)

    $prefix = $rootPath.TrimEnd('\') + '\'
    if ($Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        return $Path.Substring($prefix.Length)
    }
    return $Path
}

if ($PePath.Count -eq 0) {
    $binPath = Join-Path $rootPath 'bin'
    $peFiles = @(
        Get-ChildItem $binPath -Recurse -File |
            Where-Object { $_.Extension -in '.exe', '.dll' }
    )
}
else {
    $peFiles = @(
        foreach ($path in $PePath) {
            Get-Item (Resolve-Path $path).Path
        }
    )
}

if ($peFiles.Count -eq 0) {
    throw 'No PE files found to verify'
}

$inventory = foreach ($file in $peFiles) {
    $machine = Get-PeMachine $file.FullName
    if ($machine -ne $expectedMachine) {
        throw "$($file.FullName) has PE machine 0x$($machine.ToString('X4')); expected 0xAA64"
    }
    [PSCustomObject]@{
        Path    = Get-DisplayPath $file.FullName
        Machine = '0xAA64'
        Bytes   = $file.Length
        SHA256  = (Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

$inventory | Sort-Object Path | Format-Table -AutoSize

if ($RequireArm64SetjmpObject) {
    $objects = @(Get-ChildItem (Join-Path $rootPath 'build') -Recurse -Filter fast_setjmp_arm64.obj -File)
    if ($objects.Count -eq 0) {
        throw 'No fast_setjmp_arm64.obj build artifact found'
    }
    foreach ($object in $objects) {
        $bytes = [IO.File]::ReadAllBytes($object.FullName)
        $machine = [BitConverter]::ToUInt16($bytes, 0)
        if ($machine -ne $expectedMachine) {
            throw "$($object.FullName) has COFF machine 0x$($machine.ToString('X4')); expected 0xAA64"
        }
        Write-Host "$(Get-DisplayPath $object.FullName): COFF machine 0xAA64"
    }
}

if ($SkipRuntimeSmoke) {
    return
}

$serverPath = Join-Path $rootPath 'bin\lua-language-server.exe'
$changelog = Get-Content (Join-Path $rootPath 'changelog.md') -Raw
$versionMatch = [regex]::Match($changelog, '(?m)^## (\d+\.\d+\.\d+)\r?$')
if (-not $versionMatch.Success) {
    throw 'Unable to determine the source version from changelog.md'
}
$expectedVersion = $versionMatch.Groups[1].Value

Push-Location $rootPath
try {
    $versionOutput = (& $serverPath --version 2>&1) -join "`n"
    if ($LASTEXITCODE -ne 0) {
        throw "Version smoke test exited with code $LASTEXITCODE`: $versionOutput"
    }
}
finally {
    Pop-Location
}
if ($versionOutput.Trim() -ne $expectedVersion) {
    throw "Version smoke test returned '$($versionOutput.Trim())'; expected '$expectedVersion'"
}
Write-Host "Version smoke test: $expectedVersion"

function Send-LspMessage {
    param(
        [Parameter(Mandatory)] [Diagnostics.Process] $Process,
        [Parameter(Mandatory)] [hashtable] $Message
    )

    $json = $Message | ConvertTo-Json -Depth 20 -Compress
    $payload = [Text.Encoding]::UTF8.GetBytes($json)
    $header = [Text.Encoding]::ASCII.GetBytes("Content-Length: $($payload.Length)`r`n`r`n")
    $Process.StandardInput.BaseStream.Write($header, 0, $header.Length)
    $Process.StandardInput.BaseStream.Write($payload, 0, $payload.Length)
    $Process.StandardInput.BaseStream.Flush()
}

function Read-StreamBytes {
    param(
        [Parameter(Mandatory)] [IO.Stream] $Stream,
        [Parameter(Mandatory)] [byte[]] $Buffer,
        [Parameter(Mandatory)] [int] $Offset,
        [Parameter(Mandatory)] [int] $Count,
        [int] $TimeoutMilliseconds = 60000
    )

    $total = 0
    while ($total -lt $Count) {
        $task = $Stream.ReadAsync($Buffer, $Offset + $total, $Count - $total)
        if (-not $task.Wait($TimeoutMilliseconds)) {
            throw 'Timed out waiting for language server output'
        }
        $read = $task.Result
        if ($read -eq 0) {
            throw 'Language server closed stdout unexpectedly'
        }
        $total += $read
    }
}

function Read-LspMessage {
    param([Parameter(Mandatory)] [Diagnostics.Process] $Process)

    $headerBytes = [Collections.Generic.List[byte]]::new()
    while ($headerBytes.Count -lt 65536) {
        $next = [byte[]]::new(1)
        Read-StreamBytes $Process.StandardOutput.BaseStream $next 0 1
        $headerBytes.Add($next[0])
        $count = $headerBytes.Count
        if ($count -ge 4 `
            -and $headerBytes[$count - 4] -eq 13 `
            -and $headerBytes[$count - 3] -eq 10 `
            -and $headerBytes[$count - 2] -eq 13 `
            -and $headerBytes[$count - 1] -eq 10) {
            break
        }
    }
    if ($headerBytes.Count -ge 65536) {
        throw 'Language server returned an oversized LSP header'
    }

    $header = [Text.Encoding]::ASCII.GetString($headerBytes.ToArray())
    $lengthMatch = [regex]::Match($header, '(?im)^Content-Length:\s*(\d+)\s*$')
    if (-not $lengthMatch.Success) {
        throw "Language server returned an invalid LSP header: $header"
    }

    $body = [byte[]]::new([int]$lengthMatch.Groups[1].Value)
    Read-StreamBytes $Process.StandardOutput.BaseStream $body 0 $body.Length
    return [Text.Encoding]::UTF8.GetString($body) | ConvertFrom-Json
}

function Wait-LspResponse {
    param(
        [Parameter(Mandatory)] [Diagnostics.Process] $Process,
        [Parameter(Mandatory)] [int] $Id
    )

    for ($attempt = 0; $attempt -lt 200; $attempt++) {
        $message = Read-LspMessage $Process
        $hasId = $null -ne $message.PSObject.Properties['id']
        $hasMethod = $null -ne $message.PSObject.Properties['method']
        if ($hasId -and $hasMethod) {
            Send-LspMessage $Process @{
                jsonrpc = '2.0'
                id      = $message.id
                result  = $null
            }
            continue
        }
        if ($hasId -and ([string]$message.id) -eq ([string]$Id)) {
            if ($null -ne $message.PSObject.Properties['error']) {
                throw "LSP request $Id failed: $($message.error | ConvertTo-Json -Compress)"
            }
            return $message
        }
    }
    throw "Did not receive LSP response $Id"
}

$smokeRoot = Join-Path ([IO.Path]::GetTempPath()) "luals-arm64-smoke-$([Guid]::NewGuid().ToString('N'))"
$smokeFile = Join-Path $smokeRoot 'attach.lua'
New-Item $smokeRoot -ItemType Directory | Out-Null
Set-Content $smokeFile -Value 'local value = 42' -Encoding utf8NoBOM

$startInfo = [Diagnostics.ProcessStartInfo]::new()
$startInfo.FileName = $serverPath
$startInfo.WorkingDirectory = $rootPath
$startInfo.UseShellExecute = $false
$startInfo.CreateNoWindow = $true
$startInfo.RedirectStandardInput = $true
$startInfo.RedirectStandardOutput = $true
$startInfo.RedirectStandardError = $true

$server = [Diagnostics.Process]::new()
$server.StartInfo = $startInfo
try {
    if (-not $server.Start()) {
        throw 'Failed to start lua-language-server.exe'
    }

    $rootUri = ([Uri]$smokeRoot).AbsoluteUri
    $fileUri = ([Uri]$smokeFile).AbsoluteUri
    Send-LspMessage $server @{
        jsonrpc = '2.0'
        id      = 1
        method  = 'initialize'
        params  = @{
            processId        = $null
            clientInfo       = @{ name = 'arm64-native-smoke'; version = '1.0' }
            rootPath         = $smokeRoot
            rootUri          = $rootUri
            capabilities     = @{
                workspace    = @{ configuration = $false; workspaceFolders = $true }
                textDocument = @{ hover = @{}; synchronization = @{} }
            }
            workspaceFolders = @(@{ uri = $rootUri; name = 'arm64-smoke' })
        }
    }
    $initialize = Wait-LspResponse $server 1
    if ($null -eq $initialize.result.capabilities) {
        throw 'Initialize response did not contain server capabilities'
    }
    Write-Host "LSP initialize: server version $($initialize.result.serverInfo.version)"

    Send-LspMessage $server @{
        jsonrpc = '2.0'
        method  = 'initialized'
        params  = @{}
    }
    Send-LspMessage $server @{
        jsonrpc = '2.0'
        method  = 'textDocument/didOpen'
        params  = @{
            textDocument = @{
                uri        = $fileUri
                languageId = 'lua'
                version    = 1
                text       = 'local value = 42'
            }
        }
    }
    Send-LspMessage $server @{
        jsonrpc = '2.0'
        id      = 2
        method  = 'textDocument/hover'
        params  = @{
            textDocument = @{ uri = $fileUri }
            position     = @{ line = 0; character = 7 }
        }
    }
    $null = Wait-LspResponse $server 2
    Write-Host 'LSP attach: textDocument/hover response received'

    Send-LspMessage $server @{
        jsonrpc = '2.0'
        id      = 3
        method  = 'shutdown'
        params  = $null
    }
    $null = Wait-LspResponse $server 3
    Send-LspMessage $server @{
        jsonrpc = '2.0'
        method  = 'exit'
        params  = $null
    }
    $server.StandardInput.Close()
    if (-not $server.WaitForExit(10000)) {
        throw 'Language server did not exit after shutdown'
    }
    if ($server.ExitCode -ne 0) {
        throw "Language server exited with code $($server.ExitCode)"
    }
}
catch {
    if (-not $server.HasExited) {
        $server.Kill($true)
        $server.WaitForExit()
    }
    $stderr = $server.StandardError.ReadToEnd()
    if ($stderr) {
        Write-Error $stderr
    }
    throw
}
finally {
    $server.Dispose()
    Remove-Item $smokeRoot -Recurse -Force -ErrorAction SilentlyContinue
}
