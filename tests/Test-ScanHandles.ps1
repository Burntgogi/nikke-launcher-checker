#requires -Version 5.1
$ErrorActionPreference = 'Stop'

$source = Join-Path (Split-Path $PSScriptRoot) 'Check-Nikke.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }

# Load the real functions while keeping the host's registry and installed apps out of the fixture.
$functions = @('Initialize-CheckedFile', 'Open-ScanArtifact', 'Read-Artifact', 'Get-BytesHash',
    'Get-ArtifactText', 'Test-LauncherFile', 'Test-CacheFile')
foreach ($function in $functions) {
    $definition = $ast.Find({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $function
    }, $false)
    . ([scriptblock]::Create($definition.Extent.Text))
}
$messages = @{
    UnsafePath = 'unsafe path'; UnsafeFileHandle = 'unsafe file'; OpenedPathMismatch = 'path mismatch'
    SizeLimit = 'file too large'; ActionSizeLimit = 'DLL too large'; FileReadIncomplete = 'short read'
    DebugLogFile = '{0} | {1}'; LogExecution = '{0} execution markers'; PayloadHash = 'fixture hash'
}
$scan = @{ Issues = 0; DebugLogs = 0; CacheFiles = 0; PayloadFiles = 0 }
$reports = [Collections.Generic.List[string]]::new()
$gaps = [Collections.Generic.List[string]]::new()
$findings = [Collections.Generic.List[string]]::new()
$payloadCandidates = @{}
$payloadHashes = @{}
$loaderHashes = @{}
$loaderCacheNames = @()
$loaderUrl = $payloadUrl = 'NO_MATCH'
function Write-Report($message) { $reports.Add($message) }
function Add-Gap($path, $reason) { $gaps.Add($reason) }
function Add-Finding($stage, $evidence, $path) { $findings.Add("$stage $path") }
function Assert-Equal($actual, $expected, $label) {
    if ($actual -cne $expected) { throw "$label expected '$expected' and got '$actual'" }
    Write-Output "PASS $label"
}
function Assert-Rejected($path, $reason) {
    $before = $gaps.Count
    Assert-Equal (Read-Artifact $path -Optional) $null "rejected $([IO.Path]::GetFileName($path))"
    if ($gaps.Count -ne ($before + 1)) { throw "Expected a scan gap for $path" }
    if ($reason) { Assert-Equal $gaps[$before] $reason 'handle rejection reason' }
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('NikkeScanTest-' + [Guid]::NewGuid().ToString('N'))
$folder = [IO.Directory]::CreateDirectory((Join-Path $root 'real'))
$junction = $link = $null
try {
    $file = Join-Path $folder.FullName 'debug.log'
    [IO.File]::WriteAllText($file, 'k2f_chan registered')
    [IO.File]::SetLastWriteTime($file, [DateTime]::new(2024, 1, 2, 3, 4, 5))
    Test-LauncherFile $file Debug
    Assert-Equal $scan.DebugLogs 1 'debug log read'
    Assert-Equal $reports[0] "$file | 2024-01-02 03:04:05" 'handle timestamp'
    Assert-Equal $findings[0] "Execution $file" 'debug marker'

    $bytes = [Text.Encoding]::ASCII.GetBytes('synthetic cache bytes')
    $cache = Join-Path $folder.FullName 'cache'
    [IO.File]::WriteAllBytes($cache, $bytes)
    $payloadHashes[$bytes.Length] = Get-BytesHash $bytes
    Test-CacheFile $cache HTTP
    Test-LauncherFile $cache Tinyget
    Assert-Equal $scan.CacheFiles 1 'cache file read'
    Assert-Equal $payloadCandidates[$cache] $payloadHashes[$bytes.Length] 'same-handle bytes used for hash'

    $stream = Open-ScanArtifact $cache
    try {
        $blocked = $false
        try { [IO.File]::Move($cache, "$cache.moved") }
        catch [IO.IOException] { $blocked = $true }
        Assert-Equal $blocked $true 'rename blocked during checked read'
        $other = [IO.File]::OpenRead($cache)
        $other.Dispose()
    } finally { $stream.Dispose() }
    $quarantine = [NikkeCheckedFile]::OpenForQuarantine($cache, 'unsafe file', 'path mismatch')
    try { Assert-Equal $quarantine.Length $bytes.Length 'quarantine shares validator' }
    finally { $quarantine.Dispose() }

    $writer = [IO.File]::Open($cache, 'Open', 'Write', 'ReadWrite')
    try { Assert-Rejected $cache }
    finally { $writer.Dispose() }

    $before = $gaps.Count
    Assert-Equal (Read-Artifact (Join-Path $root 'missing') -Optional) $null 'optional missing file'
    Assert-Equal $gaps.Count $before 'optional missing file has no gap'
    Assert-Equal (Read-Artifact $cache -MaxBytes 1) $null 'checked stream length limit'

    Assert-Rejected $folder.FullName 'unsafe file'
    Assert-Rejected ($cache + ':stream') 'unsafe path'

    $junctionPath = Join-Path $root 'junction'
    $junction = New-Item -ItemType Junction -Path $junctionPath -Target $folder.FullName
    Assert-Rejected (Join-Path $junctionPath 'debug.log') 'path mismatch'

    $linkPath = Join-Path $root 'hardlink'
    $link = New-Item -ItemType HardLink -Path $linkPath -Target $file
    Assert-Rejected $linkPath 'unsafe file'
    Assert-Rejected $file 'unsafe file'

    # Symbolic links may require Developer Mode or elevation. Junction and hard-link tests always run.
    try { $link = New-Item -ItemType SymbolicLink -Path (Join-Path $root 'symlink') -Target $cache }
    catch { Write-Output "SKIP symbolic link creation: $($_.Exception.Message)" }
    if ($link.Name -eq 'symlink') { Assert-Rejected $link.FullName 'unsafe file' }
} finally {
    # Remove directory junction itself before cleaning the fixture.
    if ($junction) { [IO.Directory]::Delete($junction.FullName) }
    Remove-Item -LiteralPath $root -Force -Recurse
}
