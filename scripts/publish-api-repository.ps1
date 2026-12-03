#requires -Version 5.1
<#
.SYNOPSIS
Stages the fork's built public API in a portable Maven repository tree.
.DESCRIPTION
Run after building authme-api. No Maven installation, account, network access or local Maven cache
is used. Publication versions are immutable: rerunning with identical bytes is safe; different
bytes at an existing version are rejected. Publish a new version for a changed API.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidatePattern('^[0-9][A-Za-z0-9._-]*$')]
    [string] $Version = '6.0.2-prejoin.3',
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._/-]*$')]
    [string] $GitTag = 'codex/prejoin-verification-api',
    [string] $ApiJar,
    [string] $RepositoryRoot,
    [string] $SourceRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not $RepositoryRoot) { $RepositoryRoot = Join-Path $projectRoot 'maven-repo' }
if (-not $SourceRoot) { $SourceRoot = Join-Path $projectRoot 'authme-api/src/main/java' }
$RepositoryRoot = [System.IO.Path]::GetFullPath($RepositoryRoot)
$SourceRoot = [System.IO.Path]::GetFullPath($SourceRoot)
if (-not (Test-Path -LiteralPath $SourceRoot -PathType Container)) {
    throw "API Java sources are missing: $SourceRoot"
}
if (-not $ApiJar) {
    $candidates = @(Get-ChildItem -LiteralPath (Join-Path $projectRoot 'authme-api/target') -Filter 'authme-api-*.jar' -File |
        Where-Object { $_.Name -notmatch '-(sources|javadoc|tests)\.jar$' })
    if ($candidates.Count -ne 1) {
        throw 'Pass -ApiJar explicitly when authme-api/target does not contain exactly one built API jar.'
    }
    $ApiJar = $candidates[0].FullName
}
$ApiJar = [System.IO.Path]::GetFullPath($ApiJar)
if (-not (Test-Path -LiteralPath $ApiJar -PathType Leaf)) { throw "Built API jar is missing: $ApiJar" }
$inspection = [System.IO.Compression.ZipFile]::OpenRead($ApiJar)
try {
    if ($null -eq $inspection.GetEntry('fr/xephi/authme/events/PreJoinVerifiedEvent.class')) {
        throw 'The supplied jar does not contain this fork''s PreJoinVerifiedEvent API. Rebuild authme-api first.'
    }
} finally {
    $inspection.Dispose()
}

$groupId = 'lt.terzer.authme'
$artifactId = 'authme-api'
$baseName = "$artifactId-$Version"
$destination = [System.IO.Path]::GetFullPath((Join-Path $RepositoryRoot "lt/terzer/authme/$artifactId/$Version"))
if (-not $destination.StartsWith($RepositoryRoot.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar,
        [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'Maven artifact destination must stay inside RepositoryRoot.'
}

$temporaryRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
$staging = [System.IO.Path]::GetFullPath((Join-Path $temporaryRoot ('authme-api-publication-' + [Guid]::NewGuid().ToString('N'))))
[System.IO.Directory]::CreateDirectory($staging) | Out-Null
$utf8 = [System.Text.UTF8Encoding]::new($false)
try {
    Copy-Item -LiteralPath $ApiJar -Destination (Join-Path $staging "$baseName.jar")
    $sourcesJar = Join-Path $staging "$baseName-sources.jar"
    $sources = [System.IO.Compression.ZipFile]::Open($sourcesJar, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $paths = [string[]]@(Get-ChildItem -LiteralPath $SourceRoot -Recurse -File -Filter '*.java' |
            ForEach-Object { $_.FullName })
        [System.Array]::Sort($paths, [System.StringComparer]::Ordinal)
        foreach ($path in $paths) {
            $relative = $path.Substring($SourceRoot.TrimEnd('\', '/').Length + 1).Replace('\', '/')
            $entry = $sources.CreateEntry($relative, [System.IO.Compression.CompressionLevel]::NoCompression)
            $entry.LastWriteTime = [DateTimeOffset]::new(1980, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
            $entry.ExternalAttributes = 0
            $stream = $entry.Open()
            try {
                # Normalize checkout line endings and omit UTF-8 BOMs for repeatable source archives.
                $bytes = $utf8.GetBytes([System.IO.File]::ReadAllText($path).Replace("`r`n", "`n"))
                $stream.Write($bytes, 0, $bytes.Length)
            } finally { $stream.Dispose() }
        }
        $license = Join-Path $projectRoot 'LICENSE'
        if (Test-Path -LiteralPath $license -PathType Leaf) {
            $entry = $sources.CreateEntry('META-INF/LICENSE', [System.IO.Compression.CompressionLevel]::NoCompression)
            $entry.LastWriteTime = [DateTimeOffset]::new(1980, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
            $entry.ExternalAttributes = 0
            $stream = $entry.Open()
            try {
                $bytes = $utf8.GetBytes([System.IO.File]::ReadAllText($license).Replace("`r`n", "`n"))
                $stream.Write($bytes, 0, $bytes.Length)
            } finally { $stream.Dispose() }
        }
    } finally { $sources.Dispose() }

    $pom = @"
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>$groupId</groupId>
  <artifactId>$artifactId</artifactId>
  <version>$Version</version>
  <packaging>jar</packaging>
  <name>TerZer AuthMe public API</name>
  <description>AuthMe public Bukkit API with the connection-bound PreJoinVerifiedEvent extension.</description>
  <url>https://github.com/TerZer/AuthMeReloaded</url>
  <licenses>
    <license>
      <name>GNU General Public License, version 3</name>
      <url>https://www.gnu.org/licenses/gpl-3.0.html</url>
      <distribution>repo</distribution>
    </license>
  </licenses>
  <scm>
    <connection>scm:git:https://github.com/TerZer/AuthMeReloaded.git</connection>
    <developerConnection>scm:git:ssh://git@github.com/TerZer/AuthMeReloaded.git</developerConnection>
    <url>https://github.com/TerZer/AuthMeReloaded/tree/$GitTag</url>
    <tag>$GitTag</tag>
  </scm>
  <properties>
    <maven.compiler.release>8</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
  <repositories>
    <repository>
      <id>spigotmc-snapshots</id>
      <url>https://hub.spigotmc.org/nexus/content/repositories/snapshots/</url>
      <releases><enabled>false</enabled></releases>
      <snapshots><enabled>true</enabled></snapshots>
    </repository>
  </repositories>
  <dependencies>
    <dependency>
      <groupId>org.spigotmc</groupId>
      <artifactId>spigot-api</artifactId>
      <version>1.16.5-R0.1-SNAPSHOT</version>
      <scope>provided</scope>
    </dependency>
  </dependencies>
</project>
"@
    [System.IO.File]::WriteAllText((Join-Path $staging "$baseName.pom"), $pom.Replace("`r`n", "`n") + "`n", $utf8)
    foreach ($artifact in @(Get-ChildItem -LiteralPath $staging -File)) {
        foreach ($algorithm in @('SHA1', 'SHA256')) {
            $digest = (Get-FileHash -LiteralPath $artifact.FullName -Algorithm $algorithm).Hash.ToLowerInvariant()
            [System.IO.File]::WriteAllText(($artifact.FullName + '.' + $algorithm.ToLowerInvariant()), $digest + "`n", $utf8)
        }
    }

    $artifacts = @(Get-ChildItem -LiteralPath $staging -File)
    # Validate all existing files before writing any artifact into an immutable version directory.
    foreach ($artifact in $artifacts) {
        $existing = Join-Path $destination $artifact.Name
        if ((Test-Path -LiteralPath $existing -PathType Leaf) -and
            (Get-FileHash -LiteralPath $existing -Algorithm SHA256).Hash -ne
            (Get-FileHash -LiteralPath $artifact.FullName -Algorithm SHA256).Hash) {
            throw "Refusing to overwrite immutable Maven artifact $existing. Choose a new -Version and Git tag."
        }
    }
    if ($PSCmdlet.ShouldProcess($destination, "Publish $groupId`:$artifactId`:$Version and sources/checksums")) {
        [System.IO.Directory]::CreateDirectory($destination) | Out-Null
        foreach ($artifact in $artifacts) {
            $target = Join-Path $destination $artifact.Name
            if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
                Copy-Item -LiteralPath $artifact.FullName -Destination $target
            }
        }
    }
    Write-Output "Coordinate: $groupId`:$artifactId`:$Version"
    Write-Output "Repository: $RepositoryRoot"
    Write-Output "Artifact directory: $destination"
    Write-Output ('API SHA256: ' + (Get-FileHash -LiteralPath $ApiJar -Algorithm SHA256).Hash.ToLowerInvariant())
} finally {
    # The only recursive delete is the uniquely created temporary publication directory.
    $resolvedStaging = [System.IO.Path]::GetFullPath($staging)
    if ($resolvedStaging.StartsWith($temporaryRoot.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar,
            [System.StringComparison]::OrdinalIgnoreCase) -and
        [System.IO.Path]::GetFileName($resolvedStaging).StartsWith('authme-api-publication-', [System.StringComparison]::Ordinal)) {
        Remove-Item -LiteralPath $resolvedStaging -Recurse -Force
    }
}
