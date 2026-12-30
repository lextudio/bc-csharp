#!/usr/bin/env pwsh
# Makes the package of the generated library in generated/bin/packages: pack.ps1 [-Tag v2.8.0-preview.1]
param([string]$Tag)

$ErrorActionPreference = 'Stop'
$project = "$PSScriptRoot/BouncyCastle.Cryptography.csproj"
$version = ([xml][IO.File]::ReadAllText($project)).SelectSingleNode('//Version').InnerText
if ($Tag -and $Tag -cne "v$version") { throw "The tag $Tag is not that of version $version." }

$output = "$PSScriptRoot/bin/packages"
if ([IO.Directory]::Exists($output)) { [IO.Directory]::Delete($output, $true) }
& dotnet pack $project '-c' 'Release' '-o' $output '-nologo' '-v:q'
if ($LASTEXITCODE -ne 0) { throw 'The library was not packed.' }

foreach ($extension in 'nupkg', 'snupkg') {
    $file = [IO.FileInfo]::new("$output/LeXtudio.BouncyCastle.Cryptography.$version.$extension")
    if (-not $file.Exists) { throw "$($file.Name) is missing." }
    "$($file.Name): $([Math]::Round($file.Length / 1KB)) KB"
}
