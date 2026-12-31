#!/usr/bin/env pwsh
# Generates src/ and kept/: the Java library as C#, with the names and types of the C# library in crypto/src, and what only that one has. The last
# step gives these, and in styled/ the code written by hand and the tests, the ways of C#.
# Needs git, a JDK 25 and the .NET SDK 11.
#
#   generated/convert.ps1              everything
#   generated/convert.ps1 -From net    only the last steps, after a change of gen/edits-net.txt, gen/edits-kept.txt or own/
#   generated/convert.ps1 -Test        also runs the converted tests of the Java library
#   generated/convert.ps1 -NoStyle Properties,Constants,Interfaces     leaves these styles out; all are on by default
#
# gen/sources.json names the commit of the Java library, its folders, what is left out, and the Java parser of Eclipse, from Maven Central.
# gen/bc-java.patch holds the changes of the Java sources. The work is done in gen/work. README.md has the rest.
param([ValidateSet('java', 'net')][string]$From = 'java', [switch]$Test, [ValidateSet('XmlDocs', 'Properties', 'Constants', 'Interfaces')][string[]]$NoStyle = @())
$ErrorActionPreference = 'Stop'
$gen = "$PSScriptRoot/gen"
$work = "$gen/work"
$sources = [IO.File]::ReadAllText("$gen/sources.json") | ConvertFrom-Json

function Invoke-Program([string]$program) {
    & $program @args | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$program $($args[0..2] -join ' ') failed." }
}

function Clear-Folder([string]$folder) {
    if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder, $true) }
    [void][IO.Directory]::CreateDirectory($folder)
}

function Copy-File([string]$from, [string]$to) {
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($to))
    [IO.File]::Copy($from, $to)
}

function Get-Files([string]$folder, [string]$pattern) { return [IO.Directory]::GetFiles($folder, $pattern, [IO.SearchOption]::AllDirectories) }

function Build-Project([string]$project) { Invoke-Program dotnet build $project '-c' 'Release' '-nologo' '-v:q' '-clp:NoSummary' }

function Invoke-Tool([string]$tool) { Invoke-Program dotnet "$gen/$tool/bin/Release/net11.0/$tool.dll" @args }

[void][IO.Directory]::CreateDirectory($work)
Build-Project "$gen/tool"
Build-Project "$gen/keep"
Build-Project "$gen/style"

if ($From -eq 'java') {
    Write-Host 'The C# library'
    Build-Project "$gen/published"
    $library = "$gen/published/bin/Release/net11.0/BouncyCastle.Cryptography.dll"
    Invoke-Tool tool surface $library "$work/published.txt"
    Invoke-Tool tool surface $library "$work/every.txt" all

    Write-Host 'The Java library'
    $checkout = "$work/bc-java"
    if (-not [IO.Directory]::Exists("$checkout/.git")) { Invoke-Program git init '-q' $checkout }
    foreach ($commit in $sources.commit, $sources.older.commit) {
        if ((git -C $checkout rev-parse --verify -q "$commit^{tree}").Length -eq 0) { Invoke-Program git '-C' $checkout fetch '-q' '--depth' '1' $sources.repository $commit }
    }
    Invoke-Program git '-C' $checkout '-c' 'core.autocrlf=false' checkout '-q' '--force' $sources.commit
    Invoke-Program git '-C' $checkout clean '-fdxq'
    # What the Java library no longer has, but the C# library does, comes from the last release with it.
    Invoke-Program git '-C' $checkout '-c' 'core.autocrlf=false' checkout '-q' $sources.older.commit '--' @($sources.older.paths)
    Invoke-Program git '-C' $checkout apply '--whitespace=nowarn' "$gen/bc-java.patch"
    $java = "$work/java"
    Clear-Folder $java
    $leftOut = $sources.leftOut.ForEach({ $_.EndsWith('.java') ? $_ : "$_/" })
    foreach ($path in $sources.leftOut) { if (-not (Test-Path "$checkout/$path")) { throw "The Java library has no $path any more. Update sources.json." } }
    foreach ($module in $sources.modules) {
        foreach ($file in Get-Files "$checkout/$module" '*.java') {
            $path = [IO.Path]::GetRelativePath($checkout, $file).Replace('\', '/')
            if ($path.EndsWith('/package-info.java') -or $leftOut.Where({ $path.StartsWith($_, [StringComparison]::Ordinal) }, 'First')) { continue }
            Copy-File $file "$java/$([IO.Path]::GetRelativePath("$checkout/$module", $file))"
        }
    }
    foreach ($path in $sources.tests) { Copy-File "$checkout/$path" "$java/$($path.Substring($path.IndexOf('/org/') + 1))" }

    Write-Host 'The converter'
    $jars = "$work/jars"
    [void][IO.Directory]::CreateDirectory($jars)
    foreach ($jar in $sources.jars) {
        $file = "$jars/$([IO.Path]::GetFileName($jar.path))"
        if (-not [IO.File]::Exists($file)) { Invoke-WebRequest "https://repo1.maven.org/maven2/$($jar.path)" -OutFile $file }
        if ((Get-FileHash $file -Algorithm SHA256).Hash -ine $jar.sha256) { throw "$file is not the file that sources.json names." }
    }
    $parser = [IO.Directory]::GetFiles($jars, '*.jar') -join [IO.Path]::PathSeparator
    Clear-Folder "$work/converter"
    Invoke-Program javac '-nowarn' '-Xlint:none' '-proc:none' '-encoding' 'UTF-8' '-d' "$work/converter" '-cp' $parser @(Get-Files "$gen/src" '*.java')
    $classPath = "$work/converter$([IO.Path]::PathSeparator)$parser"
    # Newer words of Java become older ones, in place.
    Invoke-Program java '-Xmx6g' '-cp' $classPath ngit.gen.Desugar $java
    # The names of the C# library: how a member is called decides which one it is, so this goes on until nothing changes.
    [IO.File]::WriteAllText("$work/names.tsv", '')
    for ($round = 1; $true; $round++) {
        if ($round -gt 6) { throw 'The names do not come to an end.' }
        $before = [IO.File]::ReadAllText("$work/names.tsv")
        Invoke-Program java '-Xmx8g' "-Dnames=$work/names.tsv" "-Dlist=$work/list.txt" "-Ddump=$work/members.tsv" '-DonlyLists=1' '-cp' $classPath ngit.gen.Translator $java "$work/cs"
        Invoke-Tool tool names "$work/list.txt" "$work/members.tsv" "$work/published.txt" "$work/every.txt" "$gen/rules.txt" "$work/names.tsv"
        if ([IO.File]::ReadAllText("$work/names.tsv") -ceq $before) { break }
    }
    Clear-Folder "$work/cs"
    Invoke-Program java '-Xmx8g' "-Dnames=$work/names.tsv" "-Dstyle.off=$($NoStyle -join ',')" '-cp' $classPath ngit.gen.Translator $java "$work/cs"
    Invoke-Tool tool edit "$gen/edits-java.txt" "$work/cs/org/bouncycastle"
}

if ($Test) {
    Write-Host 'The converted tests of the Java library'
    Build-Project "$gen/javatest"
    # Some fail for known reasons, which README.md lists.
    & dotnet "$gen/javatest/bin/Release/net11.0/javatest.dll" | Out-File "$work/javatest.txt"
    Get-Content "$work/javatest.txt" | Where-Object { $_ -notlike 'ok *' } | Out-Host
}

# Up to the last step everything has the names of the published C# library.
$plain = "$work/plain"
$src = "$plain/src"
Clear-Folder $src
Clear-Folder "$plain/kept"
$converted = "$work/cs/org/bouncycastle"
foreach ($file in Get-Files $converted '*.cs') {
    $path = [IO.Path]::GetRelativePath($converted, $file).Replace('\', '/')
    if ($path -notmatch '(^|/)test/') { Copy-File $file "$src/$path" }
}
Invoke-Tool tool tables "$work/bc-java/core/src/main/resources/org/bouncycastle/pqc/legacy/picnic" "$src/pqc/legacy/picnic"
Invoke-Tool tool edit "$gen/edits-net.txt" $src
Invoke-Tool tool causes $src
Invoke-Tool tool constants "$work/published.txt" $src

Write-Host 'What only the C# library has'
Invoke-Tool keep "$PSScriptRoot/../crypto/src" "$plain/kept" $gen $work $src "$PSScriptRoot/own" "$PSScriptRoot/sharpen"
$open = [IO.File]::ReadAllLines("$work/kept.open.txt")
if ($open) { $open | Select-Object -First 40 | Out-Host; throw "$($open.Length) errors are left, see $work/kept.open.txt." }
# Of these the C# library has the better one
foreach ($file in [IO.File]::ReadAllLines("$work/kept.left.txt")) { [IO.File]::Delete($file) }

# The interface is compared with that of the C# library before the names change.
Invoke-Program dotnet build "$PSScriptRoot/BouncyCastle.Cryptography.csproj" '-c' 'Release' '-nologo' '-v:q' '-clp:NoSummary' "-p:Code=$plain/" '-p:Own=own/' "-p:OutDir=$plain/bin/"
Invoke-Tool tool surface "$plain/bin/BouncyCastle.Cryptography.dll" "$work/made.txt"
Invoke-Tool tool compare "$work/published.txt" "$work/made.txt" "$work/differences.txt"

Write-Host 'The ways of C#'
foreach ($folder in "$PSScriptRoot/src", "$PSScriptRoot/kept", "$PSScriptRoot/styled") { Clear-Folder $folder }
function Copy-Sources([string]$from, [string]$to, [string[]]$without = @()) {
    foreach ($file in Get-Files $from '*.cs') {
        $path = [IO.Path]::GetRelativePath($from, $file).Replace('\', '/')
        if ($path -notin $without -and $path -notmatch '(^|/)examples/') { Copy-File $file "$to/$path" }
    }
}
Copy-Sources $src "$PSScriptRoot/src"
Copy-Sources "$plain/kept" "$PSScriptRoot/kept"
Copy-Sources "$PSScriptRoot/own" "$PSScriptRoot/styled/own"
# The tests of the C# library, without those that the test project leaves out
$tests = "$PSScriptRoot/test/BouncyCastle.Crypto.Tests.csproj"
$project = [xml][IO.File]::ReadAllText($tests)
$without = $project.SelectNodes('//LeftOut').ForEach({ $_.Include -split ';' }) -replace '^\$\(Tests\)src/'
Copy-Sources "$PSScriptRoot/../crypto/test/src" "$PSScriptRoot/styled/test/src" $without
foreach ($file in [IO.Directory]::GetFiles("$PSScriptRoot/test", '*.cs')) { Copy-File $file "$PSScriptRoot/styled/test/$([IO.Path]::GetFileName($file))" }
# The tests are renamed with the library, and for that their test framework is needed.
Invoke-Program dotnet restore $tests '-v:q'
$version = $project.SelectSingleNode("//PackageReference[@Include='NUnit']").Version
$nunit = "$((dotnet msbuild $tests '-getProperty:NuGetPackageRoot').Trim())/nunit/$version/lib/netstandard2.0/nunit.framework.dll"
Invoke-Tool style "$PSScriptRoot/src" "$PSScriptRoot/kept" "$PSScriptRoot/styled/own" "$PSScriptRoot/sharpen" '-t' "$PSScriptRoot/styled/test" '-off' ($NoStyle -join ',') '-r' $nunit
Build-Project "$PSScriptRoot/BouncyCastle.Cryptography.csproj"
