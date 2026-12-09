param([string]$Destination = (Join-Path $PSScriptRoot 'dist'))
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$compilerPath = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$wpfPath = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\WPF'
$appSource = Join-Path $PSScriptRoot 'src\App.cs'
$engineSource = Join-Path $PSScriptRoot 'src\Extractor.cs'
$detailsSource = Join-Path $PSScriptRoot 'src\ReferenceDetails.cs'
$xamlPath = Join-Path $PSScriptRoot 'src\Main.xaml'
$manifestPath = Join-Path $PSScriptRoot 'src\app.manifest'
$iconPath = Join-Path $PSScriptRoot 'src\app.ico'
$exePath = Join-Path $Destination 'String Extractor EN.exe'
& $compilerPath /nologo /target:winexe /platform:anycpu /optimize+ /utf8output "/out:$exePath" "/win32manifest:$manifestPath" "/win32icon:$iconPath" "/resource:$iconPath,app.ico" "/resource:$xamlPath,Main.xaml" /reference:System.dll /reference:System.Core.dll /reference:System.Xaml.dll "/reference:$wpfPath\PresentationFramework.dll" "/reference:$wpfPath\PresentationCore.dll" "/reference:$wpfPath\WindowsBase.dll" $appSource $engineSource $detailsSource
if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
Write-Output $exePath
