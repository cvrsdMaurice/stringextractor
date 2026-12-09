$ErrorActionPreference = 'Stop'
$sourceDirectory = Join-Path (Split-Path $PSScriptRoot -Parent) 'src'
$frameworkDirectory = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$wpfDirectory = Join-Path $frameworkDirectory 'WPF'
$testProgram = Join-Path $PSScriptRoot 'ValidateUi.exe'
& (Join-Path $frameworkDirectory 'csc.exe') /nologo /target:exe /main:ValidateUi "/out:$testProgram" /reference:System.dll /reference:System.Core.dll /reference:System.Xaml.dll "/reference:$wpfDirectory\PresentationFramework.dll" "/reference:$wpfDirectory\PresentationCore.dll" "/reference:$wpfDirectory\WindowsBase.dll" (Join-Path $sourceDirectory 'App.cs') (Join-Path $sourceDirectory 'Extractor.cs') (Join-Path $sourceDirectory 'ReferenceDetails.cs') (Join-Path $PSScriptRoot 'ValidateUi.cs')
if ($LASTEXITCODE -ne 0) { throw 'UI-Testbuild fehlgeschlagen.' }
& $testProgram (Join-Path $sourceDirectory 'Main.xaml') (Join-Path $PSScriptRoot 'renders')
if ($LASTEXITCODE -ne 0) { throw 'UI-Prüfung fehlgeschlagen.' }
