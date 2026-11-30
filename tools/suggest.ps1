# Naming pass 1: write names/<module>.suggested.csv from debug strings (no re-analysis).
#   powershell -File tools/suggest.ps1 [module ...]   (default: every keep-module)
param([string[]]$Modules)

$ErrorActionPreference = 'Stop'
$R = Split-Path -Parent $PSScriptRoot
$env:JAVA_HOME = (Get-ChildItem "$R\third_party" -Directory -Filter 'jdk-25*' | Select-Object -First 1).FullName
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
$ghidra = (Get-ChildItem "$R\third_party" -Directory -Filter 'ghidra_*_PUBLIC' | Select-Object -First 1).FullName

if (-not $Modules) {
    $Modules = (Get-Content "$R\tools\classes.json" -Raw | ConvertFrom-Json).keep.PSObject.Properties.Name
}
foreach ($m in $Modules) {
    $log = "$R\ghidra\logs\$m.suggest.log"
    & "$ghidra\support\analyzeHeadless.bat" "$R\ghidra\project" zune -process $m -noanalysis -readOnly `
        -scriptPath "$R\ghidra\scripts" -postScript ZuneSuggestNames.java "$R\names" *> $log
    $summary = Select-String -Path $log -Pattern 'ZuneSuggestNames:|SCRIPT ERROR' |
        ForEach-Object { ($_.Line -split '> ')[-1] }
    Write-Output "$m : $($summary -join ' | ')"
}
