# Step 3b: apply names/<module>.csv to already-analyzed programs and re-export the C.
# No re-import or re-analysis, so it's fast.
#   powershell -File tools/rename.ps1 [module ...]   (default: every keep-module)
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
    $log = "$R\ghidra\logs\$m.rename.log"
    & "$ghidra\support\analyzeHeadless.bat" "$R\ghidra\project" zune -process $m -noanalysis `
        -scriptPath "$R\ghidra\scripts" `
        -postScript ZuneApplyNames.java "$R\names" `
        -postScript ZuneExportC.java "$R\decomp" `
        -postScript ZuneExportGraph.java "$R\decomp" `
        *> $log
    $summary = Select-String -Path $log -Pattern 'ZuneApplyNames:|ZuneExportC:|ZuneExportGraph:|REJECT|SCRIPT ERROR' |
        ForEach-Object { ($_.Line -split '> ')[-1] }
    Write-Output "$m : $($summary -join ' | ')"
}
