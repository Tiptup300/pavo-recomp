# Step 3b: apply names/<module>.csv to already-analyzed programs and re-export the C.
# No re-import or re-analysis, so it's fast.
#   powershell -File tools/rename.ps1 [module ...]   only modules whose names/<module>.csv
#                                                    changed since their last export
#   powershell -File tools/rename.ps1 -All           every keep-module
#   -Fix   also run ZuneFixProtos first (step 4b: make prototypes and global types agree;
#          decompiles the module once more, so it's slower)
param([string[]]$Modules, [switch]$All, [switch]$Fix)

$ErrorActionPreference = 'Stop'
$R = Split-Path -Parent $PSScriptRoot
$env:JAVA_HOME = (Get-ChildItem "$R\third_party" -Directory -Filter 'jdk-25*' | Select-Object -First 1).FullName
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
$ghidra = (Get-ChildItem "$R\third_party" -Directory -Filter 'ghidra_*_PUBLIC' | Select-Object -First 1).FullName

if (-not $Modules) {
    $Modules = (Get-Content "$R\tools\classes.json" -Raw | ConvertFrom-Json).keep.PSObject.Properties.Name
    if (-not $All) {
        $Modules = $Modules | Where-Object {
            $csv = "$R\names\$_.csv"
            $c = "$R\decomp\$_\$_.c"
            (Test-Path $csv) -and (-not (Test-Path $c) -or (Get-Item $csv).LastWriteTime -gt (Get-Item $c).LastWriteTime)
        }
        if (-not $Modules) { Write-Output "no names changed since the last export (use -All to force)"; exit 0 }
    }
}
$fixArgs = if ($Fix) { @('-postScript', 'ZuneFixProtos.java') } else { @() }
foreach ($m in $Modules) {
    $log = "$R\ghidra\logs\$m.rename.log"
    & "$ghidra\support\analyzeHeadless.bat" "$R\ghidra\project" zune -process $m -noanalysis `
        -scriptPath "$R\ghidra\scripts" `
        -postScript ZuneApplyNames.java "$R\names" `
        @fixArgs `
        -postScript ZuneExportC.java "$R\decomp" `
        -postScript ZuneExportGraph.java "$R\decomp" `
        *> $log
    $summary = Select-String -Path $log -Pattern 'ZuneApplyNames:|ZuneFixProtos: \S+ params=|typed void, but|ZuneExportC:|ZuneExportGraph:|REJECT|RESET|SCRIPT ERROR|ERROR REPORT' |
        ForEach-Object { ($_.Line -split '> ')[-1] }
    Write-Output "$m : $($summary -join ' | ')"
}
