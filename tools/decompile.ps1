# Step 3: import keep-modules into the Ghidra project, analyze, and export unnamed C.
#   powershell -File tools/decompile.ps1 [module ...]   (default: every keep-module)
# Uses the portable JDK 25 and Ghidra 12.2 in third_party/. Logs go to ghidra/logs/.
param([string[]]$Modules)

$ErrorActionPreference = 'Stop'
$R = Split-Path -Parent $PSScriptRoot
$env:JAVA_HOME = (Get-ChildItem "$R\third_party" -Directory -Filter 'jdk-25*' | Select-Object -First 1).FullName
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
$ghidra = (Get-ChildItem "$R\third_party" -Directory -Filter 'ghidra_*_PUBLIC' | Select-Object -First 1).FullName
$headless = "$ghidra\support\analyzeHeadless.bat"

if (-not $Modules) {
    $Modules = (Get-Content "$R\tools\classes.json" -Raw | ConvertFrom-Json).keep.PSObject.Properties.Name
}
New-Item -ItemType Directory -Force "$R\ghidra\project", "$R\ghidra\logs", "$R\decomp", "$R\names" | Out-Null
Copy-Item "$R\tools\ghidra.h" "$R\decomp\ghidra.h" -ErrorAction SilentlyContinue

foreach ($m in $Modules) {
    $pe = @("$R\extracted\EXT\pe\$m", "$R\extracted\NK\pe\$m") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $pe) { Write-Output "$m : not found"; continue }
    $log = "$R\ghidra\logs\$m.log"
    & $headless "$R\ghidra\project" zune -import $pe -overwrite `
        -scriptPath "$R\ghidra\scripts" `
        -preScript ZuneResolveOrdinals.java "$R\extracted\ordinals.tsv" `
        -preScript ZunePdataFunctions.java `
        -postScript ZuneApplyNames.java "$R\names" `
        -postScript ZuneExportC.java "$R\decomp" `
        -postScript ZuneExportGraph.java "$R\decomp" `
        *> $log
    $summary = Select-String -Path $log -Pattern 'ZuneResolveOrdinals:|ZunePdataFunctions:|ZuneApplyNames:|ZuneExportC:|ZuneExportGraph:|REJECT|SCRIPT ERROR' |
        ForEach-Object { ($_.Line -split '> ')[-1] }
    Write-Output "$m : $($summary -join ' | ')"
}
