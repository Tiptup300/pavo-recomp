#!/bin/sh
# Run ZuneEmuTrials (the original ARM code in Ghidra's emulator) on one module, read-only.
#   sh tools/emu_orig.sh MODULE [SEEDS] [ADDRESS ...]
# Output: decomp/MODULE/test/ (see ghidra/scripts/ZuneEmuTrials.java); log in ghidra/logs.
R=$(cd "$(dirname "$0")/.." && pwd)
m=$1; shift
export JAVA_HOME="$(ls -d "$R"/third_party/jdk-25*)"
export PATH="$JAVA_HOME/bin:$PATH"
G=$(ls -d "$R"/third_party/ghidra_*_PUBLIC)
mkdir -p "$R/ghidra/logs"
cmd //c "$(cygpath -w "$G/support/analyzeHeadless.bat")" "$(cygpath -w "$R/ghidra/project")" zune \
    -process "$m" -readOnly -noanalysis -scriptPath "$(cygpath -w "$R/ghidra/scripts")" \
    -postScript ZuneEmuTrials.java "$(cygpath -w "$R/decomp")" "$@" > "$R/ghidra/logs/$m.emu.log" 2>&1
grep -hE "ZuneEmuTrials:|SCRIPT ERROR|Abort due to error|\.java:[0-9]+: error" "$R/ghidra/logs/$m.emu.log" | sed 's/.*> //'
