#!/bin/sh
# build.sh: the APK, from the owner's own Zune HD 4.5 firmware (1072; BUILDING.md).
#
#     sh tools/build.sh PavoBaseline.cab [--from STAGE]
#
# The stages, each from the one before (--from starts at one, its inputs already made):
#   cab        the cabinet checked (its SHA-1) and copied to firmware/hd-pavo-4.5-109/, its four
#              images unpacked to raw/ (cabextract, or Windows' expand)
#   extract    every module's sections and every file out of NK.bin and EXT.bin
#              (tools/extract.py, with third_party/wince-decompr), rebuilt as PE files
#              (tools/mkpe.py), and the export ordinals Ghidra names imports by (tools/ordinals.py)
#   decompile  Ghidra headless: each kept module to C (tools/decompile.ps1)
#   fix        Ghidra again until the modules' prototypes agree (ZuneFixProtos, up to five
#              runs), then the C made to build for arm64 Android, every fix a rule (tools/fixc.py
#              --obj), and linked (tools/zlink.py): tools/round.py --build-only
#   link       the modules, the shim and the runtime linked into one program (tools/zlink.py)
#   apk        the APK (tools/apk.sh): the program, zfirm and the recipe, no firmware
# Everything made lands in places git ignores (firmware/, extracted/, decomp/, ghidra/project/).
set -e
root="$(cd "$(dirname "$0")/.." && pwd)"
fw="$root/firmware/hd-pavo-4.5-109"
cab="$1"
from=cab
[ "$2" = "--from" ] && from="$3"
[ -n "$cab" ] || { sed -n '2,17p' "$0"; exit 2; }
SLICE="zd3d.dll xmllite.dll xuidll.dll gemstone.exe zconfig_serv.dll zam_serv.dll zmedia_serv.dll zhud_serv.dll"
python=${PYTHON:-python}

stage() {  # true when this stage runs: it's --from's or after it
    case " cab extract decompile fix link apk " in
        *" $from "*) ;;
        *) echo "build.sh: no stage $from"; exit 2 ;;
    esac
    [ -n "$started" ] || [ "$1" = "$from" ] && { started=1; echo "build.sh: $1"; return 0; }
    return 1
}

if stage cab; then
    want=$(cat "$root/tools/firmware.sha1")
    got=$("$python" -c "import hashlib,sys;print(hashlib.sha1(open(sys.argv[1],'rb').read()).hexdigest())" "$cab")
    [ "$got" = "$want" ] || { echo "build.sh: $cab isn't the Zune HD 4.5 firmware (SHA-1 $got, not $want)"; exit 1; }
    mkdir -p "$fw/raw"
    [ "$(cd "$(dirname "$cab")" && pwd)/$(basename "$cab")" = "$fw/PavoBaseline.cab" ] || cp "$cab" "$fw/PavoBaseline.cab"
    if command -v cabextract >/dev/null 2>&1; then
        cabextract -q -d "$fw/raw" "$fw/PavoBaseline.cab"
    else
        # Windows' own (Git Bash's expand is the text tool of that name)
        "$(cygpath "${SYSTEMROOT:-C:/Windows}")/System32/expand.exe" -F:* "$(cygpath -w "$fw/PavoBaseline.cab")" \
            "$(cygpath -w "$fw/raw")" >/dev/null
    fi
fi
if stage extract; then
    "$python" -I "$root/tools/extract.py" "$fw/raw/NK.bin" "$fw/raw/EXT.bin"
    "$python" "$root/tools/mkpe.py" NK EXT
    "$python" "$root/tools/ordinals.py"
fi
if stage decompile; then
    ps=$(command -v pwsh || command -v powershell)
    for m in $SLICE; do   # one at a time: -File gives a list parameter only its first word
        "$ps" -NoProfile -ExecutionPolicy Bypass -File "$root/tools/decompile.ps1" "$m"   # (for this run only: Windows may block scripts)
        [ -f "$root/decomp/$m/$m.h" ] || { echo "build.sh: Ghidra made no C for $m (ghidra/logs/$m.log)"; exit 1; }
    done
fi
if stage fix; then
    for n in 1 2 3 4 5 6 7 8; do             # until a whole run changes nothing (five, from fresh)
        changed=
        for m in $SLICE; do
            r=0; "$python" "$root/tools/round.py" --rename-pass "$m" || r=$?
            [ $r = 3 ] && changed=1
            [ $r = 0 ] || [ $r = 3 ] || exit 1
        done
        [ -n "$changed" ] || break
    done
    "$python" "$root/tools/round.py" --no-rename --build-only
fi
if stage link; then
    "$python" "$root/tools/zlink.py"
fi
if stage apk; then
    sh "$root/tools/apk.sh"
    echo "build.sh: android/host/build/outputs/apk/debug/zune-host-debug.apk"
fi
