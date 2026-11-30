// Rename "Ordinal_N" imports to their export names, using extracted/ordinals.tsv
// (written by tools/ordinals.py from the ROM modules' export tables).
// Arg 1: path to ordinals.tsv.
// @category Zune

import java.io.BufferedReader;
import java.io.FileReader;
import java.util.HashMap;
import java.util.Map;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalLocationIterator;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.SourceType;

public class ZuneResolveOrdinals extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String tsv = getScriptArgs()[0];
        Map<String, String> names = new HashMap<>();   // "coredll.dll#95" -> "CreateFileW"
        try (BufferedReader r = new BufferedReader(new FileReader(tsv))) {
            String line;
            while ((line = r.readLine()) != null) {
                String[] f = line.split("\t");
                if (f.length == 3) {
                    names.put(f[0] + "#" + f[1], f[2]);
                }
            }
        }
        ExternalManager em = currentProgram.getExternalManager();
        int renamed = 0, missing = 0;
        for (String lib : em.getExternalLibraryNames()) {
            String key = lib.toLowerCase();
            if (!key.endsWith(".dll") && !key.endsWith(".exe")) {
                key += ".dll";
            }
            ExternalLocationIterator it = em.getExternalLocations(lib);
            while (it.hasNext()) {
                ExternalLocation loc = it.next();
                String label = loc.getLabel();
                if (!label.startsWith("Ordinal_")) {
                    continue;
                }
                String name = names.get(key + "#" + label.substring("Ordinal_".length()));
                if (name == null) {
                    missing++;
                    continue;
                }
                loc.setName(loc.getParentNameSpace(), name, SourceType.IMPORTED);
                if (loc.getFunction() != null) {
                    loc.getFunction().setName(name, SourceType.IMPORTED);
                }
                renamed++;
            }
        }
        println("ZuneResolveOrdinals: renamed " + renamed + ", unresolved " + missing);
    }
}
