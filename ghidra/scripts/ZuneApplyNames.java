// Apply names from names/<module>.csv (step 3b naming passes).
// Columns: module,address,level1,level2,level3,level4,name,note
//   - up to four hierarchy levels above the name; blank levels are skipped
//   - becomes nested Ghidra namespaces (Media::Playback::Queue::Shuffle); the exported C
//     flattens them to Media__Playback__Queue__Shuffle
//   - a function at the address gets renamed; otherwise the label there does (data)
// Rejects rows with more than four levels, duplicate names at the same path, and
// addresses that don't exist; every problem is printed, and other rows still apply.
// Names this script applied earlier whose row is gone (zq unname) are reset: functions
// back to FUN_xxxxxxxx in the global namespace, labels removed.
// Arg 1: path to the names/ folder.
// @category Zune

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class ZuneApplyNames extends GhidraScript {
    static List<String> parseCsvLine(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean q = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (q) {
                if (c == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') { cur.append('"'); i++; }
                else if (c == '"') q = false;
                else cur.append(c);
            } else if (c == '"') q = true;
            else if (c == ',') { out.add(cur.toString().trim()); cur.setLength(0); }
            else cur.append(c);
        }
        out.add(cur.toString().trim());
        return out;
    }

    @Override
    protected void run() throws Exception {
        String module = currentProgram.getName();
        File csv = new File(getScriptArgs()[0], module + ".csv");
        if (!csv.exists()) {
            println("ZuneApplyNames: no " + csv.getName());
            return;
        }
        SymbolTable st = currentProgram.getSymbolTable();
        Set<String> seen = new HashSet<>();
        Set<Address> listed = new HashSet<>();
        int applied = 0, rejected = 0, reset = 0, lineNo = 0;
        try (BufferedReader r = new BufferedReader(new FileReader(csv))) {
            String line;
            while ((line = r.readLine()) != null) {
                lineNo++;
                if (lineNo == 1 && line.startsWith("module,")) continue;
                if (line.isBlank() || line.startsWith("#")) continue;
                List<String> f = parseCsvLine(line);
                while (f.size() < 8) f.add("");
                String where = csv.getName() + ":" + lineNo;
                if (f.size() > 8) {
                    println("REJECT " + where + ": more than 8 columns (more than four levels?)");
                    rejected++;
                    continue;
                }
                String name = f.get(6);
                if (name.isEmpty() || !name.matches("[A-Za-z_][A-Za-z0-9_]*")) {
                    println("REJECT " + where + ": bad name '" + name + "'");
                    rejected++;
                    continue;
                }
                Address addr;
                try {
                    addr = toAddr(Long.decode(f.get(1)));
                } catch (Exception e) {
                    println("REJECT " + where + ": bad address '" + f.get(1) + "'");
                    rejected++;
                    continue;
                }
                if (!currentProgram.getMemory().contains(addr)) {
                    println("REJECT " + where + ": address not in " + module + ": " + addr);
                    rejected++;
                    continue;
                }
                List<String> levels = new ArrayList<>();
                for (int i = 2; i <= 5; i++) {
                    if (!f.get(i).isEmpty()) levels.add(f.get(i));
                }
                String path = String.join("::", levels) + "::" + name;
                if (!seen.add(path)) {
                    println("REJECT " + where + ": duplicate name " + path);
                    rejected++;
                    continue;
                }
                Namespace ns = currentProgram.getGlobalNamespace();
                for (String level : levels) {
                    Namespace next = st.getNamespace(level, ns);
                    ns = next != null ? next : st.createNameSpace(ns, level, SourceType.USER_DEFINED);
                }
                listed.add(addr);
                Function fn = getFunctionAt(addr);
                if (fn != null) {
                    fn.setParentNamespace(ns);
                    fn.setName(name, SourceType.USER_DEFINED);
                } else {
                    Symbol s = st.getPrimarySymbol(addr);
                    if (s != null && s.getSource() != SourceType.DEFAULT) {
                        s.setNameAndNamespace(name, ns, SourceType.USER_DEFINED);
                    } else {
                        st.createLabel(addr, name, ns, SourceType.USER_DEFINED).setPrimary();
                    }
                }
                applied++;
            }
        }
        // Only this script writes USER_DEFINED names (ordinals and pdata use other sources).
        List<Symbol> stale = new ArrayList<>();
        for (Symbol s : st.getAllSymbols(false)) {
            // ZuneFixProtos keeps its call overrides as labels in the "override" namespace.
            if (s.getSource() == SourceType.USER_DEFINED && !s.isExternal()
                    && !"override".equals(s.getParentNamespace().getName())
                    && s.getAddress().isMemoryAddress() && !listed.contains(s.getAddress())
                    && (s.getSymbolType() == ghidra.program.model.symbol.SymbolType.FUNCTION
                        || s.getSymbolType() == ghidra.program.model.symbol.SymbolType.LABEL)) {
                stale.add(s);
            }
        }
        for (Symbol s : stale) {
            println("RESET " + s.getAddress() + " " + s.getName(true) + " (no row in " + csv.getName() + ")");
            Function fn = getFunctionAt(s.getAddress());
            if (fn != null && fn.getSymbol().equals(s)) {
                fn.setParentNamespace(currentProgram.getGlobalNamespace());
                fn.setName(null, SourceType.DEFAULT);
            } else {
                s.delete();
            }
            reset++;
        }
        println("ZuneApplyNames: " + module + " applied=" + applied + " rejected=" + rejected + " reset=" + reset);
    }
}
