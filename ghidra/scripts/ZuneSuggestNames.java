// Naming pass 1 (free names): suggest names from the strings each function uses.
// Debug and log strings in this firmware carry "Class::Method" (e.g. "CTrackListQueue::Init");
// when exactly one such string is referenced by a function, it becomes a suggestion with
// level1 = class and name = method. Writes names/<module>.suggested.csv in the
// names/ format for review; nothing is applied until rows move into names/<module>.csv.
// Arg 1: path to the names/ folder.
// @category Zune

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class ZuneSuggestNames extends GhidraScript {
    private static final Pattern METHOD = Pattern.compile("\\b([A-Z][A-Za-z0-9_]{2,})::(~?[A-Za-z_][A-Za-z0-9_]*)\\b");

    private String stringAt(Address a) {
        Data d = getDataAt(a);
        if (d != null && d.hasStringValue()) {
            Object v = d.getValue();
            return v == null ? null : v.toString();
        }
        // Literal pools hold a pointer to the string; follow one level.
        if (d != null && d.isPointer() && d.getValue() instanceof Address p) {
            Data t = getDataAt(p);
            if (t != null && t.hasStringValue() && t.getValue() != null) {
                return t.getValue().toString();
            }
        }
        return null;
    }

    @Override
    protected void run() throws Exception {
        String module = currentProgram.getName();
        File out = new File(getScriptArgs()[0], module + ".suggested.csv");
        int suggested = 0, ambiguous = 0;
        try (PrintWriter w = new PrintWriter(out, StandardCharsets.UTF_8)) {
            w.println("module,address,level1,level2,level3,level4,name,note");
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                if (f.isThunk() || f.getSymbol().getSource() == SourceType.USER_DEFINED
                        || f.getSymbol().getSource() == SourceType.IMPORTED) {
                    continue;
                }
                Set<String> methods = new LinkedHashSet<>();
                InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
                while (ii.hasNext()) {
                    Instruction ins = ii.next();
                    for (Reference r : ins.getReferencesFrom()) {
                        String s = stringAt(r.getToAddress());
                        if (s == null) continue;
                        Matcher m = METHOD.matcher(s);
                        while (m.find()) methods.add(m.group(1) + "::" + m.group(2));
                    }
                }
                if (methods.size() == 1) {
                    String[] p = methods.iterator().next().split("::");
                    String name = p[1].startsWith("~") ? "Destructor" : p[1];
                    w.println(module + ",0x" + f.getEntryPoint() + "," + p[0] + ",,,," + name
                        + ",\"pass 1: debug string " + p[0] + "::" + p[1] + "\"");
                    suggested++;
                } else if (methods.size() > 1) {
                    ambiguous++;
                }
            }
        }
        println("ZuneSuggestNames: " + module + " suggested=" + suggested + " ambiguous=" + ambiguous);
    }
}
