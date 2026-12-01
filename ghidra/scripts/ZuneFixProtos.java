// Step 4b: make prototypes and global types agree across functions, so the exported C
// compiles and keeps values the original code passed (docs/arena.md, "Open problems").
//  1. A function decompiled as void whose callers use its result: keep the parameters
//     the decompiler found and give it an undefined4 return (r0), so its body returns it.
//  2. A global that functions read with different types of one size: set one type at
//     that address (a pointer if any function reads it as one, else the most common).
// Prints one summary line; rerunning finds nothing new. Run by rename.ps1 -Fix.
// Arg 1 (optional): per-function timeout in seconds (default 60).
// @category Zune

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.symbol.SourceType;

public class ZuneFixProtos extends GhidraScript {
    private DecompInterface ifc;
    private int timeout;

    private HighFunction decompile(Function f) {
        DecompileResults res = ifc.decompileFunction(f, timeout, monitor);
        return res == null ? null : res.getHighFunction();
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        timeout = args.length > 0 ? Integer.parseInt(args[0]) : 60;
        ifc = new DecompInterface();
        ifc.setOptions(new DecompileOptions());
        ifc.openProgram(currentProgram);

        List<Function> voidFns = new ArrayList<>();
        Map<Function, Integer> resultUsed = new HashMap<>();
        Map<Address, Map<String, DataType>> seen = new TreeMap<>();
        Map<Address, Map<String, Integer>> counts = new TreeMap<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (monitor.isCancelled()) break;
            if (f.isThunk() || f.isExternal()) continue;
            HighFunction hf = decompile(f);
            if (hf == null) continue;
            if (hf.getFunctionPrototype().getReturnType() instanceof VoidDataType) voidFns.add(f);
            for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext(); ) {
                PcodeOpAST op = it.next();
                if (op.getOpcode() != PcodeOp.CALL || op.getOutput() == null) continue;
                Function g = getFunctionAt(op.getInput(0).getAddress());
                if (g != null && g.isThunk()) g = g.getThunkedFunction(true);
                if (g != null && !g.isExternal()) resultUsed.merge(g, 1, Integer::sum);
            }
            for (Iterator<HighSymbol> it = hf.getGlobalSymbolMap().getSymbols(); it.hasNext(); ) {
                HighSymbol g = it.next();
                Address a = g.getStorage().getMinAddress();
                if (a == null || getFunctionAt(a) != null || g.getDataType() == null) continue;
                String name = g.getDataType().getDisplayName();
                seen.computeIfAbsent(a, k -> new LinkedHashMap<>()).putIfAbsent(name, g.getDataType());
                counts.computeIfAbsent(a, k -> new HashMap<>()).merge(name, 1, Integer::sum);
            }
        }

        int returns = 0;
        for (Function g : voidFns) {
            if (!resultUsed.containsKey(g)) continue;
            HighFunction hf = decompile(g);
            if (hf == null) continue;
            HighFunctionDBUtil.commitParamsToDatabase(hf, true,
                HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, SourceType.ANALYSIS);
            g.setReturnType(Undefined4DataType.dataType, SourceType.ANALYSIS);
            println("ZuneFixProtos: return " + g.getName() + " @" + g.getEntryPoint()
                + " (" + resultUsed.get(g) + " callers use it)");
            returns++;
        }

        int globals = 0, skipped = 0;
        for (Map.Entry<Address, Map<String, DataType>> e : seen.entrySet()) {
            if (e.getValue().size() < 2) continue;
            Address a = e.getKey();
            Data d = getDataAt(a);
            if (d != null && !(d.getDataType() instanceof Undefined) && d.isDefined()) continue;
            int len = -1;
            boolean same = true, pointer = false;
            DataType best = null;
            int bestCount = -1;
            for (Map.Entry<String, DataType> t : e.getValue().entrySet()) {
                DataType dt = t.getValue();
                same &= len < 0 || dt.getLength() == len;
                len = dt.getLength();
                pointer |= dt instanceof Pointer;
                int c = counts.get(a).get(t.getKey());
                if (!(dt instanceof Undefined) && c > bestCount) { best = dt; bestCount = c; }
            }
            if (!same || len <= 0) {
                println("ZuneFixProtos: skip global @" + a + " (sizes differ: " + e.getValue().keySet() + ")");
                skipped++;
                continue;
            }
            DataType pick = pointer ? new PointerDataType(currentProgram.getDataTypeManager())
                : best != null ? best : e.getValue().values().iterator().next();
            DataUtilities.createData(currentProgram, a, pick, -1,
                DataUtilities.ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
            globals++;
        }
        ifc.dispose();
        println("ZuneFixProtos: " + currentProgram.getName() + " returns=" + returns
            + " globals=" + globals + " skipped=" + skipped);
    }
}
