// Export one module's decompiled C: decomp/<module>/<module>.c, with functions in
// address order, plus data/<section>.bin for every initialized memory block.
// Arg 1: output root (the repo's decomp/ folder). Arg 2 (optional): per-function
// timeout in seconds (default 60).
// @category Zune

import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ZuneExportC extends GhidraScript {
    // bare name -> Level1__Level2__Name, for names placed in namespaces by ZuneApplyNames
    // (only names that are unique; Ghidra already qualifies ambiguous ones as A::B::X).
    private final Map<String, String> flat = new HashMap<>();
    private static final Pattern QUALIFIED = Pattern.compile("\\b([A-Za-z_]\\w*(?:::[A-Za-z_]\\w*)+)\\b");
    private static final Pattern WORD = Pattern.compile("\\b[A-Za-z_]\\w*\\b");

    private static String path(Symbol s) {
        StringBuilder b = new StringBuilder(s.getName());
        for (Namespace ns = s.getParentNamespace(); ns != null && !ns.isGlobal(); ns = ns.getParentNamespace()) {
            b.insert(0, ns.getName() + "__");
        }
        return b.toString();
    }

    private void buildFlatNames() {
        Map<String, Integer> count = new HashMap<>();
        SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(false);
        while (it.hasNext()) {
            Symbol s = it.next();
            if (s.isExternal() || s.getParentNamespace().isGlobal()) continue;
            if (s.getParentNamespace().isExternal()) continue;
            count.merge(s.getName(), 1, Integer::sum);
            flat.put(s.getName(), path(s));
        }
        count.forEach((k, v) -> { if (v > 1) flat.remove(k); });
    }

    private static final Pattern LIBRARY = Pattern.compile("\\b[A-Za-z0-9_]+\\.(?:DLL|dll|EXE|exe)::");

    private String flatten(String c) {
        c = LIBRARY.matcher(c).replaceAll("");   // COREDLL.DLL::CreateFileW -> CreateFileW
        Matcher q = QUALIFIED.matcher(c);
        c = q.replaceAll(m -> Matcher.quoteReplacement(m.group(1).replace("::", "__")));
        if (flat.isEmpty()) return c;
        Matcher w = WORD.matcher(c);
        return w.replaceAll(m -> Matcher.quoteReplacement(flat.getOrDefault(m.group(), m.group())));
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        int timeout = args.length > 1 ? Integer.parseInt(args[1]) : 60;
        String module = currentProgram.getName();
        File dir = new File(args[0], module);
        File dataDir = new File(dir, "data");
        dataDir.mkdirs();

        buildFlatNames();
        DecompInterface ifc = new DecompInterface();
        // Print every name fully qualified (Ghidra's default prints names relative to the
        // current function's namespace, which would flatten to partial A__B names).
        DecompileOptions opts = new DecompileOptions();
        opts.setNamespaceStrategy(DecompileOptions.NamespaceStrategy.All);
        ifc.setOptions(opts);
        ifc.openProgram(currentProgram);

        int ok = 0, failed = 0;
        File out = new File(dir, module + ".c");
        try (PrintWriter w = new PrintWriter(out, StandardCharsets.UTF_8)) {
            w.println("// " + module + ": decompiled by Ghidra " + getGhidraVersion()
                + " (unnamed; names come from naming passes, never hand edits)");
            w.println("// image base 0x" + currentProgram.getImageBase()
                + ", language " + currentProgram.getLanguageID());
            w.println("#include \"ghidra.h\"");
            w.println();
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                if (f.isThunk() || f.isExternal()) {
                    continue;
                }
                DecompileResults res = ifc.decompileFunction(f, timeout, monitor);
                w.println("// " + f.getEntryPoint() + " " + path(f.getSymbol()));
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    w.println(flatten(res.getDecompiledFunction().getC()));
                    ok++;
                } else {
                    w.println("// DECOMPILE FAILED: " + (res == null ? "null" : res.getErrorMessage()));
                    w.println();
                    failed++;
                }
            }
        }
        ifc.dispose();

        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (!b.isInitialized() || b.isExecute()) {
                continue;
            }
            byte[] bytes = new byte[(int) b.getSize()];
            b.getBytes(b.getStart(), bytes);
            String name = b.getName().replaceAll("[^A-Za-z0-9_.]", "_") + "_" + b.getStart() + ".bin";
            try (FileOutputStream fo = new FileOutputStream(new File(dataDir, name))) {
                fo.write(bytes);
            }
        }
        println("ZuneExportC: " + module + " functions ok=" + ok + " failed=" + failed);
    }
}
