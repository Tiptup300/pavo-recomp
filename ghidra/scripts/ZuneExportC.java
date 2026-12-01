// Export one module's decompiled C: decomp/<module>/<module>.c, with functions in
// address order; decomp/<module>/<module>.h with the data types, function prototypes and
// globals that C uses (step 4b); and data/<section>.bin for every initialized memory block.
// Arg 1: output root (the repo's decomp/ folder). Arg 2 (optional): per-function
// timeout in seconds (default 60).
// @category Zune

import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BuiltInDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeWriter;
import ghidra.program.model.data.DefaultDataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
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

    // Types tools/ghidra.h defines; DataTypeWriter must not redefine them.
    private static final Set<String> GHIDRA_H = Set.of("undefined", "undefined1", "undefined2",
        "undefined3", "undefined4", "undefined6", "undefined8", "byte", "word", "dword", "qword",
        "uchar", "ushort", "uint", "ulong", "longlong", "ulonglong", "wchar16", "float10", "code",
        "pointer", "pointer32", "GUID", "bool", "char", "short", "int", "long", "float", "double", "void", "wchar_t");
    private static final Pattern TYPEDEF = Pattern.compile("^typedef [^;]*?\\b(\\w+);$");
    private final Set<DataType> types = new LinkedHashSet<>();
    private final Map<String, String> protos = new LinkedHashMap<>();
    private final Map<String, String> globals = new LinkedHashMap<>();
    // Untyped globals get a type per function; the other types seen go in a comment.
    private final Map<String, Set<String>> otherTypes = new HashMap<>();

    private void addType(DataType dt) {
        while (dt instanceof Pointer || dt instanceof Array) {
            dt = dt instanceof Pointer p ? p.getDataType() : ((Array) dt).getDataType();
        }
        if (dt == null || dt instanceof BuiltInDataType || dt instanceof DefaultDataType
                || GHIDRA_H.contains(dt.getName()) || !types.add(dt)) {
            return;
        }
        if (dt instanceof FunctionDefinition fd) {
            addType(fd.getReturnType());
            for (ParameterDefinition pd : fd.getArguments()) addType(pd.getDataType());
        } else if (dt instanceof TypeDef td) {
            addType(td.getDataType());
        }
    }

    // A C declarator for name with type dt (arrays need the brackets after the name).
    private static String decl(DataType dt, String name) {
        StringBuilder dims = new StringBuilder();
        while (dt instanceof Array a) {
            dims.append('[').append(a.getNumElements()).append(']');
            dt = a.getDataType();
        }
        String base = dt == null ? "undefined" : dt.getDisplayName();
        if (base.contains("[")) base = "void *";   // pointer to an array: rare, keep it simple
        return base + (base.endsWith("*") ? "" : " ") + name + dims;
    }

    private void collect(Function f, DecompileResults res) {
        HighFunction hf = res == null ? null : res.getHighFunction();
        if (hf == null) {
            addType(f.getReturnType());
            for (Parameter p : f.getParameters()) addType(p.getDataType());
            return;
        }
        addType(hf.getFunctionPrototype().getReturnType());
        for (Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols(); it.hasNext(); ) {
            addType(it.next().getDataType());
        }
        for (Iterator<HighSymbol> it = hf.getGlobalSymbolMap().getSymbols(); it.hasNext(); ) {
            HighSymbol g = it.next();
            Address a = g.getStorage().getMinAddress();
            if (a == null || getFunctionAt(a) != null) continue;   // functions get prototypes
            // The HighSymbol's own name is a placeholder (UNK_n); the C prints the label.
            Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(a);
            // the decompiler prints labels with every non-identifier character as '_'
            String name = flatten(sym != null ? path(sym) : "DAT_" + a).replaceAll("\\W", "_");
            addType(g.getDataType());
            String d = decl(g.getDataType(), name);
            if (globals.putIfAbsent(name, "extern " + d + "; // @" + a) != null
                    && !globals.get(name).startsWith("extern " + d + ";")) {
                otherTypes.computeIfAbsent(name, k -> new LinkedHashSet<>())
                    .add(g.getDataType().getDisplayName());
            }
        }
    }

    private void writeHeader(File dir, String module) throws Exception {
        for (Function f : currentProgram.getFunctionManager().getExternalFunctions()) {
            protos.putIfAbsent(f.getName(), flatten(f.getPrototypeString(false, false)) + ";");
            addType(f.getReturnType());
            for (Parameter p : f.getParameters()) addType(p.getDataType());
        }
        // Imports Ghidra keeps as plain external labels (no function): no known prototype.
        for (String lib : currentProgram.getExternalManager().getExternalLibraryNames()) {
            for (var it = currentProgram.getExternalManager().getExternalLocations(lib); it.hasNext(); ) {
                var loc = it.next();
                if (!loc.isFunction()) {
                    protos.putIfAbsent(loc.getLabel(), "undefined4 " + flatten(loc.getLabel()) + "();");
                }
            }
        }
        List<String> thunks = new ArrayList<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (!f.isThunk()) continue;
            Function t = f.getThunkedFunction(true);
            if (t == null || t.isExternal()) continue;   // calls print the import's own name
            String a = flatten(path(f.getSymbol()));
            String b = flatten(t.isExternal() ? t.getName() : path(t.getSymbol()));
            if (!a.equals(b) && !protos.containsKey(a)) {
                thunks.add("#define " + a + " " + b + " // @" + f.getEntryPoint());
            }
        }
        StringWriter tw = new StringWriter();
        new DataTypeWriter(currentProgram.getDataTypeManager(), tw, false)
            .write(new ArrayList<>(types), monitor);
        File out = new File(dir, module + ".h");
        try (PrintWriter w = new PrintWriter(out, StandardCharsets.UTF_8)) {
            String guard = "ZUNE_" + module.replaceAll("[^A-Za-z0-9]", "_").toUpperCase() + "_H";
            w.println("// " + module + ": data types, prototypes and globals for " + module + ".c");
            w.println("// (generated by ZuneExportC; Ghidra's 32-bit view of the types)");
            w.println("#ifndef " + guard);
            w.println("#define " + guard);
            w.println("#include \"ghidra.h\"");
            w.println();
            w.println("// types");
            // DataTypeWriter also prints the built-in types it met; ghidra.h has those.
            for (String line : tw.toString().trim().split("\\R")) {
                Matcher m = TYPEDEF.matcher(line);
                if (!(m.matches() && GHIDRA_H.contains(m.group(1)))) w.println(line);
            }
            w.println();
            w.println("// functions");
            protos.values().forEach(w::println);
            thunks.forEach(w::println);
            w.println();
            w.println("// globals");
            globals.forEach((k, v) -> w.println(otherTypes.containsKey(k)
                ? v + "; also seen as: " + String.join(", ", otherTypes.get(k)) : v));
            w.println();
            w.println("#endif");
        }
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
            w.println("#include \"" + module + ".h\"");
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
                    protos.putIfAbsent(flatten(path(f.getSymbol())),
                        flatten(res.getDecompiledFunction().getSignature()).trim().replaceAll(";$", "")
                        + "; // @" + f.getEntryPoint());
                    collect(f, res);
                    ok++;
                } else {
                    protos.putIfAbsent(flatten(path(f.getSymbol())),
                        flatten(f.getPrototypeString(false, false)) + "; // @" + f.getEntryPoint());
                    collect(f, null);
                    w.println("// DECOMPILE FAILED: " + (res == null ? "null" : res.getErrorMessage()));
                    w.println();
                    failed++;
                }
            }
        }
        ifc.dispose();
        writeHeader(dir, module);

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
