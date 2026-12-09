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

import ghidra.app.decompiler.ClangFieldToken;
import ghidra.app.decompiler.ClangFuncNameToken;
import ghidra.app.decompiler.ClangLabelToken;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangNode;
import ghidra.app.decompiler.ClangOpToken;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTypeToken;
import ghidra.app.decompiler.ClangVariableToken;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.program.model.data.AbstractFloatDataType;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.IllegalCharCppTransformer;
import ghidra.util.StringUtilities;
import java.util.HashSet;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BuiltInDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataTypeComponent;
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
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.lang.Register;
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
        // an import keeps its own name even if an internal function shares it
        for (SymbolIterator e = currentProgram.getSymbolTable().getExternalSymbols(); e.hasNext(); ) {
            flat.remove(e.next().getName());
        }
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
        } else if (dt instanceof Composite c) {   // field types the writer prints by name only
            for (DataTypeComponent m : c.getComponents()) addType(m.getDataType());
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
            // The HighSymbol's own name is a placeholder (UNK_n); the C prints the label,
            // or UNK_<address> where there is none.
            Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(a);
            // the decompiler prints labels with every non-identifier character as '_'
            String name = flatten(sym != null ? path(sym) : "UNK_" + a).replaceAll("\\W", "_");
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
        IllegalCharCppTransformer tr = new IllegalCharCppTransformer();
        for (Function f : currentProgram.getFunctionManager().getExternalFunctions()) {
            // the C prints names like operator_new[] the way the transformer spells them
            String proto = f.getPrototypeString(false, false)
                .replace(" " + f.getName() + "(", " " + tr.simplify(f.getName()) + "(");
            protos.putIfAbsent(f.getName(), flatten(proto) + ";");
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
            // function types the writer leaves out (Windows library ones like _PtFuncCompare)
            for (DataType dt : types) {
                if (dt instanceof FunctionDefinition fd && !Pattern.compile(
                        "typedef[^;]*\\b" + Pattern.quote(fd.getName()) + "\\b").matcher(tw.toString()).find()) {
                    w.println("typedef " + flatten(fd.getPrototypeString()) + ";");
                }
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

    // ---- bit casts --------------------------------------------------------------------
    // Ghidra prints a CAST p-code op (the same bits seen as another type) exactly like a
    // value conversion, "(float)x". Between a float type and a non-float type the two mean
    // different things in C: "(float)piVar1[4]" converts the integer, where the ARM code
    // loaded float bits. Such casts are printed as "(__bits float)x" here, and fixc turns
    // them into __builtin_bit_cast. A cast is matched to its CAST op through the first
    // token of its operand, whose op is in the expression the CAST reads.
    private int bitCasts, bitCastsMissed, floatReadCasts;
    private static final Set<Integer> FLOAT_OPS = Set.of(PcodeOp.FLOAT_EQUAL, PcodeOp.FLOAT_NOTEQUAL,
        PcodeOp.FLOAT_LESS, PcodeOp.FLOAT_LESSEQUAL, PcodeOp.FLOAT_NAN, PcodeOp.FLOAT_ADD,
        PcodeOp.FLOAT_DIV, PcodeOp.FLOAT_MULT, PcodeOp.FLOAT_SUB, PcodeOp.FLOAT_NEG, PcodeOp.FLOAT_ABS,
        PcodeOp.FLOAT_SQRT, PcodeOp.FLOAT_FLOAT2FLOAT, PcodeOp.FLOAT_TRUNC, PcodeOp.FLOAT_CEIL,
        PcodeOp.FLOAT_FLOOR, PcodeOp.FLOAT_ROUND);

    /** The type of field name in dt (a struct or union, through typedefs and a pointer). */
    private static DataType fieldType(DataType dt, String name) {
        while (dt instanceof TypeDef || dt instanceof Pointer)
            dt = dt instanceof TypeDef ? ((TypeDef) dt).getBaseDataType() : ((Pointer) dt).getDataType();
        if (!(dt instanceof Composite)) return null;
        for (DataTypeComponent c : ((Composite) dt).getComponents())
            if (name.equals(c.getFieldName())) return c.getDataType();
        return null;
    }

    private static boolean isFloat(DataType dt) {
        while (dt instanceof TypeDef) dt = ((TypeDef) dt).getBaseDataType();
        return dt instanceof AbstractFloatDataType;
    }

    private static boolean isComposite(DataType dt) {
        while (dt instanceof TypeDef) dt = ((TypeDef) dt).getBaseDataType();
        return dt instanceof Composite || dt instanceof Array;
    }

    /** How many times op is printed: once if its result is a variable, else once inside
     *  each printing of each op that reads it (an expression without a variable is
     *  written out at every use). */
    private static int printed(PcodeOp op, int depth) {
        Varnode out = op.getOutput();
        if (out == null || depth > 8 || (out.getHigh() != null && out.getHigh().getSymbol() != null)) return 1;
        int n = 0;
        for (Iterator<PcodeOp> it = out.getDescendants(); it.hasNext(); ) n += printed(it.next(), depth + 1);
        return Math.max(1, n);
    }

    private static void tokens(ClangNode n, List<ClangToken> out) {
        if (n instanceof ClangToken) { out.add((ClangToken) n); return; }
        for (int i = 0; i < n.numChildren(); i++) tokens(n.Child(i), out);
    }

    /** op -> the reinterpreting CAST ops whose printed expression contains it. */
    private static void subtree(PcodeOp op, PcodeOp cast, Map<PcodeOp, List<PcodeOp>> member, int depth) {
        member.computeIfAbsent(op, k -> new ArrayList<>()).add(cast);
        if (depth > 8) return;
        for (Varnode in : op.getInputs()) {
            PcodeOp d = in.getDef();
            if (d == null || (in.getHigh() != null && in.getHigh().getSymbol() != null)) continue;
            subtree(d, cast, member, depth + 1);
        }
    }

    private String cText(DecompileResults res) {
        HighFunction hf = res.getHighFunction();
        Map<PcodeOp, List<PcodeOp>> member = new HashMap<>();
        int casts = 0;
        List<PcodeOp> castOps = new ArrayList<>();
        if (hf != null) {
            for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext(); ) {
                PcodeOpAST op = it.next();
                int oc = op.getOpcode();
                if (oc != PcodeOp.CAST && oc != PcodeOp.SUBPIECE) continue;
                Varnode in = op.getInput(0);
                if (in.getHigh() == null || op.getOutput() == null || op.getOutput().getHigh() == null) continue;
                DataType it0 = in.getHigh().getDataType(), ot = op.getOutput().getHigh().getDataType();
                if (oc == PcodeOp.SUBPIECE) {
                    // bytes cut out of a wider value, printed as a cast when a float is on
                    // either side: "(float)((ulonglong)uVar1 >> 0x20)" is the high float of
                    // a 64-bit load holding two (xuidll's FUN_4184aadc); C would convert
                    if (!isFloat(it0) && !isFloat(ot)) continue;
                } else if (isFloat(it0) == isFloat(ot) && !isComposite(it0) && !isComposite(ot)) {
                    // float <-> non-float, and anything <-> struct/union (C has no such conversion)
                    continue;
                }
                casts++;
                castOps.add(op);
                subtree(op, op, member, 0);
            }
        }
        List<ClangToken> toks = new ArrayList<>();
        tokens(res.getCCodeMarkup(), toks);
        Set<ClangToken> marked = new HashSet<>(), lowMarked = new HashSet<>();
        // A cast whose result isn't kept in a variable is printed at each of its uses
        // ("sin((double)(float)x) ... cos((double)(float)x)"): one op, several marks.
        Map<PcodeOp, Integer> found = new HashMap<>();
        for (int i = 0; i < toks.size(); i++) {
            if (!toks.get(i).getText().equals("(")) continue;
            int j = i + 1;
            while (j < toks.size() && toks.get(j).getText().isEmpty()) j++;
            if (j >= toks.size() || !(toks.get(j) instanceof ClangTypeToken)) continue;
            StringBuilder type = new StringBuilder(toks.get(j).getText());
            for (j++; j < toks.size() && !toks.get(j).getText().equals(")"); j++) {
                String t = toks.get(j).getText().trim();
                if (!t.isEmpty() && !t.equals("*")) break;
                type.append(t);
            }
            if (j >= toks.size() || !toks.get(j).getText().equals(")")) continue;
            PcodeOp first = null;
            for (int k = j + 1; k < toks.size() && k < j + 40 && first == null; k++) {
                String t = toks.get(k).getText();
                if (t.equals(";") || t.equals(",") || t.equals("{")) break;
                first = toks.get(k).getPcodeOp();
            }
            if (first == null || !member.containsKey(first)) continue;
            for (PcodeOp c : member.get(first)) {
                String out = c.getOutput().getHigh().getDataType().getDisplayName().replace(" ", "");
                if (out.equals(type.toString()) && found.getOrDefault(c, 0) < printed(c, 0)) {
                    found.merge(c, 1, Integer::sum);
                    (c.getOpcode() == PcodeOp.SUBPIECE ? lowMarked : marked).add(toks.get(i));
                    break;
                }
            }
        }
        bitCasts += marked.size() + lowMarked.size();
        // A piece (SUBPIECE) that isn't printed as a cast is printed with SUB84, CONCAT44
        // or ZPIECE, which take raw bytes (ghidra.h): only CASTs left unmarked count.
        castOps.removeIf(c -> c.getOpcode() == PcodeOp.SUBPIECE && !found.containsKey(c));
        if (castOps.size() > found.size()) {
            bitCastsMissed += castOps.size() - found.size();
            for (PcodeOp c : castOps) {
                if (found.containsKey(c)) continue;
                println("ZuneExportC: unmatched bit cast in " + res.getFunction().getName()
                    + " @" + res.getFunction().getEntryPoint() + ": ("
                    + c.getOutput().getHigh().getDataType().getDisplayName() + ") of "
                    + c.getInput(0).getHigh().getDataType().getDisplayName() + " at "
                    + c.getSeqnum().getTarget());
            }
        }
        // A float op reading a variable whose printed type isn't a float: Ghidra adds a CAST
        // op when types disagree, except where it picks a union's field. gemstone's
        // LapMilliseconds keeps a double in a LARGE_INTEGER's slot and divides
        // "local_18.QuadPart", which C would convert by value. Printed "(__bits double)".
        Map<ClangToken, String> floatReads = new HashMap<>();
        for (int i = 0; i < toks.size(); i++) {
            if (!(toks.get(i) instanceof ClangVariableToken)) continue;
            ClangToken t = toks.get(i);
            PcodeOp op = t.getPcodeOp();
            Varnode vn = t.getVarnode();
            if (op == null || vn == null || vn.getHigh() == null || !FLOAT_OPS.contains(op.getOpcode())) continue;
            boolean input = false;
            for (Varnode in : op.getInputs()) input |= in.equals(vn);
            if (!input || (vn.getSize() != 4 && vn.getSize() != 8)) continue;
            DataType dt = vn.getHigh().getDataType();
            int k = i + 1;
            while (k + 1 < toks.size() && (toks.get(k).getText().equals(".") || toks.get(k).getText().equals("->"))
                    && toks.get(k + 1) instanceof ClangFieldToken) {
                dt = fieldType(dt, toks.get(k + 1).getText());
                k += 2;
            }
            if (dt == null || isFloat(dt)) continue;
            floatReads.put(t, "(__bits " + (vn.getSize() == 8 ? "double" : "float") + ")");
            floatReadCasts++;
        }
        Map<ClangToken, List<String[]>> wrapOpen = new HashMap<>(), wrapClose = new HashMap<>();
        signCasts(toks, wrapOpen, wrapClose);
        // PrettyPrinter's text, with the marks and exact float constants
        IllegalCharCppTransformer tr = new IllegalCharCppTransformer();
        StringBuilder b = new StringBuilder();
        for (ClangLine line : DecompilerUtils.toLines(res.getCCodeMarkup())) {
            b.append(line.getIndentString());
            List<ClangToken> lt = line.getAllTokens();
            for (int i = 0; i < lt.size(); i++) {
                ClangToken t = lt.get(i);
                int end = piece(lt, i);
                if (end > 0) {   // x._4_4_: bytes 4..7 of x, as the type the decompiler gave them
                    Matcher m = PIECE.matcher(lt.get(end).getText());
                    m.matches();
                    Varnode vn = t.getVarnode();
                    DataType pt = vn != null && vn.getHigh() != null ? vn.getHigh().getDataType() : null;
                    String type = pt != null && pt.getLength() == vn.getSize()
                        && !(pt instanceof ghidra.program.model.pcode.PartialUnion)
                        ? pt.getDisplayName() : "undefined" + m.group(2);
                    String x = tr.simplify(t.getText());
                    b.append(wraps(wrapOpen, t, true));
                    b.append(m.group(2).equals("3") ? "ZPIECE3(" + x + ", " + m.group(1) + ")"
                        : "ZPIECE(" + type + ", " + x + ", " + m.group(1) + ")");
                    b.append(wraps(wrapClose, lt.get(end), false));
                    i = end;
                    pieces++;
                    continue;
                }
                boolean clean = (t instanceof ClangFuncNameToken || t instanceof ClangVariableToken
                    || t instanceof ClangTypeToken || t instanceof ClangFieldToken || t instanceof ClangLabelToken)
                    && t.getSyntaxType() != ClangToken.CONST_COLOR;
                String text = marked.contains(t) ? "(__bits " : lowMarked.contains(t) ? "(__lowbits "
                    : clean ? tr.simplify(t.getText()) : t.getText();
                PcodeOp top = t.getPcodeOp();
                if (top != null && top.getOpcode() == PcodeOp.CALLOTHER && text.matches("Vector\\w+ToFloat")
                        && top.getOutput() != null && top.getOutput().getSize() == 8) {
                    text += "_8";   // VCVT.F64: a double's bits (ghidra.h)
                }
                b.append(wraps(wrapOpen, t, true));
                if (floatReads.containsKey(t)) b.append(floatReads.get(t));
                b.append(t instanceof ClangVariableToken ? stringAddress(t, floatConstant(t, text)) : text);
                b.append(wraps(wrapClose, t, false));
            }
            b.append(StringUtilities.LINE_SEPARATOR);
        }
        return b.toString();
    }

    // ---- signedness ---------------------------------------------------------------------
    // C picks a signed or an unsigned division, remainder, right shift or comparison from
    // its operands' types. Ghidra picks the op from the p-code and prints a cast only where
    // it sees an operand typed the other way, never for an "undefined" one (it fits either),
    // and it types an expression by the op rather than by C's rules. ghidra.h makes
    // undefined4 uint32_t, so gemstone's FUN_00024688 divided "param_1[1] - (int)piVar8", a
    // negative difference, unsigned. An operand that isn't plainly of the op's signedness is
    // printed with a cast to it ("(int32_t)(param_1[1] - (int)piVar8) / 0x21c").
    private int signCasts, signUnsure;
    private static final Set<Integer> SIGNED_OPS = Set.of(PcodeOp.INT_SDIV, PcodeOp.INT_SREM,
        PcodeOp.INT_SRIGHT, PcodeOp.INT_SLESS, PcodeOp.INT_SLESSEQUAL);
    private static final Set<Integer> UNSIGNED_OPS = Set.of(PcodeOp.INT_DIV, PcodeOp.INT_REM,
        PcodeOp.INT_RIGHT, PcodeOp.INT_LESS, PcodeOp.INT_LESSEQUAL);
    private static final Set<String> SIGN_TEXT = Set.of("/", "%", ">>", "<", "<=", ">", ">=");
    private static final Set<String> ARITH_TEXT = Set.of("+", "-", "*", "(", ")");

    /** The ops printed inside vn's expression: its defining op and on down, until a
     *  varnode printed as a variable. */
    private static void implied(Varnode vn, Set<PcodeOp> ops, int depth) {
        PcodeOp d = vn.getDef();
        if (d == null || depth > 40 || (vn.getHigh() != null && vn.getHigh().getSymbol() != null)) return;
        if (ops.add(d)) for (Varnode in : d.getInputs()) implied(in, ops, depth + 1);
    }

    private static boolean isPointer(Varnode vn) {
        DataType dt = vn.getHigh() != null ? vn.getHigh().getDataType() : null;
        while (dt instanceof TypeDef) dt = ((TypeDef) dt).getBaseDataType();
        return dt instanceof Pointer;
    }

    private static boolean isInput(PcodeOp op, Varnode vn) {
        for (Varnode in : op.getInputs()) if (in.equals(vn)) return true;
        return false;
    }

    /** The token range of the operand printed on one side (dir -1 left, +1 right) of the
     *  operator token at k, or null when it isn't clear. The operand's tokens belong to
     *  ops (the inputs' expressions), are op's own input variables or the casts Ghidra
     *  added to them, or are parentheses; it ends where a token belongs elsewhere or a
     *  parenthesis closes around it. */
    private static String lastStop = "", lastTok = "";

    private static int[] operand(List<ClangToken> toks, int k, int dir, PcodeOp op, Set<PcodeOp> ops) {
        int depth = 0, near = -1, far = -1;
        lastTok = "";
        for (int i = k + dir; i >= 0 && i < toks.size(); i += dir) {
            ClangToken t = toks.get(i);
            String s = t.getText().trim();
            if (s.isEmpty()) continue;   // spaces, breaks
            PcodeOp o = t.getPcodeOp();
            // parentheses and brackets group; inside a group of the operand everything
            // without an op of its own (commas, brackets) is the operand's
            boolean open = s.equals("(") || s.equals("["), paren = open || s.equals(")") || s.equals("]");
            boolean mine = o == null ? paren || depth > 0 || t instanceof ClangTypeToken || s.equals("*")
                // op's own tokens: an input variable with its fields ("local_18.s.LowPart") and
                // casts, but not the operator, an assignment or the result variable
                : ops.contains(o) || (o == op && (t instanceof ClangOpToken ? s.equals(".") || s.equals("->")
                    : !(t instanceof ClangVariableToken && op.getOutput() != null
                        && op.getOutput().equals(((ClangVariableToken) t).getVarnode()))));
            if (!mine) {
                lastTok = t.getClass().getSimpleName() + ":'" + t.getText() + "' op=" + (o == null ? "null"
                    : o.getMnemonic() + "@" + o.getSeqnum() + " in=" + ops.contains(o) + " P=" + (o == op));
                break;
            }
            if (paren) {
                depth += (open ? 1 : -1) * dir;
                if (depth < 0) { depth = 0; break; }
            }
            if (near < 0) near = i;
            far = i;
        }
        lastStop = lastTok + " depth=" + depth + " near=" + near + " far=" + far + " k=" + k;
        if (depth != 0 || near < 0) return null;
        return dir < 0 ? new int[] {far, near} : new int[] {near, far};
    }

    /** 1 signed, 0 unsigned (ghidra.h's undefined types are unsigned; pointers compare
     *  unsigned), -1 neither or unclear (char's signedness differs between Ghidra and the
     *  build, enums are unsigned in clang without negative values). */
    private static int signedness(DataType dt) {
        while (dt instanceof TypeDef) dt = ((TypeDef) dt).getBaseDataType();
        if (dt instanceof ghidra.program.model.data.CharDataType
                || dt instanceof ghidra.program.model.data.WideCharDataType
                || dt instanceof ghidra.program.model.data.WideChar16DataType
                || dt instanceof ghidra.program.model.data.WideChar32DataType) return -1;
        if (dt instanceof ghidra.program.model.data.AbstractIntegerDataType)
            return ((ghidra.program.model.data.AbstractIntegerDataType) dt).isSigned() ? 1 : 0;
        if (dt instanceof ghidra.program.model.data.Undefined || dt instanceof DefaultDataType
                || dt instanceof Pointer) return 0;
        return -1;
    }

    /** A constant's printed magnitude, or -1 if it isn't a plain number. */
    private static long magnitude(String s) {
        s = s.startsWith("-") ? s.substring(1) : s;
        try {
            return s.startsWith("0x") ? Long.parseUnsignedLong(s.substring(2), 16) : Long.parseLong(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** Whether C already gives the operand in toks[r] the op's signedness: one variable of
     *  that signedness or a constant; for a signed op also arithmetic on signed variables
     *  and small constants only. */
    private static final Pattern CAST_OF = Pattern.compile("\\(\\w+\\)\\w+(?:\\[\\w+\\]|->\\w+|\\.\\w+)*");
    private static final Pattern LOAD_OF = Pattern.compile("\\*\\(\\w+\\*\\)(\\w+|\\(.*\\))");

    private static boolean plain(List<ClangToken> toks, int[] r, boolean signed, int size) {
        // "(int)uVar1" or "*(int *)(param_1 + 0x3c)": the cast's or the load's type
        StringBuilder text = new StringBuilder();
        DataType first = null;
        for (int i = r[0]; i <= r[1]; i++) {
            ClangToken t = toks.get(i);
            text.append(t.getText().replaceAll("\\s+", ""));
            if (first == null && t instanceof ClangTypeToken) first = ((ClangTypeToken) t).getDataType();
        }
        String s0 = text.toString();
        if (first != null && (CAST_OF.matcher(s0).matches()
                || (LOAD_OF.matcher(s0).matches() && wholeGroup(s0.substring(s0.indexOf(')') + 1))))) {
            return signedness(first) == (signed ? 1 : 0) && first.getLength() <= size;
        }
        int n = 0;
        boolean arith = true;
        long limit = size >= 8 ? Long.MAX_VALUE : 0x7fffffffL;
        for (int i = r[0]; i <= r[1]; i++) {
            ClangToken t = toks.get(i);
            String s = t.getText().trim();
            if (s.isEmpty()) continue;
            n++;
            if (t instanceof ClangVariableToken) {
                Varnode vn = ((ClangVariableToken) t).getVarnode();
                if (vn != null && vn.isConstant()) {
                    long m = magnitude(s);
                    if (m < 0 || (signed && m > limit)) arith = false;
                    continue;
                }
                DataType dt = vn != null && vn.getHigh() != null ? vn.getHigh().getDataType() : null;
                int sg = dt == null ? -1 : signedness(dt);
                if (sg != (signed ? 1 : 0) || (signed && dt.getLength() > size)) arith = false;
            } else if (!(t instanceof ClangOpToken || t instanceof ghidra.app.decompiler.ClangSyntaxToken)
                    || !ARITH_TEXT.contains(s)) {
                arith = false;
            }
        }
        return arith && (signed || n == 1);
    }

    /** a single name, or one parenthesized group from the first character to the last */
    private static boolean wholeGroup(String s) {
        if (!s.startsWith("(")) return s.matches("\\w+");
        int depth = 0;
        for (int i = 0; i < s.length(); i++) {
            depth += s.charAt(i) == '(' ? 1 : s.charAt(i) == ')' ? -1 : 0;
            if (depth == 0 && i < s.length() - 1) return false;
        }
        return depth == 0;
    }

    private static String intType(boolean signed, int size) {
        String b = size >= 8 ? "64" : size >= 4 ? "32" : size >= 2 ? "16" : "8";
        return "(" + (signed ? "" : "u") + "int" + b + "_t)(";
    }

    private void signCasts(List<ClangToken> toks, Map<ClangToken, List<String[]>> open,
            Map<ClangToken, List<String[]>> close) {
        for (int k = 0; k < toks.size(); k++) {
            ClangToken t = toks.get(k);
            PcodeOp op = t.getPcodeOp();
            if (!(t instanceof ClangOpToken) || op == null || !SIGN_TEXT.contains(t.getText().trim())) continue;
            int oc = op.getOpcode();
            boolean signed = SIGNED_OPS.contains(oc);
            if (!signed && !UNSIGNED_OPS.contains(oc)) continue;
            int size = op.getInput(0).getSize();
            boolean shift = oc == PcodeOp.INT_SRIGHT || oc == PcodeOp.INT_RIGHT;
            // a pointer compares unsigned already, and C wouldn't take an integer on the
            // other side of a comparison with one
            if (!signed && (isPointer(op.getInput(0)) || isPointer(op.getInput(1)))) continue;
            Set<PcodeOp> ops = new HashSet<>();
            implied(op.getInput(0), ops, 0);
            if (!shift) implied(op.getInput(1), ops, 0);
            for (int dir : shift ? new int[] {-1} : new int[] {-1, 1}) {
                int[] r = operand(toks, k, dir, op, ops);
                if (r == null) {
                    signUnsure++;
                    List<String> side = new ArrayList<>();
                    for (int i = k, n = 0; i >= 0 && i < toks.size() && n < 20; i += dir) {
                        ClangToken c = toks.get(i);
                        if (c.getText().trim().isEmpty()) continue;
                        n++;
                        PcodeOp o = c.getPcodeOp();
                        String tag = o == null ? "" : o == op ? "=" : ops.contains(o) ? "+" : "!" + o.getMnemonic();
                        side.add((i == k ? "[" : "") + c.getText().trim() + tag + (i == k ? "]" : ""));
                    }
                    if (dir < 0) java.util.Collections.reverse(side);
                    String ctx = " " + String.join(" ", side);
                    println("ZuneSign: unsure " + dir + " at " + op.getSeqnum().getTarget() + " " + lastStop + ":" + ctx);
                    continue;
                }
                if (plain(toks, r, signed, size)) continue;
                int len = r[1] - r[0];
                open.computeIfAbsent(toks.get(r[0]), x -> new ArrayList<>())
                    .add(new String[] {String.valueOf(len), intType(signed, size)});
                close.computeIfAbsent(toks.get(r[1]), x -> new ArrayList<>())
                    .add(new String[] {String.valueOf(len), ")"});
                signCasts++;
            }
        }
    }

    /** The casts opening (outermost first) or closing (innermost first) at token t. */
    private static String wraps(Map<ClangToken, List<String[]>> m, ClangToken t, boolean opening) {
        List<String[]> l = m.get(t);
        if (l == null) return "";
        l.sort((a, b) -> Integer.compare(Integer.parseInt(b[0]), Integer.parseInt(a[0])) * (opening ? 1 : -1));
        StringBuilder s = new StringBuilder();
        for (String[] x : l) s.append(x[1]);
        return s.toString();
    }

    // A piece of a variable, "x._4_4_" (offset 4, 4 bytes): the index of the "_4_4_" token
    // when tokens i.. are one, else -1.
    private static final Pattern PIECE = Pattern.compile("_(\\d+)_(\\d+)_");
    int pieces;

    private static int piece(List<ClangToken> lt, int i) {
        if (!(lt.get(i) instanceof ClangVariableToken)) return -1;
        int j = i + 1;
        while (j < lt.size() && lt.get(j).getText().isEmpty()) j++;
        if (j >= lt.size() || !lt.get(j).getText().equals(".")) return -1;
        for (j++; j < lt.size() && lt.get(j).getText().isEmpty(); j++) { }
        return j < lt.size() && PIECE.matcher(lt.get(j).getText()).matches() ? j : -1;
    }

    // Ghidra prints a float constant like a double one ("16.666666"), and NaNs and
    // infinities as NAN and INFINITY. In C the first makes float arithmetic double, so a
    // 4-byte constant gets an f suffix; a decimal that doesn't give back the exact bits
    // is printed as a hex float, and a NaN or infinity as its bits.
    private static final Pattern FLOAT_TEXT =
        Pattern.compile("-?(?:\\d+\\.\\d*(?:[eE][-+]?\\d+)?|\\d+[eE][-+]?\\d+|NAN|INFINITY)");
    int floatConstants;

    private String floatConstant(ClangToken t, String text) {
        Varnode vn = ((ClangVariableToken) t).getVarnode();
        if (vn == null || !vn.isConstant() || !FLOAT_TEXT.matcher(text).matches()) return text;
        long bits = vn.getOffset();
        boolean special = text.contains("NAN") || text.contains("INFINITY");
        if (vn.getSize() == 4) {
            float f = Float.intBitsToFloat((int) bits);
            floatConstants++;
            if (special || Float.isNaN(f) || Float.isInfinite(f)) {
                return String.format("__builtin_bit_cast(float, 0x%08xu)", bits & 0xffffffffL);
            }
            return Float.floatToRawIntBits(Float.parseFloat(text)) == (int) bits ? text + "f"
                : Float.toHexString(f) + "f";
        }
        if (vn.getSize() == 8) {
            double d = Double.longBitsToDouble(bits);
            if (special || Double.isNaN(d) || Double.isInfinite(d)) {
                return String.format("__builtin_bit_cast(double, 0x%016xull)", bits);
            }
            return Double.doubleToRawLongBits(Double.parseDouble(text)) == bits ? text : Double.toHexString(d);
        }
        return text;
    }

    // Ghidra prints a pointer to a string as the string's text, and the same text can sit
    // at several addresses (xmllite has two copies of L"<?xml version=\"1.0\"?>"). The
    // address the code uses follows as a comment, "L\"...\" /*@417d15d4*/", for fixc.
    int stringAddresses;

    private String stringAddress(ClangToken t, String text) {
        if (!text.startsWith("\"") && !text.startsWith("L\"") && !text.startsWith("u\"")) return text;
        Varnode vn = ((ClangVariableToken) t).getVarnode();
        PcodeOp op = t.getPcodeOp();
        long a = -1;
        if (vn != null && vn.isConstant()) {
            a = vn.getOffset();
        } else if (op != null && op.getOpcode() == PcodeOp.PTRSUB && op.getInput(0).isConstant()
                && op.getInput(0).getOffset() == 0 && op.getInput(1).isConstant()) {
            a = op.getInput(1).getOffset();
        } else if (op != null && op.getOpcode() == PcodeOp.COPY && op.getInput(0).isConstant()) {
            a = op.getInput(0).getOffset();
        }
        if (a <= 0) return text;
        stringAddresses++;
        return text + String.format(" /*@%x*/", a);
    }

    private String flatten(String c) {
        c = LIBRARY.matcher(c).replaceAll("");   // COREDLL.DLL::CreateFileW -> CreateFileW
        Matcher q = QUALIFIED.matcher(c);
        c = q.replaceAll(m -> Matcher.quoteReplacement(m.group(1).replace("::", "__")));
        if (flat.isEmpty()) return c;
        Matcher w = WORD.matcher(c);
        return w.replaceAll(m -> Matcher.quoteReplacement(flat.getOrDefault(m.group(), m.group())));
    }

    // Ghidra's "simplify predication" merges a run of instructions on one condition into a
    // single conditional block, and then can print its copies in the wrong order: the run
    // `movne r7, r4; movne r8, r5; movne r5, #0; movne r4, #0` came out as r5 = 0; r4 = 0;
    // r7 = r5; r8 = r4 (XuiControlPlayOptionalVisual). A function with such a run (a later
    // instruction overwrites a register an earlier one read) is decompiled with predication
    // off, which keeps each instruction's order. Only for runs of moves: with
    // predication off the decompiler prints other functions worse (a value set under a
    // condition becomes Ghidra's in_r3).
    private static final Set<String> FLAGS = Set.of("NG", "ZR", "CY", "OV", "pc", "sp");

    // (static, so ZuneFixProtos can look at a function the way it's printed: rule V)
    static boolean predicatedReorder(Program program, Function f) {
        int runCond = -1;
        Set<String> read = new HashSet<>();
        for (Instruction ins : program.getListing().getInstructions(f.getBody(), true)) {
            int cond;
            try {
                cond = ins.getInt(0) >>> 28;
            } catch (Exception e) {
                return false;
            }
            if (cond >= 14 || ins.getLength() != 4) {
                runCond = -1;
                continue;
            }
            if (cond != runCond) {
                runCond = cond;
                read.clear();
            }
            // only moves ("movne r7, r4", which Ghidra calls cpyne, and "movne r4, #0"): a run
            // like "addne r3, r0, #0x3000; ldrne r0, [r3, #0x354]" also reads before it
            // writes, but prints right
            String mn = ins.getMnemonicString();
            boolean move = (mn.startsWith("mov") || mn.startsWith("cpy") || mn.startsWith("mvn"))
                && ins.getNumOperands() == 2 && ins.getOpObjects(1).length == 1;
            boolean flags = false;
            for (Object o : ins.getResultObjects()) {
                if (o instanceof Register r) {
                    String n = r.getBaseRegister().getName();
                    if (FLAGS.contains(n)) {
                        flags |= !n.equals("pc") && !n.equals("sp");
                    } else if (move && read.contains(n)) {
                        return true;
                    }
                }
            }
            if (move && ins.getOpObjects(1)[0] instanceof Register r) {
                read.add(r.getBaseRegister().getName());
            }
            if (flags) {
                runCond = -1;
            }
        }
        return false;
    }

    private int unpredicated = 0;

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
        // Keep NaN cases in float comparisons. ARM's LT after VCMP is true for an unordered
        // pair, and Ghidra's default ("ignore with comparisons") prints it "a < b", which is
        // false for a NaN: gemstone's FUN_0001e290 clamped a NaN frame time to 30 in the C.
        opts.setNanIgnore(DecompileOptions.NanIgnoreEnum.None);
        ifc.setOptions(opts);
        ifc.openProgram(currentProgram);
        DecompInterface ifcNoPred = new DecompInterface();
        DecompileOptions optsNoPred = new DecompileOptions();
        optsNoPred.setNamespaceStrategy(DecompileOptions.NamespaceStrategy.All);
        optsNoPred.setNanIgnore(DecompileOptions.NanIgnoreEnum.None);
        optsNoPred.setPredicate(false);
        ifcNoPred.setOptions(optsNoPred);
        ifcNoPred.openProgram(currentProgram);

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
                boolean noPred = predicatedReorder(currentProgram, f);
                if (noPred) {
                    unpredicated++;
                    println("ZuneExportC: predication off for " + f.getName()
                        + " (a conditional run overwrites a register it read)");
                }
                DecompileResults res = (noPred ? ifcNoPred : ifc).decompileFunction(f, timeout, monitor);
                w.println("// " + f.getEntryPoint() + " " + path(f.getSymbol()));
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    w.println(flatten(cText(res)));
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
        ifcNoPred.dispose();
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
        println("ZuneExportC: " + module + " functions ok=" + ok + " failed=" + failed
            + " bitcasts=" + bitCasts + " unmatched=" + bitCastsMissed + " floatreads=" + floatReadCasts
            + " floats=" + floatConstants + " signcasts=" + signCasts + " signunsure=" + signUnsure
            + " pieces=" + pieces + " strings=" + stringAddresses + " unpredicated=" + unpredicated);
    }
}
