// Step 4b: make prototypes and global types agree across functions, so the exported C
// compiles and keeps values the original code passed (docs/arena.md, "Open problems").
//  0. Imports: every external function gets a prototype, so each call site passes all
//     its arguments. The source, in order: the exporting module's own prototype (the
//     decompiler's, if that module is in the project); Ghidra's (its Windows library);
//     tools/imports.h. The arguments go where the Zune's compiler put them: r0-r3, then
//     the stack, floats and doubles included ("softfp"; Ghidra's ARM conventions would
//     put them in VFP registers, and the decompiler then misreads calls like sin()).
//  1. A function that reads r0-r3 or its caller's stack beyond its parameters (Ghidra's
//     in_r1, in_stack_00000004): parameters up to the last one read, so callers pass them.
//  2. A function decompiled as void whose callers use its result: keep the parameters
//     the decompiler found and give it an undefined4 return (r0), so its body returns it.
//     A caller reading a void callee's leftover r0 (extraout_r0) counts too, and across
//     modules through decomp/LIB/results_used.IMPORTER.txt: gemstone tests the HRESULT
//     of xuidll's XuiElementLayoutTree, which Ghidra typed void.
//  3. A global that functions read with different types of one size: set one type at
//     that address (a pointer if any function reads it as one, else the most common).
//  4. Lock every function's prototype as the decompiler sees it, with float and double
//     parameters and returns as raw integers of their size. On arm64 a float travels in
//     a different register than an integer, so caller and callee have to agree; this
//     keeps them in integer registers as the Zune did, and the decompiler then writes a
//     CAST (fixc's __builtin_bit_cast) wherever a float is used. Calls through pointers
//     (Z_CALL, unprototyped) then pass only integers too.
//  V. Indirect calls the decompiler found no arguments for (205 in the first slice, mostly
//     C++ virtual calls like (*(code **)(*param_1 + 0xc))() where "this" was still in r0
//     from the function's own entry) get a call-site override taking registers, so the C passes
//     what the machine passed: as many of r0-r3 as the function itself takes (at least r0),
//     so registers it never received don't show up as in_r1 and widen prototypes on a rerun;
//     a callee that takes fewer ignores the rest. Also up to the highest of r1-r3 that the
//     instructions just before the call set (in its basic block, after any earlier call;
//     not the call's own target register): zconfig_serv's FUN_418f51d8 does
//     "movs r1, r3" and calls a virtual free(this, r1) from a one-parameter function. Calls
//     already overridden or decompiled with fewer arguments than that are widened too.
//     A function ZuneExportC prints with predication off is looked at that way as well: with
//     it on, "movpl r2, r5; ... movpl r0, lr; movpl lr, pc; bxpl r3" passed r0-r2, with it off
//     the C passed nothing (zmedia_serv's FUN_41a3218c, a request's virtual call: the media
//     service faulted on an audiobook's play).
//  F. Formats: a call to a printf-family import (StringCchPrintfW, _snwprintf_s, ...) whose
//     format is a literal (or a copy of one, or a read-only literal-pool word holding its
//     address) gets a call-site override with the arguments that format takes
//     on the Zune: a 32-bit word per conversion (and per * width or precision), an 8-byte
//     integer for doubles and %I64 (an aligned register pair or stack slot, as the Zune's
//     compiler passed them). The decompiler counts variadic arguments by the registers it
//     sees set, and missed some: gemstone's L"Scene%03d" got no number, xuidll's
//     L"%.6g, %.6g, %.6g" no doubles. Every such argument is then an integer in the C, so
//     the shim reads each from a 64-bit vararg slot (android/shim/printf.c).
//  P. Registers passed through: a function that checks its first argument and calls a
//     virtual method with r1-r3 untouched (XuiBrushGetDims(brush, &w, &h)) shows only one
//     parameter. When every call to it in the module sets r1 up to rN just before, and it
//     writes none of them up to its indirect call, it gets N+1 parameters and that call
//     passes them on (an override as in V). A function with no direct calls (a virtual
//     method) passes on every one of r1-r3 it doesn't write. Registers it writes below
//     the untouched ones are arguments it computes (a callback that swaps r0 and r1).
//  T. Results passed through: a function decompiled as void where some return leaves in r0
//     the result of a call to a function that returns a value, or tail-calls one ("b X"),
//     returns that value (xuidll's XuiLookupStringTableByIndex ends in "b FUN_418606dc",
//     and gemstone read its string through extraout_r0, which the C sets to 0). r0 holds it
//     on the machine anyway, so returning it changes nothing for callers that ignore it.
//     Not when another return passes on what a void call left in r0 (garbage on the Zune).
//  R. Returns: "ldr pc, [sp], #4" pops the return address that the function's first
//     instruction pushed. Ghidra decodes it as an indirect jump and makes it a return only
//     when it can see the popped value is lr; after a call it sometimes can't, and the C
//     then calls an unknown pointer (UNRECOVERED_JUMPTABLE) instead of returning. Every
//     such instruction gets a RETURN flow override. Two ways the decompiler lost sp: a
//     conditional branch to another function's entry is a conditional tail call
//     (CALL_RETURN override), and the literal a large frame's "add sp, sp, r12" loads is
//     marked constant.
// Prints one summary line; rerunning finds nothing new. Run by rename.ps1 -Fix.
// Arg 1 (optional): per-function timeout in seconds (default 60).
// @category Zune

import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Set;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.BuiltInDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.LongLongDataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.ShortDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.data.UnsignedCharDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.UnsignedShortDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.data.WideChar16DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.FunctionPrototype;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalLocationIterator;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

public class ZuneFixProtos extends GhidraScript {
    private DecompInterface ifc;
    private DecompInterface ifcNoPred;   // as ZuneExportC prints some functions (rule V)
    private int timeout;

    private HighFunction decompile(Function f) {
        DecompileResults res = ifc.decompileFunction(f, timeout, monitor);
        return res == null ? null : res.getHighFunction();
    }

    // ---- R. returns ----------------------------------------------------------------------

    private int fixReturns() {
        int n = 0;
        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            int w;
            try {
                w = ins.getInt(0);
            } catch (MemoryAccessException e) {
                continue;
            }
            // ldr<cond> pc, [sp], #4 (post-indexed, any condition)
            if ((w & 0x0fffffff) != 0x049df004 || ins.getFlowOverride() == FlowOverride.RETURN) continue;
            ins.setFlowOverride(FlowOverride.RETURN);
            n++;
        }
        return n;
    }

    /** A conditional branch to another function's entry is a conditional tail call
     *  ("pophi {r4, r5, lr}; bhi FUN_0006e690" in gemstone's FUN_00033930). Ghidra took it
     *  for a jump inside the function, followed it into the other function's prologue and
     *  lost sp (register0x00000054). It gets a CALL_RETURN flow override. */
    private int fixTailBranches(Set<Function> touched) {
        int n = 0;
        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            FlowType ft = ins.getFlowType();
            if (!ft.isJump() || !ft.isConditional() || ft.isComputed()
                    || ins.getFlowOverride() != FlowOverride.NONE || ins.getFlows().length != 1) continue;
            Function t = getFunctionAt(ins.getFlows()[0]);
            Function f = getFunctionContaining(ins.getAddress());
            if (t == null || f == null || t.equals(f)) continue;
            ins.setFlowOverride(FlowOverride.CALL_RETURN);
            touched.add(f);
            n++;
        }
        return n;
    }

    /** A large frame: "ldr r12, [pc, #x]; add sp, sp, r12" (gemstone's FUN_00041d58). The
     *  literal is in memory Ghidra takes as writable, so sp after it is unknown and the C
     *  reads register0x00000054 (0). Literals that feed sp arithmetic are marked constant,
     *  which the decompiler folds. */
    private int fixFrameLiterals() throws Exception {
        int n = 0;
        Register sp = currentProgram.getRegister("sp");
        ghidra.program.model.listing.Listing l = currentProgram.getListing();
        for (Instruction ins : l.getInstructions(true)) {
            String m = ins.getMnemonicString();
            if (!(m.equals("add") || m.equals("sub")) || ins.getNumOperands() != 3) continue;
            if (!sp.equals(ins.getRegister(0)) || !sp.equals(ins.getRegister(1))) continue;
            Register r = ins.getRegister(2);
            if (r == null) continue;
            Instruction p = ins;
            for (int k = 0; k < 8; k++) {
                p = l.getInstructionBefore(p.getAddress());
                if (p == null) break;
                boolean writes = false;
                for (Object o : p.getResultObjects()) writes |= r.equals(o);
                if (!writes) continue;
                for (ghidra.program.model.symbol.Reference ref : p.getReferencesFrom()) {
                    if (!ref.getReferenceType().isRead()) continue;
                    Data d = l.getDataAt(ref.getToAddress());
                    if (d == null || !d.isDefined()) d = createDWord(ref.getToAddress());
                    ghidra.program.model.data.MutabilitySettingsDefinition.DEF.setChoice(d,
                        ghidra.program.model.data.MutabilitySettingsDefinition.CONSTANT);
                    n++;
                }
                break;
            }
        }
        return n;
    }


    // ---- T. results passed through ----------------------------------------------------

    /** Known void: a function of this module typed void. An import's void is the
     *  exporter's guess (gemstone compares what xuidll's "void" XuiElementLayoutTree
     *  returns), so it doesn't count. */
    private static boolean isVoid(Function g) {
        if (g != null && g.isThunk()) g = g.getThunkedFunction(true);
        return g != null && !g.isExternal() && g.getReturnType() instanceof VoidDataType;
    }

    private static boolean returnsValue(Function g) {
        if (g != null && g.isThunk()) g = g.getThunkedFunction(true);
        if (g == null) return false;
        DataType rt = g.getReturnType();   // DEFAULT: never set, so not known
        return rt != null && rt != DataType.DEFAULT && !(rt instanceof VoidDataType) && rt.getLength() > 0;
    }

    private Function target(Instruction ins) {
        for (Address t : ins.getFlows()) {
            Function c = getFunctionAt(t);
            if (c != null) return c;
        }
        return null;
    }

    /** What f's returns leave in r0. value: a function whose result some return passes on
     *  (or tail-calls); leftover: some return passes on what a void or unknown call left. */
    private static class Passed { Function value; boolean leftover, unknown; Set<Function> voids = new HashSet<>(); }

    private static final int AL = 14;

    /** An ARM instruction's condition field (14: always). */
    private static int cond(Instruction p) {
        try {
            int c = p.getInt(0) >>> 28;
            return c == 15 ? AL : c;   // 15: unconditional instructions (blx, pld)
        } catch (MemoryAccessException e) {
            return AL;
        }
    }

    /** Whether p sets the condition flags (cmp, tst, movs, vmrs APSR_nzcv, ...). */
    private static boolean setsFlags(Instruction p) {
        for (Object o : p.getResultObjects()) {
            if (o instanceof Register && Set.of("NG", "ZR", "CY", "OV").contains(((Register) o).getName())) return true;
        }
        return false;
    }

    /** An ARM instruction with a condition: its p-code skips the body with a CBRANCH. */
    private static boolean conditional(Instruction p) {
        if (p.getFlowType().isConditional()) return true;
        for (PcodeOp op : p.getPcode()) if (op.getOpcode() == PcodeOp.CBRANCH) return true;
        return false;
    }

    private Passed passedResult(Function f) {
        Register r0 = currentProgram.getRegister("r0");
        Passed out = new Passed();
        for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
            FlowType ft = ins.getFlowType();
            // a tail call: "b X", which Ghidra may have made a call-and-return, or a
            // conditional one ("bhi X" with a CALL_RETURN override)
            if (((ft.isJump() && !ft.isConditional()) || (ft.isCall() && ft.isTerminal())) && !ft.isComputed()) {
                Function c = target(ins);
                if (c == null || c.equals(f)) continue;
                if (returnsValue(c)) { if (out.value == null) out.value = c; }
                else out.leftover = true;
                if (!returnsValue(c) && !isVoid(c)) out.unknown = true;
                if (isVoid(c)) out.voids.add(c);
                continue;
            }
            if (!ft.isTerminal() || ft.isCall()) continue;
            // back from the return, along every path (fall-through and jumps into it), to
            // the instruction that last wrote r0. FUN_4184ae3c returns FUN_41849184's result
            // on one path and jumps to the shared return past it on another, where r0 still
            // holds what the void FUN_4184ad40 left.
            // Each path also carries the condition known to hold on it: a conditional return
            // ("moveq r0, r5; popeq {..., pc}" in XuiImagePresenter's CreateInstance) runs
            // only where its condition holds, so an instruction with the same condition
            // before it, with no flags set between, ran too, and one with the opposite
            // condition didn't.
            List<Instruction> work = new ArrayList<>(List.of(ins));
            List<Integer> depth = new ArrayList<>(List.of(0));
            List<Integer> conds = new ArrayList<>(List.of(cond(ins)));
            Set<Address> seen = new HashSet<>();
            while (!work.isEmpty() && seen.size() < 256) {
                Instruction x = work.remove(work.size() - 1);
                int d = depth.remove(depth.size() - 1);
                int known = conds.remove(conds.size() - 1);
                if (d >= 16) continue;
                List<Instruction> preds = new ArrayList<>();
                List<Boolean> jumps = new ArrayList<>();
                Address from = x.getFallFrom();
                if (from != null) { preds.add(getInstructionAt(from)); jumps.add(false); }
                for (ghidra.program.model.symbol.Reference r :
                        currentProgram.getReferenceManager().getReferencesTo(x.getAddress())) {
                    if (r.getReferenceType().isJump()) { preds.add(getInstructionAt(r.getFromAddress())); jumps.add(true); }
                }
                for (int i = 0; i < preds.size(); i++) {
                    Instruction p = preds.get(i);
                    if (p == null || !f.getBody().contains(p.getAddress()) || !seen.add(p.getAddress())) continue;
                    int pc = cond(p);
                    boolean never = pc < AL && known < AL && (pc ^ 1) == known;
                    // a conditional call or r0 write ("bleq", "moveq r0") that may not have
                    // run on this path: r0 may still hold what came before, so the walk
                    // goes on (DoExit)
                    boolean definite = pc == AL || pc == known;
                    if (!never && p.getFlowType().isCall()) {
                        Function c = target(p);
                        if (returnsValue(c)) { if (out.value == null) out.value = c; }
                        else out.leftover = true;
                        if (!returnsValue(c) && !isVoid(c)) out.unknown = true;
                        if (isVoid(c)) out.voids.add(c);
                        if (definite) continue;
                    } else if (!never) {
                        boolean writes = false;
                        for (Object o : p.getResultObjects()) {
                            writes |= o instanceof Register && ((Register) o).getBaseRegister().equals(r0);
                        }
                        if (writes && definite) continue;
                    }
                    int next = setsFlags(p) ? AL
                        : jumps.get(i) ? (pc < AL ? pc : known)            // the branch was taken
                        : p.getFlowType().isJump() && pc < AL ? pc ^ 1     // not taken
                        : known;
                    work.add(p);
                    depth.add(d + 1);
                    conds.add(next);
                }
            }
        }
        return out;
    }

    // ---- V. indirect calls without arguments -------------------------------------------

    /** Writes a call override, first deleting the call's earlier ones: Ghidra's own
     *  DataTypeSymbol.deleteSymbols skips labels already in the function's "override"
     *  namespace, so each rewrite added one more and the decompiler kept reading the first
     *  (zmedia_serv's FUN_41a34db4 kept 9-argument calls, indirect=110 on every run). */
    private void override(Function f, Address call, FunctionDefinitionDataType sig) throws Exception {
        Namespace space = HighFunction.findCreateOverrideSpace(f);
        List<Symbol> old = new ArrayList<>();
        for (Symbol s : currentProgram.getSymbolTable().getSymbols(call))
            if (s.getName().startsWith("prt") && space != null && space.equals(s.getParentNamespace()))
                old.add(s);
        for (Symbol s : old) s.delete();
        HighFunctionDBUtil.writeOverride(f, call, sig);
    }

    private FunctionDefinitionDataType regsSig(int n, int retSize) {
        FunctionDefinitionDataType sig = new FunctionDefinitionDataType("z_indirect" + n + "_" + retSize);
        ParameterDefinition[] ps = new ParameterDefinition[n];
        for (int i = 0; i < n; i++) ps[i] = new ParameterDefinitionImpl("r" + i, Undefined4DataType.dataType, null);
        sig.setArguments(ps);
        sig.setReturnType(retSize <= 0 ? VoidDataType.dataType
            : retSize == 8 ? Undefined8DataType.dataType : Undefined4DataType.dataType);
        return sig;
    }

    /** CALLIND sites in hf that pass nothing, or fewer registers than are set just before
     *  them: (address, size of the result or 0). */
    private void bareIndirectCalls(HighFunction hf, Map<Address, Integer> out) {
        for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext(); ) {
            PcodeOpAST op = it.next();
            if (op.getOpcode() != PcodeOp.CALLIND) continue;
            Address a = op.getSeqnum().getTarget();
            int words = stackArgsBefore(a), needed = words > 0 ? 4 + words : setBefore(a) + 1;
            int passes = op.getNumInputs() - 1;
            // more than four only by an earlier override: rewrite it when the stack
            // arguments it counted aren't there (locals at [sp], FUN_41a34db4)
            boolean stale = passes > 4 && passes > (words > 0 ? 4 + words : 4);
            if (!stale && op.getNumInputs() > 1 && passes >= needed) continue;
            out.put(op.getSeqnum().getTarget(), op.getOutput() == null ? 0 : op.getOutput().getSize());
        }
    }

    private static final Pattern SP_SLOT = Pattern.compile("\\[sp(?:,#(0x[0-9a-fA-F]+|\\d+))?\\]");
    // over Instruction.toString(), lower case, spaces removed: "addr1,sp,#0x4"
    // a stack address taken: add rX, sp, #k (group 2 = k), or anything else that makes one
    // from sp (sub, mov/cpy, a register offset: k unknown, taken as 0)
    private static final Pattern SP_ADDRESS = Pattern.compile("(add|sub|mov|cpy)\\w*r\\d+,sp(?:,#(0x[0-9a-f]+|\\d+)|,.*)?");
    private static final Pattern SP_LOAD = Pattern.compile("(ldr\\w*)r\\d+(?:,r\\d+)?,\\[sp(?:,#(0x[0-9a-f]+|\\d+))?\\].*");

    /** Words of outgoing stack arguments stored just before the call at a: ARM passes the
     *  fifth argument and on at [sp], [sp, #4], ..., so a str to such a slot back through
     *  the call's basic block (stopping as setBefore does) means the call takes them too
     *  (xuidll's FUN_41812984 calls a cache's insert method, vtable slot 5, with its fifth
     *  argument at [sp]). 0 if none. */
    private int stackArgsBefore(Address a) {
        Instruction call = currentProgram.getListing().getInstructionAt(a);
        if (call == null) return 0;
        // A function keeps locals in the outgoing area too: a slot at or above the lowest
        // stack address it takes (add rX, sp, #k: a local buffer or struct) isn't evidence
        // (zmedia_serv's FUN_41a34db4 takes sp+0), nor is a slot it reads back; slots below
        // are (zam_serv's FUN_418a0448 passes &local at sp+0xc as a sixth argument at [sp,#4]).
        Set<Long> local = new HashSet<>();
        long lowest = 0x20;
        Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
        if (f != null)
            for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                String t = ins.toString().toLowerCase().replace(" ", "");
                // the prologue's mov r12, sp keeps the caller's sp for the frame, not an
                // address of the outgoing area (xuidll's FUN_4181606c passes its font out
                // pointer at [sp, #4] to the font renderer's vtable slot 3)
                if (ins.getAddress().equals(f.getEntryPoint()) && t.matches("(mov|cpy)r12,sp")) continue;
                Matcher ad = SP_ADDRESS.matcher(t);
                if (ad.matches())
                    lowest = Math.min(lowest, ad.group(1).equals("add") && ad.group(2) != null
                        ? Long.decode(ad.group(2)) : 0);
                Matcher l = SP_LOAD.matcher(t);
                if (l.matches()) {
                    long k = l.group(2) == null ? 0 : Long.decode(l.group(2));
                    local.add(k);
                    if (l.group(1).startsWith("ldrd")) local.add(k + 4);
                }
            }
        int words = 0;
        Instruction cur = call;
        for (int i = 0; i < 32; i++) {
            boolean joined = false;
            for (Reference r : currentProgram.getReferenceManager().getReferencesTo(cur.getAddress()))
                if (r.getReferenceType().isFlow() && !r.getReferenceType().isFallthrough()) joined = true;
            if (joined) break;
            Instruction p = cur.getPrevious();
            if (p == null || p.getFlowType().isCall() || p.getFallThrough() == null
                || !p.getFallThrough().equals(cur.getAddress())) break;
            String m = p.getMnemonicString().toLowerCase();
            if (m.startsWith("str") && p.getNumOperands() >= 2) {
                Matcher s = SP_SLOT.matcher(p.getDefaultOperandRepresentation(p.getNumOperands() - 1).replace(" ", ""));
                if (s.matches()) {
                    long k = s.group(1) == null ? 0 : Long.decode(s.group(1));
                    int n = m.startsWith("strd") ? 2 : 1;
                    if (k + 4 * n <= lowest && !local.contains(k))
                        words = Math.max(words, (int) (k / 4) + n);
                }
            }
            cur = p;
        }
        return words;
    }

    /** The highest k of r1-r3 that an instruction just before the call at a writes: back
     *  through its basic block, stopping at an earlier call (r1-r3 don't survive one); the
     *  call's own target register doesn't count. 0 if none.
     *  Pass-through: when that walk reaches the function's entry (the call is on the one
     *  straight path from it), a register of r1-r3 that holds one of the function's own
     *  parameters and isn't written on the way still has it at the call, so it counts too
     *  (zhud_serv's UI__Shared__ObjectProc(a, msg, obj) calls obj's vtable with (obj, msg)
     *  by leaving r1 alone). When the walk stops at a join instead, such a register still
     *  counts if nothing before the call can have changed it (untouchedBefore). */
    private int setBefore(Address a) {
        return setBefore(a, true);
    }

    /** The highest k of r1-r3 that every direct call of f sets just before it (setBefore
     *  without pass-through); 0 if none, or if f has no direct calls. */
    private int callersSet(Function f) {
        int low = -1;
        for (Reference r : currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
            if (!r.getReferenceType().isCall()) continue;
            int k = setBefore(r.getFromAddress(), false);
            low = low < 0 ? k : Math.min(low, k);
            if (low == 0) break;
        }
        return Math.max(low, 0);
    }

    /** passThrough: also count the function's own untouched registers (below). A register
     *  counts as the function's when it's one of its parameters, or when every direct
     *  caller sets it just before calling (xuidll's XuiBrushSetXForm(brush, matrix), typed
     *  with one parameter, hands r1 to the brush's SetXForm method untouched, and
     *  FUN_4183fa1c sets r1 to the matrix before calling it). */
    private int setBefore(Address a, boolean passThrough) {
        Instruction call = currentProgram.getListing().getInstructionAt(a);
        if (call == null) return 0;
        Set<Object> target = new HashSet<>(java.util.Arrays.asList(call.getInputObjects()));
        Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
        Address entry = f == null ? null : f.getEntryPoint();
        Set<Integer> written = new HashSet<>();
        boolean fromEntry = false;
        int high = 0;
        Instruction cur = call;
        for (int i = 0; i < 32; i++) {
            if (cur.getAddress().equals(entry)) {
                fromEntry = true;
                break;
            }
            boolean joined = false;
            for (Reference r : currentProgram.getReferenceManager().getReferencesTo(cur.getAddress()))
                if (r.getReferenceType().isFlow() && !r.getReferenceType().isFallthrough()) joined = true;
            if (joined) break;                   // another path comes in here
            Instruction p = cur.getPrevious();
            if (p == null || p.getFlowType().isCall() || p.getFallThrough() == null
                || !p.getFallThrough().equals(cur.getAddress())) break;
            for (Object o : p.getResultObjects()) {
                if (!(o instanceof Register)) continue;
                String n = ((Register) o).getName();
                for (int k = 1; k <= 3; k++)
                    if (n.equals("r" + k)) {
                        written.add(k);
                        if (!target.contains(o)) high = Math.max(high, k);
                    }
            }
            cur = p;
        }
        if (f == null || !passThrough) return high;
        int own = Math.max(f.getParameterCount(), callersSet(f) + 1);
        for (int k = 1; k <= 3 && k < own; k++)
            if (!target.contains(currentProgram.getRegister("r" + k))
                && (fromEntry ? !written.contains(k) : untouchedBefore(f, call, k)))
                high = Math.max(high, k);
        return high;
    }

    /** Whether rk still holds its value from f's entry at the call, where the walk back
     *  stopped at a join: no instruction before the call writes rk or calls anything, and
     *  none after it branches back to before it. zmedia_serv's FUN_41a1f33c(heap, at, range,
     *  delta) shifts its pins in a loop, then tells the heap's owner (vtable +4) with r2 and
     *  r3 untouched; without them the database's index moved the wrong record when a song's
     *  record grew at the end of a song. */
    private boolean untouchedBefore(Function f, Instruction call, int k) {
        Address at = call.getAddress();
        for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
            if (ins.getAddress().compareTo(at) < 0) {
                if (ins.getFlowType().isCall() || writes(ins, "r" + k)) return false;
            } else if (ins.getAddress().compareTo(at) > 0) {
                for (Address t : ins.getFlows())
                    if (t.compareTo(at) <= 0 && f.getBody().contains(t)) return false;
            }
        }
        return true;
    }

    // ---- F. printf-family calls with a literal format -------------------------------------

    // import -> {index of the format parameter, bytes per character}
    private static final Map<String, int[]> FORMATS = Map.ofEntries(
        Map.entry("StringCchPrintfW", new int[] { 2, 2 }), Map.entry("StringCbPrintfW", new int[] { 2, 2 }),
        Map.entry("StringCchPrintfA", new int[] { 2, 1 }), Map.entry("_snwprintf_s", new int[] { 3, 2 }),
        Map.entry("_snwprintf", new int[] { 2, 2 }), Map.entry("swprintf", new int[] { 1, 2 }),
        Map.entry("swprintf_s", new int[] { 2, 2 }), Map.entry("wsprintfW", new int[] { 1, 2 }),
        Map.entry("sprintf", new int[] { 1, 1 }), Map.entry("_snprintf", new int[] { 2, 1 }),
        Map.entry("sprintf_s", new int[] { 2, 1 }), Map.entry("NKDbgPrintfW", new int[] { 0, 2 }),
        Map.entry("wprintf", new int[] { 0, 2 }), Map.entry("printf", new int[] { 0, 1 }));
    private static final Pattern CONVERSION =
        Pattern.compile("%([-+ #0]*)(\\*|\\d+)?(?:\\.(\\*|\\d*))?(hh|h|ll|l|L|I64|I32|I|w|z)?(.)?");

    /** The argument sizes a format takes on the Zune (4, or 8 for doubles and 64-bit
     *  integers); null for a conversion this doesn't know. */
    private List<Integer> formatWords(String fmt) {
        List<Integer> out = new ArrayList<>();
        Matcher m = CONVERSION.matcher(fmt);
        int at = 0;
        while (at < fmt.length() && m.find(at)) {
            at = m.end();
            String conv = m.group(5);
            if (conv == null) return null;
            if (conv.equals("%")) continue;
            if ("*".equals(m.group(2))) out.add(4);
            if ("*".equals(m.group(3))) out.add(4);
            if ("eEfgGaA".contains(conv) || "I64".equals(m.group(4)) || "ll".equals(m.group(4))) out.add(8);
            else if ("diouxXcCsSpnZ".contains(conv)) out.add(4);
            else return null;
        }
        return out;
    }

    private String readString(Address a, int width) {
        StringBuilder sb = new StringBuilder();
        try {
            for (int i = 0; i < 1024; i++) {
                int c = width == 2 ? currentProgram.getMemory().getShort(a.add(2L * i)) & 0xffff
                    : currentProgram.getMemory().getByte(a.add(i)) & 0xff;
                if (c == 0) return sb.toString();
                sb.append((char) c);
            }
        } catch (Exception ex) {
            // not readable: no override
        }
        return null;
    }

    /** A format's address when the call's input isn't a plain constant: a copy of one (the
     *  temporaries zmedia_serv's FUN_41a27324 passes its three formats in), or the word a
     *  literal-pool load reads (a read-only memory word, as itself or as a LOAD from a
     *  constant address); -1 for anything else. */
    private long poolWord(Varnode v) {
        Address a = null;
        for (int depth = 0; depth < 4 && a == null; depth++) {
            if (v.isConstant()) return v.getOffset();
            if (v.isAddress()) {
                a = v.getAddress();
                break;
            }
            PcodeOp d = v.getDef();
            if (d == null) return -1;
            if (d.getOpcode() == PcodeOp.COPY || d.getOpcode() == PcodeOp.CAST) v = d.getInput(0);
            else if (d.getOpcode() == PcodeOp.LOAD && d.getInput(1).isConstant())
                a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(d.getInput(1).getOffset());
            else return -1;
        }
        if (a == null || v.getSize() != 4) return -1;
        MemoryBlock b = currentProgram.getMemory().getBlock(a);
        if (b == null || b.isWrite() || !b.isInitialized()) return -1;
        try {
            return currentProgram.getMemory().getInt(a) & 0xffffffffL;
        } catch (Exception e) {
            return -1;
        }
    }

    /** CALLs in hf to a printf-family import with a literal format: (call address ->
     *  the signature that format asks for). */
    private void formatCalls(HighFunction hf, Map<Address, FunctionDefinitionDataType> out) {
        for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext(); ) {
            PcodeOpAST op = it.next();
            if (op.getOpcode() != PcodeOp.CALL) continue;
            Function callee = getFunctionAt(op.getInput(0).getAddress());
            if (callee != null && callee.isThunk()) callee = callee.getThunkedFunction(true);
            if (callee == null) continue;
            int[] spec = FORMATS.get(callee.getName());
            if (spec == null || callee.getParameterCount() != spec[0] + 1 || op.getNumInputs() < spec[0] + 2) continue;
            Varnode v = op.getInput(spec[0] + 1);
            long at;
            if (v.isConstant()) at = v.getOffset();
            else if ((at = poolWord(v)) < 0) continue;
            String fmt = readString(toAddr(at), spec[1]);
            List<Integer> words = fmt == null ? null : formatWords(fmt);
            if (words == null) {
                println("ZuneFixProtos: " + callee.getName() + " at " + op.getSeqnum().getTarget()
                    + ": format at 0x" + Long.toHexString(at) + " not read");
                continue;
            }
            StringBuilder name = new StringBuilder("z_fmt_" + callee.getName() + "_");
            Parameter[] fixed = callee.getParameters();
            ParameterDefinition[] ps = new ParameterDefinition[spec[0] + 1 + words.size()];
            for (int i = 0; i <= spec[0]; i++)
                ps[i] = new ParameterDefinitionImpl(fixed[i].getName(), fixed[i].getDataType(), null);
            for (int i = 0; i < words.size(); i++) {
                name.append(words.get(i));
                ps[spec[0] + 1 + i] = new ParameterDefinitionImpl("a" + i,
                    words.get(i) == 8 ? Undefined8DataType.dataType : Undefined4DataType.dataType, null);
            }
            FunctionDefinitionDataType sig = new FunctionDefinitionDataType(name.toString());
            sig.setArguments(ps);
            sig.setReturnType(callee.getReturnType());
            out.put(op.getSeqnum().getTarget(), sig);
        }
    }

    // ---- P. registers passed through to an indirect call --------------------------------

    private static boolean writes(Instruction ins, String reg) {
        for (Object o : ins.getResultObjects()) {
            if (o instanceof Register r && r.getBaseRegister().getName().equals(reg)) return true;
        }
        return false;
    }

    private static boolean indirectCall(Instruction ins) {
        FlowType ft = ins.getFlowType();
        if (ft.isCall() && ft.isComputed()) return true;
        Instruction prev = ins.getPrevious();   // "mov lr, pc; bx r3"
        return ft.isJump() && ft.isComputed() && prev != null
            && prev.getMnemonicString().startsWith("mov") && writes(prev, "lr")
            && prev.getNumOperands() == 2 && "pc".equals(prev.getDefaultOperandRepresentation(1));
    }

    /** The highest of r1-r3 that f passes untouched to its first indirect call, by the
     *  evidence of both sides: f writes none of them (and calls nothing) from its entry up
     *  to that call, and every call to f in this module sets r1 up to that register in the
     *  instructions just before it. XuiBrushGetDims(brush, &w, &h) only checks brush and
     *  calls its virtual GetDims, so the decompiler gave it one parameter and its callers
     *  dropped the two pointers the call fills. 0 when it doesn't apply. */
    private int passedThrough(Function f, Address[] callAt) {
        Instruction call = null;
        Set<String> written = new HashSet<>();
        for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
            if (indirectCall(ins)) { call = ins; break; }
            if (ins.getFlowType().isCall()) return 0;
            for (int r = 1; r <= 3; r++) if (writes(ins, "r" + r)) written.add("r" + r);
        }
        if (call == null) return 0;
        int k = 3, sites = 0;
        for (ghidra.program.model.symbol.Reference ref
                : currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
            if (!ref.getReferenceType().isCall()) continue;
            Instruction site = currentProgram.getListing().getInstructionAt(ref.getFromAddress());
            if (site == null) return 0;
            sites++;
            Set<String> set = new HashSet<>();
            Instruction p = site.getPrevious();
            for (int i = 0; i < 8 && p != null && !p.getFlowType().isCall() && !p.getFlowType().isJump(); i++) {
                if (cond(p) == AL) for (int r = 1; r <= 3; r++) if (writes(p, "r" + r)) set.add("r" + r);
                if (currentProgram.getReferenceManager().hasReferencesTo(p.getAddress())) break;   // a block start
                p = p.getPrevious();
            }
            int n = 0;
            while (n < 3 && set.contains("r" + (n + 1))) n++;
            k = Math.min(k, n);
        }
        // No direct calls: reached only through pointers (vtables), whose callers set what
        // the method takes. All three pass on, as on the Zune: zmedia_serv's FUN_41a3cd58
        // hands (r1, r2) to its member's method +0x34, and its one parameter left the
        // inner call a leftover pointer to write through.
        // Only the registers beyond f's own parameters pass through untouched; one f writes
        // below them is an argument it computes (zmedia_serv's FUN_41a3c0dc(a, b) calls
        // (b+4)->method(b+4, a, r2, r3): the playlist's song-end callback, which got a
        // leftover event code without r2 and r3).
        while (k > 0 && written.contains("r" + k)) k--;
        for (int r = Math.max(1, f.getParameterCount()); r <= k; r++) if (written.contains("r" + r)) return 0;
        if (k <= f.getParameterCount() - 1) return 0;
        callAt[0] = call.getAddress();
        return k;
    }

    // ---- 0. imports ---------------------------------------------------------------------

    /** A prototype: return type, parameter names and types, varargs. */
    private static class Proto {
        DataType ret;
        List<String> names = new ArrayList<>();
        List<DataType> types = new ArrayList<>();
        boolean varargs;
    }

    private static final Pattern PROTO_LINE =
        Pattern.compile("^\\s*([\\w\\s*]+?)\\s*\\b(\\w+)\\s*\\(([^)]*)\\)\\s*;", Pattern.MULTILINE);

    private DataType cType(String s) {
        int stars = s.length() - s.replace("*", "").length();
        String base = s.replace("*", "").trim();
        DataType dt;
        switch (base) {
            case "void": dt = VoidDataType.dataType; break;
            case "char": dt = CharDataType.dataType; break;
            case "uchar": dt = UnsignedCharDataType.dataType; break;
            case "short": dt = ShortDataType.dataType; break;
            case "ushort": dt = UnsignedShortDataType.dataType; break;
            case "wchar16": dt = WideChar16DataType.dataType; break;
            case "int": dt = IntegerDataType.dataType; break;
            case "uint": dt = UnsignedIntegerDataType.dataType; break;
            case "longlong": dt = LongLongDataType.dataType; break;
            case "ulonglong": dt = UnsignedLongLongDataType.dataType; break;
            case "float": dt = FloatDataType.dataType; break;
            case "double": dt = DoubleDataType.dataType; break;
            default: throw new IllegalArgumentException("imports.h: unknown type " + base);
        }
        for (int i = 0; i < stars; i++) dt = new PointerDataType(dt, currentProgram.getDataTypeManager());
        return dt;
    }

    /** tools/imports.h, by function name. */
    private Map<String, Proto> readImportsH() throws Exception {
        File root = getSourceFile().getFile(false).getParentFile().getParentFile().getParentFile();
        String text = new String(Files.readAllBytes(new File(root, "tools/imports.h").toPath()), "UTF-8");
        text = text.replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("//[^\\n]*", "");
        Map<String, Proto> out = new HashMap<>();
        Matcher m = PROTO_LINE.matcher(text);
        while (m.find()) {
            Proto p = new Proto();
            p.ret = cType(m.group(1));
            String params = m.group(3).trim();
            if (!params.equals("void") && !params.isEmpty()) {
                for (String a : params.split(",")) {
                    a = a.trim();
                    if (a.equals("...")) { p.varargs = true; continue; }
                    Matcher n = Pattern.compile("^(.*?[\\s*])(\\w+)$").matcher(a);
                    boolean named = n.matches() && !n.group(1).trim().isEmpty();
                    p.types.add(cType(named ? n.group(1) : a));
                    p.names.add(named ? n.group(2) : "param_" + (p.names.size() + 1));
                }
            }
            out.put(m.group(2), p);
        }
        return out;
    }

    /** A type from another module, reduced to what the call needs: pointers, floats and
     *  sizes (a struct of the other module isn't copied in). */
    private DataType shape(DataType dt) {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        if (dt == null) return Undefined4DataType.dataType;
        if (dt instanceof TypeDef) return shape(((TypeDef) dt).getBaseDataType());
        if (dt instanceof Pointer) {
            DataType to = ((Pointer) dt).getDataType();
            while (to instanceof TypeDef) to = ((TypeDef) to).getBaseDataType();
            DataType base = to instanceof Pointer ? shape(to)
                : to instanceof BuiltInDataType && to.getLength() > 0 ? to : VoidDataType.dataType;
            return new PointerDataType(base, dtm);
        }
        if (dt instanceof Enum) return AbstractIntegerDataType.getUnsignedDataType(dt.getLength(), dtm);
        if (dt instanceof BuiltInDataType && (dt.getLength() > 0 || dt instanceof VoidDataType)) return dt;
        return Undefined.getUndefinedDataType(dt.getLength() > 0 ? dt.getLength() : 4);
    }

    /** The exported functions of another program in the project, by export name. */
    private Map<String, Proto> exportsOf(String library) throws Exception {
        DomainFile df = null;
        for (DomainFile f : getProjectRootFolder().getFiles())
            if (f.getName().equalsIgnoreCase(library)) df = f;
        Map<String, Proto> out = new HashMap<>();
        if (df == null || df.getName().equals(currentProgram.getDomainFile().getName())) return out;
        Program other = (Program) df.getReadOnlyDomainObject(this, DomainFile.DEFAULT_VERSION, monitor);
        DecompInterface d = new DecompInterface();
        try {
            d.setOptions(new DecompileOptions());
            d.openProgram(other);
            AddressIterator it = other.getSymbolTable().getExternalEntryPointIterator();
            while (it.hasNext()) {
                Address a = it.next();
                Function f = other.getFunctionManager().getFunctionAt(a);
                if (f == null) continue;
                if (f.isThunk()) f = f.getThunkedFunction(true);
                DecompileResults res = d.decompileFunction(f, timeout, monitor);
                HighFunction hf = res == null ? null : res.getHighFunction();
                if (hf == null) continue;
                FunctionPrototype fp = hf.getFunctionPrototype();
                Proto p = new Proto();
                p.ret = shape(fp.getReturnType());
                for (int i = 0; i < fp.getNumParams(); i++) {
                    p.names.add(fp.getParam(i).getName());
                    p.types.add(shape(fp.getParam(i).getDataType()));
                }
                p.varargs = fp.isVarArg();
                for (Symbol s : other.getSymbolTable().getSymbols(a)) out.put(s.getName(), p);
            }
        } finally {
            d.dispose();
            other.release(this);
        }
        return out;
    }

    private boolean isFloat(DataType dt) {
        while (dt instanceof TypeDef) dt = ((TypeDef) dt).getBaseDataType();
        return dt instanceof FloatDataType || dt instanceof DoubleDataType;
    }

    /** A register, or its low bytes (little-endian) for a smaller value. */
    private Varnode reg(int n, int size) {
        Register r = currentProgram.getRegister("r" + n);
        return new Varnode(r.getAddress(), size);
    }

    /** Apply p to f with AAPCS integer-register storage. */
    private void applySoftfp(Function f, Proto p) throws Exception {
        Program prog = currentProgram;
        List<Parameter> params = new ArrayList<>();
        int ncrn = 0, stack = 0;
        for (int i = 0; i < p.types.size(); i++) {
            DataType dt = p.types.get(i);
            int len = Math.max(1, dt.getLength());
            VariableStorage st;
            if (len <= 4 && ncrn < 4) {
                st = new VariableStorage(prog, reg(ncrn++, len));
            } else if (len == 8 && ((ncrn + 1) & ~1) <= 2) {
                ncrn = (ncrn + 1) & ~1;
                st = new VariableStorage(prog, reg(ncrn + 1, 4), reg(ncrn, 4));
                ncrn += 2;
            } else {
                ncrn = 4;
                if (len == 8) stack = (stack + 7) & ~7;
                st = new VariableStorage(prog, stack, len);
                stack += (len + 3) & ~3;
            }
            params.add(new ParameterImpl(p.names.get(i), dt, st, prog));
        }
        int rlen = p.ret.getLength();
        VariableStorage rs = p.ret instanceof VoidDataType || rlen <= 0 ? VariableStorage.VOID_STORAGE
            : rlen <= 4 ? new VariableStorage(prog, reg(0, rlen))
            : rlen == 8 ? new VariableStorage(prog, reg(1, 4), reg(0, 4)) : null;
        if (rs == null) throw new IllegalArgumentException("return of " + rlen + " bytes");
        f.updateFunction("__stdcall", new ReturnParameterImpl(p.ret, rs, prog), params,
            FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.USER_DEFINED);
        f.setVarArgs(p.varargs);
    }

    /** Step 0; returns the summary text. */
    private String fixImports() throws Exception {
        Map<String, Proto> header = readImportsH();
        Map<String, Map<String, Proto>> modules = new HashMap<>();
        int fromModule = 0, fromHeader = 0, restored = 0, unknown = 0, failed = 0;
        for (String lib : currentProgram.getExternalManager().getExternalLibraryNames()) {
            ExternalLocationIterator it = currentProgram.getExternalManager().getExternalLocations(lib);
            while (it.hasNext()) {
                ExternalLocation loc = it.next();
                String name = loc.getLabel();
                Map<String, Proto> exports = modules.get(lib);
                if (exports == null) modules.put(lib, exports = exportsOf(lib));
                Function f = loc.getFunction();
                Proto p = exports.get(name);
                String from = "module";
                if (p == null && f != null && f.getSignatureSource() != SourceType.DEFAULT) {
                    p = new Proto();
                    p.ret = f.getReturnType();
                    boolean floats = isFloat(p.ret);
                    for (Parameter q : f.getParameters()) {
                        p.names.add(q.getName());
                        p.types.add(q.getDataType());
                        floats |= isFloat(q.getDataType());
                    }
                    p.varargs = f.hasVarArgs();
                    from = floats ? "restored" : "ghidra";
                }
                if (p == null) { p = header.get(name); from = "header"; }
                if (p == null) {
                    println("ZuneFixProtos: no prototype for " + lib + "::" + name);
                    unknown++;
                    continue;
                }
                if (from.equals("ghidra")) continue;   // integer-only: already r0-r3, stack
                try {
                    if (f == null) f = loc.createFunction();
                    applySoftfp(f, p);
                    if (from.equals("module")) fromModule++;
                    else if (from.equals("header")) fromHeader++;
                    else restored++;
                } catch (Exception e) {
                    println("ZuneFixProtos: can't apply " + name + ": " + e.getMessage());
                    failed++;
                }
            }
        }
        return " imports: module=" + fromModule + " header=" + fromHeader + " softfp=" + restored
            + " unknown=" + unknown + " failed=" + failed;
    }

    // ---- 1. inputs beyond the parameters ------------------------------------------------

    /** {highest of r0-r3, last byte of the caller's stack} the function reads without a
     *  parameter for it (Ghidra's in_r1, in_stack_00000004); -1 when none. */
    private int[] inputsBeyondParams(HighFunction hf) {
        int maxReg = -1, maxStack = -1;
        for (Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols(); it.hasNext(); ) {
            HighSymbol s = it.next();
            if (s.isParameter() || !s.getName().startsWith("in_")) continue;
            VariableStorage st = s.getStorage();
            if (st.isStackStorage() && st.getStackOffset() >= 0) {
                maxStack = Math.max(maxStack, st.getStackOffset() + st.size() - 1);
            } else if (st.isRegisterStorage() && st.getRegister().getName().matches("r[0-3]")) {
                maxReg = Math.max(maxReg, st.getRegister().getName().charAt(1) - '0');
            }
        }
        return new int[] { maxReg, maxStack };
    }

    private int order(Parameter p) {
        Varnode v = p.getVariableStorage().getLastVarnode();   // the least significant part
        if (v == null) return 1000;
        if (v.getAddress().isStackAddress()) return 100 + (int) v.getOffset();
        Register r = currentProgram.getRegister(v.getAddress());
        return r != null && r.getName().matches("r[0-3]") ? r.getName().charAt(1) - '0' : 1000;
    }

    /** Keep the decompiler's parameters and add undefined4 ones for every register up to
     *  maxReg and every stack slot up to maxStack (stack arguments imply r0-r3), so the
     *  callers pass them. */
    private boolean extendParams(Function g, int maxReg, int maxStack) throws Exception {
        HighFunction hf = decompile(g);
        if (hf == null) return false;
        HighFunctionDBUtil.commitParamsToDatabase(hf, true,
            HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, SourceType.ANALYSIS);
        if (maxStack >= 0) maxReg = 3;
        Program prog = currentProgram;
        List<Parameter> params = new ArrayList<>();
        boolean[] reg = new boolean[4];
        int stackEnd = 0;
        java.util.Set<String> names = new java.util.HashSet<>();
        for (Parameter p : g.getParameters()) {
            params.add(p);
            names.add(p.getName());
            for (Varnode v : p.getVariableStorage().getVarnodes()) {
                if (v.getAddress().isStackAddress()) {
                    stackEnd = Math.max(stackEnd, (int) v.getOffset() + v.getSize());
                } else {
                    Register r = prog.getRegister(v.getAddress());
                    if (r != null && r.getName().matches("r[0-3]")) reg[r.getName().charAt(1) - '0'] = true;
                }
            }
        }
        java.util.Set<Parameter> added = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        for (int r = 0; r <= maxReg; r++) {
            if (!reg[r]) added.add(new ParameterImpl("p" + r, Undefined4DataType.dataType,
                new VariableStorage(prog, prog.getRegister("r" + r)), prog));
        }
        for (int off = (stackEnd + 3) & ~3; off <= maxStack; off += 4) {
            added.add(new ParameterImpl("s" + off, Undefined4DataType.dataType,
                new VariableStorage(prog, off, 4), prog));
        }
        if (added.isEmpty()) return false;
        params.addAll(added);
        params.sort((a, b) -> Integer.compare(order(a), order(b)));
        List<Parameter> named = new ArrayList<>();
        for (int i = 0; i < params.size(); i++) {
            Parameter p = params.get(i);
            if (!added.contains(p)) { named.add(p); continue; }
            String n = "param_" + (i + 1);
            while (names.contains(n)) n += "_";
            names.add(n);
            named.add(new ParameterImpl(n, p.getDataType(), p.getVariableStorage(), prog));
        }
        g.updateFunction(g.getCallingConventionName(), g.getReturn(), named,
            FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS);
        println("ZuneFixProtos: params " + g.getName() + " @" + g.getEntryPoint() + " now " + named.size());
        return true;
    }

    // ---- 4. lock ------------------------------------------------------------------------

    /** The integer type of a float's size (its raw bits), or null for a non-float type.
     *  Not undefinedN: the decompiler refines those, and would make them float again. */
    private static DataType bitsOf(DataType dt) {
        DataType b = dt;
        while (b instanceof TypeDef) b = ((TypeDef) b).getBaseDataType();
        if (!isFloatType(b)) return null;
        return b.getLength() == 8 ? UnsignedLongLongDataType.dataType : UnsignedIntegerDataType.dataType;
    }

    private static boolean isFloatType(DataType dt) {
        return dt instanceof FloatDataType || dt instanceof DoubleDataType
            || dt instanceof ghidra.program.model.data.AbstractFloatDataType;
    }

    /** Commit the decompiler's prototype for f, with floats as raw integers of their
     *  size. Returns the number of float types replaced, or -1 if f didn't decompile. */
    private int lock(Function f) throws Exception {
        HighFunction hf = decompile(f);
        if (hf == null) return -1;
        HighFunctionDBUtil.commitParamsToDatabase(hf, true,
            HighFunctionDBUtil.ReturnCommitOption.COMMIT, SourceType.ANALYSIS);
        Program prog = currentProgram;
        int n = 0;
        List<Parameter> ps = new ArrayList<>();
        for (Parameter p : f.getParameters()) {
            DataType b = bitsOf(p.getDataType());
            if (b != null) n++;
            ps.add(new ParameterImpl(p.getName(), b != null ? b : p.getDataType(), p.getVariableStorage(), prog));
        }
        Parameter ret = f.getReturn();
        DataType rb = bitsOf(ret.getDataType());
        if (rb != null) n++;
        if (n > 0) {
            f.updateFunction(f.getCallingConventionName(),
                new ReturnParameterImpl(rb != null ? rb : ret.getDataType(), ret.getVariableStorage(), prog),
                ps, FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS);
        }
        return n;
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        timeout = args.length > 0 ? Integer.parseInt(args[0]) : 60;
        int rets = fixReturns();
        Set<Function> touched = new HashSet<>();
        int tails = fixTailBranches(touched), frames = fixFrameLiterals();
        for (Function f : touched) {
            ghidra.app.cmd.function.CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor);
            println("ZuneFixProtos: body of " + f.getName() + " @" + f.getEntryPoint()
                + " redone (a conditional tail call)");
        }
        String imports = fixImports();
        ifc = new DecompInterface();
        ifc.setOptions(new DecompileOptions());
        ifc.openProgram(currentProgram);
        ifcNoPred = new DecompInterface();
        DecompileOptions noPred = new DecompileOptions();
        noPred.setPredicate(false);
        ifcNoPred.setOptions(noPred);
        ifcNoPred.openProgram(currentProgram);

        List<Function> voidFns = new ArrayList<>(), allFns = new ArrayList<>();
        Map<Function, Map<Address, Integer>> bareCalls = new LinkedHashMap<>();
        Map<Function, Map<Address, FunctionDefinitionDataType>> fmtCalls = new LinkedHashMap<>();
        Map<Function, int[]> inputs = new LinkedHashMap<>();
        Map<Function, Integer> resultUsed = new HashMap<>();
        Map<Function, Integer> passK = new HashMap<>();
        Map<String, Map<String, Integer>> leftoverUsed = new TreeMap<>();
        Register r0 = currentProgram.getRegister("r0");
        Map<Address, Map<String, DataType>> seen = new TreeMap<>();
        Map<Address, Map<String, Integer>> counts = new TreeMap<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (monitor.isCancelled()) break;
            if (f.isThunk() || f.isExternal()) continue;
            allFns.add(f);
            HighFunction hf = decompile(f);
            if (hf == null) continue;
            Map<Address, Integer> bare = new LinkedHashMap<>();
            bareIndirectCalls(hf, bare);
            if (ZuneExportC.predicatedReorder(currentProgram, f)) {
                DecompileResults np = ifcNoPred.decompileFunction(f, timeout, monitor);
                if (np != null && np.getHighFunction() != null) bareIndirectCalls(np.getHighFunction(), bare);
            }
            Map<Address, FunctionDefinitionDataType> fmts = new LinkedHashMap<>();
            formatCalls(hf, fmts);
            if (!fmts.isEmpty()) fmtCalls.put(f, fmts);
            int[] in = inputsBeyondParams(hf);
            if (in[0] >= 0 || in[1] >= 0) inputs.put(f, in);
            Address[] callAt = new Address[1];
            int pk = passedThrough(f, callAt);
            if (pk > 0) {
                for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext(); ) {
                    PcodeOpAST op = it.next();
                    if (op.getOpcode() == PcodeOp.CALLIND && op.getSeqnum().getTarget().equals(callAt[0])) {
                        bare.put(callAt[0], op.getOutput() == null ? 0 : op.getOutput().getSize());
                        passK.put(f, pk);
                        inputs.merge(f, new int[] { pk, -1 },
                            (a, b) -> new int[] { Math.max(a[0], b[0]), a[1] });
                        println("ZuneFixProtos: " + f.getName() + " @" + f.getEntryPoint()
                            + " passes r1-r" + pk + " through to its indirect call");
                    }
                }
            }
            if (!bare.isEmpty()) bareCalls.put(f, bare);
            if (hf.getFunctionPrototype().getReturnType() instanceof VoidDataType) voidFns.add(f);
            for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext(); ) {
                PcodeOpAST op = it.next();
                if (op.getOpcode() != PcodeOp.CALL || op.getOutput() == null) continue;
                Function g = getFunctionAt(op.getInput(0).getAddress());
                if (g != null && g.isThunk()) g = g.getThunkedFunction(true);
                if (g != null && !g.isExternal()) resultUsed.merge(g, 1, Integer::sum);
            }
            // a call to a function typed void whose leftover r0 is read (extraout_r0): the
            // decompiler models it as an INDIRECT on r0 at the call, not as its output
            for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext(); ) {
                PcodeOpAST op = it.next();
                Varnode o = op.getOutput();
                if (op.getOpcode() != PcodeOp.INDIRECT || o == null || !o.isRegister()
                    || o.getSize() != 4 || !o.getAddress().equals(r0.getAddress())
                    || !o.getDescendants().hasNext()) continue;
                Instruction ins = getInstructionAt(op.getSeqnum().getTarget());
                if (ins == null || !ins.getFlowType().isCall()) continue;
                Function g = target(ins);
                if (g != null && g.isThunk()) g = g.getThunkedFunction(true);
                if (g == null || !(g.getReturnType() instanceof VoidDataType)) continue;
                if (!g.isExternal()) { resultUsed.merge(g, 1, Integer::sum); continue; }
                ExternalLocation loc = g.getExternalLocation();
                if (loc != null) leftoverUsed.computeIfAbsent(loc.getLibraryName(), k -> new TreeMap<>())
                    .merge(loc.getLabel(), 1, Integer::sum);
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

        // Rule 2 across modules: imports whose leftover r0 this module reads go to a file in
        // the exporting module's decomp folder (decomp/LIB/results_used.THIS.txt), and this
        // module's exports listed in such files count as used. The exporter runs first, so
        // it picks a new entry up on the next -Fix run.
        File root = getSourceFile().getFile(false).getParentFile().getParentFile().getParentFile();
        String self = currentProgram.getDomainFile().getName();
        for (String lib : currentProgram.getExternalManager().getExternalLibraryNames()) {
            File dir = new File(root, "decomp/" + lib.toLowerCase());
            if (!dir.isDirectory() || lib.equalsIgnoreCase(self)) continue;
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, Integer> e : leftoverUsed.getOrDefault(lib, Map.of()).entrySet())
                sb.append(e.getKey()).append(' ').append(e.getValue()).append('\n');
            Files.write(new File(dir, "results_used." + self + ".txt").toPath(), sb.toString().getBytes("UTF-8"));
        }
        File[] used = new File(root, "decomp/" + self).listFiles((d, n) -> n.startsWith("results_used.") && n.endsWith(".txt"));
        for (File u : used == null ? new File[0] : used) {
            for (String line : Files.readAllLines(u.toPath())) {
                String[] w = line.trim().split(" ");
                if (w.length != 2) continue;
                for (Symbol s : currentProgram.getSymbolTable().getGlobalSymbols(w[0])) {
                    Function g = getFunctionAt(s.getAddress());
                    if (g != null && g.isThunk()) g = g.getThunkedFunction(true);
                    if (g == null || g.isExternal() || !voidFns.contains(g)) continue;
                    resultUsed.merge(g, Integer.parseInt(w[1]), Integer::sum);
                    println("ZuneFixProtos: " + g.getName() + " @" + g.getEntryPoint() + " typed void, but "
                        + u.getName().substring(13, u.getName().length() - 4) + " reads its result");
                }
            }
        }
        // Rule 2 for the WinCE stream interface: a driver or service DLL's XXX_Init, XXX_Open,
        // XXX_Close, XXX_IOControl (and the rest) are called by the device manager or
        // services.exe, which aren't in the project, and each returns a value they read
        // (zconfig_serv's ZCO_IOControl returns its error == 0 after SetLastError).
        Pattern stream = Pattern.compile("[A-Z]{3}_(Init|Deinit|Open|Close|PreClose|PreDeinit|IOControl|Read|Write|Seek)");
        for (Function g : currentProgram.getFunctionManager().getFunctions(true)) {
            if (!voidFns.contains(g) || !currentProgram.getSymbolTable().isExternalEntryPoint(g.getEntryPoint())) continue;
            for (Symbol s : currentProgram.getSymbolTable().getSymbols(g.getEntryPoint())) {
                if (!stream.matcher(s.getName()).matches()) continue;
                resultUsed.merge(g, 1, Integer::sum);
                println("ZuneFixProtos: " + g.getName() + " @" + g.getEntryPoint()
                    + " typed void, but the device manager reads its result (stream interface " + s.getName() + ")");
                break;
            }
        }

        int indirect = 0;
        for (Map.Entry<Function, Map<Address, Integer>> e : bareCalls.entrySet()) {
            for (Map.Entry<Address, Integer> c : e.getValue().entrySet()) {
                try {
                    // as many registers as the function itself was passed (1-4): those hold
                    // known values if they pass straight through; others would be garbage
                    // (or, rule P, the registers it passes through)
                    int n = Math.max(1, Math.min(4, Math.max(Math.max(e.getKey().getParameterCount(),
                        passK.getOrDefault(e.getKey(), 0) + 1), setBefore(c.getKey()) + 1)));
                    int words = stackArgsBefore(c.getKey());
                    if (words > 0) n = 4 + words;   // stack arguments: all four registers too
                    override(e.getKey(), c.getKey(), regsSig(n, c.getValue()));
                    indirect++;
                } catch (Exception ex) {
                    println("ZuneFixProtos: can't override the call at " + c.getKey() + ": " + ex.getMessage());
                }
            }
        }

        int formats = 0;
        for (Map.Entry<Function, Map<Address, FunctionDefinitionDataType>> e : fmtCalls.entrySet()) {
            for (Map.Entry<Address, FunctionDefinitionDataType> c : e.getValue().entrySet()) {
                try {
                    override(e.getKey(), c.getKey(), c.getValue());
                    formats++;
                } catch (Exception ex) {
                    println("ZuneFixProtos: can't override the call at " + c.getKey() + ": " + ex.getMessage());
                }
            }
        }

        int extended = 0;
        for (Map.Entry<Function, int[]> e : inputs.entrySet()) {
            try {
                if (extendParams(e.getKey(), e.getValue()[0], e.getValue()[1])) extended++;
            } catch (Exception ex) {
                println("ZuneFixProtos: can't extend " + e.getKey().getName() + ": " + ex.getMessage());
            }
        }

        int returns = 0, passed = 0, unpassed = 0;
        Set<Function> unpassedFns = new HashSet<>();
        // T first, repeated while it changes something (a chain of tail calls). A function
        // whose returns also pass on a void call's leftovers stays (or goes back to) void:
        // DoExit returns TerminateProcess's result on one path and InitTerm's leftover r0
        // on the other.
        for (int round = 0, more = 1; more > 0 && round < 10; round++) {
            more = 0;
            for (Function g : allFns) {
                Passed pr = passedResult(g);
                // every return passes on the r0 of a call this rule made void (CExit, once
                // DoExit is). Not any void callee: Ghidra's void is often a guess (_msize).
                boolean onlyVoid = pr.value == null && pr.leftover && !pr.unknown
                    && !pr.voids.isEmpty() && unpassedFns.containsAll(pr.voids);
                if (pr.value == null && !onlyVoid) continue;
                // only known void callees: an indirect call may return a value (XuiAlloc
                // returns its allocator hook's result or malloc's), so then the result is
                // passed on as below
                if (pr.leftover && !pr.unknown) {
                    // any type: the lock step may have typed it from the callee (DoExit: BOOL)
                    if (!(g.getReturnType() instanceof VoidDataType) && !voidFns.contains(g)) {
                        g.setReturnType(VoidDataType.dataType, SourceType.ANALYSIS);
                        println("ZuneFixProtos: void again " + g.getName() + " @" + g.getEntryPoint()
                            + " (a return passes on a void call's leftover r0)");
                        unpassed++;
                        unpassedFns.add(g);
                        more++;
                    }
                    continue;
                }
                if (!(g.getReturnType() instanceof VoidDataType) || resultUsed.containsKey(g)) continue;
                HighFunction hf = decompile(g);
                if (hf == null) continue;
                HighFunctionDBUtil.commitParamsToDatabase(hf, true,
                    HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, SourceType.ANALYSIS);
                g.setReturnType(Undefined4DataType.dataType, SourceType.ANALYSIS);
                println("ZuneFixProtos: return " + g.getName() + " @" + g.getEntryPoint()
                    + " (passes on " + pr.value.getName() + "'s result)");
                passed++;
                more++;
            }
        }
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

        int locked = 0, floats = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (monitor.isCancelled()) break;
            if (f.isThunk() || f.isExternal()) continue;
            try {
                int n = lock(f);
                if (n >= 0) locked++;
                if (n > 0) floats++;
            } catch (Exception ex) {
                println("ZuneFixProtos: can't lock " + f.getName() + ": " + ex.getMessage());
            }
        }
        ifc.dispose();
        ifcNoPred.dispose();
        println("ZuneFixProtos: " + currentProgram.getName() + " params=" + extended + " returns=" + returns
            + " passed=" + passed + " unpassed=" + unpassed
            + " globals=" + globals + " skipped=" + skipped + " locked=" + locked + " (floats " + floats + ")"
            + " pops=" + rets + " tails=" + tails + " frames=" + frames + " indirect=" + indirect + " formats=" + formats + imports);
    }
}
