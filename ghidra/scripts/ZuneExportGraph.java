// Export the call graph and references of one module to decomp/<module>/graph.json,
// for tools/zq.py (calls, xref, link, twins, vtables, ...).
// Per function: current name path, symbol source, size, direct callees (internal
// addresses or "ext:LIB::Name"), computed-call sites, strings and globals referenced
// (following literal-pool pointers one level), a body fingerprint that ignores
// addresses so identical code in different modules matches, and "drefs": data words
// outside literal pools that hold the function's address (vtables, callback structs).
// Also: function-pointer tables (3+ consecutive function entries) with their referrers,
// and the module's exports.
// Arg 1: output root (the repo's decomp/ folder).
// @category Zune

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

public class ZuneExportGraph extends GhidraScript {
    private Memory mem;

    static String js(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20 || c > 0x7e) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.append('"').toString();
    }

    static String hex(Address a) {
        return "0x" + a.toString();
    }

    static String path(Symbol s) {
        StringBuilder b = new StringBuilder(s.getName());
        for (Namespace ns = s.getParentNamespace(); ns != null && !ns.isGlobal(); ns = ns.getParentNamespace()) {
            b.insert(0, ns.getName() + "::");
        }
        return b.toString();
    }

    // External name behind an address (external location, thunk, or IAT slot), or null.
    private String externalAt(Address a) {
        if (a.isExternalAddress()) {
            Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(a);
            return s == null ? null : "ext:" + path(s);
        }
        Function f = getFunctionAt(a);
        if (f != null && f.isThunk()) {
            Function t = f.getThunkedFunction(true);
            if (t != null && t.isExternal()) return "ext:" + path(t.getSymbol());
        }
        for (Reference r : getReferencesFrom(a)) {
            if (r.getToAddress().isExternalAddress()) return externalAt(r.getToAddress());
        }
        return null;
    }

    private String stringAt(Address a) {
        Data d = getDataAt(a);
        if (d == null) return null;
        if (d.hasStringValue() && d.getValue() != null) return d.getValue().toString();
        return null;
    }

    private String fingerprint(Function f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        StringBuilder sb = new StringBuilder();
        InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
        int n = 0;
        while (ii.hasNext()) {
            Instruction ins = ii.next();
            sb.setLength(0);
            sb.append(ins.getMnemonicString());
            for (int i = 0; i < ins.getNumOperands(); i++) {
                sb.append('|');
                for (Object o : ins.getOpObjects(i)) {
                    if (o instanceof Register r) sb.append(r.getName());
                    else if (o instanceof Scalar s) sb.append(Math.abs(s.getSignedValue()) < 0x1000 ? Long.toString(s.getSignedValue()) : "#");
                    else if (o instanceof Address) sb.append('@');
                    else sb.append('?');
                    sb.append(',');
                }
            }
            md.update(sb.toString().getBytes(StandardCharsets.UTF_8));
            n++;
        }
        if (n < 4) return "";   // too small to mean anything
        StringBuilder h = new StringBuilder();
        for (byte b : md.digest()) h.append(String.format("%02x", b));
        return h.substring(0, 16) + ":" + n;
    }

    @Override
    protected void run() throws Exception {
        mem = currentProgram.getMemory();
        String module = currentProgram.getName();
        File dir = new File(getScriptArgs()[0], module);
        dir.mkdirs();
        File out = new File(dir, "graph.json");

        Set<Address> entries = new LinkedHashSet<>();
        FunctionIterator all = currentProgram.getFunctionManager().getFunctions(true);
        while (all.hasNext()) entries.add(all.next().getEntryPoint());

        // Data words holding a function's address (vtables, callback structs, class records),
        // excluding literal-pool words, which instructions load (those show up in "data" as fn:).
        Map<Address, List<String>> drefs = new HashMap<>();
        for (MemoryBlock b : mem.getBlocks()) {
            // .pdata lists every function's start; it says nothing about who uses one
            if (!b.isInitialized() || b.getName().startsWith(".pdata")) continue;
            long size = b.getSize() & ~3L;
            for (long off = 0; off + 4 <= size; off += 4) {
                Address cur = b.getStart().add(off);
                long v = mem.getInt(cur) & 0xffffffffL;
                Address target;
                try { target = toAddr(v); } catch (Exception e) { continue; }
                if (target == null || !entries.contains(target)) continue;
                if (getFunctionContaining(cur) != null) continue;
                boolean pool = false;
                for (Reference r : getReferencesTo(cur)) {
                    if (getInstructionAt(r.getFromAddress()) != null) { pool = true; break; }
                }
                if (!pool) drefs.computeIfAbsent(target, k -> new ArrayList<>()).add(hex(cur));
            }
        }

        int nf = 0;
        try (PrintWriter w = new PrintWriter(out, StandardCharsets.UTF_8)) {
            w.println("{\"module\":" + js(module) + ",\"imageBase\":" + js(hex(currentProgram.getImageBase())) + ",");
            w.println("\"functions\":{");
            boolean first = true;
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                Set<String> calls = new LinkedHashSet<>();
                List<String> icalls = new ArrayList<>();
                Set<String> strs = new LinkedHashSet<>();
                Set<String> data = new LinkedHashSet<>();
                if (f.isThunk()) {
                    Function t = f.getThunkedFunction(true);
                    if (t != null) calls.add(t.isExternal() ? "ext:" + path(t.getSymbol()) : hex(t.getEntryPoint()));
                }
                InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
                while (ii.hasNext()) {
                    Instruction ins = ii.next();
                    boolean isCall = ins.getFlowType().isCall();
                    boolean resolved = false;
                    for (Reference r : ins.getReferencesFrom()) {
                        Address to = r.getToAddress();
                        if (r.getReferenceType().isCall() || (isCall && r.getReferenceType().isData())) {
                            String ext = externalAt(to);
                            if (ext != null) { calls.add(ext); resolved = true; continue; }
                            if (r.getReferenceType().isCall()) {
                                Function g = getFunctionAt(to);
                                if (g != null) { calls.add(hex(g.getEntryPoint())); resolved = true; continue; }
                            }
                        }
                        if (r.getReferenceType().isFlow() || !mem.contains(to)) continue;
                        String s = stringAt(to);
                        if (s != null) { strs.add(s.length() > 200 ? s.substring(0, 200) : s); continue; }
                        Data d = getDataAt(to);
                        // ARM literal pool: a word holding the real target; follow it one level,
                        // whether or not Ghidra typed it as a pointer.
                        Address p = null;
                        if (d != null && d.isPointer() && d.getValue() instanceof Address pa) p = pa;
                        else if ((d == null || !d.isDefined() || !d.hasStringValue()) && (to.getOffset() & 3) == 0) {
                            try { p = toAddr(mem.getInt(to) & 0xffffffffL); } catch (Exception e) { p = null; }
                            if (p != null && (!mem.contains(p) || p.getOffset() < 0x10000)) p = null;
                        }
                        if (p != null && mem.contains(p)) {
                            String ps = stringAt(p);
                            if (ps != null) { strs.add(ps.length() > 200 ? ps.substring(0, 200) : ps); continue; }
                            String ext = externalAt(p);
                            if (ext != null) {
                                if (isCall) { calls.add(ext); resolved = true; }
                                continue;
                            }
                            if (entries.contains(p)) { data.add("fn:" + hex(p)); continue; }
                            data.add(hex(p));
                            continue;
                        }
                        if (entries.contains(to)) { data.add("fn:" + hex(to)); continue; }
                        data.add(hex(to));
                    }
                    if (isCall && !resolved && ins.getFlowType().isComputed()) icalls.add(hex(ins.getAddress()));
                }
                if (!first) w.println(",");
                first = false;
                w.print(js(hex(f.getEntryPoint())) + ":{\"n\":" + js(path(f.getSymbol()))
                    + ",\"src\":" + js(f.getSymbol().getSource().toString())
                    + ",\"size\":" + f.getBody().getNumAddresses()
                    + ",\"thunk\":" + f.isThunk()
                    + ",\"ext\":" + f.isExternal()
                    + ",\"hash\":" + js(f.isExternal() ? "" : fingerprint(f))
                    + ",\"calls\":[" + String.join(",", calls.stream().map(ZuneExportGraph::js).toList()) + "]"
                    + ",\"icalls\":[" + String.join(",", icalls.stream().map(ZuneExportGraph::js).toList()) + "]"
                    + ",\"strs\":[" + String.join(",", strs.stream().map(ZuneExportGraph::js).toList()) + "]"
                    + ",\"data\":[" + String.join(",", data.stream().map(ZuneExportGraph::js).toList()) + "]"
                    + ",\"drefs\":[" + String.join(",", drefs.getOrDefault(f.getEntryPoint(), List.of()).stream()
                        .map(ZuneExportGraph::js).toList()) + "]}");
                nf++;
            }
            w.println("},");

            // Function-pointer tables: 3+ consecutive aligned words that are function entries.
            w.println("\"tables\":[");
            boolean firstT = true;
            int nt = 0;
            for (MemoryBlock b : mem.getBlocks()) {
                if (!b.isInitialized()) continue;
                Address a = b.getStart();
                long size = b.getSize() & ~3L;
                List<Address> run = new ArrayList<>();
                Address runStart = null;
                for (long off = 0; off + 4 <= size; off += 4) {
                    Address cur = a.add(off);
                    long v = mem.getInt(cur) & 0xffffffffL;
                    Address target = null;
                    try { target = toAddr(v); } catch (Exception e) { }
                    if (target != null && entries.contains(target)) {
                        if (run.isEmpty()) runStart = cur;
                        run.add(target);
                    } else {
                        if (run.size() >= 3) {
                            nt++;
                            if (!firstT) w.println(",");
                            firstT = false;
                            Set<String> refs = new LinkedHashSet<>();
                            for (Reference r : getReferencesTo(runStart)) {
                                Function g = getFunctionContaining(r.getFromAddress());
                                if (g != null) refs.add(hex(g.getEntryPoint()));
                                else {
                                    // Referenced from a literal pool: credit the functions that load that pool word.
                                    for (Reference r2 : getReferencesTo(r.getFromAddress())) {
                                        Function g2 = getFunctionContaining(r2.getFromAddress());
                                        if (g2 != null) refs.add(hex(g2.getEntryPoint()));
                                    }
                                }
                            }
                            w.print("{\"a\":" + js(hex(runStart)) + ",\"entries\":["
                                + String.join(",", run.stream().map(x -> js(hex(x))).toList()) + "],\"refs\":["
                                + String.join(",", refs.stream().map(ZuneExportGraph::js).toList()) + "]}");
                        }
                        run.clear();
                    }
                }
            }
            w.println("],");

            w.println("\"exports\":{");
            boolean firstE = true;
            AddressIterator ei = currentProgram.getSymbolTable().getExternalEntryPointIterator();
            while (ei.hasNext()) {
                Address ea = ei.next();
                Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(ea);
                if (s == null) continue;
                if (!firstE) w.println(",");
                firstE = false;
                w.print(js(s.getName()) + ":" + js(hex(ea)));
            }
            w.println("}}");
            println("ZuneExportGraph: " + module + " functions=" + nf + " tables=" + nt);
        }
    }
}
