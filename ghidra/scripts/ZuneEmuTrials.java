// ZuneEmuTrials: run functions of the module in Ghidra's emulator (the original ARM code)
// and record what each does: its return value, the imports it calls with their
// arguments, and the bytes it changes. tools/ztest.py runs the same trials against the
// recompiled C on the Android emulator and compares the two (docs/testing.md).
//
// Headless and read-only (tools/ztest.ps1 runs it):
//   analyzeHeadless <project> zune -process M -readOnly -noanalysis
//     -postScript ZuneEmuTrials.java <decomp dir> [seeds] [address ...]
// Writes <decomp>/<module>/test/: image.txt + image.bin (the memory the C sees, with
// import slots holding trap addresses), imports.txt, trials.txt and orig.txt.
//
// Both sides see the same world, defined twice (here and tools/zt_harness.c):
// - memory exists in four places: the module image at its own addresses, the stack
//   region (reads as zero, not compared), a 384 MB window with the heap at its top, and
//   WinCE's KData page. Any other address faults, as the first 64 KB did on the Zune;
// - outside the image, memory is "hash memory": bytes computed from the address and the
//   trial's seed, made up when first touched. Its words are zero, small numbers,
//   pointers into the window, or noise with the top bit set (an address that faults);
// - imports trap to stand-ins: memory and string functions, division helpers,
//   Interlocked* and allocators really work; every other import is logged and returns 0.
//@category Zune
import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.emulator.MemoryAccessFilter;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.emulate.EmulateExecutionState;
import ghidra.pcode.error.LowlevelError;
import ghidra.pcode.memstate.MemoryFaultHandler;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.IllegalCharCppTransformer;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitorAdapter;

public class ZuneEmuTrials extends GhidraScript {
    // the shared memory map (tools/zt_harness.c)
    static final long NULL_END = 0x10000L;
    static final long STACK_LO = 0x1e000000L, STACK_HI = 0x1f000000L, GUARD = 0x100000L;
    static final long WIN_LO = 0x20000000L;
    static final long HEAP_LO = 0x30000000L, HEAP_HI = 0x38000000L;
    static final long KDATA = 0xffffc000L, PAGE = 0x1000L;
    static final long TRAP = 0xf0000000L, RET = 0xf8000000L;
    static final long HUGE = 0x1000000L;   // a length beyond this ends the trial ("huge")
    static final long TIME_MS = 2000;

    static int mix(int x) {
        x ^= x >>> 16; x *= 0x7feb352d; x ^= x >>> 15; x *= 0x846ca68b; x ^= x >>> 16;
        return x;
    }

    // a word of hash memory: zero, a small number, a pointer into the window, or noise
    static int word(long a, int seed) {
        int x = mix((int) a ^ seed);
        switch (x & 3) {
            case 0: return 0;
            case 1: return (x >>> 8) & 0xff;
            case 2: return (int) (WIN_LO + ((x >>> 2) & 0x0ffffffcL));
            default: return mix(x + 0x9e3779b9) | 0x80000000;
        }
    }

    long spanLo, spanHi;   // the image's blocks, rounded out to whole pages

    // the first address in [a, a+n) without memory, or -1
    long hole(long a, long n) {
        long[][] mem = {{spanLo, spanHi}, {STACK_LO, STACK_HI}, {WIN_LO, HEAP_HI}, {KDATA, KDATA + PAGE}};
        long x = a, e = a + n;
        while (x < e) {
            boolean in = false;
            for (long[] r : mem) {
                if (x >= r[0] && x < r[1]) { x = r[1]; in = true; break; }
            }
            if (!in) return x;
        }
        return -1;
    }

    // ---- the module image, as the C sees it -------------------------------------------

    final TreeMap<Long, byte[]> image = new TreeMap<>();
    final Map<Long, String> traps = new TreeMap<>();     // trap address -> C name
    final Map<Long, Long> slots = new TreeMap<>();       // import slot -> trap address
    final Map<String, Function> importFn = new HashMap<>();
    AddressSpace ram;
    Map<Long, String> regAt = new HashMap<>();

    Byte imageByte(long a) {
        var e = image.floorEntry(a);
        if (e == null || a >= e.getKey() + e.getValue().length) return null;
        return e.getValue()[(int) (a - e.getKey())];
    }

    byte initial(long a, int seed) {
        Byte b = imageByte(a);
        if (b != null) return b;
        if (a < NULL_END || (a >= STACK_LO - GUARD && a < STACK_HI)) return 0;
        return (byte) (word(a & ~3L, seed) >>> (8 * (a & 3)));
    }

    void loadImage() throws Exception {
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (!b.isLoaded() || !b.getStart().getAddressSpace().equals(ram)) continue;
            byte[] d = new byte[(int) b.getSize()];
            if (b.isInitialized()) b.getBytes(b.getStart(), d);
            image.put(b.getStart().getOffset(), d);
        }
        spanLo = image.firstKey() & ~(PAGE - 1);
        var last = image.lastEntry();
        spanHi = (last.getKey() + last.getValue().length + PAGE - 1) & ~(PAGE - 1);
        IllegalCharCppTransformer tr = new IllegalCharCppTransformer();
        long next = TRAP;
        Map<String, Long> trapOf = new HashMap<>();
        for (ReferenceIterator it = currentProgram.getReferenceManager().getExternalReferences(); it.hasNext(); ) {
            Reference r = it.next();
            if (!(r instanceof ExternalReference er)) continue;
            long slot = r.getFromAddress().getOffset();
            if (getInstructionAt(r.getFromAddress()) != null || imageByte(slot) == null) continue;
            ExternalLocation loc = er.getExternalLocation();
            String name = tr.simplify(loc.getLabel());
            Long t = trapOf.get(name);
            if (t == null) {
                t = next;
                next += 0x10;
                trapOf.put(name, t);
                traps.put(t, name);
                if (loc.getFunction() != null) importFn.put(name, loc.getFunction());
            }
            slots.put(slot, t);
            for (int i = 0; i < 4; i++) putImage(slot + i, (byte) (t >>> (8 * i)));
        }
    }

    void putImage(long a, byte v) {
        var e = image.floorEntry(a);
        e.getValue()[(int) (a - e.getKey())] = v;
    }

    void writeImage(File dir) throws Exception {
        try (var bin = new FileOutputStream(new File(dir, "image.bin"));
             var txt = new PrintWriter(new File(dir, "image.txt"), StandardCharsets.UTF_8)) {
            long off = 0;
            for (var e : image.entrySet()) {
                bin.write(e.getValue());
                txt.printf("%08x %x %x%n", e.getKey(), e.getValue().length, off);
                off += e.getValue().length;
            }
        }
        try (var p = new PrintWriter(new File(dir, "imports.txt"), StandardCharsets.UTF_8)) {
            for (var e : traps.entrySet()) p.printf("%08x %s%n", e.getKey(), e.getValue());
        }
    }

    // ---- one trial -----------------------------------------------------------------------

    static class Stop extends RuntimeException {
        Stop(String why) { super(why); }
    }

    class Trial {
        final int seed;
        EmulatorHelper emu;
        String end;
        boolean running;
        long heap = HEAP_LO;
        final Map<Long, Long> sizes = new HashMap<>();
        final List<String> log = new ArrayList<>();
        final AddressSet written = new AddressSet();
        final java.util.TreeSet<Long> touched = new java.util.TreeSet<>();

        Trial(int seed) { this.seed = seed; }

        String where;   // the instruction (and lr) where the trial stopped on a fault

        RuntimeException stop(String why) {
            if (end == null) {
                end = why;
                try {
                    where = String.format("%08x %08x", emu.getExecutionAddress().getOffset(), reg("lr"));
                } catch (RuntimeException e) {
                    where = null;
                }
            }
            return new Stop(why);
        }

        void check(long a, long n) {   // every access, by code or by a stand-in
            if (n <= 0) return;
            long h = hole(a, n);
            if (h < 0) return;
            if (h >= STACK_LO - GUARD && h < STACK_LO) throw stop("stackov");
            throw stop(String.format("fault:%x", h));
        }

        long reg(String r) { return emu.readRegister(r).longValue() & 0xffffffffL; }
        void setReg(String r, long v) { emu.writeRegister(r, v & 0xffffffffL); }
        byte[] read(long a, int n) { return n == 0 ? new byte[0] : emu.readMemory(ram.getAddress(a), n); }
        long readU(long a, int n) {
            byte[] b = read(a, n);
            long v = 0;
            for (int i = n - 1; i >= 0; i--) v = (v << 8) | (b[i] & 0xff);
            return v;
        }
        void write(long a, byte[] b) {
            if (b.length == 0) return;
            emu.writeMemory(ram.getAddress(a), b);
            written.add(ram.getAddress(a), ram.getAddress(a + b.length - 1));
        }
        void writeU(long a, int n, long v) {
            byte[] b = new byte[n];
            for (int i = 0; i < n; i++) b[i] = (byte) (v >>> (8 * i));
            write(a, b);
        }

        // the register a parameter or return sits in: r0-r12, sp and lr by offset, any
        // other (a VFP register, say) by Ghidra's name for that storage
        String regName(Varnode vn) {
            String r = regAt.get(vn.getOffset());
            if (r != null) return r;
            Register g = currentProgram.getRegister(vn.getAddress(), vn.getSize());
            if (g == null) g = currentProgram.getRegister(vn.getAddress());
            if (g == null) throw new IllegalArgumentException("no register at " + vn);
            return g.getName();
        }

        // value of a parameter or return in its storage, at the current state
        long get(Varnode[] vns, long sp) {
            long v = 0;
            for (Varnode vn : vns) {   // most significant first
                long part;
                if (vn.getAddress().isStackAddress()) part = readU(sp + vn.getOffset(), vn.getSize());
                else part = reg(regName(vn)) & mask(vn.getSize());
                v = (v << (8 * vn.getSize())) | part;
            }
            return v;
        }

        void set(Varnode[] vns, long sp, long v) {
            for (int i = vns.length - 1; i >= 0; i--) {
                Varnode vn = vns[i];
                long part = v & mask(vn.getSize());
                if (vn.getAddress().isStackAddress()) writeU(sp + vn.getOffset(), vn.getSize(), part);
                else setReg(regName(vn), part);
                v = vn.getSize() >= 8 ? 0 : v >>> (8 * vn.getSize());
            }
        }

        // ---- the import stand-ins -----------------------------------------------------

        long alloc(long n, boolean zero) {
            if (n > HUGE) return 0;
            long p = heap, step = Math.max(16, (n + 15) & ~15L);
            if (p + step > HEAP_HI) return 0;
            heap += step;
            sizes.put(p, n);
            if (zero) write(p, new byte[(int) n]);
            return p;
        }

        long realloc(long old, long n) {
            long p = alloc(n, false);
            Long had = sizes.get(old);
            if (p != 0 && had != null && old != 0) {
                long k = Math.min(had, n);
                check(old, k);
                write(p, read(old, (int) k));
            }
            return p;
        }

        long strlen(long a, int unit) {
            for (long i = 0; ; i++) {
                if (i > HUGE) throw stop("huge");
                check(a + i * unit, unit);
                if (readU(a + i * unit, unit) == 0) return i;
            }
        }

        long cmp(long a, long b, long n, int unit, boolean toNul) {
            for (long i = 0; i < n; i++) {
                if (i > HUGE) throw stop("huge");
                check(a + i * unit, unit);
                check(b + i * unit, unit);
                long x = readU(a + i * unit, unit), y = readU(b + i * unit, unit);
                if (x != y) return x < y ? 0xffffffffL : 1;
                if (toNul && x == 0) return 0;
            }
            return 0;
        }

        // null: not a stand-in (logged, returns 0)
        Long real(String n, long[] a) {
            switch (n) {
                case "memcpy": case "memmove": {
                    if (a[2] > HUGE) throw stop("huge");
                    check(a[1], a[2]);
                    byte[] b = read(a[1], (int) a[2]);
                    check(a[0], a[2]);
                    write(a[0], b);
                    return a[0];
                }
                case "memset": {
                    if (a[2] > HUGE) throw stop("huge");
                    check(a[0], a[2]);
                    byte[] b = new byte[(int) a[2]];
                    java.util.Arrays.fill(b, (byte) a[1]);
                    write(a[0], b);
                    return a[0];
                }
                case "memcmp": return cmp(a[0], a[1], a[2], 1, false);
                case "wcslen": return strlen(a[0], 2);
                case "wcsnlen": return Math.min(a[1], strlen(a[0], 2));
                case "wcscmp": return cmp(a[0], a[1], Long.MAX_VALUE, 2, true);
                case "wcsncmp": return cmp(a[0], a[1], a[2], 2, true);
                case "__rt_udiv": case "__rt_sdiv": {
                    if ((a[0] & 0xffffffffL) == 0) throw stop("div0");
                    long q, r;
                    if (n.equals("__rt_udiv")) { q = a[1] / a[0]; r = a[1] % a[0]; }
                    else { int d = (int) a[0], x = (int) a[1]; q = x / d; r = x % d; }   // MIN/-1 wraps
                    return ((r & 0xffffffffL) << 32) | (q & 0xffffffffL);
                }
                case "__rt_sdiv64by64": case "__rt_udiv64by64": {
                    if (a[1] == 0) throw stop("div0");
                    return n.startsWith("__rt_s") ? a[0] / a[1] : Long.divideUnsigned(a[0], a[1]);
                }
                case "__rt_srsh": return a[1] >= 64 ? (a[0] >> 63) : a[0] >> a[1];
                case "InterlockedIncrement": case "InterlockedDecrement": {
                    check(a[0], 4);
                    long v = (readU(a[0], 4) + (n.endsWith("Increment") ? 1 : -1)) & 0xffffffffL;
                    writeU(a[0], 4, v);
                    return v;
                }
                case "InterlockedExchange": {
                    check(a[0], 4);
                    long v = readU(a[0], 4);
                    writeU(a[0], 4, a[1]);
                    return v;
                }
                case "InterlockedCompareExchange": {
                    check(a[0], 4);
                    long v = readU(a[0], 4);
                    if (v == (a[2] & 0xffffffffL)) writeU(a[0], 4, a[1]);
                    return v;
                }
                default: return null;
            }
        }

        // allocators are logged and real
        Long alloc(String n, long[] a) {
            switch (n) {
                case "HeapAlloc": return alloc(a[2], (a[1] & 8) != 0);
                case "LocalAlloc": return alloc(a[1], (a[0] & 0x40) != 0);
                case "malloc": case "operator_new": case "operator_new__": return alloc(a[0], false);
                case "realloc": return realloc(a[0], a[1]);
                case "HeapReAlloc": return realloc(a[2], a[3]);
                default: return null;
            }
        }

        // the stand-ins in real() aren't logged: the C compiler may add or remove calls
        // to memcpy and memset, and the rest show in the values they produce
        void callImport(String name) {
            Function f = importFn.get(name);
            long sp = reg("sp");
            Parameter[] ps = f == null ? new Parameter[0] : f.getParameters();
            long[] a = new long[ps.length];
            StringBuilder s = new StringBuilder("I " + name);
            for (int i = 0; i < ps.length; i++) {
                a[i] = get(ps[i].getVariableStorage().getVarnodes(), sp);
                s.append(String.format(" %0" + (2 * ps[i].getLength()) + "x", a[i] & mask(ps[i].getLength())));
            }
            Long r = real(name, a);
            boolean quiet = r != null;
            if (r == null) r = alloc(name, a);
            if (r == null) r = 0L;
            int rs = f == null || f.getReturn().getLength() <= 0 ? 0 : f.getReturn().getLength();
            if (!quiet) log.add(s + " = " + (rs == 0 ? "-" : String.format("%0" + (2 * rs) + "x", r & mask(rs))));
            // An import leaves 0 in every register a call may change, as the C side's
            // extraout_r0 and the like start at 0 (fixc): XuiFree returns what free() left
            // in r0, which used to be free's argument here.
            for (String x : new String[] {"r0", "r1", "r2", "r3", "r12"}) setReg(x, 0);
            if (f != null && rs > 0) set(f.getReturn().getVariableStorage().getVarnodes(), sp, r);
            long lr = reg("lr");
            emu.writeRegister(emu.getPCRegister(), lr & ~1L);
            emu.setContextRegister(tmode, BigInteger.valueOf(lr & 1));
        }

        // ---- the run ------------------------------------------------------------------

        String run(Function f, long[] args, PrintWriter out) throws Exception {
            emu = new EmulatorHelper(currentProgram);
            int mseed = memSeed(f, seed);
            emu.setMemoryFaultHandler(new MemoryFaultHandler() {
                public boolean uninitializedRead(Address a, int size, byte[] buf, int off) {
                    long s = a.getOffset();
                    if (running && emu.getEmulateExecutionState() == EmulateExecutionState.INSTRUCTION_DECODE
                            && (s < TRAP || s >= RET + 0x10)) {
                        throw stop(String.format("jump:%x", emu.getExecutionAddress().getOffset()));
                    }
                    for (int i = 0; i < size; i++) buf[off + i] = initial(s + i, mseed);
                    if (running) {
                        for (long p = s & ~(PAGE - 1); p < s + size; p += PAGE) {
                            if ((p >= WIN_LO && p < HEAP_HI) || p == KDATA) touched.add(p);
                        }
                    }
                    return true;
                }
                public boolean unknownAddress(Address a, boolean write) { return false; }
            });
            for (var e : slots.entrySet()) {
                emu.writeMemoryValue(ram.getAddress(e.getKey()), 4, e.getValue());
            }
            emu.getEmulator().addMemoryAccessFilter(new MemoryAccessFilter() {
                protected void processRead(AddressSpace sp, long off, int size, byte[] v) { access(sp, off, size); }
                protected void processWrite(AddressSpace sp, long off, int size, byte[] v) { access(sp, off, size); }
                void access(AddressSpace sp, long off, int size) {
                    if (running && sp.equals(ram)) check(off, size);
                }
            });
            emu.enableMemoryWriteTracking(true);
            armModeOnly(emu);
            emu.registerDefaultCallOtherCallback(new BreakCallBack() {
                public boolean pcodeCallback(PcodeOpRaw op) {
                    String n = emulate.getLanguage().getUserDefinedOpName((int) op.getInput(0).getOffset());
                    var ms = emulate.getMemoryState();
                    switch (n) {
                        case "VectorSignedToFloat": case "VectorUnsignedToFloat": {
                            Varnode in = op.getInput(1), o = op.getOutput();
                            long x = ms.getValue(in);
                            boolean signed = n.startsWith("VectorSigned");
                            double d = signed ? (double) (int) x : (double) (x & 0xffffffffL);
                            long bits = o.getSize() == 8 ? Double.doubleToRawLongBits(d)
                                : Float.floatToRawIntBits(signed ? (float) (int) x : (float) (x & 0xffffffffL)) & 0xffffffffL;
                            ms.setValue(o, bits);
                            return true;
                        }
                        case "HintPreloadData": case "HintPreloadDataForWrite": case "HintPreloadInstruction":
                        case "DataMemoryBarrier": case "DataSynchronizationBarrier":
                        case "InstructionSynchronizationBarrier":
                            return true;
                        default:
                            throw stop("userop:" + n);
                    }
                }
            });

            long sp = STACK_HI - 0x1000;
            setReg("sp", sp);
            setReg("lr", RET);
            Parameter[] ps = f.getParameters();
            for (int i = 0; i < ps.length; i++) set(ps[i].getVariableStorage().getVarnodes(), sp, args[i]);
            written.clear();   // the arguments on the stack aren't results
            emu.setBreakpoint(ram.getAddress(RET));
            for (long t : traps.keySet()) emu.setBreakpoint(ram.getAddress(t));
            RegisterValue ctx = currentProgram.getProgramContext().getDisassemblyContext(f.getEntryPoint());
            if (ctx != null) emu.setContextRegister(ctx);
            emu.writeRegister(emu.getPCRegister(), f.getEntryPoint().getOffset());

            long deadline = System.currentTimeMillis() + TIME_MS;
            var monitor = new TaskMonitorAdapter(true) {
                @Override public boolean isCancelled() { return System.currentTimeMillis() > deadline; }
                @Override public void checkCancelled() throws CancelledException {
                    if (isCancelled()) throw new CancelledException();
                }
            };
            running = true;
            String ret = "-";
            try {
                while (end == null) {
                    boolean ok;
                    try {
                        ok = emu.run(monitor);
                    } catch (CancelledException e) {
                        if (end == null) end = "timeout";
                        break;
                    } catch (Throwable e) {   // a Stop, possibly wrapped by the emulator
                        Throwable c = e;
                        while (c.getCause() != null && !(c instanceof Stop)) c = c.getCause();
                        if (end == null) end = c instanceof Stop ? c.getMessage() : "error:" + e.getMessage();
                        break;
                    }
                    if (end != null) break;
                    if (monitor.isCancelled()) { end = "timeout"; break; }
                    long pc = emu.getExecutionAddress().getOffset();
                    if (!ok && emu.getEmulateExecutionState() != EmulateExecutionState.BREAKPOINT) {
                        String err = emu.getLastError();
                        // Code ran on into a word that doesn't decode (WinCE's DebugBreak,
                        // 0xe6000010): the decompiler wrote halt_baddata() there, which the
                        // rebuilt side reports as "baddata".
                        Instruction prev = getInstructionBefore(toAddr(pc));
                        if (err != null && err.contains("Instruction decode failed")
                                && getInstructionAt(toAddr(pc)) == null && prev != null
                                && toAddr(pc).equals(prev.getFallThrough())) {
                            end = "baddata";
                        } else {
                            end = "error:" + (err == null ? "?" : err.replaceAll("\\s+", " "));
                        }
                        break;
                    }
                    if (pc == RET) {
                        end = "ret";
                        int rs = f.getReturn().getLength();
                        if (rs > 0 && !f.getReturnType().getName().equals("void")) {
                            ret = String.format("%0" + (2 * rs) + "x",
                                get(f.getReturn().getVariableStorage().getVarnodes(), 0) & mask(rs));
                        }
                        break;
                    }
                    String name = traps.get(pc);
                    if (name == null) { end = String.format("error:stopped at %x", pc); break; }
                    try {
                        callImport(name);
                    } catch (Stop e) {
                        break;
                    }
                }
            } finally {
                running = false;
            }

            out.printf("T %08x %d%n", f.getEntryPoint().getOffset(), seed);
            for (String l : log) out.println(l);
            AddressSet all = new AddressSet(emu.getTrackedMemoryWriteSet());
            all.add(written);
            for (AddressRange r : all) {   // pages only written count as touched too
                if (!r.getAddressSpace().equals(ram)) continue;
                for (long p = r.getMinAddress().getOffset() & ~(PAGE - 1); p <= r.getMaxAddress().getOffset(); p += PAGE) {
                    if ((p >= WIN_LO && p < HEAP_HI) || p == KDATA) touched.add(p);
                }
            }
            diff(all, mseed, out);
            if (where != null) out.printf("P %s%n", where);
            out.printf("R %s %s%n", end, end.equals("ret") ? ret : "-");
            emu.dispose();
            return end;
        }

        void diff(AddressSet w, int mseed, PrintWriter out) {
            for (AddressRange r : w) {
                if (!r.getAddressSpace().equals(ram)) continue;
                long lo = r.getMinAddress().getOffset(), hi = r.getMaxAddress().getOffset();
                lo = Math.max(lo, NULL_END);
                for (long a = lo; a <= hi; ) {
                    if (a >= STACK_LO - GUARD && a < STACK_HI) { a = STACK_HI; continue; }
                    long n = Math.min(hi + 1 - a, 0x1000);
                    if (a < STACK_LO - GUARD) n = Math.min(n, STACK_LO - GUARD - a);
                    byte[] now = read(a, (int) n);
                    StringBuilder run = null;
                    long start = 0;
                    for (int i = 0; i <= n; i++) {
                        // a faulting store is applied before the filter stops it: skip
                        // bytes where no memory exists
                        boolean ch = i < n && now[i] != initial(a + i, mseed) && hole(a + i, 1) < 0;
                        if (ch) {
                            if (run == null) { run = new StringBuilder(); start = a + i; }
                            run.append(String.format("%02x", now[i]));
                        } else if (run != null) {
                            out.printf("W %08x %s%n", start, run);
                            run = null;
                        }
                    }
                    a += n;
                }
            }
        }
    }

    // Ghidra 12.2's ARM state modifier (deprecated) changes the context on every BX, which
    // the legacy emulator forbids while executing ("emulator is not STOPPED"). The
    // firmware's code is ARM mode throughout (thumb= in the summary counts exceptions), so
    // BX needs no context change. A BX to an odd address (a made-up pointer) goes on at the
    // even address, outside the image, and ends as "jump" (ztest ignores bit 0 there).
    void armModeOnly(EmulatorHelper emu) {
        try {
            var f1 = ghidra.app.emulator.DefaultEmulator.class.getDeclaredField("emulator");
            f1.setAccessible(true);
            var e = (ghidra.pcode.emulate.Emulate) f1.get(emu.getEmulator());
            var f2 = ghidra.pcode.emulate.Emulate.class.getDeclaredField("instructionStateModifier");
            f2.setAccessible(true);
            var mod = (ghidra.pcode.emulate.EmulateInstructionStateModifier) f2.get(e);
            var lang = currentProgram.getLanguage();
                    var f3 = ghidra.pcode.emulate.EmulateInstructionStateModifier.class.getDeclaredField("pcodeOpMap");
            f3.setAccessible(true);
            var ops = new HashMap<Integer, ghidra.pcode.emulate.callother.OpBehaviorOther>(mod.getPcodeOpMap());
            for (int i = 0; i < lang.getNumberOfUserDefinedOpNames(); i++) {
                if (!lang.getUserDefinedOpName(i).equals("setISAMode")) continue;
                ops.put(i, (em, out, in) -> { });   // the BX target is then fetched as ARM code
            }
            f3.set(mod, ops);
        } catch (ReflectiveOperationException x) {
            throw new RuntimeException(x);
        }
    }

    static long mask(int size) { return size >= 8 ? -1L : (1L << (8 * size)) - 1; }

    static int memSeed(Function f, int seed) {
        return mix((int) f.getEntryPoint().getOffset() ^ (seed * 0x9e3779b9));
    }

    // ---- choosing functions and arguments -----------------------------------------------

    Register tmode;

    String unsuitable(Function f) {
        if (f.isThunk() || f.isExternal()) return "thunk";
        if (f.hasVarArgs()) return "varargs";
        // zt_harness.c passes at most 16 (gemstone's by-value struct helpers take hundreds)
        if (f.getParameterCount() > 16) return "over 16 parameters";
        if (isComposite(f.getReturnType())) return "struct return";
        for (Parameter p : f.getParameters()) {
            if (isComposite(p.getDataType()) || p.getLength() > 8) return "struct parameter";
        }
        return null;
    }

    static boolean isComposite(DataType t) {
        while (t instanceof TypeDef td) t = td.getBaseDataType();
        return t instanceof Composite || t instanceof ghidra.program.model.data.Array;
    }

    static boolean isPointer(DataType t) {
        while (t instanceof TypeDef td) t = td.getBaseDataType();
        return t instanceof Pointer;
    }

    long[] args(Function f, int seed) {
        Parameter[] ps = f.getParameters();
        long[] a = new long[ps.length];
        int ms = memSeed(f, seed);
        for (int i = 0; i < ps.length; i++) {
            int h = mix(ms + 0x100 + i);
            long ptr = WIN_LO + (h & 0x0ffffff0L);
            long small = (h >>> 8) & 0xf;
            boolean wide = ps[i].getLength() > 4;
            switch (seed % 3) {
                case 0: a[i] = wide ? small : ptr; break;
                case 1: a[i] = isPointer(ps[i].getDataType()) ? ptr : small; break;
                default:
                    switch ((h >>> 4) & 3) {
                        case 0: a[i] = small; break;
                        case 1: a[i] = wide ? small : ptr; break;
                        case 2: a[i] = (mix(h) & 0xffffffffL | 0x80000000L) | (wide ? ((long) mix(h + 1)) << 32 : 0); break;
                        default: a[i] = 0;
                    }
            }
            a[i] &= mask(ps[i].getLength());
        }
        return a;
    }

    @Override
    public void run() throws Exception {
        String[] argv = getScriptArgs();
        String module = currentProgram.getName();
        File dir = new File(new File(argv[0], module), "test");
        dir.mkdirs();
        int seeds = argv.length > 1 ? Integer.parseInt(argv[1]) : 3;
        ram = currentProgram.getAddressFactory().getDefaultAddressSpace();
        for (String r : new String[] {"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9",
                                      "r10", "r11", "r12", "sp", "lr"}) {
            regAt.put(currentProgram.getRegister(r).getAddress().getOffset(), r);
        }
        tmode = currentProgram.getRegister("TMode");
        loadImage();
        writeImage(dir);

        List<Function> fns = new ArrayList<>();
        if (argv.length > 2) {
            for (int i = 2; i < argv.length; i++) {
                Function f = getFunctionAt(toAddr(Long.parseLong(argv[i], 16)));
                if (f != null) fns.add(f);
            }
        } else {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) fns.add(f);
        }
        Map<String, Integer> skipped = new TreeMap<>(), ends = new TreeMap<>();
        int n = 0, thumb = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            RegisterValue c = currentProgram.getProgramContext().getRegisterValue(tmode, f.getEntryPoint());
            if (c != null && c.hasValue() && c.getUnsignedValue().signum() != 0) thumb++;
        }
        long t0 = System.currentTimeMillis();
        try (var trials = new PrintWriter(new File(dir, "trials.txt"), StandardCharsets.UTF_8);
             var out = new PrintWriter(new File(dir, "orig.txt"), StandardCharsets.UTF_8)) {
            for (Function f : fns) {
                String why = unsuitable(f);
                if (why != null) { skipped.merge(why, 1, Integer::sum); continue; }
                for (int s = 0; s < seeds; s++) {
                    monitor.checkCancelled();
                    long[] a = args(f, s);
                    StringBuilder line = new StringBuilder(String.format("%08x %d %08x %d",
                        f.getEntryPoint().getOffset(), s, memSeed(f, s) & 0xffffffffL, a.length));
                    for (long x : a) line.append(String.format(" %x", x));
                    String end;
                    Trial t = new Trial(s);
                    try {
                        end = t.run(f, a, out);
                    } catch (Exception e) {
                        end = "error:" + e;
                        out.printf("T %08x %d%nR %s -%n", f.getEntryPoint().getOffset(), s,
                            end.replaceAll("\\s+", " "));
                    }
                    // the hash-memory pages the original touched: the C side maps them
                    // before the call (tools/zt_harness.c, prepare)
                    line.append(" ").append(end.replaceAll("\\s+", "_")).append(" ").append(t.touched.size());
                    for (long p : t.touched) line.append(String.format(" %x", p));
                    trials.println(line);
                    String kind = end.replaceAll("[:].*", "");
                    ends.merge(kind, 1, Integer::sum);
                    n++;
                }
            }
        }
        println(String.format("ZuneEmuTrials: %s trials=%d in %ds ends=%s skipped=%s imports=%d slots=%d thumb=%d",
            module, n, (System.currentTimeMillis() - t0) / 1000, ends, skipped, traps.size(), slots.size(), thumb));
    }
}
