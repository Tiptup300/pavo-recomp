// Create functions from the WinCE ARM .pdata table, which Ghidra's PE loader skips for
// machine 0x1C2. Each entry is 8 bytes: BeginAddress (absolute VA), then
//   bits 0-7   prolog length (instructions)
//   bits 8-29  function length (instructions)
//   bit  30    1 = 32-bit ARM instructions, 0 = 16-bit Thumb
//   bit  31    has an exception handler
// Runs as a pre-script so analysis starts from the exact function boundaries.
// @category Zune

import java.math.BigInteger;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;

public class ZunePdataFunctions extends GhidraScript {
    @Override
    protected void run() throws Exception {
        MemoryBlock pdata = currentProgram.getMemory().getBlock(".pdata");
        if (pdata == null) {
            println("ZunePdataFunctions: no .pdata block");
            return;
        }
        Register tmode = currentProgram.getRegister("TMode");
        int created = 0, arm = 0, thumb = 0, skipped = 0;
        long n = pdata.getSize() / 8;
        for (long i = 0; i < n; i++) {
            Address e = pdata.getStart().add(i * 8);
            long begin = getInt(e) & 0xffffffffL;
            long info = getInt(e.add(4)) & 0xffffffffL;
            if (begin == 0) {
                break;
            }
            boolean is32 = ((info >> 30) & 1) == 1;
            long len = ((info >> 8) & 0x3fffff) * (is32 ? 4 : 2);
            Address start = toAddr(begin);
            if (!currentProgram.getMemory().contains(start) || len == 0) {
                skipped++;
                continue;
            }
            if (tmode != null && getInstructionContaining(start) == null) {
                try {
                    currentProgram.getProgramContext().setRegisterValue(start, start.add(len - 1),
                        new RegisterValue(tmode, is32 ? BigInteger.ZERO : BigInteger.ONE));
                } catch (ContextChangeException ex) {
                    // Part of the range is already disassembled; keep the mode it has.
                }
            }
            disassemble(start);
            Function f = getFunctionAt(start);
            if (f == null) {
                f = createFunction(start, null);
            }
            if (f != null) {
                created++;
                if (is32) arm++; else thumb++;
            } else {
                skipped++;
            }
        }
        println("ZunePdataFunctions: functions=" + created + " (arm=" + arm
            + " thumb=" + thumb + ") skipped=" + skipped);
    }
}
