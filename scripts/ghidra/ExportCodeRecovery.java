// Exports what Ghidra's auto-analysis finds in a program: the functions,
// the instructions, and the targets of computed jumps. Capibara compares
// its own code recovery against this output.
//
// The output is plain text, one record per line:
//
//   B <address>               the image base that Ghidra loaded the file at
//   F <entry>                 a function in memory
//   I <address> <length>      an instruction
//   J <address> <target>...   a computed jump and the targets Ghidra found
//
// Addresses are in hexadecimal without a prefix.
//
// Run it with scripts/ghidra-recovery.sh, which passes the output path as
// the only script argument.
//
//@category Capibara

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.FlowType;

public class ExportCodeRecovery extends GhidraScript {

  @Override
  public void run() throws Exception {
    String[] args = getScriptArgs();
    if (args.length != 1) {
      throw new IllegalArgumentException("usage: ExportCodeRecovery.java <output>");
    }
    Listing listing = currentProgram.getListing();
    try (PrintWriter out = new PrintWriter(new FileWriter(new File(args[0])))) {
      out.println("B " + Long.toHexString(currentProgram.getImageBase().getOffset()));
      for (Function function : listing.getFunctions(true)) {
        Address entry = function.getEntryPoint();
        if (entry.isMemoryAddress()) {
          out.println("F " + Long.toHexString(entry.getOffset()));
        }
      }
      for (Instruction instruction : listing.getInstructions(true)) {
        Address address = instruction.getAddress();
        out.println("I " + Long.toHexString(address.getOffset()) + " " + instruction.getLength());
        FlowType flow = instruction.getFlowType();
        if (flow.isJump() && flow.isComputed()) {
          StringBuilder line = new StringBuilder("J " + Long.toHexString(address.getOffset()));
          for (Address target : instruction.getFlows()) {
            line.append(' ').append(Long.toHexString(target.getOffset()));
          }
          out.println(line);
        }
      }
    }
  }
}
