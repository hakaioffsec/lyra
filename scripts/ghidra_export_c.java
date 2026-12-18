/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Headless Ghidra post-script exporting decompiled C pseudocode for every
 * non-external, non-thunk function in the imported binary, sorted by entry
 * address without leaking host filesystem paths.
 */

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

public class ghidra_export_c extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("Expected output file path argument");
        }
        String outPath = args[0];
        int timeoutSec = args.length >= 2 ? Integer.parseInt(args[1]) : 30;

        List<Function> funcs = new ArrayList<>();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            if (f.isExternal() || f.isThunk()) {
                continue;
            }
            funcs.add(f);
        }
        funcs.sort(Comparator.comparing(Function::getEntryPoint));

        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        ifc.setOptions(opts);
        ifc.openProgram(currentProgram);

        int ok = 0;
        int fail = 0;
        try (PrintWriter pw = new PrintWriter(
                Files.newBufferedWriter(Path.of(outPath), StandardCharsets.UTF_8))) {
            for (Function f : funcs) {
                if (monitor.isCancelled()) {
                    break;
                }
                DecompileResults res = ifc.decompileFunction(f, timeoutSec, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    ok++;
                    pw.println("/* FUNCTION: " + f.getName() + " */");
                    pw.println(res.getDecompiledFunction().getC());
                } else {
                    fail++;
                    String err = (res != null && res.getErrorMessage() != null)
                        ? res.getErrorMessage().replace("\n", " ").trim()
                        : "timeout_or_error";
                    pw.println("/* DECOMPILE_FAILED: " + f.getName() + " (" + err + ") */");
                }
            }
            pw.println("/* GHIDRA_SUMMARY ok=" + ok + " fail=" + fail + " */");
        } finally {
            ifc.dispose();
        }
    }
}
