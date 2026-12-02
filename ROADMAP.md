# Roadmap

Correctness comes before broader coverage, then compatibility and measured cost.
The items below are backlog, not support guarantees. The ten opt-in passes,
including bounded instruction-bytecode virtualization, MBA-diversified function
cloning, quadratic-residue opaque predicates, and selective whole-function
control-flow flattening, are implemented.
The final MBA stage offers mutually
exclusive legacy `--mba` and implemented, seeded truth-table-generated linear
`--mba-advanced` modes; function cloning's independent fixed-identity MBA is
unchanged. See [README.md](README.md#passes) for their fixed order, supported
subsets, and IR-growth budgets. Advanced MBA does not promise semantic secrecy:
LLVM or other simplifiers may recover the equations.
Virtualization includes native pointer memory access and ordinary native calls,
not a sandbox or integer-only evaluator. It retains the original function ABI
and uses private bytecode and per-invocation typed register storage, with bounded
function selection and IR growth. Unsupported functions remain native and intact;
floating/vector/aggregate operations and unsafe frame/ABI contracts are excluded.

## Compatibility and correctness

- Track the upstream CodeGenPrepare fix and remove the local patch only after
  a pinned replacement SDK passes the same compiler and runtime regressions.
- Broaden native ABI, loader, TLS, and pre-constructor coverage beyond the
  executable and C-ABI shared-library fixtures.
- Qualify cross-target combinations and Rust `dylib` behavior separately from
  native executable tests.
- Add real `staticlib` archive interception with end-to-end runtime tests;
  it currently passes through without archive obfuscation.
- Expand pass eligibility only with LLVM-semantic and optimized native
  regressions for the newly supported constructs.

## Cost and analysis

- Measure runtime, startup, build time, memory, and section growth on broader
  redistributable workloads, including large multi-crate workspaces.
- Compare plain builds, no-pass Lyra, individual passes, and compositions with
  declared budgets, repeated samples, and transformed/skipped coverage.
- Investigate indirect-branch overhead without weakening correctness or silently
  reducing requested coverage.
- Measure stack spills and switch-dispatch overhead from control-flow flattening,
  and assess dispatcher recovery and native retention without assuming resistance.
- Measure VM instruction dispatch, decoding, typed-register stack use, and bytecode
  size separately from native passes. Confirm timed functions are selected under
  the four-function/module budget; compare standalone, branch/call, both MBA modes,
  and all-ten profiles against the retained nine-native-pass profiles.
- Assess bytecode recovery and optimized interpreter retention without assuming
  seeded opcode diversity hides semantics or native call targets.
- Measure opaque-predicate arithmetic overhead and recovery/simplification of its
  known outcomes under the four-guard/function, 32-guard/module, six-instruction/guard
  limits. The parameter-only subset masks existing conditions without fake CFG
  edges or shared state; native retention and analysis resistance are not promised.
- Compare legacy and advanced MBA costs, generated-expression simplification,
  and native retention under their declared IR budgets rather than assuming
  that variable coefficients imply stronger analysis resistance.
- Evaluate analysis impact with reproducible tools and held-out behavioral
  checks. Changed hashes, larger disassembly, and tool failures are not proof
  of increased resistance.

New passes or ordering changes need a supported subset, composition tests,
measured costs, and a demonstrated benefit before becoming public options.
Runtime secrecy, universal analysis resistance, and detection evasion are not
promised. See [AGENTS.md](AGENTS.md) for verification and
[CONTRIBUTING.md](CONTRIBUTING.md) for contribution rules.
