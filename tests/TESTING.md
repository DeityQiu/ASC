# Test commands

Use Python 3.11+ and install `requirements.txt` in a virtual environment.

```sh
python tests/run_tests.py --require-decompiler
python tests/run_tests.py --require-decompiler --suite gui
python tests/benchmark_startup.py --samples 9
python tests/benchmark_reference.py --samples 9
```

The regression runner fails if Androguard is missing or any test is skipped in
strict mode. It covers index zero, empty/fallback instruction maps, string layout,
zeroed reconstructed DEX signatures/checksums, dummy imports, the MUTF-8 shim,
CLI stored/Deflate multidex operation, GUI data-store reuse, and reference searches
without site packages. `listclass` coverage includes local class-table
enumeration, stable DEX definition order, normalized package-prefix filtering,
stored/Deflate multidex APKs, DEX 041 containers, malformed indices, operation
without site packages, and a large-tail Deflate fixture. It does not open GUI
windows unless the `gui` suite or the unfiltered `all` suite is selected. The
GUI suite covers the backend store/search workers, source editing and
navigation, application layout, package tree, tab bar, dialogs, and themes.
On headless Linux, run it under a virtual display:

```sh
xvfb-run -a python tests/run_tests.py --require-decompiler --suite gui
```

The synthetic startup gate measures `getclass --debug` in nine fresh interpreters.
Its median budgets are 100 ms internal time and 250 ms wall time on Linux CI.

`fixtures/reference-workload.zip` is the supplied archive, unchanged. Its SHA-256
is recorded in `fixtures/reference-baseline.json`. The reference runner extracts
its three files into a temporary directory and executes the original `test.py`
and `test_findrefs.py` with this checkout's core on `PYTHONPATH`.

- `test.py` must output `ClockFaceView` source. The median of nine script-reported
  times must be at most **0.0880 s**. Every measurement and the maximum are retained.
- Every `test_findrefs.py` run must match all **16 count metrics** exactly and
  emit all **20 timing metrics**. Median timing differences from the supplied
  baseline are reported; these individual times are not hard performance budgets.
- Both benchmark commands fail on process errors, missing output, or timeouts.

These are fresh interpreter measurements with warm filesystem caches, not cold
storage measurements or a guarantee on arbitrary hardware. CI runs both Python
3.11 and 3.12, including real-DEX checks. Reports and stdout/stderr are uploaded
from `artifacts/startup/` and `artifacts/reference/` even when a gate fails.

## Exception table checks

With `javac` and `java` on PATH, run this separate check after changing try
regions or catch ordering.

```sh
python tests/exception_routes.py
python tests/exception_routes.py --exhaustive
```

Each generated DEX method makes three calls. A handler can call a fourth
method for recovery. The Python reference picks the first matching clause
at each failing call, including the recovery call itself. The Java probe
checks the call sequence and either the return value or the type of the
escaping exception in normal and dispatch mode.

The default covers 920 layouts with the same outer filters, 154 with
reused handler addresses and a fixed sample of 1,920 with different outer
filters. `--exhaustive` enumerates every asymmetric combination in this
fixture. It does not try to enumerate all legal DEX exception tables.

## Practical-regression comparison

```sh
python tests/run_tests.py --require-decompiler --suite unit
python tests/run_tests.py --require-decompiler --suite integration
python tests/run_tests.py --require-decompiler --suite gui
python tests/benchmark_compare.py --baseline /path/to/base-checkout --samples 31
```

CI checks out the PR's exact base SHA. Direct pushes to `dev-0.1.0` compare
against the pre-push SHA, so the candidate cannot become its own baseline.
Other push/manual builds compare against `MG1937/ASC:dev-0.1.0`. A missing
baseline fails the job. The same interpreter,
runner, DEX, original scripts and query arguments exercise both revisions. On
Linux the comparison and its child processes use one fixed available CPU; both
sides use `PYTHONHASHSEED=0`. These controls are recorded in the report.

The comparison covers 20 module timings from `test_findrefs.py`, core decompilation
from `test.py`, and real-APK CLI `getclass` / `findrefs`: **23 metrics** in total.
Each workload records an explicit warmup pair, then 31 independent-process pairs
in alternating base/candidate order. Warmups are retained in raw logs but excluded
from statistics. Reference counts and decompiled/CLI outputs must match before
any performance result can pass.

Every metric remains in the report, but CI gates only the 11 aggregate user-visible
paths: module-level instruction, string, code, method, field, type, method-reference
and field-reference work; core decompilation; and CLI `getclass` / `findrefs`.
Fine-grained locator sub-metrics remain diagnostic only. A gated metric fails only
when it is both statistically significant in the one-sided exact paired sign test
(5% family-wise error budget with Bonferroni correction) and its paired median
slowdown is at least **3.0%**. Balanced noise, isolated scheduling outliers, and
statistically detectable sub-3% changes are reported but do not block CI. Passing
means no material statistically significant regression was observed in these
workloads, not proof of identical timing on every machine.

The comparison's unit tests exercise small/large regressions, improvements,
identical timings, noise, outliers and incomplete/invalid measurements. The
original absolute startup and 0.0880 s gates remain mandatory. Paired timings,
base/candidate SHAs, p-values and raw logs are saved in `artifacts/comparison/`.

## Decompiler correctness corpus

`tests/corpus/src` holds Java sources written to exercise specific language
constructs. `tests/corpus/build.py` compiles them with D8 into two committed
DEX files: `corpus.dex` (a normal release build) and `corpus_nodesugar.dex`
(`--no-desugaring`, so lambdas, string concatenation and records stay as
`invoke-custom` call sites). The suite needs no Java toolchain; rebuild only
when the sources change:

```sh
R8_JAR=/path/to/r8.jar python tests/corpus/build.py
```

`tests/test_corpus.py` runs in the `unit` suite and checks the decompiled text
method by method. Tests for known, unfixed bugs are marked `expectedFailure`
and named after their item in `docs/ROADMAP.md`. Fixing a bug turns its test
into an unexpected success, which fails the suite until the marker is removed.

`tests/test_roundtrip.py` goes one step further for the three corpus classes
(`Control.java` was written for it: synchronized, try regions, labelled jumps,
anonymous classes, lambdas, enums): it compiles the decompiled source
with `javac`, runs it next to the original through
`tests/corpus/roundtrip/RoundTrip.java` and compares what the two print. A
dropped statement or a block ending in the wrong place is valid Java, so only
running the code shows it. The test needs a JDK (`JAVA_HOME` or `PATH`) and is
skipped without one. A method added to one of them should get a call in
`RoundTrip.java`, with arguments for which the original terminates.

Method bodies are structured by `dadguard/decompiler/structure.py`, the only
structuring there is (DAD's `control_flow.py` and the writer that walked its
result are gone). `TreeStructureTests` and `ControlFlowTests` both check it:
the second was written for the old structuring and kept, since what it asks
of the code holds either way.

`corpus_obfuscated.dex` is the corpus with every name changed by R8 (and
nothing else), `corpus_obfuscated_mapping.txt` what each was called. The round
trip runs a third time on it: decompiled with the mapping, all classes must
compile against the driver, which uses the original names, and print the same.
`test_names.py` covers the project file, the commands and the mapping parser;
`test_export.py` export and grep on a small APK; `test_inputs.py` the other
input formats (the jar and aar tests need a d8: `R8_JAR`, `D8` or an SDK);
`test_resources.py` the resource table, on tables built by hand.

`corpus/Named.java` carries a `@kotlin.Metadata` annotation encoded by hand as
kotlinc would (`KotlinTests` has the encoder): parameter names from Kotlin
metadata are tested on it, and it is in all three round trips.

`Control.syncCaught` throws inside a synchronized block that is inside a
try: the catch clause is reached only through the unlock handler's `throw`,
and the round trip is what shows whether it is still there. dx's way of
writing the unlock is not something D8 produces, so `SynchronizedShapeTests`
builds those graphs by hand.

`SharedCatchBlockTests`, `EntryPieceTests`, `TryCopyTests` and `IrreducibleTests` translate graphs built by hand
(shapes only R8 and Kotlin's coroutines make) and run the tree next to the
graph; `_run_tree` can make chosen nodes throw, so try/catch is covered too.
`decompile_stats.py` lists why methods became state machines, each reason
with its particular case.

A loop with several ways in becomes a state machine inside an otherwise
ordinary method. `ASC_STRUCTURE=knot` does that to every loop, and the round
trip runs a fourth time with it. `decompile_stats.py` counts the methods that
have one (`loops_as_state_machines=`) apart from those that are one
(`state_machines=`).

What the statement tree cannot say is written as a state machine
(`structure.dispatch`). The round-trip test runs a second time with
`ASC_STRUCTURE=dispatch`, which writes every method and constructor of the
corpus classes that way (static initialisers excepted): they must still
compile and print what the originals print. That is also what checks the
synchronized blocks inside state machines and `super(...)` before one.
`decompile_stats.py` reports how many methods of an APK needed it
(`state_machines=`). A method neither the tree nor the state machine can
say counts as a failed method.

A loop with two entries is made into one by writing some of its code twice
(`IrreducibleTests`). No Java source compiles to such a graph, so these tests
build graphs by hand and run the statement tree next to the graph. Try ranges
that overlap come from R8 only and are not in the corpus at all: for them the
measure is `decompile_stats.py` and the two `java_*_stats.py` scripts on real
APKs.

`dadguard/decompiler/sugar.py` then puts `finally`, try-with-resources,
`switch` on a string and the names of enum constants back (`SugarTests`;
`Flow.resources`, `finLoop`, `finReturn`, `strsw2`, `dirs` and `useLike` run
in the round trip). Kotlin's `use { }` and javac's `$SwitchMap` classes are
written by hand in `Flow.java` (`useLike`, `Maps`): the corpus is Java only. `ASC_SUGAR=0` switches it
off, which shows the code as the compiler left it.

Two scripts measure output quality on real APKs. Neither is part of CI:

```sh
python tests/decompile_stats.py app.apk --sample 150
python tests/java_syntax_stats.py app.apk --sample 50
```

A third script goes past syntax and needs a jar with the Android framework
classes (`android.jar` of an SDK platform, or `org.robolectric:android-all`
from Maven Central):

```sh
python tests/java_semantic_stats.py app.apk --classpath android.jar
```

It decompiles every class of the first DEX into a source tree, compiles the
files that parse with javac and groups the type checker's errors: the only
measure of type errors on real code. `--keep DIR` leaves the sources and
`errors.txt` behind for a closer look.

A fourth script checks for silent semantic shifts in files that compile with
zero javac errors:

```sh
python tests/java_invoke_check.py app.apk --classpath android.jar [--dex all]
```

It compiles every zero-error `.java` file through `javac`'s `GENERATE` phase
(emitting header-only `.class` stubs from the DEX tables as fallback behind
`-Xprefer:source` so broken neighbors cannot block bytecode generation) and
compares each compiled method's `invoke*` / `invokedynamic` targets against the
original DEX method's `invoke-*` targets, using augmenting-path bipartite
matching and separating verified compiler/decompiler sugar from genuine overload
shifts and dropped or extra calls (`--reuse` reuses an existing
`java_semantic_stats --keep` directory; `--reuse-classes` re-runs the bytecode
comparison directly on a compiled `.class` tree). In addition to multiset call
alignment, `java_invoke_check.py` partitions each method into basic blocks and
checks intra-basic-block evaluation order (`order_shifts`) across side-effecting
calls (`invoke*`), field writes (`iput*`/`sput*` vs `putfield`/`putstatic`), and
standalone array writes (`aput*` vs non-array-literal `*astore`), verifying full
sequence order on straight-line methods and same-block order plus `.class` CFG
dominance on branching methods (both Clash `11,617` methods and MT `140,847`
methods achieve `order_shifts = 0`).

Each noise/sugar rule is constrained so real shifts cannot be swallowed, and the
script prints `(sugar_methods / all_methods / call_sites)` per rule (`sugar_methods`
is the number of methods placed in the `sugar_equivalent` bucket by that rule;
`all_methods` includes methods that already matched identically after pre-counter
expansion/escaping). Validated hit counts on Clash (`1,460` clean files, `11,615`
compared methods: `8,405` exact + `3,207` sugar-equivalent, `0` overload shifts,
`3` constant-dead-branch diffs) and MT (`--dex all`, `23,813` clean files,
`137,271` compared methods: `112,383` exact + `24,881` sugar-equivalent, `0`
overload shifts, `7` attributed constant/dead-code/JNDI diffs), audited via
mechanical JVMS §5.4.3.3/§5.4.3.4 method resolution plus a stratified random
sample across all `sugar_equivalent` rules:

| Rule | Exact scope / tightening guard | Clash (`sugar` / `all` / `sites`) | MT (`sugar` / `all` / `sites`) | Verification |
|---|---|---|---|---|
| `receiver_hierarchy` | Call owners resolve to the **exact same declaration** (`rd == rc`) per JVMS §5.4.3.3/§5.4.3.4 along `class -> superclass -> superinterfaces` (rejecting `static` method hiding, `super.m()` <-> virtual `this.m()` / `((Super) this).m()`, and cross-package `private`/package-private non-overrides), or `<init>` targets a `Constructions.missing` forwarding ctor / inlined anonymous `$N` / `super(...)` (forbidding `this(...)` <-> `super(...)`); reverse `new Super()` for `new Sub()` is rejected | `2,729 / 2,731 / 6,788` | `21,473 / 21,474 / 56,030` | mechanical JVMS + 8/8 |
| `virtual_override_chain` | Both sides are virtual/interface calls (`invoke-virtual`/`invoke-interface` vs `invokevirtual`/`invokeinterface`) along `same_hierarchy` whose resolved declarations differ (`rd != rc`) via a valid JLS §8.4.8 non-`static`, non-`private`, package-accessible override (e.g. `Collection.size()` vs `ArrayList.size()`) | `506 / 507 / 950` | `2,667 / 2,667 / 5,573` | mechanical JLS §8.4.8 |
| `tail_or_finally_duplication` | Multiplicity difference of a call already matched on the other side (`javac` duplicating `finally` on exit paths, or `structure.py` copying a shared exit tail across branches); never matches a call absent from the other side | `222 / 223 / 489` | `1,305 / 1,308 / 3,123` | 8/8 verified |
| `enum_sugar` | `ordinal()I` / `values()[LE;` on `ACC_ENUM` types, and `[LE;.clone()Object` inside enum array copies (arbitrary `.clone()` calls are excluded) | `0 / 0 / 0` | `492 / 492 / 986` | 7/7 verified |
| `r8_constructor_inline` | `new Sub(P)` (`/* by the constructor of Super: that of Sub is not run */`) where R8 inlined `Sub.<init>(P)` at the call site and invoked ancestor `Super.<init>(P)` with identical parameters | `43 / 43 / 43` | `247 / 247 / 388` | 8/8 verified |
| `javac_nullcheck` | `Objects.requireNonNull(Object)` vs `Object.getClass()` emitted by `javac`/D8 for method-reference and inner-class receiver null checks | `32 / 32 / 46` | `224 / 224 / 256` | 8/8 verified |
| `asc_helper` | `asc_rethrow`, `AscThrows.declared`, `AscCmp.cmpl`/`cmpg`, `AscClass.of` (bounded 1-to-1 by DEX `const-class` of unnamed-package types inside named-package classes), `AscStatic.<clinit>`, `Long`/`Float`/`Double.compare` for Dalvik `cmp*` instructions, `Array.getLength`, `dispatch` default `IllegalStateException()`, and `Class.forName(T.class.getName())` bounded 1-to-1 by R8 `InitClass` bare `new-instance T` count (with no `<init>` call) | `51 / 154 / 249` | `121 / 815 / 1,244` | 8/8 verified |
| `bridge_or_twin_rename` | `ACC_BRIDGE` (`0x0040`) erased-signature pairs, synthetic inner bridges (`0x1040`), `lambda$`->`lambda_`, and strict ASC twin suffixes (`_(?:bridge\|static\|\d+)+` only) | `3 / 46 / 54` | `63 / 424 / 728` | 7/7 verified |
| `javac_implicit_super_init` | Implicit no-arg `super()` emitted by `javac` in `<init>` when R8 stripped a no-op superclass `<init>()V` call from DEX | `0 / 0 / 0` | `57 / 57 / 57` | 7/7 verified |
| `boxing` | Box/unbox `T.valueOf(prim)` and `primValue()` on the 8 `java.lang` wrapper classes | `2 / 2 / 6` | `2 / 2 / 3` | 4/4 verified |
| `try_with_resources` | `Throwable.addSuppressed(Throwable)`, Kotlin `closeFinally(Closeable,Throwable)` (including R8-renamed 2-arg static `(Closeable,Throwable)V` helpers ONLY when `.class` contains `close()V`), and `close()V` only when `close`/`closeFinally` is also present on the other side | `1 / 1 / 5` | `1 / 1 / 1` | 2/2 verified |
| `invoke_super_ancestor` | Both sides are `invoke-super` vs `invokespecial`, DEX symbolic owner `oa` is a **non-interface** ancestor class of `current_class` (default interface `Itf.super.m()` is excluded), and resolving `(name, desc)` starting from `current_class`'s direct superclass per Dalvik `invoke-super` dispatch yields the **exact same declaration** as `.class` `invokespecial` (`rd_actual == rc`) | `0 / 0 / 0` | `0 / 0 / 0` | mechanical Dalvik/JVMS |
| `pre_super_empty_init` | Dedicated `order_shifts` bucket (`stats['pre_super_empty_init_methods']`): ONLY permits `javac`'s implicit entry `super()` (`()V`) to move ahead of pre-`super()` DEX events when **every** `<init>()V` in the superclass chain up to `java/lang/Object` is mechanically verified in DEX / `.class` bytecode to execute zero instructions other than delegating `super.<init>()V` and returning (any field read/write, call, allocation, or unknown class in the chain rejects normalization and flags `order_shifts`) | `0 / 0 / 0` | `0 / 0 / 0` | mechanical bytecode chain |
| `identifier_escape` | Deterministic `util.java_name` escaping of non-Java or keyword method names (`_ۙ`, `switch_`) prior to multiset comparison | `0 / 51 / 109` | `0 / 44,361 / 368,338` | exact match |
| `anon_or_lambda_inline` | Symmetric expansion of inlined anonymous/synthetic-lambda classes (`inline.py`) into the enclosing method prior to multiset comparison | `0 / 35 / 96` | `0 / 356 / 931` | exact match |
| `lambda_desugar` | Expansion of `LambdaMetafactory` `invokedynamic` targets to `javac`'s local `ACC_SYNTHETIC` `lambda$*` body | `0 / 6 / 6` | `0 / 99 / 121` | exact match |
| `string_concat` | `StringConcatFactory` `invokedynamic` vs `StringBuilder.<init>`/`append`/`toString` only when string concatenation is present on the other side | `0 / 0 / 0` | `0 / 0 / 0` | exact/guarded |


`java_const_check.py` complements `java_invoke_check.py` by verifying per-class
`ConstantValue` attributes and per-method numeric/string constants across every
zero-error `.java` file compiled to `.class` bytecode:

```sh
python tests/java_const_check.py app.apk --classpath android.jar [--dex all]
```

It extracts DEX `static_values_off` entries and method constants (`const*`,
`const-wide*`, `const-string*`, `fill-array-data`, `*-int/lit16`, `*-int/lit8`,
`packed-switch`/`sparse-switch`) and compares them against `.class`
`ConstantValue` attributes and method bytecode (`aconst_null`,
`iconst_*`/`lconst_*`/`fconst_*`/`dconst_*`, `bipush`/`sipush`, `ldc*`, `iinc`,
non-default `tableswitch`/`lookupswitch` keys, and `StringConcatFactory`
bootstrap recipes). `float` and `double` constants are compared by exact 32/64-bit
IEEE-754 bit pattern (preserving `-0.0f`/`-0.0` and catching 1-ULP drift), and
MUTF-8 strings are compared as lossless UTF-16 code units (preserving `\u0000`
and lone surrogates `0xD800..0xDFFF`). For compile-time constant folding
(`javac_const_fold`), `_eval_dex_folded_consts` performs forward basic-block CFG
constant propagation over the method's Dalvik bytecode (tracking `const*`,
`sget*` of `ConstantValue` fields, `move*`, unary ops `0x7B..0x8F`, and binary
ops `0x90..0xE2` under exact two's-complement and IEEE-754 float32/float64
rounding, preserving `-0.0f`/`-0.0`) so only constants provably folded from the
DEX instruction stream are accepted. Both Clash (`11,615` methods, `1`
`ConstantValue` field) and MT (`--dex all`, `137,271` methods, `4,396`
`ConstantValue` fields) achieve `field_const_shifts = 0` and `const_shifts = 0`.


`java_field_type_check.py` extends the same per-method DEX vs `.class` alignment
to field accesses and type instructions:

```sh
python tests/java_field_type_check.py app.apk --classpath android.jar [--dex all]
```

It resolves every `iget*`/`iput*`/`sget*`/`sput*` vs `getfield`/`putfield`/
`getstatic`/`putstatic` pair per JVMS §5.4.3.2 along `class -> superinterfaces ->
superclass` and requires identical read/write direction, static/instance kind, and
exact resolved declaring class (`rd == rc`, rejecting subclass field hiding where
`this.x` binds to `Sub.x` instead of `((Super) this).x`), while also aligning
`new-instance`, `new-array`/`filled-new-array`, `check-cast`, `instance-of`, and
`const-class` against `new`, `newarray`/`anewarray`/`multianewarray`, `checkcast`,
`instanceof`, and `ldc Class` / `Wrapper.TYPE`. When a method contains both
DEX-only and `javac`-only `check-cast` instructions, `_count_verified_dex_upcasts`
runs forward CFG reference-type intersection over the DEX basic blocks and
strips only DEX `check-cast vA, T` instructions whose operand register `vA`
already holds `null` or a static subtype `S <= T` on all incoming paths (which
`javac` JLS §5.5 elides), preventing verified redundant upcasts from
cross-pairing with unrelated `Object` union downcasts while still catching any
non-upcast cast-target shift. Both Clash (`11,555` methods) and
MT (`--dex all`, `136,119` methods) achieve `field_shifts = 0` and `type_shifts = 0`.


`java_cfg_check.py` adds static control-flow equivalence checks and optional
differential DEX-vs-JVM bytecode execution across every compiled `.class` method:

```sh
python tests/java_cfg_check.py app.apk --classpath android.jar [--dex all] [--differential]
```

1. **Static CFG invariants** (`compare_cfg`):
   - `cond_shifts`: Compares conditional-jump domain (`INT_OR_REF`, `LONG`, `FLOAT`,
     `DOUBLE`) and kind (`EQ_NE`, `ORD`) multisets, guarding against dropped non-int
     comparison domains (`domain_lost`, after filtering block-local compile-time
     constant-folded `cmp*` operations) and single-branch `EQ_NE` <-> `ORD` mutations
     (`single_cond_kind_shift`). `Long.compare(JJ)I` is tracked symmetrically on both
     sides, and `AscCmp.cmpl`/`cmpg` maps to `FLOAT`/`DOUBLE` (`Float.compare` and
     `Double.compare` are excluded so accidental conflation with IEEE-754 `fcmp`/`dcmp`
     `-0.0`/`NaN` semantics is caught).
   - `switch_shifts`: Verifies exact integer `packed-switch`/`sparse-switch` vs
     `tableswitch`/`lookupswitch` non-default key sets (`case_keys_differ`) and checks
     that unique per-case leading side-effect events never swap case arms (`case_body_swapped`).
   - `loop_shifts`: Computes Tarjan strongly connected components (SCCs) over normal
     (non-exception) basic-block edges (`norm_succs`) and flags dropped or invented
     cyclic loops (`loop_lost` / `unexpected_loop_added`).
   - `path_shifts`: Checks cross-branch reachability over all pairs of unique
     side-effect events (`call`, `fput`, `aput`), flagging any mutually-exclusive
     sibling-branch pair in DEX (`reach(A->B) == (False, False)`) that leaks into a
     fallthrough path in `.class` (`branch_fallthrough_leak`) or any sequential
     path whose reachability reverses (`sequential_order_reversed`).
2. **Differential bytecode execution** (`compare_differential`, `--differential`):
   - Runs pure static methods on boundary vectors (`0`, `±1`, `MIN_VALUE`, `MAX_VALUE`,
     `±0.0`, `±Inf`, `NaN`, `null`/empty/populated arrays and strings) plus seeded
     PRNG inputs inside both a pure-Python Dalvik interpreter (`TinyDexInterpreter`)
     on the original DEX and OpenJDK (`AscDiffHarness`) on the `javac`-compiled
     `.class` files (with JVMS §4.7.3 `Code` attributes on non-`abstract` stub methods),
     comparing return values (exact IEEE-754 bit patterns and UTF-16 code units),
     in-place array mutations, and thrown exception classes bit-for-bit (`diff_shifts`).
   - Across all 5 pinned regression APKs (`Clash`, `Postern`, `KernelSU`, `reqable`,
     `MT2.26.4` `--dex all`: `196,260` static CFG methods, `1,416` differential methods /
     `12,822` executed test vectors), `switch_shifts = 0`, `loop_shifts = 0`, and
     `diff_shifts = 0 / 12,822`.
   - **Independent forward-oracle calibration & host ART limitation**: To rule out any
     mirrored semantic blind spot between `TinyDexInterpreter` and `dadguard`,
     `CfgCheckTests.test_tinydex_matches_openjdk_via_d8_forward_oracle` (`tests/test_cfg_check.py`)
     compiles a 12-method Java reference suite covering two's-complement `MIN_VALUE / -1`
     overflow, divide-by-zero, `int`/`long` shift-count masking (`& 31` vs `& 63`),
     JLS §5.1.3 narrowing/saturation casts (`NaN -> 0`, `±Inf -> MIN/MAX`), IEEE-754
     `cmpl-*`/`cmpg-*` (`-0.0` vs `+0.0`, `NaN`, subnormals) and `rem-float`/`rem-double`,
     array null-before-bounds exception priority (`((int[]) null)[-1]` -> `NullPointerException`
     before `ArrayIndexOutOfBoundsException` before `NegativeArraySizeException`),
     `fill-array-data`, `packed-switch`/`sparse-switch`, `try`/`catch` dispatch, and
     8-register `invoke-static/range` directly via `javac` + Google `D8` (`--debug` and
     `--release`, `--min-api 26`, zero `dadguard` involvement) and asserts `0` differential
     shifts against OpenJDK across `120+` test vectors. Note on live ART runtime testing:
     the verification host has no attached Android device (`adb devices`), emulator, or
     standalone host `dalvikvm`/ART binary, so live on-device ART execution cannot run
     in this environment; `javac -> D8 -> TinyDexInterpreter` vs `javac -> OpenJDK`
     provides the independent compiler-oracle verification of `TinyDexInterpreter`.


`decompile_stats.py` reports classes that raised, methods emitted with a
`// ASC: decompile failed` marker and classes carrying a rebuild warning.
`--dump` writes a per-class source digest, so the same command run in two
checkouts shows exactly which classes changed. `java_syntax_stats.py` parses
the output with `javac --should-stop=at=PARSE` (syntax only, needs a JDK) and
groups the errors by kind.

