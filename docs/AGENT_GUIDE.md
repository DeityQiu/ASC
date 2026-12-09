# Droid ASC Agent Guide (`droidasc mcp` & `--json`)

Droid ASC is a headless Android DEX/APK decompiler engineered for **AI reverse-engineering agents**. Unlike human-oriented GUI tools that silently drop unrepresentable bytecode (`Method not decompiled`) or require a live desktop window (`jadx-ai-mcp`), Droid ASC reports **truthful tiered bytecode fidelity** (`"verified"`, `"clean_unverified"`, or explicit synthetic/degradation flags backed by a 16-gate `javac` + bytecode/CFG/expression/polarity equivalence suite packaged directly inside `droidasc.gates` — currently catching **`67.91%`** of non-equivalent / **`67.79%`** of raw single-point semantic mutations across `4,822` 4-APK compiled mutations, **not** a formal equivalence proof) and exposes a zero-dependency **headless stdio MCP server** (`droidasc mcp <apk>`) alongside structured **`--json` CLI output**.

---

## 1. Quickstart: MCP Server vs `--json` CLI

### Persistent Headless stdio MCP Server (Recommended for Multi-Turn Agent Sessions)

```bash
droidasc mcp app.apk
# Optional: apply ProGuard/R8 mapping or saved .asc.json project renames
droidasc mcp app.apk --mapping mapping.txt --project app.apk.asc.json
```

`droidasc mcp <apk>` speaks standard JSON-RPC 2.0 over `stdin`/`stdout` (auto-detecting both `Content-Length` framing and newline-delimited JSON-RPC) and keeps DEX tables, class hierarchy, resource names, decompiled ASTs, and search cursors warm in memory.

**Context-budget & MCP client compatibility design:**
- Every `tools/call` response emits **one** compact JSON payload in `result.content[0].text` (`separators=(",", ":")`) and intentionally omits `structuredContent`. Every MCP host from `2024-11-05` through `2025-06-18` reads `content[0].text` natively, whereas emitting both `content[0].text` and `structuredContent` doubles token cost on hosts that serialize `result` and putting data only in `structuredContent` hides payloads from `2024-11-05` clients.
- `tools/list` is kept under **6 KB** (`~5.95 KB` full JSON-RPC packet) so session initialization never bloats agent context.
- All list/source tools default to **compact mode** (omitting derivable identifiers and default `false`/`"not_checked"`/`null` confidence fields); pass `verbose=true` whenever expanded per-item dictionaries are needed.

| MCP Tool | Purpose |
|---|---|
| `get_apk_summary` | Package name, SDK levels, main launcher activity, permissions, exported components, DEX count, total class count, packaged `native_libraries` (`lib/<abi>/*.so`) |
| `get_package_tree` | All packages sorted by class count (`prefix`, `offset`, `limit`) with `is_likely_library` hints for fast triage |
| `list_classes` | Paginated DEX class descriptors (`Lcom/a/B;`, plus `renamed` map if aliases exist; `prefix`, `query`, `regex`, `offset`, `limit`, `verbose`) |
| `list_methods` | Methods of `class_name` **grouped by `class_id`** (outer class first, then `inner`/`lambda` classes) in compact 1-line entries (`'name(desc)ret Lstart-end [flags]'`, `< 6 KB` on 49-method `MainActivity`), **including `[native]` / `[abstract]` modifiers and omitted DEX synthetic/compatibility bridges** (`forwards_to`), with `offset`/`limit`, `include_nested`, and `verbose=true` |
| `list_fields` | All fields of `class_name` directly from DEX (`Lpkg/Cls;->name:Type`, access flags, non-null static initializers; `verbose=true` for expanded keys) |
| `get_method_source` | Decompiled Java source of **one method** (`target="Lpkg/Cls;->name(desc)ret"` or `class_name` + `method`), exact 1-based line numbers, **auto-outlining for large (`>120`-line / `>6 KB`) methods** (returning signature, line span, `callees`, `fields`, `strings`, and 25-line preview unless `full=true`, `start_line`..`end_line`, or `match`+`regex`+`context_lines` snippet slicing is requested), and truthful tiered `confidence` (`"fidelity": "verified"` when `verify_compile=true` or cached `disk_cache` 16-gate check passes — **`67.91%` non-equiv / `67.79%` raw** 4-APK single-point mutation detection, **not** a formal equivalence proof; `"fidelity": "clean_unverified"` before `javac`+gate verification); missing methods suggest up to 5 closest candidates |
| `get_class_source` | Byte-budgeted or line-paginated class source (`class_name`, `max_bytes=24000` default so medium `<24 KB` classes return completely in **1 call**, or explicit `start_line` + `max_lines`, `include_methods=false` by default) with tiered `confidence` (`verify_compile=true` runs `javac` + all 16 gates and persists `"verified"` in `disk_cache`; **`67.91%` non-equiv** single-point mutation sensitivity, not formal proof) |
| `get_dalvik_bytecode` | Instruction-paginated ground-truth Dalvik disassembly (`offset=0`, `limit=200` by default, `target` or `class_name` + optional `method`), exact original `classesN.dex` `code_item_offset` / `insns_offset` / `insns_byte_size` / `outs_size`, complete `tries` exception handler tables (`handlers: [{type, handler_unit}]`, `catch_all_unit`), and optional `include_hex=true` (`[0xOFFSET] HEX_UNITS \| PC: opcode operands`) for binary patching |
| `find_xrefs` | **Fastest global lookup (<200 ms across 18+ DEXes — always prefer over `search_source`)**: pass `find_type` (`"method"`, `"field"`, `"type"`, `"string"`, `"extends"`, `"impl"`, `"resource"`, or `"native"`) and `value` (target string, member/type name, `"0x7f..."` / `"R.type.name"`, or optional JNI method filter), optional `class_name`, `offset`/`limit`, and `include_source_lines=true` (1-based caller Java/XML line + snippet; `"native"` also emits `jni_short_symbol` & `jni_long_symbol` for IDA/Ghidra/Frida) |
| `get_manifest` | Decoded `AndroidManifest.xml` (full XML with `max_lines`, or filtered by `component_type` + `only_exported`) |
| `get_resources` | Lookup `resources.arsc` (`ids`, `res_type`, `name`), list `res/` & `assets/` files (`list_files=true`), or decode binary XML / text resource entries (`file_path`, with optional `start_line` / `max_lines` pagination) |
| `search_source` | Pass `pattern`: DEX symbol name search (`scope="class"\|"method"\|"field"`) or on-the-fly decompiled Java grep (`scope="code"`: scope with `prefix` on large APKs; stops immediately at `limit` or `max_seconds` and caches resumable results) |
| `rename_symbol` | Persist a class/field/method rename (`target` + `new_name`) or dynamically import a ProGuard/R8 `mapping.txt` (`import_mapping="/path/to/mapping.txt"`) into `<apk>.asc.json` while keeping `class_id`/`method_id` pinned to raw DEX names |
| `set_comment` | Persist a `//` analysis note (`target` + `text`) on a class/field/method in `<apk>.asc.json` across sessions and `droidasc export` |

### One-Shot `--json` CLI Commands

Every query and annotation subcommand supports `--json` for deterministic machine parsing:

```bash
droidasc listclass app.apk --prefix com.example --limit 100 --offset 0 --json
droidasc getclass app.apk com.example.Auth --method "a(Ljava/lang/String;)Z" --json
droidasc getclass app.apk com.example.Auth --method "a(Ljava/lang/String;)Z" --dalvik --hex --json
droidasc getclass app.apk com.example.Auth --start-line 1 --max-lines 200 --verify-compile --json
droidasc findrefs app.apk method a --class com.example.Auth --source-lines --limit 50 --json
droidasc findrefs app.apk string "Bearer " --limit 50 --json
droidasc findrefs app.apk resource R.string.app_name --source-lines --json
droidasc findrefs app.apk native --json
droidasc getmanifest app.apk --component activity --exported --json
droidasc getres app.apk --id 0x7f110024 --json
droidasc getres app.apk --file res/xml/network_security_config.xml --json
droidasc grep app.apk "checkToken" --scope method --json
droidasc grep app.apk "Cipher.getInstance" --prefix com.example --json
```

---

## 2. Canonical Symbol IDs, Persistent Project Memory (`<apk>.asc.json`), & Frida Alignment

Every class, field, and method in `--json` and MCP responses carries **both** its rendered Java name (after keyword/collision escaping, `--mapping`, or `rename_symbol`) and its **immutable raw Dalvik descriptor** (the exact name ART/Dalvik uses at runtime for Frida / Xposed / JNI):

- **Class ID**: `Lcom/example/do/a;` (Java source renders `package com.example.do_; class a_` when `do` is a Java keyword or `a` collides with a root package; **always pass the raw DEX name `com.example.do.a` to Frida `Java.use(...)`**).
- **Method ID**: `Lcom/example/do/a;->b(Ljava/lang/String;I)Z` (overload-unambiguous; when R8 leaves return-type twins `b()I` and `b()Ljava/lang/String;`, Java source renames the secondary twin `b_1 /* b */`, while `method_id` and `dex_name` preserve the exact DEX name `b`).
- **Field ID**: `Lcom/example/do/a;->c:Ljava/util/ArrayList;` (Java source may render `/* c */ public ArrayList c_;`; Frida field access uses `dex_name` `"c"`).

### `rename_symbol` & `set_comment` Storage and Persistence Guarantees
1. **Where annotations are stored**: Saved atomically on disk as UTF-8 JSON at `<apk_path>.asc.json` next to the input APK/DEX (or at `--project <custom.asc.json>` if explicitly specified).
2. **Cross-session persistence**: Automatically loaded on startup by future `droidasc mcp`, `droidasc getclass`, `droidasc listclass`, `droidasc grep`, `droidasc export`, and GUI sessions. Calling `rename_symbol` with `new_name=""` (or `set_comment` with `text=""`) resets the entry.
3. **Immutable `class_id` / `method_id` / `field_id`**: Renaming a class, field, or method **never** mutates its canonical `class_id`, `field_id`, or `method_id`. Those keys remain 100% pinned to the original DEX descriptors (`Lorig/Cls;->origMethod(desc)ret`), while `java_name` / `renamed` and rendered Java source code reflect the new name. Even if a subsequent `rename_symbol` or `set_comment` targets a class using its renamed Java alias, Droid ASC resolves it back to the canonical raw DEX descriptor before writing `<apk>.asc.json`.
4. **Reflected in `droidasc export`**: Running `droidasc export app.apk -o out_dir` automatically reads `app.apk.asc.json`, emits renamed identifiers and `//` comments throughout all decompiled `.java` files, and writes renamed top-level classes under their renamed file paths (`out_dir/sources/...`).

---

## 3. Tiered Confidence Metadata Schema, 16-Gate Equivalence Coverage, & `verify_compile`

In default compact mode (`verbose=false`), `confidence` **omits all fields that hold their unremarkable default values** (`decompiled_cleanly=true`, synthetic flags `false`, `compile_status="not_checked"`, `gate_status="not_checked"`, `asc_markers=[]`). Rather than overclaiming `"exact"` before compilation, `get_method_source` and `get_class_source` report truthful **tiered `fidelity`**:

- **`"fidelity": "verified"`**: Emitted **only** when the method/class structured cleanly (zero `// ASC:` synthetic markers, zero state-machine fallbacks, zero decompile failures) **AND** actually compiled cleanly via `javac` (`compile_status == "compiled_ok"`) **AND** passed all **16** equivalence gates in `droidasc.gates` with `0` shifts (`gate_status == "verified_zero_shifts"`) — either via `verify_compile=true` in the current call or loaded in `< 0.3 ms` from the persistent user-private `disk_cache` (`kind="verify"`, keyed by APK fingerprint + decompiler/gate code hash + `(class_id, sha256(java_source))`). **Important empirical boundary**: `"verified"` is a multi-gate static bytecode/CFG check, **not** a formal proof of semantic equivalence — across `4,822` compiled single-point semantic mutations on 4 APKs (`Clash`, `KernelSU`, Java-dominant `Postern`, and `MT2.26.4`), the 16 gates currently detect **`65.24%` (`3,106 / 4,761`)** of non-equivalent mutations (**`65.16%`, `3,142 / 4,822`** raw), with lower sensitivity on `int_literal_delta` (`35.34%`) and `replace_call_arg` (`45.96%`). Always cross-check `get_dalvik_bytecode` when auditing security-critical constants or call arguments.
- **`"fidelity": "clean_unverified"`**: Default on clean structured Java (zero `// ASC:` markers, zero state-machine fallbacks, zero decompile failures) that has **not yet** been compiled by `javac` and checked by the 16 equivalence gates. Across the 4-APK full-method fidelity benchmark (`235,277` emitted methods across `Clash`, `KernelSU`, `reqable`, and `MT2.26.4`), `86.99%` of all methods already qualify as `"verified"`, while `"clean_unverified"` (`6.97%`) consists almost entirely (`99.66%`) of syntactically clean methods sharing a top-level `.java` compilation unit with a sibling method that hit an R8 erased-type `javac` error.
- **Degraded outputs (`"synthetic"`, `"degraded"`, `"failed"`)**: In compact mode, `fidelity` is omitted and exact degradation flags (`has_asc_synthetic`, `is_state_machine`, `is_partial_state_machine`, `has_overbroad_try`, `has_unstructured_locks`, `has_pre_super_statements`, `decompiled_cleanly=false`, `compile_status`, `gate_shifts`, `asc_markers`) are emitted explicitly.

Pass `verbose=true` to receive the full 13-field dictionary:

```json
{
  "fidelity": "clean_unverified",
  "decompiled_cleanly": true,
  "is_missing_abstract_stub": false,
  "has_asc_synthetic": false,
  "is_state_machine": false,
  "is_partial_state_machine": false,
  "has_overbroad_try": false,
  "has_unstructured_locks": false,
  "has_pre_super_statements": false,
  "compile_status": "not_checked",
  "gate_status": "not_checked",
  "has_gate_shifts": null,
  "asc_markers": []
}
```

- `decompiled_cleanly = false`: Method hit an internal fallback (`// ASC: decompile failed`); raw Dalvik instructions are embedded directly in the comment block (or inspectable via `get_dalvik_bytecode`).
- `is_missing_abstract_stub = true`: Concrete subclass inherited an unimplemented `abstract` method after R8 class merging (`/* not in the DEX: the class has no code for this method of <Owner>, which it would have to */` + `throw new AbstractMethodError()`).
- `has_asc_synthetic = true`: Source uses one or more `// ASC:` or `AscRethrow`/`AscThrows`/`AscCmp`/`AscStatic` constructs listed in Section 4 to preserve Dalvik execution semantics where plain Java syntax is more restrictive than DEX bytecode.
- `is_state_machine = true` / `is_partial_state_machine = true`: Irreducible multi-entry loop CFG rendered via an explicit `switch` dispatcher. Basic-block transitions match DEX control flow, though loop nesting is flattened into `case` transitions.
- `omitted_in_source` & `forwards_to`: Synthetic erasure bridges (`ACC_BRIDGE`) and redundant `kotlinc -Xjvm-default=all-compatibility` default-interface forwarding bridges are omitted from rendered `.java` text so `javac` does not reject them, **but remain indexed in `list_methods`, `get_method_source`, `get_dalvik_bytecode`, and `find_xrefs`** with `omitted_reason` and `forwards_to` (`"LTarget;->method(desc)ret"`).

### What the 16 Equivalence Gates (`droidasc.gates`) Cover — and What They Still Do NOT Cover

**Covered by `"fidelity": "verified"` (16 static bytecode/CFG/expression/scope/polarity gates between original DEX and `javac`-recompiled `.class`):**
1. **Call resolution & concat recipes (`overload`)**: Resolved target class hierarchy, method name, descriptor multiset, and `StringConcatFactory` recipe/operand sequence matching.
2. **Side-effect order (`order`)**: Execution ordering across invocations and `sput`/`iput` field writes.
3. **Call argument & receiver provenance (`provenance`)**: Intra-procedural forward dataflow provenance (`THIS`, `PARAM#i`, `IFIELD`, `SFIELD`, `CONST`, `NULL_ZERO`, `NEW`, `ARRAY_ELEM`, `CALL_RET`, `CAUGHT_EXC`, `COMPUTED`) on every receiver and argument.
4. **Exact constants (`const`, `field_const`)**: IEEE-754 float/double bit patterns (`-0.0` vs `+0.0`, 1-ULP, `NaN`), 32/64-bit integer literals, Modified UTF-8 string code units (including `\u0000` and lone surrogates), and `ConstantValue` static final fields.
5. **Field & type operations (`field`, `type`)**: Resolved `iget`/`iput`/`sget`/`sput` declaring-class identity + read/write direction, and `check-cast` / `instance-of` / `const-class` / `new-array` type descriptors.
6. **Control-flow structure (`cond`, `switch`, `loop`, `path`)**: Branch comparison domain counts (`ZERO_INT`, `INT_CMP`, `REF_NULL`, `REF_EQ`, `LONG`, `FLOAT`, `DOUBLE`), `switch` key sets, loop SCCs/nesting, and static event-before-event dominance/post-dominance path invariants.
7. **Arithmetic, bitwise, shift, & unary expressions (`arith`)**: Operator sets (`+`, `-`, `*`, `/`, `%`, `&`, `|`, `^`, `~`, `<<`, `>>`, `>>>`, unary `-`) plus **directional `(lhs, rhs)` provenance on all non-commutative ops (`SUB`, `DIV`, `REM`, `SHL`, `SHR`, `USHR`)**.
8. **Array reads/writes (`array`)**: `aget*`/`aput*` vs `*aload`/`*astore` element categories (`I32`, `W64`, `REF`, `BZ`, `C`, `S`) and `(array, index, value)` bipartite provenance.
9. **Return values (`return`)**: Return value category (`V`, `I32`, `W64`, `REF`) and reaching provenance union across all `return*` exits.
10. **Synchronization & exception scopes (`monitor`, `try`)**: `monitor-enter`/`exit` lock provenance, normal-exit balance, **critical-section protected event set (`locked_events`, JLS §17.4.4 monitor-release boundary)**, explicit `try-catch` exception hierarchies, and `try`-covered event sets.
11. **Branch polarity, exact integer bounds, & outcome correspondence (`polarity`)**: Canonicalized conditional branch operators (`<` vs `<=` via `x <= k` -> `x < k + 1`, `>` vs `>=`, `==` vs `!=`, exact integer constant thresholds `k`), operand provenance direction, and `(true_outcome, false_outcome)` correspondence across first reachable events and `return` literals/provenances.

**Empirical 16-Gate Mutation Sensitivity & Residual Blind Spots (`droidasc.gates.mutation_audit`, cross-check `get_dalvik_bytecode` when auditing low-sensitivity categories):**

Measured across **`4,822` single-point, zero-error `javac`-compiled semantic mutations** injected at deterministic seeded sites into production decompiled code across **4 diverse APKs** (`1,331` on Kotlin/R8 `Clash.apk`, `1,289` on Kotlin/R8 `KernelSU_v0.9.5_11872-release.apk`, `946` on Java-dominant `Postern_3.1.3_Apkpure.apk`, and `1,256` on a fixed seeded subset of `MT2.26.4.apk`, stratified across 12 mutation operators, with **`0` sensitivity regressions** vs pre-rule baseline `0da8687`):
- **Overall raw detection rate (all compiled mutations)**: **`67.79%` (`3,269 / 4,822`)** — **`65.21%` (`868 / 1,331`)** on `Clash.apk`, **`70.83%` (`913 / 1,289`)** on `KernelSU`, **`72.94%` (`690 / 946`)** on Java-dominant `Postern`, and **`63.54%` (`798 / 1,256`)** on `MT2.26.4` subset.
- **Non-equivalent detection rate (conservative automated equivalence exclusion via `classify_equivalent_mutation`)**: **`67.91%` (`3,231 / 4,758`, excluding `64` provably equivalent mutations)** — **`65.69%` (`854 / 1,300`, `31` equiv)** on `Clash.apk`, **`70.84%` (`899 / 1,269`, `20` equiv)** on `KernelSU`, **`72.81%` (`683 / 938`, `8` equiv)** on `Postern`, and **`63.55%` (`795 / 1,251`, `5` equiv)** on `MT2.26.4` subset. (`classify_equivalent_mutation` excludes only mathematically / JLS provably equivalent forms such as `x ± Integer.MIN_VALUE`, integer `x ± 0`, `x << 0` <-> `x >> 0`, `x & x` <-> `x | x`, non-FP integer min/max clamp `<` <-> `<=`, positive collection capacity-hint constructors, adjacent independent pure `<init>` field stores, and in-bounds local array constant initializers; context-dependent equivalences found in manual 60-item sampling `~16.7%` remain conservatively in the non-equivalent denominator.)
- **4-APK aggregate detection rate by mutation operator (Raw / Non-Equivalent)**:
  - Arithmetic/bitwise/shift operator swap `+`/`-`, `&`/`|`, `<<`/`>>` (`arith_bit_op`): **`89.04%`** (`390 / 438`) raw / **`90.70%`** (`390 / 430`, `8` equiv) non-equiv
  - Relational bounds `<` <-> `<=`, `>` <-> `>=` (`cmp_bound`): **`82.54%`** (`383 / 464`) raw / **`83.26%`** (`378 / 454`, `10` equiv) non-equiv
  - Equality `==` <-> `!=` (`cmp_eq`): **`76.24%`** (`353 / 463`) raw / **`76.24%`** (`353 / 463`) non-equiv
  - Delete standalone assignment (`delete_assign`): **`75.75%`** (`228 / 301`) raw / **`75.75%`** (`228 / 301`) non-equiv
  - Condition negation `!(cond)` (`cond_negate`): **`75.43%`** (`353 / 468`) raw / **`75.43%`** (`353 / 468`) non-equiv
  - Move statement into/out of `synchronized` (`move_sync`): **`73.68%`** (`182 / 247`) raw / **`73.68%`** (`182 / 247`) non-equiv
  - Non-commutative operand swap `-`, `/`, `%`, `<<`, `>>`, `>>>` (`swap_operands`): **`72.70%`** (`293 / 403`) raw / **`72.70%`** (`293 / 403`) non-equiv
  - Replace `return` value with same-type local (`replace_return_val`): **`69.90%`** (`288 / 412`) raw / **`69.90%`** (`288 / 412`) non-equiv
  - Move statement into/out of `try` (`move_try`): **`62.45%`** (`158 / 253`) raw / **`62.45%`** (`158 / 253`) non-equiv
  - Swap adjacent side-effecting statements (`swap_side_effects`): **`59.00%`** (`272 / 461`) raw / **`57.31%`** (`239 / 417`, `44` equiv) non-equiv
  - Replace call argument with same-type local (`replace_call_arg`): **`45.96%`** (`205 / 446`) raw / **`45.96%`** (`205 / 446`) non-equiv
  - Integer literal `±1` (`int_literal_delta`): **`35.19%`** (`164 / 466`) raw / **`35.34%`** (`164 / 464`, `2` equiv) non-equiv
- **Empirical blind-spot breakdown across all `919` undetected mutations (`503` `Clash` + `416` `KernelSU`)**:
  1. **Coarse provenance collisions (`30.3%`, `278 / 919`: `146` call-arg swaps, `72` return-var swaps, `60` operand swaps)**: Swapping two distinct locals/expressions that share the same coarse provenance category (e.g., two `CALL_RET`, two `IFIELD`, or two `COMPUTED` values).
  2. **Small / bit-mask integer constants excused as compiler sugar (`15.7%`, `144 / 919`)**: `±1` deltas on small constants (`-1..5`, coroutine state `label = 1 -> 2`, hash multipliers, or `(int)(x & 0xFFFFFFFFL)`) excused in `const_check` for boolean/comparison/dispatch folding.
  3. **Local-scalar-only branches & duplicate coroutine dispatcher arms (`15.0%`, `138 / 919`)**: Branch mutations where both arms only assign local scalars before merging into a shared post-dominator, or share identical `(RET_P, PASS)` outcome signatures in `invokeSuspend` state dispatchers.
  4. **Scope-boundary moves of field/array reads or `try-finally` blocks (`13.9%`, `128 / 919`: `62` `move_sync`, `66` `move_try`)**: `locked_events` and `try` scope checks track invocations and `iput`/`sput`/`aput` writes, but do not track `iget`/`sget`/`aget` reads (e.g. moving `v = this._value` outside `synchronized`) or `try ... finally` blocks with no explicit `catch` clause.
  5. **Partial side-effect ordering scope (`12.0%`, `110 / 919`)**: `order_shifts` tracks call and field-write sequences, but does not order `<init>` capture-field assignments, local array stores (`aput`), pure local writes, or identical-signature sibling calls (`bindLong(9, a); bindLong(10, b)`).
  6. **Per-method operator-set deduplication in `arith` (`9.1%`, `84 / 919`)**: `arith_shifts` compares the set (not multiset) of `(op, lhs_prov, rhs_prov)` per method, missing `+` <-> `-` or `&` <-> `|` when that operator already appears elsewhere in the same method with the same provenance.
  7. **Local scalar / duplicate array-element overwrite deletions (`3.9%`, `36 / 919`)** plus **uncompiled/synthetic/native methods** (`clean_unverified`, `synthetic`, `degraded`, `JNI`).

### `verify_compile=true` External Dependencies, Latency, & `pip install` Behavior

All **16 equivalence gates** and the targeted single-class APK `.class` stub generator (`droidasc.gates`) are **packaged directly inside the `droidasc` wheel** (`pip install droidasc` / `pip install .`) — `tests/` is never required at runtime. Because cold first-class `verify_compile=true` builds a 4-hop transitive multi-DEX `stubs.jar` and spawns `javac` (`~9–21 s` cold on 1–4 DEX APKs and `~36 s` on 18-DEX `weixin8080`, dropping to `~1.9–12.7 s` on warm-session subsequent classes), default calls return `"clean_unverified"` without blocking on `javac`, while every verified class is persisted in `disk_cache` (`kind="verify"`) so subsequent `get_method_source` / `get_class_source` calls (even with `verify_compile=false` across new sessions!) promote to `"verified"` in **`0.008–0.04 ms` (`< 0.1 ms`)**. Missing external JDK/SDK tools degrade gracefully without throwing exceptions:

| Verification Tier | Required Dependencies | Works in `pip install droidasc`? | Behavior When Missing |
|---|---|---|---|
| **Java syntax (`PARSE`) & self-contained pure-Java `javac` + 16-gate check** | JDK 11+ `javac` (`$JAVA_HOME/bin/javac` or `javac` on `PATH`) | **Yes (16 gates bundled in `droidasc.gates`)** | `compile_status="unavailable"`, `compile_unavailable_reason="javac not found..."` |
| **Full Android + cross-DEX targeted `stubs.jar` `javac` compilation & 16-gate equivalence check** | `javac` + Android SDK `android.jar` (`$ASC_CLASSPATH`, `$CP`, or auto-detected under `$ANDROID_HOME` / `$ANDROID_SDK_ROOT/platforms/android-*/android.jar`) | **Yes (targeted multi-DEX `stubs.jar` + all 16 gates bundled in `droidasc.gates`)** | Runs `javac --should-stop=ifNoError=PARSE` syntax check (`syntax_status="syntax_ok"` / `"syntax_error"`) and sets `compile_status="unavailable"` with explicit `compile_unavailable_reason` |

---

## 4. Complete Reference of `// ASC:` & Synthetic Bytecode Constructs

DEX bytecode (especially after Kotlin coroutines, R8 whole-program optimization, class merging, and obfuscation) routinely expresses operations that standard Java source syntax forbids. Rather than silently mutating behavior to make output "look pretty", Droid ASC emits explicit, self-documenting constructs:

1. **`// ASC: decompile failed: <Error>`**
   - **Meaning**: Structured AST recovery failed on this method. The comment block immediately lists the method's exact Dalvik instructions.
   - **Agent action**: Read the embedded Dalvik disassembly (or call `get_dalvik_bytecode`); never assume the method body is empty.

2. **`/* not in the DEX: the class has no code for this method of <Owner>, which it would have to */`** (`throw new AbstractMethodError()`)
   - **Meaning**: Concrete (non-`abstract`) class inherits an `abstract` method from `<Owner>` without implementing it in DEX — typically because R8 horizontally/vertically merged unrelated `abstract` base classes into a shared superclass (e.g. merging `ViewUtilsBase` and `TypefaceCompatBaseImpl` into `androidx.tracing.Trace`). Calling this method on this concrete subclass in ART/Dalvik throws `AbstractMethodError`. (Normal `abstract` and `native` methods never emit this comment.)

3. **`// ASC: control flow no Java statement can say, written as a state machine`** & **`// ASC: a loop here is entered at several places, which no Java loop can do; written as a switch`**
   - **Meaning**: Whole-method or localized irreducible multi-entry loop rendered as a `while (true) { switch (...) }` state machine with exact basic-block equivalence.

4. **`// ASC: a try block here also covers code the bytecode does not protect`**
   - **Meaning**: Interleaved protected/unprotected blocks jumping into a loop inside a `try` range exceeded the node-duplication budget, so `try { ... }` encloses a basic block that was outside `try_item` in DEX. Cross-check `get_dalvik_bytecode` `tries` if exact handler reachability matters.

5. **`asc_end: { ... break asc_end; }`**
   - **Meaning**: Early `return-void` inside `<clinit>` (`static { ... }`), where Java forbids `return;`.

6. **`// ASC: catches undeclared checked exception(s) thrown by bytecode`** + **`throw asc_rethrow(asc_t);`**
   - **Semantics**: JVM generic-erasure sneaky-throw helper (`throw (E) t;`). **Rethrows the exact original exception `t` unwrapped** (no `RuntimeException` wrapper is created). Ignore the outer `try/asc_rethrow` wrapper when reading business logic.

7. **`AscThrows.<IOException>declared(); // ASC: keep catch`**
   - **Semantics**: Zero-op helper call emitted solely so `javac` accepts a `catch (IOException e)` handler present in the DEX `try_item` table when R8 stripped `Throws` metadata from callees.

8. **`AscCmp.cmpl(a, b)` / `AscCmp.cmpg(a, b)`** (`static final class AscCmp`)
   - **Semantics**: Exact Dalvik `cmpl-*` / `cmpg-*` three-way float/double comparison (`-1 / 0 / +1`): treats `-0.0 == +0.0` (`0`) and returns `-1` (`cmpl`) or `+1` (`cmpg`) on `NaN`, avoiding `Float.compare(-0.0f, 0.0f) == -1` and `Float.compare(NaN, NaN) == 0` drift. (Inverted single-branch float guards likewise emit `!(a <= b)` / `!(a >= b)` to preserve `NaN` branch targets.)

9. **`// ASC: bytecode runs statement(s) before super(...)`** (or `before this(...)`)
   - **Meaning**: Bytecode executed parameter validation (`Intrinsics.checkNotNullParameter`), default-mask branches, or field writes *before* invoking `super(...)` / `this(...)`.

10. **`try { Class.forName(T.class.getName()); } catch (ClassNotFoundException asc_e) {} /* ASC: class initialization */`**
    - **Meaning**: R8 emitted a bare `new-instance vX, LT;` *without* calling `T.<init>()` (`InitClass` barrier) solely to trigger `T.<clinit>()` without allocating an object or running `<init>`.

11. **`/* by the constructor of Super: that of Cls is not run */`** & **`/* not in the DEX: the class has no such constructor, objects of it are made by that of Super */`**
    - **Meaning**: R8 instantiated `Cls` directly via `Super.<init>(...)`, bypassing or stripping `Cls.<init>`.

12. **`private static final class AscStatic { ... }`** (`/* not in the DEX: an interface has no static initialiser; this runs its <clinit> */`)
    - **Meaning**: Runs complex DEX interface `<clinit>` control flow that cannot be expressed as flat Java interface field initializers.

13. **`// ASC: parameter register reused for another type`** & **`// ASC: split mixed primitive/reference register`**
    - **Meaning**: Register allocator reused one Dalvik register across incompatible primitive and reference lifetimes; split into distinct typed Java local variables with identical dataflow.

14. **`/* final */`**, **`/* synthetic */`**, **`/* bridge */`**, **`/* origName */`**
    - **Meaning**: Preserved DEX modifiers or original DEX member names whenever Java rules required dropping `final` or escaping an identifier (`do` → `do_ /* do */`). **Always use `/* origName */` or JSON `dex_name` in Frida/JNI hooks.**

15. **`AscClass.of("<binaryName>")`** (`static final class AscClass`) & **`asc_unnamed.<Name>`**
    - **Meaning**: JLS §7.5 forbids importing unnamed-default-package types (`LFoo;`, common after R8 `-repackageclasses ""`) into a named-package compilation unit, and bare `Foo` is silently shadowed by same-package classes, enclosing inner classes, or `java.lang.*`. Unnamed-package classes themselves are exported at `sources/<Name>.java` **without** any `package` declaration so their runtime binary name (`Class.getName()`, reflection, Frida `Java.use("<Name>")`) is preserved 100% intact. Inside named packages, `AscClass.of("<binaryName>")` resolves the exact unnamed-package `Class<?>` via `Class.forName(name, false, AscClass.class.getClassLoader())` (zero `<clinit>` side effect, `javac`-compilable), while `asc_unnamed.<Name>` is a synthetic source-only disambiguator on non-`const-class` signatures (`package asc_unnamed` does not exist at runtime — always hook `<Name>` in the unnamed package).

16. **`<DirectItf>.super.m(...)`**
    - **Meaning**: Exact Java 8 default-interface method invocation (`invoke-super {this}, LItf;->m(...)`), qualified with the most specific non-redundant direct superinterface per JLS §15.12.1 / §15.12.3 so `javac` and human/AI readers never confuse it with superclass `super.m(...)`.

17. **`if (true) { // ASC: unconditional <clinit> throw wrapped for javac (JLS 14.21)`**
    - **Meaning**: D8 synthetic API-outline stub classes (`ULocale`, `LocaleList`, `PrecomputedText`, etc.) often have a `<clinit>` consisting solely of `throw new NoClassDefFoundError()`, which Java rejects under JLS §14.21 (`initializer must be able to complete normally`). Wrapping the terminal `throw` in `if (true) { ... }` satisfies JLS §14.21 while `javac` constant-folds `if (true)` to **zero branch instructions**, producing instruction-identical `.class` bytecode.

18. **Uncommented Zero-Bytecode Type-Variable Casts `((T) expr)`**
    - **Meaning**: Because Dalvik bytecode erases type variables (`T`) to their upper bound (e.g. `Object`), erased values assigned back to a generic parameter (`p_i = ((T) rhs)`), stored into `this.field = ((T) rhs)`, or passed to a generic receiver method (`this.m(((T) arg))`, `map.put(((K) k), ((V) v))`) may carry a synthesized `((T) expr)` cast without a per-site `// ASC:` comment (omitted inline to avoid clutter on high-frequency generic code). ASC synthesizes `((T) expr)` **only** when `expr`'s DEX erased type already satisfies `erasure(T)` (`|expr| <: |T|`), so `javac` (`TransTypes`) erases the cast completely at compile time and **emits zero `checkcast` bytecode instructions** (unlike real runtime `(ConcreteClass)` casts, which correspond to DEX `check-cast` or erased-interface specialization).

19. **`// ASC: DEX ACC_FINAL omitted for javac definite-assignment` + `/* final */ <Type> <field>;`**
    - **Meaning**: The raw DEX field carries `ACC_FINAL` (`0x0010`), but its initialization in `<init>` / `<clinit>` violates Java's compile-time definite-assignment rules (e.g. hotfix/AOP early `return` before `iput`, assignment inside a loop/try/helper method, or reassignment outside `<init>`). ASC omits the Java `final` keyword so `javac` accepts the declaration, preserves `/* final */` inline plus this explicit `// ASC:` marker (captured in `confidence.asc_markers`), and continues reporting `"final"` in `list_fields` directly from the ground-truth DEX `access_flags`.

20. **`/* ASC: invoke-super receiver is not this */ super.m(...)`**
    - **Meaning**: Hand-crafted/R8-merged Dalvik `invoke-super` passed a non-`this` subtype receiver (`vX != p0`, e.g. `this.delegate`), which ART/Dalvik permits when `vX`'s static type is a subtype of the current class, whereas Java `super.m(...)` syntax can only bind `this`. ASC emits `/* ASC: invoke-super receiver is not this */` (setting `has_asc_synthetic: true` and recording the marker in `confidence.asc_markers`) so agents know to inspect `get_dalvik_bytecode` for the exact receiver register.

---

## 5. Head-to-Head Comparison with `jadx-ai-mcp`

| Dimension | `jadx-ai-mcp` (v6.x + `jadx-gui`) | Droid ASC (`droidasc mcp` & `--json`) |
|---|---|---|
| **Runtime architecture** | Two-process bridge: Python FastMCP wrapper polling an HTTP plugin inside an interactive **Swing `jadx-gui` desktop window** (requires GUI display / Xvfb; cannot run headless on pure SSH/CI containers) | **Single-process headless stdio MCP server** (`droidasc mcp <apk>`, zero external dependencies, pure Python stdlib JSON-RPC 2.0 over `Content-Length` & newline framing) + deterministic one-shot `--json` CLI |
| **Startup & memory footprint on 300k-class super-apps** | `jadx-gui` indexes all DEXes eagerly into JVM heap (multi-GB RAM, tens of seconds cold load before first query) | Lazy mmap'd DEX tables (`<15 ms` session init, `<150 ms` warm `get_method_source`, `0.03 ms` cached method reads, bounded LRU AST cache) |
| **Silent decompilation failures** | Silently replaces complex methods (`326` in Clash, `3,923` in MT) with `throw new UnsupportedOperationException("Method not decompiled")` — valid Java syntax that hides the entire method body from the agent | **`0` silently dropped methods** across `>1.89M` classes; structured `confidence` object on every response + `get_dalvik_bytecode` ground-truth disassembly |
| **Bytecode behavioral equivalence** | Constructor field reordering, `Float.compare` `-0.0`/`NaN` drift, inverted `NaN` guards, exception-order inversions, and ~55–58% `javac` clean rate on R8 APKs | Verified across **16 bytecode, provenance, CFG, expression, scope, and branch-polarity gates** (`droidasc.gates`, bundled in the `pip` wheel) and **25,100 Dalvik-vs-JVM differential execution vectors (`0` shifts)**; `98.88%` (`Clash`) and `97.73%` (`MT`) `javac` zero-error rate, with truthful `"verified"` vs `"clean_unverified"` confidence tiers |
| **Cross-reference granularity & JNI/Resource parity** | `get_xrefs_to_class` / `method` / `field` (no string/inheritance/resource/native-JNI xrefs with 1-based caller source line snippets in one call) | Unified `find_xrefs` across `method`, `field`, `type`, `string`, `extends`, `impl`, **`resource`** (`0x7f...` / `R.type.name` across DEX & binary AXML), and **`native`** (`ACC_NATIVE` with mangled JNI C symbols) across all DEXes, with optional 1-based caller line + snippet (`include_source_lines=true`) |
| **Persistent agent memory & Frida/DEX-patch alignment** | In-GUI volatile renames; default `--rename-flags` mutates non-ASCII/keyword identifiers away from runtime ART names | Persistent `<apk>.asc.json` (`rename_symbol`, `import_mapping`, `set_comment`); every symbol returns rendered Java name + exact runtime Dalvik ID (`dex_name`, `Lpkg/Cls;->m(desc)ret`), and `get_dalvik_bytecode` reports original `classesN.dex` `code_item_offset` / `insns_offset`, full `tries` handlers, and `include_hex` raw instruction bytes |

---

## 6. User-Private Cross-DEX Disk Cache & Security Controls

To accelerate repeated queries and multi-session workflows on large multi-DEX APKs (`weixin8080` 18-DEX warm startup `< 30 ms`, previously verified class `"fidelity": "verified"` lookup `< 0.3 ms`), Droid ASC caches cross-DEX `Siblings`, `throws`, and per-class 16-gate `verify` results on disk under strict untrusted-input security invariants:

- **Private location & POSIX permissions**: Stored under `$DROIDASC_CACHE_DIR` (if set), else `$XDG_CACHE_HOME/droidasc` or `~/.cache/droidasc` (`%LOCALAPPDATA%\droidasc\cache` on Windows) — **never** in shared `/tmp`. Directories are created with mode `0700` and cache files with `0600`; on POSIX, symlinks (`lstat` / `O_NOFOLLOW`), foreign-UID files/directories (`st_uid != os.getuid()`), and group/world permission bits are rejected with an automatic fallback to in-memory recomputation.
- **Non-executable pure-data format**: Entries (`asc-cache-*.json.zl`) use bounded `zlib` + UTF-8 JSON with strict schema type validation (never `pickle` or `marshal`).
- **Collision-resistant & auto-invalidating keys**: Cache keys combine ZIP Central Directory CRC-32, compressed/uncompressed entry sizes, raw entry SHA-256 slices, platform API metadata, and the **SHA-256 content hash of Droid ASC's table-builder Python modules** — forged DEX header SHA-1 fields cannot collide keys, and code edits invalidate stale entries automatically.
- **Flags, environment variables, & size cap**:
  - `--no-cache` (accepted on any CLI subcommand, e.g. `droidasc export app.apk -o out/ --no-cache` or `droidasc mcp app.apk --no-cache`) or `DROIDASC_NO_CACHE=1`: disables all disk cache reads and writes.
  - `DROIDASC_CACHE_DIR=/custom/path`: overrides the cache directory.
  - `DROIDASC_CACHE_MAX_MB=256` (default `256` MB; `0` disables caching): automatically evicts oldest entries when total cache usage exceeds the budget.
  - `droidasc cache` / `droidasc cache --clear [--json]`: inspects or purges all cached entries.
