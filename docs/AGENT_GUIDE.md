# Droid ASC Agent Guide (`droidasc mcp` & `--json`)

Droid ASC is a headless Android DEX/APK decompiler engineered for **AI reverse-engineering agents**. Unlike human-oriented GUI tools that silently drop unrepresentable bytecode (`Method not decompiled`) or require a live desktop window (`jadx-ai-mcp`), Droid ASC reports **truthful tiered bytecode fidelity** (`"verified"`, `"clean_unverified"`, or explicit synthetic/degradation flags backed by a 16-gate `javac` + bytecode/CFG/expression/polarity equivalence suite packaged directly inside `droidasc.gates` — currently catching **`74.19%`** of non-equivalent / **`74.04%`** of raw single-point semantic mutations across `4,822` 4-APK compiled mutations, **not** a formal equivalence proof) and exposes a zero-dependency **headless stdio MCP server** (`droidasc mcp <apk>`) alongside structured **`--json` CLI output**.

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
| `get_method_source` | Decompiled Java source of **one method** (`target="Lpkg/Cls;->name(desc)ret"` or `class_name` + `method`), exact 1-based line numbers, **auto-outlining for large (`>120`-line / `>6 KB`) methods** (returning signature, line span, `callees`, `fields`, `strings`, and 25-line preview unless `full=true`, `start_line`..`end_line`, or `match`+`regex`+`context_lines` snippet slicing is requested), and truthful tiered `confidence` (`"fidelity": "verified"` when `verify_compile=true` or cached `disk_cache` 16-gate check passes — **`74.19%` non-equiv / `74.04%` raw** 4-APK single-point mutation detection, **not** a formal equivalence proof; `"fidelity": "clean_unverified"` before `javac`+gate verification); missing methods suggest up to 5 closest candidates |
| `get_class_source` | Byte-budgeted or line-paginated class source (`class_name`, `max_bytes=24000` default so medium `<24 KB` classes return completely in **1 call**, or explicit `start_line` + `max_lines`, `include_methods=false` by default) with tiered `confidence` (`verify_compile=true` runs `javac` + all 16 gates and persists `"verified"` in `disk_cache`; **`74.19%` non-equiv** single-point mutation sensitivity, not formal proof) |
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

- **`"fidelity": "verified"`**: Emitted **only** when the method/class structured cleanly (zero `// ASC:` synthetic markers, zero state-machine fallbacks, zero decompile failures) **AND** actually compiled cleanly via `javac` (`compile_status == "compiled_ok"`) **AND** passed all **16** equivalence gates in `droidasc.gates` with `0` shifts (`gate_status == "verified_zero_shifts"`) — either via `verify_compile=true` in the current call or loaded in `< 0.3 ms` from the persistent user-private `disk_cache` (`kind="verify"`, keyed by APK fingerprint + decompiler/gate code hash + `(class_id, sha256(java_source))`). **Important empirical boundary**: `"verified"` is a multi-gate static bytecode/CFG check, **not** a formal proof of semantic equivalence — across `4,822` compiled single-point semantic mutations on 4 APKs (`Clash`, `KernelSU`, Java-dominant `Postern`, and `MT2.26.4`), the 16 gates currently detect **`67.91%` (`3,231 / 4,758`)** of non-equivalent mutations (**`67.79%`, `3,269 / 4,822`** raw), with `int_literal_delta` at `35.34%` and `replace_call_arg` at `45.96%`. Always cross-check `get_dalvik_bytecode` when auditing security-critical constants or call arguments.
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
3. **Call argument & receiver provenance (`provenance`)**: Intra-procedural forward dataflow provenance down to definition-site granularity (`THIS`, `PARAM#i`, `IFIELD(decl_cls->field)`, `SFIELD(decl_cls->field)`, `CONST`, `NULL_ZERO`, `NEW`, `ARRAY_ELEM(arr[idx])`, `CALL_RET(callee/arity#ord)`, `CAUGHT_EXC`, depth-2 `COMPUTED(op,lhs,rhs)`) with 1-to-1 bipartite call-site argument-tuple matching across sibling calls.
4. **Exact constants (`const`, `field_const`)**: IEEE-754 float/double bit patterns (`-0.0` vs `+0.0`, 1-ULP, `NaN`), 32/64-bit integer literals, Modified UTF-8 string code units (including `\u0000` and lone surrogates), and `ConstantValue` static final fields.
5. **Field & type operations (`field`, `type`)**: Resolved `iget`/`iput`/`sget`/`sput` declaring-class identity + read/write direction, and `check-cast` / `instance-of` / `const-class` / `new-array` type descriptors.
6. **Control-flow structure (`cond`, `switch`, `loop`, `path`)**: Branch comparison domain counts (`ZERO_INT`, `INT_CMP`, `REF_NULL`, `REF_EQ`, `LONG`, `FLOAT`, `DOUBLE`), `switch` key sets, loop SCCs/nesting, and static event-before-event dominance/post-dominance path invariants.
7. **Arithmetic, bitwise, shift, & unary expressions (`arith`)**: Per-operator multisets (`+`, `-`, `*`, `/`, `%`, `&`, `|`, `^`, `~`, `<<`, `>>`, `>>>`, unary `-`), 1-to-1 bipartite operand provenance matching (directional on `SUB`, `DIV`, `REM`, `SHL`, `SHR`, `USHR`), and reverse provenance coverage on duplicated tails.
8. **Array reads/writes (`array`)**: `aget*`/`aput*` vs `*aload`/`*astore` element-category multisets (`I32`, `W64`, `REF`, `BZ`, `C`, `S`), `(array, index, value)` 1-to-1 bipartite provenance, and reverse coverage on duplicated tails.
9. **Return values (`return`)**: Return value category (`V`, `I32`, `W64`, `REF`) and per-return-site bidirectional definition-site provenance coverage across all `return*` exits.
10. **Synchronization & exception scopes (`monitor`, `try`)**: `monitor-enter`/`exit` lock provenance, normal-exit balance, **critical-section protected event set (`locked_events`, JLS §17.4.4 monitor-release boundary)**, `monitor_breakdown` separating real `structured_shift` bugs from `degraded_presence` (`// monitor-` fallbacks), explicit `try-catch` exception hierarchies, and `try`-covered event sets.
11. **Branch polarity, exact integer bounds, & outcome correspondence (`polarity`)**: Canonicalized conditional branch operators (`<` vs `<=` via `x <= k` -> `x < k + 1`, `>` vs `>=`, `==` vs `!=`, exact integer constant thresholds `k`), operand provenance direction, and `(true_outcome, false_outcome)` correspondence across first reachable events and `return` literals/provenances.

**Empirical 16-Gate Mutation Sensitivity & Residual Blind Spots (`droidasc.gates.mutation_audit`, cross-check `get_dalvik_bytecode` when auditing low-sensitivity categories):**

Measured across **`4,822` single-point, zero-error `javac`-compiled semantic mutations** injected at deterministic seeded sites into production decompiled code across **4 diverse APKs** (`1,331` on Kotlin/R8 `Clash.apk`, `1,289` on Kotlin/R8 `KernelSU_v0.9.5_11872-release.apk`, `946` on Java-dominant `Postern_3.1.3_Apkpure.apk`, and `1,256` on a fixed seeded subset of `MT2.26.4.apk`, stratified across 12 mutation operators, with **`0` sensitivity regressions** vs pre-rule baseline `0da8687`):
- **Overall raw detection rate (all compiled mutations)**: **`74.04%` (`3,570 / 4,822`)** — **`70.85%` (`943 / 1,331`)** on `Clash.apk`, **`78.90%` (`1,017 / 1,289`)** on `KernelSU`, **`77.48%` (`733 / 946`)** on Java-dominant `Postern`, and **`69.82%` (`877 / 1,256`)** on `MT2.26.4` subset.
- **Non-equivalent detection rate (conservative automated equivalence exclusion via `classify_equivalent_mutation`)**: **`74.19%` (`3,530 / 4,758`, excluding `64` provably equivalent mutations)** — **`71.38%` (`928 / 1,300`, `31` equiv)** on `Clash.apk`, **`78.96%` (`1,002 / 1,269`, `20` equiv)** on `KernelSU`, **`77.40%` (`726 / 938`, `8` equiv)** on `Postern`, and **`69.86%` (`874 / 1,251`, `5` equiv)** on `MT2.26.4` subset. (`classify_equivalent_mutation` excludes only mathematically / JLS provably equivalent forms such as `x ± Integer.MIN_VALUE`, integer `x ± 0`, `x << 0` <-> `x >> 0`, `x & x` <-> `x | x`, non-FP integer min/max clamp `<` <-> `<=`, positive collection capacity-hint constructors, adjacent independent pure `<init>` field stores, and in-bounds local array constant initializers; context-dependent equivalences found in manual 60-item sampling `~16.7%` remain conservatively in the non-equivalent denominator.)
- **4-APK aggregate detection rate by mutation operator (Raw / Non-Equivalent)**:
  - Arithmetic/bitwise/shift operator swap `+`/`-`, `&`/`|`, `<<`/`>>` (`arith_bit_op`): **`89.27%`** (`391 / 438`) raw / **`90.93%`** (`391 / 430`, `8` equiv) non-equiv
  - Relational bounds `<` <-> `<=`, `>` <-> `>=` (`cmp_bound`): **`85.34%`** (`396 / 464`) raw / **`85.68%`** (`389 / 454`, `10` equiv) non-equiv
  - Replace `return` value with same-type local (`replace_return_val`): **`84.47%`** (`348 / 412`) raw / **`84.47%`** (`348 / 412`) non-equiv
  - Non-commutative operand swap `-`, `/`, `%`, `<<`, `>>`, `>>>` (`swap_operands`): **`81.39%`** (`328 / 403`) raw / **`81.39%`** (`328 / 403`) non-equiv
  - Replace call argument with same-type local (`replace_call_arg`): **`79.60%`** (`355 / 446`) raw / **`79.60%`** (`355 / 446`) non-equiv
  - Delete standalone assignment (`delete_assign`): **`78.74%`** (`237 / 301`) raw / **`78.74%`** (`237 / 301`) non-equiv
  - Equality `==` <-> `!=` (`cmp_eq`): **`77.97%`** (`361 / 463`) raw / **`77.97%`** (`361 / 463`) non-equiv
  - Condition negation `!(cond)` (`cond_negate`): **`77.14%`** (`361 / 468`) raw / **`77.14%`** (`361 / 468`) non-equiv
  - Move statement into/out of `synchronized` (`move_sync`): **`73.68%`** (`182 / 247`) raw / **`73.68%`** (`182 / 247`) non-equiv
  - Move statement into/out of `try` (`move_try`): **`62.45%`** (`158 / 253`) raw / **`62.45%`** (`158 / 253`) non-equiv
  - Swap adjacent side-effecting statements (`swap_side_effects`): **`59.22%`** (`273 / 461`) raw / **`57.55%`** (`240 / 417`, `44` equiv) non-equiv
  - Integer literal `±1` (`int_literal_delta`): **`38.63%`** (`180 / 466`) raw / **`38.79%`** (`180 / 464`, `2` equiv) non-equiv
