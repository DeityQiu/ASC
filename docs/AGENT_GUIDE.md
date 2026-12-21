# Droid ASC Agent Guide (`droidasc mcp` & `--json`)

Droid ASC decompiles Android DEX and APK files. Run the headless stdio MCP server with `droidasc mcp <apk>` or pass `--json` to the CLI. The `confidence` object distinguishes verified output, clean but unchecked source, synthetic constructs and degraded output. The 16 checks in `droidasc.gates` detected **`91.78%`** of the mutations remaining after equivalence filtering and **`90.83%`** of all `4,822` compiled mutations in the four-APK benchmark. A passing result can still contain semantic errors.

---

## 1. Quickstart: MCP Server vs `--json` CLI

### Persistent Headless stdio MCP Server (Recommended for Multi-Turn Agent Sessions)

```bash
droidasc mcp app.apk
# Optional: apply ProGuard/R8 mapping or saved .asc.json project renames
droidasc mcp app.apk --mapping mapping.txt --project app.apk.asc.json
```

`droidasc mcp <apk>` speaks standard JSON-RPC 2.0 over `stdin`/`stdout` (auto-detecting both `Content-Length` framing and newline-delimited JSON-RPC) and keeps DEX tables, class hierarchy, resource names, decompiled ASTs, and search cursors warm in memory.

`initialize` answers `serverInfo.version` as `<package version>+g<git short hash>` (`0.1.1.post5+g0563f06`; `.dirty` follows when tracked files differ from that commit, and an installed package without a git checkout reports the package version alone), so a remote deployment can be checked against the commit it is meant to run.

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
| `list_fields` | All fields of `class_name` directly from DEX (`Lpkg/Cls;->name:Type`, access flags, non-null static initializers; `verbose=true` for expanded keys; `warnings` holds the `// ASC:` lines of Section 4.1 when part of the class could not be read from the DEX) |
| `get_method_source` | Request one method by `target="Lpkg/Cls;->name(desc)ret"` or by `class_name` and `method`. Line numbers start at 1. Methods over 120 lines or 6 KB default to a signature, line range, `callees`, `fields`, `strings` and a 25-line preview. Use `full=true`, a `start_line` to `end_line` range, or `match` with `regex` and `context_lines` for a snippet. A missing method returns up to five suggestions. `confidence` includes the result of `verify_compile=true` or a cached check. Benchmark sensitivity was `91.78%` after filtering and `90.83%` overall. |
| `get_class_source` | Request `class_name` with a byte budget (default `max_bytes=24000`) or paginate with `start_line` and `max_lines`. The default is `include_methods=false`. Use `verify_compile=true` for javac and 16 gate checks. The result is cached in `disk_cache` and reflected in `confidence`. The checks detected `91.78%` of the filtered mutations and `90.83%` overall. |
| `get_dalvik_bytecode` | Instruction-paginated ground-truth Dalvik disassembly (`offset=0`, `limit=200` by default, `target` or `class_name` + optional `method`), exact original `classesN.dex` `code_item_offset` / `insns_offset` / `insns_byte_size` / `outs_size`, complete `tries` exception handler tables (`handlers: [{type, handler_unit}]`, `catch_all_unit`), and optional `include_hex=true` (`[0xOFFSET] HEX_UNITS \| PC: opcode operands`) for binary patching; `warnings` holds the `// ASC:` lines of Section 4.1 when part of the class could not be read from the DEX |
| `find_xrefs` | **Fastest global lookup (<200 ms across 18+ DEXes — always prefer over `search_source`)**: pass `find_type` (`"method"`, `"field"`, `"type"`, `"string"`, `"extends"`, `"impl"`, `"resource"`, or `"native"`) and `value` (target string, member/type name, `"0x7f..."` / `"R.type.name"`, or optional JNI method filter), optional `class_name`, `offset`/`limit`, and `include_source_lines=true` (1-based caller Java/XML line + snippet; `"native"` lists each `ACC_NATIVE` method as `method_id`, `access` and `jni_short_symbol` for IDA/Ghidra/Frida; `jni_long_symbol` is added where the linker needs it, i.e. when the class has two native methods of that name, and always with `verbose=true`, which also restores `class_id`/`owner`/`matched`) |
| | **`find_xrefs` result shape.** By default a `method`/`field`/`string`/`type` query returns **one row per referring owner**: `{"owner": "Lpkg/Cls;->m()V", "count": 3}` (`count` = uses inside that owner; it is present when the query names one exact target, i.e. a full `Lcls;->name(desc)ret` / `Lcls;->name:Type` ID). A `matched` target or `dex_entry` that every row shares is given once next to `results` instead of in each row. `total`, `offset` and `next_offset` count rows. `include_source_lines=true` or `verbose=true` switches to one row per occurrence (`occurrence` index, plus `line`/`column`/`line_text` or `owner_kind`/`owner_class_id`). **Zero hits** on a class-scoped member query add `target_found`: `true` = the member exists (defined or referenced somewhere in the DEX files) and simply has no user; `false` = no DEX defines or refers to it, and `candidates` lists up to five closest member IDs of that class. |
| `get_manifest` | Decoded `AndroidManifest.xml` (full XML with `max_lines`, or filtered by `component_type` + `only_exported`) |
| `get_resources` | Lookup `resources.arsc` (`ids`, `res_type`, `name`; each entry carries its default-configuration `value`, and a `name` nothing matches returns up to five closest `candidates` as `type/name`), list `res/` & `assets/` files (`list_files=true`), or decode binary XML / text resource entries (`file_path`, with optional `start_line` / `max_lines` pagination) |
| `search_source` | Pass `pattern`: DEX symbol name search (`scope="class"\|"method"\|"field"`) or on-the-fly decompiled Java grep (`scope="code"`; stops at `limit` matching classes or after `max_seconds`, default 15). **Continuing a code search:** a response reports the matches found so far (`total`, exact only when `total_is_exact=true`) and how far the scan got (`scanned_classes` of `candidate_classes`). While the scan is unfinished the response carries **`resume_token`** and no `next_offset`: call again with the same `pattern`/`prefix`/`regex`/`ignore_case`/`context`/`names_only` plus that token and the scan goes on where it stopped, returning the matches that follow the ones already returned. Repeat until `total_is_exact=true`. `offset`/`next_offset` only page through the matches of a finished scan. A token is refused when it belongs to another search, and expires when the server no longer holds that search (it keeps the last 32 per session; none survive a restart, `rename_symbol` or `set_comment`): start again without it. **Prefilter:** before decompiling anything, a code search asks the DEX which classes can contain the pattern at all (string pool, type/method/field references, annotations, debug names, plus the classes that use or extend those) and decompiles only these: `candidate_classes` of `classes_in_scope`, the classes that name the text themselves first. The result is the one a full scan gives; only the cost changes (MT Manager, 28,523 classes: `AES/CBC/PKCS5Padding` 219 classes, 6 s, complete). `prefilter` in the response says what happened: a list of the lower-case parts of the pattern that were looked up, or `"off: <reason>"` when every class in scope is scanned as before — the pattern is made only of text the decompiler writes itself (`return`, `this`, `v0`), numbers, parts shorter than 3 characters, resource or renamed names, names of exception types (`throws` clauses are inferred across the whole program), or it is a regex with no literal text every match must contain (`foo\|bar`, `\w+\(`). Two words joined only by `-`, `/`, `:` or `#` (`Content-Length`, `text/plain`, `https://host`) are looked up together as one piece of a DEX string even when each word alone would be given up on, because the decompiler never writes those between two things of its own. For a regex put a required literal in it (`getPackageInfo\(.*, 64\)`) to get the prefilter; when it is off, set `prefix`. |
| `rename_symbol` | Persist a class/field/method rename (`target` + `new_name`) or dynamically import a ProGuard/R8 `mapping.txt` (`import_mapping="/path/to/mapping.txt"`) into `<apk>.asc.json` while keeping `class_id`/`method_id` pinned to raw DEX names |
| `set_comment` | Persist a `//` analysis note (`target` + `text`) on a class/field/method in `<apk>.asc.json` across sessions and `droidasc export` |

### Cancelling, Progress, and How Long a Call Can Take

The server is one process with **one thread**: it reads a request, runs it, writes the answer, then reads the next. A request sent while another runs waits for it; nothing runs concurrently, and a quick `find_xrefs` sent behind a slow call is answered only after that call. (Tool calls are not moved to a worker thread: the decompiler keeps per-run state in module globals, and its process pools may only `fork` from a single-threaded process.)

What a client can do about a slow call:

- **`notifications/cancelled`** with `params.requestId`. A request that has **not started** (it is waiting behind another) is dropped. A running **`search_source(scope="code")`** stops once the classes being decompiled at that moment are done (typically within 0.1 s; a single very large class can take a few seconds) and keeps what it has scanned, so the same search called again goes on from there. As the protocol asks, a cancelled request gets **no response**. Every other tool runs to completion once started (see the table: they are bounded), and so do the first ~2 s of a code search on a very large APK (reading the DEX indexes). A cancellation for a request that is finished or unknown is ignored.
- **`notifications/progress`**: send `_meta.progressToken` with a `tools/call` of `search_source(scope="code")` and the server reports `progress` (classes scanned) of `total` (classes to scan) about once a second.
- **`max_seconds`** on `search_source` (default 15) bounds a code search without cancelling; the answer then carries a `resume_token`. The bound holds whether or not the search is prefiltered and for any `--threads`: with more than one thread the classes are decompiled by worker processes two at a time and taken in order, so `scanned_classes` is always the number of candidates really searched, and the call overruns `max_seconds` by at most the batches in progress (Clash, `--threads 2`, `max_seconds=3`: 3.0–3.8 s per call).
- On **Windows** the server cannot look at its input while a tool runs: a cancellation is read after the running call has answered (it still drops requests that have not started).

Longest observed time per tool, on a 28,523-class APK (MT Manager 2.26.4, 18 DEX files) with an empty cache and `--threads 2`; later calls on the same class or method are served from the session and disk caches in milliseconds:

| Tool | Slowest call measured | Time | What bounds it |
|---|---|---|---|
| `get_apk_summary`, `get_manifest`, `get_package_tree`, `list_classes`, `list_fields`, `get_dalvik_bytecode` | any | ≤ 0.15 s | DEX/manifest tables only |
| `get_resources` | 0-hit `name` (searches for near names) | 0.1 s | resource table size |
| `find_xrefs` | `method` by regex over all DEX files | 0.9 s | DEX size; 0.2–0.3 s for a plain name |
| `find_xrefs` + `include_source_lines` | 50 rows | 1.4 s | decompiles the classes of the page (`limit`) |
| `search_source` `scope=class\|method\|field` | `method`, 3-letter pattern | 0.9 s | DEX tables only |
| `list_methods` | largest class (84 methods, 58,619 code units), first call | 6.5 s | decompiles the class for line ranges; 0.1 s afterwards |
| Class source (`get_class_source`) | same class, first call | 3–7 s | size of the one class |
| Method source (`get_method_source`) | 19,994-code-unit `<clinit>` | 1.2 s | size of the enclosing class |
| Either source tool + `verify_compile=true` | 57,789-code-unit class | 21–24 s | the 16 gates over the class, cached on disk afterwards |
| `search_source` `scope=code` | pattern the prefilter cannot narrow | `max_seconds` (15) + the classes in progress (≈ 1 s, a few s at worst) | `max_seconds`; cancellable |
| `rename_symbol`, `set_comment` | any | ≤ 0.01 s | they drop the source caches: the next source call on a class decompiles it again |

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

- **Class ID**: `Lcom/example/do/a;` (Java source renders `package com.example.do_; class a_` when `do` is a Java keyword or `a` collides with a root package; **always pass the raw DEX name `com.example.do.a` to Frida `Java.use(...)`**). When an APK mixes default-package classes with named packages, Java source displays default-package classes under the synthetic `package asc_unnamed;` (`asc_unnamed.x`) so named-package callers compile, while all MCP queries (`Lx;`, `Lx;->m()V`), `find_xrefs`, `search_source`, `<apk>.asc.json` project renames, and reflection string literals (`Class.forName("x")`) always keep the original raw DEX descriptors and names.
- **Short class names**: every `class_name` argument (and the class part of a `target` in the read-only tools) also takes a class without its package: `HeadersReader`, `http1.HeadersReader`, `Outer.Inner`, `Inner`. A name that exactly one class of the APK has is resolved and the result starts with `resolved_class_id` (`"Lokhttp3/internal/http1/HeadersReader;"`); a name several classes have is an error that lists up to five candidate class IDs and the number of matches, and an unknown name lists the closest class IDs. `rename_symbol` and `set_comment` write to the project file and take full names only.
- **Method ID**: `Lcom/example/do/a;->b(Ljava/lang/String;I)Z` (overload-unambiguous; when R8 leaves return-type twins `b()I` and `b()Ljava/lang/String;`, Java source renames the secondary twin `b_1 /* b */`, while `method_id` and `dex_name` preserve the exact DEX name `b`).
- **Field ID**: `Lcom/example/do/a;->c:Ljava/util/ArrayList;` (Java source may render `/* c */ public ArrayList c_;`; Frida field access uses `dex_name` `"c"`).

### `rename_symbol` & `set_comment` Storage and Persistence Guarantees
1. **Where annotations are stored**: Saved atomically on disk as UTF-8 JSON at `<apk_path>.asc.json` next to the input APK/DEX (or at `--project <custom.asc.json>` if explicitly specified).
2. **Cross-session persistence**: Automatically loaded on startup by future `droidasc mcp`, `droidasc getclass`, `droidasc listclass`, `droidasc grep`, `droidasc export`, and GUI sessions. Calling `rename_symbol` with `new_name=""` (or `set_comment` with `text=""`) resets the entry.
3. **Immutable `class_id` / `method_id` / `field_id`**: Renaming a class, field, or method **never** mutates its canonical `class_id`, `field_id`, or `method_id`. Those keys remain 100% pinned to the original DEX descriptors (`Lorig/Cls;->origMethod(desc)ret`), while `java_name` / `renamed` and rendered Java source code reflect the new name. Even if a subsequent `rename_symbol` or `set_comment` targets a class using its renamed Java alias, Droid ASC resolves it back to the canonical raw DEX descriptor before writing `<apk>.asc.json`.
4. **Reflected in `droidasc export`**: Running `droidasc export app.apk -o out_dir` automatically reads `app.apk.asc.json`, emits renamed identifiers and `//` comments throughout all decompiled `.java` files, and writes renamed top-level classes under their renamed file paths (`out_dir/sources/...`).

---

## 3. Tiered Confidence Metadata Schema, 16-Gate Equivalence Coverage, & `verify_compile`

In default compact mode (`verbose=false`), `confidence` **omits all fields that hold their unremarkable default values** (`decompiled_cleanly=true`, synthetic flags `false`, `compile_status="not_checked"`, `gate_status="not_checked"`, `asc_markers=[]`) but **always carries `fidelity`**, whose value is one of exactly six tiers (`verified`, `verified_synthetic`, `clean_unverified`, `synthetic`, `degraded`, `failed`): a `confidence` object of `get_method_source` or `get_class_source` without `fidelity` does not exist, so an agent never has to guess whether a missing key means unverified, degraded or synthetic. Rather than overclaiming `"exact"` before compilation, both tools report truthful **tiered `fidelity`**:

- **`"fidelity": "verified"`** requires clean structuring without synthetic markers or state machines, successful javac compilation (`compiled_ok`) and zero shifts across 16 gates (`verified_zero_shifts`). Use `verify_compile=true` to request a check. A matching `disk_cache` record can supply the result. The key includes the APK fingerprint, code hash, class ID and source hash. The 16 gates check compiled bytecode and control flow. A clean result still permits semantic errors. Across the four-APK benchmark they detect **`91.78%` (`4,333 / 4,721`)** of the mutations left after equivalence filtering and **`90.83%` (`4,380 / 4,822`)** overall. Sensitivity after filtering is `94.83%` for `int_literal_delta` and `82.96%` for `replace_call_arg`. Check the original instructions with `get_dalvik_bytecode` when precise arguments, constants or exception boundaries matter.
- **`"fidelity": "verified_synthetic"`** means the output uses an explicit `// ASC:` synthetic construct (such as pre-super statements, `asc_rethrow`, `AscCmp`, `asc_unnamed`, or a state machine, with no unstructured lock comments), **and** passed `javac` compilation (`compiled_ok`) with zero shifts across all 16 gates (`verified_zero_shifts`). Unverified synthetic outputs remain `"synthetic"` (never promoted without gate verification); synthetic outputs that fail compilation or trigger any gate shift drop to `"degraded"`.
- **`"fidelity": "clean_unverified"`** means the source has no reported fallback or synthetic marker, but compilation or the gate checks are still unconfirmed. A sibling in the same top-level Java file can prevent compilation. See [measured method counts by APK](measurements/apk-stages.tsv) for the separate emitted and concrete method totals.
- **Unverified synthetic & degraded outputs (`"synthetic"`, `"degraded"`, `"failed"`)**: In compact mode `fidelity` names the tier and the exact flags that explain it (`has_unreadable_dex_data`, `has_asc_synthetic`, `is_state_machine`, `is_partial_state_machine`, `has_overbroad_try`, `has_unstructured_locks`, `has_native_constructor`, `has_pre_super_statements`, `decompiled_cleanly=false`, `compile_status`, `gate_shifts`, `asc_markers`) follow it. Compact `gate_shifts` lists **only the gates that reported a shift** (`{"order": 2, "try": 1}`); after a clean verification the key is absent and `gate_status="verified_zero_shifts"`, `has_gate_shifts=false` and `gate_compared_methods` say the rest. `verbose=true` lists all gates with their counts, zeros included. A class or method that an earlier `verify_compile` (this session or the disk cache) already checked reports the promoted tier (`verified` / `verified_synthetic`) on every later call, with or without `verify_compile`. `list_methods` lines carry the flags only (`[pre_super]`, `[state_machine]`, ...): ask `get_method_source` for the tier.

Pass `verbose=true` to receive the full 15-field dictionary:

```json
{
  "fidelity": "clean_unverified",
  "decompiled_cleanly": true,
  "has_unreadable_dex_data": false,
  "is_missing_abstract_stub": false,
  "has_asc_synthetic": false,
  "is_state_machine": false,
  "is_partial_state_machine": false,
  "has_overbroad_try": false,
  "has_unstructured_locks": false,
  "has_native_constructor": false,
  "has_pre_super_statements": false,
  "compile_status": "not_checked",
  "gate_status": "not_checked",
  "has_gate_shifts": null,
  "asc_markers": []
}
```

- `decompiled_cleanly = false`: Method hit an internal fallback (`// ASC: decompile failed`); raw Dalvik instructions are embedded directly in the comment block (or inspectable via `get_dalvik_bytecode`).
- `has_unreadable_dex_data = true`: Part of the class could not be read from the DEX and is missing from the source (`// ASC: DEX data unreadable:` or `// ASC: method body unreadable:` at the top of the class, Section 4.1); always reports `fidelity = "degraded"` for the class. A method named by `// ASC: method body unreadable:` reports `decompiled_cleanly = false` and `fidelity = "failed"`; a method that lost only its try blocks reports `"degraded"`; the other methods of the class keep their own tier. `// ASC: debug info unreadable:` sets no flag and changes no tier: it is listed in `asc_markers` only.
- `has_native_constructor = true`: DEX declared an `ACC_NATIVE <init>` method (`// ASC: DEX ACC_NATIVE constructor; Java forbids native <init>, body is a non-equivalent compile placeholder`); always reports `fidelity = "degraded"` even when `javac` compiles cleanly, and equivalence gates skip the no-code native constructor (`compared_methods` excludes it).
- `is_missing_abstract_stub = true`: Concrete subclass inherited an unimplemented `abstract` method after R8 class merging (`/* not in the DEX: the class has no code for this method of <Owner>, which it would have to */` + `throw new AbstractMethodError()`).
- `has_asc_synthetic = true`: Source uses one or more `// ASC:` or `AscRethrow`/`AscThrows`/`AscCmp`/`AscStatic` constructs listed in Section 4 to preserve Dalvik execution semantics where plain Java syntax is more restrictive than DEX bytecode.
- `is_state_machine = true` / `is_partial_state_machine = true`: Irreducible multi-entry loop CFG rendered via an explicit `switch` dispatcher. Basic-block transitions match DEX control flow, though loop nesting is flattened into `case` transitions.
- `omitted_in_source` & `forwards_to`: Synthetic erasure bridges (`ACC_BRIDGE`) and redundant `kotlinc -Xjvm-default=all-compatibility` default-interface forwarding bridges are omitted from rendered `.java` text so `javac` does not reject them, **but remain indexed in `list_methods`, `get_method_source`, `get_dalvik_bytecode`, and `find_xrefs`** with `omitted_reason` and `forwards_to` (`"LTarget;->method(desc)ret"`).

### What the 16 Equivalence Gates (`droidasc.gates`) Cover — and What They Still Do NOT Cover

**Covered by `"fidelity": "verified"` (16 static bytecode/CFG/expression/scope/polarity gates between original DEX and `javac`-recompiled `.class`):**
1. **Calls** (`overload`, `missing_or_extra`) track resolved owners, descriptors, missing or extra calls and `StringConcatFactory` recipes. A uniquely matched anonymous class can be tracked through its enclosing method even when javac changes its number.
2. **Side-effect order** (`order`) tracks calls, field writes and reads of fields, array elements and array length. The checks compare order within matched blocks and distinguish repeated calls when the receivers or arguments identify the sites.
3. **Call argument & receiver provenance (`provenance`)**: Intra-procedural forward dataflow provenance down to definition-site granularity (`THIS`, `PARAM#i`, `IFIELD(decl_cls->field)`, `SFIELD(decl_cls->field)`, `CONST`, `NULL_ZERO`, `NEW`, `ARRAY_ELEM(arr[idx])`, `CALL_RET(callee/arity#ord)`, `CAUGHT_EXC`, depth-2 `COMPUTED(op,lhs,rhs)`) with 1-to-1 bipartite call-site argument-tuple matching across sibling calls.
4. **Constants** (`const`, `field_const`) compare IEEE-754 bit patterns, 32-bit and 64-bit literals, Modified UTF-8 code units and `ConstantValue` attributes. The gates also compare integer and mask values at their uses where the operands can be traced.
5. **Field & type operations (`field`, `type`)**: Resolved `iget`/`iput`/`sget`/`sput` declaring-class identity + read/write direction, and `check-cast` / `instance-of` / `const-class` / `new-array` type descriptors.
6. **Control-flow structure (`cond`, `switch`, `loop`, `path`)**: Branch comparison domain counts (`ZERO_INT`, `INT_CMP`, `REF_NULL`, `REF_EQ`, `LONG`, `FLOAT`, `DOUBLE`), `switch` key sets, loop SCCs/nesting, and static event-before-event dominance/post-dominance path invariants.
7. **Arithmetic, bitwise, shift, & unary expressions (`arith`)**: Per-operator multisets (`+`, `-`, `*`, `/`, `%`, `&`, `|`, `^`, `~`, `<<`, `>>`, `>>>`, unary `-`), 1-to-1 bipartite operand provenance matching (directional on `SUB`, `DIV`, `REM`, `SHL`, `SHR`, `USHR`), and reverse provenance coverage on duplicated tails.
8. The **array check** (`array`) compares element categories, access counts and the sources of references, indices and stored values. It also checks the minimum number of initializer writes and their order within one allocation and block.
9. **Return values (`return`)**: Return value category (`V`, `I32`, `W64`, `REF`) and per-return-site bidirectional definition-site provenance coverage across all `return*` exits.
10. **Synchronization and exception scopes** (`monitor`, `try`) compare lock identity, release balance and the lock depth and exception coverage of repeated operations. `monitor_breakdown` distinguishes a discrepancy in structured code (`structured_shift`) from an unresolved lock (`degraded_presence`). Check the original paths for each reported discrepancy. The breakdown counts gate findings. Read `has_unstructured_locks` separately, even when the monitor gate reports zero. A `// monitor-enter(...)` or `// monitor-exit(...)` fallback leaves an operation unimplemented. The verbose result reports `degraded` even when the surrounding state machine compiles. A decompilation failure still reports `failed`. The compact result keeps the flag.
11. **Branch polarity** (`polarity`) compares predicates and exact integer bounds with their true and false outcomes. Evidence can include live local writes, coroutine labels, the first observable action on a path and values at returns.

### How often the 16 gates detected compiled mutations

The benchmark covers **`4,822`** single-site changes that compiled with javac. It uses the same mutation IDs as `c62d350` across Clash, KernelSU, Postern and a fixed MT2.26.4 subset. Each mutated compilation unit is compared with its own unmodified result. A new finding counts as detection. All previously detected IDs stayed detected. The [per-stage data](measurements/mutation-stages.tsv) include both denominators and per-operator counts. The [ID changes](measurements/mutation-transitions.tsv) separate corrected file attribution from gate changes.

The filter uses `classify_equivalent_mutation` on the fixed sites. It excluded 101 provably equivalent changes (64 prior + 37 `move_try` cases; see [move-try-54-classification.tsv](measurements/move-try-54-classification.tsv)). Some other changes can also be equivalent in context. These percentages measure sensitivity on this sample. They cannot establish whether a particular decompiled method is correct.

| APK | Excluded | Raw | After filtering |
| --- | ---: | ---: | ---: |
| `Clash` | 40 | `90.16%` (`1,200 / 1,331`) | `91.48%` (`1,181 / 1,291`) |
| `KernelSU` | 33 | `91.93%` (`1,185 / 1,289`) | `93.15%` (`1,170 / 1,256`) |
| `Postern` | 10 | `92.92%` (`879 / 946`) | `93.06%` (`871 / 936`) |
| `MT2_subset` | 18 | `88.85%` (`1,116 / 1,256`) | `89.74%` (`1,111 / 1,238`) |
| `All four` | 101 | `90.83%` (`4,380 / 4,822`) | `91.78%` (`4,333 / 4,721`) |

| Operator | Change | Excluded | Raw | After filtering |
| --- | --- | ---: | ---: | ---: |
| `replace_call_arg` | Use another local of the same type as a call argument | 0 | `82.96%` (`370 / 446`) | `82.96%` (`370 / 446`) |
| `swap_side_effects` | Exchange two adjacent statements with side effects | 44 | `84.16%` (`388 / 461`) | `84.17%` (`351 / 417`) |
| `replace_return_val` | Return another local of the same type | 0 | `88.11%` (`363 / 412`) | `88.11%` (`363 / 412`) |
| `delete_assign` | Remove an assignment | 0 | `89.04%` (`268 / 301`) | `89.04%` (`268 / 301`) |
| `move_try` | Move a statement across a `try` boundary | 37 | `78.66%` (`199 / 253`) | `92.13%` (`199 / 216`) |
| `cond_negate` | Negate a condition | 0 | `92.95%` (`435 / 468`) | `92.95%` (`435 / 468`) |
| `arith_bit_op` | Change an arithmetic, bitwise or shift operator | 8 | `91.32%` (`400 / 438`) | `93.02%` (`400 / 430`) |
| `cmp_eq` | Exchange `==` and `!=` | 0 | `94.38%` (`437 / 463`) | `94.38%` (`437 / 463`) |
| `int_literal_delta` | Increase or decrease an integer literal by one | 2 | `94.85%` (`442 / 466`) | `94.83%` (`440 / 464`) |
| `cmp_bound` | Change an inclusive bound to an exclusive bound or the reverse | 10 | `95.69%` (`444 / 464`) | `96.04%` (`436 / 454`) |
| `swap_operands` | Reverse the operands of a noncommutative operation | 0 | `97.52%` (`393 / 403`) | `97.52%` (`393 / 403`) |
| `move_sync` | Move a statement across a synchronization boundary | 0 | `97.57%` (`241 / 247`) | `97.57%` (`241 / 247`) |

Substituting an in-scope call argument and reordering adjacent side effects are the two least sensitive categories after filtering. When either matters, use `get_dalvik_bytecode` to check the instruction order and branch targets, then inspect the DEX exception table for handler coverage.

### End-to-End Agent Eval Calibration (`tests/agent_eval/`)

In strictly isolated head-to-head agent runs (`droidasc mcp` vs `jadx 1.5.5` CLI):
- On the fixed-seed neutral random stratified sample (**Tier-3b**, `n=32`, `seed=20261216`), both tools tied at **`32/32` (`119/119` fields)** once the `jadx` agent fell back to `--show-bad-code` / `--fallback` and full-APK `decompile`; the consistent advantages of `droidasc mcp` are **context budget** (`145 KB` incl. handshake vs `946 KB`, `6.5×` less) and **tool latency** (`9.4 s` vs `126.0 s`, `13.4×` faster).
- On the curated differential set (**Tier-3**, `n=20`; not a general-accuracy sample), `droidasc mcp` scored **`20/20` (`91/91`)** vs `jadx 1.5.5` **`13/20` (`78/91`)**: all 7 `jadx` errors were silent corruptions with no warning emitted, discoverable only if an agent proactively runs `--fallback`.
- On the unfavorable-to-DroidASC flagged/degraded set (**Tier-3b-adversarial**, `n=10`, zero hint given to the agent), DroidASC's confidence/synthetic/gate annotations prompted the agent to invoke `verify_compile` (`2/10`) and `get_dalvik_bytecode` (`9/10`), scoring **`10/10` (`40/40`)** (`168 KB` w/hs, `16.8 s`) vs `jadx --fallback` **`10/10` (`40/40`)** (`1,391 KB`, `25.5 s`).

---

## 4. Reference of `// ASC:` and `/* ASC:` Synthetic Constructs & Markers

Every synthetic helper, fallback, or non-standard Dalvik construct emitted by Droid ASC is labeled inline with a `// ASC:` or `/* ASC:` marker. Behavior-preserving constructs compile cleanly and remain eligible for `"verified_synthetic"` once `javac` and all 16 gates pass; non-equivalent fallbacks (`decompile failed`, `class failed`, `has_unstructured_locks`, `has_native_constructor`) always report `"failed"` or `"degraded"`.

### 4.1 Decompile Fallbacks, Warnings & Omitted Methods

| Marker | Meaning & Agent Guidance |
|---|---|
| `// ASC: decompile failed` | Method body could not be structured; raw Dalvik instructions follow inline (`decompiled_cleanly=false`, `fidelity="failed"`). Inspect via `get_dalvik_bytecode`. |
| `// ASC: class failed:` | Top-level class export failed with an error (`decompiled_cleanly=false`, `fidelity="failed"`). |
| `// ASC: member class %s failed: %s` | Nested inner/member class failed while enclosing outer class succeeded; inspect member class directly via `get_dalvik_bytecode`. |
| `// ASC: warning:` | Non-fatal decompiler warning emitted at the top of a class (e.g. unresolved rename/mapping conflict). |
| `// ASC: debug info unreadable:` | One line at the top of a class: `N method(s) of <class> (<first method>: <reason>)`. The `debug_info_item` of those methods cannot be read (typically `debug_info_off` points outside the file in a DEX dumped from the memory of a packed app, or the item is cut off or names a string, type or register that does not exist), so they are decompiled as methods without debug info. Only names of local variables/parameters and line numbers are missing; the code is the same, and `fidelity` is not lowered. |
| `// ASC: DEX data unreadable:` | At the top of a class, one line per item that was left out because its offset points outside the file or its content is cut off or names an index the DEX does not have: `<class>: the annotations … are left out`, `the initial values of the static fields are left out`, `the interfaces of the class are left out`, `the members of the class after the first N field(s) and M method(s) are left out` (broken `class_data_item`), `the call sites and method handles … are left out`, or `<method id>: its try blocks are left out, so its catch handlers are missing`. The line ends with the reason and the offset. The rest of the class is decompiled as usual (`has_unreadable_dex_data=true`, `fidelity="degraded"`). |
| `// ASC: method body unreadable:` | At the top of a class: `<method id>: <reason>; the method is written without a body`. The `code_item` of that method is not in the file (`code_off` or its instructions run past the end), or an instruction names a string/type/field/method/proto index the DEX does not have (a packer emptied the method). The method is declared as `ret name(params);` with no body and reports `decompiled_cleanly=false`, `fidelity="failed"`; `get_dalvik_bytecode` lists it with no instructions and `code_item_offset=null`. Every other method of the class is unaffected; the class reports `fidelity="degraded"`. |
| `// ASC: omitted` | Synthetic erasure bridge (`ACC_BRIDGE`) or Kotlin `-Xjvm-default=all-compatibility` forwarding bridge omitted from `.java` text so `javac` accepts the class; full metadata and `forwards_to` remain indexed in `list_methods` / `get_method_source` / `get_dalvik_bytecode`. |

### 4.2 Control Flow, State Machines, Constructors & Exception Handling

| Marker | Meaning & Agent Guidance |
|---|---|
| `// ASC: control flow no Java statement can say, written as a state machine` | Irreducible CFG (e.g. jumps into `try` interiors or truly overlapping `try` regions) lowered to an `asc_pc` `while (true) { switch (asc_pc) { ... } }` dispatcher (`is_state_machine=true`). Preserves exact DEX block transitions. |
| `// ASC: a loop here is entered at several places, which no Java statement can say: written as a state machine` | Single multi-entry loop lowered to an inline state machine while surrounding code stays structured (`is_partial_state_machine=true`). |
| `// ASC: a try block here also covers code the bytecode does not protect` | Multi-entry `try` widened over preceding code (`has_overbroad_try=true`); check DEX `tries` via `get_dalvik_bytecode` when exact exception boundaries matter. |
| `// ASC: catches undeclared checked exception(s) thrown by bytecode` | Method catches a checked exception whose `try` body does not declare it in Java signatures; paired with `AscThrows.<T>declared(); // ASC: keep catch` so `javac` accepts the `catch` clause. |
| `// ASC: keep catch` | Inline tag on `AscThrows.<T>declared()` keeping a DEX `catch` clause reachable under JLS §11.2.3. |
| `// ASC: retry this call with the new exception if it throws` | Self-protecting synchronized cleanup hook whose re-thrown exception re-enters the same monitor-exit handler while the lock is still held. |
| `// ASC: unconditional <clinit> throw wrapped for javac (JLS 14.21)` | Static initializer ends with an unconditional `throw`; wrapped in `if (true) { ... }` because JLS §14.21 rejects statically non-completing `<clinit>` blocks. |
| `// ASC: unreachable throw null follows a helper that always throws` | Elided dead `throw null` sentinel after a Kotlin/R8 never-returning helper (`Intrinsics.throwUninitializedPropertyAccessException` etc.). |
| `// ASC: omitted empty Kotlin finallyStart/finallyEnd pairs` | Elided no-op `kotlin.jvm.internal.InlineMarker.finallyStart/finallyEnd` instrumentation pairs. |
| `// ASC: bytecode runs statement(s) before %s(...)` | DEX executes statements before `super(...)` / `this(...)` (`has_pre_super_statements=true`; compiled with JDK 25+ flexible constructor bodies, JEP 513). |
| `// ASC: switch computes arguments for a common superclass constructor` | Multi-arm DEX constructor `switch` lifted to compute shared `super(...)` arguments before calling `super(...)`. |
| `// ASC: switch selects the string argument to a common constructor` | Constructor `switch` selecting a string argument for a common `super(...)` / `this(...)` call. |
| `// ASC: identical constructor call in every switch arm` | Every `switch` arm invoked the identical constructor target; lifted before the `switch`. |
| `// ASC: the dispatch ends at the constructor call` | Marks the terminal constructor delegation at the end of a lifted constructor dispatch block. |
| `// ASC: run the original initializer hook before any constant is visible.` | Synthetic `<clinit>` helper preserving DEX static initializer side effects before `static final` constants are evaluated. |
| `// ASC: accept the hook result and delegate to the DEX constructor.` | Synthetic constructor overload accepting a pre-`super(...)` hook result before delegating to the original DEX constructor. |

### 4.3 Non-Equivalent Locks & Native Constructors (`fidelity = "degraded"`)

| Marker | Meaning & Agent Guidance |
|---|---|
| `// ASC: second release in DEX. Java cannot release a caller-held lock here.` | DEX executes an extra `monitor-exit` on a caller-held lock; left as `// monitor-exit(...)` comment (`has_unstructured_locks=true`, `fidelity="degraded"`). |
| `// ASC: DEX ACC_NATIVE constructor; Java forbids native <init>, body is a non-equivalent compile placeholder` | DEX obfuscator emitted `ACC_NATIVE <init>` (illegal in Java); rendered as `/* native */` with a throwing placeholder (`has_native_constructor=true`, `fidelity="degraded"`, excluded from equivalence gate counts). |

### 4.4 Synthetic Helper Classes (`// ASC: not in the DEX...`)

| Marker | Meaning & Agent Guidance |
|---|---|
| `// ASC: not in the DEX. Throws t as it is: the bytecode rethrows an` | `asc_rethrow(Throwable)` generic sneaky-throw helper letting `javac` rethrow a `Throwable` local without a `throws` clause. |
| `// ASC: not in the DEX. Lets javac accept a catch of T where the` | `AscThrows.<T>declared()` helper allowing `catch (CheckedException)` when DEX throws checked exceptions without Java `throws` declarations. |
| `// ASC: not in the DEX. Exact Dalvik cmpl/cmpg (-0.0 == 0.0; NaN -> -1/+1).` | `AscCmp.cmpl`/`cmpg` helper preserving exact Dalvik floating-point `NaN` and `-0.0`/`+0.0` comparison semantics. |
| `// ASC: not in the DEX. Resolves an unnamed-package class literal from a packaged class (JLS 7.5).` | `AscClass.of("Name")` helper resolving a default-package DEX class literal from inside a named package (`package asc_unnamed;` classes cannot be referenced directly as `Name.class` without a package prefix). |

### 4.5 Register Splitting, Naming, Packages, Inheritance, Enums & Interfaces

| Marker | Meaning & Agent Guidance |
|---|---|
| `// ASC: parameter register reused for another type` | Parameter copied to a typed local because DEX overwrote the parameter register with an incompatible type. |
| `// ASC: split mixed primitive/reference register` | Single Dalvik register held both primitive and reference values on different paths; split into separate typed Java locals. |
| `// ASC: renamed registers to avoid shadowing static access` | Local variable renamed so it does not shadow an unqualified static field or class reference in the same scope. |
| `// ASC: synthetic package for default-package DEX class %s` | Default-package DEX class placed under `package asc_unnamed;` so named-package callers compile; raw DEX ID (`Lx;`) and reflection strings remain unchanged. |
| `// ASC: DEX ACC_FINAL omitted for javac definite-assignment` | `final` modifier omitted on a field written along DEX paths `javac`'s JLS §16 definite-assignment rules reject. |
| `// ASC: overloaded DEX field %s:%s` | DEX class defines two fields with the same name and different types (illegal in Java); disambiguated with a suffix while preserving the raw DEX field name in comments and metadata. |
| `// ASC: DEX field for the constant named %s.` | Disambiguated static field backing a DEX enum constant name collision. |
| `// ASC: keep the shared enum array.` | Preserves DEX enum's shared `$VALUES` array semantics when `values()` / `asc_values()` is reconstructed. |
| `// ASC: DEX %s has custom behavior. Java reserves the original enum method.` | Enum `values()` / `valueOf()` had custom DEX bytecode; emitted as `asc_values()` / `asc_valueOf()` because Java reserves those signatures on `enum`. |
| `// ASC: invoke-super must bypass overrides of this default.` | Helper / bridge preserving `invoke-super` dispatch to an interface `default` method without triggering subclass overrides. |
| `// ASC: preserve the receiver of invoke-super.` | Synthetic bridge preserving the exact `invoke-super` receiver type when Java's `super.m()` would resolve differently. |
| `/* ASC: invoke-super on the original receiver */` | Inline call-site annotation on a call routed through the `invoke-super` receiver-preserving bridge. |
| `/* ASC: typed null receiver */` | Inline annotation noting a typed `((Cls) null)` receiver cast preserved for overload resolution or exact NPE/dispatch semantics. |
| `/* ASC: erased store */` | Inline annotation noting an erased cast needed on a field/array store due to JVM generic erasure. |
| `/* ASC: class initialization */` | Inline `Class.forName(T.class.getName())` statement preserving a DEX `sget` whose sole observable effect is triggering `<clinit>`. |
| `// ASC: read the default zero so uses initialize this interface.` | Interface field initialized via a non-constant helper read so JLS §15.28 does not inline the constant and skip `<clinit>`. |
| `// ASC: keep reads of this field active for class initialization.` | Prevents `javac` constant-inlining of a static field whose read triggers class initialization in DEX. |
| `// ASC: initialize the holder when the interface is initialized.` | Links a synthetic `AscStatic` holder class so interface `<clinit>` executes its bytecode faithfully. |
| `/* ASC: %s */` | Inline enum-ordinal / constant annotation (e.g. `if (n == 2 /* ASC: Color.BLUE */)`) mapping a numeric ordinal back to its enum constant name without altering the compiled integer. |

### 4.6 Annotations Incompatible with Java Targets

| Marker | Meaning & Agent Guidance |
|---|---|
| `/* ASC: Kotlin @file:JvmName is not a Java TYPE annotation: %s */` | Kotlin file-level `@JvmName` retained in DEX class annotations but illegal as a Java `TYPE` annotation; commented out so `javac` compiles cleanly. |
| `/* ASC: Kotlin property annotation target not valid on Java METHOD: %s */` | Kotlin `@Target(AnnotationTarget.PROPERTY)` annotation placed on synthetic `static void *$annotations()` holder methods (Java `@Target({})`); commented out while preserving `@Deprecated` and all normal method annotations. |
