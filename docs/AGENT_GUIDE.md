# Droid ASC Agent Guide (`droidasc mcp` & `--json`)

Droid ASC is a headless Android DEX/APK decompiler engineered for **AI reverse-engineering agents**. Unlike human-oriented GUI tools that silently drop unrepresentable bytecode (`Method not decompiled`) or require a live desktop window (`jadx-ai-mcp`), Droid ASC guarantees **exact bytecode behavioral fidelity** and exposes a zero-dependency **headless stdio MCP server** (`droidasc mcp <apk>`) alongside structured **`--json` CLI output**.

---

## 1. Quickstart: MCP Server vs `--json` CLI

### Persistent Headless stdio MCP Server (Recommended for Multi-Turn Agent Sessions)

```bash
droidasc mcp app.apk
# Optional: apply ProGuard/R8 mapping or saved .asc.json project renames
droidasc mcp app.apk --mapping mapping.txt --project app.apk.asc.json
```

`droidasc mcp <apk>` speaks standard JSON-RPC 2.0 over `stdin`/`stdout` (auto-detecting both `Content-Length` framing and newline-delimited JSON-RPC) and keeps DEX tables, class hierarchy, resource names, and decompiled ASTs warm in memory:

| MCP Tool | Purpose |
|---|---|
| `get_apk_summary` | Package name, SDK levels, main launcher activity, permissions, exported components, DEX count, total class count |
| `get_package_tree` | All packages sorted by class count with `is_likely_library` hints for fast triage |
| `list_classes` | Paginated class descriptors (`prefix`, `query`, `regex`, `offset`, `limit`) |
| `list_methods` | All methods of a class with canonical Dalvik IDs, Java names, 1-based line ranges, confidence flags, **plus DEX synthetic/compatibility bridge methods omitted from Java source** (`omitted_in_source=true`, `is_bridge`, `forwards_to`) |
| `list_fields` | All fields of a class directly from DEX (`Lpkg/Cls;->name:Type`, access flags, static initializers) |
| `get_method_source` | Decompiled Java source of **one method** (`Lpkg/Cls;->name(desc)ret` or `class_name` + `method`), exact 1-based line numbers, callees/fields/strings, and confidence flags (optional `verify_compile=true`) |
| `get_class_source` | Line-paginated class source (`start_line`, `max_lines`) with method index and confidence metadata |
| `get_dalvik_bytecode` | Ground-truth Dalvik bytecode disassembly (`offset: opcode operands`) for a single method or class |
| `find_xrefs` | Cross-references to a `method`, `field`, `type`, `string`, `extends`, or `impl` across all DEXes, with pagination and optional **caller method + 1-based source line + snippet** (`include_source_lines=true`) |
| `get_manifest` | Decoded `AndroidManifest.xml` (full XML or filtered by `component_type` + `only_exported`) |
| `get_resources` | Lookup `resources.arsc` (`ids`, `res_type`, `name`), list `res/` & `assets/` files (`list_files=true`), or decode binary XML / text resource entries (`file_path`) |
| `search_source` | Millisecond binary DEX symbol search (`scope="class"|"method"|"field"`) or decompiled Java grep (`scope="code"`, best paired with `prefix`) |
| `rename_symbol` | Persist a class/field/method rename in `<apk>.asc.json` and invalidate cached ASTs |
| `set_comment` | Persist an analysis note on a class/field/method in `<apk>.asc.json` and invalidate cached ASTs |

### One-Shot `--json` CLI Commands

Every query and annotation subcommand supports `--json` for deterministic machine parsing:

```bash
droidasc listclass app.apk --prefix com.example --limit 100 --offset 0 --json
droidasc getclass app.apk com.example.Auth --method "a(Ljava/lang/String;)Z" --json
droidasc getclass app.apk com.example.Auth --method "a(Ljava/lang/String;)Z" --dalvik --json
droidasc getclass app.apk com.example.Auth --start-line 1 --max-lines 200 --verify-compile --json
droidasc findrefs app.apk method a --class com.example.Auth --source-lines --limit 50 --json
droidasc findrefs app.apk string "Bearer " --limit 50 --json
droidasc getmanifest app.apk --component activity --exported --json
droidasc getres app.apk --id 0x7f110024 --json
droidasc getres app.apk --file res/xml/network_security_config.xml --json
droidasc grep app.apk "checkToken" --scope method --json
droidasc grep app.apk "Cipher.getInstance" --prefix com.example --json
```

---

## 2. Canonical Symbol IDs & Frida / Hook Alignment

Every class, field, and method in `--json` and MCP responses carries **both** its rendered Java name (after keyword/collision escaping or `--mapping` deobfuscation) and its **raw Dalvik descriptor** (the exact name ART/Dalvik uses at runtime for Frida / Xposed / JNI):

- **Class ID**: `Lcom/example/do/a;` (Java source renders `package com.example.do_; class a_` when `do` is a Java keyword or `a` collides with a root package; **always pass the raw DEX name `com.example.do.a` to Frida `Java.use(...)`**).
- **Method ID**: `Lcom/example/do/a;->b(Ljava/lang/String;I)Z` (overload-unambiguous; when R8 leaves return-type twins `b()I` and `b()Ljava/lang/String;`, Java source renames the secondary twin `b_1 /* b */`, while `method_id` and `dex_name` preserve the exact DEX name `b`).
- **Field ID**: `Lcom/example/do/a;->c:Ljava/util/ArrayList;` (Java source may render `/* c */ public ArrayList c_;`; Frida field access uses `dex_name` `"c"`).

---

## 3. Confidence Metadata Schema

Every `get_method_source`, `list_methods`, and `get_class_source` response includes a `confidence` object so agents know immediately whether a method is clean structured Java or uses synthetic bytecode-fidelity constructs:

```json
{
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
- `has_asc_synthetic = true`: Source uses one or more `// ASC:` or `AscRethrow`/`AscThrows`/`AscCmp`/`AscStatic` constructs listed in Section 4 to preserve exact Dalvik execution semantics where plain Java syntax is more restrictive than DEX bytecode.
- `is_state_machine = true` / `is_partial_state_machine = true`: Irreducible multi-entry loop CFG rendered via an explicit `switch` dispatcher. Execution order and control flow remain 100% faithful to DEX bytecode, though loop nesting is flattened into `case` transitions.
- `compile_status` & `gate_status`: Default to `"not_checked"` for sub-millisecond warm queries. Pass `verify_compile=true` (or `--verify-compile`) to run `javac` (`"compiled_ok"` / `"method_clean_class_has_other_errors"` / `"compile_error"`) **and automatically execute all 9 bytecode + static CFG equivalence gates** (`overload`, `order`, `const`, `field_const`, `field`, `type`, `cond`, `switch`, `loop`, `path`) against the original DEX class, setting `gate_status` to `"verified_zero_shifts"` (`has_gate_shifts = false`) or `"shifts_detected"` (`has_gate_shifts = true`, with per-gate counts in `gate_shifts`).
- `omitted_in_source` & `forwards_to` (on `list_methods` / `get_method_source`): Synthetic erasure bridges (`ACC_BRIDGE`) and redundant `kotlinc -Xjvm-default=all-compatibility` default-interface forwarding bridges are intentionally omitted from rendered `.java` text so `javac` does not reject them with `name clash` or JLS §15.12.3 errors, **but remain indexed in `list_methods`, `get_method_source`, `get_dalvik_bytecode`, and `find_xrefs`** with `omitted_in_source: true`, `omitted_reason` (`"redundant_default_interface_bridge"`, `"synthetic_erasure_bridge"`, or `"inlined_anonymous_or_lambda"`), `is_bridge`, `is_synthetic`, and `forwards_to` (`"LTarget;->method(desc)ret"`).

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

---

## 5. Head-to-Head Comparison with `jadx-ai-mcp`

| Dimension | `jadx-ai-mcp` (v6.x + `jadx-gui`) | Droid ASC (`droidasc mcp` & `--json`) |
|---|---|---|
| **Runtime architecture** | Two-process bridge: Python FastMCP wrapper polling an HTTP plugin inside an interactive **Swing `jadx-gui` desktop window** (requires GUI display / Xvfb; cannot run headless on pure SSH/CI containers) | **Single-process headless stdio MCP server** (`droidasc mcp <apk>`, zero external dependencies, pure Python stdlib JSON-RPC 2.0 over `Content-Length` & newline framing) + deterministic one-shot `--json` CLI |
| **Startup & memory footprint on 300k-class super-apps** | `jadx-gui` indexes all DEXes eagerly into JVM heap (multi-GB RAM, tens of seconds cold load before first query) | Lazy mmap'd DEX tables (`<15 ms` session init, `<150 ms` warm `get_method_source`, `0.03 ms` cached method reads, bounded LRU AST cache) |
| **Silent decompilation failures** | Silently replaces complex methods (`326` in Clash, `3,923` in MT) with `throw new UnsupportedOperationException("Method not decompiled")` — valid Java syntax that hides the entire method body from the agent | **`0` silently dropped methods** across `>1.89M` classes; structured `confidence` object on every response + `get_dalvik_bytecode` ground-truth disassembly |
| **Bytecode behavioral equivalence** | Constructor field reordering, `Float.compare` `-0.0`/`NaN` drift, inverted `NaN` guards, exception-order inversions, and ~55–58% `javac` clean rate on R8 APKs | Verified across **9 bytecode + static CFG gates** and **25,100 Dalvik-vs-JVM differential execution vectors (`0` shifts)**; `98.75%` (`Clash`) and `97.73%` (`MT`) `javac` zero-error rate |
| **Cross-reference granularity** | `get_xrefs_to_class` / `method` / `field` (no string/inheritance xrefs with 1-based caller source line snippets in one call) | Unified `find_xrefs` across `method`, `field`, `type`, `string`, `extends`, and `impl` across all DEXes, with optional 1-based caller source line + snippet (`include_source_lines=true`) |
| **Persistent agent memory & Frida alignment** | In-GUI volatile renames; default `--rename-flags` mutates non-ASCII/keyword identifiers away from runtime ART names | Persistent `<apk>.asc.json` (`rename_symbol`, `set_comment`) + `--mapping` support; every symbol returns both rendered Java name and exact runtime Dalvik ID (`dex_name`, `Lpkg/Cls;->m(desc)ret`) for Frida/Xposed/JNI |
