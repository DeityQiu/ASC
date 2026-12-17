# Droid ASC: R8 Compiler Optimization as a DeCompiler Primitive
https://blackhat.com/europe/arsenal/schedule/index.html#droid-asc-r8-compiler-optimization-as-a-decompiler-primitive-54834  

When decompiling massive Android APKs, the standard procedure is to wait. We wait for tools to eat gigabytes of RAM, fully inflate the artifacts, and spend tens of minutes building heavy global indexes and cross references... All of this is just to guarantee fast code searches later, but here is the contradiction. A compiled artifact is already highly structured, modern decompilers never utilize this, they waste massive amounts of time and memory reconstructing a bloated database of code relationships over already structured data. This engineering approach defies common sense. When I can directly extract any code relationship from the APK in milliseconds, does this preprocessing still hold any value?  

Instead of forcing decompilers into heavy preprocessing, we choose to query the compiled artifact directly as a database. We built a stateless, zero-overhead engine that extracts and searches code on demand in milliseconds. In this briefing, we will explore the underlying engineering required to bypass traditional bottlenecks. We will demonstrate how to abandon full inflate by probing directly within the Deflate bitstream, building dense Huffman lookup tables to extract core metadata without touching irrelevant data blocks. Furthermore, we will explain optimization details of the R8 compiler, especially how deterministic constant relocation and instruction deduplication leave behind highly concentrated physical layouts, we weaponize this compiler behavior to execute lightning-fast cross DEX code searches. To map these raw bytecode offsets back to methods, we engineered an O(1) instruction locating primitive, achieving constant-time method resolution without building heavy mapping tables. Finally, upon hitting a target, Droid ASC extracts only the specific bytecodes and its dependencies, dynamically reconstructing a minimal and self consistent DEX entirely in memory for instant decompilation.  

We will demonstrate this architecture live against a 352MB commercial APK. Droid ASC executes global cross reference searches in 1.79 seconds and decompiles target classes in 177 milliseconds using only 141MB of RAM. By treating the artifact as a read only database and operating with zero preprocessing, we return the decompiler to its core essence. It is no longer a bloated indexing tool, but a lightning fast, on demand decompilation engine that fundamentally redefines how we analyze compiled code.  

# Benchmark
![Benchmark](./docs/benchmark_all_en.png)

https://github.com/user-attachments/assets/4c4a6813-8561-490c-a573-ef113da861b6

# Install
```bash
# from PyPI
pip install droidasc

# or from source
pip install .
```

After installation, the `droidasc` CLI command is available globally:

```
usage: droidasc [-h] [--no-cache]
                {getclass,listclass,getmanifest,getres,export,grep,mcp,rename,comment,names,findrefs,cache}
                ...

ASC tooling entry.

positional arguments:
  {getclass,listclass,getmanifest,getres,export,grep,mcp,rename,comment,names,findrefs,cache}
    getclass            Locate the target class in APK, extract one DEX in
                        memory, then decompile.
    listclass           List classes across all DEX entries; use --prefix to
                        filter by package/class prefix.
    getmanifest         Decode AndroidManifest.xml from APK and print it as
                        XML.
    getres              List the resources of resources.arsc: id, type/name
                        and simple values.
    export              Decompile every class and write sources, manifest and
                        resources to a directory.
    grep                Search the decompiled source of every class
                        (decompiles them all: slow, nothing is indexed).
    mcp                 Start a persistent headless JSON-RPC 2.0 MCP server
                        over stdio for AI agents.
    rename              Give a class, field or method another name; kept in
                        <input>.asc.json.
    comment             Put a comment on a class, field or method; kept in
                        <input>.asc.json.
    names               List the names and comments kept for an input.
    findrefs            Find code references for string/type/method/field
                        across all DEX entries in APK.
    cache               Inspect or clear the user-private cross-DEX disk cache
                        (~/.cache/droidasc).

options:
  -h, --help            show this help message and exit
  --no-cache            Disable reading and writing the user-private cross-DEX
                        disk cache.

examples:
  droidasc app.apk --gui
  droidasc mcp app.apk
  droidasc cache
  droidasc getclass app.apk Lcom/poc/Main; -o Main.java
  droidasc getclass app.apk com.poc.Main --threads 16
  droidasc listclass app.apk -o classes.txt
  droidasc listclass app.apk --prefix com.poc
  droidasc getmanifest app.apk -o AndroidManifest.xml
  droidasc getres app.apk --id 0x7f0a0012
  droidasc export app.apk -o out/
  droidasc grep app.apk "getSharedPreferences" --prefix com.poc
  droidasc getclass app.apk a.b.c --mapping mapping.txt
  droidasc rename app.apk "La/b/c;->a:I" retryCount
  droidasc comment app.apk a.b.c "the login flow starts here"
  droidasc findrefs app.apk string token -o string_refs.txt
  droidasc findrefs app.apk type com.poc.Main
  droidasc findrefs app.apk method onCreate --class com.poc.Main
  droidasc findrefs app.apk method notify --class MainActivity --fuzzy-class -o method_refs.txt
  droidasc findrefs app.apk field apiKey -o field_refs.txt
```

Wherever a command takes `app.apk` it also takes:

- a bare `.dex` file, read where it is;
- a bundle of APKs (`.xapk`, `.apks`, `.apkm`): the code of the base and of
  every split, the manifest and resources of the base;
- a `.jar`, an `.aar` or a `.class` file, converted with `d8`. It is looked for
  on `PATH`, in `$D8`, as `java -cp $R8_JAR`, and in `$ANDROID_HOME/build-tools`.

Bundles and class files are made into an APK-shaped file once, in
`$DROIDASC_CACHE` (default: `droidasc-cache` in the temporary directory), and
reused while the input does not change. DEX files in subdirectories of an APK
(`assets/x.dex`, which the app loads itself) are listed and searched with the
others; `getclass` looks there when the class is not in a `classes*.dex`.

`getres` lists what `resources.arsc` says: the id, `type/name`, and the value
where it is a simple one in the default configuration.

```
$ droidasc getres app.apk --id 0x7f100050 2131296760
0x7f100050 string/clash_meta_core_url = https://github.com/MetaCubeX/Clash.Meta
0x7f0901f8 id/view_tree_lifecycle_owner
```

The same names are used elsewhere: `getmanifest` writes `@string/app_name`
where the binary manifest has `@7F100036`, and a number in decompiled code that
is a resource id is followed by its name, `setTag(2131296760 /* R.id.view_tree_lifecycle_owner */, this)`.
The number stays: it is what the code has, and the text still compiles.

`export` writes everything at once, in worker processes:

```
out/sources/com/example/Main.java     every top-level class (member classes are inside it)
out/AndroidManifest.xml               decoded, references by name
out/res/...                           the files of res/: binary XML decoded, the rest as they are
out/resources.txt                     what getres lists
out/export-errors.txt                 only if something could not be written
```

Clash (2,613 classes) takes five seconds on eight cores. Two names that differ
only in case (`res/aM.xml` and `res/Am.xml`, which R8 produces) both get a
file whatever the file system: the second one a suffix made from its full name.

`grep` searches the decompiled text of every class. There is no index: it
decompiles everything, in parallel, each time (Clash: 3.5 s). `findrefs` is the
fast way to find where a string, type, method or field is used; `grep` is for
what only shows in the source.

Names and comments. `rename` and `comment` keep what you learn about an
obfuscated app in `app.apk.asc.json`, next to the input, and every later
`getclass`, `export`, `grep` and the GUI show it:

```
$ droidasc rename app.apk a.b.c com.poc.LoginManager
$ droidasc rename app.apk "La/b/c;->a(Ljava/lang/String;)Z" checkToken
$ droidasc comment app.apk "La/b/c;->a(Ljava/lang/String;)Z" "false for an expired token"
$ droidasc getclass app.apk com.poc.LoginManager     # or a.b.c
```

A simple name keeps a class where it is (`rename app.apk a.b.c Parser` gives
`a.b.Parser`; a member class stays in its outer class), a full name is taken
as written. Which class is written inside which goes by these names: a class
the DEX calls `a.b` and a mapping file `Outer$1` is written inside `Outer`
again. In the GUI, `n` on the name of a class, field or method renames it
everywhere and `;` on the line of a declaration comments it, both kept in the
same file (on a local variable or any other line they change the open tab
only, as before).

A member is named where it is declared: a method renamed in a class is shown
under that name in the classes that override it and wherever it is called.
With `--mapping mapping.txt` (`getclass`, `export`, `grep`) the names of a
ProGuard/R8 mapping file are used, `rename --import-mapping` copies them into
the project file; names given by hand win over the mapping. The DEX is not
changed, and `listclass` and `findrefs` keep speaking in the names it has.

Where a class still has its `@kotlin.Metadata`, the parameters of its methods
are written under the names Kotlin recorded there instead of `p1`, `p2`: an
extension function's receiver is `receiver`, a suspend function's last
parameter `continuation`. R8 usually replaces those names with `p0`, `p1`;
such names are not used.

`listclass` prints Dalvik class descriptors in APK/DEX definition order, one per
line. With `-o`, output is written to the selected file instead of stdout.
`--prefix com.poc` filters by `Lcom/poc`; an already normalized prefix such as
`Lcom/poc` is kept unchanged.

`findrefs` matches literal text by default, so inner classes and descriptors
can be typed as they are (`Lcom/poc/Main$Inner;`, `[I`, `foo(`):

```
droidasc findrefs app.apk type 'com.poc.Main$Inner'
droidasc findrefs app.apk method notify --exact              # exact member name
droidasc findrefs --regex app.apk string '^https?://'       # per-string regular expression
droidasc findrefs --signatures app.apk method append         # show descriptors, tell overloads apart
droidasc findrefs app.apk extends android.app.Activity       # direct subclasses
droidasc findrefs app.apk impl java.lang.Runnable            # direct implementers
```

A method that cannot be decompiled is never dropped: it is emitted as a
`// ASC: decompile failed: <reason>` comment followed by its bytecode.

Method bodies are rebuilt as a statement tree in which every jump of the bytecode
is fall-through, a `break` or a `continue`. Where no `if`/`else` or loop condition
expresses a jump, the output uses a labelled block, which is ordinary Java:

```java
label_1: {
    if (cache != null) {
        value = cache[index];
        if (value != null) {
            break label_1;      // continue after the closing brace of label_1
        }
    }
    value = compute();
}
```

A loop with two entries (Kotlin coroutines make them) is written with the code
at one of the entries repeated in front of it.

About one method in two thousand cannot be said with blocks at all (a jump into
the middle of a `try`, `try` blocks that truly overlap). Such a method is
written as a state machine, under a comment that says so:

```java
int asc_pc = 1;
label_1:
while (true) {
    switch (asc_pc) {
        case 1:
            try {
                v0_0 = p1.read();
                asc_pc = 3;
                continue label_1;
            } catch (Throwable caught1) {
                v0_1 = caught1;
                asc_pc = 2;
                continue label_1;
            }
        case 2:
            p1.close();
            throw asc_rethrow(v0_1);
        ...
```

One case per basic block; it compiles and does what the bytecode does. Where
only a loop is the trouble (it is entered at several places: a coroutine
resumed inside it, obfuscated code) just that loop is written this way, with
ordinary statements before and after it, and a comment at the top of the
method says so. The
blocks of a `synchronized (x) { ... }` are a machine of their own inside it
(one case of the machine around it, on the same variable): going on at a block
outside leaves the statement and gives the lock back. A lock that is not taken
and given back as one block stays `// monitor-enter(x)` / `// monitor-exit(x)`
comments. In a constructor `super(...)` comes before the machine. `asc_rethrow` is a
helper appended to the class (marked as not in the DEX) wherever the code
rethrows an exception it holds in a variable: javac allows `throw` of a checked
type for a catch parameter only. `ASC_STRUCTURE=dispatch` writes every method
this way.

`finally`, try-with-resources and `switch` on a string are written as such
where the compiled code shows them completely: a handler that runs the block
and rethrows, with a copy of the block at every other way out of the `try`;
a hash switch whose cases lead to a second switch. Where the copies were
optimised apart the code stays as compiled (`catch (Throwable e) { ...; throw e; }`
and the block repeated), which means the same. `ASC_SUGAR=0` turns this off.

A `switch` over an enum is compiled to numbers: the constant's ordinal, or its
entry in a generated map (`Outer$1.$SwitchMap$...`, Kotlin's `WhenMappings`).
The numbers are translated back from the initialisers of the enum and of the
map class: `case RED:` in a switch, `n == Color.RED.ordinal()` where the
compiler made a chain of ifs of it.

`getclass` shows a class with its member classes inside it, as in source:
`Outer$Inner` is declared `static class Inner` in the body of `Outer` and
referred to as `Outer.Inner`. Member classes are always written `static`; the
link to the outer object is the `this$0` field and constructor parameter the
compiler made of it.

An anonymous class or a lambda's synthetic class is written where it is created,
when nothing else needs its name:

```java
final int val$base = p3;                 // what the body captures
final corpus.Control this$0 = this;
java.util.Comparator<String> v0_1 = new java.util.Comparator<String>() { // Control$1
    public int compare(String p2, String p3)
    {
        return (((p2.length() - p3.length()) + val$base) + this$0.count);
    }
};
```

A class that is one method computing one expression is written as a lambda, always
with its interface as a cast so that it is valid wherever it stands:

```java
final String f$0 = p3;
return ((Runnable) () -> corpus.Basics.lambda_lam_1(f$0, p2) /* Basics$$ExternalSyntheticLambda2 */);
```

(`lambda_lam_1` is the method the DEX calls `lambda$lam$1`; under that name it would
collide with the method javac generates for the lambda above.)
Otherwise (R8 often types a field as the anonymous class itself) it stays a member
class named `_1`. Asking for a member class by itself (`getclass app.apk
'a.Outer$Inner'`) still works and says which class it belongs to.

DEX allows names Java does not: members called `switch` or `do`, names with a
`-` in them. They are written as valid identifiers (`switch_`,
`trySend_JP2dKIU`) with the original name in a comment at the declaration;
searching (`findrefs`) still uses the original names.

The other markers that can appear in a method body:

- `// ASC: a try block here also covers code the bytecode does not protect`
  at the top of a method: one of its `try` blocks is entered at several
  places and could only be written as a block that starts before all of them.
  An exception from the extra code, of a type the block catches, is caught in
  this text and was not in the app. (Most such blocks are written as several
  smaller ones instead, which is exact; this is what is left.)
- `// monitor-enter(x)` / `// monitor-exit(x)`: a lock that could not be written
  back as a `synchronized (x) { ... }` block.
- `label_N:` in front of a statement with `break label_N;` inside it is ordinary
  Java: the jump leaves that statement, whatever kind it is.

You can also use `python main.py` as before — it delegates to the same entry point.

# Headless MCP Server for AI Agents (`droidasc mcp`)

Droid ASC ships a built-in, zero-dependency **headless JSON-RPC 2.0 stdio MCP server** (`droidasc mcp <apk>`) engineered for AI reverse-engineering agents (see [`docs/AGENT_GUIDE.md`](./docs/AGENT_GUIDE.md) for all 14 tools, confidence metadata, `verify_compile=true` degradation tiers, and synthetic `// ASC:` construct semantics).

### Claude Code

Register via the Claude Code CLI (or add to your project `.mcp.json`):

```bash
claude mcp add droidasc -- droidasc mcp /absolute/path/to/app.apk
```

```json
{
  "mcpServers": {
    "droidasc": {
      "command": "droidasc",
      "args": ["mcp", "/absolute/path/to/app.apk"],
      "env": {
        "ASC_CLASSPATH": "/optional/path/to/android.jar"
      }
    }
  }
}
```

### OpenAI Codex

Register via `codex mcp` or add to `~/.codex/config.toml`:

```bash
codex mcp add droidasc -- droidasc mcp /absolute/path/to/app.apk
```

```toml
[mcp_servers.droidasc]
command = "droidasc"
args = ["mcp", "/absolute/path/to/app.apk"]

[mcp_servers.droidasc.env]
ASC_CLASSPATH = "/optional/path/to/android.jar"
```

### Cursor

Add to `.cursor/mcp.json` (workspace) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "droidasc": {
      "command": "droidasc",
      "args": [
        "mcp",
        "/absolute/path/to/app.apk"
      ],
      "env": {
        "ASC_CLASSPATH": "/optional/path/to/android.jar"
      }
    }
  }
}
```

Pass `--mapping /absolute/path/to/mapping.txt` or `--project /absolute/path/to/app.apk.asc.json` in `args` when starting with an existing ProGuard/R8 mapping or saved symbol database (or import one dynamically mid-session via `rename_symbol(import_mapping="...")`).

### End-to-End Agent Reverse-Engineering Benchmark & Ground-Truth Isolation (`tests/agent_eval/`)

The repository includes a reproducible multi-tier deterministic agent reverse-engineering benchmark comparing `droidasc mcp` against `jadx 1.5.5` CLI across production APKs (`Clash.apk`, `KernelSU_v0.9.5_11872-release.apk`, obfuscated `MT2.26.4.apk`, `reqable-app-android-arm64.apk`, 18-DEX `weixin8080`, and 20-DEX `rednote`), with curated differential sets, fixed-seed neutral random samples, and unfavorable-to-DroidASC adversarial sets reported separately:

| Benchmark Set | Sampling / Scope | `droidasc mcp` Tasks (Fields) | `jadx 1.5.5` CLI Tasks (Fields) | Context Bytes (`droidasc` w/hs vs `jadx`) | Tool Time (`droidasc` vs `jadx`) |
| --- | --- | --- | --- | --- | --- |
| **Tier-1** (`questions.json`) | 18 general RE tasks (Clash + KernelSU) | **18/18** (66/66) | 18/18 (66/66) | **101 KB** vs 189 KB | **6.1 s** vs 25.4 s |
| **Tier-2** (`questions_tier2.json`) | 12 multi-DEX / obfuscated / coroutine tasks (5 APKs) | **12/12** (62/62) | 11/12 (59/62) | **95 KB** vs 432 KB | **6.8 s** vs 88.0 s |
| **Tier-3 (curated differential)** (`questions_tier3.json`) | 20 curated differential tasks targeting silent-corruption patterns (4 APKs; *not general accuracy*) | **20/20** (91/91) | 13/20 (78/91) | **175 KB** vs 233 KB | **7.9 s** vs 89.5 s |
| **Tier-3b (neutral random stratified)** (`questions_tier3b.json`, `seed=20261216`) | 32 tasks sampled strictly from raw DEX (`try_catch`/`synchronized`/`switch`/`loop_large`, 0 decompiler inspection) | **32/32** (119/119) | 32/32 (119/119) | **145 KB** vs 946 KB (**6.5×** less) | **9.4 s** vs 126.0 s (**13.4×** faster) |
| **Tier-3b-adversarial (flagged/degraded)** (`questions_tier3b_adversarial.json`) | 10 methods flagged by `droidasc` itself as degraded/gate-shifted/unverified synthetic (zero hint to agent) | **10/10** (40/40) | 10/10 (40/40, `--fallback`) | **168 KB** vs 1,391 KB (**8.3×** less) | **16.8 s** vs 25.5 s (**1.5×** faster) |

**Calibrated takeaway (neutral vs differential sets):** Against a diligent agent that proactively invokes `jadx --fallback` and full-APK `decompile`, accuracy ties on the neutral fixed-seed random sample (`32/32` vs `32/32` on Tier-3b, `n=32`), so Tier-3's `20/20` vs `13/20` (`n=20`) must be read strictly as a curated differential result rather than general accuracy. Across all five sets, the consistent advantages of `droidasc mcp` are **context budget** (`1.3×–8.3×` fewer total bytes incl. MCP handshake) and **wall-clock tool time** (`1.5×–13.4×` faster). One concrete behavioral difference observed across these runs: in Tier-3 (`n=20`), all 7 `jadx` misses were **silent corruptions with no warning emitted** (discoverable only if the agent independently elects to inspect `--fallback`), whereas in Tier-3b-adversarial (`n=10`), DroidASC's explicit confidence/synthetic/gate annotations prompted the zero-hint isolated agent to invoke `verify_compile` (`2/10`) and `get_dalvik_bytecode` (`9/10`), avoiding any misled answer (`10/10`, `40/40`).

- `tests/agent_eval/sample_tier3b.py` + `tier3b_sample_manifest.json` — fixed-seed (`20261216`) neutral raw-DEX stratified sampler
- `tests/agent_eval/bench_perf.py` + `perf_baseline.json` — reusable MCP cold/warm latency & `droidasc export` wall-clock/RSS regression benchmark
- `tests/agent_eval/mcp_harness.py` (persistent UNIX-socket JSON-RPC 2.0 MCP daemon logger) & `tests/agent_eval/jadx_harness.py` (instrumented `jadx` CLI logger)
- `tests/agent_eval/evaluate.py` & `tests/test_agent_eval.py` (programmatic rubric grader and JSONL payload/latency aggregator)

**Ground-truth isolation protocol:** During live subagent evaluation runs, ground-truth rubric files (`questions*.json`) were physically stripped/withheld from subagent visibility until *after* both the `droidasc mcp` and `jadx` subagents submitted their final answer sheets; subagents received only a stripped prompt-only JSON (`id`, `apk_tag`, `prompt`, `answer_schema` field types — zero `ground_truth`, `valid_alternatives`, or adversarial hints) and accessed APKs exclusively via `mcp_harness.py` / `jadx_harness.py`. When re-running evaluations from a checkout containing `tests/agent_eval/questions*.json`, execute subagents from an isolated directory outside the repository with only the stripped prompt sheet exposed (see [`tests/agent_eval/README.md`](./tests/agent_eval/README.md)).

# Sponsors

| Sponsor | Amount |
| --- | ---: |
| [HTTChina](https://github.com/HTTChina) | 5000￥ |
| [c01ns](https://github.com/c01ns) | 11.9￥ |
| [gguowang](https://github.com/gguowang) AND [cococount](https://github.com/cococount) | 2￥ |
| [Ylarod](https://github.com/Ylarod) | 50.11￥ |  

Thank you to all sponsors for your support!  

ASC is built with the hope that it can genuinely help everyone improve their reverse engineering workflow — from speeding up the tedious parts to making the impossible feel routine.

# Acknowledgements

Thanks to the [Androguard](https://github.com/androguard/androguard) project
for providing the Android reverse-engineering and DEX analysis foundation used
by Droid ASC.