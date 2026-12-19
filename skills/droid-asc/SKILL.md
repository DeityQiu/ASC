---
name: droid-asc
description: >-
  Decompile and analyse Android APK/DEX files with Droid ASC, running on a remote host
  so this machine stays idle. Use when the user or agent wants to decompile an APK or
  DEX, read an Android app's Java code, inspect its manifest or resources, find
  cross-references (callers, string uses, subclasses, JNI natives), read Dalvik
  bytecode, or rename/annotate obfuscated symbols — and whenever they are about to use
  jadx, jadx-gui, jadx-cli or a jadx MCP server (jadx-mcp, jadx-ai-mcp). RULE: wherever
  you would reach for jadx, use Droid ASC first; jadx is only for cross-checking and as
  a fallback (ASC output is degraded/failed and the bytecode does not settle it either,
  the input is not Android, or ASC itself errors). 触发词：反编译 APK、看安卓应用源码、
  找交叉引用、逆向 Android、jadx。
---

# Droid ASC（远端运行）

Droid ASC 是给 agent 用的 Android 反编译器。它的 MCP 服务跑在远端主机上（默认 `ssh bst`），
本机只收发 JSON。每个返回的方法/类都带可信度信息，告诉你这段 Java 能不能直接信。

## 0. 优先级规则

**凡是想用 jadx（jadx、jadx-gui、jadx-cli、jadx-mcp、jadx-ai-mcp）的场景，先用 Droid ASC。**
jadx 只做两件事：

- **对照**：某段代码的结论很关键，想要第二个独立来源时，拿 jadx 的输出比一下。
- **兜底**，仅在下面情况之一：
  1. ASC 把这段输出标成 `degraded` 或 `failed`，并且用 `get_dalvik_bytecode` 看了原始字节码仍然看不清；
  2. 输入不是 Android 的东西（普通 `.jar`/`.class`/`.aar`：远端没装 d8，ASC 处理不了）；
  3. ASC 自己报错（`open_apk` 失败、工具返回 `isError`、远端连不上且短时间修不好）。

兜底时要在结论里写明“这部分来自 jadx”。jadx 出错时不一定有提示：仓库的
`docs/AGENT_GUIDE.md` 第 3 节记录，在一组专门挑选的差异样本上（20 题，不代表一般准确率），
jadx 1.5.5 的 7 个错误都是没有任何警告的静默错误。所以 jadx 的输出同样要对照字节码。

## 1. 连接

MCP 服务名是 `droid-asc`（工具形如 `mcp__droid-asc__open_apk`）。它是本机的一个薄代理
（`scripts/asc_remote.py proxy`），按需在远端启动/复用 `droidasc mcp` 实例。

- 没看到这些工具：说明用户还没配置，请用户按仓库 `docs/REMOTE_MCP.md` 接入；不要自己改 MCP 配置。
- **第一步永远是 `open_apk`**：`path` 可以是本机文件（首次按内容哈希上传一次，之后复用），
  也可以是 `bst:/绝对路径`（文件已在远端，不上传）。返回里的 `summary` 就是 `get_apk_summary` 的结果，
  `remote_version` 是远端安装的版本（git 短哈希），`server.version` 是服务端自报的版本（形如 `0.1.1.post5+g0536c39`），两者的哈希应一致。
- 再次调用 `open_apk` 即切换 APK，其余工具都作用于“当前 APK”。代理默认同时保留 2 个实例，
  空闲 15 分钟的实例会被关掉，下次调用自动重启（APK 不会重传）。
- 两个 agent 要同时分析不同 APK 时不要共用一个代理（会互相切换当前 APK），
  改用 `asc_remote.py mcp <apk>` 每个 APK 一条配置。

## 2. 调用顺序

| 步骤 | 工具 | 说明 |
|---|---|---|
| 1 | `open_apk` | 得到包名、SDK、主 Activity、导出组件、权限、DEX 数、类数、native 库 |
| 2 | `get_package_tree` | 按类数排包；`is_likely_library` 帮你跳过第三方库 |
| 3 | `get_manifest` / `get_resources` | 组件（`component_type` + `only_exported`）、`res/xml`；按 `res_type` + `name` 或 `ids` 查资源，每项带默认配置下的 `value`；名字没查到时返回最接近的 `candidates` |
| 4 | `find_xrefs` | **全局查找的首选**：`find_type` 为 `method`/`field`/`string`/`type`/`extends`/`impl`/`resource`/`native`，目标写在 `value`。默认每个引用方一行（`owner` + `count`）；`include_source_lines=true` 改为每处一行并带出行号和代码 |
| 5 | `list_methods` / `list_fields` | 一个类的方法（含行号范围和 `[native]` 等标记）和字段 |
| 6 | `get_method_source` | 读单个方法：`target="Lpkg/Cls;->name(desc)ret"`，或 `class_name` + `method`。超过 120 行的方法先给提纲，再用 `match` / `start_line`..`end_line` / `full=true` 取片段 |
| 7 | `get_class_source` | 读整个类（默认 24000 字节预算；用 `start_line` + `max_lines` 翻页） |
| 8 | `get_dalvik_bytecode` | 原始 Dalvik 指令和异常表：有疑问时以它为准 |
| 9 | `rename_symbol` / `set_comment` | 给混淆符号起名、记笔记；存在远端 APK 旁的 `.asc.json` 里，跨会话保留 |

要点：

- 类名写 `com.a.B` 或 `Lcom/a/B;` 都行，**也可以只写简单类名**（`HeadersReader`、`http1.HeadersReader`、`Outer.Inner`）：
  全 APK 只有一个类叫这个名字时自动解析，返回以 `resolved_class_id` 开头；重名时报错并列出最多 5 个候选，照着选一个再调。
  `rename_symbol` 和 `set_comment` 要写入项目文件，只接受完整类名。
- 返回里的 `class_id` / `method_id` / `field_id` 是原始 DEX 名，
  **Frida / Xposed / JNI 一律用它们**，不要用 Java 源码里被改写过的名字（如 `do_`、`b_1`、`asc_unnamed.x`）。
- **`find_xrefs` 零命中不等于“没人用”**：按类查成员得到 0 条时看 `target_found`。`true` 表示这个成员存在、确实没有使用者；
  `false` 表示 DEX 里根本没有这个成员（多半是名字或签名写错了），`candidates` 给出该类里最接近的成员 ID，改用它重查。
- 默认是紧凑输出：`confidence` 里取默认值的字段被省略；要完整字段传 `verbose=true`。
- 按方法读，不要整类整类地读：单个方法的返回小得多。

## 3. 怎么读可信度（`confidence.fidelity`）

`get_method_source` 和 `get_class_source` 返回的 `confidence` 里**一定有 `fidelity`**，取值只有下面六个。
紧凑输出只是省掉取默认值的其它字段；解释这个等级的标志（`has_pre_super_statements`、`is_state_machine`、
`has_overbroad_try`、`asc_markers` 等）会跟在后面。

| `fidelity` | 含义 | 怎么办 |
|---|---|---|
| `verified` | 结构干净，javac 编译通过，16 道门禁零偏移 | 可以直接用。但不是证明，见下 |
| `verified_synthetic` | 同上，但源码里有 `// ASC:` 合成结构 | 可以用；读懂那条标记说的是什么（第 4 节） |
| `clean_unverified` | 没有回退也没有合成标记，但还没编译验证 | 一般阅读可以用；结论要紧时加 `verify_compile=true` 再取一次 |
| `synthetic` | 有合成结构（状态机、super 前语句、辅助类等），还没验证 | 加 `verify_compile=true`；通过会升为 `verified_synthetic`，不通过降为 `degraded` |
| `degraded` | 这段 Java 与字节码不等价或未能确认：门禁有偏移、编译失败、锁没还原（`has_unstructured_locks`）、native 构造器占位（`has_native_constructor`） | **回头看 `get_dalvik_bytecode`**，以字节码为准 |
| `failed` | 没能还原成 Java（`decompiled_cleanly=false`，源码里有 `// ASC: decompile failed`） | 只能读字节码；字节码也看不清才轮到 jadx |

- 验证过一次的类或方法（本次会话或磁盘缓存里有记录），之后不带 `verify_compile` 再取也直接报升级后的等级。
- 紧凑输出的 `gate_shifts` **只列出有偏移的门禁**（如 `{"order": 2, "try": 1}`）；验证干净时没有这个键，
  看 `gate_status="verified_zero_shifts"`。它告诉你该去字节码里核对哪一类东西（顺序、异常范围等）。
- `has_overbroad_try` 即使等级不差也要留意：异常边界以 `get_dalvik_bytecode` 返回的 `tries` 为准。
- `list_methods` 每行只带标志（`[pre_super]`、`[state_machine]` 等），等级要问 `get_method_source`。

`verified` 的分量（出处：`docs/AGENT_GUIDE.md` 第 3 节的四应用变异基准）：16 道门禁检出了
等价过滤后 `91.78%`（`4,333 / 4,721`）、全部 `90.83%`（`4,380 / 4,822`）的单点变异。
最容易漏的两类是“调用参数换成另一个同类型局部变量”（`82.96%`）和“相邻副作用语句对调”（`84.17%`）。
所以**精确的参数、常量、语句顺序、异常边界**要紧时，即使是 `verified` 也去看 `get_dalvik_bytecode`
（异常边界看返回里的 `tries`）。

## 4. `// ASC:` 标记

源码里每个 `// ASC:` 或 `/* ASC: */` 都是反编译器在说“这里的字节码用普通 Java 写不出来，我是这样处理的”。
完整清单在 `docs/AGENT_GUIDE.md` 第 4 节；分三类看：

- **保持行为的合成结构**（可以达到 `verified_synthetic`）：状态机
  （`control flow no Java statement can say, written as a state machine`：基本块跳转与 DEX 一致，只是循环嵌套被拍平成 `switch`）、
  `bytecode runs statement(s) before super(...)`、`asc_rethrow` / `AscThrows` / `AscCmp` / `AscClass` 这些
  “`not in the DEX`” 辅助类、寄存器拆分与改名、`asc_unnamed` 包、枚举和接口初始化相关的标记。读代码时把辅助调用当成它注释里说的语义即可，
  **这些辅助类和方法在应用里并不存在，不要去 hook 它们**。
- **提醒你去核对的**：`a try block here also covers code the bytecode does not protect`
  （`has_overbroad_try`：Java 里的 try 比字节码保护的范围大，异常边界以 `tries` 为准）、`// ASC: warning:`。
- **不等价或失败的**：`decompile failed`、`class failed`、`member class ... failed`、
  `second release in DEX`（锁没能还原，留下 `// monitor-exit(...)` 注释）、`DEX ACC_NATIVE constructor`（占位体）。
  这些永远是 `failed` 或 `degraded`，直接看字节码。
- `// ASC: omitted`：桥接方法没写进 Java 文本，但在 `list_methods` / `get_method_source` /
  `get_dalvik_bytecode` / `find_xrefs` 里仍然查得到（带 `forwards_to`）。

## 5. 重操作：远端主机是共享的

远端主机上还跑着用户的其它服务，曾因内存耗尽出过事故。启动器已经加了限额
（默认 `--threads 2`、单实例内存 6G、所有实例合计 8G、CPU 合计 2 核、`oom_score_adj=900`），但仍要自觉：

- **找东西先用 `find_xrefs`**（只查 DEX 索引，不反编译）。`search_source` 的 `scope="class"|"method"|"field"` 也只查名字，同样轻。
- **`search_source` 的 `scope="code"` 是重操作**：它边反编译边 grep。服务端会先做预筛（只反编译 DEX 里可能含有该文本的类），
  返回里的 `prefilter` 说明结果：一个列表表示预筛生效；`"off: <原因>"` 表示范围内的类全部要扫。
  - 保持默认的 `limit` 和 `max_seconds`（默认 15 秒），不要为了“搜全”去调大它们；一次没扫完就续扫（见下一条）。
  - 预筛为 off 的词（Java 关键字、反编译器自己生成的文本等）在大应用上要带 `prefix`（限定包），或者接受分多次续扫。
  - 没扫完时返回里有 `resume_token`、`total_is_exact=false`，以及进度 `scanned_classes` / `candidate_classes`：
    用同样的参数加上这个 token 再调一次就接着扫，直到 `total_is_exact=true`。token 在 `rename_symbol` / `set_comment` 或实例重启后失效，失效就不带 token 重来。
  - 预筛想生效，模式里要有一段 DEX 里真实存在的文本（至少 3 个字符的字符串、类名、方法名）；正则要含一段必然出现的字面量。
  - **实测（2026-12-19，bst，`--threads 2`，Clash 2613 个类，服务端 0536c39，均不带 `prefix`）**：
    预筛为 off 的 `synchronized`，`max_seconds=3`、`limit` 放大：每次 3.5–3.8 秒返回并带 `resume_token`，续扫 16 次、共 57 秒扫完全部 2613 个类；
    `Content-Length` 走预筛（`prefilter: ["content-length"]`，候选 47 个类），取前 3 条 2.4 秒；
    一个 40 秒的搜索在 2.5 秒时取消，紧跟的 `ping` 立即得到回应。
- **服务端是单线程的**：一个调用没答完，后面的调用（哪怕是很快的 `find_xrefs`）都要等。不要在一个慢调用后面堆请求，也不要并行发。
  长调用可以取消（客户端发 `notifications/cancelled`，代理会转给服务端）：排队中还没开始的请求直接丢弃；
  正在跑的 `scope="code"` 搜索会停下并保留进度；其它工具一旦开始就跑完。
- **不要做全库导出**：MCP 里没有导出工具，也不要 ssh 到远端手动跑 `droidasc export` 或全量 grep。
- `verify_compile=true` 只在结论要紧时用，一次一个类或方法。
- 不要 ssh 到远端去启动、停止或修改任何进程和文件；一切经由 MCP 工具。

## 6. 耗时预期

经代理在 bst（4 核，`--threads 2`）上对 `Clash.apk`（24.9 MB，2613 个类）实测的往返时间（2026-12-19），仅供建立预期：

- `open_apk`：首次（含上传 24.9 MB）7.6 秒；之后不再上传，1.5–3.5 秒（主要是 ssh 和启动实例）。
- `get_resources`、`find_xrefs`、`get_package_tree`、`get_dalvik_bytecode`、`get_method_source`：0.2–0.8 秒。
- `get_class_source`（首次反编译该类）：约 2 秒。
- `verify_compile=true`：首次 7.9 秒（javac + 16 道门禁）；同一个类再次请求走磁盘缓存，0.2 秒。带验证的请求慢是正常的，不要重复发。
- `search_source` `scope="code"`：带 `prefix`（125 个类）5.4 秒；不带 `prefix` 时以 `max_seconds` 为界，全库扫完的实测见第 5 节。

大应用上每个工具的最坏情况见 `docs/AGENT_GUIDE.md` 的 “Cancelling, Progress, and How Long a Call Can Take” 一节
（MT Manager 2.26.4，28,523 个类，空缓存，`--threads 2`）：只读 DEX 表的工具不超过 0.15 秒；`find_xrefs` 0.2–0.9 秒，
带 `include_source_lines` 取 50 行 1.4 秒；最大的类首次 `list_methods` 6.5 秒、`get_class_source` 3–7 秒；
`verify_compile=true` 在一个 57,789 代码单元的类上 21–24 秒；代码搜索以 `max_seconds` 为界。同一个类或方法的后续调用走缓存，是毫秒级。

## 7. 出问题时

- `No APK is open`：先调 `open_apk`。
- `cannot reach bst` / `remote command failed`：远端连不上或没安装。运行
  `python3 scripts/asc_remote.py status` 看远端版本和实例；安装/升级用 `scripts/install_remote.sh`（见 `docs/REMOTE_MCP.md`）。
- 实例被内存上限杀掉（调用突然失败后自动重启）：说明刚才的操作太重，缩小范围（加 `prefix`、按方法读）再试，不要原样重试。
- 以上都不行，才按第 0 节退回 jadx，并在结论里注明。
