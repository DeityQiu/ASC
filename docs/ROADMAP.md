# Droid ASC 修复路线图

目标：让 ASC 从"快速检索 + 粗看"提升到可以替代 jadx 的反编译器。

排序原则：**先让错误可见，再修会误导结论的错误，然后修可用性，最后补能力。**

执行顺序：P0 → P1 → 2A → P3 → 2B → P4 → 2C → 决策点 → P5 / P6。

## 现状基线（2026-11-27）

- 稳定性：6 个真实 APK 共 42,474 个类批量反编译，0 个类崩溃，2 个方法反编译失败
  （P1 之前这类方法会被静默丢弃）。2C 完成后：6 个 APK 共 72,789 个类（Clash、MT 全量，其余每个 DEX 抽 400 个类），
  0 个类崩溃，0 个方法失败。
- 确定性：同一批 42,474 个类用不同 `PYTHONHASHSEED` 跑两遍，输出逐字节一致。
- 语法合法性（`tests/java_syntax_stats.py`）：Clash.apk 2,613 个类里，P1 完成时
  1,410 个（54.0%）有语法错误，共 6,479 处；2A 完成后 1,370 个（52.4%），共 5,950 处；
  P3 完成后 116 个（4.4%），共 1,081 处；2C 完成后 84 个（3.2%），共 948 处；
  3.13 完成后 11 个（0.4%），共 17 处；3.22 之后 3 个（0.1%），共 5 处。
- 可编译性（`tests/java_semantic_stats.py`，需要 Android 框架 jar）：Clash 能通过语法分析的类里，
  零错误通过 javac 类型检查的比例，6D.1 之后 2,088 / 2,529（83%），3.13 之后 2,423 / 2,602（93%），
  枚举和桥方法之后 2,479 / 2,602（95%），3.22–3.24 之后 2,529 / 2,610（97%）；
  语义错误总数 1,099 → 583 → 388 → 212。
- 语义正确性：`tests/test_corpus.py` 里已知 Bug 用例（`expectedFailure`）P1 完成时 25 个，
  2A 完成后 16 个，P3 完成后 11 个，2B 完成后 8 个，P4 完成后 6 个，2C 完成后 0 个。
- 行为一致性（2C 新增）：`tests/test_roundtrip.py` 把反编译出的 `corpus/Control.java` 重新用 javac
  编译，和原始类跑同一组输入并比较输出。语法检查发现不了"丢了一条语句"或"块结束在错误位置"，
  2C 里有两处错误（共享的循环步进被丢、catch 里多写一条 return）就是靠它发现的。
- 结构可信度：2C 完成时，Clash 13,090 个有方法体的方法里 380 个（2.9%）带有
  `// ASC: goto`、`// ASC: incomplete` 或 `// monitor-` 标记，控制流不可信。
  6A 完成后：13,054 个方法（99.72%）由新的结构化生成，构造上不丢边；
  36 个方法（0.28%）回退到旧实现并带标记。代价是可读性：809 个方法（6.2%）里出现带标签的代码块，
  共 1,662 个标签，是 6B 要减少的对象。72,789 个类回归 0 崩溃、0 失败方法，语法错误数不变，
  单线程耗时比旧结构化多约 6%。

> CI 注意：`tests/benchmark_compare.py` 要求候选版本与基线的反编译输出逐字节一致才给出
> 性能结论。修正输出的改动（2A 起）必然让 `core` 和 `cli_getclass` 两项报
> `outputs differ`，需要维护者决定如何处理这条门控。

度量命令：

```sh
python tests/decompile_stats.py app.apk --sample 150   # 崩溃数 / 失败方法数 / 警告数
python tests/java_syntax_stats.py app.apk --sample 50  # 非法 Java 的数量和分类（需要 JDK）
python tests/run_tests.py --suite unit                 # 含语料库用例
```

## P0 回归基线 ✅ 已完成

| 项 | 结果 |
|---|---|
| 0.1 源码对照语料库 | `tests/corpus/`：Java 源码、`build.py`、两个预编译 DEX（普通 D8 构建和 `--no-desugaring` 构建）。`tests/test_corpus.py` 逐方法断言，已知 Bug 标 `expectedFailure`，修好后会以 unexpected success 提醒去掉标记 |
| 0.2 失败率统计脚本 | `tests/decompile_stats.py`，`--dump` 可导出逐类摘要用于两个版本对比 |
| 0.3 输出可编译性检查 | `tests/java_syntax_stats.py`，用 `javac --should-stop=at=PARSE` 只查语法 |
| 0.4 输出确定性（新增） | 原先同一个类每次运行可能得到不同的源码（6 次运行 6 种结果），原因是图算法遍历按内存地址哈希的集合。已改为按创建顺序编号（`dadguard/decompiler/node.py`），声明顺序和变量使用顺序改为保持插入顺序 |

## P1 让失败可见 ✅ 已完成

| 项 | 结果 |
|---|---|
| 1.1 不再静默吞异常 | `DvClass.process` 记录失败；输出 `// ASC: decompile failed: <原因>` 加方法签名 |
| 1.2 失败方法降级为 smali | 失败时列出指令；字节码本身无法解码时退回原始 code unit 的十六进制 |
| 1.3 补齐 opcode 表 | `INSTRUCTION_SET` 扩到 0x00–0xff。`invoke-polymorphic` 按普通调用输出；`invoke-custom` 对 `LambdaMetafactory` 输出 lambda 或方法引用，对 `StringConcatFactory` 还原成 `+` 拼接，其他 bootstrap 以注释标明；`const-method-handle` / `const-method-type` 有输出。未分配的 opcode 抛错而不是当 nop |
| 1.4 重建 DEX 时重映射新索引类型 | proto、call site、method handle 的索引会被重写，重建的 DEX 带 `call_site_ids` 和 `method_handles` 表；`encoded_value` 的 `METHOD_TYPE` / `METHOD_HANDLE` 也会重映射 |
| 1.5 未知 opcode 报警 | 重建阶段遇到无法解码的 opcode 时，在源码顶部输出 `// ASC: warning: ...` |
| 1.6 单个方法不再拖垮整个类（新增） | 原先一个方法的字节码无法解码会让整个类报错。方法分析改为按需进行，只有该方法被标记为失败 |

## P2 语义错误

### 2A 单点修复

已完成：

| 项 | 结果 |
|---|---|
| 2.1 `>>>` 输出成 `>>` ✅ | 新增 `Op.USHR`，`ushr-int` / `ushr-long` 及其 `2addr`、`lit8` 形式共 5 处改用它 |
| 2.2 数组元素丢失 ✅ | `filled-new-array/range` 展开整个寄存器区间 |
| 2.3 `long[]` 被当成 double ✅ | `fill-array-data` 按数组元素类型解码：long 带 `L`，float/double、char、boolean 各自输出字面量 |
| 2.4 静态字段初值错误 ✅ | `EncodedValue` 按类型解码：short/int/long 符号扩展（原先 `-5L` 输出 `251`），float/double 右侧补零。float 输出最短的可还原字面量（`0.001f`） |
| 2.5 `insns_size` 按 16 位读取 ✅ | 改为 32 位，两段重复代码合并为 `_hollow_code_item` |
| 2.6 payload 不在方法末尾 ✅ | 解释器按长度跳过 payload 继续解码。同时修掉两个连带问题：超过 64KB 的方法在 0xffff 处停止重写；payload 数据被当成指令解码 |

| 2.14 `this` 被赋值、变量类型错误 ✅ | 两个根因都在 `split_variables`：未被读取的参数寄存器被复用时没有拆成新变量（输出 `this = 0;`）；同一寄存器的所有版本共用"最后一次写入"的类型（输出 `int v = new FileOutputStream(...)`、`catch (int v1)`）。现在每个变量按自己的定义点定型 |

| 2.13 构造函数调用脱离 `new` ✅ | 两种情形：对象建在被复用的 `this` 寄存器里，被误判成 `this()`/`super()` 调用；`invoke-direct/range` 作用在 `new-instance` 寄存器的副本上。都改为保持 `new T(args)` 一个表达式 |
| 2.16 数组存储的数组和下标互换（新增） ✅ | `ArrayStoreInstruction.replace` 把传播进来的下标赋给了数组槽位，输出 `X.ordinal()[int v] = 1` |
| 2.17 三路比较、long 字面量（新增） ✅ | `cmp-long` 等作为值使用时输出 `Long.compare(a, b)`；long 常量带 `L` |

顺带完成的 P3 / P4 条目：3.1（字段初值的 Python 值泄漏；`<clinit>` 里赋值的字段不再带 `= None`）、
3.2（字符串转义，非 BMP 输出代理对）、3.3（多余的 `)`）、3.4（`v = new T[] {...}`）、
方法注解恢复输出（此前因性能优化被静默关掉）且注解值按 Java 字面量输出。

### 2B 常量类型 ✅ 已完成

Dalvik 的常量指令只带比特位不带类型，常量的含义由使用点决定。新增一遍独立的处理
（`dadguard/decompiler/consttype.py`），在寄存器传播之后按使用点给常量定型：算术指令的操作数类型、
方法参数、字段和数组元素、返回类型、比较的另一侧。

| 项 | 结果 |
|---|---|
| 2.7 float/double 常量输出为比特位 ✅ | `a * 0.5f`、`p3 * 2.0`、`Double.NaN`，不再是 `1056964608` |
| 2.8 boolean / char / null ✅ | `return false`、`flag ^ true`、`c >= 'a'`、`p != null`、`v = null` |
| 只接收常量的变量（新增） ✅ | `v = 0` / `v = 1` 两个分支再 `return v` 的变量没有自己的类型，按使用点定型（`boolean v = false`） |
| 参数类型被寄存器复用覆盖（新增） ✅ | int 参数的寄存器后来被对象复用时，参数类型被改写，输出 `p3 < null` |

### 2C 控制流结构 ✅ 已完成

原实现把一个 try 当成"一个节点加它的后继"，所以只能表达最简单的形状。现在的做法
（`dadguard/decompiler/regions.py`）：一个处理块保护的是一组节点；保护同一组节点的处理块是同一个
try 的多个 catch 子句；节点集互相包含的是嵌套 try。每组节点向内补全（两段受保护代码之间不会抛异常
的代码）、向外补全（只能从组内到达且不会抛异常的代码），再从内到外包成 `TryBlock`。
`synchronized` 复用同一套机制：编译器生成的"解锁并重新抛出"处理块被替换成一个标记节点。

| 项 | 结果 |
|---|---|
| 2.9 `synchronized` 块 ✅ | `synchronized (x) { ... }`，支持嵌套、内含循环和 try、块内 return。Clash 里 470 处还原成功，6 处形状不符合的保留为 `// monitor-enter(x)` 注释 |
| 2.10 try/catch 归属 ✅ | 嵌套 try 各自带各自的 catch；同一个 try 的多个 catch 子句并列；`catch (A \| B e)`；try 包住整个循环、位于循环体内、catch 里 `break`、只靠 catch 构成的重试循环都能区分 |
| 2.11 `break label` / `continue` ✅ | 内层循环跳到外层：`continue label_1;` / `break label_1;`；循环出口有多个时优先选留在外层循环内的那个；循环体开头就是另一个循环时不再输出裸条件 |
| 2.12 条件分支丢赋值 ✅ | 编译器把多个分支相同的结尾合并成一个节点，原先只在第一个分支里输出，其余分支为空。现在短的共享结尾在每个分支各写一次 |
| 2.15 循环条件落在 try 块里时写出失败 ✅ | 随区域化一起解决，真实 APK 上 0 个失败方法 |
| 2.18 变量声明作用域（新增） ✅ | 变量在 try / if / 循环里第一次赋值、块外还要用时，声明提到块前（`int v; try { v = f(); } catch (E e) { v = -1; }`）。原先输出的代码无法通过编译 |
| 2.19 异常边上的数据流（新增） ✅ | 处理块能看到的赋值原先取"受保护节点执行完之后"的状态，导致 `r = 0; try { r = f(); } catch (E e) { use(r); }` 里的 `r = 0` 被当作死代码删掉，以及 `this = this.fetch()`。改为"进入节点时的状态 + 最后一条可能抛异常的指令之前的赋值" |
| 2.20 会抛异常的表达式被移出 try（新增） ✅ | 寄存器传播会把 try 内的调用内联到 try 之后的 `return` 里，这个 try 随之消失。现在保护关系不同的节点之间不传播可能抛异常的表达式 |
| 2.21 传播时嵌套使用未被替换（新增） ✅ | `f(v, v.g())` 只替换了直接操作数 `v`，嵌套的那个留下而定义已被删除，输出 `View v9_15.getRight()` |
| 2.22 跳到外层语句之后（新增） ✅ | `if` 里的 switch/循环跳到这个 `if` 之后的代码时，原先什么都不输出，实际执行路径是错的。现在输出带标签的 `break`（Java 允许给任意语句加标签）。Clash 里有 225 处 |
| 2.23 输出里没有出现的代码块（新增） ✅ | 结构化之后没被写出的节点，原先整块消失；现在在方法末尾以 `// ASC: incomplete` 注释列出 |
| 2.24 R8 的异常表（新增） ✅ | 处理块被自己或被同一 try 的另一个处理块保护、不会抛异常的代码被划进 try 范围，这些都会让 try 区域互相包含。结构化之前先清理 |
| 2.25 多维数组创建（新增） ✅ | `new int[][n]` 改为 `new int[n][]` |
| 2.26 跳到已输出代码的标记（新增） ✅ | 旧结构化每个节点只写一次，第二次到达时原先什么都不输出。现在跳转处输出 `// ASC: goto L_2c`，目标处输出 `// L_2c:`。只在回退路径上还会出现 |
| 2.28 复制链上的过期引用类型（新增） ✅ | `const/4 v5, 0; move v0, v5; move v1, v0`（v5 是被复用的 `this` 寄存器）让 v1 沿着 move 继承到 `this` 的类型，输出 `corpus.Control v1 = null; v1 += 10`。定型改为从空开始迭代，int 常量的类型让位于其他来源 |
| 2.29 boolean 当作 int 返回（新增） ✅ | `return r ? 1 : 0` 编译后直接返回 boolean 寄存器，原先输出 `return p4;`（方法返回 int），无法编译。现在输出 `return (p4) ? 1 : 0;` |
| 2.30–2.32 类型（6D.1） ✅ | `throw null`；boolean 作为 int 使用时的转换；存放不相关类对象的变量声明为 `Object` 并在使用点转型。见 P6 |
| 3.14 初始化块（6D.1） ✅ | `static { }` 末尾不再输出 `return;`；本类的 static final 字段用简单名赋值（限定名赋值 Java 不允许） |
| 2.27 解锁之后的代码被划进 `synchronized`（新增） ✅ | try 范围延伸到 `monitor-exit` 之后时，后面的代码（可能被别的分支共用）被当成锁内代码，整个 `if` 被包进同步块 |

2C 做完后进入决策点，见 P6。

## P3 输出合法性和 findrefs

| 项 | 改动点 |
|---|---|
| 3.1 Python 值泄漏 ✅ | 字段初值格式化：`None`→`null`，`True`→`true`，long 加 `L`，char 加引号 |
| 3.2 字符串转义 ✅ | 换成 Java 规则：转义 `"`，非 BMP 输出代理对 |
| 3.3 多余的 `)` ✅ | `writer.py` 的 `visit_filled_new_array` 写了 `'})'` |
| 3.4 `v6 = {1,2,3}` ✅ | `visit_fill_array` 改为 `new T[]{...}` |
| 3.5 abstract / native 方法丢参数 ✅ | 无 code item 时从 proto 生成参数列表 |
| 3.6 修饰符 ✅ | 过滤 `varargs`、`declared_synchronized`、`synthetic`；`enum` / `@interface` / `default` / `static {}`；`.class` 字面量；`this.` 与 `super.` |
| 3.7 findrefs 正则问题 ✅ | `string_locator.py` 默认 `re.escape`，新增 `--regex`；匹配限制在单个字符串内 |
| 3.8 findrefs 输出 ✅ | 聚合模式带方法签名，重载去重 |
| 3.9 暴露已有能力 ✅ | CLI 加 `findrefs extends` / `impl` |
| 3.10 ZIP 容错 ✅ | 未知压缩方法按 stored 处理；支持 ZIP64 |
| 3.11 catch 缺变量名（新增） ✅ | 输出 `catch (RuntimeException) {`，应带变量名 |
| 3.12 GUI 与 CLI 源码不一致（新增） ✅ | GUI 渲染 token 流，CLI 打印另一份单独拼出的字符串，两者已经漂移（语料库 34 个类里 25 个不同：强转后缺 `)`、`catch ()`、`interface class`）。现在 CLI 文本就是 token 流的拼接 |
| 3.13 标识符是 Java 关键字或非法字符 ✅ | 混淆或 Kotlin 改名后的名字（`Trace.switch(`、`trySend-JP2dKIU(`、类名 `-Buffer`）无法直接写成 Java。输出时按名字做确定的映射（`util.java_name`）：关键字加下划线（`switch_`），非法字符换成下划线；声明处用注释标出原名。映射只看名字本身，声明和所有引用自然一致；token 里仍带原始对象，导航和 findrefs 不受影响 |
| 3.15 void 调用被赋值（新增） ✅ | 私有方法和 `super` 的 range 调用返回 void 时被写成 `void v = obj.m();`，是提升阶段把"构造函数把对象交还给寄存器"的处理套到了所有 void 调用上 |
| 3.16 对象创建与构造函数被拆开（新增） ✅ | `new-instance` 之后、构造函数之前把引用复制到别的寄存器，或者原寄存器被复用，输出 `T v = new T; ... v(args);`。现在把复制推迟到构造函数调用之后，原寄存器被复用时由副本接管 |
| 3.17 注解里的类型和枚举值没有限定名（新增） ✅ | `@Retention(value=RetentionPolicy.CLASS)` 在没有 import 的输出里无法解析，改为全限定名 |
| 3.19 桥方法与原方法无法同时声明（新增） ✅ | Java 按名字和参数区分方法，虚拟机还看返回类型，所以 `Object clone()` 旁边的 `Foo clone()` 在源码里是重复定义。每组里第一个（真实方法优先于合成方法）保留名字，其余的声明改名为 `clone_bridge` / `name_2`，调用点不变 |
| 3.20 平台内部类用源码名（新增） ✅ | `java.util.Map$Entry`、`android.view.View$OnClickListener` 写成 `Map.Entry`、`View.OnClickListener`。平台包按名字判断；应用自己的成员类见 P5 的 5.3a |
| 3.21 枚举还原（新增） ✅ | `enums.py`：枚举类写成真正的 enum——常量带各自的构造参数（`LOW(1, "l"), HIGH(9, "h");`），去掉编译器加的 name/ordinal 参数和 `super(name, ordinal)`，不再输出 `values()` / `valueOf` / `$VALUES`。哪两个参数是编译器加的从字节码里看它们流向哪里（R8 会重排参数），构造函数被 R8 删掉、常量直接调 `Enum.<init>` 的情形也覆盖。Clash 的 32 个枚举里 29 个还原成功；常量带方法体（是子类）或常量字段被 R8 删掉一部分的保持原样 |
| 3.22 对象创建和构造函数不在同一个基本块（新增） ✅ | 构造参数里有分支时，`new-instance` 在前一个块、构造调用在后面的块（常常还经过一次寄存器复制），或者每个分支各调一个构造函数。复制改到构造调用之后；仍然合不到一起的，丢掉单独的分配语句，在每个构造调用处写 `new T(...)` |
| 3.23 在构造函数之外被赋值的 final 字段（新增） ✅ | R8 把字段初始化移出了构造函数，字段在 DEX 里仍标着 final。类内扫描到这种写入时，声明里的 `final` 改成注释 |
| 3.24 boolean 的位运算（新增） ✅ | `a ^ b`、`changed \|= update()`、`flag ^ true` 按操作数定型为 boolean，不再输出 `int v = (a ^ b)` 和 `(a ^ b) == 0` |
| 3.18 语法统计漏报（新增） ✅ | `java_syntax_stats.py` 用的 `--should-stop=at=PARSE` 只在有错误时生效，一批文件全部通过语法分析时 javac 会继续做类型检查并把语义错误算进来 |

## P4 类元信息

已完成：

| 项 | 结果 |
|---|---|
| 泛型 ✅ | 解析 `dalvik.annotation.Signature`（`dadguard/decompiler/signature.py`）：类的类型参数、父类和接口的类型实参、字段类型、方法的类型参数、参数和返回类型。签名与描述符的参数个数不一致时（枚举构造器、内部类）退回擦除后的类型 |
| `throws` ✅ | 来自 `dalvik.annotation.Throws` 或泛型签名 |
| 类注解、字段注解 ✅ | 与方法注解一样按 Java 字面量输出 |
| 注解元素默认值 ✅ | `int[] nums() default {};`，来自 `AnnotationDefault` |
| 编译器注解不再原样打印 ✅ | `dalvik.annotation.*` 只作为数据使用 |

未完成：

- 参数注解。
- import 简化，`$` 内部类名转成 `.`（需要 `InnerClass` 信息判断哪些 `$` 是嵌套关系）。
- 搜索范围扩展到静态初值和注解里的字符串。

## P5 相对 jadx 的能力缺口

1. `resources.arsc` 解析 ✅（`droidasc/asc_client/resources.py`）。自己读表，不用 axml 包里的解析器
   （那个在 tiktok 的多包表上查不到主包的 id）。只走一遍 chunk 头建立"包/类型 → 条目表位置"的索引，
   名字在被问到时才解码：Clash 0.01s、微信 0.01s、tiktok（21MB）0.05s、币安 0.17s。
   支持 UTF-8/UTF-16 字符串池、稀疏条目表、16 位偏移表、紧凑条目、多个包（功能模块）。
   - `getres`：按 id / 类型 / 名字列出资源，简单值（字符串、数字、尺寸、颜色、引用）取默认配置。
   - `getmanifest`：`@7F100036` 写成 `@string/application_name`，`?7F04...` 写成 `?attr/...`，
     框架的 `@android:01030011` 用 axml 包自带的名字表写成 `@android:style/...`。
   - 反编译输出：可能是资源 id 的整数常量后面跟注释，`2131296760 /* R.id.view_tree_lifecycle_owner */`
     （switch 的 case 也是）。数字保留，输出仍然能编译。表在第一次遇到这种数字时才读。
   - 资源名被混淆过的应用（MT、小红书、币安）名字就是占位符，注释没有信息量，但也不错。
2. 更多输入格式 ✅（`droidasc/asc_client/inputs.py`、`apk/loader.py`）。
   - 裸 `.dex`：原地读，当作只有一个条目的 APK。
   - APK 子目录里的 dex（`assets/x.dex`）：`listclass` / `findrefs` / GUI 一并列出；`getclass` 在
     `classes*.dex` 里找不到时才去看（找它们要走完整个中央目录，不放在启动路径上）。
     名字叫 .dex 但内容不是的（加固壳的加密数据）跳过。
   - APK 包（`.xapk` / `.apks` / `.apkm`）：把 base 和各个 split 的 dex、base 的 manifest 和资源表
     合成一个不压缩的 APK 形状的文件，放在缓存目录里，输入不变就复用。
   - `.jar` / `.aar` / `.class`：有 d8 就自动转换（`PATH`、`$D8`、`java -cp $R8_JAR`、
     `$ANDROID_HOME/build-tools`），没有就报错并说明怎么提供。D8 只认它支持的 class 文件版本。
3. 内部类、匿名类、lambda 合并回外层类。
   - 5.3a ✅ 成员类写进外层类：`getclass Outer` 输出里包含它的全部成员类（递归），按简单名声明，
     所有引用写成 `Outer.Inner`。判断依据是同一个 DEX 里是否存在外层类（`Outer$Inner$Deep`
     在 `Outer$Inner` 存在时属于它，否则属于 `Outer`，名字是 `Inner$Deep`）；外层类不存在的
     `$` 名字保持原样。成员类一律声明为 `static`，对外层对象的引用就是编译器生成的 `this$0`
     字段和构造参数，不依赖 Java 的隐式外层实例。匿名类 `Outer$1` 目前写成名为 `_1` 的成员类。
     单独查看成员类时，输出开头有 `// member class of ...`。Clash 的 2,613 个类合并成 1,518 个顶层类。
   - 5.3b ✅ 匿名类和合成的 lambda 类写在创建处（`inline.py`）：`new Comparator<String>() { ... }`。
     捕获的值（外层对象、局部变量）在创建语句前各声明一个 final 局部变量，类体里的
     `this.val$x` 改成这个变量；合成字段、构造函数和桥方法不再输出。条件很严：类名是数字或带
     `Lambda`，只有一个只做"存参数 + 调 super"的构造函数，只继承一个类或只实现一个接口，
     没有剩余的成员类，类体里不出现自己的类型名，类型没有出现在任何字段或方法签名里，
     非纯数字名的类不能有自己的状态字段。不满足的保持为成员类。
     Clash（R8 优化过）的 1,095 个成员类里只有 65 个满足条件：R8 会把字段类型收窄成匿名类本身、
     把多个匿名类合并成一个带 switch 的类，这些都必须保留名字。未经 R8 优化的应用比例会高得多。
   - 5.3c ✅ 类体只有一个方法、方法只有一个表达式的，写成 lambda：
     `((Runnable) () -> Outer.lambda_run_0(f$0, f$1) /* Outer$$ExternalSyntheticLambda2 */)`。
     参数重新命名为 `argN`（lambda 不能复用外层方法里的名字），总是带接口类型的强制转换，
     这样它出现在任何位置都合法，包括作为调用的接收者。类体里用到 `this`、局部变量或多条语句的
     保持匿名类形式。`lambda$name$0` 这类合成方法在输出里改名为 `lambda_name_0`：javac 会给
     我们写出的 lambda 生成同名方法，不改名就会重复定义（回环测试发现的）。
   - 5.3d 返回类型是类型变量的方法（`<X> X pick(...)`）里 `return` 补上 `(X)` 转换。
   - 回环测试覆盖语料库的全部三个类：`Control`、`Basics`、`Flow`。
   - 已知限制：别的类直接引用被内联的匿名类时（R8 的类合并会造成），引用处会找不到这个名字。
     内联处的注释（`{ // Outer$1`）给出了它在 DEX 里的名字。Clash 里有 14 处。
   - 已知限制：外层类和成员类不在同一个 DEX 时不会合并，这时引用它的地方仍写 `Outer$Inner`；
     成员类的访问修饰符取自类定义，`private` / `protected` 的内部类会显示成包可见。
4. 批量导出 ✅：`droidasc export app.apk -o out/`（`droidasc/asc_client/export.py`）。
   顶层类写到 `sources/包路径/类名.java`（成员类在外层类里），加上解码后的 manifest、`res/`
   （二进制 XML 解码、引用换成名字，其余原样）、`resources.txt`；失败的类写一个带原因的占位文件，
   并汇总到 `export-errors.txt`。多进程，一个大 dex 也按类分片并行：Clash 2,613 个类 5 秒。
   只差大小写的两个名字（R8 缩短资源路径后很常见）在不区分大小写的文件系统上都会落盘。
5. 重命名、注释、mapping.txt ✅（`droidasc/asc_client/names.py`）。
   - `rename` / `comment` / `names` 三个命令，内容存在输入文件旁边的 `<输入>.asc.json`；
     `getclass` / `export` / `grep` / GUI 自动读取。`--mapping mapping.txt` 应用 ProGuard/R8 的映射，
     `rename --import-mapping` 把它并进项目文件；手工起的名字优先于 mapping。
   - DEX 不改，反编译器照旧在 DEX 的名字上工作，名字在出文本的地方换：类名在"描述符 → Java 类型"
     这一个函数里（`util.get_type`），成员名和注释在成品 token 流上（token 自带它代表哪个字段/方法）。
     成员在声明它的类上起名，通过子类访问、在子类里重写的都沿继承链找到同一个名字。
   - 验证：语料用 R8 只做混淆（不优化不裁剪）生成 `corpus_obfuscated.dex` 和对应的 mapping，
     回环测试用"混淆 dex + mapping"反编译全部类，编译后与原始程序的输出一致——任何没换回来或
     换错的名字都会编译失败或行为不同。
   - 过程中修掉的：枚举头里的常量、注解里的枚举值原来不带字段身份，换不了名；编译器会自己重新生成
     的桥方法（`compare(Object,Object)` 转调 `compare(String,String)`）不再输出，否则和带泛型签名的
     类一起编译会"name clash"；（这一条后来发现删多了：D8 给它的 outline 类里的静态方法也打
     bridge 标志——同名同参数、只有返回类型不同的几个 `m()`——被当成桥方法删掉后调用点找不到方法，
     Clash 的 javac 错误 287 → 289。现在只删"实例方法、且方法体确实转调同名的那个"的桥方法，回到 287。）注解类型名的一个 lru_cache 会在换了名字表之后给出旧名字。
   - 嵌套按"换名之后"的名字判断 ✅：谁写在谁里面由类现在叫什么决定（`util.nested_parent` /
     `shown_descriptor`），不再看 DEX 里的名字。DEX 里叫 `a.b`、mapping 里叫 `Outer$1` 的类回到
     `Outer` 里面，并和未混淆时一样在创建处写成匿名类 / lambda；没被改名的成员类跟着被改名的外层类走
     （`Outer` 改成 `Main` 后 `Outer$Inner` 显示为 `Main.Inner`，仍在里面）。返回的始终是 DEX 描述符，
     反编译器其余部分照旧在 DEX 名字上工作。顺带修掉：捕获变量里的 lambda 原来被拼成纯文本，成员名
     换不进去（现在保留 token）；record 的 `$record$...` 辅助方法按换名后的名字识别。
     验证：混淆回环里合成类（`corpus.a` = `Basics$$ExternalSyntheticLambda0`、`corpus.k` =
     `Flow$Rec$$ExternalSyntheticRecord0`）回到外层类、内联数量与未混淆输出一致，编译运行结果一致。
   - 改名时只写简单名字则留在原位 ✅：`rename a.b.c Parser` → `a.b.Parser`，成员类
     `rename 'a.b.c$d' State` → 仍是 `c` 的成员；外层类再改名时，名字里以它为前缀的成员类一起改。
     写全名（带包名或 `Outer$Name`）则按所写的来，可以借此把一个类挪进另一个类里显示。
   - GUI 的改名和注释入口 ✅：光标在类、字段、方法名上按 `n` 是项目级改名（写进 `.asc.json`，所有
     打开的类重新反编译，类树和标签页标题同步）；在声明行按 `;` 是对该声明的注释（同样持久化）。
     光标在局部变量上 / 非声明行上仍是原来的"只改当前方法文本 / 只标当前行"，不持久。
     方法从调用点或重写处改名时，名字落在 APK 内最上层的声明上（查找是从类向上找，所以所有重写
     一起改）；构造函数转为改类名；`toString` 等 Object 方法、APK 之外声明的成员拒绝并说明原因；
     项目文件读不出来时拒绝写入，不覆盖。
   - 过程中发现的 GUI 既有问题 ✅：每次反编译后 `sys.modules` 被恢复成快照，反编译器自己的模块也被
     移除，下一次又导入出第二份；"哪些类存在、叫什么、资源名"是设置在模块上的，于是从打开的第二个类
     起成员类不再嵌套、资源名和改名也不生效。现在恢复快照时保留 `dadguard` / `droidasc` 自己的模块。
   - 已知不足：重写了 APK 之外的方法（如 `Runnable.run`）的方法也能被改名，改后源码里不再构成重写，
     只在状态栏提示；项目级改名后被重新反编译的标签页会丢掉其中的局部改名和行注释（状态栏会说明）；
     enum 的 `$VALUES`、`this$0` 这类按成员名识别的地方仍看 DEX 名字。
6. 高层语法还原：
   - enum ✅（3.21）；常量带方法体的 ✅：`ADD("+") { int ap(...) { ... } }`。每个这样的常量是枚举的一个
     成员子类的实例，子类去掉构造函数后就是方法体；常量的参数沿着"子类构造函数 → 枚举的合成构造函数 →
     枚举自己的构造函数"这条委托链从字节码里追出来。
   - record ✅：`record Rec(int a, String b) { ... }`。D8 脱糖过的（继承 `RecordTag`）和没脱糖的
     （继承 `java.lang.Record`）都认。分量的顺序取自那个"每个参数存进一个字段、别的什么都不做"的
     构造函数；字段、这个构造函数、编译器生成的 `equals` / `hashCode` / `toString` 和 D8 的辅助类
     不再输出。构造函数里还有别的逻辑的保持为普通类。
   - finally、try-with-resources、字符串 switch ✅（6B.4）；Kotlin 的 `use {}`、枚举 switch ✅（6B.6）。
   - Kotlin metadata ✅（参数名，`dadguard/decompiler/kotlin.py`）。`@kotlin.Metadata` 的 `d1` 是打包进
     字符串的 protobuf，`d2` 是它引用的字符串表。按字段号直接拆（不依赖 protobuf 库），取出构造函数
     和函数的参数名：带 JVM 签名的按签名对上方法，不带的（多数）按"名字 + 参数个数唯一"对上；
     扩展函数的接收者排第一个（`receiver`），suspend 函数的续体排最后（`continuation`）。
     对上的方法在声明和方法体里都用这些名字代替 `p1`、`p2`；是 Java 关键字的加下划线。
     实测：6 个样本里微信、币安、小红书保留了 metadata，但 R8 会把里面的参数名改写成 `p0`、`p1`
     （币安抽样 872 个带参数的方法里只有 30 个留着真名），这种看起来像本工具自造名字的一律不用。
     所以收益主要在没混淆或者加了 keep 规则的代码上。属性名、可空性、原始类名等其余信息没有用。
     语料是纯 Java，`corpus/Named.java` 手工带了一份按 kotlinc 格式编码的注解来测。
7. 代码全文搜索 ✅：`droidasc grep`。没有索引，每次把所有类并行反编译一遍边出边匹配
   （Clash 3.5 秒），所以不违反"零预处理"；要快速定位字符串/类型/方法/字段的引用仍然用 `findrefs`。

## P6 重写 IR 层

决定（2026-11-27）：**重写**。分期进行，每一期都与旧实现并存、可切换，用回环测试和真实 APK
统计验收后再切换默认值，不做一次性替换。

| 期 | 内容 | 状态 |
|---|---|---|
| 6A 结构化 | CFG → 语句树，保证每条边都被表达（`structure.py`、`treewriter.py`） | ✅ 已是默认 |
| 6B 可读性 | 减少 6A 留下的带标签代码块；不可约流图、不嵌套的 try 区域 | 6B.1 完成，其余未开始 |
| 6C SSA | 新的提升（按抛异常指令切块）、SSA、在 SSA 上做传播和死代码消除，替换 `dataflow.py` | 暂缓，见下 |
| 6D 类型 | 按实测的类型错误逐类修正；整套约束求解暂缓，见下 | 6D.1 完成 |
| 6E 清理 | 删除 DAD 的 `control_flow.py`、旧 writer 的结构遍历、`regions.py` 里只服务旧路径的部分 | ✅ 完成，见下 |

顺序的理由：2C 之后剩下的错误全部是结构性的（2.9% 的方法带标记），类型和数据流没有已知的
系统性错误，所以先换结构化，再换它下面的层。

### 6A 结构化 ✅

旧实现识别形状（循环、带汇合点的 if、switch），每个节点只在第一次到达时写一次，
流图不符合这些形状时就丢跳转或丢代码块。新实现按 N. Ramsey《Beyond Relooper》(ICFP 2022) 的
思路，构造上就是完整的：

- 代码沿支配树摆放；有多个前向前驱的节点（汇合点）放在一个带标签的代码块后面，用 `break label`
  到达；循环头变成 `while (true)`，回边变成 `continue`；只有一个前驱的节点就地展开。
  这样每条边要么是顺序执行，要么是 break / continue，没有"写不出来"的情况。
- try / synchronized 区域（沿用 `regions.py` 的区域计算）先收缩成一个顶点，区域内部单独翻译，
  跳出区域的边解析成外层的标签。区域可以任意嵌套。
- 得到的树正确但全是标签，再用一组保持语义的规则化简：块尾的 break 消掉、
  `L: { if (c) { A; break L; } B }` 变成 if/else、循环恢复条件、只含 if 和 break 的子树折成
  `&&` / `||` 条件、循环之后的代码移出循环。规则没覆盖到的地方保留带标签的 break——
  读起来不如 if/else，但执行结果与字节码一致。

拒绝的情形（写成状态机；6E 之前是回退到 DAD 的结构化）：不可约流图、
try 区域相互重叠而不嵌套、从中间进入区域。

验收数据见"现状基线"。

### 6C / 6D：先量再做

开始 6C/6D 之前先解决了"没有类型错误的度量"这个问题：`tests/java_semantic_stats.py` 把一个 APK 的
全部类反编译成源码树，连同 Android 框架 jar 一起交给 javac 做完整的类型检查，再按错误种类汇总。
这是第一次能在真实代码上数出类型错误。

Clash（2,529 个能通过语法分析的类）的结果改变了原来的判断：

| javac 语义错误 | 6D.1 之前 | 6D.1 之后 |
|---|---|---|
| 类型不兼容、操作数类型错误 | 约 125 | 约 22 |
| `return` 出现在初始化块里 | 40 | 0 |
| 给 static final 字段赋值 | 101 | 49（枚举常量，以及名字是关键字的字段，属 3.13） |
| 找不到符号 | — | 772（几乎都是引用了没通过语法分析的那 84 个类） |
| 方法重复定义（桥方法）、枚举被实例化等类结构问题 | 约 230 | 约 230 |
| **零错误通过编译的类** | — | **2,088 / 2,529（83%）** |

也就是说：类型错误总量本来就只有一百多处，集中在四种具体形态，在现有定型逻辑上逐类修掉
之后剩二十来处。挡住"反编译结果能编译"的主要是类结构层面的问题（P5 的枚举、桥方法、内部类命名）
和 3.13 的关键字标识符，不是数据流或类型推断。

因此调整顺序：

- **6D.1 ✅** 按实测逐类修正：`throw 0` → `throw null`；boolean 用在需要 int 的位置
  （实参、字段、返回值）写成 `((b) ? 1 : 0)`；一个变量存放互不相关的类的对象时声明为 `Object`，
  每个使用点按需要转型；初始化块里的 `return;` 去掉、自己的 static final 字段用简单名赋值。
- **6C（SSA）暂缓**。现有的到达定义 + def-use 网与 SSA 的 phi 网在"哪些定义属于同一个变量"上等价，
  2C 修正异常边之后没有再发现数据流层的系统性错误。等度量显示出这一层的错误再做。
- **6D 的其余部分**（剩下的二十来处：同一个 0/1 常量既当 boolean 又当 int 用、
  int 变量参与 boolean 运算）需要的是"按使用点而不是按变量定型"，可以在需要时小步做。
- 接下来对"能编译"贡献最大的是 3.13（✅ 已完成）、P5 第 6 项（枚举、桥方法）和
  P4 的内部类命名（`$` → `.`）。

剩余语义错误（Clash，212 处）的构成，供下一步取舍：

| 类别 | 数量 | 说明 |
|---|---|---|
| 构造函数参数对不上 | 56 | R8 删掉了子类的构造函数，`new Sub(args)` 实际调的是父类构造函数。只看被调用的类无法知道，需要调用点和类定义互相参照 |
| 找不到符号 | 48 | 多数是引用了仍然语法失败的 3 个类（接口里的静态初始化块） |
| boolean / int 互转 | 约 35 | 同一个 0/1 常量既当 boolean 又当 int 用；需要按使用点而不是按变量定型 |
| `this` 出现在 `super(...)` 之前 | 10 | R8 把语句移到了父类构造调用之前，Java 不允许 |
| 其他 | 约 60 | 引用类型不匹配、重载歧义等 |

### 6E 清理 ✅

语句树加状态机已经覆盖全部方法（6 个 APK 约 40 万个方法里没有一个再走旧路径），旧的结构化删掉了：

- `control_flow.py`（区间分析、循环/if/switch/短路识别）整个删除。
- 旧 writer 里按图遍历输出的部分（`visit_node`、`visit_loop_node`、`visit_cond_node`、
  `visit_switch_node`、`visit_try_node`……以及配套的 follow 栈、标签槽、`// ASC: goto` 和
  `// ASC: incomplete` 标记）删除，约 550 行。`Writer` 现在只剩方法头、表达式和声明位置；
  方法体由 `TreeWriter` 写。
- `regions.py` 里的 `catch_struct`（把区域包成 `TryBlock` 节点）和只为它服务的循环参数、出口选择删除。
- `basic_blocks.py` 的 `LoopBlock` / `ShortCircuitBlock` / `Condition` / `TryBlock` / `CatchBlock`，
  `node.py` 的 `Interval`、`LoopType` 以及节点上的 follow / latch / loop_nodes 等字段删除。
- `ASC_STRUCTURE=dad` 开关删除。树和状态机都表达不了的方法现在按"方法失败"处理（P1 的可见标记），
  不再有第三条路。
- 一并删掉的：DAD 的 JSON AST 输出（`dast.py`、`process(doAST=True)`、`get_ast`）。它建立在旧
  结构化的结果上，Droid ASC 从未调用；`Graph.draw` / `create_png` / `merge_inner` 这几个早已
  不可达的遗留函数。

`dadguard/decompiler` 从 16,870 行减到约 14,400 行。验证：全量测试通过；Clash（1,518 个文件）、MT（25,035）、
rednote（174,599）全部类导出，清理前后逐文件一致，没有导出错误。原来只在旧路径上跑的 `ControlFlowTests` 改为在语句树上跑并保留
（24 个里 18 个原样通过，4 个按新的等价输出改了断言，2 个测的是已不存在的 goto / incomplete 标记，删除）。

### 6B 可读性

1. 6B.1 ✅ 标签块还原成更自然的形状。新增三条规则：跳到一个很短的方法结尾（`return v;`）
   时直接把这个结尾写在跳转处；if 的各个出口共用的一两条语句在每个出口各写一份；
   `if (c) { A; break L; } else { B } C` 把 C 接到 else 里。Clash 里存活的标签块从 1,569 个降到 786 个，
   含标签的方法从 809 个（6.2%）降到 419 个（3.2%）。
   剩下的主要是"循环里找到结果就跳到公共收尾"和 try 有两个去向这两类，属于源码本身就需要
   标签或重复代码的形状。
2. 6B.2 ✅ 不可约流图：节点复制（Kotlin 协程状态机是主要来源）。循环有两个入口时，
   给其中一条进入循环的跳转单独复制一份它落到的那个节点（`structure._Copy`，只是同一个节点在树里
   出现两次，指令不复制），循环对这条路来说就从下一个节点开始；重复这一步，最多绕循环一圈就变成
   单入口。结果是循环前面多写一遍循环开头的那几句，没有 goto。每层最多复制 24 个节点，超过就仍然
   回退。Java 源码编不出不可约流图，所以测试是手工搭的四个流图（`IrreducibleTests`）：对每一种分支
   决策序列，语句树和原图必须走过同样的节点。
3. 6B.3 ✅ 重叠的 try 区域。实测下来"重叠"有三种来源，分别处理（没有合并成一个区域，那样会让
   处理器接住本来不归它管的异常）：
   - 两个 try 前后相接，中间隔着不会抛异常的代码：这段代码被算进了前一个 try，又是后一个的起点。
     现在前一个到后一个开始的地方为止（`regions._separate`）。
   - R8 把一个 catch 的范围裁剪到只剩真正会抛那种异常的几条指令（`lock()`、`unlock()`），这些指令
     相隔很远，闭合成一个区域就罩住了中间的一切。这样的处理器按"连在一起的受保护节点"拆成几个
     小 try（`regions._split_overlapping`，只在确实重叠时才拆），处理器的第一个节点（绑定异常变量的
     那个）给每个 try 各写一份，后面的代码共用。
   - 拆开之后有的小 try 嵌在别的 try 里面，而处理器在外面：处理器的第一个节点写进里面那个 catch，
     再跳出去。
   Clash：回退到旧结构化的方法 50 → 16 个（不可约 27 → 9，重叠 22 → 6，其余 1），
   `// ASC: goto` 标记 210 → 105 处，javac 语义错误 307 → 298，没有新增。
   剩下的 16 个：不可约的那 9 个是跳转的落点本身是一个 try 区域的中间（复制一个节点不够，
   要复制整个区域）；重叠的 6 个是两个范围各自连续又真的交叉。
   代价：标签块多了（936 → 1,052），这些方法以前是 goto 标记，现在是能编译的标签块。
4. 6B.4 ✅ finally、try-with-resources、字符串 switch 的还原（`dadguard/decompiler/sugar.py`，
   在语句树上做，`ASC_SUGAR=0` 关闭）。三元表达式未做。
   - **finally**：处理器是 `{ F; throw e; }`，并且 try 的每个出口后面都跟着一份 F 的副本时，
     删掉这些副本，处理器改写成 `finally { F }`。副本按结构比较，副本内部自己定义的变量按出现顺序
     对齐；副本里定义的变量如果在副本之外还被读到，就不动。出口包括：正常走完、`break` 到外层标签块
     （副本在那个块后面）、同级的其他 catch 块里紧跟着副本的 `return` / `break` / `continue`。
   - **try 范围被收窄的情况**：不会抛异常的条件判断不在编译器写出的 try 范围里，它守着的那条出路
     在 try 外面自带一份 F。先把 try 扩回去再转换，转换不成就原样撤回：
     `if (c) { F; return; } try { B }` → `try { if (c) return; B }`；
     `if (c) { try { B } } F;` → `try { if (c) { B } } F;`。
   - **try-with-resources**：处理器是
     `{ try { r.close(); } catch (Throwable s) { e.addSuppressed(s); } throw e; }`（外面可以套一层
     `if (r != null)`），副本是 `r.close();`。要求 `R r = ...` 紧挨在 try 前面、r 只赋值一次、
     在 try 之外没有别的用途，否则整条不动。嵌套的合并成 `try (A a = ...; B b = ...)`，
     外面只包了一层 catch / finally 的合并成一条语句。
   - **字符串 switch**：对 `s.hashCode()` 的 switch 逐条路径求值（`equals` 成立时给序号变量赋了几），
     得到"字符串 → 序号"的表，再把第二个 switch 的 case 换成字符串；序号变量除了第二个 switch
     不能有别的用途。哈希相同的字符串、共用一个分支的多个 case、R8 把初值挪到别处的写法都认。
     Kotlin 的 `when (s)` 和被 R8 合并过的只有一个 switch 的形式（分支体直接写在 `equals` 里面）
     也改成 `switch (s)`。
   - 实测（Clash，1,518 个顶层类）：`catch (Throwable) { ...; throw }` 从 200 处降到 79 处，
     还原出 finally 122 处、try-with-resources 9 处、字符串 switch 全部 7 处（59 个 case）。
     没还原的 79 处主要是 R8 按路径特化过的副本（处理器里是 `if (r != null) r.close()`，
     正常路径上因为已知非空只剩 `r.close()`）和 Kotlin 协程状态机，语法上不是同一段代码，
     保持原样（原样是对的，只是啰嗦）。
   - 同时修了一个已有规则的语义问题：`_repeat_returns` 会把方法结尾的短代码复制到跳转处，
     如果跳转处在 try 或 synchronized 里面而这段代码可能抛异常，复制进去就改变了谁来接这个异常。
     现在只有不会抛异常的结尾（`return 变量/常量/静态字段`）才复制进 try。代价是 Clash 里
     标签块从 854 个变成 936 个（其中一部分随后被 finally 还原消掉）。
   - 回归：6 个 APK 共 72,789 个类 0 类错误、0 失败方法；Clash 语法错误类仍为 3；javac 语义检查
     1,515 个可解析文件里 1,435 个无错（不变），语义错误 322 → 321。
   - 顺带暴露的旧问题（未修）：catch 的异常变量在 catch 块之外被用到时（两个 catch 汇合到同一段
     代码），变量的声明还留在 catch 头里，javac 报"找不到符号"。Clash 里有 2 处。
   - 已知不足：副本被常量传播改写过就对不上（`Flow.fin`：`a = -1` 之后的 `a += 100` 被折叠成 99）；
     第二段是 if 链而不是 switch 的字符串 switch 没处理。
5. 6B.5 ✅ 回环测试扩大到 `Basics` 和 `Flow`。
7. 6B.7 ✅ 不再回退到旧结构化；synchronized 的几种变形。
   - **状态机兜底**（`structure.dispatch`）：语句树表达不了的方法（跳进 try 中部、真正交叉的 try、
     落点是整个 try 区域的不可约流图）不再交给 DAD 的旧结构化（会留下不能编译的 `// ASC: goto`），
     而是写成状态机：每个基本块一个 `case`，`asc_pc` 记下一步去哪；受保护的块自己包一层
     `try { } catch (Throwable caughtN)`，在 catch 里按 VM 的顺序用 `instanceof` 分派到处理器
     （不直接写多个 catch 子句：javac 不接受"这几条语句抛不出的受检异常"和"已被前面子句接住的类型"）。
     所有局部变量在方法开头带初值声明。任何流图都能这样写，能编译，行为与字节码一致；可读性就是
     字节码的可读性，方法开头有注释说明。
   - **`asc_rethrow`**：字节码里"把存在变量里的异常重新抛出"在 Java 里只对 catch 参数合法（精确重抛），
     对普通变量 javac 报"未报告的异常"。这种地方写成 `throw asc_rethrow(v);`，并在最外层类末尾附一个
     标明"不在 DEX 里"的辅助方法（泛型擦除式的原样抛出）。状态机和"catch 变量在块外使用"都会用到。
   - **synchronized**：(a) dx 编译的 `synchronized` 方法把锁写成包住整个方法体的指令，方法头已经有
     `synchronized`，这些指令不再输出；(b) 已持有的锁在块内被再次获取（可重入），内层不输出；
     (c) 解锁处理器里被插了别的语句（TikTok 的埋点 `doCheck(e)`、微信的耗时统计）：解锁之前的算锁内
     的 catch 块，解锁之后的算包在 synchronized 外面的 catch 块；(d) 块内不会抛异常所以根本没有
     处理器、加锁和解锁在同一个基本块里的，直接写成 `synchronized (x) { ... }`。
   - 实测（6 个 APK，约 40 万个方法）：回退到旧结构化 0 个，`goto` / `incomplete` 标记 0 处
     （之前 Clash 105 处、MT 1,029 处）；写成状态机的 217 个方法（约万分之五）；
     未还原的锁注释：tiktok 抽样 1,107 → 5，微信抽样 89 → 35，Clash 27，MT 93。
     Clash 的 javac 语义错误 298 → 287，没有新增。
   - 状态机里的 synchronized ✅：持锁的那些节点在 `synchronized (x) { ... }` 里面自成一个状态机，
     整个块是外层状态机的一个 case（带上它所有节点的编号），共用同一个 `asc_pc`：块内互跳是
     `continue` 内层循环，跳到块外的节点是 `continue` 外层循环——离开 synchronized 语句，锁随之释放，
     异常同理。可以嵌套。条件是锁区只从它的第一个节点进入；两把锁交叉而不嵌套的仍是注释。
     判断入口不能用"monitor-enter 原来所在的节点"：标记之后图还会合并节点，那个节点对象可能已经
     不在图里了（顺带修了因此丢失的 `// monitor-enter` 注释，以前只剩 exit 一半）。
   - 状态机里的构造函数 ✅：`super(...)` / `this(...)` 在第一个节点里、该节点只执行一次且不受 try
     保护时，把这个节点到调用为止的指令写在状态机前面（只有调用本身时，变量声明排在它后面）。
     `ASC_STRUCTURE=dispatch` 现在也把构造函数写成状态机，所以回环测试覆盖到了。
   - 实测：语料在强制状态机下锁注释 11 → 0。全量导出里的锁注释：MT 93 → 60，Clash 17 → 14；
     改动的文件（MT 22 个、Clash 3 个）语法检查通过，Clash 的 javac 错误列表前后相同（289）。
     Clash 和 MT 里没有一个构造函数是状态机，这一项目前只有语料上的验证。
   - **同步块外面的 catch 被丢掉（严重，已修）**：`try { synchronized (o) { ...抛异常... } } catch (E e) { ... }`
     在字节码里，块内指令的处理器只有"解锁并重抛"那一个（它是 catch-all，D8 会把排在它后面的处理器
     删掉），外层的 `catch (E)` 只保护重抛的那条 `throw`。识别同步块时把解锁链整个删除，外层处理器
     就失去了全部被保护节点，随后被当成不可达代码清掉——输出里 catch 子句凭空消失，块内的异常变成
     直接抛出方法。现在删除解锁链时，把它的 `throw` 所在节点的外层处理器接到锁区的每个节点上，并且
     这些子句写在 synchronized 外面（异常到达它们时锁已经释放）。语料新增 `Control.syncCaught`，
     回环测试在旧代码上直接失败（异常抛出了 main）。MT 里有 50 个文件因此改变。
   - **老 dx 的解锁形状 ✅**：dx 把"解锁并重抛"写成一个共享的 `monitor-exit` 节点，前面有两个入口——
     块的处理器 `move-exception; goto U`，和保护 U 自身的"再试一次"处理器；块落在两段 try 范围里时
     每段各有一个入口。原来要求这段是单入口直线。现在这些只做 `move-exception`（外加寄存器搬运）的
     入口都算进同一条链；异常从一个寄存器取、从另一个寄存器抛的也认；链上其它的寄存器搬运只有在
     外层处理器不读它们时才丢。
   - 实测（全量导出）：锁注释 Clash 14 → 2，MT 60 → 41；带锁注释的方法 MT 16 → 11；状态机
     Clash 12 → 11，MT 79 → 69（锁区认出来之后结构化不再拒绝）。改动文件语法检查通过，
     Clash 的 javac 错误列表不变（287）。
   - 已知不足：MT 剩下的 11 个方法——解锁前重新从静态字段取锁对象的（`umeng...stateless.d.b`）、
     链上的寄存器搬运被外层处理器读到的（`umeng...pro.y.a`）、解锁链带分支的，以及 Kotlin 协程把
     持锁区间切成多个恢复入口的（本来就不是一个块）。
   - **减少状态机：不看异常的共享 catch 块 ✅**。先把拒绝原因分细再量（MT 全量，TikTok、币安各抽样
     400 类/DEX，合计 144 个状态机）：
     "catch 块在它的 try 所在代码之外、且不取异常" 51 个；"不可约：要重复的代码太多" 45 个；
     "try 交叉不嵌套" 25 个；"区域从中间进入" 13 个；"循环从 try 块进入" 6 个；其它 4 个。
     第一类全是同一种形状：R8 把一个 try 范围削成若干段，其中一段落在另一个 try 里面，而它们共用的
     catch 块在那个 try 之外。取异常的 catch 块可以在每段各写一份首节点；不取异常的原来直接拒绝。
     其实它更简单：不绑定异常，它就是普通代码，里层的子句只是"跳到它"，它自己作为外层区域的一个出口
     在外面写一次。MT 状态机 70 → 35，TikTok 抽样 33 → 22，币安抽样 41 → 33；没有失败方法，
     MT 改动的 32 个文件语法检查通过。
     没有编译器能在我们手头产生这种图，所以测试是手工构造的图：语句树解释器加了异常模拟，对
     "不抛 / 在 a、b、c、d 各处抛"逐一比对走过的节点（`SharedCatchBlockTests`）。
   - 试过但没用：把"不可约"的复制上限从 24 提到 96、400，TikTok 抽样里 12 个一个都没救回来——不是
     上限的问题，是"每次给一条入边复制一个节点"的做法在这些图上不收敛。它们是 Kotlin 协程的
     `invokeSuspend`（恢复点跳进循环体）和控制流平坦化的混淆代码。要解决得换办法：只把多入口的那个
     循环写成状态机，其余部分照常结构化。
   - 后两类分细之后（MT、Clash 全量，TikTok、币安、小红书各抽样 400 类/DEX；共 115 个状态机，其中这两类 47 个）：
     "try 交叉不嵌套" 30 个——一个把另一个保护的代码圈进去了 18，重叠部分两边都不保护 7，互相圈 2，
     **两边都保护重叠部分（真交叉）只有 3**；"区域从中间进入" 17 个——从 catch 块跳到它只是圈住、
     并不保护的代码 10，从 catch 块跳到它保护的代码 4，从前一个 try 落到它圈住的代码 3。
     也就是说 47 个里约 40 个不是字节码里的 try 范围真有问题，而是"把受保护的指令闭合成一个单入口
     区域"这一步圈进了不属于它的代码：受保护的指令有两个入口时（例如 if 的一支先经过受保护的 30 再到
     31，另一支直接到 31），区域的入口只能取它们的公共支配点，于是伸进了前一个 try。
     对应的做法：这种区域按入口拆成几段单入口的小 try，共用 catch 块（共用的机制已经有了）。
   - **按入口拆分 ✅，以及它暴露出的一个既有问题**。做拆分时发现：把受保护指令闭合成一个区域，不只是
     会"撞上别的 try"，更常见的是**悄悄把不受保护、会抛异常的代码圈进了 try**，反编译结果能编译、
     看着也自然，但 catch 的范围比字节码大。两种来源：R8 把内容相同的 catch 块合并，于是两个本来
     无关的小 try 共用一个处理器，被我们当成一个大 try（`ConstraintLayout.generateLayoutParams`：
     源码是 `substring` 在外、`try { parseFloat } catch (NumberFormatException)` 两处，输出成了把
     `substring` 也包进去的一个 try）；Kotlin 协程的恢复入口跳进 try 中间，区域只能从更早处开始
     （`mutex.lock()` 被放进了 `try { } finally { unlock }` 里面）。
     按"区域里有不受它保护、也不在更内层 try 之下的调用或 throw"统计，Clash 927 个带 try 的方法里
     有 52 个。（这个口径试了几轮才定下来：按表达式里任何可能抛异常的东西算会把传播进来的字段读取和
     R8 已知不会失败的类型转换算进去；不排除内层 try 会把"内层 catch-all 之下、外层处理器被 D8 省掉"
     的正常嵌套算进去。）
     现在的顺序：(1) 会圈多的 try 按入口拆成几段，其余照旧整块；(2) 这样仍然说不出来就全部按入口拆；
     (3) 还不行就退回整块，并在方法开头写 `// ASC: a try block here also covers code the bytecode
     does not protect`；(4) 整块也不行才是状态机。`decompile_stats.py` 多报一项 `try_covers_more=`。
   - 实测：Clash 52 个里 42 个范围变精确，10 个走到 (3) 带注释；状态机 Clash 14 → 11，MT 35 → 19
     （这两类在 MT 里 17 个只剩 2 个）。Clash 改动 29 个文件、MT 82 个，语法检查通过；Clash 的 javac
     错误列表不变（287）。`ConstraintLayout.generateLayoutParams` 的输出现在与 AOSP 源码的结构一致。
     测试：手工构造的真实 `Graph`（`EntryPieceTests`），带异常模拟逐路径比对，并断言不受保护的那个
     调用抛出的异常不会被接住。
   - 已知不足：(3) 那 10 个仍然是范围偏大的 try，只是标出来了，它们大多是"循环从 try 块进入"——拆成
     小段之后循环有了第二个入口，而我们还不会复制一个 try 块；拆分只看调用和 throw，数组访问、
     除法这类在不受保护时被圈进去的不算；拆出来的小 try 比源码多（共用的 catch 块取异常时首节点
     各写一份）。
   - **复制 try 块 ✅**：循环除了从头部进入、还从循环体里的一个 try 块进入时，原来只会复制普通节点，
     落点是 try 块就拒绝。现在给这条入边一份整个 try 块的副本——同一个区域的第二个顶点，区域内容
     再翻译一遍；取异常的 catch 块首节点跟着各写一份，其余共用。大小记入复制预算（超出时原因写成
     "a try block too large to repeat"）。
     实测：Clash 状态机 11 → 7，带"try 范围偏大"注释的方法 10 → 0；MT 状态机 19 → 17，注释 3 → 2。
     改动文件语法检查通过。Clash 的 javac 错误 287 → 289，多出的 2 条是同一个已知错误
     （R8 删掉了子类构造函数，`new RemoteKt$withClash$1(p10)` 参数对不上）随着所在语句被写了两份
     而出现了两次，不是新的错误种类——这两个方法原来是状态机。
     测试：手工构造的图 `TryCopyTests`，循环转若干圈、在 try 里抛、在不受保护的循环头抛，逐一比对。
   - 还剩：不可约（要重复的太多）是大头，Clash 7 个里占 5 个。
6. 6B.6 ✅ catch 变量的作用域、Kotlin `use {}`、枚举 switch。
   - **catch 变量在块外被用到**（两个处理器汇合到同一段读异常的代码，或者块后面还在读）：
     catch 头里换成新名字 `caughtN`，块的第一句 `v = caughtN;`，v 走普通变量的声明流程
     （用到的最外层作用域之前声明）。几个 catch 类型不同时 v 声明成 `Throwable`。
     这是 6B.4 暴露出来的旧 bug（javac 报"找不到符号"）。
   - **Kotlin `r.use { }`**：内联之后的处理器是
     `catch (Throwable e) { try { throw e; } finally { closeFinally(r, e); } }`，各出口上是
     `closeFinally(r, null)`。这个辅助函数做的就是 try-with-resources 的收尾，所以按形状（两个参数的
     静态调用，第二个参数在处理器里是异常、在出口上是 null）认，不靠名字（混淆后名字就没了），
     然后走 6B.4 的同一套出口检查，写成 `try (R r = ...) { ... }`。Clash：try-with-resources 9 → 17 处。
   - **枚举 switch**：`switch (e)` 编译后是对 `e.ordinal()` 的 switch，或者对
     `Outer$1.$SwitchMap$...[e.ordinal()]`（Kotlin 是 `Outer$WhenMappings.$EnumSwitchMapping$0`）的
     switch。序号对应哪个常量写在别的类里：枚举自己的 `<clinit>`（`new E("NAME", ordinal)`）和
     填表的那个类的 `<clinit>`。这两处直接从字节码读（`enums.ordinals_of` / `enums.switch_maps_of`，
     不反编译那个类），按 DEX 缓存。R8 把 `E.X.ordinal()` 折成数字的填表写法也认
     （枚举类取自给数组定长的 `E.values().length`）。
     - 还是 switch 的：改成 `switch (e) { case NAME: ... }`。
     - 被编译器拆成 if 链的（发布包里占绝大多数）：`int n = e.ordinal(); if (n == 2)` 改成
       `if (n == Color.BLUE.ordinal())`；经过映射表的把 `Map[e.ordinal()]` 换成 `e.ordinal()`，
       数字换成对应常量的 `ordinal()`。没有改成 `e == Color.BLUE`：`e.ordinal()` 在 e 为 null 时抛
       异常，直接比较不会，保持原来的行为。
     - 只在这个数只被比较（`==` / `!=` 常量）时才改；序号还有别的用途、有第二处赋值（Kotlin 对可空
       枚举的 `if (e == null) n = -1`）的不动。Clash 里剩 2 处这样的。
   - 回环测试新增 `Control.sharedHandler`、`Flow.dirs`（序号 if 链 + 映射表）、`Flow.useLike`。
   - 回归：6 个 APK 共 72,789 个类 0 类错误、0 失败方法；Clash 语法错误类仍为 3；javac 语义检查
     无错文件 1,435 → 1,436，语义错误 321 → 307（少掉的都是 catch 变量那一类），没有新增。
     规则开/关的耗时在 MT（28,523 个类）上没有可测的差别。
