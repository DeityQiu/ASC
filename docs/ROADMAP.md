# Droid ASC 修复路线图

目标：让 ASC 从"快速检索 + 粗看"提升到可以替代 jadx 的反编译器。

排序原则：**先让错误可见，再修会误导结论的错误，然后修可用性，最后补能力。**

执行顺序：P0 → P1 → 2A → P3 → 2B → P4 → 2C → 决策点 → P5 / P6。

## 现状基线（2026-11-26）

- 稳定性：6 个真实 APK 共 42,474 个类批量反编译，0 个类崩溃，2 个方法反编译失败
  （P1 之前这类方法会被静默丢弃）。
- 确定性：同一批 42,474 个类用不同 `PYTHONHASHSEED` 跑两遍，输出逐字节一致。
- 语法合法性（`tests/java_syntax_stats.py`）：Clash.apk 2,613 个类里，P1 完成时
  1,410 个（54.0%）有语法错误，共 6,479 处；2A 完成后 1,370 个（52.4%），共 5,950 处；
  P3 完成后 116 个（4.4%），共 1,081 处，其中约 750 处来自 3.13 的关键字标识符。
- 语义正确性：`tests/test_corpus.py` 里已知 Bug 用例（`expectedFailure`）P1 完成时 25 个，
  2A 完成后 16 个，P3 完成后 11 个，2B 完成后 8 个，P4 完成后 6 个（全部属于 2C）。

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

未完成：

| 项 | 现象 |
|---|---|
| 2.15 循环条件落在 try 块里时写出失败 | `'TryBlock' object has no attribute 'visit_cond'`，真实 APK 里已见 2 例（Clash、MT 各一）。do-while 的条件节点被 try 结构包住，需要和 2C 的 try/catch 结构化一起处理 |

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

### 2C 控制流结构

| 项 | 现象 |
|---|---|
| 2.9 `synchronized` 块 | `monitor-enter/exit` 被丢弃 |
| 2.10 try/catch 归属 | 嵌套 try 的外层 catch 被挂到内层；multi-catch 类型丢失、变量重名 |
| 2.11 `break label` / `continue` | 生成空死循环或丢跳转 |
| 2.12 条件分支丢赋值 | 三元加布尔返回的场景 |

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
| 3.13 标识符是 Java 关键字或非法字符 | 混淆或 Kotlin 改名后的成员名（`Trace.switch(`、`trySend-JP2dKIU(`）无法直接写成 Java，需要重命名机制，归入 P5 的重命名 |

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

1. `resources.arsc` 解析：资源 ID 反查，manifest 属性可读。
2. 更多输入格式：裸 `.dex`、assets 里的 dex、xapk/apks；jar/aar/class 靠后。
3. 内部类、匿名类、lambda 合并回外层类（依赖 P4）。
4. 批量导出：`droidasc export app.apk -o out/`。
5. 重命名和注释持久化，mapping.txt 导入。
6. 高层语法还原：enum、record、字符串 switch、try-with-resources、Kotlin metadata。
7. 代码全文搜索（与"零预处理"设计冲突，需单独决策）。

## P6 架构决策

控制流结构化能力有限是 DAD 的设计上限。类型问题比最初判断的乐观：变量类型错误的主因是
`split_variables` 的一个缺陷（已在 2.14 修掉），剩下的是常量类型（2B）和分支合并处的类型选择。

- 继续补丁：成本低，常见代码可读，复杂方法始终不可信。
- 重写 IR 层（SSA + 类型约束求解 + 新的结构化算法）：工作量以月计，是"替代 jadx"的前提。

走完 P0–P4 后，用 0.2 的统计数据判断补丁路线的天花板，再决定。
