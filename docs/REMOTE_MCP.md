# 在远端主机上运行 Droid ASC 的 MCP 服务

反编译、javac 和 16 道门禁都在远端主机（下文以 `bst` 为例）上跑，本机只哈希 APK、收发 JSON。
相关文件都在 `skills/droid-asc/`：

| 文件 | 在哪运行 | 作用 |
|---|---|---|
| `scripts/install_remote.sh` | 本机 | 在远端安装/升级/回滚固定版本的 Droid ASC |
| `scripts/asc_remote.py` | 本机 | 启动器：`proxy`（一个服务多个 APK）、`mcp <apk>`（一个服务一个 APK）、`status` |
| `scripts/setup_clients.py` | 本机 | 给 Claude Code / Antigravity CLI 写全局 MCP 项和 skill（支持 `--dry-run`） |
| `remote/asc_remote_host.py` | 远端 | APK 存储、带限额启动、断连即杀 |
| `remote/setup_host.sh` | 远端 | 被 `install_remote.sh` 调用的安装步骤 |
| `SKILL.md` | agent | 教 agent 怎么用，以及“想用 jadx 时先用 Droid ASC” |

前提：本机 `ssh bst` 免密可用（脚本用 `BatchMode=yes`）、有 `python3`（3.9+，只用标准库）；
远端是带 systemd 用户会话的 Linux，有 `python3`（3.10+，带 `venv`）、`curl`、`tar`。

## 1. 在远端安装

```bash
skills/droid-asc/scripts/install_remote.sh                 # 安装默认提交并设为 current
skills/droid-asc/scripts/install_remote.sh --commit <rev>  # 升级到另一个提交（旧版本保留）
skills/droid-asc/scripts/install_remote.sh --rollback      # current 切回上一个版本
skills/droid-asc/scripts/install_remote.sh --activate <7位短哈希>   # 切到某个已装版本
skills/droid-asc/scripts/install_remote.sh --list          # 列出已装版本
```

可以重复执行，已完成的步骤会跳过。所有东西都装在远端的 `~/.local/share/droidasc-remote/` 下，别处不碰：

```
<7位短哈希>/venv, wheels/, bin/, MANIFEST.json   每个版本一个目录（由该提交的 git archive 构建 wheel）
current -> <版本>      previous -> <上一个版本>
jdk/jdk-26.0.2.1+1/    私有 JDK（Temurin 26，下载后校验 sha256）；系统的 JDK 不动
classpath/             android-all-13-robolectric-9030017.jar（Maven Central，校验 sha256）
                       + org.apache.http.legacy.jar（从本机 SDK platform 36 上传，可用 --legacy-jar 指定）
apks/<sha256>/         上传的 APK，以及它的 .asc.json（改名和注释）
cache/                 验证结果的磁盘缓存（DROIDASC_CACHE_DIR）
```

说明：

- `scripts/build_release.py` 产出的源码包里没有 `pyproject.toml`，不能直接 `pip install`，
  所以安装脚本用 `git archive <提交>` 打包、在远端 `pip wheel` 出 wheel 再装进 venv。
- `verify_compile` 需要 javac 和 Android 类库（`ASC_CLASSPATH`）。这里用的是与 `docs/ROADMAP.md`
  里实测相同的组合：JDK 26 编译，`android-all.jar` + `org.apache.http.legacy.jar`。
  `--no-jdk` 可跳过私有 JDK，改用远端 `PATH` 里的 javac。
- 远端没有 d8，所以普通 `.jar` / `.aar` / `.class` 输入不支持。
- 服务端在 `serverInfo.version` 里自报版本，但只有在 git checkout 里才带哈希。安装脚本在构建 wheel 前把提交哈希盖进包版本
  （`0.1.1.post5+g0536c39`），所以装好的服务端也能报出它运行的提交；代理把它放在 `open_apk` 返回的 `server.version` 里，
  旁边的 `remote_version` 是安装目录名，两者应一致。
- wheel 里没有 `docs/`。安装脚本把该提交的 `docs/AGENT_GUIDE.md` 放到 `<版本>/docs/`，并链接到服务端查找它的位置，
  所以 `resources/read`（`droidasc://guide/asc-comments`）返回的是与所装版本一致的完整指南；
  代理直接从安装目录读它，不需要先打开 APK。

## 2. 接入 MCP（两种方式，选一种）

### 方式 B（推荐）：一个代理，多个 APK

代理在本机，暴露远端的全部工具，外加一个 `open_apk`。agent 调 `open_apk(path)` 选 APK，
代理按需在远端启动/复用实例并转发其余调用。往 MCP 配置里加：

```json
{
  "mcpServers": {
    "droid-asc": {
      "type": "stdio",
      "command": "python3",
      "args": ["/绝对路径/skills/droid-asc/scripts/asc_remote.py", "proxy"],
      "env": { "DROIDASC_REMOTE_HOST": "bst" }
    }
  }
}
```

- Claude Code：加到 `~/.claude.json` 顶层的 `mcpServers`（全局），或项目的 `.mcp.json`；
  也可以用命令：`claude mcp add-json -s user droid-asc '<上面 droid-asc 的值>'`。
- Antigravity CLI（agy）：加到 `~/.gemini/config/mcp_config.json` 的 `mcpServers`（不需要 `"type"`）；
  或 `agy mcp add --env DROIDASC_REMOTE_HOST=bst droid-asc python3 /绝对路径/…/asc_remote.py proxy`。

### 方式 A：一个 APK 一条配置

纯 ssh 透传，没有代理进程。适合固定分析某一个 APK，或两个 agent 要同时分析不同 APK：

```json
"droid-asc-clash": {
  "type": "stdio",
  "command": "python3",
  "args": ["/绝对路径/skills/droid-asc/scripts/asc_remote.py", "mcp", "/本机路径/Clash.apk"]
}
```

APK 写本机路径（首次上传，之后按内容哈希复用）或 `bst:/远端绝对路径`（不上传，也不往原文件所在目录写任何东西）。

### 为什么默认选 B

- A 要求每分析一个新 APK 就改一次 MCP 配置并重启客户端，agent 自己做不了；B 只要一次配置。
- B 的代价是一个本机常驻的小进程和 `tools/list` 里多一个工具（`open_apk` 的定义不到 400 字节；
  在 0536c39 上实测 `tools/list` 结果共 6,664 字节）；代理只做转发，实测一次完整会话本机 CPU 用时约 0.1 秒。
- B 的局限：代理只有一个“当前 APK”，两个 agent 共用它时会互相切换。这种情况用 A。
- 代理对远端是纯透传：工具列表和每次调用的结果原样转发，服务端新增的工具和字段不需要改代理。
  如果服务端自己的工具列表里出现同名的 `open_apk`，代理不再加自己的定义（列表里只有服务端那一个），
  但调用仍由代理接住：只有本机这一侧能上传文件、并按 APK 启动远端实例。
- 取消和进度也是透传的：客户端对一个进行中的调用发 `notifications/cancelled`，代理换成远端的请求 ID 转给服务端，
  并且不再给这个请求回复；排队中还没开始的请求被取消时直接丢弃；服务端发来的 `notifications/progress` 原样转给客户端。
- 服务端是单线程的，一个实例同一时刻只跑一个调用，后面的排队。各工具的最坏耗时见 `docs/AGENT_GUIDE.md`
  的 “Cancelling, Progress, and How Long a Call Can Take”。

## 3. 安装 skill

skill 是 `skills/droid-asc/` 整个目录（`SKILL.md` + `scripts/` + `remote/`）。Claude Code 和 agy 用同一种
`SKILL.md` 格式，内容通用：

- Claude Code：复制到 `~/.claude/skills/droid-asc/`（全局）或项目的 `.claude/skills/droid-asc/`。
- Antigravity CLI：复制到 `~/.gemini/config/skills/droid-asc/`（全局）或项目的 `.agents/skills/droid-asc/`。

也可以用脚本一次做完 MCP 项和 skill（幂等；先备份配置文件并打印 diff；只动名为 `droid-asc` 的那一项）：

```bash
python3 skills/droid-asc/scripts/setup_clients.py install --client all --dry-run   # 只看会改什么
python3 skills/droid-asc/scripts/setup_clients.py install --client claude|agy|all
python3 skills/droid-asc/scripts/setup_clients.py uninstall --client all
```

脚本把 skill 复制到上面的全局目录，MCP 项指向复制后的 `asc_remote.py`（所以不依赖这个 checkout 的位置；
skill 更新后重跑一次 `install`）。Claude Code 运行时会改写 `~/.claude.json`，最好在没有会话运行时执行。

## 4. 资源限制与清理

每个实例在远端这样启动（默认值可用环境变量改，见 `asc_remote.py --help`）：

| 手段 | 默认 | 说明 |
|---|---|---|
| `droidasc mcp --threads` | 2 | `DROIDASC_REMOTE_THREADS` |
| systemd 用户 scope `MemoryMax` | 6G | 单实例上限，`MemoryHigh` 为其 7/8，`MemorySwapMax=0`；`DROIDASC_REMOTE_MEM` |
| 切片 `droidascremote.slice` 的 `MemoryMax` | 8G | **所有实例合计**的上限，不管有几个客户端；`DROIDASC_REMOTE_MEM_TOTAL` |
| `CPUQuota`（scope 和切片） | 200% | 合计最多 2 个核；`CPUWeight=20`，`nice 10`；`DROIDASC_REMOTE_CPU` |
| `oom_score_adj` | 900 | 内存紧张时内核先杀它；`OOMPolicy=kill` 让整个实例一起退出 |
| `TasksMax` | 256 | |

- 远端没有 `systemd-run` 时启动器直接拒绝运行，不会无限额启动。
- 断开即清理：远端有一个监督进程转发 stdin；stdin 一关（ssh 断开、本机进程被杀、网络中断后 ssh 保活超时），
  它就杀掉 scope 里的所有进程（包括正在跑的 javac）。另有 2 小时无输入自动退出的兜底。
- 代理默认最多同时保留 2 个实例（`DROIDASC_REMOTE_MAX_OPEN`），空闲 15 分钟关闭（`DROIDASC_REMOTE_IDLE`），下次调用自动重启。
- 启动器为了省掉每次数秒的 ssh 握手，会在 `/tmp/droidasc-remote-<uid>/` 下用自己的 ControlMaster 套接字复用连接
  （不改 `~/.ssh/config`，最后一次使用 2 分钟后自动关闭）；`DROIDASC_REMOTE_SSH_MUX=0` 可关掉。
- `python3 skills/droid-asc/scripts/asc_remote.py status` 显示远端版本、正在运行的实例及其实际生效的限额。

## 5. 卸载

- 客户端：`setup_clients.py uninstall --client all`。
- 远端：确认没有实例在跑（`asc_remote.py status`）后删除 `~/.local/share/droidasc-remote/`；
  切片的运行时设置在 `/run` 下，可用 `systemctl --user revert droidascremote.slice` 清掉，重启后也会自动消失。
