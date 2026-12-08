# End-to-End Agent Reverse-Engineering Benchmark (`tests/agent_eval/`)

Deterministic 18-task Android reverse-engineering benchmark comparing an LLM agent equipped **only** with `droidasc mcp` (persistent headless stdio JSON-RPC 2.0 MCP server) against an identical LLM agent equipped **only** with `jadx` CLI (`jadx 1.5.5`).

## Benchmark Structure

- `questions.json` — 18 concrete ground-truth tasks (`66` typed assertion fields) across two open-source production APKs:
  - **`Clash.apk`** (`com.github.metacubex.clash.meta` v2.11.8.Meta, `C1`–`C9`): Kotlin coroutines, `VpnService`, JNI `libbridge.so`, `ContentProvider` IPC, deep-link `Intent` parsing, R8 utility merging.
  - **`KernelSU_v0.9.5_11872-release.apk`** (`me.weishu.kernelsu` v0.9.5, `K1`–`K9`): R8-obfuscated Jetpack Compose + JNI `libkernelsu.so` + root WebView `@JavascriptInterface` + `Os.mkfifo` asset streaming + `libksud.so` shell fallback chain.
  - Covers 4 RE task categories: `entry_point` (`4`), `string_xref` (`4`), `validation_condition` (`5`), and `call_chain` (`5`).
- `mcp_harness.py` — Persistent UNIX-socket -> stdio JSON-RPC 2.0 MCP client daemon for `droidasc mcp <apk>`. Exposes `start`, `list_tools`, `call`, and `stop`, recording every handshake frame (`initialize` + `tools/list`) and `tools/call` payload byte count and wall-clock latency to JSONL.
- `jadx_harness.py` — Instrumented `jadx` CLI wrapper exposing `decompile`, `single_class`, `list_files`, `grep`, and line-paginated `read_file`, recording every invocation and exact UTF-8 response byte count returned to the agent to JSONL.
- `evaluate.py` — Deterministic programmatic grader and JSONL telemetry aggregator (`task_accuracy`, `field_accuracy`, `tool_calls`, `payload_bytes`, `handshake_bytes`, `total_tool_elapsed_ms`).

## Reproducing an Isolated Evaluation

1. Export a prompt-only sheet (stripping `ground_truth` / `valid_alternatives`) so zero ground truth exists in the agent's context.
2. Start persistent `droidasc mcp` daemons and run the MCP agent:
   ```bash
   python -m tests.agent_eval.mcp_harness start --apk /path/to/Clash.apk --apk-tag clash --socket /tmp/clash.sock --log asc_mcp.jsonl
   python -m tests.agent_eval.mcp_harness list_tools --socket /tmp/clash.sock
   python -m tests.agent_eval.mcp_harness call --socket /tmp/clash.sock --tool get_apk_summary --args '{}'
   python -m tests.agent_eval.mcp_harness stop --socket /tmp/clash.sock
   ```
3. Run the `jadx` CLI agent in an isolated output directory via `tests/agent_eval/jadx_harness.py`.
4. Grade both JSON answer sheets and telemetry logs:
   ```bash
   python -m tests.agent_eval.evaluate \
     --asc-answers asc_answers.json --asc-log asc_mcp.jsonl \
     --jadx-answers jadx_answers.json --jadx-log jadx.jsonl \
     --out eval_results.json
   ```
