# End-to-End Agent Reverse-Engineering Benchmark (`tests/agent_eval/`)

Deterministic 18-task Android reverse-engineering benchmark comparing an LLM agent equipped **only** with `droidasc mcp` (persistent headless stdio JSON-RPC 2.0 MCP server) against an identical LLM agent equipped **only** with `jadx` CLI (`jadx 1.5.5`).

## Benchmark Structure

- `questions.json` — 18 concrete ground-truth tasks (`66` typed assertion fields) across two open-source production APKs:
  - **`Clash.apk`** (`com.github.metacubex.clash.meta` v2.11.8.Meta, `C1`–`C9`): Kotlin coroutines, `VpnService`, JNI `libbridge.so`, `ContentProvider` IPC, deep-link `Intent` parsing, R8 utility merging.
  - **`KernelSU_v0.9.5_11872-release.apk`** (`me.weishu.kernelsu` v0.9.5, `K1`–`K9`): R8-obfuscated Jetpack Compose + JNI `libkernelsu.so` + root WebView `@JavascriptInterface` + `Os.mkfifo` asset streaming + `libksud.so` shell fallback chain.
  - Covers 4 RE task categories: `entry_point` (`4`), `string_xref` (`4`), `validation_condition` (`5`), and `call_chain` (`5`).
- `questions_tier2.json` — 12 hard multi-DEX / obfuscated / coroutine-dense tasks (`62` typed assertion fields) across `MT2.26.4.apk`, WeChat (`18` DEX), RedNote (`20` DEX), `KernelSU_v0.9.5_11872-release.apk`, and `Clash.apk`.
- `questions_tier3.json` — **Tier-3 (curated differential tasks; NOT a general-accuracy sample)**: 20 behavioral tasks (`91` typed assertion fields) across 4 APKs (`Clash.apk`, `KernelSU_v0.9.5_11872-release.apk`, `MT2.26.4.apk`, `reqable-app-android-arm64.apk`) with ground truth derived exclusively from raw Dalvik DEX bytecode (`bytecode_evidence` recorded per task), deliberately targeting known silent-corruption patterns (try/catch/finally scope, switch-branch elision, catch-flag inversion, monitor/exception routing, `Method dump skipped` state machines).
  - Isolated head-to-head results: **`droidasc mcp` 20/20 (91/91 fields, 26 calls, 138,455 B / 175,373 B w/hs, 7.90 s)** vs **`jadx 1.5.5` CLI 13/20 (78/91 fields, 78 calls, 232,997 B, 89.53 s)** — 7 silent-corruption behavioral failures on `jadx`.
- `sample_tier3b.py` + `tier3b_sample_manifest.json` + `questions_tier3b.json` — **Tier-3b (fixed-seed neutral random stratified sample, `seed=20261216`)**: 32 behavioral tasks (`119` typed assertion fields; 2 per stratum × 4 strata `try_catch` / `synchronized` / `switch` / `loop_large` × 4 APKs) sampled strictly from raw DEX bytecode structural features without inspecting either decompiler's output during sampling or ground-truth authoring.
  - Isolated head-to-head results: **`droidasc mcp` 32/32 (119/119 fields, 40 calls / 0 err, 120,222 B / 144,834 B w/hs, 9.38 s)** vs **`jadx 1.5.5` CLI 32/32 (119/119 fields, 73 calls / 4 err, 946,228 B, 126.04 s)** — accuracy tied at 100%, while `droidasc mcp` uses **1.83× fewer calls**, **6.53× less total context incl. handshake (7.87× payload)**, **13.44× less tool time**, and hits **0/32** decompiler failures (vs 2 hard failures + 2 broken `--single-class` runs on `jadx`).
- `questions_tier3b_adversarial.json` — **Tier-3b-adversarial (10 unfavorable-to-DroidASC reliability tasks, `40` typed assertion fields)**: selected specifically from methods that `droidasc` itself (at `534125d`) flags as degraded (`compile_error` or 16-gate `shifts_detected`) or unverified `synthetic` (`is_state_machine` / `compile_failed`). Evaluates whether an isolated `droidasc mcp` agent (given zero hint that the methods are degraded/flagged) respects DroidASC's confidence annotations and cross-checks `verify_compile` / `get_dalvik_bytecode` instead of being misled.
  - Isolated head-to-head results: **`droidasc mcp` 10/10 (40/40 fields, 24 calls / 0 err — agent used `verify_compile` on 2 tasks and `get_dalvik_bytecode` on 9/10 tasks, 143,759 B / 168,371 B w/hs, 16.75 s)** vs **`jadx 1.5.5` CLI 10/10 (40/40 fields via `--fallback`, 14 calls / 0 err, 1,390,979 B, 25.52 s)** — **8.26× less total context incl. handshake (9.68× payload)** and **1.52× faster** even on DroidASC's own worst-case flagged methods.
- `bench_perf.py` + `perf_baseline.json` — Reusable MCP cold/warm latency and multi-threaded `droidasc export` wall-clock/RSS benchmark with `--check-regression` (default 20% threshold) and `--update-baseline`.
- `mcp_harness.py` — Persistent UNIX-socket -> stdio JSON-RPC 2.0 MCP client daemon for `droidasc mcp <apk>`. Exposes `start`, `list_tools`, `call`, and `stop`, recording every handshake frame (`initialize` + `tools/list`) and `tools/call` payload byte count and wall-clock latency to JSONL.
- `jadx_harness.py` — Instrumented `jadx` CLI wrapper exposing `decompile`, `single_class`, `list_files`, `grep`, and line-paginated `read_file`, recording every invocation and exact UTF-8 response byte count returned to the agent to JSONL.
- `evaluate.py` — Deterministic programmatic grader and JSONL telemetry aggregator (`task_accuracy`, `field_accuracy`, `tool_calls`, `payload_bytes`, `handshake_bytes`, `total_tool_elapsed_ms`).

## Reproducing an Isolated Evaluation (Ground-Truth Isolation Protocol)

During live benchmark runs (`questions.json` Tier-1 and `questions_tier2.json` Tier-2), **ground-truth answer rubrics were physically absent from the workspace repository on disk**:
- The sealed ground-truth rubric (`tier2_ground_truth_sealed.json`) was held outside the repository until *after* both the `droidasc mcp` subagent and the `jadx` subagent submitted their final sealed answer sheets (`tier2_asc_answers.json`, `tier2_jadx_answers.json`), and only then committed as `tests/agent_eval/questions_tier2.json`.
- Subagents received **only** a stripped prompt-only sheet (`id`, `apk_tag`, `category`, `prompt`, `answer_schema` field types — zero `ground_truth` or `valid_alternatives` values) and interacted exclusively with the target APKs via `mcp_harness.py` or `jadx_harness.py`.

To reproduce an isolated evaluation from a checkout that already contains `tests/agent_eval/questions*.json`:

1. Export a prompt-only sheet (stripping `ground_truth` / `valid_alternatives`) to an isolated working directory **outside** the repository checkout so zero ground-truth files are visible on disk or in the agent's context.
2. Start persistent `droidasc mcp` daemons and run the MCP agent from that isolated directory:
   ```bash
   python -m tests.agent_eval.mcp_harness start --apk /path/to/Clash.apk --apk-tag clash --socket /tmp/clash.sock --log asc_mcp.jsonl
   python -m tests.agent_eval.mcp_harness list_tools --socket /tmp/clash.sock
   python -m tests.agent_eval.mcp_harness call --socket /tmp/clash.sock --tool get_apk_summary --args '{}'
   python -m tests.agent_eval.mcp_harness stop --socket /tmp/clash.sock
   ```
3. Run the `jadx` CLI agent in an isolated output directory via `tests/agent_eval/jadx_harness.py`.
4. Grade both JSON answer sheets and telemetry logs (pass `--questions tests/agent_eval/questions_tier2.json` for Tier-2):
   ```bash
   python -m tests.agent_eval.evaluate \
     --asc-answers asc_answers.json --asc-log asc_mcp.jsonl \
     --jadx-answers jadx_answers.json --jadx-log jadx.jsonl \
     --out eval_results.json
   ```
