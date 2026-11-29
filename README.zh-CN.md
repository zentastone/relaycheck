# RelayCheck (`steadygateway-relay-check`)

[English](README.md) | 简体中文

**RelayCheck** 是由 [SteadyGateway](https://steadygateway.com) 免费开源（Apache-2.0）的本地命令行诊断工具与编程 Agent Skill，用于在本机对兼容 OpenAI 和 Anthropic 协议的 API 端点做协议一致性与计费层体检。

工具仅依赖 `Python >= 3.8` 标准库（零第三方运行时依赖，`dependencies = []`）。只需在本机执行一条命令，即可针对你配置的服务端点排查四类具体问题——长上下文中段静默截断、未请求却被计收的缓存写入费、GPT 输入 token 虚增，以及反向代理转换层暴露的参数与错误包络不兼容——全程不需要准备官方直连 API Key 做双端对比基线。

## 核心设计与边界速览

- **一条命令本机运行**：纯 Python 3.8+ 标准库实现，零外部依赖；既可在仓库根目录下直接运行（`python3 -m relay_check` 或 `uvx --from .`），也可在任意项目目录通过 `RELAYCHECK_DIR`（`uvx --from "$RELAYCHECK_DIR"`）或一次性 `pip install` 调用。
- **第一版提供 `quick` / `check` 两档模式**：v0.1.0 仅提供快速排查（`quick`，默认估算停止阈值 `$1.00`）与完整自证检查（`check`，默认估算停止阈值 `$5.00`）两档；涉及密码学重放（`D2`）与大样本统计边界（`D8` / 后续 `deep` 档）的能力留待下一阶段，在 v0.1.0 中未作为 CLI 命令开放。
- **只给可复现证据与可信度分级**：报告按代码白名单输出 `Confirmed Anomaly`、`Suspicious`、`No Anomaly Observed`，并在没有任何决定性探针完成时输出 `Inconclusive`；只呈现协议与账单观测证据及对应可信程度，绝不评判上游模型的品牌真假，也不点名、不排名、不拉黑任何第三方中转服务。
- **密钥留在本机，但实时检测并非离线**：工具仅从 `--api-key-env` 指定的本机环境变量读取密钥，在终端与本地报告中自动脱敏为 `[REDACTED]`，且绝不向 SteadyGateway 或任何遥测服务发起连接或上传结果。但检测在线端点时，工具会从本机向你自己指定的 `--base-url` 源站发送携带认证头的真实 API 请求（非回环地址遵循系统/环境代理配置），模型调用可能产生对应 API 提供方的常规 token 费用。

---

## 快速开始（一条命令运行）

先将待测端点的密钥写入本机环境变量（CLI 不提供传入明文密钥的命令行参数）：

```bash
export RELAY_API_KEY="your-api-key"
```

### 方式 A：在本地仓库根目录直接运行（免安装）

`steadygateway-relay-check` 在 v0.1.0 未发布至 PyPI。当终端当前工作目录（`cwd`）位于 RelayCheck 仓库根目录（`cd /path/to/relaycheck`）时，可直接通过 Python 3.8+ 标准库或 `uvx` 一条命令启动：

```bash
cd /path/to/relaycheck

# 1. 通过 Python 3.8+ 标准库快速排查（quick 档 —— 默认估算停止阈值 $1.00，跳过长上下文 D6 探针）
python3 -m relay_check quick \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol anthropic \
  --model claude-sonnet-4-5 \
  --budget-usd 1.0 \
  --out ./relay-check-out \
  -y

# 2. 在仓库根目录通过 uvx 执行完整检查（check 档 —— 含 D6 长上下文截断对照与完整 D7 缓存审计）
uvx --from . sg-relay-check check \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol openai-responses \
  --model gpt-5.4 \
  --threshold 60000 \
  --budget-usd 5.0 \
  --out ./relay-check-out \
  -y
```

### 方式 B：在任意项目目录跨目录运行（`RELAYCHECK_DIR` 或一次性安装）

当你位于自己的业务代码目录（不在 RelayCheck 仓库根目录）时，可设置 `RELAYCHECK_DIR` 指向本机 RelayCheck 仓库绝对路径，或先安装一次：

```bash
export RELAYCHECK_DIR="/path/to/relaycheck"

# 在任意工作目录通过 uvx 免安装运行（或用 PYTHONPATH="$RELAYCHECK_DIR" python3 -m relay_check ...）
uvx --from "$RELAYCHECK_DIR" sg-relay-check quick \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol anthropic \
  --model claude-sonnet-4-5 \
  --budget-usd 1.0 \
  --out ./relay-check-out \
  -y

# 或安装一次到当前 Python >= 3.8 环境后，在任意目录直接调用 sg-relay-check
python3 -m pip install "$RELAYCHECK_DIR"
sg-relay-check --version

# 通过 GitHub 远程地址免克隆运行（待 https://github.com/zentastone/relaycheck 公开后可用）
uvx --from git+https://github.com/zentastone/relaycheck sg-relay-check quick \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol openai-chat \
  --model gpt-5.4 \
  --budget-usd 1.0 \
  --out ./relay-check-out \
  -y
```

> 若不加 `-y` / `--yes`，CLI 会在发出任何网络请求前先打印估算预算停止阈值并提示 `Proceed? [y/N]: ` 供人工确认。

---

## 在编程 Agent 中使用（Harness Skill：`Claude Code` / `Codex` / `Cursor`）

仓库内置编程 Agent 技能文件 [`skills/relay-check/SKILL.md`](skills/relay-check/SKILL.md)（`name: relay-check`），方便在支持终端执行的编程 Agent 内直接体检当前配置的端点，避免把明文 API Key 粘贴进对话记录：

1. 可直接在 Agent 对话中引用 [`skills/relay-check/SKILL.md`](skills/relay-check/SKILL.md)，或按照所用编程 Agent（Claude Code、Codex 或 Cursor）官方文档的技能目录规范，将 `skills/relay-check/` 复制或软链接过去。
2. 编程 Agent 通常在你的业务项目工作目录（`cwd`）中执行命令，此时直接跑 `uvx --from .` 或裸 `python3 -m relay_check` 会报错失败。请将 `RELAYCHECK_DIR` 设为本机 RelayCheck 仓库的真实绝对路径，使用 `uvx --from "$RELAYCHECK_DIR" sg-relay-check ...`（或 `PYTHONPATH="$RELAYCHECK_DIR" python3 -m relay_check ...`），或先完成一次验证安装（`python3 -m pip install "$RELAYCHECK_DIR"` / `uv tool install "$RELAYCHECK_DIR"`）后直接调用 `sg-relay-check ...`。
3. 通过环境变量**名称**（`ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY`）与已配置的端点地址（`$ANTHROPIC_BASE_URL` 或 `$OPENAI_BASE_URL`）传参；在附加 `-y` 跳过交互确认前，Agent 应先与你确认检测档位（`quick` 或 `check`）与 `--budget-usd` 估算阈值（同一会话内已获同范围明确授权时可复用）。

---

## 检测档位、协议支持与命令行参数

### v0.1.0 检测档位

| 档位 | 执行探针 | 默认 `--budget-usd` | 范围说明 |
|---|---|---:|---|
| `quick` | `D1`、`D3`、`D4`（6 样本，`Informational`）、`D5`（3 题）、`D7`（2 次 `E-item` 无缓存标记请求） | `$1.00` | 快速排查（跳过长上下文探针）；报告会将 `D6`（`>threshold` 截断）明确标记为 `Not Tested`。 |
| `check` | `D1`、`D3`、`D4`（10 样本，`Informational`）、`D5`（5 题）、`D6`（`0.7×` 密度标定对照 vs `1.5× --threshold`）、`D7`（2 次 `E-item` + 2 次重复前缀请求） | `$5.00` | v0.1.0 完整自证协议与长上下文审计。 |

*后续路线边界*：密码学签名重放（`D2`）与大样本统计替换边界（`D8` / 后续 `deep` 深度档）留待第二阶段实现，v0.1.0 不包含该档位。

### 支持的接口协议（`--protocol`）

| `--protocol` 取值 | 拼接到 `--base-url` 后的请求路径 | 发送至目标端点的认证头 | 未指定时的默认 `--model` |
|---|---|---|---|
| `anthropic`（默认） | `/v1/messages`（若 `--base-url` 以 `/v1` 结尾则为 `/messages`） | `x-api-key: <key>` + `anthropic-version: 2023-06-01` | `claude-sonnet-4-5` |
| `openai-chat` | `/v1/chat/completions`（或 `/chat/completions`） | `Authorization: Bearer <key>` | `gpt-5.4` |
| `openai-responses` | `/v1/responses`（或 `/responses`） | `Authorization: Bearer <key>` | `gpt-5.4` |

### 命令行参数一览（`quick` 与 `check` 通用）

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--base-url` | *（必填）* | 待测 API 基础地址（推荐使用 `https://`；`http://` 会明文传输认证头；落盘报告会自动剥离 URL 中附带的凭据与查询串）。 |
| `--api-key-env` | `RELAY_API_KEY` | 存放待测端点 API Key 的本机环境变量名。 |
| `--protocol` | `anthropic` | 接口协议类型：`anthropic`、`openai-chat` 或 `openai-responses`。 |
| `--model` | 随协议变化 | 请求携带的模型标识（未指定时默认取 `claude-sonnet-4-5` 或 `gpt-5.4`）。 |
| `--budget-usd` | `1.0`（`quick`）/ `5.0`（`check`） | 基于静态官方公开单价表的美元估算停止阈值（`> 0`）：发包前预检阻断新请求，响应后若累计估算达到或越过阈值则停止后续探针（非绝对扣费上限）。 |
| `--threshold` | `200000` | `check` 档 `D6` 长上下文截断对照的目标 token 阈值（整数 `>= 100`）。 |
| `--out` | `./relay-check-out` | 脱敏报告 `verdict.md` 与 `raw.json`（`schema_version: "relay-check.v1"`）的本地输出目录。 |
| `-y`, `--yes` | `false` | 跳过发包前的 `Proceed? [y/N]: ` 交互确认提示。 |
| `--seed` | 当日 UTC `YYYYMMDD` | 控制 `D5` 动态题与 `D6` 文档锚点可复现生成的随机种子。 |
| `--timeout` | `30.0` | 单次 HTTP 请求超时时间（秒，`> 0`）。 |

---

## 探针矩阵、证据白名单与报告结论等级

RelayCheck 在代码中通过硬白名单把**协议与账单可自证的不变量**和**相对参考指标**隔离开，防止受采样波动或模型特性影响的指标升格为 `Confirmed Anomaly`。

### 探针与结论上限矩阵

| 探针 | 检查内容 | 证据类别 | 对整体结论的最高影响 |
|---|---|---|---|
| **D6** | **长上下文中段截断检查**（`check` 档）：先以 `0.7× --threshold` 的完整自然句段文档实测标定字符/token 密度，再发送 `1.5× --threshold` 文档，核对自标定全量输入计费、中段锚点召回与截断拼接痕迹。若实发 `input_tokens <= --threshold`，该 `D6` 探针记为 `Inconclusive`；部分漏召回或少计费截断记为 `Suspicious`。 | 自证强证据 | `Confirmed Anomaly` |
| **D7** | **未请求缓存写入计费检查**：连续发送 `>= 2` 次不带 `cache_control` 的请求（`E-item`），若仍被计收 `cache_creation_input_tokens > 0` 则判 `Confirmed Anomaly`；`check` 档另加 2 次重复前缀请求核对缓存读取账单一致性。 | 自证强证据 | `Confirmed Anomaly` |
| **D1（OpenAI GPT/o 系列）** | **本地离线输入 token 重算与差分核对**：在 `openai-chat` / `openai-responses` 协议且模型名匹配 OpenAI GPT/o 系列（`gpt-4o*`、`gpt-4.1*`、`gpt-5*`、`gpt-6*`、`o1*`、`o3*`、`o4*`）时发送固定短提示词，将上报用量及两步差分增量与本地离线重算值比对（超出 `>50` tokens 告警，远大于短提示词估算波动；本机已有离线缓存时用 `tiktoken` `o200k_base` 且绝不联网下载，否则退回零依赖 `heuristic_estimate`）。 | 自证强证据 | `Confirmed Anomaly` |
| **D3** | **协议参数与错误包络契约**：测试已文档化的 `max_output_tokens` 参数与 HTTP 400/422 错误结构是否暴露反向代理非标包装层；检测到 `msg_bdrk_` 响应前缀时封顶记为 `Suspicious`。 | 自证强证据 | `Confirmed Anomaly` |
| **D1（Anthropic / 非 GPT 模型）** | **极简请求基线与差分审计**：对 Anthropic Claude 模型结合工具设定的约 15 tokens 极简请求参考基线与差分上下界核对；对走 OpenAI 协议的非 GPT 模型及走 Anthropic 协议的非 Claude 模型关闭绝对偏移判定，仅做两步差分审计。 | 相对参考 | 封顶 `Suspicious` |
| **D5** | **动态程序化能力题**：按种子实时生成算术与逻辑题（`quick` 档 3 题，`check` 档 5 题），提取跨协议 `stop_reason`，遇到推理/thinking 模型耗尽初始 `max_tokens` 时自动扩容重试一次；正确率 `<80%` 时触发告警（若扩容后仍耗尽输出预算则将该样本/探针记为 `Inconclusive`）。 | 相对参考 | 封顶 `Suspicious` |
| **D4** | **单 token / 整数输出分布观测**：采集 6 次（`quick`）或 10 次（`check`）样本并与工具内置的 8 个固定整数参考分布比对，结果仅写入报告供人工参考，严格移出整体结论门控，避免低温或确定性网关产生误报。 | 仅作观测 | `Informational`（不参与结论门控） |

### 报告结论等级（使用代码实际英文等级名）

报告包含**三档决定性证据结论**（`VerdictLevel`），以及在没有任何决定性探针完成时的 **`Inconclusive` 整体兜底状态**：

| 报告整体结论 | 触发条件 | 结论边界说明 |
|---|---|---|
| `Confirmed Anomaly` | 至少一项白名单内的自证强证据探针（`D6`、`D7`、匹配 OpenAI GPT/o 系列的 `D1` 或 `D3`）捕获到可复现的协议违例或计费偏差。 | 仅证明观测到的协议或计费客观异常；不判定背后实际接入的上游模型品牌，也不区分配置失误与人为改写。 |
| `Suspicious` | 未触发自证强证据违例，但至少一项相对参考或部分异常检查（`D1` Claude 极简基线/差分检查、`D5` 正确率 `<80%`、`D6` 部分召回/少计费截断或 `D3` `msg_bdrk_` 前缀）超出阈值。 | 提示需要结合 `verdict.md` 与 `raw.json` 进一步核查，本身不等于确认替换模型或虚增计费。 |
| `No Anomaly Observed` | 至少一项决定性探针顺利完成，且没有任何探针报出 `Suspicious` 或 `Confirmed Anomaly`。 | 仅代表当次测试的端点、模型名、时间窗口与 `--threshold` 未观测到异常；不构成官方背书，也不代表多号池后端长期无变化。 |
| `Inconclusive`（整体兜底状态） | 没有任何决定性探针完成有效判定——例如网络传输/出网全部失败、`--budget-usd` 在首个探针跑完前停止执行，或已完成探针全部仅为 `Inconclusive` / `Informational`。 | 确保请求全挂或首步预算停止不会被误判成绿灯（`No Anomaly Observed`）。 |

*单探针状态说明*：在 `verdict.md` 与 `raw.json` 明细中，单个探针也可独立标记为 `Inconclusive`（例如 `D6` 实发 `input_tokens <= --threshold` 或单项探针的 thinking 输出预算耗尽，若其他决定性探针已完成，不会直接把整体结论强制覆盖为 `Inconclusive`）、`Informational`（仅 `D4`）或 `Not Tested`（未执行探针）。

### 命令行退出码

- `0`：检测正常完成（或触发 `--budget-usd` 停止后续请求），并已在本地写出 `verdict.md` 与 `raw.json`。
- `1`：全部探针因传输/出网错误失败（整体结论为 `Inconclusive`）、用户拒绝交互确认，或发生未预期运行时错误。
- `2`：CLI 参数不合法、`--base-url` 无效，或 `--api-key-env` 指定的环境变量未设置/为空。

---

## 密钥隐私、代理行为与提供方费用说明

- **“Key 保留在本机”的准确含义**：工具仅在本机进程内存中读取 `--api-key-env` 指定的环境变量值，不提供明文密钥命令行参数，不将原始密钥写入磁盘，并在 stdout、stderr、`verdict.md`、`raw.json` 及异常堆栈中自动将密钥值、`Bearer` 头和 `sk-...` 字符串脱敏为 `[REDACTED]` / `sk-[REDACTED]`。
- **零遥测、默认零报告上传**：RelayCheck 不会向 SteadyGateway 或任何第三方分析/遥测服务发起网络请求；`verdict.md` 和 `raw.json` 默认只保存在本机 `--out` 目录。可选的 `tiktoken` 支持也仅检查本机已有离线缓存目录（`TIKTOKEN_CACHE_DIR`、`DATA_GYM_CACHE_DIR` 或 `<tempdir>/data-gym-cache`），绝不联网下载词表。
- **目标端点认证传输与系统代理行为（并非完全离线检测）**：检测在线端点时，请求仅将认证头（`x-api-key` 或 `Authorization: Bearer ...`）发往你配置的 `--base-url` 源站，并拦截跨源 HTTP 重定向（`DisallowedEgressError`）。回环地址（`127.0.0.1`、`localhost`、`::1`）会绕过代理，而**非回环请求遵循本机系统与环境变量代理设置**（`HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY` 或系统代理）——“只发往目标源站”作用于 HTTP 请求地址层，并不代表绕过已配置的网络代理。建议优先使用 `https://`；若对明文 `http://` 地址运行检测，认证头会以明文传输，中途网络节点或已配置的 HTTP 代理均可看到。
- **提供方扣费与 `--budget-usd` 预算停止机制（非绝对费用上限）**：探针会向你配置的端点发起真实模型调用（尤其是 `check` 档 `D6` 会发送数万 tokens 的长文本载荷），可能产生 API 提供方的常规费用。每次发包前，工具按本地输入估算值加全额 `max_output_tokens` 做预检阻断；收到响应后，再按实报 `input_tokens` 与 `cache_creation_input_tokens` 记账。若最后一次请求因未请求缓存写入或实报输入高于预估而跨过 `--budget-usd`，**工具自身的累计估算费用也会在该次响应后超出 `--budget-usd`**，随后记录 `budget_exceeded` 并停止后续探针；同时由于本地估算基于静态官方公开单价表，也无法保证提供方实际账单不超出该金额。

---

## 发布前实测覆盖与已知边界

1. **长上下文截断（`D6`）：`60,000` tokens 已在线实测，`200,000` tokens 因测试代理请求体上限未在线实测**
   - CLI 默认 `--threshold` 为 `200000` tokens。虽然本地回环 `fake_relay` 测试包含 `threshold=200000` 用例，但离线模拟服务仅验证本机 CLI 逻辑，不等同于真实网关实测。
   - 在发布前真实端点实测中，`check` 档 `D6` 已在 `--threshold 60000` 下跨 OpenAI 兼容 GPT 路径（实发上报 `89,974` tokens）与原生 Anthropic Claude 路径（实发上报 `87,349` tokens）完成端到端验证，跑通 `0.7×` 密度标定、全量计费对账与中段锚点召回。
   - `--threshold 200000` 的在线实测因 `1.5×` 超阈值请求体（约 1.6 MB）触发测试网关代理的请求体体积上限（`Broken pipe`）而未完成往返。
   - **边界说明**：`60k` 已测、`200k` 未测属于发布前的**在线测试覆盖边界**（受限于测试代理请求体上限），既不代表工具只支持 `60,000` tokens，也不能将 `200,000` 视为已在真实网关上完成端到端验证。
2. **健康目标误报情况：有限样本下实测 `0/7` 误报，不做零误报保证**
   - 在发布前针对健康参照目标的 `7` 次在线运行（覆盖 `openai-chat`、`openai-responses`、`anthropic` 三种协议及 `quick`、`60k check` 两档）中，运行级误报为 `0/7`（`7` 次均输出 `No Anomaly Observed`）。
   - 鉴于 `7` 次运行属于有限目标与有限模型样本下的观测结果，**不能写成零误报保证**。遇到自定义网关改写、特殊分词器映射、限流抖动或上游模型行为调整时，仍可能出现 `Suspicious` 或 `Inconclusive`，需结合 `raw.json` 复核。

---

## 本机自测套件（`unittest` 与 `fake_relay`）

仓库内置共 `33` 项自动化测试（在仓库根目录下支持 Python 3.8+ 运行），由纯单元测试与本机回环模拟服务测试（`127.0.0.1` 上的 `fake_relay`，回环地址自动绕过 `HTTP(S)_PROXY`）组成，零外部网络请求、零 API 费用（仅用于验证本机工具逻辑，不替代真实端点检测）：

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -t . -v
```

---

## 开源许可证与归属说明

- **许可证**：本项目由 SteadyGateway 免费开源，采用 [Apache License 2.0](LICENSE) 发布。
- **第三方参考归属（`NOTICE`）**：本项目不含任何拷贝打包的第三方源码（`dependencies = []`）。关于设计中参考的早期社区开源思路归属，已在 [`NOTICE`](NOTICE) 中记录，包括 [`CoreCodeAI/relay-bench`](https://github.com/CoreCodeAI/relay-bench)（MIT —— 零依赖标准库下的截断、缓存与 token 探针思路）、[`wxmb01/Claude-Detection`](https://github.com/wxmb01/Claude-Detection)（MIT —— 编程 Agent Harness Skill 工作流与本地模拟中转测试思路），以及 [`xqy2006/ModelTrace`](https://github.com/xqy2006/ModelTrace)（MIT —— `D4` 单 token 行为选择观测的概念启发；`D4` 所用的 8 个固定整数参考分布由本工具自行定义）。

---

由 [SteadyGateway](https://steadygateway.com) 开发与维护。

*非关联声明：SteadyGateway Relay Check（`RelayCheck`）是由 SteadyGateway 维护的独立开源诊断工具（`https://steadygateway.com`），与 OpenAI、Anthropic 无任何关联、合作、授权或官方背书关系。OpenAI、ChatGPT、Codex、Anthropic、Claude 均为其各自所有者的商标。*
