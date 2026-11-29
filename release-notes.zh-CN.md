# RelayCheck v0.1.0 发布说明

**RelayCheck v0.1.0**（`steadygateway-relay-check`）是 [SteadyGateway](https://steadygateway.com) 推出的首个免费开源版本（Apache-2.0），提供本地运行的命令行诊断工具与编程 Agent Skill，用于对兼容 OpenAI 和 Anthropic 协议的 API 端点做协议一致性与计费层排查。

工具完全基于 Python 3.8+ 标准库构建（零第三方运行时依赖，`dependencies = []`），无需官方直连基线 API Key，在本机执行一条命令即可完成协议兼容、输入 token 计费、缓存写入扣费及长上下文中段截断检查。

---

## v0.1.0 核心内容

- **一条命令本机运行（首版仅提供 `quick` 与 `check` 两档）**：
  - 在 RelayCheck 仓库根目录可直接免安装运行 `python3 -m relay_check ...` 或 `uvx --from . sg-relay-check ...`；在任意业务项目目录可设置 `RELAYCHECK_DIR` 为仓库绝对路径后执行 `uvx --from "$RELAYCHECK_DIR" sg-relay-check ...`（或 `PYTHONPATH="$RELAYCHECK_DIR" python3 -m relay_check ...`），也可通过 `python3 -m pip install "$RELAYCHECK_DIR"` 安装一次后随处调用 `sg-relay-check`（v0.1.0 未发布至 PyPI）。
  - `quick` 档（默认 `--budget-usd 1.0`）：执行 `D1`、`D3`、`D4`（6 次分布观测）、`D5`（3 道动态生成题）与 `D7`（2 次 `E-item` 无缓存标记请求），并在报告中将 `D6` 长上下文截断明确标为 `Not Tested`。
  - `check` 档（默认 `--budget-usd 5.0`）：执行 `D1`、`D3`、`D4`（10 次分布观测）、`D5`（5 道动态生成题）、`D6`（`0.7×` 阈值下密度标定对照 vs `1.5× --threshold` 完整句段截断检查与自标定全量计费核对），以及完整 `D7`（2 次 `E-item` + 2 次重复前缀缓存请求）。
  - *范围边界*：密码学签名重放（`D2`）与大样本统计替换边界（`D8` / 后续 `deep` 深度档）留待第二阶段实现，v0.1.0 不包含该档位。
- **三类接口协议与推理预算重试**：支持 `anthropic`（`/v1/messages`，默认）、`openai-chat`（`/v1/chat/completions`）与 `openai-responses`（`/v1/responses`），内置跨协议 `stop_reason` 解析，并在推理/thinking 模型耗尽初始输出额度时自动扩容 `max_tokens` 重试一次。
- **基于硬白名单的证据分级结论模型**：
  - 输出三档决定性整体证据结论——`Confirmed Anomaly`、`Suspicious`、`No Anomaly Observed`——并在没有任何决定性探针完成时输出整体 `Inconclusive` 兜底状态（例如网络传输/出网全部失败，或 `--budget-usd` 在首个探针跑完前停止执行）；同时在单项探针未满足有效判定前提时将该探针独立标为 `Inconclusive`（如 `D6` 实发 `input_tokens <= --threshold` 或单项 thinking 输出预算耗尽），避免未完成检测产生假绿灯。
  - 仅允许四项自证强证据探针输出 `Confirmed Anomaly`：`D6` 中段截断且全量计费、`D7` 未请求 `E-item` 却计收缓存写入费、匹配 OpenAI GPT/o 系列模型的固定短提示词 `D1` 本地离线重算/差分核对（超出 `>50` tokens；本机已有离线缓存时用 `tiktoken` `o200k_base` 且绝不联网下载，否则退回零依赖 `heuristic_estimate`），以及 `D3` 已文档化 `max_output_tokens` / 错误包络违例。
  - 相对参考与部分异常检查（Anthropic Claude 对照工具设定的约 15 tokens 极简请求参考基线及非 GPT/非 Claude 差分检查下的 `D1`、`D5` `<80%` 动态题正确率、`D6` 部分召回或少计费截断，以及 `D3` `msg_bdrk_` 响应前缀）硬封顶为 `Suspicious`；`D4`（对照工具内置的 8 个固定整数参考分布）固定为 `Informational` 观测项，移出结论门控。
  - 报告只给出可复现证据与可信程度分级，绝不评判上游模型品牌真假，不点名、不排名、不拉黑任何第三方中转服务。
- **`--budget-usd` 预检阻断与响应后停止机制**：每次发包前按本地输入估算加全额 `max_output_tokens` 做预检阻断，响应返回后再计入实报 `input_tokens` 与 `cache_creation_input_tokens`（触及或越过 `--budget-usd` 后标记 `budget_exceeded` 并跳过后续探针，最后一次请求可能超出估算阈值）。未传 `-y` / `--yes` 时发包前会先提示 `Proceed? [y/N]: ` 确认。
- **本机密钥脱敏与编程 Agent Harness Skill**：仅从 `--api-key-env` 指定的本机环境变量读取密钥，拦截跨源 HTTP 重定向（`DisallowedEgressError`），自动将 stdout、stderr、`verdict.md`、`raw.json`（`schema_version: "relay-check.v1"`）及错误栈中的敏感凭证脱敏为 `[REDACTED]` / `sk-[REDACTED]`，并附带支持 Claude Code、Codex、Cursor 跨目录执行（`RELAYCHECK_DIR`）且先确认模式与预算再传 `-y` 的 `skills/relay-check/SKILL.md`。
- **`33` 项本机自测套件（`unittest` 与 `fake_relay`）**：由纯单元测试与基于 `127.0.0.1` 回环模拟服务的集成测试组成，在仓库根目录下支持 Python 3.8+ 运行（`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -t . -v`），零外部网络请求即可完成验证。

---

## 隐私边界、网络代理与费用说明

- **密钥留在本机、目标端点请求与代理行为**：RelayCheck 不会向 SteadyGateway 或任何遥测/统计服务上传你的 API Key、提示词或检测报告（`verdict.md` 与 `raw.json` 默认仅保存在本机 `--out` 目录）。但对在线端点运行 `quick` 或 `check` **并非完全离线检测**——探测请求会将认证头（`x-api-key` 或 `Authorization: Bearer ...`）发往你配置的 `--base-url` 源站。回环地址绕过代理，而**非回环请求遵循系统与环境变量代理配置**（`HTTP(S)_PROXY`、`ALL_PROXY` 或系统代理）；建议使用 `https://`，明文 `http://` 会以未加密方式传输认证信息，中途网络节点或 HTTP 代理均可看到。
- **提供方调用费用与为何 `--budget-usd` 不是绝对扣费上限**：实时探测会调用目标端点上的模型（尤其是 `check` 档 `D6` 的数万 tokens 长文本载荷），可能产生 API 提供方的常规 token 扣费。由于未请求缓存写入及超出预估的实报输入 token 在响应返回后才入账，**最后一次已发出的请求可能使工具自身的估算费用越过 `--budget-usd`**，随后才停止后续请求；同时静态官方公开单价估算也无法保证提供方实际账单不超出该金额。

---

## 发布前实测覆盖与已知边界

- **长上下文截断（`D6`）测试覆盖边界**：CLI 默认 `--threshold` 为 `200000`（本地回环 `fake_relay` 测试已包含 `threshold=200000` 用例，但离线模拟测试仅验证本机代码路径，不等同于真实网关实测）；发布前真实端点实测已在 `--threshold 60000` 下跨 OpenAI 兼容 GPT 端点（实发上报 `89,974` tokens）与原生 Anthropic Claude 端点（实发上报 `87,349` tokens）完成端到端验证。`--threshold 200000` 的在线实测因 `1.5×` 超阈值请求体（约 1.6 MB）触发测试网关代理的请求体体积上限（`Broken pipe`）而未完成往返。该 `60k` 与 `200k` 差异属于发布前在线测试覆盖边界，既不代表工具只支持 `60,000` tokens，也不宣称 `200,000` 已完成在线端到端实测验证。
- **健康目标误报实测记录**：发布前在 `7` 次健康参照目标在线运行（涵盖 `openai-chat`、`openai-responses`、`anthropic` 三种协议及 `quick`、`60k check` 两档）中录得 `0/7` 运行级误报（全部返回 `No Anomaly Observed`）。鉴于 `7` 次运行属于有限样本，该数据仅作实测披露，不构成零误报保证。
- **单次抽样时间窗说明**：每次 `quick` 或 `check` 运行仅反映当次请求命中的后端号池节点、模型标识、时间窗口与 `--threshold`；对采用负载均衡混合号池的中转端点，不同轮次的抽样结果可能存在波动。

---

## 快速体验

```bash
export RELAY_API_KEY="your-api-key"

# 1. 在本地仓库根目录（cd /path/to/relaycheck）免安装运行
cd /path/to/relaycheck
python3 -m relay_check quick \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol anthropic \
  --model claude-sonnet-4-5 \
  --budget-usd 1.0 \
  --out ./relay-check-out \
  -y

# 2. 在任意目录通过 RELAYCHECK_DIR 跨目录运行（git+https://github.com/zentastone/relaycheck 远程方式待仓库公开后可用）
export RELAYCHECK_DIR="/path/to/relaycheck"
uvx --from "$RELAYCHECK_DIR" sg-relay-check quick \
  --base-url https://your-relay.example.com \
  --api-key-env RELAY_API_KEY \
  --protocol anthropic \
  --model claude-sonnet-4-5 \
  --budget-usd 1.0 \
  --out ./relay-check-out \
  -y
```

---

## 许可证与归属说明

- 本项目采用 [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) 免费开源（详见仓库根目录 `LICENSE`；`dependencies = []`，不含拷贝打包的第三方源码）。
- 设计参考的早期社区开源思路归属记录于仓库根目录 `NOTICE`（仓库公开后可访问 `https://github.com/zentastone/relaycheck/blob/main/NOTICE`），涵盖 [`CoreCodeAI/relay-bench`](https://github.com/CoreCodeAI/relay-bench)（MIT）、[`wxmb01/Claude-Detection`](https://github.com/wxmb01/Claude-Detection)（MIT）与 [`xqy2006/ModelTrace`](https://github.com/xqy2006/ModelTrace)（MIT —— `D4` 单 token 行为选择观测的概念启发，`D4` 参考分布数值由本工具自行定义）。

---

由 [SteadyGateway](https://steadygateway.com) 维护。

*非关联声明：SteadyGateway Relay Check（`RelayCheck`）是由 SteadyGateway 发布的独立开源诊断工具（`https://steadygateway.com`），与 OpenAI、Anthropic 无任何关联、合作、授权或官方背书关系。OpenAI、ChatGPT、Codex、Anthropic、Claude 均为其各自所有者的商标。*
