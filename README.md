# IPWhich Benchmark

> **IPWhich（[https://ipwhich.com](https://ipwhich.com)）公开实测评测引擎。**  
> 全部测试套餐均为纯自费购买，在真实家庭宽带与晚高峰窗口下运行，公开每一行盘点、测速、解锁核验与脱敏聚合代码，接受社区审计与独立复现。

*Open-source, reproducible home-broadband proxy benchmark engine powering [ipwhich.com](https://ipwhich.com). Zero sponsor bias, strict SQLite budget ledger, and automated zero-IPv4 / zero-credential export sanitization.*

---

## 为什么要开源评测代码？

代理评测最常见的信任痛点是「只给主观打分、不公开怎么测」或「在海外千兆机房跑脱离大陆家庭宽带的虚高速度」。  
开源 `ipwhich-benchmark` 后，任何用户或开发者都可以：

1. **审计每一项定级规则**：验证 [ipwhich.com](https://ipwhich.com) 上展示的高纯净 IP 数量、实测连通地区、晚高峰网速、Netflix 与 AI 出口探测均由固定脚本与公开阈值生成，不存在人为改分。
2. **在自己的家庭宽带复现**：只需准备好自购的订阅配置或代理凭据，即可在本地 `127.0.0.1` 回环端口复现同一套测试流程。
3. **验证隐私脱敏边界**：导出给前端展示的 JSON 经过内建防泄露校验，绝不包含单个出口 IPv4、订阅链接、节点明文或账号密码。

---

## 评测流水线（4 步公开流程）

```text
[1. 节点准备与本地回环隔离]
   读取本地订阅或单代理配置 -> 仅绑定 127.0.0.1 回环端口（不暴露公网）
   解析国家/地区代码（含国旗 Emoji / 中英文标签）并冻结测速与抽样目标
        │
        ▼
[2. 全量盘点 + 去重出口纯净度抽检]
   逐节点测试实际连通性与出口去重 -> 统计真实连通地区数与独立出口数
   对去重出口调用可插拔 IP 纯净度接口（带 SQLite WAL 预算账本防超额）
        │
        ▼
[3. 家庭宽带晚高峰固定载荷测速]
   强制校验北京时间 20:00–23:00 晚高峰窗口
   对主力地区逐区连测 3 次 25MB 固定载荷（拒收错误 HTML 200），取区中位后算亚太 3 区均值
        │
        ▼
[4. 常用目标站与脱敏导出]
   实测 GitHub / YouTube / Netflix（校验正文非自制剧不可用提示）/ ChatGPT & Claude 边缘出口地区
   通过 scan_secrets.py 校验零 IPv4 / 零凭据后生成脱敏聚合 JSON
```

完整方法论与 S/A/B/C 分级口径请阅读：[docs/METHODOLOGY.md](docs/METHODOLOGY.md) 与 [https://ipwhich.com/about/#benchmark-spec](https://ipwhich.com/about/#benchmark-spec)。

---

## 快速开始

### 环境要求
- Python 3.10+
- `curl`
- `PyYAML`（`pip install -r requirements.txt`）
- 订阅模式需本地安装 `mihomo` 二进制（仅监听 `127.0.0.1` 回环端口）；静态住宅单代理模式无需 `mihomo`。

### 安装与运行单元测试

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 运行全套离线单元测试（无需网络、无需 API Key）
python3 -m unittest discover -s tests -p "test_*.py" -v
```

### 运行一次完整实测（示例）

```bash
# 1. 准备运行目录与冻结抽样目标（订阅文件与 .env 权限建议 0600，绝不提交到 Git）
python3 scripts/benchmark.py prepare \
  --merchant example-vendor \
  --sample-plan "Standard 200GB" \
  --subscription ./subs/example.yaml \
  --run-dir ./runs/example-vendor

# 2. 盘点连通节点与去重出口（如需纯净度评估，配置 PURITY_API_URL 与 PURITY_API_KEY）
export PURITY_API_URL="https://your-purity-api.example.com"
export PURITY_API_KEY="your-api-key"
python3 scripts/benchmark.py inventory --run-dir ./runs/example-vendor

# 3. 晚高峰（北京时间 20:00–23:00）执行 25MB 固定载荷测速
python3 scripts/benchmark.py speed --run-dir ./runs/example-vendor --evening-only

# 4. 运行 5 站连通、Netflix 解锁正文核验与 AI 边缘出口探测
python3 scripts/site_probes.py \
  --run-dir ./runs/example-vendor \
  --mihomo ~/.local/bin/mihomo

# 5. 生成脱敏聚合摘要并做零泄露扫描
python3 scripts/benchmark.py summary --run-dir ./runs/example-vendor
python3 scripts/scan_secrets.py --fail-on-match \
  ./runs/example-vendor/ipwhich-benchmark.json \
  ./runs/example-vendor/site-probes.json
```

---

## 目录结构

| 路径 | 说明 |
|---|---|
| `scripts/benchmark.py` | 3 维实测主引擎（准备、回环节点池、SQLite WAL 预算账本、去重纯净度统计、晚高峰测速与脱敏导出） |
| `scripts/site_probes.py` | 5 目标站探测脚本（GitHub / YouTube / Netflix 正文分级 / ChatGPT & Claude 出口地区与智能分流） |
| `scripts/scan_secrets.py` | 导出文件防泄露审计器（校验零明文 IPv4、零 Token、零凭据） |
| `docs/METHODOLOGY.md` | 完整测试方法论、分级阈值、防误判设计与合规边界 |
| `tests/` | 离线单元测试（覆盖去重、预算幂等、晚高峰时区校验、Netflix 假 200 拦截、AI 出口脱敏等） |

---

## 公开实测数据集与 AI / MCP 实时接入

本引擎在家庭宽带产出的脱敏汇总结果已实时发布在 [ipwhich.com](https://ipwhich.com)，并向开发者、大模型与 AI Agent 开放免费只读读取通道（均已通过零明文 IP / 零凭据脱敏审计）：

- **LLM 直读文档**：[`https://ipwhich.com/llms.txt`](https://ipwhich.com/llms.txt) · [`https://ipwhich.com/llms-full.txt`](https://ipwhich.com/llms-full.txt)
- **结构化 JSON 快照**：[`https://ipwhich.com/catalog.json`](https://ipwhich.com/catalog.json)
- **OpenAPI 3.1 规范**：[`https://ipwhich.com/openapi.json`](https://ipwhich.com/openapi.json)（`/api/v1/recommend`、`/api/v1/merchants/{id}`、`/api/v1/plans`）
- **公开只读 MCP 端点**：`https://ipwhich.com/api/mcp`（Streamable HTTP JSON-RPC 2.0，提供 `recommend_proxy`、`get_merchant_benchmark`、`search_plans` 三个工具）
- **实测横评报告与接口文档**：[`https://ipwhich.com/guides/2026-home-broadband-benchmark/`](https://ipwhich.com/guides/2026-home-broadband-benchmark/) · [`https://ipwhich.com/about/#ai-access`](https://ipwhich.com/about/#ai-access)

---

## 隐私与合规边界

- 本仓库仅包含中立的代理服务质量与可用性测试脚本，不包含任何客户端分发、订阅链接、付费节点或绕过风控/验证码的代码。
- 对启用自动化验证的网站前端，脚本严格遵守不绕过、不破解原则；AI 站点探测仅读取官方公开 `cdn-cgi/trace` 边缘节点识别的地区码（`loc=`），并立即丢弃任何出口 IP 字段。
- 协议：[MIT License](LICENSE)。实测结果线上展示：[https://ipwhich.com](https://ipwhich.com)。
