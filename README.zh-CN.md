# evproof

[English](./README.md) | 简体中文

**面向 AI 安全排查的 Evidence IR 与确定性证明校验内核（Deterministic Proof Verifier）** —— 100% 纯 Go 标准库实现，零第三方依赖。

`evproof` 在架构上将 **概率性的 AI 探索** 与 **确定性的证据生产和结论裁决** 物理隔离。AI Agent 可以自由提出假设并提交结构化的 `ClaimBundle`，而零 LLM 参与的确定性 Proof Verifier 负责强制执行密码学证据锚定、正交平面准入、4 值认识论逻辑运算（`TRUE` / `FALSE` / `UNKNOWN` / `CONFLICT`）、见证感知的封闭世界校验，以及强制覆盖盲区（Coverage Gap）披露。

---

## 核心设计理念

1. **禁止“看磁盘配置就宣称运行时状态”**：用 5 维正交观测平面（`host_persisted`、`container_merged`、`host_runtime`、`control_plane`、`network_live`，支持点分细化子平面如 `control_plane.gateway`、`host_runtime.proc`）严格约束各类结论的准入证据。
2. **绝不把“没查到”等同于“不存在”**：引入 4 值逻辑（`TRUE` / `FALSE` / `UNKNOWN` / `CONFLICT`，全局 `CONFLICT` 主导，满足德摩根律）以及封闭世界见证校验，遇到盲区或符号未知时默认 Fail-Closed。
3. **不锁死 Agent 探索能力，但分级约束信任强度**：提供通用只读文件摘录（`observed_raw_excerpt`）用于长尾探索，但限制其只能支撑 `core.ai_assisted_finding` 等辅助结论；高置信定性结论必须由确定性语义求值器或权威观测平面支撑。
4. **缺证据时自动指路补采**：通过 `CapabilityCatalog` 将被拒绝的 `ClaimBundle` 中的缺失平面或阻塞未知，按成本从低到高自动映射为下一步建议调用的数据源工具。

---

## 项目架构

- **`pkg/ir`**：规范化 `EvidenceAtom` 数据模型、正交平面及点分细化校验与前缀匹配、两级证据强度（`proven_present` / `configured_intent_only` 与 `observed_raw_excerpt`）、确定性 SHA-256 内容寻址以及可选会话级 HMAC-SHA256 完整性保护。
- **`pkg/ledger`**：并发安全、只追加（append-only）的证据账本，具备严格的 `Reader` / `Writer` 权限隔离、深拷贝防御，以及带完整性校验的有界 JSONL 持久化。
- **`pkg/logic`**：4 值认识论逻辑代数（`Not`、`And`、`Or`、`Join`、`Lift`、`IsFactRefClosed`），确保冲突永不被逻辑组合吞噬。
- **`pkg/verifier`**：6 道确定性校验门禁（`G1`–`G6`），由可扩展的 `PolicyRegistry`（Policy-as-Code JSON 策略包 + 声明式 `RequiredFactPredicates`）和 `CapabilityCatalog`（按成本排序的缺口到生产者路由，支持离线降级）驱动。
- **`pkg/snapshotfs`**：统一的只读、根目录强隔离、全链路拒绝符号链接（symlink）的虚拟文件系统（`SnapshotFS` / `DirFS`），内置单文件与会话读写配额，并提供 `ObserveRawExcerpt` 支撑受控的长尾自由探索。
- **`pkg/evaluator/` 与 `corpus/`**：直接运行在 `SnapshotFS` 之上的 4 个内置确定性语义求值器，配套目录驱动的 **Golden Forensic Corpus**（10 组最小合成回归用例）：
  - **`nginx`**：完整 AST 解析、`add_header` 块继承重置、HTTP/2 覆盖、缺失 `include` 盲区与污点传播。
  - **`sshd`**：遵循 OpenSSH First-Match-Wins、`Include` 展开、`Match` 条件块符号未知降级。
  - **`redis`**：Last-Write-Wins 配置合并、`bind` 与 `protected-mode` 组合逻辑、`requirepass` / `aclfile` / `user default` 认证状态机、高危 RCE 命令判定及零凭据回显。
  - **`k8snode`**：`systemd` unit/drop-in/glob/前缀语义解析、Kubelet 4 层覆盖优先级（`CLI > --config-dir (*.conf ONLY, KEP-3983 叶子合并) > --config YAML > 默认值`）、Go `pflag` 语义、纯 Go 有界 YAML 1.2 子集解析器，以及基于生效 `staticPodPath` 的动态 `kube-apiserver` Static Pod 发现。
- **`pkg/adapter/nginxdiscovery`**：Fail-Closed 生产者适配器，将 `readonly-nginx-discovery` 的 `findings.json` 转换为规范 `EvidenceAtom`，保留作用域化的 `SymbolicUnknown` 与 `CoverageGap`。
- **`pkg/adapter/secretscan`**：Fail-Closed 生产者适配器，接入 Syft/Betterleaks `.json` / `.json.gz` 密钥扫描结果，支持 `secret`/`lead`/`public_material` 分级、Overlay2 whiteout 遮蔽残余层识别、零原始密钥片段泄漏与封闭世界空范围守卫。
- **`pkg/mcp` 与 `cmd/evproof-mcp`**：最小 stdio MCP（JSON-RPC 2.0）服务端，暴露只读工具 `list_evidence`、`get_evidence`、`list_policies`、`list_capabilities` 及带缺口补采建议的 `submit_claim`。
- **`policies/`**：内嵌核心策略 `core.json`（含 `core.ai_assisted_finding`）、云安全领域策略 `domain-cloudsec.json`，以及默认五平面能力目录 `catalog-default.json`（覆盖 HIDS / CSPM / KSPM / ASPM / 只读磁盘求值器）。
- **`scripts/check_hygiene.sh`**：Fail-Closed 公共仓库脱敏门禁，确保合成语料与测试中不包含 RFC1918 内网 IP、真实密钥前缀、PEM 私钥头或本地自定义禁用模式。

---

## 快速开始

```bash
# 1. 运行脱敏门禁与全量竞态检测测试（含 10 组 Golden Forensic Corpus）
bash scripts/check_hygiene.sh
go vet ./...
go test -race -v ./...

# 2. 运行端到端“越权拒绝 -> 补证/降级 -> 裁决通过”演示
go run ./cmd/evproof-demo

# 3. 启动最小 stdio MCP 服务端（可重复挂载 nginx / secret 扫描结果与自定义策略包）
go run ./cmd/evproof-mcp \
  --nginx-findings /path/to/findings.json \
  --secret-findings /path/to/secrets.json.gz \
  --policy /path/to/custom-pack.json
```

---

## 扩展新检测类型与语料

- **新增准入策略（无需修改校验内核 Go 代码）**：编写一个 JSON Policy Pack，通过 `--policy my-pack.json` 传给 `evproof-mcp`，或在代码中调用 `registry.LoadPackFile`。
- **新增语义坑点回归用例**：在 `corpus/<component>/case-NNN-<slug>/` 下放入脱敏合成的 `fs/`、`meta.json` 和 `expected.json`，运行 `go test -race ./pkg/evaluator/...` 即可被 `TestGoldenForensicCorpus` 自动发现并完成端到端 Verifier 回归校验。
