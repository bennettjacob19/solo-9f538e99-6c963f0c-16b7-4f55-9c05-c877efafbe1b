# Edge HTTPS 换根 · 离线配链 API（Edge Chain Planner）

边缘 HTTPS 网关更换根证书期间，**旧终端与新终端必须同时能连上**。本服务是一个
**离线 FastAPI 配链器**：接收域名、启用时刻、叶证书、最多 12 张候选中间/交叉证书、
各终端组的信任根与整条链的 DER 字节上限，为网关选出**唯一一份从叶证书起的有序
PEM 链**——相邻证书逐级签发、链中不附自签根——要求它在限额内被**所有组**用
**OpenSSL** 核验通过，并返回其中 **DER 总字节最小**的链与大小；若不存在共同链，
则逐组说明在同一限额内能否单独配成。

- 运行时**不访问任何网络服务**，唯一的外部进程是本机 `openssl verify`。
- 交叉签名证书（同名同公钥、不同签发者/签名）按**不同证书节点**分别参与搜索。
- 组判定完全以 OpenSSL CLI 对“返回的同一份链 PEM”的核验结果为准，且只信任该组
  给定的根（显式关闭系统默认 CA）。

---

## 1. 快速开始（Docker Compose，推荐）

```bash
docker compose up --build
# API:  http://localhost:8080
# 文档: http://localhost:8080/docs   （Swagger UI 资源已内置，离线可用）
# 健康: http://localhost:8080/healthz
```

`docker-compose.yml` 把容器 8000 端口映射到宿主 **8080**。镜像基于
`python:3.12-slim`，安装 `openssl` CLI 与 `requirements.txt` 中的依赖，内置
健康检查与 `/tmp` 临时卷。

在 `/docs` 页面：找到 **POST /api/v1/chain/plan** → **Try it out** → 粘贴请求
JSON → **Execute**。

### 用自带 PKI 夹具试配（含交叉签名场景）

```bash
# 1) 用 OpenSSL 生成两套根、同名同公钥的交叉中间证、根名桥接交叉证和叶证书
bash scripts/make_fixtures.sh test-work/fixtures

# 2) 生成可直接粘贴进 /docs 的请求体（激活时刻取当前 UTC）
python3 scripts/payload_from_fixtures.py cross     test-work/fixtures --out test-work/cross.json
python3 scripts/payload_from_fixtures.py nocommon  test-work/fixtures --out test-work/nocommon.json

# 3) 在 /docs 中粘贴 test-work/cross.json ；或命令行：
curl -sS -X POST http://localhost:8080/api/v1/chain/plan \
  -H 'Content-Type: application/json' --data @test-work/cross.json | jq
```

> 也可以直接运行端到端自测（会自动重新生成夹具、起好的服务需已在运行）：
> `python3 scripts/selftest.py --base-url http://localhost:8080`

### 本地直接运行（无 Docker 时）

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt          # 需要本机存在 openssl CLI
uvicorn app.main:app --host 127.0.0.1 --port 8000
# 然后打开 http://127.0.0.1:8000/docs
```

---

## 2. API 契约

### `POST /api/v1/chain/plan`

请求体（JSON）：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `domain` | string | 叶证书必须覆盖的 DNS 名（小写、去尾点），传给 `openssl verify -verify_hostname` |
| `activation_time` | string \| number | 启用时刻：ISO-8601（`2026-12-02T15:30:00Z`、带偏移均可；无时区按 UTC）或 Unix 秒（数字/数字字符串）。传给 `-attime` |
| `max_chain_bytes` | int | **共享限额**：整条链（叶 + 选中中间证）DER 字节总和的上限，`>0` |
| `leaf_certificate` | string | 叶证书 PEM，必须恰为一张证书，始终是链的第一块 |
| `intermediate_certificates` | string[] | **0–12** 张候选中间/交叉证书 PEM，每个元素一张 |
| `groups` | object[] | 至少 1 个终端组：`name`、`trust_roots`（PEM 字符串数组，每个可含多块）、可选 `max_chain_bytes`（组级限额覆盖） |

校验失败：Pydantic 结构/长度错误返回 `422`；PEM 解析失败、时间/域名非法等语义
错误返回 `400`，体为 `{"error":{"code":"INVALID_PEM"|"INVALID_REQUEST", ...}}`。

### 核验故障与 HTTP 503（可重试）

OpenSSL 核验的非通过结果被严格分成四类，**“证书被拒”与“核验器故障”永不混同**：

| `verification.kind` | 含义 | 对结论的影响 |
| --- | --- | --- |
| `accepted` | OpenSSL 正常退出且返回码 0 | 该（链, 组）对通过 |
| `rejected` | OpenSSL 正常退出且非 0：未知 CA、过期、域名/用途不符等**明确拒绝** | 该链对该组不可用，但更长的链仍可通过，搜索继续 |
| `startup_failure` | `openssl` 进程**无法启动**（二进制缺失/不可执行/`exec` 失败） | 环境故障，无裁决；同请求内不重试 |
| `timeout` | OpenSSL 在超时时间内未给出裁决 | 瞬时故障，允许**一次**补验 |
| `killed` | 进程启动后被信号终止（负返回码，或 shell 约定的 ≥128 退出） | 瞬时故障，允许**一次**补验 |

- 只要搜索到达的某个（链, 组）对仍是**未决故障**，就不能给出任何确定结论：
  更短的候选链可能本来能通过（已通过的链不能被报成最短），堆耗尽也不能证明
  “无解”。此时接口返回 **HTTP 503 `VERIFIER_UNAVAILABLE`**，带 `Retry-After: 5`
  与 `details.retryable=true`，并逐条列出故障的组、故障种类、链长/字节数、完整
  核验命令与输出；`faults[].verification` 中还带 `attempts`/`retried`/`retried_after`
  审计字段。**恢复后用完全相同的请求体重试即可**。
- 共同链搜索、逐组配链搜索以及“放开字节限额”的诊断搜索，任一阶段出现可能改变
  共同链、逐组结论或超限（`CHAIN_EXCEEDS_LIMIT`）诊断的故障，一律返回 503。
- 同一次请求内，同一条链对同一组（按链 PEM/根 PEM/时刻/域名缓存键）**最多补验
  一次**：仅 `timeout`/`killed` 触发补验；`startup_failure` 属于环境问题，重试无
  意义，不补验。核验缓存在请求结束后随 verifier 一并释放。
- `verification` 体新增 `kind`、`retried`、`retried_after`、`attempts`；响应
  `search` 新增 `openssl_retries`（补验次数），与 `openssl_invocations`（实际子进程
  调用总数）一并统计。
- `/healthz` 在 OpenSSL 二进制不可启动时返回 **503 `status=unavailable`**，可直接
  作为就绪探针。

### 响应一：存在共同链 `status = "common_chain_found"`

关键字段：

- `chain`：网关应部署的**有序 PEM 链**（叶在前，随后按签发顺序的中间/交叉证），
  也是 OpenSSL 实际核验的同一份字符串。
- `chain_der_bytes`：整条链 DER 总字节（= 各选中证书 `der_bytes` 之和），
  且 `≤ cap_bytes`（`cap_bytes = min(共享限额, 所有组级限额)`）。
- `selected_certificates[]`：每张选中证书的角色、链上位置、对应候选下标、
  Subject/Issuer/CN/序列号/有效期/DER 字节/SHA-256。
- `group_results[]`：每组对**同一条链**的 OpenSSL 核验结果，含 `ok`、
  `returncode`、完整 `command`（argv）、`output`、`openssl_version` 与该组信任根
  Subject。
- `group_standalone_minimums[]`：各组在自身限额下的单独最优链（便于对照）。
- `search`：探索序列数、OpenSSL 实际子进程调用数（其余命中缓存）、候选数、
  被排除的自签候选及原因。
- `notes[]`：口径说明。

### 响应二：配不出共同链 `status = "no_common_chain"`

- `group_plans[]`：逐组结论——
  - `individually_configurable`：该组在其有效限额（组级 `max_chain_bytes` 或共享
    限额）内是否能配成；为真时给出 `chain`、`chain_der_bytes`、
    `selected_certificates` 与该组 OpenSSL 核验明细；
  - `within_shared_limit`：该组最优链是否也满足**共享限额**（回答“同一限额内能否
    单独配成”）；
  - 失败时 `failure.code` 为 `CHAIN_EXCEEDS_LIMIT`（附无上限最小字节）、
    `NO_VERIFIABLE_CHAIN`（根不匹配/过期/域名或用途不符等）或
    `SEARCH_SPACE_TOO_LARGE`，并附 `diagnostic_verification`（最后探索链的
    OpenSSL 输出）与 `unconstrained_min_chain_bytes`。

---

## 3. 配链算法与 OpenSSL 核验

1. **解析与节点身份**：用 `cryptography` 解析全部 PEM/DER；每张证书以其
   DER 的 SHA-256 为唯一身份。同名同公钥的交叉证书 DER 不同 → 搜索图中是
   不同节点，可分别被选中。候选中的自签证书（Subject==Issuer 且自验签通过）
   一律排除并在 `search.ignored_certificates` 中说明——链中不附自签根。
2. **邻接签发边**：对“子证书 `c` → 父证书 `p`”要求
   `c.issuer` 与 `p.subject` 的 DER Name 精确相等，且 `p` 的公钥能验过 `c` 的
   签名（`verify_directly_issued_by`）。边结果按证书哈希缓存。
3. **链搜索（字节最优）**：状态为候选下标序列（不重复使用证书），代价为
   `叶 DER + Σ 选中候选 DER`。用按字节数排序的 best-first（Dijkstra）枚举所有
   邻接合法的有序链；每个弹出的前缀本身就是一条可部署链，立即交给 OpenSSL
   判定。第一条被**所有组** OpenSSL 通过且不超 `cap_bytes` 的链即全局最小字节
   共同链（扩展只增字节，故首次命中即最优）。堆耗尽则无共同链。
4. **OpenSSL 终判（唯一验收标准）**：把返回的链字符串原样写入临时目录，拆出
   叶证书为目标、其余块为 `-untrusted`，各组根拼接为 `roots.pem`，执行：

   ```bash
   openssl verify \
     -no-CAfile -no-CApath [-no-CAstore] \
     -CAfile roots.pem \
     -attime <启用时刻 epoch 秒> \
     -purpose sslserver \
     -verify_hostname <domain> \
     -untrusted untrusted.pem \
     leaf.pem
   ```

   - 只信任该组给定根：显式禁用默认 CA 文件/目录/存储，并清理
     `SSL_CERT_FILE/DIR/PATH` 环境变量；
   - 启用时刻有效性由 `-attime` 判定（过期/未生效都会失败，输出含
     `certificate has expired`）；
   - TLS 服务端用途由 `-purpose sslserver` 判定（叶需 `serverAuth` EKU，
     CA 需 `CA:TRUE`/`keyCertSign`）；
   - 域名由 `-verify_hostname` 判定（不匹配输出 `hostname mismatch`）；
   - 命令、退出码、合并输出与 OpenSSL 版本都回传响应，可审计、可复算。
   - 核验结果按（链哈希、根哈希、时刻、域名） memoize，共同搜索与逐组搜索共享，
     缓存生命周期为一次请求；
   - 结果按 `accepted / rejected / startup_failure / timeout / killed` 五值分类
     （`rejected` 是证书层面的明确拒绝，后三类是无裁决的核验器故障）。仅
     `timeout/killed` 在同一请求内对同一（链, 组）对补验至多一次；故障未消除时
     整个请求以 503 结束而不是给出可能错误的最短链/无解结论。
5. **无共同链的逐组评估**：对每组单独跑同一搜索（限额为其有效限额）；失败时
   再做一次不限字节搜索以区分“根本配不出”与“能配但超限”，并给出最小字节数。

> 说明：OpenSSL 的 `-untrusted` 是证书池而非强制顺序，链构造可能在某一前缀就
> 到达受信根（这正是交叉签名的价值：同一条 `叶→旧中间证→旧根名桥接交叉证`
> 链，旧组可在旧中间证处直接锚定旧根，新组可经桥接交叉证锚定新根）。我们的
> 顺序约束由第 2 步的邻接图保证，组接受性由 OpenSSL 对该链的真实核验决定。

---

## 4. 自测：交叉签名与“各组有解却无共同链”

### 夹具拓扑（`scripts/make_fixtures.sh`，全部用 OpenSSL 生成）

- `ROOT_OLD`（密钥 KO，CN=GSB Test Root Old）与 `ROOT_NEW`（KN，
  CN=GSB Test Root New）；
- 中间证 **A=`i_old.pem`**：Subject=`GSB Edge Intermediate`、公钥 KI，由
  ROOT_OLD 签发；
- 交叉证 **B=`i_newcross.pem`**：与 A **同名、同公钥 KI**，但由 ROOT_NEW 签发
  （A/B 的 DER/SHA-256 不同——脚本自测会断言这四点）；
- 桥接交叉证 **C=`x_oldroot_by_new.pem`**：Subject=ROOT_OLD 名、公钥 KO，
  由 ROOT_NEW 签发；**D=`x_newroot_by_old.pem`** 反向同理；
- 叶 `leaf.pem`：CN/SAN=`gsb-example.test`，`EKU=serverAuth`，由 KI 签发。

两套候选：

- **cross**（4 张 `[A,B,C,D]`）：存在共同链。最优为
  `L → A → C`（DER 911+863+859 = **2633 B**）：旧组经 A 直接信任 ROOT_OLD，
  新组经 C（KO 公钥、KN 签名）锚定 ROOT_NEW；`L→B→D` 等长（2633 B），
  搜索按确定性次序选中前者。
- **nocommon**（仅 `[A,B]`）：旧组单独最优 `L→A` = **1774 B**，新组单独最优
  `L→B` = **1774 B**；两者之间没有邻接桥接边，故**不存在**任何一条共同链。

### 端到端自测 `scripts/selftest.py`（仅标准库 + OpenSSL，打真实 HTTP）

它除调用 API 外，还内置一个**独立暴力预言机**：枚举候选的全部有序子集
（4 张时 65 条、2 张时 5 条），每条都用测试脚本自己拼的严格
`openssl verify` 命令逐组核验，算出真实的共同/逐组最小字节，再与 API 答案比对。

最近一次在本仓库环境的运行结果：

```
== RESULT: 59 passed, 0 failed, 59 total ==
```

### 故障注入端到端测试 `test-work/fault-e2e/run_fault_e2e.py`（仅标准库）

用可替换的 OpenSSL 包装脚本（位于独立目录，不被应用导入）模拟四类核验器异常，
对真实 uvicorn 实例发真实 HTTP 请求，验证 503 语义与恢复行为：

- 包装器 `openssl-kill`（每次 `verify` 都被 SIGKILL）→ 共同链与无共同链两种请求
  都返回 **503 `VERIFIER_UNAVAILABLE`**、`fault_kinds=["killed"]`、带 `Retry-After`，
  且响应体不含任何链结论；
- 不可执行二进制 `openssl-nonexec` 与完全缺失的路径 → `kind=startup_failure` 的
  503，`/healthz` 同时变为 503 `unavailable`，且不做无意义的补验（`attempts=1`）；
- 包装器 `openssl-timeout`（配 `OPENSSL_VERIFY_TIMEOUT=2`）→ `kind=timeout`、
  `timed_out=true` 的 503；
- 包装器 `openssl-flaky`（每条链首次核验被杀、其后放行）→ 一次请求内自动补验成功，
  返回正常 200 且字节最优；`openssl_retries` 与实际子进程计数一致，包装器日志证明
  每条链最多被杀一次（同链同组至多补验一次）；
- **恢复演练**：持续 503 的服务用健康二进制在同端口重启后，**原样重发同一请求体**
  即得到与基线一致的 200 与 2633 B 最优链；
- 过期证书等场景仍返回 200，结果分类为 `rejected`，证明明确拒绝不会被误报成故障。

最近一次运行结果：

```
== FAULT E2E RESULT: 42 passed, 0 failed, 42 total ==
```

覆盖要点：

- `/healthz`、`/docs`、内置 Swagger 资源（bundle/CSS）、`/openapi.json` 可访问；
- 夹具确实构成“同名同公钥、不同 DER/签发者”的交叉对；
- cross：API 返回 `common_chain_found`，大小与暴力预言机一致（2633 B），
  ≤ 限额，报告大小=选中 DER 之和；返回链被自测脚本对两组**独立复算 OpenSSL
  均 OK**；响应中的命令含 `-attime/-purpose sslserver/-verify_hostname`；
  最优链确实使用了根名桥接交叉证；
- nocommon：API 返回 `no_common_chain`；两组 `individually_configurable=true`，
  各自大小与预言机最小值一致（1774 B），返回的单组链独立核验通过且满足共享限额；
  预言机同时证明不存在共同链；
- 紧限额（1838 B：可容纳 1774 B 单分支、容不下 2633 B 三证共同链）：
  仍判无共同链，但两组各自可配；
- 启用时刻改到 `2030-01-01`：OpenSSL 报 `certificate has expired`，两组均不可配；
- 域名改 `wrong.example`：OpenSSL 报 `hostname mismatch`，无共同链；
- 13 张候选 → 422；垃圾叶 PEM → 400 `INVALID_PEM`；空 groups → 422；
  非法时间 → 400；数字 epoch 与组级限额覆盖的语义也已手工验证。

复现：先启动服务（Compose 映射 8080 或本地 8000），再运行
`python3 scripts/selftest.py --base-url http://127.0.0.1:8000`
（脚本会自行生成夹具到 `test-work/selftest-pki/` 并写出
`selftest-report.txt` 与可粘贴的 `request-*.json`）。

---

## 5. 仓库结构

```
Dockerfile              # python:3.12-slim + openssl + 依赖
docker-compose.yml      # 8080:8000、健康检查、/tmp tmpfs
requirements.txt        # fastapi/uvicorn/pydantic/cryptography 固定版本
.dockerignore
app/
  main.py               # FastAPI、离线 /docs（内置 Swagger 资源）、路由、异常处理
  schemas.py            # 请求/响应 Pydantic 模型与校验
  certstore.py          # PEM 拆分/解析、证书元数据、签发边图、时间/域名归一
  openssl_verify.py     # openssl verify 子进程封装（隔离信任、缓存、审计）
  planner.py            # 按 DER 字节最小的 best-first 链搜索
  service.py            # 编排：解析→共同搜索→逐组评估→响应组装
  static/swagger/       # 内置 Swagger UI 5.x 资源（离线 /docs）
scripts/
  make_fixtures.sh      # OpenSSL 生成交叉签名/无共同链两套 PKI
  payload_from_fixtures.py  # 生成可粘贴 /docs 的请求 JSON
  selftest.py           # 59 项端到端自测 + 独立暴力 OpenSSL 预言机
test-work/              # （gitignore）生成的夹具、请求体与报告
  fault-e2e/            # 故障注入：OpenSSL 包装器 + 42 项 503/恢复端到端测试
```

---

## 6. 交付核对：已实现 / 已验证 / 待完成

### 已实现

- FastAPI 离线配链 API（`POST /api/v1/chain/plan`），含请求校验、结构化错误、
  `/healthz`、`/openapi.json` 与**资源本地化的 `/docs`**（断网浏览器也能打开）。
- 完整需求链路：域名、启用时刻（ISO/epoch）、叶证书、≤12 候选、多组信任根、
  全链 DER 字节上限；组级限额可选；共同链与逐组结论两种响应。
- 严格的“相邻逐级签发 + 不含自签根”有序链构造；交叉证书按 DER 身份分别参与。
- 字节数按整条链 DER 总和计量；best-first 保证返回限额内全组通过的**最小字节**链。
- 每组都用 OpenSSL CLI 核验**同一份返回链**，只信任该组根，覆盖启用时刻有效性、
  `sslserver` 用途与域名；响应带完整命令与输出供审计。
- 无共同链时逐组给出“同一限额内能否单独配成”、最小链/大小或超限/不可核验诊断。
- **核验故障分级与 503 语义**：OpenSSL 结果区分 `accepted / rejected /
  startup_failure / timeout / killed`；明确拒绝只表示该链对该组不可用（更长链仍可
  通过），核验器故障则表示无裁决——共同链、逐组配链、超限诊断任一环节受故障影响
  都返回 HTTP 503 `VERIFIER_UNAVAILABLE`（带原因、故障明细与 `Retry-After`），恢复
  后可用原请求体重试；能判定时照常返回原格式。
- **补验纪律**：同请求内同一条链对同一组最多补验一次，且仅 `timeout/killed` 触发；
  更短候选未获裁决时，已通过的链不会被报为最短。
- Dockerfile + Docker Compose（含 openssl、健康检查）、PKI 夹具脚本、
  payload 助手、59 项端到端自测、42 项故障注入测试与独立预言机、本说明。

### 已验证（本工作环境实测）

- 应用在 Python 3.11 + `requirements.txt` 同版本依赖
  （fastapi 0.115.6 / uvicorn 0.34.0 / pydantic 2.14.4 / cryptography 44.0.0）
  下以 uvicorn 真实启动；`/openapi.json` 与 `/docs`（含本地静态资源）200。
- 系统 OpenSSL 3.0.22 下，手工矩阵确认：`L+A+C` 与 `L+B+D` 对旧/新两组
  严格隔离核验均 `OK`；`L+A` 仅旧组、`L+B` 仅新组；2030 时刻报过期（分类
  `rejected`）、错误域名报 `hostname mismatch`。
- `scripts/selftest.py` 对运行中的 HTTP 服务 **59/59 全部通过**，且 API 的最优
  大小/逐组大小与独立暴力枚举 + 直接 OpenSSL 核验的预言机完全一致。
- `test-work/fault-e2e/run_fault_e2e.py` 对多组带故障注入的真实 uvicorn 实例
  **42/42 全部通过**：kill/startup/timeout 均得 503 且明细正确，flaky 场景一次
  补验后恢复 200，同链同组补验不超过一次，恢复后原请求重试得到一致最优链。
- `docker-compose.yml` 与 `Dockerfile` 通过 YAML/指令静态核对；Python 文件均通过
  编译/导入；全部模块在同版本依赖下实测。

### 待完成 / 已知限制

- **本沙箱没有 Docker 运行时**（无 `docker`/`podman`/`nerdctl` 二进制、无 daemon
  套接字、非 root 且无 sudo），因此 `docker compose up --build` 未在本机实际执行；
  镜像与编排已按标准方式编写、依赖版本与本机 venv 实测完全一致，请在有 Docker 的
  环境执行一次
  `docker compose up --build` 并依次运行
  `python3 scripts/selftest.py --base-url http://localhost:8080` 与
  `python3 test-work/fault-e2e/run_fault_e2e.py`（后者默认连本机 8011-8016 端口，
  可按需改用 `OPENSSL_BIN` 指向容器化服务做联调）做容器化验收。
- 服务定位为离线内网/运维工具，**未内置鉴权与 TLS 监听**；生产部署应由网关/
  反向代理或网络策略限制访问。
- 搜索设有 100,000 状态的安全阀，超出返回 `500 SEARCH_SPACE_TOO_LARGE`；
  12 候选与真实 PKI 的稀疏签发图下不会触发（自测最大枚举仅 65 个排列）。
- 内置 Swagger UI 资源取自 `swagger-ui-dist@5`（已随仓库 vendored，含许可证
  文件）；若有严格供应链要求，可替换为内部托管的同版本资源。
- 按约定未主动创建 git commit；全部改动位于工作区，可自行核对 `git status`
  与 `git diff`（新文件未跟踪）。
