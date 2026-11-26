# 交付说明：RPKI Cut-over Guard

日期：2026-11-26　形态：FastAPI 单实例服务 + Docker Compose 交付
本次迭代：通告/试算/启用重核统一改为**按前缀的覆盖索引查法**（不扫无关记录），
覆盖明细保留实际用表的原始顺序与重复项，并保证候选建索引期间通告不被阻塞。

---

## 一、实现内容

### 1. 需求对照（本次迭代新增/变更项以 ★ 标出）

| 需求 | 实现 |
| --- | --- |
| FastAPI 单实例 | `app/main.py`；Dockerfile/Compose 固定 `uvicorn --workers 1`，状态为进程内单例 |
| 接收 IPv4 BGP 通告/撤回 | `POST /api/bgp/announcements`、`POST /api/bgp/withdrawals`；严格校验 IPv4 规范前缀，拒绝 IPv6/主机位 |
| 以前缀 + 起源 ASN 区分路由 | 路由表键为 `(prefix, origin_asn)`；同前缀不同 ASN 视为不同路由，可分别撤回 |
| 预置生效表 | `data/active_table.json`（3 条种子 ROA，RFC5737 网段），启动时加载；`RPKI_SEED_PATH` 可换挂载文件 |
| 授权记录含前缀/最大长度/ASN | `RoaRecordIn`：`prefix`、`max_length`（校验 `前缀长 ≤ max_length ≤ 32`）、`origin_asn`（兼容 `"AS65001"`，含 AS0） |
| ★ 通告回执按前缀找齐覆盖授权，不扫无关记录 | 新增 `PrefixIndex`：记录按 `(前缀长度, 网络号)` 分桶；查一条路由只探测 `0..route_length` 共至多 33 个长度桶并按截断网络号定位，无关长度/网络桶从不访问 |
| ★ 候选试算与启用重核共用同一套查法 | `diff_new_invalid` / `count_states` 全部改走 `AuthorizationTable.index.covering_records()`，与通告回执同一代码路径 |
| ★ 状态与原因码照旧 | 三态 `valid/invalid/not_found` 与三原因码 `origin_as_unauthorized` / `max_length_exceeded` / `origin_as_or_max_length_mismatch` 的判定逻辑未改，仅数据来源由全表扫描换成索引；原有 18 个测试零改动通过 |
| 覆盖 + ASN + 最大长度判 Valid | `evaluate_network`：任一覆盖项 `asn_match && length_ok` 即 Valid |
| 有覆盖无符合项判 Invalid | 返回细分原因码，并附每条覆盖记录的 `asn_match/length_ok` |
| 无覆盖单列 | `not_found` 独立状态；`GET /api/routes?state=not_found` 可单筛 |
| ★ 覆盖明细保留所用表原始顺序与重复项 | 索引保存每条记录在表中的位置（`enumerate`），命中项按位置归并；重复 ROA 不去重、顺序不重排 |
| ★ 两份表指纹相同也各按实际用表返回 | 指纹是排序去重后的哈希，仅用于内容身份/新鲜度；`AuthorizationTable` 各自持有独立索引与记录序列，同指纹异序/带重复的两张表返回不同覆盖明细（测试 `test_same_fingerprint_tables_each_return_their_own_covering_detail`） |
| ★ 候选建索引期间通告仍按当时生效表给回执 | 候选 `AuthorizationTable`（含索引）在 `Store` 的 `RLock` **之外**构建，锁内只做引用登记；通告走生效表已建好的索引，无需等待（测试含锁持有断言与并发通告，且做过锁内构建的反向验证） |
| 提交候选整表试算 | `POST /api/candidates`、`PUT /api/candidates/{id}`，整表替换并立即试算 |
| 返回所用授权版号 | trial 返回候选 `authorization_version` + `authorization_fingerprint`，以及试算基准 `active_version_at_trial/fingerprint` |
| 返回将新增的无效路由 | trial 的 `new_invalid[]`（含前缀、ASN、旧/新状态、原因、**按候选表实际顺序的覆盖项**、首次/最近出现时间、采集器）与 `new_invalid_count` |
| “新增”口径 | 现表为 `valid` 或 `not_found`（原本放行）而候选为 `invalid`；两表下都已 invalid 的不算新增 |
| 授权版已变须重做试算 | trial 令牌启用时比对候选当前 version+指纹，不一致 → `409 RETRIAL_REQUIRED / candidate_authorization_changed`；基准生效表被别的切换改变 → `reason=active_table_changed`（规则原样保留） |
| 未变也按启用时仍在播路由重核 | `enable_candidate` 始终用当前 `routes` 经索引重算差分；试算后的新通告会阻断，阻断项撤回后同一令牌可放行 |
| ★ 重核通过才整体换索引+版号+指纹；拒绝则继续用原表 | 切表是锁内单次引用替换 `self.active = candidate.table`（表对象自带索引、版号、指纹）；`ENABLE_BLOCKED` 在替换前抛出，原 `AuthorizationTable` 及其索引继续服务 |
| 有新增无效拒绝启用、保留原表、列阻断项 | `409 ENABLE_BLOCKED`，body 含 `blockers[]` 与 `recheck` |
| 否则切候选表 | 原子替换活动表对象，返回 `200` 与 `previous_active_version → active_version` |
| 核对期间照常收通告/撤回 | 所有状态变迁取同一把 `RLock`；通告在锁内按当时活动表判定，回执带 `active_version/fingerprint` |
| Docker Compose 可启动 | `Dockerfile` + `docker-compose.yml`（端口 8000、只读挂载 `./data`、healthcheck、单 worker），本次未改配置，仅复核 |
| 附 API 演示换表前后回执 | `scripts/demo_requests.sh` 新增第 13 节：同指纹异序/带重复候选的试算、启用与切表后回执对比；完整输出在 `demo/demo_run.log` |
| 交付前核对改动并自测 | 25 个测试全绿、`compileall` 通过、`git diff --check` 干净、反向验证并发测试有效性（见第二节） |

### 2. 关键设计：`PrefixIndex`

- 桶结构：`_buckets[prefix_len][network_addr_int] = [(position, RoaRecord), ...]`，
  建表一次，之后所有查询复用。
- 查覆盖：路由长度为 `L` 时只遍历长度 `0..L` 的桶（最多 33 次，与表内记录数
  无关），把路由地址按各长度掩码截断后取网络桶；命中的 `(position, roa)`
  按 `position` 排序，得到与表内顺序一致、含重复项的覆盖记录列表。
- 正确性等价性：`test_index_lookup_equivalent_to_full_scan_on_mixed_table`
  对 6 条多长度/多网络记录与 6 条路由，逐条比对索引结果与朴素 `subnet_of`
  全表扫描结果，完全一致。
- “不扫无关记录”的可证伪测试：`test_index_only_probes_covering_prefix_lengths`
  用计数 dict 替换内部桶，断言每次查询的探测总数 `≤ L+1`、更长前缀桶探测
  次数为 0、探测键恒为截断后的网络号。

### 3. 文件清单

```
app/__init__.py
app/main.py            # 10 个 OpenAPI 路径 + 全局 StoreConflict→409（本迭代未改）
app/models.py          # Pydantic 校验模型（本迭代未改）
app/rpki.py            # 新增 PrefixIndex/AuthorizationTable；判定/指纹/差分改走索引
app/store.py           # 表对象化；候选索引锁外构建；启用整体换表对象
data/active_table.json # 预置生效表 2026-11-26-active-1（未改）
tests/test_service.py  # 25 个测试（原 18 + 新增 7）
scripts/demo_requests.sh
demo/demo_run.log      # 真实 HTTP 演示完整输出（含新增第 13 节）
demo/pytest_run.log    # 25 passed 的详细日志
Dockerfile / docker-compose.yml / .dockerignore   # 未改，已复核可启动形态
requirements.txt / requirements-dev.txt           # 未改
README.md / DELIVERY.md
```

---

## 二、实测结果（2026-11-26，本工作区真实执行）

### 实测环境

- Linux 容器，用户 `node`（无 root、无 sudo）
- 系统 Python 3.11.2；系统无 pip/ensurepip，用 `get-pip.py` 在
  `/workspace/.venv` 建独立虚拟环境并安装锁定版本：
  fastapi 0.165.0、uvicorn 0.54.0、pydantic 2.14.4、httpx 0.29.0、pytest 9.2.0
- **本环境没有 docker / dockerd / docker compose 插件，也无法提权**，
  `docker compose up --build` 仍未能在本机实跑（见“未完成事项”第 1 条）；
  服务用同一套 `requirements.txt` 依赖以 uvicorn 实跑验证。

### 1. 自动化测试

命令：`.venv/bin/python -m pytest -v`（完整输出见 `demo/pytest_run.log`）

结果：**25 passed**。原有 18 个测试在索引实现下**零修改全部通过**，证明状态与
原因码口径未变。新增 7 个测试：

1. `test_index_only_probes_covering_prefix_lengths`：计数桶证明只探测覆盖长度，
   探测总数 ≤ 路由前缀长 + 1，无关长度桶零探测。
2. `test_index_lookup_equivalent_to_full_scan_on_mixed_table`：索引查法与
   `subnet_of` 全表扫描在 6 路由 × 6 ROA 上结果逐条一致（含 `/0` 覆盖与
   NotFound）。
3. `test_mixed_mismatch_reason_code_via_index`：第三种原因码
   `origin_as_or_max_length_mismatch`（覆盖集合中同时存在 ASN 不匹配与
   maxLength 超限）。
4. `test_announcement_covering_detail_preserves_active_table_order_and_dupes`：
   通告回执覆盖明细按生效表实际顺序、重复 ROA 保留两条。
5. `test_same_fingerprint_tables_each_return_their_own_covering_detail`：
   同指纹两表（异序 + 重复项）各自返回不同覆盖明细；version 不同仍发生真实
   切表；启用规则照旧（基准表变更先 409 `active_table_changed`，重做试算后 200）。
6. `test_trial_blocker_covering_detail_comes_from_candidate_table_order`：
   试算阻断项的覆盖明细取自**候选表**并按其顺序/重复项返回。
7. `test_candidate_index_build_does_not_block_announcements`：并发测试——候选
   建索引期间通告在 2 秒内拿到按当时生效表的回执；并断言建索引时
   `store.lock` 未被持有。

**反向验证（证明并发测试有效）**：临时把 `replace_candidate` 的索引构建移回
锁内，该测试立即 FAIL（通告超时且锁持有断言失效）；恢复锁外构建后恢复 PASS。
验证用的临时代码已还原，工作区保留的是锁外构建版本。

### 2. 真实 HTTP 演示（含同指纹异序/重复表换表）

启动：`.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000`
剧本：`bash scripts/demo_requests.sh`（完整输出见 `demo/demo_run.log`）

HTTP 状态统计：**23 个 200 + 2 个预期 409**，无 5xx；uvicorn 服务端日志
grep `error/traceback/exception` 无命中。

主线（1–12 节）与上一版行为一致：基线通告按 `active-1` 判定 → rc1/rc2 换表
试算 → 旧令牌 409 `RETRIAL_REQUIRED` → 试算后新通告旧表下放行 → 启用 409
`ENABLE_BLOCKED`（两条阻断、原表保留）→ 撤回后同令牌 200 切到 `v2` → 再通告
按 `v2` 判 invalid。

新增第 13 节实测要点（摘自日志）：

1. 候选 `reordered` 的 5 条记录含 1 条重复 ROA、顺序与 `v2` 不同；
   实测 `fingerprint = sha256:7c766f8898d09791`，与当时生效表 `v2`
   **指纹完全相同**；试算 `new_invalid_count = 0`，两表状态汇总均为
   `valid=5, invalid=1, not_found=0`。
2. version 标签不同（`2026-11-26-v2` → `2026-11-26-v2-reordered`），
   启用返回 200 且 `already_active=false`：同指纹异序表仍是一次真实切表，
   索引随表对象整体换上。
3. 切表后通告 `192.0.2.128/25, AS65099`，回执 `active_version` 为
   `2026-11-26-v2-reordered`，状态 `invalid` / 原因 `origin_as_unauthorized`
   （判定口径不变）；`covering` 按 reordered 表实际用表返回两条完全相同的
   `192.0.2.0/24 max_length=25 asn=65001`（重复项保留，未去重）。

### 3. 其他核对

- `docker-compose.yml` 已用 PyYAML 解析校验：服务名、端口 `8000:8000`、
  只读挂载 `./data:/app/data:ro`、healthcheck 字段正确；Dockerfile 仍为
  `--workers 1`。
- `/openapi.json` 可匿名获取，OpenAPI 3.1，10 个路径，`/docs` Swagger 可用。
- `.venv` 在 `.gitignore` 与 `.dockerignore` 中被排除，不污染交付/构建上下文。
- `python -m compileall app tests` 通过；`git diff --check` 无空白问题。
- 未执行 git commit（未要求提交）。

### 4. 复核实验方式

```bash
# 自动化
.venv/bin/python -m pytest -q

# 起服务 + 完整剧本（全新实例）
.venv/bin/uvicorn app.main:app --port 8000 &
bash scripts/demo_requests.sh
# 或 docker compose up --build 后执行同一脚本
```

---

## 三、未完成事项 / 已知限制

1. **Docker Compose 未在本机构建实跑**：执行环境没有 docker daemon 且无
   root，无法验证 `docker compose up --build` 的镜像构建与健康检查；本次只
   做了 Compose YAML 解析校验，并用等价 Python 3.11 + 锁定版本依赖在 uvicorn
   上完整实测。Dockerfile 仅用标准 `python:3.11-slim` +
   `pip install -r requirements.txt`，配置本迭代未改动，主要风险点是网络拉取
   基础镜像/PyPI。
2. **内存单例、无持久化**：BGP 在播路由、候选与 trial 令牌在进程重启后丢失，
   授权表回到种子表；各表的前缀索引也是内存态，随表重建。
3. **严格单实例**：状态在进程内，不能多 worker/多副本水平扩展；文档、Compose、
   Dockerfile 三处明确 `--workers 1`。
4. **无鉴权 / TLS / 审计落盘**：API 可直接改表，CORS 放开为 `*`，仅适合内网
   或演示。
5. **仅 IPv4**：索引的分桶与掩码按 32 位设计；IPv6 前缀仍在入参层返回 422。
   扩展 IPv6 需把地址/掩码泛化到 128 位（逻辑可平移，本次明确不做）。
6. **撤回语义**：`/api/bgp/withdrawals` 的 `origin_asn` 可选，省略时撤回该
   前缀下所有起源；建议采集器尽量带 ASN 精确撤回。
7. **无 RTR/VRP 增量同步**：授权更新靠“提交候选整表 → 试算 → 启用”，或替换
   挂载种子后重启；候选表每次提交全量重建索引（无增量索引）。
8. **可观测性较轻**：只有 `/healthz` 与 uvicorn 结构化日志，未接
   Prometheus/OpenTelemetry；索引命中率/桶规模等指标未暴露。
9. **演示地址为文档网段**：种子与剧本使用 RFC5737/RFC2544 保留网段与
   AS650xx 示例 ASN；接生产前需把 `data/active_table.json` 换成验证器实际导出。
