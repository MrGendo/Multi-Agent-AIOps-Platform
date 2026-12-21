# Alertmanager 并发接入、持久调度与故障回放执行计划

> 按 Superpowers 的 `executing-plans` 逐项实施。获批后每完成一项立即更新复选框。

**目标**　同指纹告警并发到达时只调度一次，逐条保留投递计数，能通过回执、运行详情和指标核对处理结果。

**架构**　数据库事务内登记投递并创建或关联运行。受并发限制的后台消费者以状态和版本领取任务，流式汇总并原子提交结果。离线回放走实际 HTTP 路由和两种数据库。

**技术栈**　Python 3.11/3.12、FastAPI、SQLAlchemy 异步会话、SQLite、PostgreSQL、Alembic、Prometheus、pytest、HTTPX。

**规格**　[告警并发治理设计](../specs/2026-12-21-alert-storm-design.md)

## 全局约束

- 只改 Alertmanager 到 AIOps 的后台路径与必要的共享契约，保留现有返回字段、手工诊断并发行为和 SecOps 路由。
- 不增加运行时依赖，不在事务内等待外部工具，不记录新增原始工具输入输出，所有新增注释与文档使用中文。
- 临时库和合成事件验证。测试不读取用户的数据库地址、不连真实服务、不使用付费密钥。迁移仅在临时库执行。

## 重点审查

| 情况 | 验证位置 |
|---|---|
| 同一包和多个请求都带重复项，计数被覆盖 | 任务一的原子计数和回执一致性 |
| 相同前缀的不同指纹或窗口边界发生误合并 | 任务一的完整键与固定时钟测试 |
| 消费进程崩溃、任务竞争、过期结果回写 | 任务二的领取竞争和重启测试 |
| 先收到报告又报错，或无终止事件就断流 | 任务三的状态优先级测试 |
| 降级或落盘异常后出现重复消费、错误指标或敏感输出 | 任务二至四的故障注入和接口断言 |

## 任务一　原子登记与投递回执

涉及 `app/db/models.py`、`app/db/persistence.py`、新增 `app/db/dispatch.py`、`alembic/versions/0002_alert_dispatches.py`、`app/api/v1/webhook.py`、`tests/test_webhook_race.py`、`tests/test_webhook_persistence.py`。

- [x] 用 HTTPX ASGI 并发测试 `test_parallel_firing_claims_once`，断言 32 份投递、32 份同一运行的回执、1 个关联运行、0 条孤立记录。覆盖同包计数、不同长指纹、窗口为零、恰到边界和过期新会话。
- [x] 先运行 `python -m pytest tests/test_webhook_race.py -v`，确认现状无法满足并发和回执断言。
- [x] 定义 `RunStatus.QUEUED`、`AlertDispatch` 和索引，在新增迁移中实现可逆变更。验证临时空库、带旧记录的库在升级后仍可读，降回上一版不损伤原表。
- [x] 在 `app/db/dispatch.py` 实现 `admit_alert(*, fingerprint: str, meta: dict, query: str, count: int, window_sec: int) -> Admission`。返回决策、运行 ID 和会话 ID。复用数据库原生冲突更新，计数、查窗、建单或合并均在同一事务中。
- [x] 接入路由按输入序号返回决策。过渡阶段仅对新建的运行调用现有后台消费者并传递已建运行 ID，不再二次建单。验证初始化不可用时的降级、事务失败的 503 和非 firing 兼容性。运行 `python -m pytest tests/test_webhook*.py tests/test_persistence.py -v`。

## 任务二　并发领取与重启恢复

涉及 `app/db/dispatch.py`、新增 `app/services/alert_worker.py`、`app/main.py`、`app/api/v1/webhook.py`、`app/services/aiops_service.py`、新增 `tests/test_alert_worker.py` 和现有 Webhook 集成测试。

- [x] 编写 `test_two_workers_one_claim`、`test_restart_drains_queue`、`test_expired_run_rejects_late_finish` 和取消测试。使用事件同步和可控时钟，不靠长时间睡眠。先运行新测试确认缺少领取与恢复机制。
- [x] 实现 `claim_next() -> ClaimedRun | None` 与 `expire_stale() -> int`。条件更新校验状态、版本和调度来源，以领取时刻为超时起点，领取竞争失败者不得执行模型。回收未知结果后拒绝迟到写入。
- [x] 在 `app/services/alert_worker.py` 维护消费协程、唤醒、轮询与关闭，接入 FastAPI 生命周期。持久模式仅由领取者执行，尽力模式保留响应后执行。测试显式启动并回收后台消费，避免依赖 TestClient 的隐式等待。
- [x] 后台诊断等待共享额度，手工调用保持并发满时报错。覆盖领取后等待额度的情形，断言排队时间包含等待时间。运行 `python -m pytest tests/test_alert_worker.py tests/test_webhook*.py tests/test_sse_contract.py -v`，检查等待、取消、异常后额度归还。

## 任务三　运行结果、用量与可观测性

涉及 `app/services/alert_worker.py`、`app/api/v1/webhook.py`、`app/agents/remediation_planner.py`、`app/services/aiops_service.py`、`app/db/dispatch.py`、`app/api/v1/runs.py`、`app/core/metrics.py` 及对应测试。

- [x] 先回放双专家、一次工具、123 Token，分别以成功、待审批、报告后失败和截断结束。断言 `test_stream_outcome` 中状态、错误、专家、工具、统计快照和增量不重复累计，确认当前错误路径失败。
- [x] 实现流式摘要，兼容 `skill_selected` 和 `skills_selected`，单独识别 `progress/stats`。修复规划异常变成有效提案的问题。用 `finish_dispatch(claim: ClaimedRun, result: RunResult) -> bool` 一次提交终态、实际开始时间、专家列表与工具明细。待审批只存状态，不新增提案正文。
- [x] 让 `GET /api/v1/runs/{run_id}` 返回调度和用量摘要，旧记录仍可读。历史追加放在事务之后，核验异常时不会重跑。用合成敏感标记验证新增明细和指标不含参数与原文。
- [x] 接入活跃数、耗时、结果、Token、归并原因和降级指标，检查取消、失败以及存储异常前后的实际样本差值。运行 `python -m pytest tests/test_alert_worker.py tests/test_metrics.py tests/test_runs_api.py tests/test_e2e_hitl.py tests/test_webhook*.py -v`。

## 任务四　可复现实验与交付

涉及新增 `scripts/replay_alert_storm.py`、`tests/test_alert_replay.py`，修改 `.github/workflows/ci.yml`、`README.md`，更新本计划及 `docs/task-log/2026-12-21.md`。

- [x] 先编写回放输出契约测试，断言出现漏计、重复执行、孤立记录或状态偏差即返回非零。实现 `python scripts/replay_alert_storm.py --requests 32 --rounds 3`，默认临时 SQLite，专用临时 PostgreSQL 使用相同数据与断言。
- [x] 两库各实测三轮，并验证多指纹、失败、等待审批及重启。输出接入耗时分位数，区分提交时间与诊断耗时。CI 增加小规模回放和 PostgreSQL 路径，去掉过期的固定测试数。
- [x] 运行 `ruff check app/ tests/`、全量离线 pytest、Alembic 升降级、`python scripts/verify_semicon_probe.py`、`python scripts/perf_baseline.py check` 和 `git diff --check`。按实际结果填写 README 演示、运行手册和任务日志，校准修改行号，说明模拟自愈与未验证范围。
- [x] 核对源文件清单，检查无密钥或临时库入库，整理独立分支的审查材料。

## 独立审查回归

- [x] 复现同一时刻零窗口重复建单、提交中断误记成功、乱序写入时间倒退及长指纹查不到的问题。
- [x] 修复上述边界，重跑双库回放和完整测试，整理复审材料。

## 发布条件

按授权在独立分支提交，发起独立审查与 GitHub PR。仅当本地验证、审查和 PR 最新提交的全部必需检查通过才合并，复查主分支提交与 CI。
