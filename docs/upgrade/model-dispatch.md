# 模型调度、状态和工单

四种模式用途互不替代；没有自动回退到云端，也没有用模拟响应冒充模型：

| 模式 | 执行方与条件 |
| --- | --- |
| `OFFLINE` | 程序运行确定性验收，模型不可用不影响功能测试。证据不足时保守拒绝模型级归因和修改，不凭空补齐分析。 |
| `LOCAL_QWEN` | 现有已授权的回环 Ollama 千问，版本和提示不因调度改动切换。 |
| `CODEX_CLI` | 用户显式启用、批准预览和每次传输后，既有签入的 Codex CLI 执行单个 T1 到 T5 任务。 |
| `SOL_AGENT` | 项目授权、逐次同意并确认预览后，受信操作员领取工单，把已脱敏的三个字段交给获准 Agent，再提交完整结果。网页不创建或调度子智能体。 |

`GET /api/v2/models/status`（可选 `project_id`）从可信本机回环查看状态。它不启动 CLI、不调用网络或读取登录凭据，不回传环境密钥、可执行文件位置、任务正文或能力令牌。配置存在不等于在线；CLI 模型权限和模型服务连通性保持未验证。`OFFLINE` 的可用指确定性功能运行路径存在，不是当前浏览器环境已经验证。

状态显示排队、运行、领取和核验中数量、最早在途时长，以及已完成、受阻、取消、过期、缓存及调用尝试统计。统计范围是 v2 分析工单（不含 v1 模型分诊或功能运行）；时长均仅基于有测量值的记录。CLI/本地请求的已记录尝试不证明服务端实际调用数。Agent 工单的领取、提交、验证时长都不是推理时间；外部模型调用次数保持未知，在途过期仅做只读投影。

## 操作员故障路径

在已有启用配置的机器上，`python -m scripts.check_sol --status` 先用 `--help` 核对既有隔离参数能否被 CLI 解析，仅在参数获接受时询问现有登录状态。不发送项目数据，不进行模型推理，也不替用户登录。`python -m scripts.check_sol --all` 才明确执行五个固定合成任务的真实检查。未确定账号、模型权限或网络时不要把 `--status` 当作模型实测通过。此轮云端安装的 `codex-cli 0.172.0-alpha.2` 拒绝解析所需的 `--no-subagents`，该 CLI 在云端明确受阻。未移除隔离参数、未降级尝试、未检查该 CLI 登录，也未发出模型请求；与独立的 SOL Agent 工单不同。

受信操作员已领取工单但执行确实受阻时，可运行：

```bash
python -m scripts.agent_work_order decline --directory <既有私有工单目录> --reason-code WORKER_TIMEOUT
```

其他固定原因是 `WORKER_UNAVAILABLE`、`WORKER_PERMISSION_DENIED`、`WORKER_RESULT_UNAVAILABLE`。这一操作核验原项目和一次性租约、清除控制能力、保存终态 `blocked`，但不记作模型提交、执行证明或性能数据。不自动重试。原来的 `prepare`、`submit` 和 `cancel` 路径不变。不能将目录和私有控制文件交给工作 Agent。

云端 Linux 侧检查子进程超时、异常退出、取消、输出长度和输入隔离。Windows 上需要机器才能实测的凭据文件 ACL 和 CLI 执行权限仍按任务要求延期；不声称 Linux 结果验证了 Windows，也不调整浏览器或 CLI 沙箱来换取通过。

## 5011917 本轮增量：DispatchReceipt/v1 与同一回复恢复

新增只读 GET `/api/v2/models/receipts/{job_id}`，在各分析详情也返回 `dispatch_receipt` 摘要。已观察阶段逐条追加；历史旧任务缺失显示 null，不捏造。字段 `input_digest` 绑定已确认分析，`dispatch_digest` 绑定脱敏实际派发包（CLI 完整受限参数、prompt、schema；回环千问 Chat Completions 请求正文；Agent 三字段 wire）；`response_digest` 区分原 CLI UTF-8 结果、操作者预封存 canonical JSON、接收的 Agent canonical JSON 与本地适配器已解析输出。任何阶段均不存原始模型回复、CLI 日志、能力令牌或账号资料。响应通过结构、来源、版本、证据、精确替换校验不等于诊断正确，也不是隔离复测或外部身份保证；平台不独立确认外部提供方。

`models/status` 新增任务总数、既有/未采集凭据数量、记录的进程启动/退出、接收、核验、缓存、恢复重放、操作员交接/声明计数。原平台尝试数字追溯保留，不能当作提供方执行次数。实际外部模型次数未知即 null；进程运行、队列、交接、验证/总墙钟分开；CLI 旧版被标作 inference_ms 的墙钟新记录不再填入该字段。本地适配器遗留观测值保留兼容；新凭据明确写 provider_roundtrip_ms 和真实独立 inference_ms=null。独立副本复测由 QA 另外完成、不能在凭据中假造。

### 预封存恢复（不会调用模型）

1. 获准可信操作员正常领取工单。控制文件持有原租约及独立的一次性恢复能力；外部 worker 须只收到原三字段。
2. 已获得完整 JSON 后，在原租约仍有效时显式封存回复 SHA256（UTF-8 canonical JSON，排序键、无空白、禁 NaN）。例如 `python -m scripts.agent_work_order seal --directory <私有目录> --output <原回复.json>`。可选 `--observed-worker` 仅声明操作者亲自观察了外部执行，不是身份核验；没有独立见证不得填写。
3. 若服务中断，原任务保留 BLOCKED。仅同一授权时间戳、派发与输入摘要及预封存、原期限、未消费能力匹配，才有机会恢复。未封存或正常离开/取消/撤权/过期的任务不自动重试。恢复原始 JSON：
   `python -m scripts.agent_work_order recover --directory <私有目录> --output <原回复.json> --worker-model gpt-6.2-sol`。
4. 恢复消费与新记录创建同一事务；严格复验原证据及源码、版本、引用、内容，并再次核验最终授权。失败也消费已匹配的回复，不再尝试。原记录不改为成功。凭据关联原 attempt_id，并标记 replay；外部调用计数仍未知，不新增推理。封存后的原正常 submit 也必须匹配摘要，旧版无需预封存的正常提交入口兼容。
5. 用户取消原受阻票据时仅删除恢复资格、追加事件，原 BLOCKED 记录不变。

Windows 私有目录与控制文件使用系统当前用户 SID 和 SYSTEM 的显式受保护 DACL，独占创建、完成 ACL 核验后才写能力。拒绝不明、非本地、重解析项、缺失/null DACL、继承权限、其他主体或无法核验的描述符，不以 chmod 位替代 ACL；POSIX 原 owner-only 检查保留。Linux 可验证描述符正反例，不等同验证 Windows API 或另一用户账户的访问。真实 Windows ACL 和 CLI/进程树须由独立 Windows QA 核验；无实测仍为 BLOCKED/未签收。

回退：先停止新任务、禁用工单和 CLI，撤销原项目授权（会使未消费恢复能力失效），保存追加记录和业务库，停止写入后切回 5011917。新表 `v2_dispatch_receipts` 与临时 `v2_agent_recovery` 为增量附表，不迁移旧结论；历史版本不读取新增字段，不删除已有审计。未实测平台保持未签收。

## V4：T4 精确引用契约与分开计数

V3 实际 T4 工单 0/1 已终止，旧回复仍严格拒绝，未修补、重试或执行。V4 给 T4 单独绑定 `V4-REF-SCOPE-1` 输入契约；旧缓存/旧派发不能自动当作新契约的响应。T1/T2/T3/T5 的契约不改变。按实际保留的 `source_refs`、`evidence`、`related_cases` 同时确定生成 schema 与严格校验允许的标识集合；主失败用例拥有短别名不代表是合法复测项。预算裁剪后的集合为空时不得生成复测 ID，缺候选/证据时禁止相应建议。别名反向字典顺序不改变由实际保留行决定的枚举；无效、重复或缺失映射拒绝。T4 仅允许一项建议及三项限制说明，与已有生成语法的数量上限对齐。继续严格校验重复引用、双 null 或唯一原文片段、真实源码绑定、候选与失败证据关系；这些语义检查不能仅依赖 JSON schema。

`t4_disposition` 只显示已校验的建议数、before/after 非 null 对数及 `PATCH_PROPOSED` / `NO_EXECUTABLE_PATCH` / `RESPONSE_REJECTED` / `NO_VALIDATED_RESULT` 分类；任何分类都不等于语义正确。独立 QA 另行保存实际 worker 原始输出及对应 SHA、实际执行见证、原始提议数、接受数、隔离复测数与有效数。由可信操作者逐一核对 canonical 三字段派发摘要；无可验证调用保持 HOLD，不从回填、预览、缓存、领取、结构校验或操作者声明倒推出实际模型调用/模型身份/推理时间。未经授权不得将真实项目或证据发送至外界。Windows 真实跨账号 ACL 验收仍独列 HOLD，Linux 描述符负控与 Windows 当前账户自测均不能替代跨账号验证。
