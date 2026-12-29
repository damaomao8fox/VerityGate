# VerityGate 确定性场景草拟（首轮）

对当前不可变项目版本做本地、确定性场景预览。输入包括静态 ProjectProfile、已批准的需求与 API 目录，以及用户明确选择的可核验证据运行。预览不访问待测站点、不触发测试、不调用模型、不批准或修改需求。静态结构、OpenAPI 方法路径、未知响应和历史实测值均不是独立预期。

- **可存草稿**：具有该快照的已批准、结构化独立用例样例，且符合已受支持的动作和目标范围。
- **探索**：有可调查的功能或证据但无可用的独立断言。只能查看，不能从此转为已验收结论。
- **受阻**：需要明确的运行目标、合成参数、隔离授权、有效规则、故障注入能力等。不会把它当成功或失败。
- **已有草稿/用例或复测建议**：不复制等价场景；历史记录不能为本轮预期背书。

## 让一个已批准的独立规则产出具体草稿

在知识库的“独立预期”字段写入下面形状的普通 JSON 文本，而非代码块。需求原文仍填写独立规范、业务文档或人工已确认的验收口径，范围仍需明确。仅批准所需的合成样例，不能从页面、接口或模型输出抄取实测值当真值。人读的自然语言预期仍保留其原语义；程序不会从自然语言猜出数值或断言。

```json
{
  "schema": "veritygate.scenario-oracle/v1",
  "plans": [
    {
      "name": "数量校验",
      "steps": [
        {"action": "open"},
        {"action": "fill", "target": {"test_id": "quantity"}, "value_from": "quantity"},
        {"action": "click", "target": {"test_id": "calculate"}}
      ],
      "assertions": [
        {"kind": "text", "target": {"test_id": "quantity-result"}, "expected_from": "message"}
      ],
      "vectors": [
        {"name": "正常值", "category": "NORMAL", "inputs": {"quantity": "3"}, "expected": {"message": "已接受"}},
        {"name": "下界", "category": "BOUNDARY", "inputs": {"quantity": "1"}, "expected": {"message": "已接受"}},
        {"name": "空值", "category": "EMPTY_INVALID", "inputs": {"quantity": ""}, "expected": {"message": "请输入数量"}}
      ]
    }
  ]
}
```

模板只能在 `fill/select` 的 `value_from`、`open/api` 的 `path_from`、断言的 `expected_from` 绑定具体值（简短变量标识，不能计算、引用运行结果或执行源代码）。固定值亦可直接登记。断言的具体预期必须显式存在；不能借默认值补齐。每个向量必须提供且只提供所需输入和预期键。每个结构化规则最多三组模板，每组最多六个样例。不支持的结构或条件继续显示阻塞，而不是静默生成猜测用例。

如规则明确批准了一个整数闭区间，可用 `integer_range` 代替同一模板下的 `vectors`：`{"input":"quantity","min":1,"max":20,"accepted":{"message":"已接受"},"rejected":{"message":"数量超限"},"empty":{"message":"请输入数量"}}`。程序生成下界外、下界、区间内控制（存在时）、上界、上界外及可选空值；边界相等不会重复。接受和拒绝预期由批准规则分别给出，不从 DOM 的 `min/max` 标签、测试实际结果或模型回答中推断；此整数范围只绑定合成表单控件，不能拼接 URL。若给定其它必要参数，可在 `fixed_inputs` 明确固定合成值。

分类：`NORMAL` 正常流程、`BOUNDARY` 边界、`EMPTY_INVALID` 空值/异常输入、`FORM_VALIDATION` 表单校验、`REPEAT_SUBMISSION` 重复提交、`FAST_REQUEST_ORDER` 快速操作/请求完成顺序、`PERSISTENCE` 刷新后持久化、`STATE_SWITCH` 状态切换、`NETWORK_FAILURE` 网络异常、`API_CONSISTENCY` 页面/API 一致性、`REGRESSION` 回归。优先使用静态快照的隔离浏览器上下文；HTTP 步骤限定已登记服务中已批准目录的唯一具体 GET/HEAD 路径。服务实例还要求明确确认其隔离、已授权且仅包含合成数据。无具体参数、写入型接口、自动网络注入、登录凭据和未授权目标不会通过该生成入口执行。快速操作只能观察真实完成并断言事先批准的最终状态，不能宣称注入时序或由此证明因果。

## 接口
- `GET /api/v2/projects/{project_id}/revisions/{revision}/scenarios[?run_id=...]` 预览；
- `POST /api/v2/projects/{project_id}/revisions/{revision}/scenarios/drafts`，JSON `{"scenario_id":"scn_...","preview_digest":"...","run_id":null,"confirm_isolated_target":false}`。使用预览返回值，目标发生变化或已失效时重新预览；本动作只保存待审用例。
- 要执行，仍需通过原有用例审核，然后显式创建运行。HTTP 服务模式的生成用例每次 `POST /api/v2/runs` 均需 `confirm_scenario_isolated_target: true`。批准、排队和正式启动时重新核验固定规则、目标与接口目录。稀疏结果保留为未知；不能据场景数、历史 IDs 或 HTTP 2xx 汇报业务覆盖。固定快照的生成草稿不得被直接重绑到另一快照；可对新快照重新批准独立样例并生成，或使用既有人工回归流程。生成草稿原则或步进改变时，应修订批准的独立样例并重新生成；普通人工用例不变。
