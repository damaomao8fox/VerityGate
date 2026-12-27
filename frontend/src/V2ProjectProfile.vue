<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue'
import { api } from './api'
import { errorText, query, read, short, v2, v2Revision } from './v2Api'
import type { ProjectRevision, CaseVersion } from './v2Api'

interface SourceRef {source_path:string;line:number;source_sha256:string}
interface Field {name:string|null;kind:string;type?:string|null;required:boolean|null;test_id?:string|null;trigger_kind?:string;implicit_enter_candidate?:boolean|null;form_association?:string;custom_handler_declared?:boolean;action_override?:boolean;target_nonself?:boolean|null}
interface Endpoint extends SourceRef {
  method:string;path:string;path_complete:boolean;framework:string;handler:string|null
  request_fields:Field[];response_fields:Field[];response_shape:string
}
interface Profile {
  schema_version:number;project_id:string;revision:string;content_digest:string;status:string;stacks:string[];layers:string[]
  structure:{layout:string;wrapper:string|null;directories:{path:string;files:number}[]}
  pages:(SourceRef & {kind:string;path:string|null;framework:string})[]
  forms:(SourceRef & {path:string|null;method:string;test_id:string|null;fields:Field[]})[]
  controls:(SourceRef & Field)[]
  api_endpoints:Endpoint[]
  http_calls:(SourceRef & {path:string;method:string;framework:string})[]
  data_models:(SourceRef & {name:string;fields:Field[];framework:string})[]
  components:(SourceRef & {name:string;framework:string})[]
  dependencies:(SourceRef & {name:string;ecosystem:string;scope:string})[]
  features:(SourceRef & {id:string;kind:string;title:string})[]
  limitations:{code:string;detail:string;source_path?:string}[]
  setup:{readiness:string;missing:string[];next_steps:string[];selected_entry:string|null;
    entry_candidates:(SourceRef & {kind:string;path?:string;symbol?:string;script?:string;candidate_command?:string;module_candidate?:string;requires_script_review?:boolean})[];
    port_candidates:(SourceRef & {port:number;framework:string})[]}
  scan:{candidate_files:number;scanned_files:number;snapshot_files:number;skipped_files:number;budget_exhausted:boolean}
  execution_capabilities?: {strict_lane:string;native_forms:string;credential_sessions:string;owner_lane:string;owner_lane_status:string;trigger_hints_only:boolean}
}
const props=defineProps<{project:ProjectRevision}>()
const emit=defineEmits<{configure:[];cases:[]}>()
const profile=ref<Profile>(), loading=ref(false), problem=ref('')
let controller:AbortController|undefined, token=0
interface Plan {schema:string;project_id:string;revision:string;case_id:string;case_version:number;rule_digest:string;
 target_digest:string;policy_digest:string;plan_digest:string;lane:string;trigger_kind:string;state_scope:string;
 expires_at:string;block_reason:string|null;readiness:string;trigger_observed:boolean;owner_executor_verified:boolean;
 authorization_granted:boolean;steps:{step_id:string;trigger_kind:string;reason_code:string|null;actual_trigger_verified:boolean}[]}
const caseRows=ref<CaseVersion[]>([]), selectedCase=ref(''), selectedLane=ref(''), plan=ref<Plan>(),
 planBusy=ref(false), planProblem=ref(''), casesLoaded=ref(false)
let planToken=0
const triggers:Record<string,string>={
 NATIVE_SUBMIT:'原生提交候选（严格沙箱受限）',JS_CONTROL:'非原生按钮候选（未证明 JS 行为）',
 API_REPLAY:'已批准接口重放候选',UNKNOWN:'未知 / 需检查真实控件',NON_TRIGGER:'非提交动作',MIXED:'多种触发方式',
}
const lanes:Record<string,string>={STRICT_SANDBOX:'原严格沙箱',APPROVED_API_REPLAY:'已批准接口独立执行',OWNER_TARGET:'自有应用独立目标（未签收）'}
const blockers:Record<string,string>={
 OWNER_ISOLATION_AND_INDEPENDENT_EXECUTOR_UNVERIFIED:'独立目标隔离、执行器与证据尚未核验，禁用此通道。',
 ROLE_SESSION_NOT_SUPPORTED_IN_STRICT_LANE:'原严格通道不能建立获准角色会话。',
 ORIGINAL_TRIGGER_SUBSTITUTION_FORBIDDEN:'界面原触发不可用接口替代计分。请改为另行批准的接口用例。',
 EXPLICIT_API_CASE_USE_API_REPLAY_LANE:'该用例为独立接口执行，不是浏览器界面验收。',
 TARGET_MISSING_OR_UNAUTHORIZED:'缺少固定且授权的可执行目标。',CASE_NOT_APPROVED:'用例尚未批准。',
 API_OUTSIDE_REGISTERED_SCOPE:'接口路径或方法不在已有授权范围。',
 STATIC_NATIVE_CANDIDATE_RUNTIME_GUARD_REQUIRED:'静态线索可能涉及原生提交，必须在真实控件操作前确认；严禁放宽沙箱。',
 DYNAMIC_TRIGGER_RUNTIME_GUARD_REQUIRED:'触发方式无法从源码唯一确认，执行时需重新核对。',
}
const caseKey=(row:CaseVersion)=>row.case_id+'@'+row.case_version
function clearPlan(){
 ++planToken;plan.value=undefined;planBusy.value=false;planProblem.value=''
}
async function loadPlanCases(){
 if(planBusy.value)return
 const mine=++planToken,id=props.project.project_id
 planBusy.value=true;planProblem.value='';plan.value=undefined
 try {
  const rows=await read<CaseVersion[]>(v2+'/cases'+query({project_id:id}))
  if(mine!==planToken)return
  caseRows.value=rows.filter(c=>c.project_id===id&&c.review_state==='approved')
  casesLoaded.value=true
  if(!caseRows.value.some(c=>caseKey(c)===selectedCase.value))selectedCase.value=caseRows.value[0]?caseKey(caseRows.value[0]):''
 }catch(e){if(mine===planToken)planProblem.value=errorText(e)}
 finally{if(mine===planToken)planBusy.value=false}
}
async function previewPlan(){
 const chosen=caseRows.value.find(c=>caseKey(c)===selectedCase.value)
 if(!chosen||planBusy.value)return
 const mine=++planToken,id=props.project.project_id,rev=props.project.revision
 const values={case_id:chosen.case_id,case_version:String(chosen.case_version),...(selectedLane.value?{lane:selectedLane.value}:{})}
 planBusy.value=true;planProblem.value='';plan.value=undefined
 try{
  const got=await api<Plan>(v2Revision(id,rev)+'/execution-plan'+query(values),{signal:AbortSignal.timeout(24000)})
  if(mine!==planToken)return
  if(got.schema!=='shipready.execution-plan/v1'||got.project_id!==id||got.revision!==rev||
     got.case_id!==chosen.case_id||got.case_version!==chosen.case_version||got.rule_digest!==chosen.rule_digest||
     got.trigger_observed!==false||got.authorization_granted!==false||got.owner_executor_verified!==false)throw new Error('计划未绑定到当前版本或不是只读预览。')
  plan.value=got
 }catch(e){if(mine===planToken)planProblem.value=errorText(e)}
 finally{if(mine===planToken)planBusy.value=false}
}
watch([selectedCase,selectedLane],clearPlan)

const status:Record<string,string>={IDENTIFIED:'已提取静态候选',PARTIAL:'仅部分识别',UNKNOWN:'无法识别'}
const readiness:Record<string,string>={STATIC_READY:'快照可作为离线测试目标',SERVICE_REGISTERED:'已登记回环服务，未访问验证',BLOCKED:'当前快照没有可执行目标'}
const layers:Record<string,string>={frontend_backend:'前后端工程',frontend:'前端工程',backend:'后端工程',unknown:'未识别工程结构'}
const next:Record<string,string>={
 VERIFY_ISOLATED_SERVICE_RUNNING:'确认授权的隔离服务已启动，并核对地址、路径和允许的方法。',
 PROVIDE_PREBUILT_OUTPUT_OR_REGISTER_AUTHORIZED_SERVICE:'先提供离线构建产物，或登记你已启动并授权验收的回环服务。',
 APPROVE_INDEPENDENT_TEST_CASES:'补充独立需求和预期，审核用例后再执行。',
}
const entries:Record<string,string>={html_entry:'HTML 入口',package_script:'包脚本声明',package_entry_candidate:'包入口候选',python_script:'Python 脚本声明',fastapi_app_candidate:'FastAPI 应用候选',express_app_candidate:'Express 应用候选'}
const missingLabels:Record<string,string>={
 'Source-only revision has no authorized execution target':'仅有源码快照，尚未登记可执行目标。',
 'No HTML entry was found; source is available for indexing':'没有发现可用 HTML 入口，只能分析源码。',
 'Vite framework source needs its built output or an authorized running service':'Vite 源码模板需要现成构建产物或已授权的运行服务。',
 'Entry needs a prebuilt JavaScript artifact':'HTML 入口引用尚未构建的前端源码。',
}
const noticeLabels:Record<string,string>={
 STATIC_ANALYSIS_ONLY:'这里只根据静态源码提取候选，不能证明实际路由、调用或业务行为。',
 NO_INDEPENDENT_ORACLE:'候选清单不是预期结果，必须引用独立需求并审核用例。',
 SERVICE_NOT_PROBED:'没有访问或启动已登记服务；源码与运行服务的对应关系未因此获得验证。',
 NO_SNAPSHOT_SOURCE:'当前为纯服务登记，不含可供分析的源码快照。',
 NON_APP_SOURCE_OMITTED:'示例、测试、文档、样例夹不用于推断正式应用。',
 SCAN_LIMIT:'部分源码超过读取预算；没有出现在清单中的能力仍未知。',
 JS_PARSER_UNAVAILABLE:'JS/TS 静态解析器不可用或达到预算；依赖声明和 HTML 字面量仍可识别。',
}
const anchor=(s:SourceRef)=>s.source_path+':'+s.line+' · '+short(s.source_sha256)
const humanField=(f:Field)=>[f.name||f.test_id||'未命名',f.kind,f.type,f.required===true?'声明必填':null].filter(Boolean).join(' · ')
async function load(){
 controller?.abort()
 const own=new AbortController(), mine=++token
 controller=own
 const {project_id,revision,content_digest}=props.project
 loading.value=true;problem.value='';profile.value=undefined
 const timeout=window.setTimeout(()=>own.abort(),24000)
 try{
  const response=await api<Profile>(v2Revision(project_id,revision)+'/profile',{
   signal:own.signal,
  })
  if(mine!==token)return
  if(response.schema_version!==1||response.project_id!==project_id||response.revision!==revision||
     (content_digest&&response.content_digest!==content_digest))throw new Error('画像未绑定到当前选中的快照。')
  profile.value=response
 }catch(e){if(mine===token)problem.value=own.signal.aborted?'读取项目画像超时。':errorText(e)}
 finally{window.clearTimeout(timeout);if(mine===token)loading.value=false}
}
watch(()=>[props.project.project_id,props.project.revision],()=>{clearPlan();caseRows.value=[];casesLoaded.value=false;selectedCase.value='';selectedLane.value='';void load()},{immediate:true})
onUnmounted(()=>{++token;++planToken;controller?.abort()})
</script>

<template>
 <section class="v2-panel profile-panel" aria-label="项目画像与接入指引" data-testid="v2-project-profile">
  <div class="v2-row v2-between">
   <div><p class="eyebrow">PROJECT PROFILE / STATIC</p><h2>项目画像与接入指引</h2></div>
   <span v-if="profile" class="badge" :data-tone="profile.status==='IDENTIFIED'?'':'warn'">{{status[profile.status]||profile.status}}</span>
  </div>
  <p class="v2-muted">基于固定快照的静态线索，不安装依赖、不执行导入源码、不探测服务，也不把候选当成独立验收依据。</p>
  <p v-if="loading" class="v2-muted" role="status">正在读取并校验快照中的候选源码…</p>
  <div v-if="problem" class="v2-subpanel"><p class="v2-error" role="alert">{{problem}}</p><button type="button" class="button button-quiet" @click="load">重新读取画像</button></div>
  <template v-if="profile">
   <dl class="v2-definition">
    <dt>测试准备</dt><dd>{{readiness[profile.setup.readiness]||profile.setup.readiness}}</dd>
    <dt>工程结构</dt><dd>{{layers[profile.structure.layout]||profile.structure.layout}}<template v-if="profile.structure.wrapper"> · 目录 {{profile.structure.wrapper}}</template></dd>
    <dt>已识别技术栈</dt><dd>{{profile.stacks.join('、')||'未知'}}</dd>
    <dt>核验的候选源码</dt><dd>{{profile.scan.scanned_files}} / {{profile.scan.candidate_files}} 个候选，快照共 {{profile.scan.snapshot_files}} 个文件<template v-if="profile.scan.skipped_files">；{{profile.scan.skipped_files}} 个候选略过</template></dd>
   </dl>
   <div class="profile-metrics" aria-label="项目候选清单摘要">
    <div v-for="item in [{label:'页面',n:profile.pages.length},{label:'后端接口',n:profile.api_endpoints.length},{label:'请求调用',n:profile.http_calls.length},{label:'表单',n:profile.forms.length}]" :key="item.label">
     <strong>{{item.n}}</strong><span>{{item.label}}候选</span>
    </div>
   </div>
   <section class="v2-subpanel" aria-label="下一步配置">
    <h3>下一步怎么测</h3>
    <ul class="profile-list"><li v-for="step in profile.setup.next_steps" :key="step">{{next[step]||step}}</li></ul>
    <ul v-if="profile.setup.missing.length" class="profile-list v2-muted"><li v-for="item in profile.setup.missing" :key="item">{{missingLabels[item]||item}}</li></ul>
    <div class="v2-row v2-actions">
     <button v-if="profile.setup.readiness==='BLOCKED'" type="button" class="button button-quiet" @click="emit('configure')">导入产物或登记服务</button>
     <button type="button" class="button button-quiet" @click="emit('cases')">进入用例与审核</button>
    </div>
   </section>
   <section class="v2-subpanel" aria-label="执行通道与触发预览" data-testid="v2-execution-plan">
    <h3>执行通道与触发预览</h3>
    <p class="v2-notice">严格沙箱继续阻断原生表单提交和新窗口、拒绝凭据透传。接口独立执行不是原界面触发的通过。自有应用通道因执行器与独立隔离尚未核验而禁用。</p>
    <p class="v2-muted">静态识别 {{profile.controls.filter(c=>c.trigger_kind==='NATIVE_SUBMIT').length}} 个原生触发候选，{{profile.controls.filter(c=>c.implicit_enter_candidate).length}} 个可能回车隐式提交控件。最终以真实操作前核对为准。</p>
    <button class="button button-quiet" type="button" :disabled="planBusy" @click="loadPlanCases">{{casesLoaded?'刷新已批准用例':'选择已批准用例预览'}}</button>
    <p v-if="casesLoaded&&!caseRows.length" class="v2-muted">当前无已批准的固定用例版本。</p>
    <template v-if="caseRows.length">
     <label>固定用例版本<select v-model="selectedCase"><option v-for="c in caseRows" :key="caseKey(c)" :value="caseKey(c)">{{c.title}} · v{{c.case_version}}</option></select></label>
     <label>只读预览通道<select v-model="selectedLane"><option value="">按用例动作自动选择</option><option v-for="(label,key) in lanes" :key="key" :value="key">{{label}}</option></select></label>
     <button class="button button-quiet" type="button" :disabled="planBusy||!selectedCase" @click="previewPlan">生成只读执行计划</button>
    </template>
    <p v-if="planProblem" class="v2-error" role="alert">{{planProblem}}</p>
    <div v-if="plan" data-testid="v2-execution-plan-result">
     <p><strong>{{lanes[plan.lane]||plan.lane}}</strong> · {{triggers[plan.trigger_kind]||plan.trigger_kind}}</p>
     <p v-if="plan.block_reason" class="v2-notice">{{blockers[plan.block_reason]||plan.block_reason}}</p>
     <p class="v2-muted">计划摘要 {{short(plan.plan_digest)}} · 策略摘要 {{short(plan.policy_digest)}} · {{plan.readiness}} · 未执行、未授予新权限。</p>
     <ul class="v2-pathlist profile-list"><li v-for="step in plan.steps" :key="step.step_id">{{step.step_id}} · {{triggers[step.trigger_kind]||step.trigger_kind}}</li></ul>
    </div>
   </section>
   <details v-if="profile.setup.entry_candidates.length||profile.setup.port_candidates.length">
    <summary>入口、启动线索与端口（{{profile.setup.entry_candidates.length+profile.setup.port_candidates.length}}）</summary>
    <p class="v2-muted">脚本声明和端口只是线索。应先检查脚本与依赖，仅在明确授权的隔离环境中启动。</p>
    <ul class="v2-pathlist profile-list">
     <li v-for="(item,index) in profile.setup.entry_candidates" :key="index">
      <strong>{{entries[item.kind]||item.kind}}</strong> · {{item.candidate_command||item.path||item.script||[item.module_candidate,item.symbol].filter(Boolean).join(':')||'入口候选'}}
      <span v-if="item.requires_script_review" class="v2-muted"> · 需审核脚本</span>
      <small>{{anchor(item)}}</small>
     </li>
     <li v-for="(item,index) in profile.setup.port_candidates" :key="'port'+index">
      <strong>{{item.port}}</strong> · {{item.framework}}<small>{{anchor(item)}}</small>
     </li>
    </ul>
   </details>
   <details v-if="profile.pages.length||profile.components.length">
    <summary>页面与组件（{{profile.pages.length+profile.components.length}}）</summary>
    <ul class="v2-pathlist profile-list">
     <li v-for="(item,index) in profile.pages" :key="'page'+index"><strong>{{item.path||'路径未知'}}</strong> · {{item.framework}}<small>{{anchor(item)}}</small></li>
     <li v-for="(item,index) in profile.components" :key="'component'+index"><strong>{{item.name}}</strong> · {{item.framework}} 组件<small>{{anchor(item)}}</small></li>
    </ul>
   </details>
   <details v-if="profile.api_endpoints.length||profile.http_calls.length">
    <summary>接口和源码请求（{{profile.api_endpoints.length+profile.http_calls.length}}）</summary>
    <ul class="v2-pathlist profile-list">
     <li v-for="(item,index) in profile.api_endpoints" :key="'endpoint'+index">
      <strong>{{item.method}} {{item.path}}</strong> · {{item.framework}}<span v-if="!item.path_complete" class="v2-muted"> · 挂载前缀未知</span>
      <small>{{anchor(item)}}<template v-if="item.handler"> · {{item.handler}}</template></small>
      <small v-if="item.request_fields.length">输入候选：{{item.request_fields.map(humanField).join('；')}}</small>
      <small v-if="item.response_fields.length">输出字段候选：{{item.response_fields.map(f=>f.name).join('、')}}</small>
     </li>
     <li v-for="(item,index) in profile.http_calls" :key="'call'+index">
      <strong>{{item.method}} {{item.path}}</strong> · {{item.framework}} 请求候选<small>{{anchor(item)}}</small>
     </li>
    </ul>
   </details>
   <details v-if="profile.forms.length||profile.controls.length">
    <summary>表单与可定位控件（{{profile.forms.length}} 个表单 · {{profile.controls.length}} 个 test ID）</summary>
    <ul class="v2-pathlist profile-list">
     <li v-for="(form,index) in profile.forms" :key="index"><strong>{{form.test_id||'未设 test ID 的表单'}}</strong><small>{{anchor(form)}}</small>
      <small v-if="form.fields.length">{{form.fields.map(humanField).join('；')}}</small>
     </li>
     <li v-for="(item,index) in profile.controls" :key="'control'+index"><strong>{{item.test_id}}</strong> · {{item.kind}}<small v-if="item.trigger_kind">{{triggers[item.trigger_kind]||item.trigger_kind}}<template v-if="item.implicit_enter_candidate"> · 回车可能触发原生提交</template><template v-if="item.action_override"> · 表单目标覆盖声明</template><template v-if="item.target_nonself"> · 非当前窗口声明</template></small><small>{{anchor(item)}}</small></li>
    </ul>
   </details>
   <details v-if="profile.dependencies.length||profile.data_models.length">
    <summary>依赖声明与数据模型（{{profile.dependencies.length+profile.data_models.length}}）</summary>
    <ul class="v2-pathlist profile-list">
     <li v-for="(item,index) in profile.data_models" :key="'model'+index"><strong>{{item.name}}</strong> · {{item.framework}}<small>{{item.fields.map(humanField).join('；')}}</small><small>{{anchor(item)}}</small></li>
     <li v-for="(item,index) in profile.dependencies" :key="'dep'+index"><strong>{{item.name}}</strong> · {{item.ecosystem}}<small>{{anchor(item)}}</small></li>
    </ul>
   </details>
   <details v-if="profile.limitations.length" :open="profile.status!=='IDENTIFIED'">
    <summary>识别缺口与边界（{{profile.limitations.length}}）</summary>
    <ul class="v2-pathlist profile-list"><li v-for="item in profile.limitations" :key="item.code+':'+item.source_path">{{noticeLabels[item.code]||item.detail}}<small v-if="item.source_path">{{item.source_path}}</small></li></ul>
   </details>
  </template>
 </section>
</template>

<style scoped>
.profile-panel{overflow-wrap:anywhere}
.profile-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}
.profile-metrics>div{display:flex;flex-direction:column;padding:10px 12px;gap:3px;border:1px solid var(--border-soft);border-radius:7px;background:var(--panel)}
.profile-metrics strong{font-size:1.12rem;font-variant-numeric:tabular-nums}
.profile-metrics span{color:var(--muted);font-size:.8rem}
.profile-list{margin:.4rem 0;padding-inline-start:1.15rem}
.profile-list>li{margin:.4rem 0}
.profile-list small{display:block;color:var(--muted)}
@media(max-width:580px){.profile-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
