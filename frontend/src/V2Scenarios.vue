<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { errorText, evidenceUrl, query, read, short, statusLabel, v2Revision, write } from './v2Api'
import type { CaseDefinition, CaseVersion, ProjectRevision } from './v2Api'

type Readiness = 'DRAFT_READY' | 'EXISTING_CASE' | 'EXPLORATORY' | 'BLOCKED' | 'REGRESSION_SUGGESTED'
interface Scenario {
  scenario_id: string; title: string; purpose: string; category: string; category_label: string
  readiness: Readiness; risk: string; priority: string; related_features: string[]
  preconditions: string[]; steps: unknown[]; independent_expected: unknown
  expected_sources: {kind:string;reference?:string;document?:string;paragraph?:string;source_path?:string;line?:number}[]
  limitations: string[]; confirm_isolated_target_required: boolean
  result: {status:string;historical?:boolean;reason?:string}
  evidence_refs: {kind:string;run_id:string;evidence_id:string;event_id?:string;assertion_id?:string}[]
  estimated_seconds: number|null; draft: CaseDefinition|null
  existing_case: {case_id:string;case_version:number;review_state:string}|null
}
interface Preview {
  project_id:string; revision:string; run_id:string|null; preview_digest:string
  scenarios:Scenario[]; counts:Record<Readiness,number>; limitations:string[]
  coverage_gaps:{category:string;label:string;count:number;draft_ready:number;status:string}[]
  approved_requirement_count:number; approved_api_count:number; deduplicated:number; omitted:number
}
const props=defineProps<{project:ProjectRevision;runId?:string|null}>()
const emit=defineEmits<{'draft-created':[CaseVersion]}>()
const route=computed(()=>v2Revision(props.project.project_id,props.project.revision)+'/scenarios')
const emptyCounts={DRAFT_READY:0,EXISTING_CASE:0,EXPLORATORY:0,BLOCKED:0,REGRESSION_SUGGESTED:0}
const names:Record<Readiness,string>={DRAFT_READY:'可存草稿',EXISTING_CASE:'已有用例',EXPLORATORY:'仅探索',BLOCKED:'受阻',REGRESSION_SUGGESTED:'待复测'}
const sourceNames:Record<string,string>={APPROVED_REQUIREMENT:'人工已批准独立规则',APPROVED_REQUIREMENT_PROSE:'人工已批准原文预期',APPROVED_API_INVENTORY:'已批准接口目录（非业务预期）',REGISTERED_TARGET:'已登记目标',STATIC_CANDIDATE:'静态线索',EXISTING_APPROVED_CASE:'原已批准用例'}
const riskNames:Record<string,string>={HIGH:'高风险',MEDIUM:'中风险',LOW:'低风险'}
const actionNames:Record<string,string>={open:'打开',click:'点击',fill:'输入',select:'选择',wait:'等待',reload:'刷新',resize:'视口',api:'请求',observe:'观察',wait_requests:'等待请求完成',read_table:'读表'}
const preview=ref<Preview>(), loading=ref(false), writing=ref(false), failure=ref(''), notice=ref('')
const filter=ref<Readiness|''>(''), confirmationId=ref(''), confirmed=ref(false)
const shown=computed(()=>preview.value?.scenarios.filter(row=>!filter.value||row.readiness===filter.value)??[])
const counts=computed(()=>preview.value?.counts||emptyCounts)
const runScope=computed(()=>props.runId||null)
let token=0
const stepLabel=(raw:unknown)=>{
  if(typeof raw==='string')return raw
  if(!raw||typeof raw!=='object')return ''
  const step=raw as {action?:string;path?:string;method?:string;value?:unknown;target?:{test_id?:string;name?:string}}
  const detail=step.value===undefined?'':step.value===''?'（空字符串）':JSON.stringify(step.value)
  return [actionNames[step.action||'']||step.action,step.method,step.path,step.target?.test_id||step.target?.name,detail].filter(Boolean).join(' ')
}
const json=(value:unknown)=>JSON.stringify(value,null,2)
const example=json({schema:'shipready.scenario-oracle/v1',plans:[{
  name:'页面标题核对',steps:[{action:'open'}],
  assertions:[{kind:'text',target:{test_id:'page-title'},expected_from:'title'}],
  vectors:[{name:'正常页',category:'NORMAL',expected:{title:'独立需求指定的标题'}}],
}]})
async function load(keepNotice=false){
  const gen=++token, scope=runScope.value
  loading.value=true;writing.value=false;failure.value='';preview.value=undefined
  confirmationId.value='';confirmed.value=false
  if(!keepNotice)notice.value=''
  try{
    const next=await read<Preview>(route.value+(scope?query({run_id:scope}):''))
    if(gen!==token)return
    if(next.project_id!==props.project.project_id||next.revision!==props.project.revision||next.run_id!==scope)
      throw new Error('预览范围与当前项目快照或运行不一致。')
    preview.value=next
  }catch(e){if(gen===token)failure.value=errorText(e)}
  finally{if(gen===token)loading.value=false}
}
async function save(row:Scenario){
  if(writing.value||loading.value||row.readiness!=='DRAFT_READY'||!preview.value)return
  if(row.confirm_isolated_target_required&&confirmationId.value!==row.scenario_id){
    confirmationId.value=row.scenario_id;confirmed.value=false;return
  }
  if(row.confirm_isolated_target_required&&!confirmed.value)return
  const current=preview.value,gen=token
  writing.value=true;notice.value='';failure.value=''
  try{
    const item=await write<CaseVersion>(route.value+'/drafts',{
      scenario_id:row.scenario_id,preview_digest:current.preview_digest,run_id:current.run_id,
      confirm_isolated_target:row.confirm_isolated_target_required&&confirmed.value,
    })
    if(gen!==token)return
    if(item.project_id!==props.project.project_id||item.review_state!=='draft')
      throw new Error('服务返回的用例不是当前项目的待审草稿。')
    notice.value='已保存待审草稿「'+item.title+'」，未批准、未执行。到用例管理核对后再选择运行。'
    emit('draft-created',item)
    if(gen===token)await load(true)
  }catch(e){if(gen===token)failure.value=errorText(e)}
  finally{if(gen===token)writing.value=false}
}
watch(()=>[props.project.project_id,props.project.revision,runScope.value],()=>{
  ++token;preview.value=undefined;loading.value=false;writing.value=false
  failure.value='';notice.value='';filter.value='';confirmationId.value='';confirmed.value=false
})
onUnmounted(()=>{++token})
</script>

<template>
 <section class="v2-panel v2-scenario-panel" aria-label="测试场景生成">
  <div class="v2-row v2-between">
   <div><p class="eyebrow">SCENARIO PLANNING / DETERMINISTIC</p><h2>生成测试场景</h2></div>
   <button type="button" class="button button-main" :disabled="loading||writing" @click="load()">{{loading?'预览生成中…':'生成场景预览'}}</button>
  </div>
  <p class="v2-notice">依据当前快照、已批准需求和接口目录生成候选。仅本地预览，不调用模型、不运行目标；保存只创建待审草稿。</p>
  <p v-if="runScope" class="v2-muted v2-wrap">同时核对选定运行 {{short(runScope)}} 的证据。历史实测值不会成为后续预期。</p>
  <p v-if="failure" role="alert" class="v2-notice v2-error">{{failure}}</p>
  <p v-if="notice" role="status" class="v2-notice">{{notice}}</p>
  <details>
   <summary>如何提供可生成草稿的独立样例</summary>
   <p class="v2-muted">在知识库的独立预期字段使用此 JSON 形状。由规范或人工给出真值，填写来源和范围后再批准。替换定位和预期，请勿复制页面实际结果。重复写入业务不变量若要求独立服务回读，将保持受阻，不能用页面或 HTTP 成功替代。</p>
   <pre class="v2-scenario-json">{{example}}</pre>
  </details>
  <template v-if="preview">
   <div class="v2-row v2-scenario-counts" aria-live="polite">
    <span v-for="(label,key) in names" :key="key" class="v2-badge">{{label}} {{counts[key]}}</span>
   </div>
   <p class="v2-muted">已批准规则 {{preview.approved_requirement_count}} 条，接口 {{preview.approved_api_count}} 项；合并重复候选 {{preview.deduplicated}} 项。这些数量不是执行覆盖率。</p>
   <p v-if="preview.omitted" class="v2-muted">还有 {{preview.omitted}} 个低排序候选未展示。</p>
   <label class="v2-scenario-filter">按场景状态筛选
    <select v-model="filter"><option value="">全部</option><option v-for="(label,key) in names" :key="key" :value="key">{{label}}</option></select>
   </label>
   <details>
    <summary>未有场景信号的类别</summary>
    <p v-if="!preview.coverage_gaps.some(g=>!g.count)" class="v2-muted">这些类别已有候选，但不代表已测。</p>
    <ul class="v2-scenario-list" v-else><li v-for="gap in preview.coverage_gaps.filter(g=>!g.count)" :key="gap.category">{{gap.label}}：当前资料不足，继续保留未知</li></ul>
   </details>
   <p v-if="!shown.length" class="v2-muted">当前没有符合条件的场景。</p>
   <details v-for="row in shown" :key="row.scenario_id" class="v2-scenario-item">
    <summary class="v2-wrap"><strong>{{row.title}}</strong> · {{names[row.readiness]}} · {{row.category_label}}</summary>
    <p>{{row.purpose}}</p>
    <p class="v2-muted">{{row.priority}} · {{riskNames[row.risk]||row.risk}}<template v-if="row.estimated_seconds!=null"> · 计划约 {{row.estimated_seconds}} 秒（非实测）</template></p>
    <p v-if="row.related_features.length" class="v2-wrap">关联功能：{{row.related_features.join('、')}}</p>
    <p v-if="row.result.historical">{{row.result.reason}}</p>
    <p v-else>执行状态：{{statusLabel(row.result.status)}}</p>
    <template v-if="row.preconditions.length">
      <p><strong>前置条件</strong></p><ul class="v2-scenario-list"><li v-for="(condition,i) in row.preconditions" :key="i">{{condition}}</li></ul>
    </template>
    <template v-if="row.steps.length">
      <p><strong>操作步骤</strong></p><ol class="v2-scenario-list"><li v-for="(step,i) in row.steps" :key="i">{{stepLabel(step)}}</li></ol>
    </template>
    <p><strong>独立预期</strong></p>
    <pre v-if="Array.isArray(row.independent_expected)" class="v2-scenario-json">{{json(row.independent_expected)}}</pre>
    <p v-else>{{row.independent_expected||'尚无可执行的独立预期。'}}</p>
    <ul v-if="row.expected_sources.length" class="v2-scenario-list">
     <li v-for="(source,i) in row.expected_sources" :key="i" class="v2-wrap">
      {{sourceNames[source.kind]||source.kind}}
      <template v-if="source.reference"> · {{source.reference}}</template>
      <template v-if="source.document"> · {{source.document}} {{source.paragraph}}</template>
      <template v-if="source.source_path"> · {{source.source_path}}<template v-if="source.line">:{{source.line}}</template></template>
     </li>
    </ul>
    <ul v-if="row.evidence_refs.length" class="v2-scenario-list" aria-label="已核验证据">
     <li v-for="(e,i) in row.evidence_refs" :key="i"><a :href="evidenceUrl(e.run_id,e.evidence_id)" target="_blank" rel="noopener noreferrer">{{e.kind==='VERIFIED_HTTP_TRACE'?'已核验 HTTP 追踪':'已核验断言证据'}} {{short(e.event_id||e.evidence_id)}}</a></li>
    </ul>
    <ul class="v2-scenario-list v2-muted"><li v-for="reason in row.limitations" :key="reason">{{reason}}</li></ul>
    <p v-if="row.existing_case" class="v2-muted">关联用例 {{short(row.existing_case.case_id)}} @{{row.existing_case.case_version}}（{{statusLabel(row.existing_case.review_state)}}）</p>
    <div v-if="row.readiness==='DRAFT_READY'">
     <label v-if="confirmationId===row.scenario_id" class="v2-scenario-confirm">
      <input v-model="confirmed" type="checkbox"> 我确认服务是已授权、仅含合成数据的隔离实例。
     </label>
     <button type="button" class="button" :disabled="writing||loading||(confirmationId===row.scenario_id&&!confirmed)" @click="save(row)">
      {{row.confirm_isolated_target_required&&confirmationId!==row.scenario_id?'核对隔离并保存':'保存待审草稿'}}
     </button>
    </div>
   </details>
   <details><summary>本次边界</summary>
    <ul class="v2-scenario-list v2-muted"><li v-for="reason in preview.limitations" :key="reason">{{reason}}</li></ul>
   </details>
  </template>
 </section>
</template>

<style scoped>
.v2-scenario-panel details {margin:.6rem 0}
.v2-scenario-panel summary {cursor:pointer;overflow-wrap:anywhere}
.v2-scenario-item {padding:.75rem;border:1px solid var(--border,#d2d9e3);border-radius:.6rem;min-width:0}
.v2-scenario-item p {margin:.45rem 0}
.v2-scenario-list {margin:.45rem 0;padding-inline-start:1.5rem;overflow-wrap:anywhere}
.v2-scenario-json {white-space:pre-wrap;overflow-wrap:anywhere;font-size:.88rem;padding:.6rem;border-radius:.4rem;background:#7287a214;max-width:100%}
.v2-scenario-counts {flex-wrap:wrap;gap:.4rem;margin:.55rem 0}
.v2-scenario-filter,.v2-scenario-confirm {display:block;margin:.55rem 0}
</style>
