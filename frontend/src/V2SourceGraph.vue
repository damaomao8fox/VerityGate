<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { errorText, read, short, v2Revision } from './v2Api'
import type { ProjectRevision } from './v2Api'

type Node = {ref_id:string; path:string; symbol:string; start_line:number; end_line:number; snippet_hash:string}
type Route = {route_id:string; method:string; path_template:string; framework:string; mount_static:boolean;
  handler_ref_id:string; declaration_path:string; declaration_line:number; declaration_snippet_hash:string}
type Edge = {edge_id:string; from_ref_id:string; to_ref_id:string; relation:string; line:number;
  route_pattern?:string; method?:string; ambiguous?:boolean}
type ActionBinding = {binding_id:string; target:string; event:string; handler_ref_id:string;
  declaration_path:string; declaration_line:number; declaration_file_sha256:string|null; candidate_only:boolean}
type RenameCandidate = {before_path:string; after_path:string; source_digest:string; git_commit_verified:boolean}
type Graph = {project_id:string; revision:string; source_binding:string; status:'INDEXED'|'PARTIAL'|'UNKNOWN';
  indexed_symbol_count:number; edge_count:number; route_count:number;
  nodes:Node[]; routes:Route[]; edges:Edge[]; unknowns:string[]; limitations:string[];
  action_bindings?:ActionBinding[]; action_binding_count?:number;
  revision_diff?:{from_revision:string; added:string[]; changed:string[]; deleted:string[]; truncated:boolean;
    changed_refs:Node[]; unknowns:string[]; git_commit_verified:boolean; rename_candidates?:RenameCandidate[]}|null}
const props=defineProps<{project:ProjectRevision}>()
const graph=ref<Graph|null>(null), loading=ref(false), failure=ref('')
let generation=0
watch(()=>[props.project.project_id,props.project.revision],()=>{
  generation++; graph.value=null; loading.value=false; failure.value=''
})
onBeforeUnmount(()=>{generation++})
const symbols=computed(()=>new Map((graph.value?.nodes||[]).map(node=>[node.ref_id,node])))
const httpEdges=computed(()=>graph.value?.edges.filter(edge=>edge.relation==='http_contract_candidate').slice(0,6)||[])
const receiverEdges=computed(()=>graph.value?.edges.filter(edge=>['constructed_receiver_call','import_alias_call'].includes(edge.relation)).slice(0,8)||[])
const unknowns=computed(()=>[...new Set([...(graph.value?.unknowns||[]),...(graph.value?.revision_diff?.unknowns||[])])])
const statusLabel=(status:string)=>status==='INDEXED'?'已建立索引':status==='PARTIAL'?'部分索引':'未知'
async function load(){
  const id=props.project.project_id,rev=props.project.revision,token=++generation
  loading.value=true; failure.value=''
  try{
    const value=await read<Graph>(v2Revision(id,rev)+'/source-graph')
    if(token!==generation)return
    if(value.project_id!==id||value.revision!==rev)throw new Error('源码图返回了不同的项目或快照。')
    graph.value=value
  }catch(err){if(token===generation){graph.value=null;failure.value=errorText(err)}}
  finally{if(token===generation)loading.value=false}
}
</script>

<template>
  <section class="v2-panel sr-source-graph" aria-label="源码依赖候选" data-testid="source-graph-panel">
    <div class="v2-row v2-between">
      <h2>源码与依赖候选</h2>
      <button class="button button-quiet" :disabled="loading" data-testid="source-graph-load" @click="load">
        {{ loading?'正在索引…':graph?'重新核验':'查看源码图' }}
      </button>
    </div>
    <p class="v2-muted">只读分析固定快照，不运行导入的代码。相同路径或静态调用关系，不等于实际执行或缺陷根因。</p>
    <p v-if="failure" role="alert">{{failure}}</p>
    <div v-if="graph" data-testid="source-graph-result">
      <div class="v2-row sr-source-summary" role="status">
        <span class="badge" :data-tone="graph.status==='INDEXED'?'neutral':'warn'">{{statusLabel(graph.status)}}</span>
        <span>{{graph.indexed_symbol_count}} 个符号 · {{graph.edge_count}} 条依赖 · {{graph.route_count}} 个 HTTP 声明</span>
        <span v-if="graph.source_binding!=='verified'" class="badge" data-tone="warn">运行服务源码版本未核实</span>
      </div>
      <details v-if="graph.routes.length" open>
        <summary>HTTP 路由声明（最多显示 8 条）</summary>
        <ul>
          <li v-for="route in graph.routes.slice(0,8)" :key="route.route_id">
            <strong>{{route.method}} {{route.path_template}}</strong> · {{route.framework}}
            <small v-if="!route.mount_static"> · 挂载路径未知</small>
            <div class="v2-muted">{{route.declaration_path}}:{{route.declaration_line}}
              · {{symbols.get(route.handler_ref_id)?.symbol||'处理函数候选'}}
              · 片段 SHA‑256 {{route.declaration_snippet_hash.slice(0,12)}}</div>
          </li>
        </ul>
      </details>
      <details v-if="httpEdges.length">
        <summary>前端请求与后端路由的候选关系</summary>
        <ul>
          <li v-for="edge in httpEdges" :key="edge.edge_id">
            {{symbols.get(edge.from_ref_id)?.path}}:{{edge.line}}
            → {{symbols.get(edge.to_ref_id)?.path}} / {{symbols.get(edge.to_ref_id)?.symbol}}
            <small v-if="edge.ambiguous"> · 多候选</small>
          </li>
        </ul>
      </details>
      <details v-if="graph.action_bindings?.length">
        <summary>{{graph.action_binding_count??graph.action_bindings.length}} 个静态操作绑定候选（非执行记录）</summary>
        <ul>
          <li v-for="item in graph.action_bindings.slice(0,8)" :key="item.binding_id">
            {{item.event}} · {{item.target}} → {{symbols.get(item.handler_ref_id)?.symbol||'未知函数'}}
            <div class="v2-muted">{{item.declaration_path}}:{{item.declaration_line}}</div>
          </li>
        </ul>
      </details>
      <details v-if="receiverEdges.length">
        <summary>显式接收者和导入别名的静态调用候选</summary>
        <p class="v2-muted">按可核验导入与构造关系索引；不证明服务调度、实际写入或依赖注入结果。</p>
        <ul>
          <li v-for="edge in receiverEdges" :key="edge.edge_id">
            {{symbols.get(edge.from_ref_id)?.symbol}} → {{symbols.get(edge.to_ref_id)?.path}} / {{symbols.get(edge.to_ref_id)?.symbol}}
          </li>
        </ul>
      </details>
      <details v-if="graph.revision_diff">
        <summary>与父快照 {{short(graph.revision_diff.from_revision)}} 的内容差异</summary>
        <p>{{graph.revision_diff.added.length}} 新增 · {{graph.revision_diff.changed.length}} 修改 ·
          {{graph.revision_diff.deleted.length}} 删除<span v-if="graph.revision_diff.truncated">（部分结果）</span></p>
        <p class="v2-muted">基于双方文件 SHA‑256；未核实外部 Git 提交。</p>
        <ul v-if="graph.revision_diff.rename_candidates?.length">
          <li v-for="item in graph.revision_diff.rename_candidates.slice(0,6)" :key="item.before_path">
            相同内容移动候选：{{item.before_path}} → {{item.after_path}}（路径变更仍需回归）
          </li>
        </ul>
        <ul>
          <li v-for="item in graph.revision_diff.changed_refs.slice(0,8)" :key="item.ref_id">
            {{item.path}}:{{item.start_line}}–{{item.end_line}} · {{item.symbol}}
          </li>
        </ul>
      </details>
      <details v-if="unknowns.length">
        <summary>{{unknowns.length}} 项待核实或未索引</summary>
        <ul><li v-for="item in unknowns.slice(0,12)" :key="item">{{item}}</li></ul>
      </details>
    </div>
  </section>
</template>

<style scoped>
.sr-source-graph { overflow-wrap:anywhere; }
.sr-source-summary { gap:.55rem; flex-wrap:wrap; margin:.6rem 0; }
.sr-source-graph details { margin:.6rem 0; }
.sr-source-graph summary { cursor:pointer; font-weight:600; }
.sr-source-graph ul { padding-inline-start:1.15rem; }
.sr-source-graph li { margin:.45rem 0; }
</style>
