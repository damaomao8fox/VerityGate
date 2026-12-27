<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { errorText, read, v2, query, formatDate } from './v2Api'
const props=defineProps<{ projectId?: string }>()
type Check={check:string;status:string;reason:string;version?:string;checked?:number;failing?:string[]}
type Environment={platform:string;checked_at:string;checks:Check[];probe_level:string;network_probe_performed:boolean}
type Mode={mode:string;state:string;reason_code:string;model?:string|null;queue?:{queued:number;running:number;claimed:number};statistics?:{complete?:number;blocked?:number;cancelled?:number;external_model_calls?:number|null;platform_attempts_recorded?:number}}
const state=ref<Environment>(), modes=ref<Mode[]>([]), error=ref(''), modelError=ref(''), busy=ref(false)
const names:Record<string,string>={python:'Python',python_dependencies:'依赖锁定版本',node:'Node.js',frontend_build:'前端构建',chromium:'Chromium 安全沙箱',data_directory:'数据目录',loopback_port:'回环端口',loopback_http:'本地 HTTP 握手',model_connectivity:'模型实际连通性'}
const labels:Record<string,string>={PASS:'通过',BLOCKED:'受阻',UNKNOWN:'未验证',DISABLED:'关闭',CONFIGURED_UNVERIFIED:'已配置，未验证',OPERATOR_REQUIRED:'等待操作员',AVAILABLE:'可用'}
const reason:Record<string,string>={PYTHON_3_12_REQUIRED:'要求 Python 3.12',PINS_MATCH:'锁文件版本一致',PINS_MISSING_OR_MISMATCH:'依赖缺失或版本不同',NODE_NOT_FOUND:'未发现 Node.js',NODE_DISCOVERED_VERSION_NOT_PROBED:'发现 Node.js，未启动检查版本',INDEX_PRESENT:'构建入口存在',BUILD_INDEX_MISSING:'未找到构建入口',SANDBOX_LAUNCH_NOT_PROBED:'尚未启动真实沙箱浏览器',DATA_DIRECTORY_EXISTS_WRITE_NOT_PROBED:'目录存在，未写入探测',DATA_DIRECTORY_NOT_PRESENT:'目录不存在',EXPLICIT_PORT_BIND_NOT_PROBED:'未执行端口绑定探测',EXPLICIT_HTTP_PROBE_NOT_RUN:'未执行本地 HTTP 握手',LOCAL_HTTP_CHALLENGE_OK:'独立本地 HTTP 预期响应通过（不等同进程生命周期）',LOCAL_HTTP_UNAVAILABLE:'本地 HTTP 受阻',NO_NETWORK_OR_MODEL_PROBE:'没有发起网络或模型请求'}
async function refresh(){
 if(busy.value)return
 busy.value=true;error.value='';modelError.value=''
 const [a,b]=await Promise.allSettled([read<Environment>(v2+'/environment'),read<{modes:Mode[]}>(v2+'/models/status'+(props.projectId?query({project_id:props.projectId}):''))])
 if(a.status==='fulfilled')state.value=a.value;else{state.value=undefined;error.value=errorText(a.reason)}
 if(b.status==='fulfilled')modes.value=b.value.modes;else{modes.value=[];modelError.value=errorText(b.reason)}
 busy.value=false
}
onMounted(refresh)
</script>
<template>
 <section class="v2-panel">
  <div class="v2-row v2-between"><h2>运行环境自检</h2><button class="button button-quiet" :disabled="busy" @click="refresh">{{busy?'检查中…':'刷新只读检查'}}</button></div>
  <p class="v2-muted">只检查当前 ShipReady 实例，不执行导入的代码，不拨打模型服务、不启动浏览器，也不占用业务端口。</p>
  <p v-if="error" class="v2-error" role="alert">{{error}}</p>
  <div v-if="state"><p class="v2-muted">{{state.platform}} · {{formatDate(state.checked_at)}} · 仅只读检查</p>
   <div class="v2-list-row" v-for="item in state.checks" :key="item.check"><div><strong>{{names[item.check]||item.check}}</strong><small>{{reason[item.reason]||item.reason}} {{item.version||''}} {{item.checked!==undefined?'· '+item.checked+' 项':''}}</small><small v-if="item.failing?.length">缺失/不符：{{item.failing.join('、')}}</small></div><span class="badge" :data-tone="item.status==='PASS'?'pass':item.status==='BLOCKED'?'fail':'warn'">{{labels[item.status]||item.status}}</span></div>
  </div>
  <p class="v2-muted">在终端明确启动实测：<code>python -m shipready.environment_check --probe --port 0 --http</code>。使用隔离数据目录优先；浏览器必须保持安全沙箱，不会自动调用模型。</p>
 </section>
 <section class="v2-panel"><h2>模型运行模式</h2><p class="v2-muted">以下为本机配置及任务状态，不代表模型已完成真实调用；OFFLINE 模式仍可执行确定性验收。</p>
  <p v-if="modelError" class="v2-error" role="alert">{{modelError}}</p>
  <article v-for="m in modes" :key="m.mode" class="v2-subpanel">
   <div class="v2-row v2-between"><strong>{{m.mode}}</strong><span class="badge" :data-tone="m.state==='AVAILABLE'?'pass':m.state==='BLOCKED'?'fail':'warn'">{{labels[m.state]||m.state}}</span></div>
   <p class="v2-muted">{{m.reason_code}} {{m.model||''}}</p>
   <p v-if="m.queue">排队 {{m.queue.queued}} · 运行 {{m.queue.running}} · 已领取 {{m.queue.claimed}}</p>
   <p v-if="m.statistics" class="v2-muted">完成 {{m.statistics.complete??'—'}} · 受阻 {{m.statistics.blocked??'—'}} · 平台记录尝试 {{m.statistics.platform_attempts_recorded??'未知'}} · 外部真实调用 {{m.statistics.external_model_calls??'未验证'}}</p>
  </article>
 </section>
</template>
