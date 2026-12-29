// VerityGate's fixed syntax-only parser. Inputs are JSON source bytes. Never
// import inspected modules, read their configuration, invoke a plugin, resolve
// dependencies, evaluate a script, or run a TypeScript type checker.
'use strict'
const fs = require('node:fs')
const ts = require(process.argv[2])
const inputs = JSON.parse(fs.readFileSync(0, 'utf8'))
const METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const FIELD_CAP = 20
const ROW_CAP = 80
let nodesLeft = 220000, rowsLeft = 1250
const text = n => n && ts.isStringLiteralLike(n) ? n.text : null
const id = s => typeof s === 'string' && /^[A-Za-z_$][A-Za-z0-9_$.-]{0,63}$/.test(s) &&
  !/^[a-f0-9]{20,}$|^[a-z0-9_-]{36,}$/i.test(s) ? s : null
const route = (s, empty = false) => {
  if (s === '' && empty) return s
  if (typeof s !== 'string' || s.length > 180 || s[0] !== '/' || s.includes('//')) return null
  if (s === '/') return s
  const pieces = s.slice(1).replace(/\/$/, '').split('/')
  if (pieces.length > 16 || pieces.some(x => x === '.' || x === '..' ||
    !/^(?:[a-z0-9._~-]{1,64}|:[A-Za-z_][\w]{0,39}|\{[A-Za-z_][\w]{0,39}(?::(?:path|int|str|uuid|float))?\})$/i.test(x) ||
    /^[a-f0-9]{20,}$|^[a-z0-9_-]{36,}$/i.test(x))) return null
  return s
}
const reqMethod = s => typeof s === 'string' && METHODS.has(s.toUpperCase()) ? s.toUpperCase() : null
const jsPort = n => n && ts.isNumericLiteral(n) && /^\d{1,5}$/.test(n.text) &&
  Number(n.text) >= 1 && Number(n.text) <= 65535 ? Number(n.text) : null
const nameOf = n => n && ts.isIdentifier(n) ? n.text : null
const keyOf = n => nameOf(n) ?? text(n)
const named = (obj, key) => {
  if (!obj || !ts.isObjectLiteralExpression(obj)) return null
  let result = null
  for (const p of obj.properties) {
    if (ts.isShorthandPropertyAssignment(p) && !p.objectAssignmentInitializer) {
      if (p.name.text !== key) continue
      if (result) return null
      result = p.name
      continue
    }
    if (!ts.isPropertyAssignment(p)) {
      if (ts.isSpreadAssignment(p) || keyOf(p.name) === key || p.name && ts.isComputedPropertyName(p.name)) return null
      continue
    }
    if (p.name && ts.isComputedPropertyName(p.name)) return null
    if (keyOf(p.name) !== key) continue
    if (result) return null
    result = p.initializer
  }
  return result
}
const unpack = n => {
  for (let i=0; n && i<8 && (ts.isParenthesizedExpression(n) ||
    ts.isAsExpression(n) || ts.isSatisfiesExpression(n)); i++) n = n.expression
  return n
}
const property = n => n && ts.isPropertyAccessExpression(n) &&
  !n.questionDotToken ? [nameOf(n.expression), n.name.text] : [null, null]
const templatePath = n => {
  const v = text(n)
  // Omit query/fragment values even when literals. A dynamic path segment or
  // external authority is never turned into an executable local URL.
  return typeof v === 'string' && v.length <= 2048 ? route(v.split(/[?#]/, 1)[0]) : null
}
const baseRow = (n, line) => ({line:line(n.getStart())})

function profile(input, key) {
  const out = {key, notices:[], stacks:[], routes:[], mounts:[], routers:[], imports:[], calls:[],
    pages:[], ports:[], forms:[], controls:[]}
  const notes = new Set()
  const note = code => notes.add(code)
  const add = (section, item) => {
    if (out[section].length < ROW_CAP && rowsLeft > 0) {
      rowsLeft--
      out[section].push(item)
    } else note('JS_SIGNAL_LIMIT')
  }
  const finish = () => {out.notices = [...notes]; return out}
  if (nodesLeft <= 0 || rowsLeft <= 0) { note('JS_NODE_LIMIT'); return finish() }

  const kinds = {ts:ts.ScriptKind.TS, tsx:ts.ScriptKind.TSX, jsx:ts.ScriptKind.JSX, js:ts.ScriptKind.JS}
  const sf = ts.createSourceFile(input.path, input.text, ts.ScriptTarget.Latest, true, kinds[input.lang] ?? ts.ScriptKind.JS)
  if (sf.parseDiagnostics.length) { note('JS_PARSE_UNAVAILABLE'); return finish() }
  const line = pos => sf.getLineAndCharacterOfPosition(pos).line + 1 + input.offset
  const tree = []
  const pending = [sf]
  while (pending.length && nodesLeft > 0) {
    nodesLeft--
    const n = pending.pop()
    tree.push(n)
    const children = []
    ts.forEachChild(n, c => {children.push(c)})
    for (let i=children.length-1; i>=0; i--) pending.push(children[i])
  }
  if (pending.length) { note('JS_NODE_LIMIT'); return finish() }
  const stack = s => {if (!out.stacks.includes(s)) out.stacks.push(s)}
  const imports = new Map(), declarations = new Map(), handlers = new Map(), exports = new Map()
  const register = (m, k, v) => {
    if (!id(k)) return
    if (m.has(k)) m.set(k, null)
    else m.set(k, v)
  }
  function rememberImport(local, spec, imported) {
    if (!id(local) || typeof spec !== 'string' || spec.length > 200) return
    register(imports, local, {spec, imported})
    if (spec === 'express') stack('express')
    if (spec === 'vue' || spec === 'vue-router') stack('vue')
    if (['react', 'react-dom', 'react-router-dom', 'react-router'].includes(spec)) stack('react')
    if (spec === 'vite') stack('vite')
  }
  const isRequire = n => n && ts.isCallExpression(n) && nameOf(n.expression) === 'require' &&
    n.arguments.length === 1 && text(n.arguments[0]) !== null
  // Only top-level statically bound declarations are followed for router/SDK
  // receiver identity. Arbitrary JS object method names are not evidence.
  for (const stmt of sf.statements) {
    const isExported = (stmt.modifiers || []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
    if (ts.isImportDeclaration(stmt)) {
      const c=stmt.importClause,spec=text(stmt.moduleSpecifier)
      if (!c || c.isTypeOnly) continue
      if (c.name) rememberImport(c.name.text, spec, 'default')
      if (c.namedBindings && ts.isNamespaceImport(c.namedBindings)) rememberImport(c.namedBindings.name.text, spec, '*')
      if (c.namedBindings && ts.isNamedImports(c.namedBindings)) for (const e of c.namedBindings.elements) {
        if (!e.isTypeOnly) rememberImport(e.name.text, spec, (e.propertyName || e.name).text)
      }
    } else if (ts.isVariableStatement(stmt)) {
      for (const d of stmt.declarationList.declarations) {
        const local=nameOf(d.name), init=unpack(d.initializer)
        if (local) {
          register(declarations, local, init || null)
          if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) register(handlers, local, init)
          if (isExported) register(exports, local, local)
          if (isRequire(init)) rememberImport(local, text(init.arguments[0]), 'default')
          else if (init && ts.isPropertyAccessExpression(init) && isRequire(init.expression)) {
            rememberImport(local, text(init.expression.arguments[0]), init.name.text)
          }
        } else if (ts.isObjectBindingPattern(d.name) && isRequire(init)) {
          for (const element of d.name.elements) {
            const alias=nameOf(element.name), imported=keyOf(element.propertyName || element.name)
            if (alias && imported && !element.dotDotDotToken) rememberImport(alias, text(init.arguments[0]), imported)
          }
        }
      }
    } else if (ts.isFunctionDeclaration(stmt)) {
      const name=nameOf(stmt.name)
      if (name && stmt.body) register(handlers, name, stmt)
    } else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals && nameOf(stmt.expression)) {
      register(exports, 'default', nameOf(stmt.expression))
    } else if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
      for (const e of stmt.exportClause.elements) register(exports, e.name.text, (e.propertyName || e.name).text)
    } else if (ts.isExpressionStatement(stmt) && ts.isBinaryExpression(stmt.expression) &&
               stmt.expression.operatorToken.kind===ts.SyntaxKind.EqualsToken) {
      const left=stmt.expression.left, right=nameOf(stmt.expression.right), [obj,prop]=property(left)
      if (obj==='module' && prop==='exports' && right) register(exports,'default',right)
      else if (obj==='exports' && right) register(exports,prop,right)
      else if (ts.isPropertyAccessExpression(left) && ts.isPropertyAccessExpression(left.expression)) {
        const [x,y]=property(left.expression)
        if (x==='module' && y==='exports' && right) register(exports,left.name.text,right)
      }
    }
  }
  // Avoid resolving a binding that is visibly shadowed by an enclosing
  // callable's parameter. Nested block reassignments remain a limitation.
  function shadowed(n, local) {
    for (let p=n.parent, limit=0; p && p!==sf && limit<100; p=p.parent,limit++) {
      if (p.parameters && p.parameters.some(a => nameOf(a.name)===local)) return true
    }
    return false
  }
  function asPackage(expr, spec, member) {
    const direct=nameOf(expr)
    if (direct) {
      const value=imports.get(direct)
      return value && value.spec===spec && value.imported===member
    }
    const [obj, prop]=property(expr), value=imports.get(obj)
    return value && value.spec===spec && prop===member && ['*','default'].includes(value.imported)
  }
  const routers = new Map()
  for (const [name,n] of declarations) {
    if (!n || !ts.isCallExpression(n)) continue
    let kind=null
    if (asPackage(n.expression,'express','default') ||
        isRequire(n.expression) && text(n.expression.arguments[0])==='express') kind='app'
    else if (asPackage(n.expression,'express','Router') ||
       ts.isPropertyAccessExpression(n.expression) && n.expression.name.text==='Router' &&
       isRequire(n.expression.expression) && text(n.expression.expression.arguments[0])==='express') kind='router'
    if (kind) {
      routers.set(name,kind); stack('express')
      const exported=[...exports].filter(([, local])=>local===name).map(([name])=>name).slice(0,FIELD_CAP)
      add('routers',{name,kind,exported,...baseRow(n,line)})
    }
  }
  for (const [name,value] of imports) {
    if (value && value.spec.startsWith('.') && value.spec.length<=160 &&
        /^\.{1,2}\/[A-Za-z0-9_/.\-]+$/.test(value.spec) &&
        (id(value.imported) || value.imported==='*')) {
      add('imports',{name,spec:value.spec,imported:value.imported})
    }
  }

  function identifyHandler(args) {
    if (!args.length) return null
    const n = unpack(args.at(-1))
    if (n && (ts.isArrowFunction(n) || ts.isFunctionExpression(n))) return n
    return handlers.get(nameOf(n))
  }
  function handlerFields(handler) {
    if (!handler || !handler.body) return {request_fields:[],response_shape:'unknown',response_fields:[]}
    const request=nameOf(handler.parameters[0]?.name), response=nameOf(handler.parameters[1]?.name)
    const inputs=new Map(), shapes=[], work=[handler.body]
    let budget=1600
    while (work.length && budget-- > 0) {
      const n=work.pop()
      if (request && ts.isPropertyAccessExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
        const [obj,part]=property(n.expression), field=id(n.name.text)
        if (obj===request && field && ['params','query','body','headers'].includes(part) && inputs.size<FIELD_CAP) {
          const kind={params:'path',query:'query_candidate',body:'body',headers:'header'}[part]
          inputs.set(kind+':'+field,{name:field,kind,type:null,required:null})
        }
      }
      if (response && ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text==='json') {
        const r=n.expression.expression
        if (nameOf(r)===response ||
           ts.isCallExpression(r) && property(r.expression)[0]===response && property(r.expression)[1]==='status') {
          const body=n.arguments[0]
          if (body && ts.isObjectLiteralExpression(body) && body.properties.length<=FIELD_CAP &&
              body.properties.every(p=>ts.isPropertyAssignment(p)||ts.isShorthandPropertyAssignment(p))) {
            const keys=body.properties.map(p=>id(keyOf(p.name)))
            shapes.push(keys.every(Boolean) && (new Set(keys)).size===keys.length ? keys.sort() : null)
          } else shapes.push(null)
        }
      }
      if (!ts.isFunctionDeclaration(n) && !ts.isArrowFunction(n) && !ts.isFunctionExpression(n)) {
        ts.forEachChild(n,c=>{work.push(c)})
      }
    }
    const fields = !work.length && shapes.length && shapes[0] &&
      shapes.every(shape=>JSON.stringify(shape)===JSON.stringify(shapes[0])) ? shapes[0] : null
    return {request_fields:[...inputs.values()],response_shape:fields?'object_candidate':'unknown',
      response_fields:(fields||[]).map(name=>({name,kind:'field',type:null,required:null}))}
  }
  function fetchMethod(n) {
    if (!n) return 'GET'
    if (!ts.isObjectLiteralExpression(n) || n.properties.some(
      p=>!ts.isPropertyAssignment(p)||ts.isComputedPropertyName(p.name))) return null
    const methods=n.properties.filter(p=>keyOf(p.name)==='method')
    return methods.length===0 ? 'GET' : methods.length===1 ? reqMethod(text(methods[0].initializer)) : null
  }
  function routeArray(value, framework, prefix='', nesting=0, visited=new Set()) {
    let n=unpack(value)
    if (nameOf(n) && !visited.has(nameOf(n))) {
      visited = new Set(visited).add(nameOf(n))
      n=unpack(declarations.get(nameOf(n)))
    }
    if (!n || !ts.isArrayLiteralExpression(n) || nesting>8) {note('JS_DYNAMIC_PAGE');return}
    for (const e of n.elements.slice(0,ROW_CAP)) {
      const raw=text(named(e,'path')), index=named(e,'index')?.kind===ts.SyntaxKind.TrueKeyword
      let full=null
      if (raw!==null) {
        full=route(raw.startsWith('/')?raw:prefix.replace(/\/$/,'')+'/'+raw)
      } else if (index) full=route(prefix||'/')
      if (full!==null) add('pages',{path:full,framework,kind:'frontend_route',...baseRow(e,line)})
      else if (!index) note('JS_DYNAMIC_PAGE')
      const children=named(e,'children')
      if (children && full!==null) routeArray(children,framework,full,nesting+1,visited)
    }
    if (n.elements.length>ROW_CAP) note('JS_SIGNAL_LIMIT')
  }
  function getJsxProps(node) {
    const m=new Map()
    for (const p of node.attributes.properties) {
      if (!ts.isJsxAttribute(p) || m.has(p.name.getText(sf))) return null
      const attr=p.name.getText(sf)
      const init=p.initializer
      if (!init) m.set(attr,true)
      else if (ts.isStringLiteral(init)) m.set(attr,init.text)
      else if (ts.isJsxExpression(init) && init.expression) {
        const x=init.expression
        if (ts.isStringLiteralLike(x)) m.set(attr,x.text)
        else if (x.kind===ts.SyntaxKind.TrueKeyword) m.set(attr,true)
        else if (x.kind===ts.SyntaxKind.FalseKeyword) m.set(attr,false)
        else m.set(attr,null)
      } else m.set(attr,null)
    }
    return m
  }
  const formNodes = new Map()
  for (const n of tree) {
    if (ts.isCallExpression(n)) {
      const direct=nameOf(n.expression),[obj,prop]=property(n.expression)
      if (routers.has(obj) && !shadowed(n,obj)) {
        const method=reqMethod(prop)
        if (method) {
          const path=route(text(n.arguments[0]))
          if (!path) note('JS_DYNAMIC_ROUTE')
          else {
            const handler=identifyHandler(n.arguments.slice(1))
            add('routes',{receiver:obj,method,path,handler:id(handleName(handler,n.arguments.at(-1))),
              ...handlerFields(handler),...baseRow(n,line)})
          }
        } else if (prop==='use') {
          let base='', targets=n.arguments
          if (text(n.arguments[0])!==null) {base=route(text(n.arguments[0])); targets=n.arguments.slice(1)}
          else if (n.arguments.length>1) {
            const first=nameOf(n.arguments[0]);
            // An identifier or expression in this position can be a variable
            // path prefix, not merely middleware. Never invent a root mount.
            if (!(routers.has(first) || imports.get(first)?.spec.startsWith('.'))) base=null
          }
          for (const arg of targets.slice(0,FIELD_CAP)) {
            const child=nameOf(arg), [library, member]=property(arg)
            const imported=library && imports.get(library)
            if (child && (routers.has(child) || imports.get(child)?.spec.startsWith('.'))) {
              add('mounts',{parent:obj,child,member:null,prefix:base,...baseRow(n,line)})
            } else if (imported && imported.spec.startsWith('.') && imported.imported==='*' && id(member)) {
              add('mounts',{parent:obj,child:library,member,prefix:base,...baseRow(n,line)})
            }
          }
          // Preserve unknown prefix rather than inventing root routes.
          if (n.arguments.length>1 && base===null) note('JS_DYNAMIC_MOUNT')
        } else if (prop==='listen' && routers.get(obj)==='app') {
          const port=jsPort(n.arguments[0])
          if (port!==null) add('ports',{port,framework:'express',...baseRow(n,line)})
          else note('JS_DYNAMIC_PORT')
        }
      }
      if ((direct==='fetch' && !imports.has('fetch') && !declarations.has('fetch') && !shadowed(n,'fetch')) ||
          (['window','globalThis'].includes(obj) && !shadowed(n,obj) && prop==='fetch')) {
        const path=templatePath(n.arguments[0]), method=fetchMethod(n.arguments[1])
        if (path && method) add('calls',{path,method,framework:'fetch',...baseRow(n,line)})
        else note('JS_DYNAMIC_HTTP')
      }
      if (obj && !shadowed(n,obj) && (imports.get(obj)?.spec==='axios' || obj==='axios' && !declarations.has(obj))) {
        const path=templatePath(n.arguments[0]), method=reqMethod(prop)
        if (path && method) add('calls',{path,method,framework:'axios',...baseRow(n,line)})
        else if (method) note('JS_DYNAMIC_HTTP')
      }
      if (asPackage(n.expression,'vue-router','createRouter')) {
        routeArray(named(unpack(n.arguments[0]),'routes'),'vue-router')
      }
      if (asPackage(n.expression,'react-router-dom','createBrowserRouter') ||
          asPackage(n.expression,'react-router','createBrowserRouter')) {
        routeArray(n.arguments[0],'react-router')
      }
    }
    if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
      const tag=nameOf(n.tagName)
      const props=getJsxProps(n)
      if (!props) continue
      if (asPackage(n.tagName,'react-router-dom','Route') || asPackage(n.tagName,'react-router','Route')) {
        const path=route(props.get('path'))
        if (path) add('pages',{path,framework:'react-router',kind:'frontend_route',...baseRow(n,line)})
        else if (!props.get('index')) note('JS_DYNAMIC_PAGE')
      }
      if (tag==='form') {
        const action=route(props.get('action'))
        const method=props.has('method') ? reqMethod(props.get('method')) : 'GET'
        const form={path:action,method:method??'UNKNOWN',test_id:id(props.get('data-testid')),fields:[],
          ...baseRow(n,line)}
        add('forms',form)
        if (ts.isJsxOpeningElement(n)) formNodes.set(n.parent,form)
      }
      if (['input','select','textarea','button'].includes(tag)) {
        const kind=tag==='input'?controlKind(props.get('type'),props.has('type')):tag
        const field={kind,name:id(props.get('name')),test_id:id(props.get('data-testid')),
          required:props.has('required')?(typeof props.get('required')==='boolean'?props.get('required'):null):false}
        if (field.test_id) add('controls',{...field,...baseRow(n,line)})
        for(let ancestor=n.parent, depth=0; ancestor && depth<100; ancestor=ancestor.parent,depth++) {
          const form=formNodes.get(ancestor)
          if (!form) continue
          if (form.fields.length<FIELD_CAP) form.fields.push({...field,...baseRow(n,line)})
          else note('JS_SIGNAL_LIMIT')
          break
        }
      }
    }
  }
  if (/(^|\/)vite\.config\.(?:[cm]?[jt]s)$/.test(input.path)) {
    stack('vite')
    for (const stmt of sf.statements) {
      if (!ts.isExportAssignment(stmt)) continue
      let config=unpack(stmt.expression)
      if (config && ts.isCallExpression(config) && asPackage(config.expression,'vite','defineConfig')) {
        config=unpack(config.arguments[0])
      }
      for (const part of ['server','preview']) {
        const portNode=named(named(config,part),'port'), port=jsPort(portNode)
        if (port!==null) add('ports',{port,framework:'vite-'+part,...baseRow(portNode,line)})
        else if (portNode) note('JS_DYNAMIC_PORT')
      }
    }
  }
  return finish()
}
function handleName(handler, argument) {
  return nameOf(argument) ?? nameOf(handler?.name) ?? null
}
function controlKind(raw, present) {
  const allowed=new Set(['text','number','date','time','datetime-local','email','url','tel','password',
    'checkbox','radio','hidden','file','range','search','color','month','week','submit','reset','button'])
  return present ? allowed.has(raw) ? raw : 'unknown' : 'text'
}
process.stdout.write(JSON.stringify(inputs.map((item,key)=>profile(item,key))))
