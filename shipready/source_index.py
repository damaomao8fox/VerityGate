"""Read-only, bounded source indexing for immutable project snapshots.

Never imports the inspected project. Python uses ast; JS/TS uses the platform's
already installed TypeScript compiler solely as a syntax parser (no project
configuration, plugins, type checker, dependency resolution or evaluation).
"""
from __future__ import annotations

import ast
from collections import OrderedDict, defaultdict
from dataclasses import dataclass, field
from hashlib import sha256
from html.parser import HTMLParser
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import subprocess
from threading import Lock
from typing import Any

MAX_SOURCE_FILES = 160
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_FILE_BYTES = 384 * 1024
MAX_SYMBOLS = 1200
MAX_CALLS = 6000
PARSER_VERSION = "source-index-v6-observation-chain-20261227"
_SOURCE_EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".vue"}
_JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
_CACHE: OrderedDict[tuple, "SourceIndex"] = OrderedDict()
_CACHE_LOCK = Lock()


def digest(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


def stable_id(prefix: str, *fields: Any) -> str:
    return prefix + "_" + digest(json.dumps(fields, ensure_ascii=False, sort_keys=True, default=str))[:32]


def safe_source_path(root: Path, name: str) -> Path:
    """Accept only listed canonical relative paths, without links or traversal."""
    if not isinstance(name, str) or not name or len(name) > 520 or "\\" in name or ":" in name:
        raise ValueError("not a canonical relative path")
    relative = PurePosixPath(name)
    if relative.is_absolute() or relative.as_posix() != name or any(p in {".", ".."} for p in relative.parts):
        raise ValueError("not a canonical relative path")
    root = root.resolve(strict=True)
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
            raise ValueError("links cannot be indexed")
    if not path.resolve(strict=True).is_relative_to(root) or not path.is_file():
        raise ValueError("source path outside snapshot or not a file")
    return path


@dataclass
class Symbol:
    ref_id: str
    path: str
    symbol: str
    start_line: int
    end_line: int
    snippet_hash: str
    language: str
    local_name: str
    calls: list[dict] = field(default_factory=list)
    targets: set[str] = field(default_factory=set)
    exported: list[str] = field(default_factory=list)
    dynamic: bool = False
    parent: str | None = None
    parse_quality: str = "static"
    # Runtime cross-reference metadata remains separate from the original
    # call graph and never represents execution coverage.
    request_literals: list[dict] = field(default_factory=list)
    request_dynamic: bool = False
    dom_targets_raw: set[str] = field(default_factory=set)
    syntax_hints: dict = field(default_factory=dict)


@dataclass
class SourceIndex:
    project_id: str
    revision: str
    source_binding: str
    texts: dict[str, str]
    symbols: dict[str, Symbol]
    edges: list[dict]
    limitations: list[str]
    aliases: dict[str, set[str]]
    coverage_complete: bool
    module_edges: list[dict] = field(default_factory=list)
    express_metadata: dict[str, dict] = field(default_factory=dict)
    source_file_hashes: dict[str, str] = field(default_factory=dict)
    action_bindings: list[dict] = field(default_factory=list)

    def snippet(self, ref: Symbol) -> str:
        return "\n".join(self.texts[ref.path].splitlines()[ref.start_line - 1:ref.end_line])


class _Markup(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.aliases: dict[str, set[str]] = defaultdict(set)
        self.scripts: list[tuple[str, bool]] = []
        self.handlers: list[tuple[str, str, int, str]] = []
        self.page_targets: set[str] = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        test_id, element_id = attrs.get("data-testid"), attrs.get("id")
        targets = {value for value in (test_id, element_id) if isinstance(value, str) and len(value) <= 180}
        for target in targets:
            self.aliases[target].update(targets)
        self.page_targets.update(targets)
        if tag == "script" and isinstance(attrs.get("src"), str):
            self.scripts.append((attrs["src"], attrs.get("type") == "module"))
        for key, val in attrs.items():
            if key.startswith("on") and isinstance(val, str):
                match = re.fullmatch(r"\s*(?:return\s+)?([\w$]+)\s*\([^;]*\)\s*;?\s*", val)
                if match:
                    self.handlers.extend((target, match[1], self.getpos()[0], key[2:].lower()) for target in targets)

    handle_startendtag = handle_starttag


def _target_from_selector(value: str) -> str | None:
    if re.fullmatch(r"#[A-Za-z0-9_.:\-\u0080-\uffff]+", value):
        return value[1:]
    m = re.fullmatch(r'\[\s*data-testid\s*=\s*["\']?([^"\'\]\s]+)["\']?\s*\]', value)
    return m[1] if m else None


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return base + "." + node.attr if base else None
    return None


def _scan_python(path: str, text: str) -> dict:
    try:
        tree = ast.parse(text, filename=path)
    except (SyntaxError, ValueError, RecursionError):
        return {"symbols": [], "imports": [], "warnings": ["Python 语法无法解析：" + path]}
    rows = [{"name": "<module>", "local_name": "<module>", "start": 1,
             "end": max(1, len(text.splitlines())), "calls": [], "targets": [], "exported": [], "parent": None}]
    imports: list[dict] = []
    warnings: list[str] = []
    visit_count = 0
    call_count = 0

    def visit(node, current: dict, prefix: str = ""):
        nonlocal visit_count, call_count
        visit_count += 1
        if visit_count > 120000 or len(rows) >= MAX_SYMBOLS:
            if "Python 语法索引达到节点或符号预算。" not in warnings:
                warnings.append("Python 语法索引达到节点或符号预算。")
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = prefix + node.name
            decorators = [getattr(dec, "lineno", node.lineno) for dec in node.decorator_list]
            row = {"name": name, "local_name": node.name,
                   "start": min([node.lineno, *decorators]), "end": node.end_lineno or node.lineno,
                   "calls": [], "targets": [], "exported": [node.name] if not prefix else [], "parent": current["name"]}
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr.lower() in {
                    "get", "post", "put", "patch", "delete", "head", "options", "websocket"
                } and dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                    row["targets"].append("route:" + dec.func.attr.upper() + ":" + dec.args[0].value)
            rows.append(row)
            for child in node.body:
                visit(child, row, name + ".")
            return
        if isinstance(node, ast.ClassDef):
            for child in node.body:
                visit(child, current, prefix + node.name + ".")
            return
        if isinstance(node, ast.ImportFrom):
            spec = "." * node.level + (node.module or "")
            imports.extend({"local": a.asname or a.name, "imported": a.name,
                            "spec": spec, "python": True, "line": node.lineno} for a in node.names if a.name != "*")
            if any(a.name == "*" for a in node.names):
                warnings.append("通配符导入解析不完整：" + path)
        elif isinstance(node, ast.Import):
            imports.extend({"local": a.asname or a.name.split(".")[0], "imported": "*",
                            "spec": a.name, "python": True, "line": node.lineno} for a in node.names)
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if name:
                call_count += 1
                if call_count <= MAX_CALLS:
                    current["calls"].append({"name": name, "line": node.lineno})
                elif "Python 调用索引达到调用预算。" not in warnings:
                    warnings.append("Python 调用索引达到调用预算。")
            else:
                current["dynamic"] = True
        for child in ast.iter_child_nodes(node):
            visit(child, current, prefix)

    try:
        visit(tree, rows[0])
    except RecursionError:
        warnings.append("Python 语法索引深度超限。")
    return {"symbols": rows, "imports": imports, "warnings": warnings}


# Fixed script; only ts.createSourceFile parses JSON-supplied source text.
# The compiler path is selected from ShipReady's own installed dependencies.
_TS_SCAN = r"""
const fs = require('fs');
const ts = require(process.argv[1]);
const inputs = JSON.parse(fs.readFileSync(0, 'utf8'));
const result = [];
let remainingSymbols = 1200, remainingCalls = 6000, remainingNodes = 360000, remainingRequests = 1200, remainingRouteHints = 1600, remainingActions = 1000;
for (const input of inputs) {
  const kind = input.ext === '.tsx' ? ts.ScriptKind.TSX : input.ext === '.jsx' ? ts.ScriptKind.JSX :
    input.ext === '.ts' ? ts.ScriptKind.TS : ts.ScriptKind.JS;
  const sf = ts.createSourceFile(input.path, input.text, ts.ScriptTarget.Latest, true, kind);
  const line = pos => sf.getLineAndCharacterOfPosition(Math.min(Math.max(pos,0), sf.end)).line + 1 + input.offset;
  const rows = [{name:'<module>', local_name:'<module>', start:1+input.offset,
    end:line(Math.max(0,sf.end-1)),calls:[],targets:[],exported:[],parent:null}];
  const imports = [], explicitExports = [], reexports = [], warnings = [], actions = [];
  const warn = msg => { if(!warnings.includes(msg)) warnings.push(msg); };
  const pushTarget = (row,t) => {
    if(t && !row.targets.includes(t)) {
      if(row.targets.length < 300) row.targets.push(t);
      else warn('DOM 目标索引预算超限');
    }
  };
  if(--remainingSymbols < 0 || remainingNodes<=0) {
    result.push({key:input.key,symbols:[],imports:[],warnings:['全局语法索引预算超限']});
    continue;
  }
  const aliases = new Map(), ambiguous = new Set();
  const simpleAliasCounts=new Map(), simpleConstAliases=new Map();
  const aliasCount=k=>simpleAliasCounts.set(k,(simpleAliasCounts.get(k)||0)+1);
  const modifiers = n => n.modifiers || [];
  const has = (n,k) => modifiers(n).some(m=>m.kind===k);
  const nameOf = n => {
    if (!n) return null;
    if (ts.isIdentifier(n) || n.kind===ts.SyntaxKind.ThisKeyword || n.kind===ts.SyntaxKind.SuperKeyword) return n.getText(sf);
    if (ts.isPropertyAccessExpression(n)) { const x=nameOf(n.expression); return x ? x+'.'+n.name.text : null; }
    return null;
  };
  const literal = n => n && (ts.isStringLiteralLike(n)) ? n.text : null;
  const methods = new Set(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS']);
  // Only a literal absolute path, or a literal prefix ending before a dynamic
  // query, is a static path. Dynamic path segments are never guessed.
  const urlPath = n => {
    let v=literal(n), queryDynamic=false;
    if(v===null && n && ts.isTemplateExpression(n) && n.head.text.includes('?')) {v=n.head.text;queryDynamic=true;}
    if(v===null && n && ts.isBinaryExpression(n) && n.operatorToken.kind===ts.SyntaxKind.PlusToken) {
      let first=n;
      while(ts.isBinaryExpression(first)&&first.operatorToken.kind===ts.SyntaxKind.PlusToken)first=first.left;
      let head=literal(first);
      if(head!==null&&head.includes('?')){v=head;queryDynamic=true;}
    }
    if(v===null||v.length>1000||!v.startsWith('/')||v.startsWith('//')||v.includes('\\'))return null;
    const path=v.split(/[?#]/,1)[0];
    return path&&path.length<=520?{path,query_dynamic:queryDynamic}:null;
  };
  const options = n => {
    if(!n)return {method:'GET'};
    if(!ts.isObjectLiteralExpression(n))return null;
    let method='GET', seen=false;
    for(const p of n.properties){
      if(!ts.isPropertyAssignment(p)||(!ts.isIdentifier(p.name)&&!ts.isStringLiteralLike(p.name)))return null;
      const name=p.name.text;
      if(name==='method'){
        if(seen)return null;seen=true;
        const v=literal(p.initializer);
        if(v===null||!methods.has(v.toUpperCase()))return null;
        method=v.toUpperCase();
      }
    }
    return {method};
  };
  const httpLiteral = n => {
    if(!ts.isCallExpression(n))return null;
    const fn=nameOf(n.expression)||'';
    if(['fetch','window.fetch','globalThis.fetch'].includes(fn)){
      const path=urlPath(n.arguments[0]), opt=options(n.arguments[1]);
      return {recognized:true,record:path&&opt?{...path,...opt,client:'fetch',line:line(n.getStart(sf))}:null};
    }
    const m=fn.match(/^axios\.(get|head|post|put|patch|delete|options)$/);
    if(m){const path=urlPath(n.arguments[0]);return {recognized:true,record:path?{...path,method:m[1].toUpperCase(),client:'axios',line:line(n.getStart(sf))}:null};}
    return null;
  };
  const target = n => {
    if (!n || !ts.isCallExpression(n)) return null;
    const fn=nameOf(n.expression)||'', v=literal(n.arguments[0]);
    if (v===null || v.length>180) return null;
    if (fn.endsWith('.getElementById') || fn.endsWith('.getByTestId')) return v;
    if (fn.endsWith('.querySelector') || fn.endsWith('.querySelectorAll')) {
      const m=v.match(/^#([\w.:\-\u0080-\uffff]+)$/) || v.match(/^\[\s*data-testid\s*=\s*["']?([^"'\]\s]+)["']?\s*\]$/);
      return m ? m[1] : null;
    }
    return null;
  };
  const nativeListenerTarget=n=>{
    if(!n||!ts.isCallExpression(n))return null;
    const fn=nameOf(n.expression)||'';
    if(!/^(?:(?:window|globalThis)\.)?document\.(?:getElementById|querySelector)$/.test(fn))return null;
    return target(n);
  };
  const addAlias = (k,v) => {
    if (!k || !v) return;
    if(aliases.size >= 600 && !aliases.has(k)) { warn('DOM 别名索引预算超限'); return; }
    if (aliases.has(k) && aliases.get(k)!==v) { ambiguous.add(k); aliases.delete(k); }
    else if (!ambiguous.has(k)) aliases.set(k,v);
  };
  function pre(n) {
    if(--remainingNodes < 0) { warn('语法节点预算超限'); return; }
    if((ts.isParameter(n)||ts.isFunctionDeclaration(n)||ts.isClassDeclaration(n)||ts.isImportClause(n)||
        ts.isImportSpecifier(n)||ts.isNamespaceImport(n)||ts.isBindingElement(n))&&n.name&&ts.isIdentifier(n.name))aliasCount(n.name.text);
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
      aliasCount(n.name.text);
      const to=nativeListenerTarget(n.initializer);
      if(to && (n.parent.flags&ts.NodeFlags.Const))simpleConstAliases.set(n.name.text,to);
      addAlias(n.name.text,to);
      if(n.initializer && ts.isObjectLiteralExpression(n.initializer)) {
        for(const p of n.initializer.properties) if(ts.isPropertyAssignment(p)) addAlias(n.name.text+'.'+p.name.getText(sf),target(p.initializer));
      }
    }
    ts.forEachChild(n,pre);
  }
  pre(sf);
  const actionTarget=n=>{
    if(simpleAliasCounts.has('document')||simpleAliasCounts.has('window')||simpleAliasCounts.has('globalThis'))return null;
    const to=nativeListenerTarget(n);
    if(to)return to;
    const name=nameOf(n);
    return name&&simpleAliasCounts.get(name)===1?simpleConstAliases.get(name):null;
  };
  const actionBinding=(receiver,event,handler,n,current)=>{
    const to=actionTarget(receiver);
    if(!to||!['click','submit','change','input'].includes(event)||!handler)return;
    const row={target:to,event,owner:current.name,line:line(n.getStart(sf))};
    const handlerName=nameOf(handler);
    if(handlerName)row.handler=handlerName;
    else if(ts.isArrowFunction(handler)||ts.isFunctionExpression(handler)){
      row.handler_start=line(handler.getStart(sf));row.handler_end=line(Math.max(handler.getStart(sf),handler.end-1));
    }else return;
    if(remainingActions--<=0){warn('事件绑定索引达到预算');return;}
    actions.push(row);
  };
  const fieldKey=n=>{
    const word=n&&(ts.isIdentifier(n)||ts.isStringLiteralLike(n))?n.text:null;
    return word&&word.length<=80&&/^[A-Za-z_$][A-Za-z0-9_$-]*$/.test(word)&&
      !/(password|secret|token|cookie|authorization|api_?key|private_?key)/i.test(word)?word:null;
  };
  const hints=row=>(row.syntax_hints??={result_calls:[],fields:[],local_names:[],guard:false,calculation:false,pass_through:false,mutation:false});
  function bindLocal(row,name){
    if(!name||row.name==='<module>')return;
    if(ts.isIdentifier(name)){
      const h=hints(row);
      if(h.local_names.length<200&&!h.local_names.includes(name.text))h.local_names.push(name.text);
      else if(h.local_names.length>=200)h.scope_unknown=true;
    }else if(ts.isObjectBindingPattern(name)||ts.isArrayBindingPattern(name)){
      for(const e of name.elements)if(ts.isBindingElement(e))bindLocal(row,e.name);
    }
  }
  const scopeConsts=new Map();
  function markResult(root,row,field=null,seen=new Set(),depth=0){
    if(!root||depth>10||seen.size>200)return;
    if(seen.has(root))return;
    seen.add(root);
    const h=hints(row);
    if(ts.isCallExpression(root)){
      const name=nameOf(root.expression);
      if(name&&h.result_calls.length<100)h.result_calls.push({name,line:line(root.getStart(sf)),field});
    }
    if(ts.isObjectLiteralExpression(root)){
      for(const item of root.properties){
        if(ts.isPropertyAssignment(item)){
          const key=fieldKey(item.name);
          if(key&&h.fields.length<60&&!h.fields.includes(key))h.fields.push(key);
          markResult(item.initializer,row,key||field,seen,depth+1);
        }else if(ts.isShorthandPropertyAssignment(item)){
          const key=fieldKey(item.name);
          if(key&&h.fields.length<60&&!h.fields.includes(key))h.fields.push(key);
          markResult(item.name,row,key||field,seen,depth+1);
        }
      }
      return;
    }
    if(ts.isIdentifier(root)){
      const values=scopeConsts.get(row)||new Map(),entry=values.get(root.text);
      if(entry&&entry!==false)markResult(entry,row,field,seen,depth+1);
      return;
    }
    if(ts.isArrowFunction(root)||ts.isFunctionExpression(root)||ts.isFunctionDeclaration(root))return;
    ts.forEachChild(root,child=>markResult(child,row,field,seen,depth+1));
  }
  function syntax(n,row){
    if(ts.isVariableDeclaration(n))bindLocal(row,n.name);
    if(ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&(n.parent.flags&ts.NodeFlags.Const)&&n.initializer){
      const values=scopeConsts.get(row)||new Map();
      values.set(n.name.text,values.has(n.name.text)?false:n.initializer);scopeConsts.set(row,values);
    }
    if(ts.isReturnStatement(n)&&n.expression)markResult(n.expression,row);
    if(ts.isIfStatement(n)||ts.isConditionalExpression(n)||ts.isThrowStatement(n))hints(row).guard=true;
    if(ts.isBinaryExpression(n)){
      const op=n.operatorToken.kind;
      if([ts.SyntaxKind.EqualsEqualsToken,ts.SyntaxKind.EqualsEqualsEqualsToken,ts.SyntaxKind.ExclamationEqualsToken,
          ts.SyntaxKind.ExclamationEqualsEqualsToken,ts.SyntaxKind.LessThanToken,ts.SyntaxKind.GreaterThanToken,
          ts.SyntaxKind.LessThanEqualsToken,ts.SyntaxKind.GreaterThanEqualsToken].includes(op))hints(row).guard=true;
      if([ts.SyntaxKind.PlusToken,ts.SyntaxKind.MinusToken,ts.SyntaxKind.AsteriskToken,
          ts.SyntaxKind.SlashToken,ts.SyntaxKind.PercentToken].includes(op))hints(row).calculation=true;
      if(op>=ts.SyntaxKind.FirstAssignment&&op<=ts.SyntaxKind.LastAssignment&&
         (ts.isPropertyAccessExpression(n.left)||ts.isElementAccessExpression(n.left)))hints(row).mutation=true;
    }
  }
  function visit(n,current,prefix) {
    if(--remainingNodes < 0) { warn('语法节点预算超限'); return; }
    if (ts.isImportDeclaration(n) && ts.isStringLiteralLike(n.moduleSpecifier)) {
      const spec=n.moduleSpecifier.text, c=n.importClause;
      if(c&&!c.isTypeOnly) {
        if(c.name) imports.push({local:c.name.text,imported:'default',spec,line:line(n.getStart(sf))});
        if(c.namedBindings && ts.isNamespaceImport(c.namedBindings)) imports.push({local:c.namedBindings.name.text,imported:'*',spec,line:line(n.getStart(sf))});
        if(c.namedBindings && ts.isNamedImports(c.namedBindings)) for(const e of c.namedBindings.elements)
          if(!e.isTypeOnly)imports.push({local:e.name.text,imported:(e.propertyName||e.name).text,spec,line:line(n.getStart(sf))});
      }
    }
    if(ts.isExportDeclaration(n)&&!n.isTypeOnly) {
      if(n.exportClause&&ts.isNamedExports(n.exportClause)){
        for(const e of n.exportClause.elements){
          if(e.isTypeOnly)continue;
          if(!n.moduleSpecifier)explicitExports.push({local:(e.propertyName||e.name).text,as:e.name.text});
          else if(ts.isStringLiteralLike(n.moduleSpecifier)&&n.moduleSpecifier.text.startsWith('.')&&reexports.length<200)
            reexports.push({imported:(e.propertyName||e.name).text,exported:e.name.text,spec:n.moduleSpecifier.text,line:line(n.getStart(sf))});
          else warn('无法解析重复导出链');
        }
      }else if(n.moduleSpecifier)warn('动态或通配重导出未解析');
    }
    if(ts.isExportAssignment(n) && ts.isIdentifier(n.expression)) explicitExports.push({local:n.expression.text,as:'default'});
    if (ts.isClassDeclaration(n) || ts.isClassExpression(n)) {
      if(ts.isClassDeclaration(n)&&n.name)bindLocal(current,n.name);
      const c=n.name ? n.name.text : 'class@'+line(n.getStart(sf));
      ts.forEachChild(n,x=>visit(x,current,prefix+c+'.')); return;
    }
    const isFn=ts.isFunctionDeclaration(n)||ts.isFunctionExpression(n)||ts.isArrowFunction(n)||ts.isMethodDeclaration(n)||
      ts.isGetAccessorDeclaration(n)||ts.isSetAccessorDeclaration(n)||ts.isConstructorDeclaration(n);
    if(isFn && n.body) {
      if(ts.isFunctionDeclaration(n)&&n.name)bindLocal(current,n.name);
      if(--remainingSymbols < 0) { warn('符号预算超限'); return; }
      let local=n.name&&n.name.getText(sf);
      if((ts.isArrowFunction(n)||ts.isFunctionExpression(n)) && n.parent && (ts.isVariableDeclaration(n.parent)||ts.isPropertyAssignment(n.parent))) local=n.parent.name.getText(sf);
      if(ts.isConstructorDeclaration(n)) local='constructor';
      if(!local) local='callback@'+line(n.getStart(sf));
      let startNode=n, exportNode=n;
      if(n.parent && ts.isVariableDeclaration(n.parent)) {
        startNode=n.parent; exportNode=n.parent.parent && n.parent.parent.parent || n;
      }
      const row={name:prefix+local,local_name:local,start:line(startNode.getStart(sf)),end:line(Math.max(startNode.getStart(sf),n.end-1)),
        calls:[],targets:[],exported:[],parent:current.name};
      if(has(exportNode,ts.SyntaxKind.ExportKeyword)) row.exported.push(has(exportNode,ts.SyntaxKind.DefaultKeyword)?'default':local);
      rows.push(row);
      for(const arg of n.parameters||[])bindLocal(row,arg.name);
      if(ts.isArrowFunction(n)&&!ts.isBlock(n.body))markResult(n.body,row);
      if(ts.isArrowFunction(n)&&!ts.isBlock(n.body)&&ts.isCallExpression(n.body))hints(row).pass_through=true;
      if(ts.isBlock(n.body)&&n.body.statements.length===1&&ts.isReturnStatement(n.body.statements[0])&&
         n.body.statements[0].expression&&ts.isCallExpression(n.body.statements[0].expression))hints(row).pass_through=true;
      visit(n.body,row,prefix+local+'.'); return;
    }
    syntax(n,current);
    if(ts.isCallExpression(n)&&ts.isPropertyAccessExpression(n.expression)&&
       n.expression.name.text==='addEventListener'&&n.arguments.length>=2&&n.arguments.length<=3)
      actionBinding(n.expression.expression,literal(n.arguments[0]),n.arguments[1],n,current);
    if(ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.EqualsToken&&
       ts.isPropertyAccessExpression(n.left)&&['onclick','onsubmit','onchange','oninput'].includes(n.left.name.text))
      actionBinding(n.left.expression,n.left.name.text.slice(2),n.right,n,current);
    if(ts.isCallExpression(n) || ts.isNewExpression(n)) {
      const fn=nameOf(n.expression);
      if(fn) {
        if(--remainingCalls >= 0) current.calls.push({name:fn,line:line(n.getStart(sf))});
        else warn('调用边预算超限');
      } else current.dynamic=true;
      pushTarget(current,target(n));
      const http=httpLiteral(n);
      if(http){
        if(http.record && remainingRequests>0){remainingRequests--; (current.request_literals??=[]).push(http.record);}
        else {current.request_dynamic=true;if(http.record)warn('静态请求字面量预算超限');}
      }
    }
    if(ts.isIdentifier(n)||ts.isPropertyAccessExpression(n)) {
      const key=nameOf(n); if(key && aliases.has(key)) pushTarget(current,aliases.get(key));
    }
    if(ts.isElementAccessExpression(n)&&!literal(n.argumentExpression)) current.dynamic=true;
    ts.forEachChild(n,x=>visit(x,current,prefix));
  }
  visit(sf,rows[0],'');
  for(const e of explicitExports) for(const row of rows) if(row.name===e.local) row.exported.push(e.as);
  if(sf.parseDiagnostics.length) warnings.push('TypeScript parser reported syntax errors（语法错误）');
  if(ambiguous.size) warnings.push('DOM 别名存在歧义，已省略');
  if(imports.length>1200) warn('导入绑定预算超限');
  // Express candidates use only module-level syntax and explicit framework
  // imports. Imported application code is never required or executed.
  const ex={containers:[],imports:[],exports:[],mounts:[],routes:[],unknown:false};
  const exAliases=new Map(), bindCount=new Map();
  const count=k=>{if(k)bindCount.set(k,(bindCount.get(k)||0)+1);};
  const requireOf=n=>!bindCount.has('require') && n && ts.isCallExpression(n) && nameOf(n.expression)==='require' &&
    n.arguments.length===1 ? literal(n.arguments[0]) : null;
  const decls=sf.statements.flatMap(s=>ts.isVariableStatement(s)?Array.from(s.declarationList.declarations):[]);
  for(const d of decls) {
    if(ts.isIdentifier(d.name)) count(d.name.text);
    else if(ts.isObjectBindingPattern(d.name)) for(const e of d.name.elements) if(ts.isIdentifier(e.name)) count(e.name.text);
  }
  for(const s of sf.statements) {
    if((ts.isFunctionDeclaration(s)||ts.isClassDeclaration(s))&&s.name)count(s.name.text);
    if(ts.isImportDeclaration(s)&&s.importClause) {
      const c=s.importClause;
      if(c.name)count(c.name.text);
      if(c.namedBindings&&ts.isNamespaceImport(c.namedBindings)) count(c.namedBindings.name.text);
      if(c.namedBindings&&ts.isNamedImports(c.namedBindings))for(const e of c.namedBindings.elements)count(e.name.text);
    }
  }
  const bindImport=(local, spec, imported, pos)=>{
    if(bindCount.get(local)!==1)return;
    if(spec==='express'){
      if(imported==='default')exAliases.set(local,'express');
      if(imported==='*')exAliases.set(local,'express_namespace');
      if(imported==='Router')exAliases.set(local,'router');
    }else if(typeof spec==='string'&&spec.startsWith('.')){
      ex.imports.push({local,spec,imported,line:line(pos)});
    }
  };
  for(const s of sf.statements) {
    if(ts.isImportDeclaration(s)&&s.importClause&&!s.importClause.isTypeOnly) {
      const spec=literal(s.moduleSpecifier),c=s.importClause;
      if(c.name)bindImport(c.name.text,spec,'default',s.getStart(sf));
      if(c.namedBindings&&ts.isNamespaceImport(c.namedBindings))bindImport(c.namedBindings.name.text,spec,'*',s.getStart(sf));
      if(c.namedBindings&&ts.isNamedImports(c.namedBindings))for(const e of c.namedBindings.elements)
        if(!e.isTypeOnly)bindImport(e.name.text,spec,(e.propertyName||e.name).text,s.getStart(sf));
    }
  }
  for(const d of decls) {
    if(!(d.parent.flags&ts.NodeFlags.Const))continue;
    const init=d.initializer, spec=requireOf(init);
    if(spec&&ts.isIdentifier(d.name))bindImport(d.name.text,spec,spec==='express'?'default':'cjs',d.getStart(sf));
    if(spec&&ts.isObjectBindingPattern(d.name))for(const e of d.name.elements)
      if(ts.isIdentifier(e.name)&&!e.dotDotDotToken&&!e.initializer)
        bindImport(e.name.text,spec,e.propertyName?.text||e.name.text,d.getStart(sf));
  }
  const pushHint=(key,item)=>{
    if(remainingRouteHints<=0){ex.unknown=true;warn('Express 静态路由元数据达到预算');return;}
    remainingRouteHints--;
    ex[key].push(item);
  };
  for(const d of decls) {
    if(!ts.isIdentifier(d.name)||!d.initializer||!ts.isCallExpression(d.initializer))continue;
    const local=d.name.text, name=nameOf(d.initializer.expression)||'', alias=exAliases.get(name);
    const kind=alias==='express'?'Express':
      alias==='router'||(name.endsWith('.Router')&&['express','express_namespace'].includes(exAliases.get(name.slice(0,-7))))?'ExpressRouter':null;
    if(!kind)continue;
    if(!(d.parent.flags&ts.NodeFlags.Const)||bindCount.get(local)!==1){ex.unknown=true;continue;}
    pushHint('containers',{name:local,kind});
    const statement=d.parent.parent;
    if(has(statement,ts.SyntaxKind.ExportKeyword))pushHint('exports',{local,exported:local});
  }
  for(const e of explicitExports)pushHint('exports',{local:e.local,exported:e.as});
  // Include named handler exports for module-to-module route declarations.
  for(const row of rows) if(row.parent==='<module>'&&row.name===row.local_name)
    for(const name of row.exported)pushHint('exports',{local:row.name,exported:name});
  const exKnown=new Set(ex.containers.map(x=>x.name));
  for(const s of sf.statements) {
    if(!ts.isExpressionStatement(s))continue;
    const expr=s.expression;
    if(ts.isBinaryExpression(expr)&&expr.operatorToken.kind===ts.SyntaxKind.EqualsToken){
      const left=nameOf(expr.left)||'',right=nameOf(expr.right);
      if(right&&left==='module.exports')pushHint('exports',{local:right,exported:'cjs'});
      const named=left.match(/^(?:module\.)?exports\.([A-Za-z_$][A-Za-z0-9_$]*)$/);
      if(right&&named)pushHint('exports',{local:right,exported:named[1]});
      continue;
    }
    if(!ts.isCallExpression(expr)||!ts.isPropertyAccessExpression(expr.expression))continue;
    const owner=nameOf(expr.expression.expression), op=expr.expression.name.text, args=expr.arguments;
    if(!exKnown.has(owner))continue;
    const pos=line(expr.getStart(sf));
    if(op==='use'){
      if(args.length===1||args.length===2){
        const child=nameOf(args[args.length-1]), mount=args.length===1?'':literal(args[0]);
        if(child)pushHint('mounts',{owner,child,prefix:mount,line:pos});
        else if(args.length>1)ex.unknown=true;
      }else ex.unknown=true;
      continue;
    }
    if(op==='route'||op==='all'){ex.unknown=true;continue;}
    if(!methods.has(op.toUpperCase())||op!==op.toLowerCase())continue;
    // Multiple middlewares are not equivalent to a unique handler.
    const path=literal(args[0]), handler=args.length===2?args[1]:null;
    if(path===null||!handler){ex.unknown=true;continue;}
    const handlerName=nameOf(handler);
    if(handlerName)pushHint('routes',{owner,method:op.toUpperCase(),path,handler:handlerName,line:pos});
    else if(ts.isArrowFunction(handler)||ts.isFunctionExpression(handler))
      pushHint('routes',{owner,method:op.toUpperCase(),path,line:pos,
        handler_start:line(handler.getStart(sf)),handler_end:line(Math.max(handler.getStart(sf),handler.end-1))});
    else ex.unknown=true;
  }
  const jsBindings={aliases:[],instances:[],classes:[],class_fields:[],reexports,local_exports:explicitExports};
  for(const d of decls){
    if(!ts.isIdentifier(d.name)||bindCount.get(d.name.text)!==1||!(d.parent.flags&ts.NodeFlags.Const)||!d.initializer)continue;
    const local=d.name.text;
    if(ts.isNewExpression(d.initializer)){
      const ctor=nameOf(d.initializer.expression);
      if(ctor)jsBindings.instances.push({local,ctor,line:line(d.getStart(sf))});
    }else{
      const alias=nameOf(d.initializer);
      if(alias)jsBindings.aliases.push({local,alias,line:line(d.getStart(sf))});
    }
  }
  for(const c of sf.statements){
    if(!ts.isClassDeclaration(c)||!c.name||bindCount.get(c.name.text)!==1)continue;
    const cname=c.name.text;
    const exported=has(c,ts.SyntaxKind.ExportKeyword)?[has(c,ts.SyntaxKind.DefaultKeyword)?'default':cname]:[];
    for(const e of explicitExports)if(e.local===cname)exported.push(e.as);
    for(const e of ex.exports)if(e.local===cname)exported.push(e.exported);
    jsBindings.classes.push({name:cname,exported,line:line(c.getStart(sf))});
    const fieldWrites=new Map(),constructs=new Map();
    let dynamicWrite=false;
    const incr=k=>fieldWrites.set(k,(fieldWrites.get(k)||0)+1);
    function walkWrites(n){
      if(ts.isBinaryExpression(n)&&ts.isPropertyAccessExpression(n.left)&&
         n.left.expression.kind===ts.SyntaxKind.ThisKeyword&&n.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&
         n.operatorToken.kind<=ts.SyntaxKind.LastAssignment)incr(n.left.name.text);
      if(ts.isBinaryExpression(n)&&ts.isElementAccessExpression(n.left)&&n.left.expression.kind===ts.SyntaxKind.ThisKeyword&&
         n.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&n.operatorToken.kind<=ts.SyntaxKind.LastAssignment)dynamicWrite=true;
      if(ts.isCallExpression(n)&&['Object.assign','Reflect.set','Object.defineProperty'].includes(nameOf(n.expression))&&
         n.arguments[0]?.kind===ts.SyntaxKind.ThisKeyword)dynamicWrite=true;
      ts.forEachChild(n,walkWrites);
    }
    walkWrites(c);
    if(dynamicWrite){warn('动态实例属性写入，未猜测接收者');continue;}
    for(const member of c.members){
      if(ts.isPropertyDeclaration(member)&&ts.isIdentifier(member.name)&&member.initializer&&ts.isNewExpression(member.initializer)){
        const ctor=nameOf(member.initializer.expression);
        incr(member.name.text);if(ctor)constructs.set(member.name.text,{ctor,line:line(member.getStart(sf))});
      }
      if(!ts.isConstructorDeclaration(member)||!member.body)continue;
      for(const stmt of member.body.statements){
        if(!ts.isExpressionStatement(stmt)||!ts.isBinaryExpression(stmt.expression))continue;
        const expr=stmt.expression;
        if(expr.operatorToken.kind!==ts.SyntaxKind.EqualsToken||!ts.isPropertyAccessExpression(expr.left)||
           expr.left.expression.kind!==ts.SyntaxKind.ThisKeyword||!ts.isNewExpression(expr.right))continue;
        const ctor=nameOf(expr.right.expression);
        if(ctor)constructs.set(expr.left.name.text,{ctor,line:line(stmt.getStart(sf))});
      }
    }
    for(const [field,hint] of constructs)if(fieldWrites.get(field)===1)
      jsBindings.class_fields.push({class_name:cname,field,...hint});
  }
  for(const key of ['aliases','instances','classes','class_fields','reexports','local_exports']){
    if(jsBindings[key].length>200){jsBindings[key]=jsBindings[key].slice(0,200);warn('JS 接收者/别名索引达到预算');}
  }
  if(ex.imports.length>240) {ex.imports=ex.imports.slice(0,240);ex.unknown=true;}
  result.push({key:input.key,symbols:rows,imports:imports.slice(0,1200),warnings,express:ex,actions,js_bindings:jsBindings});
}
process.stdout.write(JSON.stringify(result));
"""


def _scan_js(items: list[dict]) -> tuple[dict[str, dict], list[str]]:
    if not items:
        return {}, []
    node = shutil.which("node")
    compiler = Path(__file__).resolve().parent.parent / "frontend" / "node_modules" / "typescript" / "lib" / "typescript.js"
    if not node or not compiler.is_file():
        return {}, ["本机未找到平台已安装的 TypeScript 解析器，JS/TS 符号和调用图未验证。"]
    # Drop Node preload/plugin environment variables; no cwd or project config supplied.
    allowed = {"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "LANG"}
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    try:
        result = subprocess.run([node, "-e", _TS_SCAN, str(compiler)], input=json.dumps(items, ensure_ascii=False).encode("utf-8"),
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20, env=env, cwd=compiler.parent,
                                check=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if len(result.stdout) > 12 * 1024 * 1024:
            raise ValueError("parser output exceeded budget")
        data = json.loads(result.stdout)
        return {row["key"]: row for row in data}, []
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return {}, ["TypeScript 语法解析器不可用或达到预算，已省略 JS/TS 调用图。"]



def _module_candidates(path: str, spec: str, is_python: bool, names: set[str]) -> list[str]:
    if not spec or len(spec) > 320 or "\\" in spec or ":" in spec or "\x00" in spec:
        return []
    dirname = posixpath.dirname(path)
    if is_python:
        leading = len(spec) - len(spec.lstrip("."))
        module = spec[leading:].replace(".", "/")
        directory = dirname
        for _ in range(max(0, leading - 1)):
            directory = posixpath.dirname(directory)
        base = posixpath.join(directory if leading else "", module)
        candidates = [base + ".py", posixpath.join(base, "__init__.py")]
        # \`import pkg.mod\` and src-layout packages are only resolved if unique.
        if not leading:
            candidates += [name for name in names if name.endswith("/" + base + ".py")]
    else:
        if not spec.startswith((".", "/")) or spec.startswith("//") or "?" in spec or "#" in spec:
            return []
        base = posixpath.normpath(spec.lstrip("/") if spec.startswith("/") else posixpath.join(dirname, spec))
        candidates = [base] + [base + ext for ext in sorted(_JS_EXTS)] + [posixpath.join(base, "index" + ext) for ext in sorted(_JS_EXTS)]
        # TS projects often use .js import specifiers for .ts source.
        suffix = PurePosixPath(base).suffix
        if suffix in {".js", ".mjs", ".cjs"}:
            candidates += [base[:-len(suffix)] + ext for ext in (".ts", ".tsx")]
    found = sorted(set(candidates) & names)
    return found


def _files_from_manifest(root: Path, manifest: dict) -> tuple[dict[str, str], list[str], tuple]:
    texts: dict[str, str] = {}
    warnings: list[str] = []
    fingerprint = []
    total = 0
    seen: set[str] = set()
    file_rows = manifest.get("files", [])
    if not isinstance(file_rows, list):
        return {}, ["缺少源码清单。"], ()
    for row in sorted((r for r in file_rows if isinstance(r, dict)), key=lambda r: str(r.get("path", ""))):
        name = row.get("path")
        if not isinstance(name, str):
            warnings.append("源码清单路径无效，已省略。")
            continue
        if PurePosixPath(name).suffix.lower() not in _SOURCE_EXTS:
            continue
        expected = row.get("sha256")
        size = row.get("size")
        if name in seen:
            warnings.append("源码清单路径重复：" + name)
            continue
        seen.add(name)
        if len(texts) >= MAX_SOURCE_FILES or total >= MAX_SOURCE_BYTES:
            warnings.append("源码索引超过文件数或字节预算，覆盖不完整。")
            break
        if not isinstance(size, int) or size < 0 or size > MAX_FILE_BYTES or size + total > MAX_SOURCE_BYTES:
            warnings.append("源码文件超过索引字节预算：" + name)
            continue
        if not isinstance(expected, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
            warnings.append("源码清单缺少 SHA-256：" + name)
            continue
        try:
            path = safe_source_path(root, name)
            with path.open("rb") as fh:
                content = fh.read(size + 1)
            if len(content) != size or sha256(content).hexdigest() != expected.lower():
                warnings.append("快照摘要不匹配：" + name)
                continue
            text = content.decode("utf-8-sig", errors="strict")
        except (OSError, ValueError, UnicodeError):
            warnings.append("无法安全读取 UTF-8 源码：" + name)
            continue
        total += len(content)
        texts[name] = text
        fingerprint.append((name, expected.lower(), len(content)))
    return texts, list(dict.fromkeys(warnings)), tuple(fingerprint)


def _make_symbol(project_id: str, revision: str, path: str, text: str, row: dict, language: str) -> Symbol | None:
    lines = text.splitlines()
    start, end = row.get("start"), row.get("end")
    if not isinstance(start, int) or not isinstance(end, int) or not 1 <= start <= end <= len(lines):
        return None
    snippet = "\n".join(lines[start - 1:end])
    name = row.get("name")
    if not isinstance(name, str) or not name or len(name) > 240:
        return None
    h = digest(snippet)
    return Symbol(stable_id("src", project_id, revision, path, name, start, end, h), path, name, start, end, h, language,
                  str(row.get("local_name") or name), list(row.get("calls") or [])[:MAX_CALLS], set(row.get("targets") or []),
                  list(dict.fromkeys(row.get("exported") or [])), bool(row.get("dynamic")), row.get("parent"),
                  str(row.get("parse_quality") or "static"), list(row.get("request_literals") or [])[:120],
                  bool(row.get("request_dynamic")), set(row.get("targets") or []), dict(row.get("syntax_hints") or {}))


def build_source_index(root: Path, manifest: dict) -> SourceIndex:
    """Verify immutable bytes then build/cache parser output scoped to snapshot."""
    project_id, revision = str(manifest["project_id"]), str(manifest["revision"])
    binding = str(manifest.get("source_binding", "unverified"))
    root = Path(root)
    texts, warnings, fingerprint = _files_from_manifest(root, manifest)
    try:
        parser_stamp = (Path(__file__).resolve().parent.parent / "frontend/node_modules/typescript/lib/typescript.js").stat().st_mtime_ns
    except OSError:
        parser_stamp = None
    key = (str(root.resolve()), project_id, revision, binding, PARSER_VERSION, parser_stamp, fingerprint, tuple(warnings))
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
        if cached is not None:
            _CACHE.move_to_end(key)
            return cached

    records: list[tuple[str, str, dict]] = []
    js: list[dict] = []
    markup: dict[str, _Markup] = {}
    aliases: dict[str, set[str]] = defaultdict(set)
    for name, txt in texts.items():
        ext = PurePosixPath(name).suffix.lower()
        if not txt.strip():
            continue
        if ext == ".py":
            records.append((name, "python", _scan_python(name, txt)))
        elif ext in _JS_EXTS:
            if ext in {".jsx", ".tsx"}:
                warnings.append("JSX/TSX 符号已尽可能索引，但组件模板及运行绑定覆盖不完整：" + name)
            if any(part in {"dist", "build"} for part in PurePosixPath(name).parts[:-1]):
                warnings.append("构建产物仅引用当前快照中的文件行号；未核实原始 source map：" + name)
            if max(map(len, txt.splitlines() or [""])) > 16000:
                warnings.append("压缩或生成文件未进行精确索引（缺少已核实的 source map）：" + name)
                continue
            js.append({"key": name, "path": name, "ext": ext, "text": txt, "offset": 0})
        elif ext in {".html", ".htm", ".vue"}:
            html = _Markup()
            try:
                html.feed(txt)
            except (ValueError, RecursionError):
                warnings.append("HTML 绑定无法解析：" + name)
            markup[name] = html
            for target, equivalent in html.aliases.items():
                aliases[target].update(equivalent)
            if ext == ".vue":
                warnings.append("已尽可能索引 Vue script 块，但 SFC 模板与编译 source map 覆盖不完整：" + name)
            for number, match in enumerate(re.finditer(r"(?is)<script\b([^>]*)>(.*?)</script\s*>", txt)):
                attrs, script = match.groups()
                if re.search(r"\bsrc\s*=", attrs, flags=re.I) or not script.strip():
                    continue
                type_match = re.search(r'\btype\s*=\s*["\']([^"\']+)["\']', attrs, flags=re.I)
                if type_match and type_match[1].lower() not in {"module", "text/javascript", "application/javascript"}:
                    continue
                lang = ".ts" if re.search(r'\blang\s*=\s*["\']ts["\']', attrs, flags=re.I) else ".js"
                js.append({"key": name + "::" + str(number), "path": name, "ext": lang, "text": script,
                           "offset": txt[:match.start(2)].count("\n")})

    parse_js, js_warnings = _scan_js(js)
    warnings.extend(js_warnings)
    for item in js:
        if item["key"] in parse_js:
            record = parse_js[item["key"]]
            records.append((item["path"], "typescript" if item["ext"] in {".ts", ".tsx"} else "javascript", record))

    symbols: dict[str, Symbol] = {}
    imports_by_file: dict[str, list[dict]] = defaultdict(list)
    express_metadata: dict[str, dict] = {}
    js_binding_metadata: dict[str, dict] = {}
    action_metadata: list[tuple[str, dict]] = []
    html_actions: list[tuple[str, int, str, str, str]] = []
    call_budget = MAX_CALLS
    for path, language, record in records:
        parse_bad = any("syntax" in str(w).lower() for w in record.get("warnings", []))
        for warning in record.get("warnings", []):
            warnings.append(path + ": " + str(warning))
        imports_by_file[path].extend(record.get("imports", []))
        if not parse_bad:
            action_metadata.extend((path, action) for action in record.get("actions", []))
        js_meta=record.get("js_bindings")
        if not parse_bad and path not in markup and isinstance(js_meta,dict):
            js_binding_metadata[path]=js_meta
        meta = record.get("express")
        if not parse_bad and path not in markup and meta and any(meta.get(k) for k in ("containers", "imports", "exports")):
            express_metadata[path] = meta
            imports_by_file[path].extend(dict(binding) for binding in meta["imports"])
            for exported in meta["exports"]:
                matches=[row for row in record.get("symbols",[]) if row.get("name")==exported["local"] and
                         row.get("parent")=="<module>"]
                if len(matches)==1:
                    matches[0].setdefault("exported",[]).append(exported["exported"])
        for row in record.get("symbols", []):
            if len(symbols) >= MAX_SYMBOLS:
                warnings.append("源码索引符号预算超限。")
                break
            if parse_bad:
                row["parse_quality"] = "heuristic"
            symbol = _make_symbol(project_id, revision, path, texts[path], row, language)
            if symbol is None:
                continue
            if len(symbol.calls) > call_budget:
                symbol.calls = symbol.calls[:max(call_budget, 0)]
                warnings.append("源码调用边索引预算超限。")
            call_budget -= len(symbol.calls)
            symbols[symbol.ref_id] = symbol

    # Classic scripts in the same HTML document can share the global namespace.
    # ES modules cannot; imported names are resolved only via explicit imports.
    script_peers: dict[str, set[str]] = defaultdict(set)
    for page, html in markup.items():
        global_scripts = {page}
        for spec, module in html.scripts:
            if not module:
                matches = _module_candidates(page, spec if spec.startswith((".", "/")) else "./" + spec, False, set(texts))
                if len(matches) == 1:
                    global_scripts.add(matches[0])
        for path in global_scripts:
            script_peers[path].update(global_scripts - {path})
        # A simple explicit inline handler names the target binding; do not parse/evaluate arbitrary expressions.
        for target, fn, event_line, event in html.handlers:
            matches = [s for s in symbols.values() if s.path in global_scripts and s.symbol == fn]
            if len(matches) == 1:
                matches[0].targets.add(target)
                matches[0].dom_targets_raw.add(target)
                if event in {"click","submit","change","input"}:
                    html_actions.append((page,event_line,target,event,matches[0].ref_id))
            elif matches:
                warnings.append("HTML 事件处理符号绑定存在歧义：" + page)

    by_path: dict[str, list[Symbol]] = defaultdict(list)
    for symbol in symbols.values():
        by_path[symbol.path].append(symbol)
        all_targets = set(symbol.targets)
        for target in tuple(all_targets):
            all_targets.update(aliases.get(target, set()))
        symbol.targets = all_targets

    def js_import_paths(path,name):
        parts=name.split(".")
        out=[]
        for binding in imports_by_file[path]:
            if binding.get("python") or binding.get("local")!=parts[0]:
                continue
            modules=_module_candidates(path,binding["spec"],False,set(by_path))
            if len(modules)!=1:
                continue
            exported=binding["imported"]
            if len(parts)>1:
                if exported not in {"*","cjs"}:continue
                exported=".".join(parts[1:])
            out.append((modules[0],exported))
        return list(dict.fromkeys(out))

    def js_export_targets(path,name,kind,trail=()):
        key=(path,name,kind)
        if len(trail)>=8 or key in trail:return []
        trail=trail+(key,)
        meta=js_binding_metadata.get(path,{})
        if kind=="class":
            found=[(path,c["name"]) for c in meta.get("classes",[]) if name in c["exported"]]
        else:
            found=[r.ref_id for r in by_path[path] if name in r.exported and r.parse_quality=="static"]
        for row in meta.get("reexports",[]):
            if row["exported"]!=name:continue
            modules=_module_candidates(path,row["spec"],False,set(by_path))
            if len(modules)==1:
                found.extend(js_export_targets(modules[0],row["imported"],kind,trail))
        for row in meta.get("local_exports",[]):
            if row["as"]==name:
                found.extend(js_local_targets(path,row["local"],kind,trail))
        return list(dict.fromkeys(found))

    def js_local_targets(path,name,kind,trail=()):
        key=(path,name,"local_"+kind)
        if len(trail)>=8 or key in trail:return []
        trail=trail+(key,)
        meta=js_binding_metadata.get(path,{})
        if kind=="class":
            found=[(path,c["name"]) for c in meta.get("classes",[]) if c["name"]==name]
        else:
            found=[r.ref_id for r in by_path[path] if r.symbol==name and r.parse_quality=="static"]
        for alias in meta.get("aliases",[]):
            if alias["local"]==name:
                found.extend(js_local_targets(path,alias["alias"],kind,trail))
        for dest,exported in js_import_paths(path,name):
            found.extend(js_export_targets(dest,exported,kind,trail))
        return list(dict.fromkeys(found))

    def js_instance(path,name,trail=()):
        key=(path,name)
        if len(trail)>=8 or key in trail:return []
        meta=js_binding_metadata.get(path,{})
        found=[]
        for row in meta.get("instances",[]):
            if row["local"]==name:
                found.extend(js_local_targets(path,row["ctor"],"class"))
        for alias in meta.get("aliases",[]):
            if alias["local"]==name:
                found.extend(js_instance(path,alias["alias"],trail+(key,)))
        return list(dict.fromkeys(found))

    def resolve(caller: Symbol, name: str) -> tuple[Symbol | None, str]:
        if not isinstance(name, str):
            return None, "direct_call"
        parts = name.split(".")
        if caller.language in {"javascript","typescript"}:
            # The same module variable can still be used by another function
            # when a single unrelated function shadows it with a parameter.
            # Scope-local declaration/parameter wins; do not guess a global.
            scoped=set(caller.syntax_hints.get("local_names",[]))
            if caller.syntax_hints.get("scope_unknown") is True:return None,"unresolved"
            if parts[0] in scoped and parts[0]!="this":
                nested=[r for r in by_path[caller.path] if len(parts)==1 and r.parent==caller.symbol and
                        r.local_name==name and r.parse_quality=="static"]
                if len(nested)==1:return nested[0],"direct_call"
                return None,"ambiguous" if len(nested)>1 else "unresolved"
            meta=js_binding_metadata.get(caller.path,{})
            classes=[]
            if len(parts)==2 and parts[0]!="this":
                classes=js_instance(caller.path,parts[0])
                if not classes:classes=js_local_targets(caller.path,parts[0],"class")
            elif len(parts)==3 and parts[0]=="this":
                cname=caller.symbol.split(".")[0]
                for f in meta.get("class_fields",[]):
                    if f["class_name"]==cname and f["field"]==parts[1]:
                        classes.extend(js_local_targets(caller.path,f["ctor"],"class"))
                classes=list(dict.fromkeys(classes))
            if classes:
                matches=[r for path,cls in classes for r in by_path[path] if r.symbol==cls+"."+parts[-1] and r.parse_quality=="static"]
                if len(classes)==1 and len(matches)==1:return matches[0],"constructed_receiver_call"
                return None,"ambiguous" if matches or len(classes)>1 else "unresolved"
            if any(a["local"]==name for a in meta.get("aliases",[])) or js_import_paths(caller.path,name):
                refs=js_local_targets(caller.path,name,"function")
                if len(refs)==1:return symbols[refs[0]],"import_alias_call"
                # Do not fall through to another same-named symbol when an
                # explicit import/alias could not be uniquely resolved.
                return None,"ambiguous" if refs else "unresolved_import"
        candidates: list[Symbol] = []
        same = by_path[caller.path]
        if len(parts) == 2 and parts[0] in {"this", "self", "cls"}:
            prefix = caller.symbol.rsplit(".", 1)[0] if "." in caller.symbol else ""
            candidates = [s for s in same if s.symbol == prefix + "." + parts[1]]
        elif len(parts) == 1:
            candidates = [s for s in same if s.symbol == name or (s.local_name == name and s.parent in {caller.symbol, caller.parent})]
        if len(candidates) == 1:
            return candidates[0], "direct_call"
        if len(candidates) > 1:
            return None, "ambiguous"
        imp = [i for i in imports_by_file[caller.path] if i.get("local") == parts[0]]
        if imp:
            found: list[Symbol] = []
            for binding in imp:
                modules = _module_candidates(caller.path, binding["spec"], bool(binding.get("python")), set(by_path))
                if len(modules) != 1:
                    continue
                imported = binding["imported"]
                if imported in {"*","cjs"} and len(parts) > 1:
                    imported = ".".join(parts[1:])
                elif len(parts) > 1:
                    continue
                found.extend(s for s in by_path[modules[0]]
                             if imported in s.exported or (binding.get("python") and s.symbol == imported))
            distinct = list({s.ref_id: s for s in found}.values())
            return (distinct[0], "import_call") if len(distinct) == 1 else (None, "ambiguous" if distinct else "unresolved_import")
        if len(parts) == 1:
            candidates = [s for peer in script_peers[caller.path] for s in by_path[peer] if s.symbol == name]
            if len(candidates) == 1:
                return candidates[0], "global_script_call"
            if len(candidates) > 1:
                return None, "ambiguous"
        return None, "unresolved"

    edges = []
    seen_edges: set[tuple] = set()
    for caller in symbols.values():
        if caller.parse_quality != "static":
            continue
        for call in caller.calls:
            callee, relation = resolve(caller, call.get("name", ""))
            if callee is None:
                if relation in {"ambiguous", "unresolved_import"}:
                    caller.dynamic = True
                continue
            if callee.parse_quality != "static":
                continue
            key_edge = (caller.ref_id, callee.ref_id, call.get("line"), relation)
            if key_edge in seen_edges:
                continue
            seen_edges.add(key_edge)
            edges.append({"edge_id": stable_id("edge", project_id, revision, *key_edge),
                          "from_ref_id": caller.ref_id, "to_ref_id": callee.ref_id,
                          "from_symbol": caller.symbol, "to_symbol": callee.symbol,
                          "relation": relation, "basis": "static", "path": caller.path, "line": call.get("line"),"call_name":call.get("name")})
    module_edges = []
    module_seen = set()
    for path in sorted(set(imports_by_file)|set(js_binding_metadata)):
        bindings=imports_by_file[path]
        from_modules = [s for s in by_path[path] if s.symbol == "<module>" and s.parse_quality == "static"]
        for item in [*bindings,*[{"spec":r["spec"],"line":r["line"]} for r in
                     js_binding_metadata.get(path,{}).get("reexports",[])]]:
            line = item.get("line")
            if type(line) is not int:
                continue
            origins = [s for s in from_modules if s.start_line <= line <= s.end_line]
            paths = _module_candidates(path, item["spec"], bool(item.get("python")), set(by_path))
            if len(paths) != 1 or len(origins) != 1:
                continue
            destination = [s for s in by_path[paths[0]] if s.symbol == "<module>" and s.parse_quality == "static"]
            if len(destination) != 1:
                continue
            origin, imported = origins[0], destination[0]
            key_edge = (origin.ref_id, imported.ref_id, line, "module_import")
            if key_edge in module_seen:
                continue
            module_seen.add(key_edge)
            module_edges.append({"edge_id": stable_id("edge", project_id, revision, *key_edge),
                "from_ref_id": origin.ref_id, "to_ref_id": imported.ref_id,
                "from_symbol": origin.symbol, "to_symbol": imported.symbol, "relation": "module_import",
                "basis": "static", "path": origin.path, "line": line})
            if len(module_edges) >= 2000:
                warnings.append("模块导入关系达到预算，检测可能不完整。")
                break
        if len(module_edges) >= 2000:
            break
    # Event registration and handler execution are different things. Keep
    # registration sites, handler references and DOM targets explicitly separate.
    action_bindings = []
    verified_hashes={path: expected for path, expected, _size in fingerprint}
    seen_actions = set()
    def add_action(path, line, target, event, handler, owner=None):
        if handler is None or handler.parse_quality != "static" or type(line) is not int or not 1 <= line <= len(texts[path].splitlines()):
            return
        if owner is not None and not owner.start_line <= line <= owner.end_line:
            return
        targets = aliases.get(target,set()) | {target}
        for item in sorted(targets):
            key = path, line, item, event, handler.ref_id
            if key in seen_actions:
                continue
            seen_actions.add(key)
            action_bindings.append({"binding_id":stable_id("action_binding",project_id,revision,*key),
                "target":item,"event":event,"handler_ref_id":handler.ref_id,
                "declaration_path":path,"declaration_line":line,"declaration_ref_id":owner.ref_id if owner else None,
                "declaration_file_sha256":verified_hashes.get(path),"handler_snippet_hash":handler.snippet_hash,
                "basis":"static_event_registration","candidate_only":True})
            if len(action_bindings)>=1600:
                break
    for path, action in action_metadata:
        if len(action_bindings)>=1600:
            warnings.append("DOM 操作绑定达到预算。");break
        line = action.get("line")
        if type(line) is not int:
            continue
        owners = [r for r in by_path[path] if r.symbol==action.get("owner") and
                  r.start_line<=line<=r.end_line and r.parse_quality=="static"]
        if len(owners)!=1:
            continue
        owner=owners[0]
        if "handler" in action:
            handler, why = resolve(owner,action["handler"])
            candidates = [handler] if handler else []
        else:
            candidates = [r for r in by_path[path] if r.parent==owner.symbol and
                          r.start_line==action.get("handler_start") and r.end_line==action.get("handler_end")]
        if len(candidates)==1:
            add_action(path,line,action["target"],action["event"],candidates[0],owner)
        else:
            warnings.append("事件处理函数的静态目标未知或有歧义。")
    for path, line, target, event, ref_id in html_actions:
        if len(action_bindings)>=1600:
            warnings.append("DOM 操作绑定达到预算。");break
        add_action(path,line,target,event,symbols.get(ref_id))
    result = SourceIndex(project_id, revision, binding, texts, symbols, edges, list(dict.fromkeys(warnings)),
                         dict(aliases), not warnings, module_edges, express_metadata,
                         {path: expected for path, expected, _size in fingerprint}, action_bindings)
    with _CACHE_LOCK:
        _CACHE[key] = result
        _CACHE.move_to_end(key)
        while len(_CACHE) > 6:
            _CACHE.popitem(last=False)
    return result


def source_ref(index: SourceIndex, symbol: Symbol, *, reason: str, evidence_ids: list[str] | None = None,
               case_ids: list[str] | None = None, basis: str = "static", kind: str = "candidate") -> dict:
    return {"ref_id": symbol.ref_id, "project_id": index.project_id, "revision": index.revision,
            "path": symbol.path, "symbol": symbol.symbol, "start_line": symbol.start_line, "end_line": symbol.end_line,
            "snippet_hash": symbol.snippet_hash, "reason": reason, "evidence_ids": list(dict.fromkeys(evidence_ids or [])),
            "case_ids": list(dict.fromkeys(case_ids or [])), "kind": kind,
            "basis": basis if symbol.parse_quality == "static" else "heuristic", "candidate_only": True}
