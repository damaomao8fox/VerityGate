"""Bounded, syntax-only call candidates for explicit Python receivers.

A locally constructed class is not proof of runtime dispatch (factories,
dependency injection, monkeypatching and inheritance remain unknown).
Imported project code is never run.
"""
from __future__ import annotations

import ast
from collections import Counter, defaultdict
from dataclasses import dataclass

from .source_index import _module_candidates, stable_id

_MAX_SCOPE_NODES = 100_000
_MAX_EDGES = 1200
_MAX_HOPS = 6


def _name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        if len(parts) >= 8:
            return None
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join([node.id, *reversed(parts)])


def _assign(stmt):
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        return stmt.targets[0], stmt.value
    if isinstance(stmt, ast.AnnAssign):
        return stmt.target, stmt.value
    return None, None


def _scope_counts(body, args=()):
    counts = Counter(args)
    stack = list(body)
    visited = 0
    while stack and visited < _MAX_SCOPE_NODES:
        node = stack.pop()
        visited += 1
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            counts[node.name] += 1
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, (ast.ImportFrom, ast.Import)):
            for a in node.names:
                counts[a.asname or a.name.split(".")[0]] += 1
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            counts[node.id] += 1
        stack.extend(ast.iter_child_nodes(node))
    return counts if not stack else None


def _args(fn):
    a = fn.args
    return [n.arg for n in [*a.posonlyargs, *a.args, *a.kwonlyargs,
                            *([a.vararg] if a.vararg else []), *([a.kwarg] if a.kwarg else [])]]


@dataclass
class _Module:
    path: str
    tree: ast.Module
    counts: Counter
    imports: dict
    assignments: dict
    classes: dict
    functions: dict


def build_receiver_edges(index):
    """Return explicit import/receiver candidates, with bounded omissions.

    Only uniquely bound lexical imports and direct constructor assignments are
    considered. Runtime-injected receivers, reassignment and shadowing are
    deliberately excluded.
    """
    modules = {}
    issues = []
    available = {path for path in index.texts if path.endswith(".py")}
    symbols_by_path = defaultdict(list)
    for sym in index.symbols.values():
        if sym.parse_quality == "static" and sym.language == "python":
            symbols_by_path[sym.path].append(sym)

    def modules_for(path, spec):
        return _module_candidates(path, spec,True,available)

    def exact_function(path, qualified, node):
        matches = [s for s in symbols_by_path[path] if s.symbol == qualified and
                   s.start_line <= node.lineno <= s.end_line == node.end_lineno]
        return matches[0] if len(matches) == 1 else None

    for path in sorted(available):
        try:
            tree = ast.parse(index.texts[path], filename=path)
        except (SyntaxError, ValueError, RecursionError):
            continue
        counts = _scope_counts(tree.body)
        if counts is None:
            issues.append("Python 接收者作用域达到预算，未推测调用关系。")
            continue
        imports, assignments, classes, functions = {}, {}, {}, {}
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for a in stmt.names:
                    alias = a.asname or a.name
                    if counts[alias.split(".")[0]] != 1:
                        continue
                    found = modules_for(path, a.name)
                    if len(found) == 1:
                        imports[alias] = (found[0], None)
            elif isinstance(stmt, ast.ImportFrom):
                spec = "." * stmt.level + (stmt.module or "")
                for a in stmt.names:
                    alias = a.asname or a.name
                    if counts[alias] != 1 or a.name == "*":
                        continue
                    parent = modules_for(path, spec)
                    child_spec = spec + ("" if spec.endswith(".") else ".") + a.name
                    children = modules_for(path, child_spec)
                    # A module may expose both a same-name object and a
                    # submodule; the second pass detects competing bindings.
                    imports[alias] = (tuple(parent), a.name, tuple(children))
            elif isinstance(stmt, ast.ClassDef) and counts[stmt.name] == 1:
                classes[stmt.name] = stmt
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and counts[stmt.name] == 1:
                ref = exact_function(path, stmt.name, stmt)
                if ref:
                    functions[stmt.name] = ref
            else:
                t, val = _assign(stmt)
                if isinstance(t, ast.Name) and counts[t.id] == 1 and isinstance(val,ast.Call):
                    assignments[t.id] = (stmt.lineno, _name(val.func))
        modules[path] = _Module(path, tree, counts, imports, assignments, classes, functions)

    def imported(m, name):
        # Longest explicit namespace alias; never infer a missing module by
        # searching similarly named files outside this resolved import.
        options = [k for k in m.imports if name == k or name.startswith(k+".")]
        if not options:
            return None
        alias = max(options,key=len)
        value=m.imports[alias]
        trail=name[len(alias):].lstrip(".")
        if len(value) == 2:
            return (value[0], trail) if trail else None
        parents, member, children=value
        parent=modules.get(parents[0]) if len(parents)==1 else None
        defined=parent is not None and parent.counts[member]>0
        if children and not defined and len(children)==1 and trail:
            return children[0],trail
        if defined and not children:
            return parent.path, member + ("."+trail if trail else "")
        if not children and len(parents)==1:
            return parents[0],member + ("."+trail if trail else "")
        return None

    def resolve(path,name,kind,trail=()):
        if not name or len(trail)>=_MAX_HOPS or (path,name) in trail:
            return None
        m=modules.get(path)
        if not m:
            return None
        if kind=="class" and name in m.classes:
            return m.path,name
        if kind=="function" and name in m.functions:
            return m.functions[name]
        nxt=imported(m,name)
        return resolve(*nxt,kind,trail+((path,name),)) if nxt else None

    attr_bindings={}
    methods={}
    for m in modules.values():
        for cname,node in m.classes.items():
            fns=[f for f in node.body if isinstance(f,(ast.FunctionDef,ast.AsyncFunctionDef))]
            counts=Counter(f.name for f in fns)
            for fn in fns:
                if counts[fn.name]!=1:
                    continue
                ref=exact_function(m.path,cname+"."+fn.name,fn)
                if ref:
                    methods[(m.path,cname,fn.name)]=ref
            init_rows=[fn for fn in fns if fn.name=="__init__"]
            if len(init_rows)!=1:
                continue
            init=init_rows[0]
            positional=[*init.args.posonlyargs,*init.args.args]
            if not positional:
                continue
            receiver=positional[0].arg
            attribute_counts=Counter()
            # Reject direct reassignment anywhere in the same class. Dynamic
            # writes via setattr/inheritance are outside this model.
            for fn in fns:
                argv=[*fn.args.posonlyargs,*fn.args.args]
                if not argv:
                    continue
                ident=argv[0].arg
                for a in ast.walk(fn):
                    if isinstance(a,ast.Attribute) and isinstance(a.value,ast.Name) and a.value.id==ident and isinstance(a.ctx,(ast.Store,ast.Del)):
                        attribute_counts[a.attr]+=1
            for stmt in init.body:
                target,value=_assign(stmt)
                if isinstance(target,ast.Attribute) and isinstance(target.value,ast.Name) and target.value.id==receiver and (
                        attribute_counts[target.attr]==1 and isinstance(value,ast.Call)):
                    klass=resolve(m.path,_name(value.func),"class")
                    if klass:
                        attr_bindings[(m.path,cname,target.attr)]=(klass,stmt.lineno)

    result=[]
    blocked=[]
    seen=set()
    existing={(e["from_ref_id"],e["to_ref_id"],e["line"]) for e in index.edges}
    def edge(caller,callee,line,relation,decl_line=None,decl_path=None):
        if callee is None:
            return
        key=caller.ref_id,callee.ref_id,line
        if key in existing or key in seen or len(result)>=_MAX_EDGES:
            return
        seen.add(key)
        result.append({"edge_id":stable_id("edge",index.project_id,index.revision,*key,relation),
            "from_ref_id":caller.ref_id,"to_ref_id":callee.ref_id,"from_symbol":caller.symbol,
            "to_symbol":callee.symbol,"relation":relation,"basis":"static","path":caller.path,"line":line,
            "receiver_declaration_line":decl_line,"receiver_declaration_path":decl_path,"candidate_only":True})

    def local_info(fn):
        counts=_scope_counts(fn.body,_args(fn))
        if counts is None:
            return None,{}
        local={}
        for stmt in fn.body:
            target,value=_assign(stmt)
            if isinstance(target,ast.Name) and counts[target.id]==1 and isinstance(value,ast.Call):
                local[target.id]=(stmt.lineno,_name(value.func))
        return counts,local

    for m in modules.values():
        work=[]
        for name,fn in m.functions.items():
            ast_fn=next((n for n in m.tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name==name),None)
            if ast_fn:
                work.append((None,ast_fn,fn))
        for cname,node in m.classes.items():
            for fn in node.body:
                if isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)):
                    sym=methods.get((m.path,cname,fn.name))
                    if sym:
                        work.append((cname,fn,sym))
        for cname,fn,caller in work:
            counts,local=local_info(fn)
            if counts is None:
                issues.append("Python 局部接收者解析达到预算。")
                continue
            args=[*fn.args.posonlyargs,*fn.args.args]
            this=args[0].arg if cname and args else None
            for call in caller.calls:
                name,line=call.get("name"),call.get("line")
                if not isinstance(name,str) or type(line) is not int or not caller.start_line<=line<=caller.end_line:
                    continue
                parts=name.split(".")
                root=parts[0]
                if root in counts and root!=this:
                    # Existing global import matches can be invalidated by a
                    # parameter or local variable shadowing the global name.
                    if counts[root]>0:
                        blocked.append((caller.ref_id,line,name))
                    if len(parts)==2 and root in local:
                        decl,ctor=local[root]
                        if decl<line and ctor and ctor.split(".")[0] not in counts:
                            klass=resolve(m.path,ctor,"class")
                            if klass:
                                edge(caller,methods.get((*klass,parts[1])),line,"constructed_receiver_call",decl,m.path)
                    continue
                if this and len(parts)==3 and root==this:
                    match=attr_bindings.get((m.path,cname,parts[1]))
                    if match:
                        klass,decl=match
                        edge(caller,methods.get((*klass,parts[2])),line,"constructed_receiver_call",decl,m.path)
                    else:
                        issues.append("存在运行时注入或未知的实例属性接收者；未猜测服务/仓储调用。")
                    continue
                if len(parts)==2 and root in m.assignments and root not in counts:
                    decl,ctor=m.assignments[root]
                    klass=resolve(m.path,ctor,"class")
                    if klass:
                        edge(caller,methods.get((*klass,parts[1])),line,"constructed_receiver_call",decl,m.path)
                    continue
                if root not in counts:
                    target=resolve(m.path,name,"function")
                    if target:
                        edge(caller,target,line,"import_alias_call")
                if len(result)>=_MAX_EDGES:
                    break
            if len(result)>=_MAX_EDGES:
                break
        if len(result)>=_MAX_EDGES:
            issues.append("显式接收者调用边达到预算。")
            break
    # blocked is informational; callers must not turn a scope shadow into a
    # globally resolved import. Existing edges are checked against local
    # declarations in source_index before graph collection.
    return result,list(dict.fromkeys(issues)),blocked
