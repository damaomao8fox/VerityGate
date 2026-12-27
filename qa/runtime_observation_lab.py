"""Disposable synthetic observation fixture; never a real owner project.

Actual loopback HTTP/browser requests and a separate read-only SQLite
observer. Race release follows explicit request and render-ack barriers,
not a guessed delay. No personal data, auth state, or external endpoint.
"""
from __future__ import annotations

from contextlib import contextmanager, closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
import json
import sqlite3
import threading


def row_digest(key, row_id):
    return sha256(f"synthetic-row:{key}:{row_id}".encode()).hexdigest()


def snapshot(path: Path, key: str) -> dict:
    # Real independent state observation: separate read-only connection,
    # no call to the tested application's create or read handlers.
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        rows=db.execute("SELECT id FROM task WHERE intent=? ORDER BY id",(key,)).fetchall()
    identities=[row_digest(key,r[0]) for r in rows]
    return {"record_count":len(rows),"record_digests":identities,
            "state":"READY" if rows else "ABSENT","value_digest":None}


def _race_html(variant,termination):
    return """<!doctype html><meta charset="utf-8"><main>
<button type="button" data-testid="choose-a">A</button>
<button type="button" data-testid="choose-b">B</button>
<output data-testid="selected">none</output><output data-testid="reading">none</output>
<output data-testid="ready">idle</output><output data-testid="settled">pending</output>
<output data-testid="old-outcome">pending</output></main>
<script>
const variant=VARIANT, termination=TERMINATION;
const box=id=>document.querySelector('[data-testid='+id+']');
let active='none', oldController=null, terminal=0;
async function choose(entity){
 active=entity; box('selected').textContent=entity;
 const controller=new AbortController(); let timer;
 if(entity==='A'){
   oldController=controller;
   if(termination==='timeout')timer=setTimeout(()=>controller.abort(),1500);
   fetch('/barrier?entity=A').then(r=>r.json()).then(()=>{
     box('ready').textContent='ready-A';
   });
 } else if(termination==='cancel' && oldController)oldController.abort();
 let outcome='completed';
 try {
  const response=await fetch('/metric?entity='+entity,{signal:controller.signal});
  const value=await response.json();
  if(variant==='B'||active===entity)box('reading').textContent=value.entity;
 } catch(e) { outcome='aborted'; }
 finally {
  if(timer)clearTimeout(timer);
  if(entity==='A')box('old-outcome').textContent=outcome;
  await fetch('/ack?entity='+entity+'&outcome='+outcome);
  terminal++;
  // Both actual request consumers have reached terminal acknowledgement.
  // Two render frames are the fixture's predeclared stable observation
  // boundary; no tester sleeps/retries until a convenient PASS appears.
  if(terminal===2)requestAnimationFrame(()=>requestAnimationFrame(()=>box('settled').textContent='stable'));
 }
}
box('choose-a').onclick=()=>choose('A');box('choose-b').onclick=()=>choose('B');
</script>""".replace("VARIANT",json.dumps(variant)).replace("TERMINATION",json.dumps(termination))


_SAVE_HTML="""<!doctype html><meta charset="utf-8"><button type="button" data-testid="save">Save</button>
<output data-testid="status">waiting</output><output data-testid="saved-id">none</output>
<script>
document.querySelector('[data-testid=save]').onclick=async()=>{
 const response=await fetch('/create',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({intent:'persist'})});
 const result=await response.json();
 document.querySelector('[data-testid=saved-id]').textContent=String(result.id);
 document.querySelector('[data-testid=status]').textContent='saved';
};
</script>"""
_RECORD_HTML="""<!doctype html><meta charset="utf-8"><output data-testid="count">loading</output>
<output data-testid="record-id">loading</output><output data-testid="loaded">waiting</output>
<script>
fetch('/records/persist').then(r=>r.json()).then(record=>{
 document.querySelector('[data-testid=count]').textContent=String(record.count);
 document.querySelector('[data-testid=record-id]').textContent=record.id===null?'none':String(record.id);
 document.querySelector('[data-testid=loaded]').textContent='loaded';
});
</script>"""


class Lab:
    def __init__(self,path: Path, *, variant="A", family="race", termination="normal"):
        if variant not in {"A","B","C"} or family not in {"race","persist","repeat"} or termination not in {"normal","cancel","timeout"}:
            raise ValueError("FIXTURE_MODE_INVALID")
        self.path=path;self.variant=variant;self.family=family;self.termination=termination
        self.arrived={x:threading.Event() for x in "AB"}
        self.released={x:threading.Event() for x in "AB"}
        self.acked={x:threading.Event() for x in "AB"}
        self.outcomes={}
        self.request_order=[]
        self.ack_order=[]
        self.audit_lock=threading.Lock()
        self.write_arrived=threading.Event()
        self.allow_write=threading.Event()
        self.write_intents=[]
        if family!="race":
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE IF NOT EXISTS task(id INTEGER PRIMARY KEY AUTOINCREMENT,intent TEXT NOT NULL)")
                db.commit()

    def handler(self):
        lab=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def reply(self,data,status=200,mime="application/json"):
                raw=data.encode("utf-8") if isinstance(data,str) else json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type",mime)
                self.send_header("Content-Length",str(len(raw)))
                self.end_headers()
                try:self.wfile.write(raw);self.wfile.flush()
                except (BrokenPipeError,ConnectionResetError):pass
            def do_GET(self):
                parsed=urlsplit(self.path)
                args=parse_qs(parsed.query)
                if parsed.path=="/health":return self.reply({"status":"ok"})
                if lab.family=="race":
                    if parsed.path=="/":
                        self.reply(_race_html(lab.variant,lab.termination),mime="text/html; charset=utf-8");return
                    entity=args.get("entity",[""])[0]
                    if entity not in lab.arrived:return self.reply({},404)
                    if parsed.path=="/metric":
                        with lab.audit_lock:lab.request_order.append(entity)
                        lab.arrived[entity].set()
                        if not lab.released[entity].wait(8):return self.reply({},503)
                        return self.reply({"entity":entity})
                    if parsed.path=="/barrier":
                        if not lab.arrived[entity].wait(8):return self.reply({},503)
                        return self.reply({"ready":True})
                    if parsed.path=="/ack":
                        state=args.get("outcome",[""])[0]
                        if state not in {"completed","aborted"}:return self.reply({},400)
                        with lab.audit_lock:
                            lab.outcomes[entity]=state;lab.ack_order.append(entity)
                        lab.acked[entity].set()
                        return self.reply({"received":True})
                if parsed.path=="/":return self.reply(_SAVE_HTML,mime="text/html; charset=utf-8")
                if parsed.path=="/records":return self.reply(_RECORD_HTML,mime="text/html; charset=utf-8")
                if parsed.path in {"/records/persist","/records/dedup","/records/new"}:
                    key=parsed.path.rsplit("/",1)[1]
                    with closing(sqlite3.connect(lab.path)) as db:
                        found=db.execute("SELECT id FROM task WHERE intent=? ORDER BY id",(key,)).fetchall()
                    return self.reply({"count":len(found),"id":found[0][0] if found else None})
                self.reply({},404)
            def do_POST(self):
                if lab.family=="race" or self.path!="/create":return self.reply({},404)
                try:
                    size=int(self.headers.get("Content-Length","0"))
                    if not 0<size<=256:raise ValueError
                    body=json.loads(self.rfile.read(size))
                    key=body["intent"]
                    if set(body)!={"intent"} or key not in {"persist","dedup","new"}:raise ValueError
                except (ValueError,KeyError,TypeError):return self.reply({},400)
                with lab.audit_lock:lab.write_intents.append(key)
                lab.write_arrived.set()
                if not lab.allow_write.wait(8):return self.reply({},503)
                if lab.family=="persist" and lab.variant=="B":
                    # Deliberate fake success with no persistent write.
                    return self.reply({"id":1})
                with closing(sqlite3.connect(lab.path)) as db:
                    db.execute("BEGIN IMMEDIATE")
                    existing=db.execute("SELECT id FROM task WHERE intent=? ORDER BY id LIMIT 1",(key,)).fetchone()
                    if existing and not (lab.family=="repeat" and lab.variant=="B"):
                        ident=existing[0]
                    else:
                        ident=db.execute("INSERT INTO task(intent) VALUES (?)",(key,)).lastrowid
                    db.commit()
                return self.reply({"id":ident})
        return Handler

    def release_all(self):
        for e in self.released.values():e.set()
        self.allow_write.set()


@contextmanager
def running_lab(lab: Lab):
    server=ThreadingHTTPServer(("127.0.0.1",0),lab.handler())
    server.daemon_threads=True
    worker=threading.Thread(target=server.serve_forever,daemon=True)
    worker.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        lab.release_all()
        server.shutdown();server.server_close();worker.join(5)
        if worker.is_alive():raise RuntimeError("synthetic lab did not stop")
