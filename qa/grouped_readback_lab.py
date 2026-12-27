"""Public synthetic V4 grouped operation fixture, not an owner application.

Actual loopback HTTP, an intentionally wrong-key write variant, and an
independent read-only SQLite transaction for both key groups. Only synthetic
IDs/values; no auth cookies, native form, external network or user data.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import sqlite3
import threading

from shipready.independent_readback import KeySnapshotGroup, KeyedSnapshot, new_snapshot_id
from shipready.observation_contract import digest

KEYS=("fixture-K","fixture-K2")
KEY_DIGESTS=tuple(digest(k) for k in KEYS)


def logical_id(value: int) -> str:
    if type(value) is not int or value<1:raise ValueError("synthetic row ID")
    return digest({"synthetic_row":value})


def grouped_reader(path: Path, calls: list):
    """One read transaction/statement, not two independent count queries."""
    def read(keys):
        calls.append(keys)
        if keys!=KEY_DIGESTS:raise ValueError("fixture key binding")
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
            db.execute("BEGIN")
            # Both groups come from the same SQLite readonly SELECT snapshot.
            rows=db.execute("SELECT intent,id FROM task WHERE intent IN (?,?) ORDER BY id",KEYS).fetchall()
            sid=new_snapshot_id()
            db.commit()
        return KeyedSnapshot(sid,tuple(KeySnapshotGroup(sid,k,tuple(logical_id(ident) for label,ident in rows if label==key))
                                      for key,k in zip(KEYS,keys)))
    return read


HTML="""<!doctype html><meta charset="utf-8">
<button type="button" data-testid="same">Same</button>
<button type="button" data-testid="other">Other</button>
<button type="button" data-testid="detail">Detail</button>
<output data-testid="state">ready</output>
<script>
const out=document.querySelector('[data-testid=state]');
async function create(intent){
 out.textContent='pending-create';
 let r=await fetch('/create',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({intent})});
 let j=await r.json();out.textContent='created-'+String(j.id);
}
document.querySelector('[data-testid=same]').onclick=()=>create('fixture-K');
document.querySelector('[data-testid=other]').onclick=()=>create('fixture-K2');
document.querySelector('[data-testid=detail]').onclick=async()=>{out.textContent='pending-detail';let r=await fetch('/detail');let j=await r.json();out.textContent='detail-'+String(j.id)};
</script>"""


@contextmanager
def grouped_lab(path: Path, variant="A"):
    if variant not in {"A","B","C"}:raise ValueError("fixture variant")
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE task(id INTEGER PRIMARY KEY AUTOINCREMENT,intent TEXT NOT NULL)")
        db.commit()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def reply(self,value,status=200,mime="application/json"):
            raw=value.encode() if isinstance(value,str) else json.dumps(value).encode()
            self.send_response(status);self.send_header("Content-Type",mime);self.send_header("Content-Length",str(len(raw)))
            self.end_headers()
            try:self.wfile.write(raw)
            except (BrokenPipeError,ConnectionResetError):pass
        def do_GET(self):
            if self.path=="/":return self.reply(HTML,mime="text/html; charset=utf-8")
            if self.path!="/detail":return self.reply({},404)
            with closing(sqlite3.connect(path)) as db:
                row=db.execute("SELECT id FROM task WHERE intent=? ORDER BY id LIMIT 1",(KEYS[0],)).fetchone()
            return self.reply({"id":row[0]} if row else {},200 if row else 404)
        def do_POST(self):
            if self.path!="/create":return self.reply({},404)
            try:
                size=int(self.headers.get("content-length","0"))
                if not 0<size<=128:raise ValueError
                body=json.loads(self.rfile.read(size))
                label=body["intent"]
                if set(body)!={"intent"} or label not in KEYS:raise ValueError
            except (TypeError,KeyError,ValueError):return self.reply({},400)
            with closing(sqlite3.connect(path)) as db:
                db.execute("BEGIN IMMEDIATE")
                existing=db.execute("SELECT id FROM task WHERE intent=? ORDER BY id LIMIT 1",(label,)).fetchone()
                if existing:
                    ident=existing[0]
                else:
                    # B wrong key assignment: total still two after K2,
                    # but both belong to K. Independent groups catch this.
                    actual=KEYS[0] if variant=="B" and label==KEYS[1] else label
                    ident=db.execute("INSERT INTO task(intent) VALUES (?)",(actual,)).lastrowid
                db.commit()
            self.reply({"id":ident},200)
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    server.daemon_threads=True
    worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    try:yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown();server.server_close();worker.join(4)
        if worker.is_alive():raise RuntimeError("synthetic fixture did not close")
