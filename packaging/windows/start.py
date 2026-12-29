import os, sys, socket, threading, webbrowser, time, pathlib, traceback
root = pathlib.Path(__file__).resolve().parent
os.chdir(root)
log = open(root / 'startup.log', 'w', encoding='utf-8', buffering=1)
sys.stdout = sys.stderr = log
try:
    os.environ['PATH'] = str(root/'lib/playwright/driver') + os.pathsep + os.environ.get('PATH','')
    for key in ('ProgramFiles(x86)', 'ProgramFiles'):
        edge = pathlib.Path(os.environ.get(key, '')) / 'Microsoft/Edge/Application/msedge.exe'
        if edge.is_file():
            os.environ.setdefault('VERITYGATE_CHROMIUM_EXECUTABLE', str(edge))
            break
    import uvicorn
    from veritygate.api import app
    with socket.socket() as sock:
        try:
            sock.bind(('127.0.0.1',7860))
        except OSError:
            sock.bind(('127.0.0.1',0))
        port = sock.getsockname()[1]
        (root/'address.txt').write_text('http://127.0.0.1:%d/' % port, encoding='ascii')
        server = uvicorn.Server(uvicorn.Config(app,host='127.0.0.1',port=port))
        def watch():
            while not server.started:
                time.sleep(.1)
            if '--test' not in sys.argv:
                webbrowser.open('http://127.0.0.1:%d/' % port)
            sys.stdin.readline()
            server.should_exit = True
        threading.Thread(target=watch,daemon=True).start()
        server.run(sockets=[sock])
        if not server.started:
            sys.exit(1)
except Exception:
    traceback.print_exc()
    sys.exit(1)
