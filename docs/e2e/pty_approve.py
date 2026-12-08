import os, pty, select, sys, time
choice = sys.argv[1]
env = {**os.environ, "PYTHONPATH": os.environ["PYTHONPATH"]}
pid, fd = pty.fork()
if pid == 0:
    os.execvpe(sys.executable, [sys.executable, "-m", "mcpwarden_gate", "approve", "--policy", "gateway-inbox.toml", "--once"], env)
buf = b""; sent = False; t0 = time.time()
while time.time() - t0 < 30:
    r, _, _ = select.select([fd], [], [], 0.5)
    if r:
        try: d = os.read(fd, 4096)
        except OSError: break
        if not d: break
        buf += d
    if not sent and (b"[g]" in buf or b"grant" in buf.lower()) and time.time() - t0 > 2.5:
        os.write(fd, (choice + "\n").encode()); sent = True
    try:
        p, _ = os.waitpid(pid, os.WNOHANG)
        if p: break
    except ChildProcessError: break
time.sleep(0.5)
try:
    while select.select([fd], [], [], 0.2)[0]: buf += os.read(fd, 4096)
except OSError: pass
sys.stdout.write(buf.decode("utf-8", "replace"))
