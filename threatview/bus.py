"""In-process pub/sub: every connected browser (SSE) gets an 'update' event the moment data changes."""
import queue, threading, json
_subs = set(); _lock = threading.Lock()
def subscribe():
    q = queue.Queue(maxsize=50)
    with _lock: _subs.add(q)
    return q
def unsubscribe(q):
    with _lock: _subs.discard(q)
def publish(kind="update", **data):
    msg = json.dumps(dict(type=kind, **data))
    with _lock:
        for q in list(_subs):
            try: q.put_nowait(msg)
            except queue.Full: pass
