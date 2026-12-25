"""Worker: bounded queue executing gateway submissions; fail-closed at capacity."""
from __future__ import annotations
import queue, threading
from .errors import CapacityError

class Worker:
    def __init__(self, gateway, max_queue: int = 1000):
        self.gateway = gateway
        self._q: queue.Queue = queue.Queue(maxsize=max_queue)
        self._thread: threading.Thread | None = None
        self.results: list = []
        self._stop = threading.Event()
    def submit(self, *args, **kwargs):
        try:
            self._q.put_nowait((args, kwargs))
        except queue.Full as e:
            raise CapacityError("worker queue full; fail-closed refusal") from e
    def _run(self):
        while not self._stop.is_set():
            try:
                args, kwargs = self._q.get(timeout=0.1)
            except queue.Empty:
                continue
            self.results.append(self.gateway.submit(*args, **kwargs))
            self._q.task_done()
    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
    def stop(self, timeout: float = 5.0):
        self._q.join()
        self._stop.set()
        if self._thread: self._thread.join(timeout=timeout)
