"""Worker: bounded queue executing gateway submissions; fail-closed at capacity.

W-01: a gateway exception must not kill the worker thread silently, must
not skip ``task_done`` (which hung ``stop()`` on ``q.join()`` forever),
and ``stop()`` itself is bounded by its timeout.
"""
from __future__ import annotations
import logging, queue, threading, time
from .errors import CapacityError

log = logging.getLogger(__name__)

class Worker:
    def __init__(self, gateway, max_queue: int = 1000):
        self.gateway = gateway
        self._q: queue.Queue = queue.Queue(maxsize=max_queue)
        self._thread: threading.Thread | None = None
        self.results: list = []
        # Exceptions raised by gateway.submit, in order. Kept (not just
        # logged) so callers/tests can observe failures; a failed item
        # produces no entry in ``results``.
        self.errors: list[BaseException] = []
        self._stop = threading.Event()
        self._accepting = threading.Event()
    def submit(self, *args, **kwargs):
        if self._thread is not None and not self._accepting.is_set():
            raise CapacityError("worker stopped; fail-closed refusal")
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
            try:
                self.results.append(self.gateway.submit(*args, **kwargs))
            except Exception as e:  # gateway failure: record, keep serving
                self.errors.append(e)
                log.exception("worker: gateway.submit raised; item dropped, worker continues")
            finally:
                self._q.task_done()
    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._accepting.set()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="uaoxxx-worker")
        self._thread.start()
    def stop(self, timeout: float = 5.0) -> bool:
        """Drain queued work for at most ``timeout`` seconds.

        Returns True if the queue drained and the thread exited, False if
        the timeout expired (e.g. gateway.submit is blocked); never hangs
        past roughly ``timeout``. The thread is a daemon, so a False
        return does not block process exit either.
        """
        self._accepting.clear()
        deadline = time.monotonic() + max(timeout, 0.0)
        while self._q.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        drained = self._q.unfinished_tasks == 0
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=max(deadline - time.monotonic(), 0.0))
            drained = drained and not self._thread.is_alive()
        return drained
