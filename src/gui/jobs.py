"""
Background analysis jobs for the GUI -- one at a time.

POST /api/demo and /api/analyze start a job and return its id at once; the
browser polls GET /api/jobs/<id> for the stage the pipeline has reached.
Only one job runs at a time (that keeps the audit log's hash chain
consistent, as the old request lock did); a second start raises `Busy`,
which the server answers with 409 instead of blocking.

The stage names are whatever `work` reports through its `progress`
callback (the service reports "load", then the pipeline reports decide /
audit / explain / remember / report). Progress is only recorded here; it
never reaches the analysis.
"""

import secrets
import threading
from collections import OrderedDict
from contextlib import contextmanager
from typing import Callable, Optional


class Busy(Exception):
    """Another job is still running."""


class JobRunner:
    def __init__(self, keep: int = 20):
        self.keep = keep
        self._lock = threading.Lock()
        self._jobs: "OrderedDict[str, dict]" = OrderedDict()
        self._threads: dict[str, threading.Thread] = {}
        self._busy = False
        self._running: Optional[str] = None
        self._kind: Optional[str] = None     # what holds the runner (job kind, or e.g. "verify")

    @property
    def busy(self) -> bool:
        with self._lock:
            return self._busy

    @property
    def busy_kind(self) -> Optional[str]:
        with self._lock:
            return self._kind if self._busy else None

    def start(self, kind: str, work: Callable[[Callable[[str], None]], dict],
              cleanup: Optional[Callable[[], None]] = None) -> str:
        with self._lock:
            if self._busy:
                raise Busy(f"a {self._kind or 'analysis'} job is already running")
            self._busy = True
            self._kind = kind
            job_id = secrets.token_hex(6)
            self._running = job_id
            self._jobs[job_id] = {"job_id": job_id, "kind": kind, "stage": None, "stages": [],
                                  "done": False, "error": None, "result": None,
                                  "failed_stage": None}

        def progress(stage: str) -> None:
            with self._lock:
                job = self._jobs.get(job_id)
                if job is not None:
                    job["stage"] = stage
                    job["stages"].append(stage)

        def run() -> None:
            result, error = None, None
            try:
                result = work(progress)
            except BaseException as exc:  # reported to the UI, never swallowed; BaseException too, or busy would stick
                error = f"{type(exc).__name__}: {exc}"
            finally:
                if cleanup is not None:
                    try:
                        cleanup()
                    except BaseException:
                        pass
                with self._lock:
                    job = self._jobs.get(job_id)
                    if job is not None:
                        failed = job["stage"] if error else None
                        job.update(done=True, error=error, result=result, failed_stage=failed)
                    self._busy = False
                    self._kind = None
                    self._running = None
                    self._evict()

        thread = threading.Thread(target=run, name=f"job-{job_id}", daemon=True)
        self._threads[job_id] = thread
        thread.start()
        return job_id

    @contextmanager
    def exclusive(self, kind: str = "verify"):
        """Hold the runner for short work that must not overlap a job (audit
        log verify / tamper demo read the log a job appends to). Raises Busy
        while a job runs; while held, start() raises Busy."""
        with self._lock:
            if self._busy:
                raise Busy(f"a {self._kind or 'analysis'} job is already running")
            self._busy = True
            self._kind = kind
        try:
            yield
        finally:
            with self._lock:
                self._busy = False
                self._kind = None

    def _evict(self) -> None:
        finished = [jid for jid, job in self._jobs.items() if job["done"]]
        for jid in finished[:max(0, len(finished) - self.keep)]:
            del self._jobs[jid]
            self._threads.pop(jid, None)

    def running(self) -> Optional[dict]:
        """Status of the job still running, or None (lets a reloaded page resume)."""
        with self._lock:
            job_id = self._running
        return self.status(job_id) if job_id else None

    def status(self, job_id: str) -> Optional[dict]:
        with self._lock:
            job = self._jobs.get(job_id)
            return None if job is None else {**job, "stages": list(job["stages"])}

    def wait(self, job_id: str, timeout: float = 30) -> Optional[dict]:
        thread = self._threads.get(job_id)
        if thread is not None:
            thread.join(timeout)
        return self.status(job_id)
