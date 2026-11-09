"""JobRunner: one background analysis at a time, stage reporting, cleanup."""

import threading

import pytest

from crosslayer.gui.jobs import Busy, JobRunner


def test_job_reports_stages_in_order_and_result():
    runner = JobRunner()

    def work(progress):
        for s in ("load", "decide", "report"):
            progress(s)
        return {"run_id": "current"}

    st = runner.wait(runner.start("demo", work))
    assert st["stages"] == ["load", "decide", "report"] and st["stage"] == "report"
    assert st["done"] is True and st["error"] is None and st["result"] == {"run_id": "current"}
    assert st["kind"] == "demo" and len(st["job_id"]) == 12


def test_second_start_while_busy_raises_busy():
    runner = JobRunner()
    gate = threading.Event()
    first = runner.start("demo", lambda p: gate.wait(5) and {})
    assert runner.busy is True
    with pytest.raises(Busy):
        runner.start("demo", lambda p: {})
    gate.set()
    runner.wait(first)
    assert runner.busy is False


def test_failed_job_frees_runner_and_runs_cleanup():
    runner = JobRunner()
    cleaned = []
    st = runner.wait(runner.start("analyze", lambda p: 1 / 0, cleanup=lambda: cleaned.append(1)))
    assert st["done"] and st["error"].startswith("ZeroDivisionError") and cleaned == [1]
    assert st["result"] is None
    assert runner.wait(runner.start("demo", lambda p: {}))["error"] is None


def test_cleanup_runs_on_success_too():
    runner = JobRunner()
    cleaned = []
    runner.wait(runner.start("demo", lambda p: {}, cleanup=lambda: cleaned.append(1)))
    assert cleaned == [1]


def test_status_of_unknown_or_evicted_job_is_none():
    runner = JobRunner(keep=2)
    ids = [runner.wait(runner.start("demo", lambda p: {}))["job_id"] for _ in range(3)]
    assert runner.status(ids[0]) is None and runner.status(ids[2]) is not None
    assert runner.status("nope") is None


def test_status_while_running_shows_current_stage():
    runner = JobRunner()
    reached, gate = threading.Event(), threading.Event()

    def work(progress):
        progress("decide")
        reached.set()
        gate.wait(5)
        return {}

    jid = runner.start("demo", work)
    reached.wait(5)
    st = runner.status(jid)
    assert st["stage"] == "decide" and st["done"] is False
    st["stages"].append("tamper")                       # a copy: callers can't corrupt the record
    assert runner.status(jid)["stages"] == ["decide"]
    gate.set()
    runner.wait(jid)


def test_busy_cleared_after_base_exception():
    class Stop(BaseException):
        pass

    runner = JobRunner()

    def work(progress):
        progress("decide")
        raise Stop("halt")
    job = runner.wait(runner.start("demo", work))
    assert job["done"] and job["error"].startswith("Stop") and job["failed_stage"] == "decide"
    assert runner.busy is False


def test_failed_stage_none_on_success():
    runner = JobRunner()
    job = runner.wait(runner.start("demo", lambda progress: (progress("decide"), {})[1]))
    assert job["error"] is None and job["failed_stage"] is None


def test_exclusive_blocks_start_and_is_refused_while_busy():
    runner = JobRunner()
    with runner.exclusive():
        with pytest.raises(Busy):
            runner.start("demo", lambda progress: {})
    gate = threading.Event()
    jid = runner.start("demo", lambda progress: gate.wait(10) and {})
    with pytest.raises(Busy):
        with runner.exclusive():
            pass
    gate.set()
    runner.wait(jid)
    with runner.exclusive():
        pass
