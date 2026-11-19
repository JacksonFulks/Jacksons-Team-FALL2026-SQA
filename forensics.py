"""Opt-in, value-redacted execution evidence for the SQA parser methods.

Set SQA_FORENSICS_LOG to a JSONL filename before running the parser. Logging
failures never change parser behavior. This is diagnostic evidence, not a
tamper-proof audit trail. Recursive calls of the same method are summarized
by the outer call, keeping records bounded for nested YAML documents.
"""

from contextvars import ContextVar
from datetime import datetime, timezone
from functools import wraps
import inspect
import json
import os
from pathlib import Path
from threading import Lock
from time import perf_counter
from uuid import uuid4


_active_methods = ContextVar("sqa_active_methods", default=())
_process_run_id = uuid4().hex
_write_lock = Lock()


def _summary(value):
    """Never call repr/str on application values, or walk their contents."""
    result = {"type": type(value).__name__}
    if type(value) in (str, bytes, list, tuple, dict, set, frozenset):
        result["length"] = len(value)
    return result


class _Trace:
    def __init__(self, function, args, kwargs):
        self.method = function.__name__
        self.path = os.environ.get("SQA_FORENSICS_LOG")
        self.enabled = bool(self.path) and self.method not in _active_methods.get()
        self.started = perf_counter()
        self.base = {
            "run_id": os.environ.get("SQA_RUN_ID") or _process_run_id,
            "call_id": uuid4().hex,
            "method": self.method,
            "pid": os.getpid(),
        }
        if self.enabled:
            self.emit("start", args=[_summary(arg) for arg in args],
                      kwargs=[_summary(value) for value in kwargs.values()])

    def emit(self, event, **details):
        if not self.enabled:
            return
        record = dict(self.base, event=event,
                      timestamp_utc=datetime.now(timezone.utc).isoformat(),
                      **details)
        if event != "start":
            record["duration_ms"] = round((perf_counter() - self.started) * 1000, 3)
        try:
            target = Path(self.path)
            with _write_lock:
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("a", encoding="utf-8") as output:
                    output.write(json.dumps(record, sort_keys=True) + "\n")
        except (OSError, ValueError):
            # Diagnostic storage must not turn successful parsing into failure.
            pass

    def enter(self):
        return _active_methods.set(_active_methods.get() + (self.method,))


class _TracedGenerator:
    """Forward the generator protocol while auditing actual iteration."""

    def __init__(self, generator, trace):
        self.generator = generator
        self.trace = trace
        self.yielded = 0
        self.finished = False

    def __iter__(self):
        return self

    def __next__(self):
        return self._advance(self.generator.__next__)

    def send(self, value):
        return self._advance(self.generator.send, value)

    def throw(self, *args):
        return self._advance(self.generator.throw, *args)

    def _advance(self, operation, *args):
        token = self.trace.enter()
        try:
            value = operation(*args)
        except StopIteration as stop:
            if not self.finished:
                self.trace.emit("return", result=_summary(stop.value),
                                yielded_count=self.yielded, outcome="exhausted")
                self.finished = True
            raise
        except BaseException as error:
            if not self.finished:
                self.trace.emit("error", exception_type=type(error).__name__,
                                yielded_count=self.yielded)
                self.finished = True
            raise
        else:
            self.yielded += 1
            return value
        finally:
            _active_methods.reset(token)

    def close(self):
        token = self.trace.enter()
        try:
            result = self.generator.close()
        except BaseException as error:
            if not self.finished:
                self.trace.emit("error", exception_type=type(error).__name__,
                                yielded_count=self.yielded)
                self.finished = True
            raise
        else:
            if not self.finished:
                self.trace.emit("return", result=_summary(result),
                                yielded_count=self.yielded, outcome="closed")
                self.finished = True
            return result
        finally:
            _active_methods.reset(token)


def forensic(function):
    """Audit a function without exposing arguments, results, or error messages."""
    if inspect.isgeneratorfunction(function):
        @wraps(function)
        def generator_wrapper(*args, **kwargs):
            trace = _Trace(function, args, kwargs)
            return (yield from _TracedGenerator(function(*args, **kwargs), trace))
        return generator_wrapper

    @wraps(function)
    def wrapper(*args, **kwargs):
        trace = _Trace(function, args, kwargs)
        token = trace.enter()
        try:
            result = function(*args, **kwargs)
        except BaseException as error:
            trace.emit("error", exception_type=type(error).__name__)
            raise
        else:
            trace.emit("return", result=_summary(result))
            return result
        finally:
            _active_methods.reset(token)
    return wrapper
