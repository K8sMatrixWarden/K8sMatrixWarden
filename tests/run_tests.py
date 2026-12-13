"""
Zero-dependency test runner (for machines without pytest).

Runs every `test_*` function in this directory. It stands in a small `pytest` module covering only what
the tests use (raises, fixture, mark.parametrize, mark.skipif, tmp_path, monkeypatch, capsys), even when
real pytest is installed, so there is one behaviour to trust. `python -m pytest` still works as usual.
"""
import contextlib
import importlib
import inspect
import io
import os
import pathlib
import re
import sys
import tempfile
import traceback
import types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)


class _Info:
    """Enough of pytest's ExceptionInfo for `with pytest.raises(X) as e:` then `e.value`."""
    value = None


@contextlib.contextmanager
def _raises(exc, match=None):
    info = _Info()
    try:
        yield info
    except exc as caught:
        info.value = caught
        if match and not re.search(match, str(caught)):
            raise AssertionError(f"{caught!r} does not match {match!r}")
        return
    except Exception as other:  # wrong exception type
        raise AssertionError(f"expected {exc}, got {type(other)}: {other}")
    raise AssertionError(f"expected {exc} to be raised, nothing was")


def _mark(key, value):
    def apply(fn):
        fn.__dict__.setdefault(key, []).append(value)
        return fn
    return apply


def _fixture(fn=None, **_):
    def apply(f):
        f._fixture = True
        return f
    return apply(fn) if fn else apply


def _skipif(condition, reason=""):
    apply = _mark("_skip", reason) if condition else (lambda fn: fn)
    apply.skip = reason if condition else None          # for a module-level `pytestmark =`
    return apply


def _parametrize(names, cases):
    return _mark("_params", ([n.strip() for n in names.split(",")], list(cases)))


class _MonkeyPatch:
    def __init__(self):
        self._undo = []

    def setattr(self, obj, name, value=None):
        if isinstance(obj, str):                        # setattr("module.attribute", value)
            (path, _, attr), value = obj.rpartition("."), name
            obj, name = importlib.import_module(path), attr
        old = getattr(obj, name)
        self._undo.append(lambda: setattr(obj, name, old))
        setattr(obj, name, value)

    def setenv(self, name, value):
        self._env(name, value)

    def delenv(self, name, raising=True):
        if raising and name not in os.environ:
            raise KeyError(name)
        self._env(name, None)

    def _env(self, name, value):
        def put(v):
            os.environ.pop(name, None) if v is None else os.environ.__setitem__(name, v)
        old = os.environ.get(name)
        self._undo.append(lambda: put(old))
        put(value)

    def undo(self):
        while self._undo:
            self._undo.pop()()


class _Capsys:
    def __init__(self):
        self.out, self.err = io.StringIO(), io.StringIO()

    def readouterr(self):
        got = types.SimpleNamespace(out=self.out.getvalue(), err=self.err.getvalue())
        for stream in (self.out, self.err):
            stream.seek(0)
            stream.truncate()
        return got


shim = types.ModuleType("pytest")
shim.raises = _raises
shim.fixture = _fixture
shim.mark = types.SimpleNamespace(skipif=_skipif, parametrize=_parametrize)
sys.modules["pytest"] = shim


def _cases(fn):
    """(label suffix, keyword arguments) for each parametrized case; one empty case otherwise."""
    cases = [("", {})]
    for names, values in getattr(fn, "_params", []):
        cases = [(f"{label}[{i}]", {**kw, **dict(zip(names, v if len(names) > 1 else (v,)))})
                 for label, kw in cases for i, v in enumerate(values)]
    return cases


def _run(mod, fn, kwargs):
    """Call a test with the fixtures its signature asks for."""
    patch, capsys, cleanups = _MonkeyPatch(), _Capsys(), []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            for name in inspect.signature(fn).parameters:
                if name in kwargs:
                    continue
                if name == "tmp_path":
                    kwargs[name] = pathlib.Path(tmp)
                elif name == "monkeypatch":
                    kwargs[name] = patch
                elif name == "capsys":
                    kwargs[name] = capsys
                else:
                    value = getattr(mod, name)()
                    if inspect.isgenerator(value):          # `yield` fixture: finish it afterwards
                        cleanups.append(value)
                        value = next(value)
                    kwargs[name] = value
            capture = "capsys" in kwargs
            with contextlib.redirect_stdout(capsys.out) if capture else contextlib.nullcontext():
                with contextlib.redirect_stderr(capsys.err) if capture else contextlib.nullcontext():
                    fn(**kwargs)
        finally:
            for gen in cleanups:
                next(gen, None)
            patch.undo()


def main() -> int:
    modules = [f[:-3] for f in os.listdir(HERE)
               if f.startswith("test_") and f.endswith(".py")]
    passed = skipped = 0
    failures = []
    for modname in sorted(modules):
        mod = importlib.import_module(f"tests.{modname}")
        module_skip = getattr(getattr(mod, "pytestmark", None), "skip", None)
        for name in sorted(dir(mod)):
            fn = getattr(mod, name)
            if not name.startswith("test_") or not callable(fn):
                continue
            for suffix, kwargs in _cases(fn):
                label = f"{modname}::{name}{suffix}"
                if module_skip is not None or hasattr(fn, "_skip"):
                    skipped += 1
                    print(f"  SKIP  {label} , {module_skip or fn._skip[0]}")
                    continue
                try:
                    _run(mod, fn, kwargs)
                    passed += 1
                    print(f"  PASS  {label}")
                except Exception as exc:
                    failures.append((label, exc))
                    print(f"  FAIL  {label} , {exc}")
    print(f"\n{passed} passed, {len(failures)} failed, {skipped} skipped")
    if failures:
        print("\n--- failure detail ---")
        for label, exc in failures:
            print(f"\n{label}")
            traceback.print_exception(type(exc), exc, exc.__traceback__)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
