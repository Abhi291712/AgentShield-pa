"""Traceability: tag a test with the control IDs it exercises (see tools/controls.py).
tools/gen_coverage.py turns passing tests into coverage rows."""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'src'))


def covers(*controls):
    def deco(fn):
        fn._covers = controls
        return fn
    return deco
