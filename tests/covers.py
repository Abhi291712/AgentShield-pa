"""Traceability: tag a test with the guide sections it exercises. tools/gen_coverage.py turns passing tests into coverage rows."""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'src'))


def covers(*sections):
    def deco(fn):
        fn._covers = sections
        return fn
    return deco
