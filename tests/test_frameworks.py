"""Framework mapping must stay truthful: known IDs only, full coverage of the Top 10 lists, and every
mapped control backed by a tagged test. See tools/frameworks.py."""
import importlib, pathlib, sys, unittest
from covers import covers

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import frameworks as F
from controls import CONTROLS


def tagged_controls():
    """Control IDs tagged by any test method in tests/ (static scan, does not run the tests)."""
    tags = set()
    for path in (ROOT / 'tests').glob('test_*.py'):
        if path.stem == 'test_frameworks': continue
        mod = importlib.import_module(path.stem)
        for obj in vars(mod).values():
            if isinstance(obj, type) and issubclass(obj, unittest.TestCase):
                for name in dir(obj):
                    if name.startswith('test'): tags.update(getattr(getattr(obj, name), '_covers', ()))
    return tags


class FrameworkMapping(unittest.TestCase):
    @covers('GOV-05')
    def test_only_catalogued_framework_ids_are_used(self):
        for t in F.THREATS:
            for key, catalogue in F.CATALOGUES.items():
                unknown = set(t[key]) - set(catalogue)
                self.assertFalse(unknown, '%s uses unknown %s IDs %s' % (t['id'], key, sorted(unknown)))

    @covers('GOV-05')
    def test_every_top10_and_stride_item_is_mapped_or_explained(self):
        for key in ('stride', 'llm', 'asi'):
            for item in F.CATALOGUES[key]:
                mapped = any(item in t[key] for t in F.THREATS)
                self.assertTrue(mapped or F.NOT_ADDRESSED.get(item), '%s is neither mapped nor explained' % item)
                self.assertFalse(mapped and item in F.NOT_ADDRESSED, '%s is mapped but also listed as not addressed' % item)

    @covers('GOV-05')
    def test_every_catalogued_atlas_and_nist_item_is_used(self):
        for key in ('atlas', 'nist'):
            for item in F.CATALOGUES[key]:
                self.assertTrue(any(item in t[key] for t in F.THREATS), '%s is catalogued but never mapped' % item)

    @covers('GOV-05')
    def test_threats_name_real_controls_backed_by_tagged_tests(self):
        known, tagged = {c[0] for c in CONTROLS}, tagged_controls()
        ids = [t['id'] for t in F.THREATS]
        self.assertEqual(len(ids), len(set(ids)), 'duplicate threat IDs')
        for t in F.THREATS:
            self.assertTrue(t['controls'], '%s has no controls' % t['id'])
            self.assertFalse(set(t['controls']) - known, '%s names unknown controls' % t['id'])
            self.assertFalse(set(t['controls']) - tagged, '%s relies on controls with no tagged test' % t['id'])

    @covers('GOV-05')
    def test_every_threat_states_residual_risk_and_a_stride_category(self):
        for t in F.THREATS:
            self.assertGreater(len(t['residual'].strip()), 20, '%s must state its residual risk' % t['id'])
            self.assertTrue(t['stride'], '%s needs a STRIDE category' % t['id'])

    @covers('GOV-05')
    def test_mapping_rejects_invented_ids(self):
        bad = dict(F.THREATS[0], llm=['LLM11'])
        self.assertTrue(set(bad['llm']) - set(F.OWASP_LLM), 'an invented ID must be detectable')


if __name__ == '__main__': unittest.main()
