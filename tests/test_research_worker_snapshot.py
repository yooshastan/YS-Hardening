import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from research_worker_snapshot import parse, delta

E = "bd658504-a68d-4b2d-9a42-4748c34927c1"
def sample(up=100,hb=99,metrics="12 1 0 3",epoch=E):
    return parse(f"{epoch}\n{up}\n{hb}\n{metrics}\n")

class WorkerSnapshotTest(unittest.TestCase):
    def test_valid_delta(self):
        self.assertEqual(delta(sample(),sample(160,159,"19 2 1 5")),
                         {"device_interval_seconds":60,"attempts":7,"busy":1,"errors":1,"elapsed_seconds":2})
    def test_zero_delta(self):
        self.assertEqual(delta(sample(),sample(160,159))["attempts"],0)
    def test_stale_or_malformed(self):
        for hb, metrics in [(60,"12 1 0 3"),(101,"12 1 0 3"),(99,"2 2 1 3"),(99,"1 0 0 -1"),(99,"1 0 0 9223372036854775808"),(99,"1 0 0 0 extra")]:
            with self.subTest(hb=hb,metrics=metrics), self.assertRaises(ValueError):
                sample(hb=hb,metrics=metrics)
    def test_restart_or_counter_reset(self):
        for last in (None,sample(160,159,epoch="aa658504-a68d-4b2d-9a42-4748c34927c1"),
                     sample(160,159,"11 1 0 3"),sample(100,99),
                     sample(160,159,"12 2 0 3")):
            self.assertIsNone(delta(sample(),last))
