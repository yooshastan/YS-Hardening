import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from research_worker_cpu import parse,delta
E="bd658504-a68d-4b2d-9a42-4748c34927c1"
def sample(epoch=E,pid=120,start=15,lo="100.12",hi="100.14",hb=99,counters="12 1 0 3",cpu="10 5 20 15"):
    return parse(f"{epoch}\n{pid} {start}\n{lo} {hi}\n{hb}\n{counters}\n{cpu}\n")
class WorkerCpuTest(unittest.TestCase):
    def test_delta(self):
        a=sample()
        b=sample(lo="160.21",hi="160.24",hb=159,counters="19 2 1 5",cpu="12 6 29 21")
        d=delta(a,b)
        self.assertEqual((d["interval_min_ms"],d["interval_max_ms"]),(60070,60120))
        self.assertEqual((d["attempts"],d["busy"],d["errors"]),(7,1,1))
        self.assertEqual((d["monitor_user_ticks"],d["monitor_system_ticks"],d["waited_children_user_ticks"],d["waited_children_system_ticks"]),(2,1,9,6))
    def test_identity(self):
        for changes in ({"pid":121},{"start":16},{"epoch":"aa658504-a68d-4b2d-9a42-4748c34927c1"}):
            self.assertIsNone(delta(sample(),sample(lo="160.21",hi="160.24",hb=159,**changes)))
    def test_invalid(self):
        for changes in ({"hb":60},{"hb":101},{"hi":"100.99"},{"lo":"100.15"},{"cpu":"10 5 -1 15"},{"cpu":"10 5 20 9223372036854775808"},{"counters":"2 2 1 0"},{"start":0},{"pid":1}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                sample(**changes)
    def test_counter_reset_or_overlap(self):
        self.assertIsNone(delta(sample(),sample()))
        self.assertIsNone(delta(sample(),sample(lo="160.21",hi="160.24",hb=159,cpu="9 5 20 15")))
        self.assertIsNone(delta(sample(),sample(lo="160.21",hi="160.24",hb=159,counters="12 2 0 3")))
    def test_no_raw_identity_in_window(self):
        result=delta(sample(),sample(lo="160.21",hi="160.24",hb=159))
        self.assertNotIn("pid",result)
        self.assertNotIn("epoch",result)
        self.assertEqual(result["monitor_user_ticks"],0)
