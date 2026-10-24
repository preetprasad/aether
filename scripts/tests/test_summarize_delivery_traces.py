import sys
from pathlib import Path
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from summarize_delivery_traces import nearest_rank, summarize

FIELDS = ('total_active_us','tcp_connect_us','noise_handshake_us',
  'send_and_receipt_wait_us','receipt_verification_us','local_receipt_commit_us')

def report(outcome, duration=100):
    row={'schema':'aether.bench.delivery.v1','outcome':outcome}
    row.update({field:duration for field in FIELDS} if outcome == 'delivered'
               else {field:None for field in FIELDS})
    return row

class SummaryTests(unittest.TestCase):
    def test_percentiles_nearest_rank(self):
        values=list(range(1,21))
        self.assertEqual([nearest_rank(values,p) for p in (50,95,99)],[10,19,20])
    def test_failures_excluded_not_silenced(self):
        rows=[report('delivered',1),report('failed'),report('no_route'),report('delivered',20)]
        x=summarize(rows)
        self.assertEqual(x['sample_count'],4)
        self.assertEqual(x['outcomes']['failed'],1)
        self.assertEqual(x['outcomes']['no_route'],1)
        self.assertEqual(x['successful_only_us']['total_active_us']['p99'],20)
    def test_all_failed_yields_no_latency(self):
        x=summarize([report('failed'),report('failed')])
        self.assertIsNone(x['successful_only_us']['total_active_us']['p50'])
        self.assertEqual(x['outcomes']['failed'],2)
    def test_reject_wrong_schema_and_missing_success_timings(self):
        with self.assertRaises(ValueError): summarize([{'schema':'wrong','outcome':'delivered'}])
        with self.assertRaises(ValueError): summarize([{'schema':'aether.bench.delivery.v1','outcome':'delivered'}])
    def test_no_secret_fields_in_summary(self):
        r=report('delivered'); r['plaintext']='test-only';r['device_id']='test-only'
        x=summarize([r]); self.assertNotIn('test-only',repr(x))

if __name__=='__main__': unittest.main()
