import sys
from pathlib import Path
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from summarize_delivery_traces import nearest_rank, summarize, validate_trace

FIELDS = ('total_active_us','tcp_connect_us','noise_handshake_us',
  'send_and_receipt_wait_us','receipt_verification_us','local_receipt_commit_us')

def report(outcome, duration=100):
    row={'schema':'aether.bench.delivery.v1','metric':'one_stored_ratchet_packet_direct_noise_tcp','outcome':outcome}
    row.update({field:(duration * 6 if field == 'total_active_us' else duration) for field in FIELDS} if outcome == 'delivered'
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
        self.assertEqual(x['successful_only_us']['total_active_us']['p99'],120)
    def test_all_failed_yields_no_latency(self):
        x=summarize([report('failed'),report('failed')])
        self.assertIsNone(x['successful_only_us']['total_active_us']['p50'])
        self.assertEqual(x['outcomes']['failed'],2)
    def test_reject_wrong_schema_and_missing_success_timings(self):
        with self.assertRaises(ValueError): summarize([{'schema':'wrong','outcome':'delivered'}])
        with self.assertRaises(ValueError): summarize([{'schema':'aether.bench.delivery.v1','outcome':'delivered'}])
    def test_reject_success_with_impossible_total(self):
        row=report('delivered',100)
        row['total_active_us']=1
        with self.assertRaises(ValueError): summarize([row])

    def test_reject_boolean_latency(self):
        row=report('delivered',100)
        row['tcp_connect_us']=True
        with self.assertRaises(ValueError): validate_trace(row)

    def test_reject_failed_trace_claiming_success_phases(self):
        row=report('failed'); row['noise_handshake_us']=0
        with self.assertRaises(ValueError): summarize([row])

    def test_reject_skipped_with_active_duration(self):
        for outcome in ('busy','no_route','no_pending'):
            row=report(outcome); row['total_active_us']=1
            with self.subTest(outcome=outcome), self.assertRaises(ValueError):
                summarize([row])

    def test_accept_failure_with_elapsed_attempt_duration(self):
        row=report('failed'); row['total_active_us']=50
        result=summarize([row])
        self.assertEqual(result['outcomes']['failed'],1)
        self.assertIsNone(result['successful_only_us']['total_active_us']['p50'])

    def test_reject_unknown_metric(self):
        row=report('delivered'); row['metric']='unrelated'
        with self.assertRaises(ValueError): summarize([row])

    def test_no_secret_fields_in_summary(self):
        r=report('delivered'); r['plaintext']='test-only';r['device_id']='test-only'
        x=summarize([r]); self.assertNotIn('test-only',repr(x))

if __name__=='__main__': unittest.main()
