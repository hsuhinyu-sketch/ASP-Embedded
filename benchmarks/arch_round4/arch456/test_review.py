"""Tiny hand-authored tests for the offline decoder only. Never benchmark inputs."""
import gzip,json,tempfile,unittest
from pathlib import Path
import review

class TraceChecks(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        old=review.root
        self.addCleanup(setattr,review,'root',old)
        review.root=Path(d.name)
        self.events=[dict(kind='executionJournal',version=3),
                     dict(kind='intent',id=1,requestId='a',trackDelivery=True),
                     dict(kind='sendStarted',id=1),
                     dict(kind='end',id=1,evidence='bodyComplete'),
                     dict(kind='delivery',requestId='a',state='complete',
                          deliveryState='complete',terminationReason='normal')]
        self.t=[[i,i,i]+[100*i+k for k in range(3,16)] for i in range(1,5)]

    def parse(self):
        for suffix,rows in [('attempts',self.events),('stamps',self.t)]:
            with gzip.open(review.root/f'x.{suffix}.gz','wt') as f:
                for r in rows:
                    print(json.dumps(r),file=f)
        return review.verify('x','llm',1,True)

    def test_conservation_with_concurrent_send_return(self):
        self.t[0][5]=self.t[0][13]
        flow,t=self.parse()
        data=review.trace_run(flow,t,0,1,1,[[200,500,0,True]])
        self.assertAlmostEqual(sum(data['share'].values()),100)
        self.assertEqual(data['batchCount'],4)
        self.assertEqual(data['summedWait']['mean'],.048)
        self.assertEqual(data['queueOverSync'],0)
        self.assertEqual(data['stages']['Begin']['sendCall']['mean'],.009)

    def test_early_ack(self):
        self.t[0][13]=self.t[0][10]
        with self.assertRaises(AssertionError):
            self.parse()

    def test_missing_delivery(self):
        self.events.pop()
        with self.assertRaises(AssertionError):
            self.parse()

    def test_order(self):
        self.events[2],self.events[3]=self.events[3],self.events[2]
        with self.assertRaises(AssertionError):
            self.parse()

    def test_batch_sync_mismatch(self):
        self.t[1][1]=1
        with self.assertRaises(AssertionError):
            review.batches(self.t)

    def test_misattributed_submit(self):
        self.t[1][2]=3
        with self.assertRaises(AssertionError):
            self.parse()

    def test_previous_sync_overlap(self):
        flow,t=self.parse()
        for i in (3,4,5):
            t[3][i]=304+i
        self.assertEqual(review.trace_run(flow,t,0,1,1,[[200,500,0,True]])['queueOverSync'],100/104)

if __name__=='__main__':
    unittest.main(verbosity=2)
