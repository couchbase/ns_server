# @author Couchbase <info@couchbase.com>
# @copyright 2026-Present Couchbase, Inc.
#
# Use of this software is governed by the Business Source License included in
# the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
# file, in accordance with the Business Source License, use of this software
# will be governed by the Apache License, Version 2.0, included in the file
# licenses/APL2.txt.

import testlib
from testlib.test_tag_decorator import tag, Tag

BUCKET = "flush-test"
NUM_DOCS = 100


class BucketFlushTests(testlib.BaseTestSet):

    @staticmethod
    def requirements():
        return testlib.ClusterRequirements(
            num_nodes=2,
            balanced=True,
            num_vbuckets=16,
            buckets=[{"name": BUCKET,
                      "ramQuota": 100,
                      "replicaNumber": 0}])

    def setup(self):
        testlib.post_succ(self.cluster, f"/pools/default/buckets/{BUCKET}",
                          data={"flushEnabled": 1})

    def teardown(self):
        pass

    def test_teardown(self):
        for node in self.cluster.connected_nodes:
            testlib.testconditions_clear(node)

    # MB-75485: a node that learns about the flushseq bump only after the
    # janitor has queried it must still be flushed before doFlush returns.
    # Otherwise it flushes on a later janitor run and wipes the writes that
    # were acknowledged after the flush.
    @tag(Tag.LowUrgency)
    def lagging_node_flushed_before_completion_test(self):
        testlib.load_docs(self.cluster, BUCKET, "old-", NUM_DOCS)
        old_keys = [f"old-{i}" for i in range(NUM_DOCS)]

        lagging_node = self.cluster.connected_nodes[-1]
        cond_key = f'{{skip_flush_on_query_vbuckets, "{BUCKET}"}}'
        testlib.testconditions_set(lagging_node, cond_key, 'true')

        testlib.post_succ(self.cluster,
                          f"/pools/default/buckets/{BUCKET}/controller/doFlush")

        # doFlush returns success even if its janitor run failed, so make sure
        # the bucket is revived before writing to it.
        self.run_janitor()

        testlib.load_docs(self.cluster, BUCKET, "new-", NUM_DOCS)
        new_keys = [f"new-{i}" for i in range(NUM_DOCS)]

        # Let the lagging node catch up and make the janitor query it, which
        # is when a not yet done flush would happen.
        testlib.testconditions_delete(lagging_node, cond_key)
        self.run_janitor()

        survived = [k for k in old_keys if self.doc_status(k) != 404]
        assert survived == [], \
            f"{len(survived)} of {NUM_DOCS} docs written before flush survived"

        lost = [k for k in new_keys if self.doc_status(k) != 200]
        assert lost == [], \
            f"{len(lost)} of {NUM_DOCS} docs written after flush are lost"

    def doc_status(self, key):
        return testlib.get(
            self.cluster,
            f"/pools/default/buckets/{BUCKET}/docs/{key}").status_code

    def run_janitor(self):
        testlib.diag_eval(
            self.cluster,
            f'ok = ns_orchestrator:ensure_janitor_run({{bucket, "{BUCKET}"}}).')
