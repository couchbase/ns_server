# @author Couchbase <info@couchbase.com>
# @copyright 2026-Present Couchbase, Inc.
#
# Use of this software is governed by the Business Source License included in
# the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
# file, in accordance with the Business Source License, use of this software
# will be governed by the Apache License, Version 2.0, included in the file
# licenses/APL2.txt.
import os
import json
import subprocess
import testlib
from testlib.test_tag_decorator import tag, Tag
from testlib.util import Service

# These keys are used by the audit descriptor/API to describe an event
# itself (its id, name and description), so they must not also appear as
# a key within an event's mandatory_fields or optional_fields.
# These should be kept in sync with KV's daemon/mcaudit.cc file where
# these fields are overwritten.
RESERVED_EVENT_FIELD_KEYS = ["id", "name", "description"]

AUDIT_DESCRIPTOR_PATH = os.path.join(testlib.get_etc_dir(),
                                     "audit_descriptor.json")

# memcached's "authentication succeeded": filterable and off by default
AUTH_SUCCEEDED_DESCRIPTOR_ID = 20485
# ns_server's "configured audit daemon": not filterable
AUDIT_SETTINGS_CHANGED_ID = 8240
INCLUDED_USER = "audit_included_user"
OTHER_USER = "audit_other_user"
DELETED_USER = "audit_deleted_user"
USER_PASSWORD = "test_password"


def by(user):
    return lambda e: e.get("real_userid", {}).get("user") == user


class AuditTests(testlib.BaseTestSet):

    @staticmethod
    def requirements():
        return testlib.ClusterRequirements(edition="Enterprise", num_nodes=1)

    def setup(self):
        for user in [INCLUDED_USER, OTHER_USER]:
            testlib.put_succ(self.cluster, f"/settings/rbac/users/local/{user}",
                             data={"roles": "admin",
                                   "password": USER_PASSWORD})
        self.saved_disabled = testlib.get_succ(
            self.cluster, "/settings/audit").json()["disabled"]

    def test_teardown(self):
        testlib.post_succ(self.cluster, "/settings/audit",
                          data={"auditdEnabled": "false",
                                "userFilterMode": "exclude",
                                "enabledUsers": "",
                                "disabledUsers": "",
                                "disabled": ",".join(
                                    str(i) for i in self.saved_disabled)})

    def teardown(self):
        for user in [INCLUDED_USER, OTHER_USER, DELETED_USER]:
            testlib.ensure_deleted(self.cluster,
                                   f"/settings/rbac/users/local/{user}")

    def get_user_filter(self):
        settings = testlib.get_succ(self.cluster, "/settings/audit").json()
        return (settings["userFilterMode"], settings["enabledUsers"],
                settings["disabledUsers"])

    def audit_auth_succeeded(self, user_filter):
        testlib.post_succ(self.cluster, "/settings/audit",
                          data={"auditdEnabled": "true",
                                "disabled": ",".join(
                                    str(i) for i in self.saved_disabled
                                    if i != AUTH_SUCCEEDED_DESCRIPTOR_ID),
                                **user_filter})

    def authenticate_to_memcached(self, node, user):
        cmd = [testlib.get_utility_path("mcstat"),
               "-h", node.host,
               "-p", str(node.service_port(Service.KV)),
               "--user", user,
               "--password", USER_PASSWORD]

        # memcached learns about new users asynchronously, so poll
        def attempt():
            r = subprocess.run(cmd, capture_output=True, text=True)
            assert r.returncode == 0, f"mcstat as {user} failed: {r.stderr}"
            return True

        testlib.poll_for_condition(attempt, sleep_time=0.5, timeout=60,
                                   retry_on_assert=True,
                                   msg=f"authenticate to memcached as {user}")

    def user_filter_settings_test(self):
        included = f"{INCLUDED_USER}/local"
        other = f"{OTHER_USER}/local"
        testlib.assert_eq(self.get_user_filter(), ("exclude", [], []))

        testlib.post_fail(self.cluster, "/settings/audit", 400,
                          data={"userFilterMode": "allow"})
        testlib.post_fail(self.cluster, "/settings/audit", 400,
                          data={"userFilterMode": "include",
                                "enabledUsers": "no_such_user/local"})

        # Users in the list the mode ignores are rejected
        r = testlib.post_fail(self.cluster, "/settings/audit", 400,
                              data={"enabledUsers": included})
        testlib.assert_in("cannot be set when userFilterMode is exclude",
                          r.text)
        r = testlib.post_fail(self.cluster, "/settings/audit", 400,
                              data={"userFilterMode": "include",
                                    "disabledUsers": other})
        testlib.assert_in("cannot be set when userFilterMode is include",
                          r.text)

        # Switching mode clears the list the new mode ignores
        testlib.post_succ(self.cluster, "/settings/audit",
                          data={"disabledUsers": other})
        testlib.post_succ(self.cluster, "/settings/audit",
                          data={"userFilterMode": "include",
                                "enabledUsers": included})
        testlib.assert_eq(self.get_user_filter(),
                          ("include",
                           [{"name": INCLUDED_USER, "domain": "local"}], []))

        testlib.post_succ(self.cluster, "/settings/audit",
                          data={"userFilterMode": "exclude"})
        testlib.assert_eq(self.get_user_filter(), ("exclude", [], []))

    def user_filter_deleted_user_test(self):
        path = f"/settings/rbac/users/local/{DELETED_USER}"
        deleted = f"{DELETED_USER}/local"
        user_data = {"roles": "admin", "password": USER_PASSWORD}
        testlib.put_succ(self.cluster, path, data=user_data)
        testlib.post_succ(self.cluster, "/settings/audit",
                          data={"userFilterMode": "include",
                                "enabledUsers": deleted})
        testlib.delete_succ(self.cluster, path)

        # A deleted user generates no events, so the stored list behaves
        # like the empty one GET shows: nobody is audited
        testlib.assert_eq(self.get_user_filter(), ("include", [], []))
        testlib.post_fail(self.cluster, "/settings/audit", 400,
                          data={"enabledUsers": deleted})

        testlib.put_succ(self.cluster, path, data=user_data)
        testlib.assert_eq(self.get_user_filter(),
                          ("include",
                           [{"name": DELETED_USER, "domain": "local"}], []))

    def user_filter_include_test(self):
        node = self.cluster.connected_nodes[0]
        self.audit_auth_succeeded({"userFilterMode": "include",
                                   "enabledUsers": f"{INCLUDED_USER}/local"})

        offset = testlib.audit_log_offset(node)
        self.authenticate_to_memcached(node, OTHER_USER)
        self.authenticate_to_memcached(node, INCLUDED_USER)
        testlib.wait_for_audit_event(node, AUTH_SUCCEEDED_DESCRIPTOR_ID,
                                     predicate=by(INCLUDED_USER),
                                     since_offset=offset)
        testlib.assert_no_audit_event(node, AUTH_SUCCEEDED_DESCRIPTOR_ID,
                                      predicate=by(OTHER_USER),
                                      since_offset=offset)

    def user_filter_include_nobody_test(self):
        node = self.cluster.connected_nodes[0]
        self.audit_auth_succeeded({"userFilterMode": "include",
                                   "enabledUsers": ""})

        offset = testlib.audit_log_offset(node)
        self.authenticate_to_memcached(node, OTHER_USER)
        self.authenticate_to_memcached(node, INCLUDED_USER)

        # Settings changes are never filtered, and this one is logged after
        # the authentications, so once it shows up theirs would have too
        testlib.post_succ(self.cluster, "/settings/audit",
                          data={"userFilterMode": "include"})
        testlib.wait_for_audit_event(
            node, AUDIT_SETTINGS_CHANGED_ID, since_offset=offset,
            predicate=lambda e: e.get("user_filter_mode") == "include")
        testlib.assert_no_audit_event(
            node, AUTH_SUCCEEDED_DESCRIPTOR_ID, since_offset=offset, wait=0,
            predicate=lambda e: by(OTHER_USER)(e) or by(INCLUDED_USER)(e))

    @tag(Tag.LowUrgency)
    def audit_descriptor_no_reserved_field_keys_test(self):
        with open(AUDIT_DESCRIPTOR_PATH) as f:
            descriptor = json.load(f)

        violations = [(event.get("name"), fields_key, key)
                      for event in descriptor["events"]
                      for fields_key in ("mandatory_fields",
                                        "optional_fields")
                      for key in event.get(fields_key, {})
                      if key in RESERVED_EVENT_FIELD_KEYS]

        testlib.assert_eq(violations, [])
