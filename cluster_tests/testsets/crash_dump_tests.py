# @author Couchbase <info@couchbase.com>
# @copyright 2026-Present Couchbase, Inc.
#
# Use of this software is governed by the Business Source License included in
# the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
# file, in accordance with the Business Source License, use of this software
# will be governed by the Apache License, Version 2.0, included in the file
# licenses/APL2.txt.
import os
import re
import shutil
import tempfile

import requests

import testlib
from testlib.test_tag_decorator import tag, Tag

ENDPOINT = '/internalSettings'
KEY = 'crashDumpDir'


class CrashDumpTests(testlib.BaseTestSet):

    @staticmethod
    def requirements():
        return testlib.ClusterRequirements(num_nodes=3, num_connected=2)

    def setup(self):
        self.dir = tempfile.mkdtemp(prefix='crash_dumps.')

    def teardown(self):
        set_dir(self.cluster, '')
        shutil.rmtree(self.dir, ignore_errors=True)
        reset_alerts(self.cluster)

    def test_teardown(self):
        for node in self.cluster.connected_nodes[2:]:
            self.cluster.eject_node(node, self.cluster.connected_nodes[0])
        # So that a failed test doesn't leave the directory set for the next
        set_dir(self.cluster, '')

    def default_test(self):
        testlib.assert_eq(get_dir(self.cluster), None)
        self.wait_for_effective_dirs(default_dirs(self.cluster))

    def bad_values_test(self):
        testlib.post_fail(self.cluster, ENDPOINT, 400,
                          data={KEY: 'relative/path'})
        r = testlib.post_fail(self.cluster, ENDPOINT, 400,
                              data={KEY: '/dumps\n'})
        testlib.assert_in('control characters', r.text)

    def set_and_reset_test(self):
        r = set_dir(self.cluster, self.dir)
        testlib.assert_eq(r, [])
        testlib.assert_eq(get_dir(self.cluster), self.dir)
        self.wait_for_crash_dump_config_propagation(True)
        self.wait_for_saved_location(True)
        self.wait_for_effective_dirs(
            {n.hostname(): self.dir for n in self.cluster.connected_nodes})

        r = set_dir(self.cluster, '')
        testlib.assert_eq(r, [])
        testlib.assert_eq(get_dir(self.cluster), None)
        self.wait_for_crash_dump_config_propagation(False)
        self.wait_for_saved_location(False)
        self.wait_for_effective_dirs(default_dirs(self.cluster))

    def missing_dir_test(self):
        set_dir(self.cluster, self.dir)
        self.wait_for_crash_dump_config_propagation(True)

        # Unusable on all nodes, so it isn't saved
        missing = os.path.join(self.dir, 'missing')
        r = testlib.post_fail(self.cluster, ENDPOINT, 400,
                              data={KEY: missing}).json()
        testlib.assert_in(f"{KEY} - Directory {missing} can't be used on "
                          "nodes", r['errors'][0])
        testlib.assert_eq(get_dir(self.cluster), self.dir)
        self.wait_for_crash_dump_config_propagation(True)

    def missing_dir_alert_test(self):
        removed = os.path.join(self.dir, 'removed')
        # The umask may let the group write to it, which is rejected
        os.mkdir(removed, 0o700)
        set_dir(self.cluster, removed)
        # Applying writes a probe file there, so wait for it to finish
        self.wait_for_crash_dump_config_propagation(True)
        shutil.rmtree(removed)
        for node in self.cluster.connected_nodes:
            testlib.diag_eval(node, 'crash_dump_mgr ! apply_dir')

        expected = re.compile(
            f'Erlang crash dump directory {re.escape(removed)} can\'t be '
            'used on node .+ \\(does_not_exist\\)')

        def alerted_nodes():
            for node in self.cluster.connected_nodes:
                testlib.diag_eval(node,
                                  'menelaus_web_alerts_srv ! check_alerts')
            alerts = testlib.get_succ(self.cluster,
                                      '/pools/default').json()['alerts']
            return len([a for a in alerts if expected.match(a['msg'])])

        testlib.poll_for_condition(
            lambda: alerted_nodes() == len(self.cluster.connected_nodes),
            sleep_time=1, attempts=30,
            msg='wait for crash dump directory alerts')
        self.wait_for_effective_dirs(default_dirs(self.cluster))

    @tag(Tag.LowUrgency)
    def crash_dump_test(self):
        set_dir(self.cluster, self.dir)
        self.wait_for_crash_dump_config_propagation(True)
        node = self.cluster.connected_nodes[0]
        expected = dump_name_re(node, 'ns_couchdb')
        old_pid = couchdb_os_pid(node)

        slogan = 'crash_dump_tests'
        testlib.diag_eval(node, 'rpc:cast(ns_node_disco:couchdb_node(), '
                          f'erlang, halt, ["{slogan}"]), ok.')

        # The dump ends with =end once it's fully written
        def written_dumps():
            dumps = []
            for name in os.listdir(self.dir):
                # Skips the short-lived probe files of the directory checks
                if not name.startswith('erl_crash.dump'):
                    continue
                with open(os.path.join(self.dir, name), 'rb') as f:
                    if f.read().rstrip().endswith(b'=end'):
                        dumps.append(name)
            return dumps

        testlib.poll_for_condition(
            lambda: written_dumps() != [], sleep_time=0.5, attempts=60,
            msg='wait for crash dump to be written')
        dumps = written_dumps()
        testlib.assert_eq(len(dumps), 1)
        assert expected.fullmatch(dumps[0]), \
            f'unexpected crash dump name: {dumps[0]}'
        with open(os.path.join(self.dir, dumps[0]), 'rb') as f:
            testlib.assert_in(f'Slogan: {slogan}'.encode(), f.read())

        # ns_server restarts its services when ns_couchdb goes down, so REST
        # is unavailable for a while
        self.cluster.wait_nodes_up()
        # The restarted VM must write dumps to the directory too
        testlib.poll_for_condition(
            lambda: couchdb_os_pid(node) not in [old_pid, None],
            sleep_time=0.5, attempts=60, msg='wait for ns_couchdb restart')
        self.wait_for_crash_dump_config_propagation(True)
        self.cluster.wait_for_nodes_to_be_healthy()
        set_dir(self.cluster, '')
        self.wait_for_crash_dump_config_propagation(False)

    @tag(Tag.LowUrgency)
    def add_node_test(self):
        set_dir(self.cluster, self.dir)
        self.wait_for_crash_dump_config_propagation(True)

        new_node = self.cluster.disconnected_nodes()[0]
        self.cluster.add_node(new_node)
        # The joined node has a new uuid and possibly a new name, which must
        # be in the dump names
        expected = [dump_name_re(new_node, vm)
                    for vm in ['babysitter', 'ns_server', 'ns_couchdb']]

        def dumps_named_as_expected():
            paths = dump_paths(new_node)
            return all(os.path.dirname(p) == self.dir and r.fullmatch(
                os.path.basename(p)) for p, r in zip(paths, expected))

        testlib.poll_for_condition(
            dumps_named_as_expected, sleep_time=0.5, attempts=20,
            msg=f'wait for crash dump paths on {new_node}')
        self.wait_for_saved_location(True)
        self.wait_for_effective_dirs(
            {n.hostname(): self.dir for n in self.cluster.connected_nodes})

    def wait_for_crash_dump_config_propagation(self, expected):
        # Counts the local VMs (babysitter, ns_server, ns_couchdb) that write
        # crash dumps to self.dir
        code = ('Nodes = [ns_server:get_babysitter_node(), node(), '
                'ns_node_disco:couchdb_node()], '
                'length([N || N <- Nodes, lists:prefix('
                f'"{self.dir}/", rpc:call(N, os, getenv, '
                '["ERL_CRASH_DUMP"]))]).')
        expected_text = '3' if expected else '0'
        for node in self.cluster.connected_nodes:
            testlib.poll_for_condition(
                lambda: testlib.diag_eval(node, code).text == expected_text,
                sleep_time=0.5, attempts=20,
                msg=f'wait for crash dump paths on {node}')

    def wait_for_effective_dirs(self, expected):
        for node in self.cluster.connected_nodes:
            testlib.poll_for_condition(
                lambda: testlib.get_succ(node, '/nodes/self').json().get(KEY)
                == expected[node.hostname()],
                sleep_time=0.5, attempts=20,
                msg=f'wait for effective crash dump directory on {node}')
        r = testlib.get_succ(self.cluster, '/settings/crashDumpDirs').json()
        testlib.assert_eq({d['hostname']: d.get(KEY) for d in r}, expected)

    def wait_for_saved_location(self, expected):
        expected_text = f'<<"{self.dir}">>' if expected else 'none'
        for node in self.cluster.connected_nodes:
            testlib.poll_for_condition(
                lambda: saved_location(node) == expected_text,
                sleep_time=0.5, attempts=20,
                msg=f'wait for saved crash dump location on {node}')


# Dump name of the given VM of node in a custom directory
def dump_name_re(node, vm):
    info = testlib.get_succ(node, '/nodes/self').json()
    # Unsafe characters are replaced and the name is truncated
    node_name = re.sub('[^A-Za-z0-9._@-]', '_', info['otpNode'])[:64]
    return re.compile(
        f'erl_crash\\.dump\\.[0-9]+\\.{re.escape(node_name)}\\.'
        f'{re.escape(info["nodeUUID"])}\\.{vm}')


# ERL_CRASH_DUMP of babysitter, ns_server and ns_couchdb of node
def dump_paths(node):
    code = ('Nodes = [ns_server:get_babysitter_node(), node(), '
            'ns_node_disco:couchdb_node()], '
            'list_to_binary(lists:join(" ", [rpc:call(N, os, getenv, '
            '["ERL_CRASH_DUMP"]) || N <- Nodes])).')
    text = testlib.diag_eval(node, code).text
    return re.fullmatch('<<"(.*)">>', text)[1].split(' ')


# The location couchbase-server.sh applies on start
def saved_location(node):
    code = ('case file:read_file(filename:join(path_config:component_path('
            'data, "config"), "crash_dump_location")) of '
            '{ok, B} -> [_, Path] = string:split(B, "\\n"), '
            'filename:dirname(Path); '
            '{error, enoent} -> none end.')
    return testlib.diag_eval(node, code).text


# Default dump names are relative to the working directory of the VMs
def default_dirs(cluster):
    code = '{ok, Dir} = file:get_cwd(), list_to_binary(Dir).'
    return {n.hostname(): re.fullmatch('<<"(.*)">>',
                                       testlib.diag_eval(n, code).text)[1]
            for n in cluster.connected_nodes}


# None if ns_couchdb or ns_server is down
def couchdb_os_pid(node):
    code = ('case rpc:call(ns_node_disco:couchdb_node(), os, getpid, []) of '
            'Pid when is_list(Pid) -> list_to_binary(Pid); _ -> none end.')
    try:
        text = testlib.diag_eval(node, code).text
    except requests.exceptions.ConnectionError:
        return None
    return None if text == 'none' else text


def reset_alerts(cluster):
    for node in cluster.connected_nodes:
        testlib.diag_eval(node, 'menelaus_web_alerts_srv:reset().')


def get_dir(cluster):
    return testlib.get_succ(cluster, ENDPOINT).json().get(KEY)


def set_dir(cluster, directory):
    return testlib.post_succ(cluster, ENDPOINT,
                             data={KEY: directory}).json()
