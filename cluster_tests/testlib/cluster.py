# @author Couchbase <info@couchbase.com>
# @copyright 2023-Present Couchbase, Inc.
#
# Use of this software is governed by the Business Source License included in
# the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
# file, in accordance with the Business Source License, use of this software
# will be governed by the Apache License, Version 2.0, included in the file
# licenses/APL2.txt.
import atexit
import os
import sys
import time
import re
from datetime import datetime, timezone
from math import floor
from typing import List

import requests
from requests.exceptions import RequestException
from urllib.error import URLError
from copy import deepcopy

import testlib
from testlib import legacy_cluster, upgrade
from testlib.util import services_to_strings, Service

sys.path.append(testlib.get_pylib_dir())

import cluster_run_lib

# Endpoints that only succeed once the service is ready to serve requests.
# Covers the services that tests talk to directly on the service port.
SERVICE_READINESS_PATHS = {Service.QUERY: '/admin/vitals',
                           Service.CBAS: '/analytics/admin/active_requests'}

clusters_to_kill = {}

def kill_nodes(processes, urls, terminal_attrs, auth):
    # Here we assume that processes and urls are parallel lists
    # Basically if p[i] is i's process, then urls[i] is the url for i's node
    new_procs = []
    new_urls = []
    # Removing nodes that are stopped
    for i, p in enumerate(processes):
        if p is not None:
            new_procs.append(p)
            new_urls.append(urls[i])

    with testlib.no_output("kill nodes"):
        cluster_run_lib.kill_nodes(new_procs, terminal_attrs, new_urls, auth)

def auto_kill_clusters(clusters_to_kill, terminal_attrs):
    for (processes, urls, auth) in clusters_to_kill.values():
        kill_nodes(processes, urls, terminal_attrs, auth)

def add_cluster_to_auto_kill(cluster_index, processes, urls, auth):
    if cluster_index in clusters_to_kill:
        raise RuntimeError(f'Cluster {cluster_index} already in list of ' \
                            'clusters to kill. Same index used twice?')
    clusters_to_kill[cluster_index] = (processes, urls, auth)

def remove_cluster_from_auto_kill(cluster_index):
    if cluster_index in clusters_to_kill:
        del clusters_to_kill[cluster_index]

# We attempt to fetch terminal_attrs when killing nodes, to override any changes
# made by the nodes
def get_terminal_attrs():
    try:
        import termios
        return termios.tcgetattr(sys.stdin)
    except Exception:
        return None

atexit.register(auto_kill_clusters, clusters_to_kill, get_terminal_attrs())

def get_node_urls(nodes):
    return [node.url for node in nodes]


def build_cluster(address, auth, cluster_index, start_args, connect,
                  connect_args, disconnected_args):
    processes = []
    urls = []
    # Pop 'upgrade' up front, whether or not it's set: it isn't a
    # cluster_run_lib.start_cluster() parameter, and left in start_args it
    # would reach that call in the non-legacy branch below and raise
    # TypeError.
    upgrade_spec = start_args.pop('upgrade', None)
    try:
        if upgrade_spec is not None:
            # Checked via the local flag rather than testlib.config so that
            # only tests that explicitly declare an upgrade in their
            # ClusterRequirements take this path. Keying off the configured
            # checkout paths would route every cluster build through the
            # legacy path whenever --upgrade-from is given, including
            # unrelated testsets.
            # Create the cluster using nodes running the older release.
            # Only the old-release nodes are started here. Whatever runs the
            # upgrade asks for replacement nodes when it wants them, with
            # cluster.start_new_version_nodes() -- one kind of upgrade swaps
            # nodes in, another never needs any.
            cluster, _ = legacy_cluster.build_cluster(
                    address=address,
                    auth=auth,
                    cluster_index=cluster_index,
                    start_args=start_args,
                    connect=connect,
                    connect_args=connect_args,
                    disconnected_args=disconnected_args,
                    get_cluster=get_cluster,
                    node_init=node_init,
                    add_cluster_to_auto_kill=add_cluster_to_auto_kill,
                    kill_nodes=kill_nodes,
                    get_terminal_attrs=get_terminal_attrs,
                    version=upgrade_spec.from_version)
            cluster.upgrade_spec = upgrade_spec
            return cluster

        port = cluster_run_lib.base_api_port + start_args['start_index']
        num_nodes = start_args['num_nodes']
        nodes = [testlib.Node(host=address,
                              port=port + i,
                              auth=auth)
                 for i in range(num_nodes)]
        urls = get_node_urls(nodes)

        # Start the cluster
        print(f"Starting cluster with start args:\n{start_args}")
        processes = cluster_run_lib.start_cluster(**start_args)
        if connect:
            try:
                # Connect the nodes
                print(f"Connecting cluster with connect args:\n{connect_args}")
                error = cluster_run_lib.connect(**connect_args)
                if error:
                    raise RuntimeError(f"Failed to connect node(s). Status: {error}")
                # Prepare disconnected nodes
                print(f"Initialising disconnected nodes with args:\n"
                      f"{disconnected_args}")
                node_init(auth, **disconnected_args)
            except URLError as e:
                raise RuntimeError(f"Failed to connect node(s). {e}\n"
                        f"Perhaps a node has already been started at "
                        f"{address}:{port}?\n")
        cluster = get_cluster(cluster_index, port, auth, processes, nodes,
                              start_args, address=address,
                              protocol=disconnected_args['protocol'])
        add_cluster_to_auto_kill(cluster_index, processes, urls, auth)
        return cluster
    except StartClusterError:
        # Already reported and cleaned up by the code that raised it.
        raise
    except Exception as e:
        # this exception can be caught later, so we should kill the nodes
        # here to avoid leaving them running
        if processes:
            kill_nodes(processes, urls, get_terminal_attrs(), auth)
        raise StartClusterError(e, cluster_index)


def node_init(auth, num_nodes, start_index, protocol, hostname):
    addr = "127.0.0.1" if protocol == "ipv4" else "[::1]"
    base_port = 9000 + start_index
    session = requests.Session()
    session.auth = auth
    for i in range(num_nodes):
        port = base_port + i
        r = session.post(f"http://{addr}:{port}/nodeInit",
                         data={"afamily": protocol,
                               "hostname": hostname})
        if r.status_code != 200:
            raise RuntimeError("Failed to initialise disconnected node. "
                     f"Status {r.status_code}, error: {r.text}")


def _passwords_for_run(master_passwords, first_index, count):
    """The master passwords covering one run of nodes, keyed for that run.

    maybe_enter_master_passwords() reads the keys as offsets from the
    start_index it was called with, so a run that does not begin at the
    cluster's first node needs them re-keyed -- and needs only its own.
    None rather than an empty dict when the run has none, so a run of nodes
    without passwords is started exactly as it was before.
    """
    if not master_passwords:
        return None
    for_run = {index - first_index: password
               for index, password in master_passwords.items()
               if first_index <= index < first_index + count}
    return for_run or None


def get_cluster(cluster_index, start_port, auth, processes, nodes, start_args,
                address=None, protocol=None, node_versions=None):
    connected_nodes = []
    for i, node in enumerate(nodes):
        pools_default = f"/pools/default"

        def node_up():
            try:
                response = testlib.get(node, pools_default, auth=auth)
            except requests.exceptions.ConnectionError as e:
                print(f"Failed to connect to {pools_default}\n{e}")
                # Retry
                return False

            # Check if node is connected to the cluster.
            if response.status_code == 200:
                connected_nodes.append(node)
                return True
            # If status code isn't 200, then we expect the node to not yet be
            # connected, so the node is up if the status is 404
            elif response.status_code == 404:
                return True
            # Otherwise the node is not quite up, so we should retry
            else:
                print(testlib.format_http_error(response, [200, 404]))
                return False

        # There is a race when provisioning a cluster immediately after starting
        # the node, which can lead to /pools/default getting a server error,
        # returning status code 500 (see MB-62153), so we must poll for this
        # endpoint to return an expected status.
        testlib.poll_for_condition(node_up,
                                   sleep_time=0.1,
                                   attempts=10,
                                   msg=f"connect to {pools_default}")

    if len(connected_nodes) == 0:
        raise RuntimeError(f"None of the provided nodes are connected: {nodes}")

    cluster = Cluster(nodes=nodes,
                      connected_nodes=connected_nodes,
                      first_node_index=start_port - cluster_run_lib.base_api_port,
                      processes=processes,
                      auth=auth,
                      index=cluster_index,
                      start_args=start_args,
                      address=address,
                      protocol=protocol,
                      node_versions=node_versions)
    print(f"Successfully connected to cluster: {cluster}")
    return cluster


class Cluster:
    def __init__(self, nodes, connected_nodes, first_node_index, processes,
                 auth, index, start_args, address=None, protocol=None,
                 node_versions=None):
        self._nodes = nodes
        self.connected_nodes = connected_nodes
        self.first_node_index = first_node_index
        self.index = index
        self.processes = processes
        self.auth = auth
        self.requirements = None
        self.start_args = start_args
        # Which upgrade cycle this cluster was built for, if any; set by
        # build_cluster.
        self.upgrade_spec = None
        # Whether an upgrade cycle has run on this cluster; set by the engine.
        self.upgraded = False
        # How to reach and initialise nodes started after the cluster was
        # built; decided by build_cluster.
        self.address = address
        self.protocol = protocol
        self.new_version_nodes = []
        # Which release each node's processes came from, parallel to _nodes.
        # upgrade.CURRENT means the checkout under test. Restarting a node
        # has to use the same release it was started with, or the restart
        # would silently upgrade it: what a node runs is decided by whose
        # cluster_run_lib starts it, while its data directory is fixed by
        # root_dir and start_index.
        self.node_versions = list(node_versions) if node_versions \
            else [upgrade.CURRENT] * len(nodes)

        self.refresh_version_flags()

    def refresh_version_flags(self):
        """(Re-)read the cluster's capability flags.

        They describe the cluster's compat mode, so they go stale the moment
        it is upgraded. Anything that changes what the nodes are running has
        to call this, or a later requirement check acts on the pre-upgrade
        answer -- NumVbuckets.is_met branches on is_80 and would ask an
        upgraded node for a function only the older release had.
        """

        def get_bool(code):
            # We may be running these against an older release that doesn't
            # have the "code".
            if not code.endswith("()."):
                raise ValueError(f"'{code}' must be arity zero")
            module, function = code.split(":", 1)
            function = function[:-3]
            # code:ensure_loaded/1 first, since function_exported/3 only
            # consults the loaded-module table and returns false for an
            # existing-but-not-yet-loaded module.
            code2check = f"code:ensure_loaded({module}), " \
                         f"erlang:function_exported({module}, {function}, 0)."
            if testlib.post_succ(self, "/diag/eval",
                                 data=code2check).text == "true":
                return testlib.post_succ(self, "/diag/eval",
                                         data=code).text == "true"
            else:
                return False

        self.is_enterprise = get_bool("cluster_compat_mode:is_enterprise().")
        self.is_76 = get_bool("cluster_compat_mode:is_cluster_76().")
        self.is_79 = get_bool("cluster_compat_mode:is_cluster_79().")
        self.is_80 = get_bool("cluster_compat_mode:is_cluster_80().")
        self.is_serverless = get_bool("config_profile:is_serverless().")
        self.is_provisioned = get_bool("config_profile:is_provisioned().")
        self.is_dev_preview = get_bool("cluster_compat_mode:"
                                       "is_developer_preview().")


    def short_name(self):
        return f'Cluster#{self.index}'

    def __str__(self):
        return f'{self.short_name()}(' + \
               ','.join([str(n) for n in self.connected_nodes]) + ')'

    def __repr__(self):
        return self.__dict__.__repr__()

    def disconnected_nodes(self):
        return [node for node in self._nodes
                if node not in self.connected_nodes]

    def destroy(self):
        assert not self.is_existing_cluster(), \
            "Can't destroy pre-existing cluster"

        kill_nodes(self.processes, get_node_urls(self._nodes),
                   get_terminal_attrs(), self.auth)
        remove_cluster_from_auto_kill(self.index)
        testlib.forget_log_feeds(self._nodes)
        self.processes = None

    def collect_logs(self, log_collection_regex):
        collect_start_time = time.time_ns()
        self.wait_nodes_up()
        for node in self._nodes:
            if node not in self.connected_nodes:
                try:
                    testlib.wait_for_ejected_node(node)
                except AssertionError:
                    print(
                        f"Wait for ejected node {node} "
                        f"to be ejected timed-out, "
                        f"attempting to collect logs "
                        f"anyway")
            start_time = floor(
                datetime.now(timezone.utc).timestamp())
            testlib.start_log_collection(
                node, taskRegexp=log_collection_regex)
            path = testlib.wait_for_log_collection(
                node, start_time)
            print(
                f"Collected logs for {node.url}: {path}")
        return time.time_ns() - collect_start_time

    def start_new_version_nodes(self, count):
        """Start `count` nodes on the version under test, outside the cluster.

        They are running but not joined: whatever drives the upgrade decides
        when, and whether, they become cluster members. That is the point --
        one kind of upgrade swaps replacement nodes in, another upgrades the
        existing nodes in place and never asks for any, and a rolling one
        wants them a node at a time.

        Returns the new nodes.
        """
        assert not self.is_existing_cluster(), \
            "Can't start nodes on a pre-existing cluster"
        assert self.address is not None, \
            "cluster was built without an address; cannot start more nodes"

        start_index = self.first_node_index + len(self._nodes)
        port = cluster_run_lib.base_api_port + start_index
        start_args = {**deepcopy(self.start_args),
                      'start_index': start_index,
                      'num_nodes': count}

        processes = []
        nodes = []
        urls = []
        try:
            print(f"Starting {count} node(s) on the version under test")
            processes = cluster_run_lib.start_cluster(**start_args)
            nodes = [testlib.Node(host=self.address, port=port + i,
                                  auth=self.auth)
                     for i in range(count)]
            urls = get_node_urls(nodes)
            node_init(self.auth, num_nodes=count, start_index=start_index,
                      protocol=self.protocol, hostname=self.address)
        except Exception:
            # Only tear down what this call started; the cluster it was
            # called on is the caller's to deal with.
            if processes:
                kill_nodes(processes, urls, get_terminal_attrs(), self.auth)
            raise

        # Track them in _nodes so smog_check and process management see them,
        # but do NOT join them.
        self._nodes.extend(nodes)
        self.new_version_nodes.extend(nodes)
        self.node_versions.extend([upgrade.CURRENT] * count)

        remove_cluster_from_auto_kill(self.index)
        self.processes += processes
        add_cluster_to_auto_kill(self.index, self.processes,
                                 get_node_urls(self._nodes), self.auth)
        return nodes

    def stop_all_nodes(self):
        assert not self.is_existing_cluster(), "Can't stop pre-existing cluster"

        for node in self._nodes:
            self.stop_node(node)

    def _start_nodes(self, version, first_index, count,
                     master_passwords=None):
        """Start `count` nodes at `first_index` from `version`'s binaries.

        Which release a node runs is decided here, by whose cluster_run_lib
        starts it. Its data comes from root_dir and start_index, which this
        does not touch, so starting a node from a different release than
        last time upgrades it in place.
        """
        lib = upgrade.get_cluster_run_lib(version)
        start_args = {**deepcopy(self.start_args),
                      'start_index': self.first_node_index + first_index,
                      'num_nodes': count,
                      'master_passwords': _passwords_for_run(
                          master_passwords, first_index, count)}
        # An older release's start_cluster may not take every argument this
        # one does. This one's must take them all, so it is not filtered.
        if version is not upgrade.CURRENT:
            start_args = legacy_cluster.filter_to_supported_params(
                lib.start_cluster, start_args)
        processes = lib.start_cluster(**start_args)
        assert len(processes) == count
        # In place: atexit holds a reference to this exact list object.
        for offset, process in enumerate(processes):
            self.processes[first_index + offset] = process
        return processes

    def _version_runs(self):
        """[(version, first index, count)] over maximal same-version runs.

        start_cluster() takes a start index and a count, so it can only ever
        start a contiguous block of nodes, all from the one release. A
        cluster part-way through an upgrade has more than one release in it,
        so restarting all of it means one call per run of nodes that share
        a version.
        """
        runs = []
        for index, version in enumerate(self.node_versions):
            if runs and runs[-1][0] == version and \
                    runs[-1][1] + runs[-1][2] == index:
                runs[-1][2] += 1
            else:
                runs.append([version, index, 1])
        return [tuple(run) for run in runs]

    def restart_all_nodes(self, master_passwords=None):
        assert not self.is_existing_cluster(), \
            "Can't restart pre-existing cluster"

        for node in self._nodes:
            if self.is_node_started(node):
                self.stop_node(node)

        # Not using restart_node() here, as we want to start nodes in
        # parallel -- which start_cluster() does, within one run.
        for version, first_index, count in self._version_runs():
            self._start_nodes(version, first_index, count, master_passwords)

        self.wait_for_nodes_to_be_healthy()

    def upgrade_node_in_place(self, node):
        """Stop one node and bring it back up on the version under test.

        It keeps its data directory, so it comes back holding everything it
        held before. That is what lets a node be delta-recovered after being
        upgraded rather than having to resync from scratch.

        The rest of the cluster stays up, so unlike the whole-cluster
        version this does not wait for cluster-wide health: the node is
        typically failed over while this runs, and the caller decides when
        it rejoins.
        """
        assert not self.is_existing_cluster(), \
            "Can't upgrade a node of a pre-existing cluster"

        index = self._nodes.index(node)
        self.stop_node(node)
        # Set before starting, so a failure part-way leaves the version
        # describing what was attempted rather than where we came from.
        self.node_versions[index] = upgrade.CURRENT
        self._start_nodes(upgrade.CURRENT, index, 1)
        self.wait_for_web_service(node=node)

    def upgrade_all_nodes_in_place(self):
        """Stop every node and bring it back up on the version under test.

        This is what an offline upgrade is. The data directory is fixed by
        root_dir and start_index, neither of which changes, while the
        binaries come from whichever checkout's cluster_run_lib starts the
        node -- so the nodes come back on the new release holding the old
        release's config and data, and each climbs
        ns_config_default:upgrade_config/1 as it boots.

        The cluster is down for the duration, so the caller must keep this
        inside a single reported test: the harness logs to every node
        between tests and would report a pile of unrelated failures.
        """
        assert not self.is_existing_cluster(), \
            "Can't upgrade a pre-existing cluster"

        self.stop_all_nodes()
        # Set before starting, so that a failure part-way leaves the versions
        # describing what was attempted rather than the release we came from.
        self.node_versions = [upgrade.CURRENT] * len(self._nodes)
        for version, first_index, count in self._version_runs():
            self._start_nodes(version, first_index, count)

        self.wait_for_web_service()
        self.wait_for_nodes_to_be_healthy()

    def stop_node(self, node):
        assert not self.is_existing_cluster(), "Can't stop pre-existing cluster"

        if not self.is_node_started(node):
            assert False, f"Node {node} not started"

        print(f"Teardown node {node}")
        idx = self._nodes.index(node)
        processes = [self.processes[idx]]
        urls = [self._nodes[idx].url]
        kill_nodes(processes, urls, get_terminal_attrs(), self.auth)
        self.processes[idx] = None

    def restart_node(self, node, master_passwords=None):
        # master_passwords is keyed by the node's index in the cluster, as
        # for restart_all_nodes(), not from 0 for this node.
        assert not self.is_existing_cluster(), \
               "Can't restart a node on a pre-existing cluster"

        if self.is_node_started(node):
            self.stop_node(node)

        print(f"Starting node {node}")
        idx = self._nodes.index(node)
        self._start_nodes(self.node_versions[idx], idx, 1, master_passwords)

    def is_existing_cluster(self):
        return self.start_args is None

    def is_node_started(self, node):
        return (self.is_existing_cluster() or
                self.processes[self._nodes.index(node)] is not None)

    def get_available_cluster_node(self):
        for n in self.connected_nodes:
            if self.is_node_started(n):
                return n
        raise Exception("No started node found")

    # Check every 0.5s until there is no rebalance running or 60s have passed
    def wait_for_rebalance(self, timeout_s=60, interval_s=0.5,
                           wait_balanced=False, balanced_timeout=10,
                           balanced_interval=0.5, verbose=False):
        node = self.get_available_cluster_node()
        print(f"Waiting for rebalance on {node.url}")
        return cluster_run_lib.wait_for_rebalance(node.url,
                                                  timeout_s, interval_s,
                                                  wait_balanced,
                                                  balanced_timeout,
                                                  balanced_interval,
                                                  verbose,
                                                  auth=node.auth)

    # Rebalance the cluster, and possibly eject nodes at the same time.
    # Can optionally wait for the rebalance to finish.
    # Note, when using expected_error or initial_expected_error, the TestSet
    # is responsible for ensuring that if there is an unexpected rebalance, the
    # cluster is still in an equivalent state after teardown to its state before
    # the TestSet was executed on the cluster.
    def rebalance(self, ejected_nodes=None, wait=True,
                  wait_for_ejected_nodes=None, timeout_s=60,
                  verbose=False, expected_error=None, initial_code=200,
                  initial_expected_error=None, plan_uuid=None,
                  # Specifies the node doing the rebalance
                  node=None):
        cluster_or_node = self if node is None else node

        # We have to use the otpNode names instead of the node ips.
        otp_nodes = testlib.get_otp_nodes(self)

        # Filter out ejected_nodes which don't have an otp_node (meaning they
        # are not currently part of the cluster).
        if ejected_nodes is not None:
            for ejected_node in ejected_nodes:
                if not ejected_node.hostname() in otp_nodes.keys():
                    ejected_nodes.remove(ejected_node)

        # It is unlikely that known_nodes should ever need to be manually
        # generated, as the list of nodes retrieved here is the only accepted
        # value
        known_nodes_string = ",".join(otp_nodes.values())

        if ejected_nodes is None:
            ejected_nodes_string = ""
        else:
            # Get the otp nodes to eject by checking the port of each entry in
            # the /nodeStatuses result, and comparing against the port of each
            # node to be ejected
            ejected_nodes_string = ",".join(otp_nodes[node.hostname()]
                                            for node in ejected_nodes)

        data = {'knownNodes': known_nodes_string,
                'ejectedNodes': ejected_nodes_string}

        if plan_uuid is not None:
            data["planUUID"] = plan_uuid

        if verbose:
            print(f"Starting rebalance with {data}")

        if initial_expected_error is None:
            # When we failover a node, we don't remove it from connected_nodes
            # because it is part of the cluster until rebalance ejects it,
            # therefore we keep track of any failed nodes before rebalance, so
            # they are accounted for in ejected_nodes and can be removed from
            # connected_nodes
            resp = testlib.get_succ(self, "/pools/default")
            failed_hostnames = \
                [n["hostname"] for n in resp.json()["nodes"]
                 if n["clusterMembership"] == "inactiveFailed"]
            failed_nodes = \
                [node for node in self.connected_nodes
                 if node.hostname() in failed_hostnames]

            if failed_nodes:
                if ejected_nodes is not None:
                    ejected_nodes += failed_nodes
                else:
                    ejected_nodes = failed_nodes

            testlib.post_succ(cluster_or_node, "/controller/rebalance",
                              data=data, expected_code=initial_code)

            # Update connected_nodes with any changes so that wait_for_rebalance
            # doesn't query a node that is being removed
            if ejected_nodes is not None:
                for ejected_node in ejected_nodes:
                    self.connected_nodes.remove(ejected_node)

            if wait_for_ejected_nodes is None:
                wait_for_ejected_nodes = wait

            # Optionally wait for the rebalance to complete
            if wait:
                # Note: We wait for the cluster to be balanced (unless there are
                # errors)
                error = self.wait_for_rebalance(timeout_s=timeout_s,
                                                wait_balanced=True,
                                                verbose=verbose)
                assert error is expected_error, \
                    f"Expected final rebalance status: {expected_error}\n" \
                    f"Found: {error}"

                expected_nodes = [node.hostname()
                                  for node in self.connected_nodes]

                def nodes_are_expected():
                    resp = testlib.get_succ(self, "/pools/default")
                    nodes = [n["hostname"] for n in resp.json()["nodes"]]
                    print(f"Got nodes: {nodes}")
                    print(f"Expected nodes: {expected_nodes}")
                    return sorted(nodes) == sorted(expected_nodes)

                # Wait until the cluster's nodes are as expected
                testlib.poll_for_condition(
                    nodes_are_expected, sleep_time=1, attempts=30,
                    msg=f"wait for nodes in /pools/default to be consistent")

            if wait_for_ejected_nodes:
                if ejected_nodes is not None:
                    for n in ejected_nodes:
                        testlib.wait_for_ejected_node(n)

        else:
            r = testlib.post_fail(cluster_or_node, "/controller/rebalance",
                                  data=data, expected_code=initial_code)
            assert re.match(initial_expected_error, r.text) is not None, \
                f"Expected rebalance error: {initial_expected_error}\n" \
                f"Found: {r.text}"

    # Add new_node to the cluster, and optionally perform a rebalance
    def add_node(self, new_node, services=None, do_rebalance=False,
                 use_client_cert_auth=False, auth=None,
                 verbose=False, expected_code=200, expected_error=None):
        cluster_node = self.get_available_cluster_node()
        if services is None:
            services = cluster_node.get_services()

        # Credentials may travel alongside the certificate: the node being
        # added may be configured not to accept the certificate as proof of
        # identity on its own.
        data = {}
        if use_client_cert_auth:
            data["clientCertAuth"] = "true"
        if auth is not None:
            data["user"], data["password"] = auth
        elif not use_client_cert_auth:
            data["user"] = self.admin_user()
            data["password"] = self.admin_password()

        # Can only add nodes with the https address, which requires the 1900X
        # port
        data.update({"hostname": new_node.https_service_url()
                    if self.is_enterprise else new_node.url,
                    "services": get_services_string(services)})
        if verbose:
            print(f"Adding node {data}")
        r = testlib.post_succ(cluster_node, f"/controller/addNode", data=data,
                              expected_code=expected_code,
                              timeout=240)

        if expected_code==200:
            # Update connected_nodes with the newly added node
            self.connected_nodes.append(new_node)

            if do_rebalance:
                self.rebalance(verbose=verbose, expected_error=expected_error)
        return r

    def do_join_cluster(self, new_node, services=None, do_rebalance=False,
                        verbose=False, expected_code=200,
                        use_client_cert_auth=False,
                        auth=None):
        cluster_node = self.get_available_cluster_node()
        if services is None:
            services = cluster_node.get_services()

        data = {"hostname": cluster_node.https_service_url()
                            if self.is_enterprise else
                            cluster_node.url,
                "services": get_services_string(services)}

        # See add_node: credentials may travel alongside the certificate.
        if use_client_cert_auth:
            data['clientCertAuth'] = 'true'
        if auth is not None:
            data['user'], data['password'] = auth
        elif not use_client_cert_auth:
            data['user'] = self.admin_user()
            data['password'] = self.admin_password()

        if verbose:
            print(f"doJoinCluster with {data}")
        r = testlib.post_succ(
            path="/node/controller/doJoinCluster",
            cluster_or_node=new_node,
            data=data,
            expected_code=expected_code,
            timeout=240)

        if expected_code==200:
            # Update connected_nodes with the newly added node
            self.connected_nodes.append(new_node)

            if do_rebalance:
                self.rebalance(wait=True, verbose=verbose)
        return r

    def failover_node(self, victim_node, graceful=True, allow_unsafe=False,
                      verbose=False, victim_otp_node=None, expected_code=200):
        if victim_otp_node is None:
            # We have to use the otpNode names instead of the node ips.
            otp_nodes = testlib.get_otp_nodes(self)
            victim_otp_node = otp_nodes[victim_node.hostname()]

        data = {"user": self.admin_user(),
                "password": self.admin_password(),
                "otpNode": f"{victim_otp_node}",
                "allowUnsafe": "true" if allow_unsafe else "false"}
        if verbose:
            print(f"Failing over node {data}")
        failover_type = "startGracefulFailover" if graceful else "startFailover"
        non_victim_nodes = [x for x in self.connected_nodes if x != victim_node]
        if expected_code == 200:
            r = testlib.post_succ(non_victim_nodes[0],
                                  f"/controller/{failover_type}",
                                  data=data)

            if allow_unsafe:
                self.connected_nodes.remove(victim_node)

            # Wait for the failover to complete.
            # Note: Failover doesn't result in a balanced cluster, so we don't
            # wait for the cluster to be balanced.
            self.wait_for_rebalance(wait_balanced=False, verbose=verbose)
        else:
            r = testlib.post_fail(non_victim_nodes[0],
                                  f"/controller/{failover_type}",
                                  data=data,
                                  expected_code=expected_code)
        return r

    def eject_node(self, toEjectNode, viaNode):
        data = {"otpNode": f"{toEjectNode.otp_node()}"}
        testlib.post_succ(viaNode, '/controller/ejectNode', data=data)
        testlib.wait_for_ejected_node(toEjectNode)
        self.connected_nodes.remove(toEjectNode)

    def set_recovery_type(self, node, recovery_type="full", verbose=False):
        assert recovery_type in ["full", "delta"]
        otp_nodes = testlib.get_otp_nodes(self)
        if node.hostname() in otp_nodes:
            otp_node = otp_nodes[node.hostname()]
        else:
            raise RuntimeError(f"Failed to find {node.hostname()} in otp_nodes")

        data = {"user": self.admin_user(),
                "password": self.admin_password(),
                "otpNode": f"{otp_node}",
                "recoveryType": recovery_type}
        if verbose:
            print(f"Recoverying {node.hostname()} with type {recovery_type}")
        r = testlib.post_succ(self, f"/controller/setRecoveryType",
                              data=data)
        return r

    def recover_node(self, node, recovery_type="full", do_rebalance=False,
                     verbose=False):
        r = self.set_recovery_type(node, recovery_type=recovery_type,
                                   verbose=verbose)
        if do_rebalance:
            self.rebalance(wait=True, verbose=verbose)
        return r

    # Wait for all associated nodes be responsive, each with a 60s timeout.
    # This is specifically important for nodes that are not connected to the
    # cluster, in the case that they need to be immediately added back in to the
    # cluster, because these nodes will not be responsive immediately after
    # they are removed from the cluster.
    def wait_nodes_up(self, timeout_s=60, verbose=False):
        cluster_run_lib.wait_nodes_up(
            timeout_s=timeout_s,
            node_urls=get_node_urls(self._nodes),
            verbose=verbose,
            auth=self.auth)

    def create_bucket(self, data, verbose=False, expected_code=202, sync=False):
        """
        Make a request to create a bucket on the cluster, by default expecting
        the request to succeed with status code 202. If a rebalance is
        occurring, the request will be made once the rebalance is complete.

        :param data: Payload to provide to the bucket creation endpoint
        :param verbose: Enable additional logging
        :param expected_code: The status code that is expected to be returned,
         by default 202
        :param sync: Enable waiting for the bucket to be ready on all nodes
         before returning
        :return: Response to the bucket creation request
        """
        # We can create a bucket without the cluster being balanced, so we
        # should only wait for the rebalance itself to occur, so that we don't
        # get an error creating the bucket
        self.wait_for_rebalance(wait_balanced=False, verbose=verbose)
        response = testlib.post_succ(self, "/pools/default/buckets",
                                     expected_code=expected_code, data=data,
                                     retry_on_503=3)

        # When the bucket creation was successful, we may wish to wait for the
        # bucket to be ready on all nodes
        if sync and response.status_code == 202:
            name = data["name"]
            self.wait_for_bucket(name)
        return response

    def wait_for_nodes_to_be_healthy(self):
        testlib.poll_for_condition(
            lambda: self.are_nodes_healthy(),
            sleep_time=0.5,
            timeout=60,
            # /pools/default returns 500 while ns_server is starting
            retry_on_assert=True)

    def are_nodes_healthy(self):
        print("Checking if nodes are healthy")
        resp_json = testlib.get_succ(self, "/pools/default/").json()
        nodes_json = resp_json["nodes"]
        for node in nodes_json:
            if node["status"] != "healthy":
                return False
        return True

    def wait_for_bucket(self, name):
        testlib.poll_for_condition(
            lambda: self.is_bucket_healthy_on_all_nodes(name),
            sleep_time=0.5, timeout=60)

    def update_bucket(self, data, verbose=False, expected_code=200):
        # Note: no need to wait for the cluster to be balanced
        self.wait_for_rebalance(wait_balanced=False, verbose=verbose)
        bucket_name = data['name']
        return testlib.post_succ(self, f"/pools/default/buckets/{bucket_name}",
                                 data=data, expected_code=expected_code,
                                 retry_on_503=3)

    def delete_bucket(self, name, verbose=False):
        # Note: no need to wait for the cluster to be balanced
        self.wait_for_rebalance(wait_balanced=False, verbose=verbose)
        return testlib.ensure_deleted(self, f"/pools/default/buckets/{name}")

    def is_bucket_healthy_on_all_nodes(self, name):
        # Check if bucket is in the buckets list yet
        all_buckets_json = testlib.get_succ(
            self, "/pools/default/buckets", retry_on_503=3).json()
        bucket_missing = True
        for bucket in all_buckets_json:
            if name == bucket["name"]:
                bucket_missing = False
                break
        if bucket_missing:
            return False

        # Check if the bucket is healthy on every node
        r = testlib.get_succ(self,
                             f"/pools/default/buckets/{name}",
                             retry_on_503=3)
        nodes = r.json()["nodes"]
        if len(nodes) == 0:
            return False

        for node in nodes:
            if node["status"] != "healthy":
                return False

        return True

    # Return nodes running the specified service.
    def get_nodes_hosting_service(self, service: Service):
        service_string = service.value
        resp = testlib.get_succ(self, "/pools/nodes").json()
        node_hostnames = [node_info['hostname']
                          for node_info in resp["nodes"]
                          if service_string in node_info['services']]
        return [node for node in self._nodes
                if node.hostname() in node_hostnames]


    def get_orchestrator_node(self, node=None):
        cluster_or_node = self if node is None else node
        resp = testlib.get_succ(cluster_or_node,
                                "/pools/default/terseClusterInfo")
        orchestrator = resp.json()['orchestrator']
        resp = testlib.get_succ(cluster_or_node, "/pools/nodes").json()
        nodes = resp['nodes']
        orchestrator_hostname = ""
        is_serviceless = False
        for i in range(len(resp["nodes"])):
            if nodes[i]['otpNode'] == orchestrator:
                assert orchestrator_hostname == ""
                orchestrator_hostname = nodes[i]['hostname']
                is_serviceless = (nodes[i]['services'] == [])
        return orchestrator_hostname, is_serviceless

    # Wait until one of the nodes has been selected orchestrator. This
    # handles windows (e.g. node removal) where this might not be the case.
    # It is also used in unsafe failover to wait until the orchestrator has
    # transitioned to the desired node (orch_node). Nodes other than orch_node
    # may not be reachable when orch_node is specified.
    def wait_for_orchestrator(self, orch_node=None):
        retries = 60
        while retries > 0:
            orchestrator_hostname, _ = self.get_orchestrator_node(orch_node)
            if orchestrator_hostname != "":
                for node in self._nodes:
                    if orch_node is not None and node != orch_node:
                        continue
                    if node.hostname() == orchestrator_hostname:
                        return node
            time.sleep(0.5)
            retries -= 1

        raise RuntimeError("orchestrator node not found")

    def wait_for_web_service(self, node=None):
        """
        Helper function to wait until the web service is able to respond
        to a /pools request
        """
        if node is None:
            node = self.connected_nodes[0]
        def is_web_server_up():
            try:
                r = testlib.get_succ(node, '/pools')
                return True
            except Exception:
                return False

        testlib.poll_for_condition(
                is_web_server_up,
                sleep_time=1,
                attempts=30,
                timeout=60,
                msg="waiting for web service to restart")

    @testlib.no_output_decorator
    def wait_for_services(self, requirements, timeout=120):
        """
        Wait until the services required by the given requirements respond
        on every connected node running them. Nodes report healthy well
        before services like cbas start serving requests.
        """
        for node in self.connected_nodes:
            # Services don't start on nodes that aren't rebalanced in yet
            if node.get_cluster_membership() != 'active':
                continue
            node_services = node.get_services(use_cache=False)
            for service, path in SERVICE_READINESS_PATHS.items():
                if not requirements.has_service(service) or \
                   service not in node_services:
                    continue

                def is_service_up():
                    try:
                        testlib.get_succ(node, path, service=service,
                                         verbose=False)
                        return True
                    except RequestException:
                        return False

                testlib.poll_for_condition(
                    is_service_up,
                    sleep_time=0.5,
                    timeout=timeout,
                    retry_on_assert=True,
                    msg=f"waiting for {service.value} on {node}")

    def disable_auto_failover(self):
        r = testlib.get_succ(self, '/settings/autoFailover').json()
        autofailover_enabled = r['enabled']
        autofailover_timeout = r['timeout']
        if autofailover_enabled:
            testlib.post_succ(self, "/settings/autoFailover",
                              data={"enabled": "false"})
            # The setting reaches other nodes via async ns_config replication,
            # so we need to wait for it to be propagated before returning
            for node in self.connected_nodes:
                testlib.poll_for_condition(
                    lambda: not testlib.get_succ(
                        node, '/settings/autoFailover').json()['enabled'],
                    sleep_time=0.1,
                    timeout=60,
                    msg=f"waiting for auto-failover disabled on {node}")
            return {"enabled": "true", "timeout": autofailover_timeout}
        else:
            return None

    def maybe_enable_auto_failover(self, settings):
        if settings is not None:
            testlib.post_succ(self, "/settings/autoFailover",
                              data=settings)

    def toggle_n2n_encryption(self, enable=True):
        """
        Helper function to enable/disable node to node encryption for all nodes
        in cluster.
        Note: It doesn't change nodes in self._nodes that are not members of
        the cluster
        :param self: Cluster object to send requests to
        :param enable: Whether node to node encryption should be enabled.
        """
        # Need to disable autoFailover before other settings can change
        auto_failover_settings = self.disable_auto_failover()

        for node in self.connected_nodes:
            # Create an external listener
            testlib.post_succ(node, "/node/controller/enableExternalListener",
                              data={"nodeEncryption": "on"
                                    if enable else "off"})

        for node in self.connected_nodes:
            # Change the node-to-node encryption settings
            testlib.post_succ(node, "/node/controller/setupNetConfig",
                              data={"nodeEncryption": "on"
                                    if enable else "off"})

        for node in self.connected_nodes:
            # Disable any unused listeners
            testlib.post_succ(node,
                              "/node/controller/disableUnusedExternalListeners")

        self.maybe_enable_auto_failover(auto_failover_settings)

    def can_write(self, bucket, doc):
        def f():
            r = testlib.post(
                self, f"/pools/default/buckets/{bucket}/docs/{doc}",
                data="")
            return r.status_code == 200
        return f

    def spare_node(self):
        spare_nodes = self.disconnected_nodes()
        assert len(spare_nodes) > 0, "There is no known node that is not " \
                                     "connected to the cluster"
        return spare_nodes[0]

    @testlib.no_output_decorator
    def smog_check(self):
        print("Starting cluster smog check")
        # We need to make sure that our representation of the cluster
        # is consistent and correct because is_met() functions may rely on it
        for n in self._nodes:
            if n in self.connected_nodes:
                try:
                    r = testlib.get(n, '/pools/default')
                except RequestException as e:
                    raise InconsistentClusterError(
                        f"Couldn't reach {n} /pools/default. "
                        f"Got RequestException: {e}")
                if r.status_code != 200:
                    raise InconsistentClusterError(
                        f"Node {n} expected to be connected but got status "
                        f"{r.status_code} from /pools/default, with message "
                        f"{r.text}")
                got_nodes = r.json()['nodes']
                if len(got_nodes) != len(self.connected_nodes):
                    raise InconsistentClusterError(
                            'Number of nodes in the cluster is unexpected.\n' \
                            f'Got nodes: {got_nodes}\n' \
                            f'Expected: {self.connected_nodes}')
            else:
                try:
                    r = testlib.get(n, '/pools')
                except requests.exceptions.RequestException as e:
                    raise InconsistentClusterError(
                        f"Couldn't reach {n} /pools. Got RequestException: {e}")
                if r.status_code != 200:
                    raise InconsistentClusterError(
                        f"Node {n} expected to be up but got status "
                        f"{r.status_code} from /pools, with message {r.text}")
                if len(r.json()['pools']) > 0:
                    raise InconsistentClusterError(
                            f'Node {n} is not expected to be part of ' \
                            f'the cluster: {self}')
        print("Smog check finished successfully")

    def repair_requirements(self, what_to_repair):
        # Attempt to satisfy the requirements with the existing cluster if
        # possible
        satisfiable, unsatisfied = what_to_repair.is_satisfiable(self)
        if len(unsatisfied) == 0:
            return []
        if satisfiable:
            for requirement in unsatisfied:
                with testlib.no_output("make_met"):
                    print(f'Trying to fix unmet requirement: {requirement}...')
                    requirement.make_met(self)
            # We should not have unmet requirements at this point.
            # If we do, it is a bug in make_met() or in is_met()
            if len(unmet:=what_to_repair.get_unmet_requirements(self)) > 0:
                raise InconsistentClusterError(
                        'Internal error. Unmet requirements: ' + str(unmet))
            return []
        return unsatisfied

    def maybe_repair_cluster_requirements(self):
        self.smog_check()
        if self.requirements is None:
            return []
        testlib.maybe_print(
            f'Checking cluster requirements: {self.requirements}...')
        return self.repair_requirements(self.requirements)

    def update_requirements(self, new_requirements):
        if self.requirements is None:
            # No requirements are currently enforced (e.g. a prior testset's
            # teardown() cleared them because it left the cluster in a state
            # that no longer satisfies its own requirements). Adopt the new
            # requirements wholesale rather than updating a non-existent set.
            self.set_requirements(new_requirements)
        else:
            self.requirements.update(new_requirements)

    def set_requirements(self, requirements):
        self.requirements = deepcopy(requirements)

    def memory_quota(self):
        r = testlib.get_succ(self, '/pools/default')
        return r.json()['memoryQuota']

    def get_cluster_uuid(self):
        r = testlib.get_succ(self, '/pools/default/terseClusterInfo')
        return r.json()['clusterUUID']

    def admin_user(self):
        return self.auth[0]

    def admin_password(self):
        return self.auth[1]

    def get_cluster_path(self, index_offset=0):
        cluster_data_name = f'test_cluster_data-{self.index+index_offset}'
        return os.path.join(testlib.get_cluster_test_dir(), cluster_data_name)

    def get_cookie(self):
        return testlib.post_succ(self, "/diag/eval",
                                 data="erlang:get_cookie()").text

    def get_bucket_uuid(self, bucket, none_if_not_found=False):
        r = testlib.get(self, f'/pools/default/buckets/{bucket}',
                        retry_on_503=3)
        if r.status_code == 404 and none_if_not_found:
            return None
        assert r.status_code == 200, testlib.format_http_error(r, [200])
        r = r.json()
        return r['uuid']

    def get_node_from_hostname(self, hostname):
        nodes = [node for node in self._nodes if node.hostname() == hostname]
        assert len(nodes) == 1
        return nodes[0]

    def get_buckets(self):
        r = testlib.get_succ(self, f'/pools/default/buckets', retry_on_503=3)
        return r.json()

    def get_bucket(self, name):
        return testlib.json_response(
            testlib.get_succ(self, f"/pools/default/buckets/{name}",
                             retry_on_503=3),
            "non-json response for " + f"/pools/default/buckets/{name}")

    def get_vbucket_map(self, name):
        resp = testlib.diag_eval(
            self,
            f'{{ok, BucketConfig}} = ns_bucket:get_bucket("{name}"),'
            '{json, proplists:get_value(map, BucketConfig)}.')
        return testlib.json_response(resp, "non-json response for bucket map")

    def get_counters(self):
        r = testlib.get_succ(self, f'/pools/default/')
        return r.json()['counters']

    def get_counter(self, counter_name):
        counters = self.get_counters()
        if counter_name not in counters:
            return 0

        return self.get_counters()[counter_name]

    def poll_for_counter_value(self, counter_name, value, timeout=60,
                               sleep_time=0.5):
        testlib.poll_for_condition(
            lambda: self.get_counter(counter_name) == value,
            timeout=timeout,
            sleep_time=sleep_time
        )

    def ensure_coverage_modules_loaded(self):
        module_list = testlib.config.get('code_coverage_modules')
        if not module_list:
            return
        # Build Erlang list of strings: ["mod1","mod2",...]
        mods_term = "[" + ",".join(f'"{m}"' for m in module_list) + "]"
        code = f"cb_cover:ensure_loaded({mods_term})."
        verbose = testlib.config['verbose']
        testlib.post_succ(self, "/diag/eval", data=code, verbose=verbose)


def get_services_string(services: List[Service]):
    return ",".join(services_to_strings(services))


class InconsistentClusterError(Exception):
    pass

class StartClusterError(Exception):
    def __init__(self, error, cluster_index):
        self.error = error
        self.cluster_index = cluster_index

    def __str__(self):
        return f"Failed to start cluster#{self.cluster_index}: {self.error}"
