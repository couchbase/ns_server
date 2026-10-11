#!/usr/bin/env python3
#
# @author Couchbase <info@couchbase.com>
# @copyright 2020-Present Couchbase, Inc.
#
# Use of this software is governed by the Business Source License included in
# the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
# file, in accordance with the Business Source License, use of this software
# will be governed by the Apache License, Version 2.0, included in the file
# licenses/APL2.txt.

import atexit
import logging
logging.getLogger("couchbase.metrics").setLevel(logging.WARNING)

import os
import sys
import getopt
import shutil
import inspect
from datetime import datetime
from difflib import get_close_matches

import requests
import glob
import time
import random
import pprint
from copy import deepcopy
import builtins
import subprocess
import json

# Pretty prints any tracebacks that may be generated if the process dies
from traceback_with_variables import activate_by_import

import testlib

sys.path.append(testlib.get_pylib_dir())

import cluster_run_lib
from testlib import UnmetRequirementsError, TestError
from testlib.cluster import InconsistentClusterError, StartClusterError
from testlib import test_tag_decorator
from testlib import diff_coverage
from testlib import upgrade
from testlib.util import Service, strings_to_services

from testsets import \
    audit_tests, \
    authn_tests, \
    auto_failover_test, \
    sample_buckets, \
    ldap_tests, \
    tasks_test, \
    saml_tests, \
    bucket_deletion_test, \
    node_addition_tests, \
    users_backup_tests, \
    prom_sd_config_test, \
    serviceless_node_tests, \
    bucket_migration_test, \
    bucket_test, \
    internal_creds_rotation_tests, \
    pass_hashing_settings_tests, \
    secret_management_tests, \
    cert_load_tests, \
    alerting_tests, \
    resource_management_test, \
    stats_tests, \
    collection_tests, \
    web_server_tests, \
    cbauth_cache_config_tests, \
    hard_reset_test, \
    crud_tests, \
    settings_managers_tests, \
    users_tests, \
    web_settings_tests, \
    native_encryption_tests, \
    cont_backup_encryption_tests, \
    rest_eject_test, \
    node_remap_tests, \
    services_topology_tests, \
    cbcollect_tests, \
    config_remap_tests, \
    cli_integration_tests, \
    metakv2_tests, \
    app_telemetry_tests, \
    jwt_tests, \
    bucket_dirs_cleanup_tests, \
    fusion_tests, \
    metakv_tests, \
    ce_rebalance_tests, \
    rebalance_tests, \
    external_catalog_tests, \
    external_collection_tests, \
    throttle_tests, \
    credential_store_tests, \
    crl_tests, \
    rogue_node_ejection_tests, \
    oidc_tests, \
    leave_marker_startup_tests, \
    node_info_tests, \
    bucket_flush_tests, \
    crash_dump_tests, \
    tls_settings_tests

tmp_cluster_dir = os.path.join(testlib.get_cluster_test_dir(),
                               "test_cluster_data")

log_collection_default_regex = (r".*diags"
                                r"|master events"
                                r"|couchbase logs \(memcached.*\)"
                                r"|Collecting .*/snapshots"
                                r"|Chronicle dump"
                                r"|couchbase logs \(debug.log\)"
                                r"|couchbase logs \(json_rpc.log\)"
                                r"|cbcollect_info.log")

code_coverage_excluded_modules = ["ale_transform", "cut" ,
                                  "ns_server_testrunner_api"]

USAGE_STRING = f"""
Usage: {{program_name}}
    [--cluster | -c <address>:<port>]
        Specify already started cluster to connect to.
    [--user | -u <admin>]
        Username to be used when connecting to an existing cluster.
        Default: Administrator. Only used with --cluster | -c
    [--password | -p <admin_password>]
        Password to be used when connecting to an existing cluster.
        Default: asdasd. Only used with --cluster | -c
    [--num-nodes | -n <num_nodes>]
        Number of nodes available for an existing cluster. Use when not all
        nodes are already connected, for tests that need this configuration.
        When unspecified, num_nodes is assumed to be equal to the number of
        connected nodes. Only used with --cluster | -c
    [--tests | -t <test_spec>[, <test_spec> ...]]
        <test_spec> := <test_class>[.test_name]
        Start only specified tests. With '--upgrade-from', <test_class> may
        also be UpgradeChecks, for every upgrade testset, or an upgrade check
        suite such as AlertsUpgradeChecksFrom76, for the upgrade testsets
        built from that suite alone.
    [--list | -l]
        List all available tests and exit
    [--with-tags <tag>[, <tag> ...]]
        Run only tests with at least one of the specified tags
    [--without-tags <tag>[, <tag> ...]]
        Run only tests with none of the specified tags
    [--ignore-unknown-tags]
        Don't give an error if tags are specified that aren't recognised.
        Used for commit-validation jobs across multiple branches which may have
        different known tags.
    [--keep-tmp-dirs | -k]
        Keep any test_cluster_data dirs after tests finish, even if they pass
    [--dont-intercept-output | -o]
        Display output from tests. By default, output is suppressed (unless the
        test fails). Setting this option forces output to be displayed even for
        successful test runs
    [--seed | -s <string>]
        Specify a seed to be set for python pseudo-random number generator
    [--verbose | -v]
        Print more debug information
    [--dry-run]
        Do not actually run tests (useful for framework debugging)
    [--dont-reuse-clusters]
        Start a separate cluster for each testset
    [--randomize-clusters]
        Randomize requirements that are not explicitly set
    [--random-order]
        Randomize order of tests
    [--testset-iterations=N]
        Run each testset N times (1 by default)
    [--test-iterations=M]
        Run each test M times (1 by default)
    [--start-index=N]
        Use N as a start-index for all started clusters
    [--stop-after-error]
        Stop running testsets after the first error
    [--collect-logs-after-error]
        Collect a zip of logs for each node in and out of the cluster after a
        failed test
    [--logs-task-regex=Regex]
        Specify the Regex for log collection after any errors.
        If no Regex is specified, the following regex will be used:
        {log_collection_default_regex}
    [--dont-report-time]
        Do not prepend any output with current time
    [--test-timeout=N]
        Set test timeout to N seconds
    [--no-res-alignment]
        Do not right align the result column in the output
    [--no-wrap]
        Do not wrap the output to the screen width
    [--code-coverage-modules=<mods|all>]
        Enable code coverage collection. A comma-separated list of module names
        or 'all' to scan all modules in ns_server/apps/*/src/.
        Disabled by default.
    [--coverage-output-format=<html|txt|all>]
        Output format for coverage report. Default: html.
        html - HTML reports only
        txt  - Text reports only (per-module .txt files)
        all  - Both HTML and text reports
    [--diff-coverage[=<base>]]
        Collect code coverage for the modules you changed and report which of
        the changed lines the tests actually executed. Implies code coverage
        collection, so the same rebuild is required. The working tree is
        always one side of the comparison, because that is what was compiled
        and ran; the base gives the other side:
        (none)|uncommitted - HEAD, i.e. everything not committed yet
        unstaged           - the index, i.e. everything not staged yet
        <git-rev>          - that revision, e.g. --diff-coverage=HEAD^ for
                             the last commit plus anything done since it
        A...B              - the commit A and B share, i.e. where B forked
                             off A. --diff-coverage=origin/main...HEAD is
                             everything this branch did, without what
                             origin/main did in the meantime
        A report therefore always describes the code that actually ran, and
        always includes your uncommitted changes. A commit range A..B is not
        a base and is rejected: it leaves out the working tree.
        Only lines the Erlang line coverage can measure are counted, which
        excludes comments, specs, attributes, clause heads and guards. The
        report says how many of the changed lines were measurable.
        Not supported with --cluster | -c.
    [--diff-coverage-hide-uncovered]
        Do not print the annotated diff of the changed lines that were not
        covered. The same detail is always written to the report file.
    [--exclude-services <service>[,<service>...]]
        Skip all testsets whose requirements include any of the listed services.
        Services are specified by value: index, n1ql, fts, backup,
        eventing, cbas. Example: --exclude-services fts,cbas
    [--upgrade-from <version>=<path>]
        Test upgrades from <version>, whose binaries come from the checkout at
        <path> (which must contain pylib/cluster_run_lib.py). May be repeated
        to cover several source versions in one run. Supported versions: 7.6,
        8.0. Example:
            --upgrade-from 7.6=/src/trinity/ns_server
            --upgrade-from 8.0=/src/morpheus/ns_server
    [--upgrade-strategies <name>[,<name>...]]
        Run only these kinds of upgrade. Every registered strategy is run by
        default. Example: --upgrade-strategies online-2to2
    [--upgrade-only]
        Run only the generated upgrade testsets, skipping every other one.
        Without this or '--tests', the upgrade testsets run along with every
        other testset; with '--tests', only what it names runs. They get
        their own clusters either way.
    [--older-version=<older version number>]
    [--older-version-path=<path>]
        Deprecated aliases for a single --upgrade-from <version>=<path>, kept
        so existing invocations keep working: without '--tests' they imply
        '--upgrade-only', as before.
    [--help]
        Show this help
"""


def usage():
    print(USAGE_STRING.format(program_name=sys.argv[0]))


def short_usage(width=80):
    """USAGE_STRING's option lines alone, packed like a synopsis.

    Derived rather than written out, so that it cannot fall behind the full
    text.
    """
    options = [line.strip() for line in USAGE_STRING.splitlines()
               if line.startswith('    [')]
    head = f"Usage: {sys.argv[0]} "
    lines = []
    line = head
    for option in options:
        if line != head and len(line) + len(option) > width:
            lines.append(line.rstrip())
            line = ' ' * len(head)
        line += option + ' '
    lines.append(line.rstrip())
    return '\n'.join(lines)


def bad_args_exit(msg):
    # The full usage is over a hundred lines and would scroll the message
    # itself off the screen, so the message comes last and the full text
    # only on --help.
    print(short_usage())
    print("Run with --help for what each option does.")
    print(testlib.red(msg))
    sys.exit(2)


def error_exit(msg):
    restore_print()
    print(testlib.red(msg))
    sys.exit(2)


def warning_exit(msg):
    print(testlib.yellow(msg))
    sys.exit(3)


def list_all_tests(upgrades_enabled, upgrade_error=None):
    testsets = discover_testsets()
    # Sort testsets alphabetically
    testsets.sort(key=lambda x: x[0])
    print("Available testsets and tests:")
    for name, testset, tests, _ in testsets:
        print(f"\n{name}:")
        # A generated upgrade testset makes its tests only when it runs, so
        # list the suites it is built from instead.
        suites = getattr(testset, '_suite_classes', None)
        if suites is not None:
            print(f"  suites: {', '.join(s.__name__ for s in suites)}")
            continue
        tests.sort()
        for test in tests:
            print(f"  - {test}")

    # A broken upgrade suite costs only the upgrade entries: everything
    # else is listed, and the warning says why they are missing.
    if upgrade_error is None:
        try:
            prefix, *suites = upgrade_selectors()
        except ValueError as e:
            upgrade_error = str(e)
    if upgrade_error is not None:
        print(testlib.yellow(f"\nWARNING: the upgrade testsets and suites "
                             f"cannot be listed: {upgrade_error}"))
        return
    needs = "" if upgrades_enabled else " (with --upgrade-from only)"
    print(f"\n{prefix}{needs}:")
    print("  every upgrade testset")
    print(f"\nUpgrade check suites{needs}, each selecting the upgrade testsets "
          f"built from it alone:")
    for suite in suites:
        print(f"  - {suite}")


def upgrade_selectors():
    """What --tests accepts for upgrades besides the generated testsets:
    UpgradeChecks, for all of them, then each suite's name.

    Imports and checks every upgrade suite, and raises ValueError if one is
    broken, so call it only when the upgrade names are actually needed.
    """
    from testsets import upgrade_tests  # noqa: F401 -- defines the suites
    from testlib.upgrade import engine as upgrade_engine
    suites = upgrade_engine.discover_suites()
    return [upgrade_engine.TESTSET_PREFIX] + [s.__name__ for s in suites]


def scan_modules_for_coverage():
    """Scan ns_server/apps/*/src/**/*.erl to get all module names."""
    ns_server_dir = testlib.get_ns_server_dir()
    apps_src = os.path.join(ns_server_dir, "apps", "*", "src")
    modules = set()
    for erl_file in glob.glob(os.path.join(apps_src, "**", "*.erl"),
                             recursive=True):
        basename = os.path.basename(erl_file)
        module = os.path.splitext(basename)[0]
        if module in code_coverage_excluded_modules:
            continue
        modules.add(module)
    sorted_modules = sorted(modules)
    testlib.maybe_print(f"Scanned {len(sorted_modules)} modules for coverage")
    return sorted_modules


def verify_native_coverage_support():
    """Verify that the server was compiled with native coverage support."""
    testlib.maybe_print("Checking for native coverage support...")
    beam_file = os.path.join(testlib.get_app_ebin_dir("ns_server"),
                             "ns_server.beam")

    if not os.path.exists(beam_file):
        error_exit(f"Could not find {beam_file}. "
                   "Make sure the project is compiled.")

    erl_path = testlib.get_erl_path()
    # Erlang snippet to check for coverage support and 'line_coverage'
    check_script = f"""
    case code:coverage_support() of
        true ->
            case beam_lib:chunks("{beam_file}", [compile_info]) of
                {{ok, {{ns_server, [{{compile_info, Info}}]}}}} ->
                    Options = proplists:get_value(options, Info, []),
                    case lists:member(line_coverage, Options) of
                        true ->
                            halt(0);
                        false ->
                            io:format("The server was not compiled with "
                                      "native coverage support. Please "
                                      "re-compile with "
                                      "CB_CODE_COVERAGE_ENABLED=true "
                                      "environment variable."),
                            halt(1)
                    end;
                Error ->
                    io:format("Error reading beam file: ~p", [Error]),
                    halt(2)
            end;
        false ->
            io:format("The Erlang VM does not support native coverage "
                      "(JIT is disabled)."),
            halt(3)
    end,
    halt().
    """

    try:
        # Use erl -noshell -eval as it is more reliable for inline snippets
        result = subprocess.run([erl_path, "-noshell", "-eval", check_script],
                                capture_output=True, text=True)
        if result.returncode != 0:
            error_exit(result.stdout.strip())
    except Exception as e:
        error_exit(f"Failed to execute coverage support check: {e}")


def setup_diff_coverage(mode, use_existing_server):
    """Derive the code coverage module list from git and enable collection."""
    if use_existing_server:
        bad_args_exit("--diff-coverage is not supported with --cluster|-c "
                      "(pre-existing cluster)")

    try:
        diff_info = diff_coverage.collect(mode,
                                          code_coverage_excluded_modules)
    except diff_coverage.DiffCoverageError as e:
        error_exit(str(e))

    if not diff_info.changed:
        # A change with nothing to measure is not a reason to skip the tests.
        print(f"--diff-coverage={mode} found no changed Erlang modules under "
              f"apps/*/src, running without coverage\n  {diff_info.command}")
        if diff_info.skipped:
            print("Skipped:\n" + diff_coverage.format_skipped(diff_info))
        return diff_info

    modules = diff_info.modules()
    testlib.config['diff_coverage_modules'] = modules
    testlib.config['code_coverage_modules'] = sorted(
        set(testlib.config.get('code_coverage_modules', [])) | set(modules))
    verify_native_coverage_support()

    print(f"Diff coverage enabled: {diff_info.description}")
    print(f"Changed modules ({len(modules)}): {', '.join(modules)}")
    if diff_info.untracked:
        # An unrelated untracked file counts as untested code, so name the
        # ones that got in.
        print("Untracked files, counted in full: "
              f"{', '.join(diff_info.untracked)}")
    if diff_info.skipped:
        testlib.maybe_print("Skipped:\n" +
                            diff_coverage.format_skipped(diff_info))
    if diff_info.warnings:
        print(diff_coverage.format_warnings(diff_info,
                                            colors=testlib.config['colors']))
    return diff_info


def generate_coverage_report():
    """Generate coverage report by running the Erlang escript."""

    print("Starting coverage report generation...")

    # Discover all coverage directories
    cluster_dirs = glob.glob(tmp_cluster_dir + "*")
    print("Searching for coverage data in "
          f"{len(cluster_dirs)} cluster directories")

    cov_data_dirs = []
    cov_dir = os.path.join(testlib.get_coverage_dir(), "raw")
    if os.path.isdir(cov_dir):
        cov_data_dirs.append(cov_dir)
        print(f"  Found coverage directory: {cov_dir}")

    if not cov_data_dirs:
        print("No coverage data found - skipping report generation")
        return

    coverage_format = testlib.config.get('coverage_output_format', 'html')

    print(f"Found coverage data in {len(cov_data_dirs)} cluster directories")

    report_dir = testlib.get_coverage_dir()
    os.makedirs(report_dir, exist_ok=True)

    # Run the Erlang escript to generate the report
    coverage_script_path = os.path.join(testlib.get_scripts_dir(),
                                        "generate_coverage_report.escript")

    if not os.path.exists(coverage_script_path):
        raise RuntimeError("Coverage report escript not found: "
                           f"{coverage_script_path}")

    escript_path = testlib.get_escript_path()

    print(f"Output directory: {report_dir}")
    print(f"Coverage directories: {len(cov_data_dirs)}")
    print(f"Coverage output format: {coverage_format}")

    try:
        # Build command for argparse:
        # --report-dir <dir> --format <html|txt|all> --import-dirs <dir1> ...
        cmd = [escript_path, coverage_script_path,
               "--report-dir", report_dir,
               "--format", coverage_format]
        # Per-line data goes to a file rather than stdout: a wide diff can
        # cover a hundred modules of several hundred lines each.
        diff_modules = testlib.config.get('diff_coverage_modules')
        line_detail_file = None
        if diff_modules:
            line_detail_file = os.path.join(report_dir, "line_coverage.json")
            cmd += ["--line-detail-modules", ",".join(diff_modules),
                    "--line-detail-file", line_detail_file]
        cmd += ["--import-dirs"] + cov_data_dirs
        ScriptTimeout = 1200
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=ScriptTimeout
        )

        log_file = os.path.join(report_dir, "generate_coverage_stderr.txt")
        with open(log_file, 'w') as f:
            f.write(result.stderr)

        if result.returncode != 0:
            raise RuntimeError(
                f"Coverage report generation failed with exit code "
                f"{result.returncode}\nSee {log_file} for details")

        try:
            coverage_data = json.loads(result.stdout)
        except json.JSONDecodeError as e:
            raise RuntimeError(
                f"Failed to parse coverage output: {e}\n"
                f"Raw output: {result.stdout}")

        if line_detail_file is not None and os.path.exists(line_detail_file):
            with open(line_detail_file) as f:
                raw_line_coverage = json.load(f)
            coverage_data['line_coverage'] = \
                {module: dict(pairs)
                 for module, pairs in raw_line_coverage.items()}

        needed_modules = set(testlib.config.get('code_coverage_modules', []))
        covered_modules = set(coverage_data.get('module_coverage', {}).keys())
        missing_modules = sorted(needed_modules - covered_modules)
        coverage_data['missing_modules'] = missing_modules

        coverage_data['full_report_dir'] = os.path.normpath(report_dir)

        if missing_modules:
            missing_file = os.path.join(report_dir, "missing_modules.txt")
            with open(missing_file, 'w') as f:
                f.write('\n'.join(missing_modules))

        print(f"Coverage report generated successfully in: {report_dir}")
        return coverage_data
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(
            f"Coverage report generation timed out ({ScriptTimeout}s)") from e


def find_similar_tests(name, available_names, max_suggestions=1, cutoff=0.6,
                       context='test'):
    # Create lowercase versions for comparison
    name_lower = name.lower()
    available_lower = {n: n.lower() for n in available_names}
    lower_to_original = {v: k for k, v in available_lower.items()}

    # First try with case-insensitive matching
    similar_lower = get_close_matches(name_lower,
                                      list(lower_to_original.keys()),
                                      n=max_suggestions,
                                      cutoff=cutoff)
    if similar_lower:
        # Map back to original case
        similar = [lower_to_original[s] for s in similar_lower]
        return similar

    # Try without common suffixes if no matches found
    if context == 'testset':
        suffixes = ['Tests', 'Test']
    else:  # context == 'test'
        suffixes = ['_test']

    for suffix in suffixes:
        if name_lower.endswith(suffix.lower()):
            return []
        # User hasn't specified the suffix, try searching among tests without it
        available_without_suffix = []
        orig_to_stripped = {}

        for avail_name in available_names:
            if avail_name.endswith(suffix):
                stripped = avail_name[:-len(suffix)].lower()
                available_without_suffix.append(stripped)
                orig_to_stripped[stripped] = avail_name

        similar_stripped = get_close_matches(name_lower,
                                             available_without_suffix,
                                             n=max_suggestions,
                                             cutoff=cutoff)
        if similar_stripped:
            # Map back to original names
            similar = [orig_to_stripped[s] for s in similar_stripped]
            return similar

    return []


def remove_temp_cluster_directories():
    for dir in glob.glob(tmp_cluster_dir + "*"):
        testlib.maybe_print(f"Removing cluster dir {dir}...")
        shutil.rmtree(dir)


def main():
    # we use assert statements in tests, so make sure they are not disabled
    if not __debug__:
        raise RuntimeError("Assert statements are disabled")
    # getopt has no optional-argument form for long options. Registering
    # --diff-coverage as taking an argument would make a bare --diff-coverage
    # silently swallow the next argv element, so give it its default here.
    argv = [f'--diff-coverage={diff_coverage.DEFAULT_MODE}'
            if arg == '--diff-coverage' else arg for arg in sys.argv[1:]]

    try:
        optlist, args = getopt.gnu_getopt(argv, "hkovc:u:p:n:t:s:l",
                                          ["help", "keep-tmp-dirs", "cluster=",
                                           "user=", "password=", "num-nodes=",
                                           "tests=", 'with-tags=', "list",
                                           'without-tags=',
                                           "dont-intercept-output",
                                           'ignore-unknown-tags',
                                           "seed=", "colors=", "verbose",
                                           "dry-run", 'dont-reuse-clusters',
                                           'randomize-clusters',
                                           'random-order',
                                           'testset-iterations=',
                                           'start-index=',
                                           'test-iterations=',
                                           'stop-after-error',
                                           'collect-logs-after-error',
                                           'logs-task-regex=',
                                           'dont-report-time',
                                           'test-timeout=',
                                           'no-res-alignment',
                                           'no-wrap',
                                           'code-coverage-modules=',
                                           'coverage-output-format=',
                                           'diff-coverage=',
                                           'diff-coverage-hide-uncovered',
                                           'exclude-services=',
                                           'upgrade-from=',
                                           'upgrade-strategies=',
                                           'upgrade-only',
                                           'older-version=',
                                           'older-version-path='])
    except getopt.GetoptError as err:
        bad_args_exit(str(err))

    use_existing_server = False
    username = 'Administrator'
    password = 'asdasd'
    num_nodes = None
    address = '127.0.0.1'
    start_port = cluster_run_lib.base_api_port
    tests = None
    with_tags = None
    without_tags = None
    ignore_unknown_tags = False
    exclude_services = None
    seed = testlib.random_str(16)
    reuse_clusters = True
    randomize_clusters = False
    random_order = False
    testset_iterations = 1
    test_iterations = 1
    node_start_index = 10
    stop_after_first_error = False
    collect_logs = False
    log_collection_regex = log_collection_default_regex
    diff_coverage_mode = None
    diff_coverage_hide_uncovered = False
    diff_info = None
    diff_result = None
    # Recorded in the loop, resolved after it, so the outcome does not depend
    # on the order the options were given in.
    upgrade_paths = {}
    upgrade_strategies = None
    upgrade_only = False
    deprecated_older_version = None
    deprecated_older_version_path = None
    list_tests = False

    for o, a in optlist:
        if o in ('--cluster', '-c'):
            tokens = a.rsplit(':', maxsplit=1)
            if len(tokens) != 2:
                bad_args_exit(f"Invalid format. Should be {o} <address>:<port>")
            address = tokens[0]
            start_port = int(tokens[1])
            use_existing_server = True
        elif o in ('--user', '-u'):
            if not use_existing_server:
                bad_args_exit(f"{o} is only supported with --cluster | -c")
            username = a
        elif o in ('--password', '-p'):
            if not use_existing_server:
                bad_args_exit(f"{o} is only supported with --cluster | -c")
            password = a
        elif o in ('--num-nodes', '-n'):
            if not use_existing_server:
                bad_args_exit(f"{o} is only supported with --cluster | -c")
            num_nodes = int(a)
        elif o in ('--tests', '-t'):
            tests = []
            for tokens in [t.strip().split(".") for t in a.split(",")]:
                if len(tokens) == 1:
                    tests.append((tokens[0], '*'))
                elif len(tokens) == 2:
                    tests.append((tokens[0], tokens[1]))
        elif o == '--with-tags':
            with_tags = list(map(test_tag_decorator.tag_from_str, a.split(",")))
        elif o == '--without-tags':
            without_tags = list(map(test_tag_decorator.tag_from_str,
                                    a.split(",")))
        elif o == '--exclude-services':
            try:
                exclude_services = strings_to_services(
                    [s.strip() for s in a.split(",")])
            except KeyError as e:
                valid = [svc.value for svc in Service if svc.value is not None]
                bad_args_exit(f"Unknown service: {e}. "
                              f"Valid services: {', '.join(valid)}")
            if Service.KV in exclude_services:
                bad_args_exit("KV service cannot be excluded")
        elif o == '--ignore-unknown-tags':
            ignore_unknown_tags = True
        elif o in ('--keep-tmp-dirs', '-k'):
            testlib.config['keep_tmp_dirs'] = True
        elif o in ('--dont-intercept-output', '-o'):
            testlib.config['intercept_output'] = False
        elif o in ('--seed', '-s'):
            seed = a
        elif o == '--colors':
            testlib.config['colors'] = (int(a) == 1)
        elif o in ('--verbose', '-v'):
            testlib.config['verbose'] = True
        elif o == '--dry-run':
            testlib.config['dry_run'] = True
        elif o == '--dont-report-time':
            testlib.config['report_time'] = False
        elif o == '--dont-reuse-clusters':
            reuse_clusters = False
        elif o == '--randomize-clusters':
            randomize_clusters = True
        elif o == '--random-order':
            random_order = True
        elif o == '--code-coverage-modules':
            if use_existing_server:
                bad_args_exit("--code-coverage-modules is not supported with "
                              "--cluster|-c (pre-existing cluster)")
            if a.lower() == 'all':
                testlib.config['code_coverage_modules'] = \
                    scan_modules_for_coverage()
            else:
                testlib.config['code_coverage_modules'] = \
                    [m.strip() for m in a.split(',')]
            verify_native_coverage_support()
            testlib.maybe_print(f"Code coverage enabled for modules: "
                                f"{testlib.config['code_coverage_modules']}")
        elif o == '--testset-iterations':
            testset_iterations = int(a)
        elif o == '--test-iterations':
            test_iterations = int(a)
        elif o == '--start-index':
            node_start_index = int(a)
        elif o == '--stop-after-error':
            stop_after_first_error = True
        elif o == '--collect-logs-after-error':
            collect_logs = True
        elif o == "--logs-task-regex":
            log_collection_regex = a
        elif o == '--test-timeout':
            testlib.config['test_timeout'] = int(a)
        elif o == '--no-res-alignment':
            testlib.config['align_res'] = False
        elif o == '--no-wrap':
            testlib.config['wrap_output'] = False
        elif o == '--coverage-output-format':
            valid_formats = ['html', 'txt', 'all']
            if a not in valid_formats:
                bad_args_exit(f"Invalid coverage output format: {a}. "
                              f"Must be one of {', '.join(valid_formats)}")
            testlib.config['coverage_output_format'] = a
            testlib.maybe_print(f"Coverage report output format: {a}")
        elif o == '--diff-coverage':
            # Only record the mode here. Everything else happens after the
            # option loop, so that the check against --cluster and the union
            # with --code-coverage-modules do not depend on the order the
            # options were given in.
            diff_coverage_mode = a
        elif o == '--diff-coverage-hide-uncovered':
            diff_coverage_hide_uncovered = True
        elif o in ('--list', '-l'):
            # Only recorded here: the listing has to happen once the upgrade
            # options are resolved, or it would not see the testsets they
            # bring into play.
            list_tests = True
        elif o == '--upgrade-from':
            try:
                upgrade_paths = upgrade.parse_upgrade_from(a,
                                                           into=upgrade_paths)
            except ValueError as e:
                bad_args_exit(f"--upgrade-from: {e}")
        elif o == '--upgrade-strategies':
            try:
                upgrade_strategies = upgrade.parse_strategies(a)
            except ValueError as e:
                bad_args_exit(f"--upgrade-strategies: {e}")
        elif o == '--upgrade-only':
            upgrade_only = True
        elif o == '--older-version':
            deprecated_older_version = a
        elif o == '--older-version-path':
            deprecated_older_version_path = a
        elif o in ('--help', '-h'):
            usage()
            exit(0)
        else:
            assert False, f"unhandled options: {o}"

    # Fold the deprecated options into the new one; they named a single
    # source version.
    if (deprecated_older_version is None) != \
            (deprecated_older_version_path is None):
        bad_args_exit("Both or neither of '--older-version' and "
                      "'--older-version-path' must be specified.")
    if deprecated_older_version is not None:
        if upgrade_paths:
            bad_args_exit("'--older-version' cannot be combined with "
                          "'--upgrade-from'; use '--upgrade-from' alone.")
        try:
            upgrade_paths = upgrade.parse_upgrade_from(
                f"{deprecated_older_version}={deprecated_older_version_path}")
        except ValueError as e:
            bad_args_exit(f"--older-version/--older-version-path: {e}")

    if upgrade_only and not upgrade_paths:
        bad_args_exit("'--upgrade-only' needs a source version to upgrade "
                      "from; pass '--upgrade-from <version>=<path>'.")
    if upgrade_only and tests is not None:
        bad_args_exit("'--upgrade-only' cannot be combined with '--tests': "
                      "'--upgrade-only' runs the upgrade testsets and "
                      "nothing else, while '--tests' asks for others too. "
                      "Drop whichever you did not mean.")
    if upgrade_strategies is not None and not upgrade_paths:
        bad_args_exit("'--upgrade-strategies' needs a source version to "
                      "upgrade from; pass '--upgrade-from <version>=<path>'.")

    testlib.config['upgrade_paths'] = upgrade_paths
    testlib.config['upgrade_strategies'] = upgrade_strategies

    # Set when the upgrade testsets cannot be generated and --list goes on
    # without them.
    upgrade_error = None
    if upgrade_paths:
        # Import the upgrade tests (only loaded when a source version was
        # named) and generate the testsets that run the suites they define.
        from testsets import upgrade_tests
        from testlib.upgrade import engine as upgrade_engine
        # '--tests' runs exactly what it names, which for upgrades may be
        # UpgradeChecks -- before the suites were split into groups, the name
        # of the one upgrade testset, so it still stands for all of them --
        # or suites, which get testsets built from them alone.
        named_suites = None
        wants_upgrades = False
        try:
            if tests is not None:
                suites = {s.__name__ for s in upgrade_engine.discover_suites()}
                wants_all = any(testset == upgrade_engine.TESTSET_PREFIX
                                for testset, _ in tests)
                named = {testset for testset, _ in tests if testset in suites}
                for testset, test in tests:
                    if testset in named and test != '*':
                        bad_args_exit(
                            f"'{testset}.{test}': a suite's hooks only run "
                            f"as part of its upgrade cycle; name the suite "
                            f"alone.")
                generated = [testset for testset, _ in tests
                             if testset.startswith(
                                 f"{upgrade_engine.TESTSET_PREFIX}_")]
                if named and generated:
                    bad_args_exit(
                        f"'{generated[0]}' and '{sorted(named)[0]}': name "
                        f"either upgrade check suites or generated upgrade "
                        f"testsets, not both. Naming a suite changes which "
                        f"testsets are generated.")
                wants_upgrades = wants_all or bool(named)
                if named and not wants_all:
                    named_suites = named
                tests = [(testset, test) for testset, test in tests
                         if testset != upgrade_engine.TESTSET_PREFIX
                         and testset not in suites]
            if testlib.config['verbose']:
                print("Generated upgrade testsets:")
            upgrade_testset_names = upgrade_engine.install_testsets(
                verbose=testlib.config['verbose'], suite_names=named_suites)
        except ValueError as e:
            if not list_tests:
                # A broken suite, not a bad option: no synopsis.
                error_exit(str(e))
            upgrade_error = str(e)
            upgrade_testset_names = []
        if not upgrade_testset_names and upgrade_error is None:
            bad_args_exit("no upgrade check suite applies to the source "
                          "versions and strategies given, so there is "
                          "nothing to run.")
        if upgrade_only or \
                (tests is None and deprecated_older_version is not None):
            tests = [(name, '*') for name in upgrade_testset_names]
        elif wants_upgrades:
            already_named = {name for name, _ in tests}
            tests += [(name, '*') for name in upgrade_testset_names
                      if name not in already_named]
        # Given --upgrade-from and neither option, the upgrade testsets need
        # no help: they are discovered along with every other testset.
        #
        # However they get into the run, they cannot end up sharing a
        # cluster with an ordinary testset: an upgrade is a cluster
        # requirement like any other, and it refuses to merge with a testset
        # that did not ask for the same one.

    if list_tests:
        list_all_tests(bool(upgrade_paths), upgrade_error)
        exit(0)

    if ignore_unknown_tags:
        # Remove any unparsed tags
        if with_tags is not None:
            with_tags = [tag for tag in with_tags
                         if isinstance(tag, test_tag_decorator.Tag)]
        if without_tags is not None:
            without_tags = [tag for tag in without_tags
                            if isinstance(tag, test_tag_decorator.Tag)]
    else:
        if with_tags is not None:
            for tag in with_tags:
                if not isinstance(tag, test_tag_decorator.Tag):
                    error_exit(f"'{tag}' is not a valid tag. Use "
                               f"--ignore-unknown-tags to ignore unknown tags.")
        if without_tags is not None:
            for tag in without_tags:
                if not isinstance(tag, test_tag_decorator.Tag):
                    error_exit(f"'{tag}' is not a valid tag. Use "
                               f"--ignore-unknown-tags to ignore unknown tags.")

    if diff_coverage_mode is None:
        if diff_coverage_hide_uncovered:
            bad_args_exit("--diff-coverage-hide-uncovered requires "
                          "--diff-coverage")
    else:
        diff_info = setup_diff_coverage(diff_coverage_mode,
                                        use_existing_server)

    override_print()

    random.seed(seed)
    discovered_tests = discover_testsets()

    errors = {}
    not_ran = []
    # Remove any testsets that didn't correctly specify requirements
    for discovered_test in discovered_tests:
        (name, _, _, configurations) = discovered_test
        reason = None
        if not isinstance(configurations, list):
            reason = configurations
            not_ran.append((name, reason))
        else:
            for configuration in configurations:
                if not isinstance(configuration, testlib.ClusterRequirements):
                    reason = configuration
                    not_ran.append((name, reason))
        if reason is not None:
            discovered_tests.remove(discovered_test)

    if len(not_ran) > 0:
        msg = "Some testsets did not correctly specify requirements:\n"
        for (name, reason) in not_ran:
            msg += f"{name} - {reason}\n"
        error_exit(msg)
    testsets_str = ", ".join([c for c, _, _, _ in discovered_tests])
    testlib.maybe_print(f"Discovered testsets: {testsets_str}")

    try:
        testsets_to_run = find_tests(tests, discovered_tests, with_tags,
                                     without_tags,
                                     exclude_services=exclude_services)
    except ValueError as e:
        error_exit(str(e))

    if not testsets_to_run:
        warning_exit("No tests matched the specified test/tag filters")

    total_num, testsets_grouped = \
        group_testsets(testsets_to_run, reuse_clusters,
                       randomize_clusters, random_order,
                       testset_iterations, test_iterations)
    testlib.maybe_print(f"Groupped testsets:")
    testlib.maybe_print(testsets_grouped, print_fun=pprint.pprint)

    cluster = None
    if use_existing_server:
        # Get provided cluster
        cluster = get_existing_cluster(address, start_port,
                                       (username, password), num_nodes)
        testlib.maybe_print(f"Discovered cluster: {cluster}")
    else:
        remove_temp_cluster_directories()
        # Nodes we start feed their log entries here; an existing cluster
        # was not told to, so there is nothing to collect from it.
        collector = testlib.start_log_collector()
        testlib.maybe_print(
            f"Collecting node log feeds on {collector.endpoint}")
        atexit.register(testlib.stop_log_collector)

    coverage_report_dir = testlib.get_coverage_dir()
    # Remove previous report if it exists
    if os.path.exists(coverage_report_dir):
        shutil.rmtree(coverage_report_dir)

    executed = 0
    test_time = 0
    total_log_collection_time = 0
    start_ts = time.time_ns()
    not_ran = []
    next_cluster_index = 0
    for (configuration, testsets) in testsets_grouped:
        if stop_after_first_error and len(errors) > 0:
            for testset in testsets:
                not_ran.append(TestError(
                    name=testset['name'],
                    error=RuntimeError("prior testset failed"),
                    cluster_name=cluster.short_name()))
            continue
        # Get an appropriate cluster to satisfy the configuration
        if use_existing_server:
            unmet_requirements = configuration.get_unmet_requirements(cluster)
            if len(unmet_requirements) > 0:
                for testset in testsets:
                    reason = "Cluster provided does not satisfy test " \
                             f"requirements:\n" \
                             f"{[str(r) for r in unmet_requirements]}"
                    not_ran.append(TestError(
                        name=testset['name'],
                        error=RuntimeError(reason),
                        cluster_name=cluster.short_name()))
                continue
            cluster.set_requirements(configuration)
        else:
            try:
                cluster = testlib.get_appropriate_cluster(cluster,
                                                          (username, password),
                                                          configuration,
                                                          tmp_cluster_dir,
                                                          reuse_clusters,
                                                          node_start_index,
                                                          next_cluster_index)
                # Sometimes we are reusing the cluster so the index doesn't need
                # actually increase by 1
                next_cluster_index = cluster.index + 1
            except StartClusterError as e:
                error_name = "Cluster Start"
                cluster_name = f'Cluster#{e.cluster_index}'
                if error_name not in errors:
                    errors[error_name] = []
                errors[error_name].append(TestError(
                    name=error_name,
                    error=e,
                    cluster_name=cluster_name))

                for testset in testsets:
                    for test in testset['test_name_list']:
                        not_ran.append(TestError(
                            name=testlib.test_name(testset['class'],
                                                   test['name'],
                                                   test['iter']),
                            error=RuntimeError('Cluster start failure'),
                            cluster_name=cluster_name))
                cluster = None
                next_cluster_index += 1
                continue
        testset_start_ts = time.time_ns()
        # Run the testsets on the cluster
        tests_executed, testset_errors, testset_not_ran, log_collection_time,\
            cluster = \
            run_testsets(cluster, testsets, total_num, log_collection_regex,
                         seed=seed,
                         stop_after_first_error=stop_after_first_error,
                         collect_logs=collect_logs)
        test_time += (time.time_ns() - testset_start_ts)
        executed += tests_executed
        for k in testset_errors:
            if k not in errors:
                errors[k] = []
            errors[k].extend(testset_errors[k])
        not_ran += testset_not_ran
        total_log_collection_time += log_collection_time

    # Before the very last cluster gets stopped, we make sure all
    # the modules for code coverage are loaded.
    # By doing so, we make sure those modules that are not used at all
    # (coverage==0%) will still be counted in the code coverage report.
    # We don't do it on every cluster because it slows down the coverage
    # calculation.
    if cluster is not None:
        cluster.ensure_coverage_modules_loaded()

        if not cluster.is_existing_cluster():
            cluster.destroy()

    # Whatever was logged after the last testset; the nodes are gone by now, so
    # there is nothing to flush.
    log_error = testlib.run_log_checks(flush=False)
    if log_error is not None:
        print(testlib.red(str(log_error)))
        errors.setdefault('Log checks', []).append(TestError(
            name='Logged after the last testset',
            error=log_error, cluster_name='(no cluster)'))
    testlib.stop_log_collector()

    testlib.print_wrapped("\n=== Finishing ",
                          max_width=testlib.config['screen_width'])

    # Generate coverage report if coverage is enabled
    coverage_data = None
    if len(errors) == 0 and testlib.config.get('code_coverage_modules'):
        coverage_data, err, _ = testlib.safe_test_function_call(
                                   sys.modules[__name__],
                                   'generate_coverage_report',
                                   [], 0, report_name=True)
        if err is not None:
            ename = 'code coverage report generation'
            if ename not in errors:
                errors[ename] = []
            errors[ename].append(err)

    if coverage_data is not None and diff_info is not None \
            and diff_info.changed:
        diff_result = diff_coverage.compute(
            diff_info, coverage_data.get('line_coverage', {}))
        diff_coverage.write_report(coverage_report_dir, diff_info,
                                   diff_result)

    restore_print()

    ns_in_sec = 1000000000
    total_time = time.time_ns() - start_ts
    total_time_s = total_time / ns_in_sec
    prep_time_s = (total_time - test_time) / ns_in_sec
    test_time_s = test_time / ns_in_sec
    log_collection_time_s = total_log_collection_time / ns_in_sec

    error_num = sum([len(errors[name]) for name in errors])
    errors_str = f"{error_num} error{'s' if error_num != 1 else ''}"
    if error_num == 0:
        colored = testlib.green
    else:
        colored = testlib.red

    def format_time(t):
        return f"{int(t//60)}m{t%60:.1f}s"

    print("\n" + "=" * testlib.config['screen_width'] + "\n" +
          colored(f"Tests finished ({executed} executed, {errors_str})\n") +
          f"Total time:               {format_time(total_time_s)}\n"
          f"Total clusters prep time: {format_time(prep_time_s)}\n"
          f"Test time (no prep):      {format_time(test_time_s)}")

    if executed > 0:
        print(
          f"Avg. test time:           {format_time(total_time_s/executed)}\n"
          f"Avg. test time (no prep): {format_time(test_time_s/executed)}")

    if log_collection_time_s > 0:
        print("Total log collection time: "
              f"{format_time(log_collection_time_s)}")

    if coverage_data:
        total_coverage = coverage_data.get('total_coverage', 0)
        total_lines = coverage_data.get('total_lines', 0)
        total_covered_lines = coverage_data.get('total_covered_lines', 0)
        module_coverage = coverage_data.get('module_coverage', {})
        missing_modules = coverage_data.get('missing_modules', [])

        missing_str = (f", {len(missing_modules)} module(s) not found"
                       if missing_modules else "")
        print(f"Overall code coverage:    {total_coverage:.2f}% "
              f"({len(module_coverage)} module(s) analyzed{missing_str})")
        print(f"Covered / total lines:    {total_covered_lines} "
              f"/ {total_lines}")
        print("Full coverage report is available at "
              f"{coverage_data['full_report_dir']}")

    if diff_result is not None:
        print(diff_coverage.format_summary(diff_result))
        if diff_info.warnings:
            print(diff_coverage.format_warnings(
                      diff_info, colors=testlib.config['colors']))
        diff_report_path = os.path.join(coverage_data['full_report_dir'],
                                        'diff_coverage.txt')
        print(f"Diff coverage report:     {diff_report_path}")
        if not diff_coverage_hide_uncovered:
            uncovered = diff_coverage.format_uncovered(
                            diff_info, diff_result,
                            colors=testlib.config['colors'])
            if uncovered:
                print("\nChanged lines not covered by the tests, '!' marks "
                      "an uncovered line:\n")
                print(uncovered)

    print(f"\nSeed: {seed}\n")

    for name in errors:
        print(f"In {name}:")
        for testres in errors[name]:
            print(f"  {testres}")
        print()

    if len(not_ran) > 0:
        print(f"Couldn't run the following tests:")
        for testres in not_ran:
            print(f"  {testres}")
        print()

    if len(errors) > 0:
        error_exit("Tests finished with errors")
    elif len(not_ran) > 0:
        warning_exit("Some tests were skipped")
    else:
        if not (testlib.config['keep_tmp_dirs'] or
                check_for_core_files() or
                cluster.is_existing_cluster()):
            # Delete directories as we don't need to keep around data from
            # successful tests
            remove_temp_cluster_directories()


# If there are core files, the tests may have passed but something went wrong in
# erlang, so it is valuable to keep the logs in this case
def check_for_core_files():
    if keep := len(glob.glob("/tmp/core.*")) > 0:
        print("Core file(s) found. Keeping cluster logs")
    return keep


def group_testsets(testsets, reuse_clusters, randomize_clusters,
                   random_order, testset_iterations, test_iterations):
    # Group by requirements
    testsets_grouped = []
    for class_name, testset_class, test_names, configurations in testsets:
        for k in range(0, testset_iterations):
            for requirements in configurations:
                different = True
                iter_str = f'#{k+1}' if k != 0 else ''
                testset_name = f"{class_name}{iter_str} / {requirements}"
                test_list = []
                for n in test_names:
                    for i in range(0, test_iterations):
                        test_list.append({'name': n, 'iter': i})
                testset = {'name': testset_name,
                           'class': testset_class,
                           'test_name_list': test_list,
                           'requirements': requirements,
                           'iter': k}
                if reuse_clusters:
                    for i, (other_reqs, other_testsets) in \
                        enumerate(testsets_grouped):
                        succ, new_reqs = other_reqs.intersect(requirements)
                        if succ:
                            other_testsets.append(testset)
                            testsets_grouped[i] = (new_reqs, other_testsets)
                            different = False
                            break
                if different:
                    testsets_grouped.append((deepcopy(requirements),
                                            [testset]))

    for (req, testsets) in testsets_grouped:
        if randomize_clusters:
            req.randomize_unset_requirements()
        if random_order:
            random.shuffle(testsets)
            for t in testsets:
                random.shuffle(t['test_name_list'])

    """
    Sort testset groups by requirements string. The string lists immutable
    # requirements first, then mutable requirements. This ensures that any sets
    # of compatible configurations will be adjacent in the list. For example:
    (edition=Enterprise,num_nodes
    If there is no need to reuse cluster, there is no need to sort groups.
    """
    sorted_testsets_grouped = \
        sorted(testsets_grouped, key=lambda x: str(x[0])) \
        if reuse_clusters else testsets_grouped
    tests_count = 0
    for (req, testsets) in sorted_testsets_grouped:
        for t in testsets:
            t['#'] = tests_count + 1
            tests_count += 1

    return (tests_count, sorted_testsets_grouped)



def get_testsets_by_excluded_services(testset_list, exclude_services):
    """Filter out testset configurations that require excluded services.

    For each testset the function removes every configuration whose
    requirements include at least one of the excluded services.
    Testsets whose every configuration is removed this way are dropped
    entirely (i.e. they will not be run at all).

    Args:
        testset_list: list of (name, class, tests, configurations) tuples.
        exclude_services: list of Service enums to exclude.

    Returns:
        A filtered list of (name, class, tests, configurations) tuples.
    """
    if not exclude_services:
        return testset_list

    def configuration_needs_excluded_service(configuration):
        return any(configuration.has_service(svc) for svc in exclude_services)

    filtered = []
    for (n, cl, tests, configurations) in testset_list:
        kept = [c for c in configurations
                if not configuration_needs_excluded_service(c)]
        if kept:
            filtered.append((n, cl, tests, kept))
    return filtered


def find_tests(test_names, discovered_list, with_tags, without_tags,
               exclude_services=None):
    if test_names is not None:
        discovered_list = get_testsets_by_names(test_names, discovered_list)
    if with_tags or without_tags:
        discovered_list = get_testsets_by_tags(discovered_list, with_tags,
                                               without_tags)
    if exclude_services:
        discovered_list = get_testsets_by_excluded_services(discovered_list,
                                                            exclude_services)
    return discovered_list


def get_testsets_by_names(test_names, discovered_list):
    results = {}
    discovered_dict = {n: (cl, t, cf) for n, cl, t, cf in discovered_list}
    test_list = list(discovered_dict.keys())
    test_list.sort()
    for class_name, test_name in test_names:
        if class_name not in discovered_dict:
            # Only now, so that a broken upgrade suite cannot stop a run that
            # never asked for one.
            try:
                prefix, *suites = upgrade_selectors()
            except ValueError:
                prefix, suites = None, []
            upgrade_names = [prefix] + suites if prefix else []
            if not testlib.config.get('upgrade_paths') and prefix and \
                    (class_name in upgrade_names or
                     class_name.startswith(f"{prefix}_")):
                # Not a typo but a forgotten option, so say which.
                raise ValueError(
                    f"'{class_name}' is an upgrade test, which needs a "
                    f"source version to upgrade from; pass "
                    f"'--upgrade-from <version>=<path>'.")
            test_list = sorted(test_list + upgrade_names)
            msg = f"Testset '{class_name}' is not found."
            similar = find_similar_tests(class_name, test_list,
                                         max_suggestions=3,
                                         context='testset')
            if similar:
                if len(similar) == 1:
                    msg += f"\n\nDid you mean {similar[0]}?"
                else:
                    msg += f"\n\nDid you mean one of: {', '.join(similar)}?"
            # Not the whole list: it runs to hundreds of lines and scrolls
            # the message itself off the screen.
            msg += "\n\nRun with --list to see all testsets."
            raise ValueError(msg)

        testset, tests, configurations = discovered_dict[class_name]
        if test_name == '*':
            results[class_name] = (testset, tests, configurations)
        else:
            if test_name not in tests:
                tests.sort()
                msg = f"Test '{test_name}' is not found " \
                      f"in testset '{class_name}'."
                similar = find_similar_tests(test_name, tests,
                                             max_suggestions=3,
                                             context='test')
                if similar:
                    if len(similar) == 1:
                        msg += f"\n\nDid you mean: {similar[0]}?"
                    else:
                        msg += (f"\n\nDid you mean one of: "
                                f"{', '.join(similar)}?")
                # Not every test: a testset that generates its tests can have
                # enough to scroll the message off the screen.
                msg += "\n\nRun with --list to see all tests."
                raise ValueError(msg)

            if class_name in results:
                testlist = results[class_name][1]
                if test_name not in testlist:
                    testlist.append(test_name)
                results[class_name] = (results[class_name][0], testlist,
                                       configurations)
            else:
                results[class_name] = (testset, [test_name], configurations)

    return [(k, results[k][0], results[k][1], results[k][2]) for k in results]


def get_testsets_by_tags(testset_list, with_tags, without_tags):
    def test_matches_tags(cl):
        def f(test):
            test_func = getattr(cl, test)
            if test_func is not None:
                tags = test_tag_decorator.get_tags(test_func)
                return ((with_tags is None or any(tag in with_tags
                                                  for tag in tags)) and
                        (without_tags is None or all(tag not in without_tags
                                                     for tag in tags)))
            return False
        return f
    testsets_filtered = []
    for (n, cl, tests, cf) in testset_list:
        new_tests = list(filter(test_matches_tags(cl), tests))
        if len(new_tests) > 0:
            testsets_filtered.append((n, cl, new_tests, cf))
    return testsets_filtered


def discover_testsets():
    testsets = []

    def add_testset(testset_name, testset_class, configuration):
        tests = [test for test in dir(testset) if test.endswith('_test') or \
                                                  test.endswith('_test_gen')]
        if len(tests) > 0:
            testsets.append((testset_name, testset_class, tests, configuration))

    for m in sys.modules.keys():
        if not hasattr(sys.modules[m], '__file__'):
            continue
        if sys.modules[m].__file__ is None:
            continue
        if os.path.normpath(os.path.join(testlib.get_cluster_test_dir(),
                                         "testsets")) != \
                os.path.normpath(os.path.dirname(sys.modules[m].__file__)):
            continue
        for name, testset in inspect.getmembers(sys.modules[m], inspect.isclass):
            if testset == testlib.BaseTestSet:
                continue
            if issubclass(testset, testlib.BaseTestSet):
                requirements, err, _ = testlib.safe_test_function_call(
                    testset, 'requirements', [], 0, dry_run=False)
                if err is not None:
                    return [(err.name, None, None, err.error)]
                if isinstance(requirements, list):
                    add_testset(name, testset, requirements)
                else:
                    add_testset(name, testset, [requirements])

    return testsets


def get_existing_cluster(address, start_port, auth, num_nodes):
    if num_nodes is None:
        # If a number of nodes was not provided, we assume that all required
        # nodes are already in the cluster at the provided address
        url = f"http://{address}:{start_port}"

        # Check that node is online
        pools_default = f"{url}/pools/default"
        try:
            response = requests.get(pools_default, auth=auth)
            if response.status_code == 200:
                # Retrieve the number of nodes
                num_nodes = len(response.json().get("nodes", []))
                if num_nodes == 0:
                    raise RuntimeError(f"Failed to find any nodes at "
                                       f"{pools_default}")
            else:
                raise RuntimeError(f"Failed to connect to {pools_default} "
                                   f"({response.status_code})\n"
                                   f"{response.text}")
        except requests.exceptions.ConnectionError as e:
            raise RuntimeError(f"Failed to connect to {pools_default}\n{e}")

    nodes = [testlib.Node(host=address,
                          port=start_port + i,
                          auth=auth)
             for i in range(num_nodes)]

    with testlib.no_output("connecting to existing cluster"):
        return testlib.cluster.get_cluster(0, start_port, auth, [], nodes, None)


# Run each testset on the same cluster, counting how many individual tests were
# ran, and keeping track of all errors
def run_testsets(cluster, testsets, total_num, log_collection_regex, seed=None,
                 stop_after_first_error=False, collect_logs=False):
    executed = 0
    errors = {}
    not_ran = []
    current_unmet_requirements = []
    cluster_is_unusable = False
    log_collection_time = 0
    for testset in testsets:

        def skip_this_testset(error):
            for skip_test in testset['test_name_list']:
                not_ran.append(TestError(
                    name=testlib.test_name(testset['class'],
                                           skip_test['name'],
                                           skip_test['iter']),
                    error=RuntimeError(error),
                    cluster_name=cluster.short_name()))

        if cluster_is_unusable:
            skip_this_testset('Cluster is in incosistent state (can be '
                              'caused by a timed out rebalance)')
            continue

        if stop_after_first_error and len(errors) > 0:
            skip_this_testset("prior testset failed")
            continue

        # We should be able to reuse the cluster here (because we constructed
        # this cluster specifically for this testset), so make sure
        # requirements are still met for this testset (other tests could have
        # broken it).
        # Note that here we are testing cluster against specific testset
        # requirements, while below (after the testset run) we test cluster
        # against global cluster requirements (basically intersection of all
        # requirements in these testset group)
        unmet = cluster.repair_requirements(testset['requirements'])
        if len(unmet) > 0:
            unmet_str = ', '.join(str(r) for r in unmet)
            skip_this_testset('Cluster does not satisfy test requirements ' \
                              f'{unmet_str} (probably broken by previous ' \
                              'testsets)')
            continue

        testset_errors = []
        try:
            res = testlib.run_testset(
                testset, cluster, total_num,
                seed=seed,
                stop_after_first_error=stop_after_first_error)
            executed += res[0]
            testset_errors = res[1]
            not_ran += res[2]
            cluster = res[3]
        # We use a catch-all here because if we hit any errors while running
        # a testset, but not in a test, then it is likely an issue with the
        # cluster, so we should keep running more tests
        except Exception as e:
            testlib.print_traceback()
            testset_errors.append(TestError(
                name=f'Testset {testset["name"]} execution',
                error=e,
                cluster_name=cluster.short_name()))
            cluster_is_unusable = True

        try:
            unmet = cluster.maybe_repair_cluster_requirements()
            new_unmet = [r for r in unmet
                         if r not in current_unmet_requirements]
            current_unmet_requirements = unmet
            # If this testset has added new unmet requirements,
            # we should treat that testset as failure
            if len(new_unmet) > 0:
                error_msg = f'Test {testset["name"]} broke some ' \
                            'cluster requirements'
                test_error = UnmetRequirementsError(new_unmet,
                                                    message=error_msg)
                print(testlib.red(str(test_error)))
                testset_errors.append(TestError(
                    name=f'Requirements check after {testset["name"]}',
                    error=test_error,
                    cluster_name=cluster.short_name()))
        except InconsistentClusterError as e:
            print(testlib.red(str(e)))
            testset_errors.append(TestError(
                name='Cluster smog check',
                error=e,
                cluster_name=cluster.short_name()))
            cluster_is_unusable = True

        if len(testset_errors) > 0:
            if testset['name'] not in errors:
                errors[testset['name']] = []
            errors[testset['name']].extend(testset_errors)

            if collect_logs:
                # Attempt a cbcollect for the cluster, in order to get all
                # info that might be useful for debugging
                log_time, _, _ = testlib.safe_test_function_call(
                    cluster, 'collect_logs',
                    [log_collection_regex], 0,
                    report_name=True)
                if log_time is not None:
                    log_collection_time += log_time

    return executed, errors, not_ran, log_collection_time, cluster


def print_with_time(*args, show_time=True, **kwargs):
    forbidden = not testlib.config['report_time']
    if len(args) == 0 or not show_time or forbidden:
        __builtins__.__old_print_fun(*args, **kwargs)
        return

    cr_count = 0
    first_arg = args[0]

    if isinstance(first_arg, str):
        while True:
            # This is needed in order to handle calls like print("\nbla")
            # the following way: \n<time> bla
            # instead of: <time> \nbla
            if first_arg.startswith('\n'):
                first_arg = first_arg[1:]
                cr_count += 1
            else:
                break

    cr = '\n' * cr_count
    local_time = datetime.now().strftime(testlib.config['report_time_format'])
    prefix = f'{cr}{local_time}'
    __builtins__.__old_print_fun(prefix, first_arg, *(args[1:]), **kwargs)


def override_print():
    if not hasattr(builtins, '__old_print_fun'):
        builtins.__old_print_fun = builtins.print
        builtins.print = print_with_time


def restore_print():
    if hasattr(builtins, '__old_print_fun'):
        builtins.print = builtins.__old_print_fun
        del builtins.__old_print_fun


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nExecution interrupted')
        exit(2)
