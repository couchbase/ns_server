# @author Couchbase <info@couchbase.com>
# @copyright 2026-Present Couchbase, Inc.
#
# Use of this software is governed by the Business Source License included in
# the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
# file, in accordance with the Business Source License, use of this software
# will be governed by the Apache License, Version 2.0, included in the file
# licenses/APL2.txt.
#
# The consumer of apps/ns_server/src/cb_log_tcp_sink.erl.
#
# The ns_server and babysitter VMs of every node the framework starts connect
# back to the collector and feed it their log entries as JSON lines.  A node
# identifies itself by its REST port, which is what testlib.Node.port holds, and
# the two feeds within it by 'vm'.
#
# Nothing is stored unless a monitor asks for it: a test registers a LogMonitor
# with a filter, and only the entries matching it are kept, by that monitor.
# Monitors are independent, so a run-wide one, a testset one and a test one can
# all be active at once.  A monitor belongs to the collector but is owned by the
# LogMonitorRef the test holds: drop the reference and the monitor is gone.
#
# The other thing to understand here is the barrier: LogCollector.barrier()
# sends 'ping <token>' on each feed and waits for the pong, and because the ping
# is queued behind every entry the sink was already told about, a pong means
# everything logged before the barrier has arrived.  That is what makes "this
# was never logged" checkable at all.

import json
import re
import socket
import socketserver
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime


# Entries one monitor keeps before it stops storing them; its count stays exact.
MAX_MONITOR_ENTRIES = 200

BARRIER_TIMEOUT = 30
DEFAULT_TIMEOUT = 30

# How long a feed with no connection is given to come back before a barrier
# gives up on it; a restarting node reconnects well within this.
RECONNECT_GRACE = 5

# ale's severities (?LOGLEVELS in ale.hrl), most severe first.
LOG_LEVELS = ['critical', 'error', 'warn', 'info', 'debug']


@dataclass
class LogEntry:
    vm: str
    seq: int
    time: float           # seconds since the epoch
    logger: str
    severity: str
    node: str
    pid: str
    reg_name: str
    module: str
    function: str
    line: int
    text: str
    # set when a monitor collects it, i.e. when some test said it wants it
    claimed: bool = False

    def __str__(self):
        stamp = datetime.fromtimestamp(self.time).isoformat(
            timespec='milliseconds')
        process = f'{self.reg_name}{self.pid}' if self.reg_name else self.pid
        return (f'[{self.logger}:{self.severity},{stamp},{self.node}:{process}:'
                f'{self.module}:{self.function}:{self.line}]{self.text}')


def severity_and_above(severity):
    """['critical', 'error', 'warn'] for 'warn'.

    Severity matching is exact, so this is how a monitor asks for "anything at
    least this bad".
    """
    assert severity in LOG_LEVELS, f'unknown severity: {severity}'
    return LOG_LEVELS[:LOG_LEVELS.index(severity) + 1]


def text_matches(pattern, text):
    """A str pattern is a substring, a compiled re.Pattern is a regex.

    ns_server messages are full of regex metacharacters, so plain strings are
    deliberately not treated as regexes.
    """
    if isinstance(pattern, str):
        return pattern in text
    return pattern.search(text) is not None


class LogMonitorRef:
    """The handle to a monitor; what add_log_monitor gives a test.

    The monitor itself belongs to the collector, and this reference owns it:
    when the reference goes away the monitor is destroyed and stops collecting.
    So a handle in a local dies with the test, one in self.<something> dies with
    the testset, and one the framework holds lives for the whole run - nothing
    has to be unregistered by hand.  Keep the handle: a monitor whose handle is
    not stored anywhere collects nothing.
    """

    def __init__(self, collector, monitor_id):
        self._collector = collector
        self._id = monitor_id

    def __del__(self):
        # Deliberately quiet: this runs at arbitrary points, including
        # interpreter shutdown.
        try:
            self.remove()
        except Exception:
            pass

    def __str__(self):
        collector = self._collector
        if collector is None:
            return 'log monitor[removed]'
        return str(collector.get_monitor(self._id))

    def remove(self):
        """Destroy the monitor now, rather than when this handle goes away."""
        collector, self._collector = self._collector, None
        if collector is not None:
            collector.remove_monitor(self._id)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, tb):
        # Flush before letting go: an entry logged inside the block can still
        # be on its way, and once the monitor is gone nothing would collect it.
        if exc_type is None:
            try:
                self.barrier()
            except Exception:
                pass
        self.remove()
        return False

    def assert_empty(self, wait=0):
        return self._monitor().assert_empty(wait=wait)

    def assert_count(self, count, timeout=DEFAULT_TIMEOUT):
        return self._monitor().assert_count(count, timeout=timeout)

    def assert_at_least(self, count=1, timeout=DEFAULT_TIMEOUT):
        return self._monitor().assert_at_least(count, timeout=timeout)

    def assert_message(self, pattern, timeout=DEFAULT_TIMEOUT):
        return self._monitor().assert_message(pattern, timeout=timeout)

    def count(self):
        return self._monitor().count()

    def entries(self):
        return self._monitor().entries()

    def clear(self):
        return self._monitor().clear()

    def take(self):
        return self._monitor().take()

    def barrier(self, timeout=BARRIER_TIMEOUT, grace=RECONNECT_GRACE):
        return self._monitor().barrier(timeout=timeout, grace=grace)

    def _monitor(self):
        assert self._collector is not None, \
            'this log monitor has been removed, it collects nothing'
        return self._collector.get_monitor(self._id)


class LogMonitor:
    """Collects the log entries matching a filter, from the moment it is added.

    A monitor never sees what was logged before it existed, so the shape of a
    test is: add the monitor, do the thing, assert on the monitor.  Tests hold
    it through a LogMonitorRef, which is what decides how long it lives.
    """

    def __init__(self, collector, pattern=None, severity=None, logger=None,
                 module=None, node=None, vm='ns_server', predicate=None,
                 max_entries=MAX_MONITOR_ENTRIES, claims=True,
                 skip_diag_eval=True):
        assert any(f is not None for f in [pattern, severity, logger, module,
                                           predicate]), \
            'a log monitor needs at least one of pattern, severity, logger, ' \
            'module or predicate, otherwise it collects every log entry'

        self.collector = collector
        self.pattern = pattern
        self.severities = _severities(severity)
        self.logger = logger
        self.module = module
        self.ports = _node_ports(node)
        self.vm = vm
        self.predicate = predicate
        self.max_entries = max_entries
        self.claims = claims
        self.skip_diag_eval = skip_diag_eval

        self.cond = threading.Condition()
        self._entries = []
        self._count = 0
        self._gaps = []

    def __str__(self):
        what = [self.vm if self.vm is not None else 'any vm']
        if self.ports is not None:
            what.append('port ' + ','.join(str(p) for p in sorted(self.ports)))
        if self.severities is not None:
            what.append('/'.join(self.severities))
        if self.logger is not None:
            what.append(f'logger={self.logger}')
        if self.module is not None:
            what.append(f'module={self.module}')
        if self.pattern is not None:
            what.append(f'"{_pattern_str(self.pattern)}"')
        if self.predicate is not None:
            what.append('predicate')
        return f'log monitor[{" ".join(what)}]'

    # -- assertions ---------------------------------------------------------

    def assert_empty(self, wait=0):
        """Assert that nothing matched.

        The feeds are flushed first, so everything logged by the time the
        triggering call returned has arrived; `wait` is only for a producer
        that logs a moment later, from some other process.
        """
        if wait > 0:
            time.sleep(wait)
        self.barrier()
        with self.cond:
            self._assert_no_gaps()
            assert self._count == 0, \
                f'{self}: expected nothing, got {self._count}:\n' \
                f'{self._listing()}'

    def assert_count(self, count, timeout=DEFAULT_TIMEOUT):
        """Wait for `count` entries, then assert there are exactly that many."""
        self._wait(lambda: self._count >= count, timeout)
        self.barrier()
        with self.cond:
            self._assert_no_gaps()
            assert self._count == count, \
                f'{self}: expected {count} entries, got {self._count}:\n' \
                f'{self._listing()}'
            return list(self._entries)

    def assert_at_least(self, count=1, timeout=DEFAULT_TIMEOUT):
        """Wait for at least `count` entries and return what was collected."""
        with self.cond:
            got = self._wait(lambda: self._count >= count, timeout)
            assert got, \
                f'{self}: expected at least {count} entries, got ' \
                f'{self._count}:\n{self._listing()}'
            return list(self._entries)

    def assert_message(self, pattern, timeout=DEFAULT_TIMEOUT):
        """Wait for a collected entry whose message also matches `pattern`.

        For a monitor that is deliberately broad: it collects the family of
        messages, this picks out the one the test is about.
        """
        def found():
            return next((e for e in self._entries
                         if text_matches(pattern, e.text)), None)

        with self.cond:
            self._wait(lambda: found() is not None, timeout)
            entry = found()
            assert entry is not None, \
                f'{self}: no collected entry contains ' \
                f'"{_pattern_str(pattern)}", collected {self._count}:\n' \
                f'{self._listing()}'
            return entry

    # -- state --------------------------------------------------------------

    def count(self):
        """How many entries matched; exact even past max_entries."""
        with self.cond:
            return self._count

    def entries(self):
        with self.cond:
            return list(self._entries)

    def clear(self):
        """Forget what was collected, keep collecting."""
        with self.cond:
            self._entries = []
            self._count = 0
            self._gaps = []

    def take(self):
        """(entries, count) collected so far, forgotten in the same step.

        Unlike entries() followed by clear(), nothing that arrives in between
        is lost.
        """
        with self.cond:
            taken = (self._entries, self._count)
            self._entries = []
            self._count = 0
            self._gaps = []
            return taken

    def barrier(self, timeout=BARRIER_TIMEOUT, grace=RECONNECT_GRACE):
        """Wait until everything logged before now has arrived."""
        self.collector.barrier(self, timeout=timeout, grace=grace)

    # -- fed by the collector -----------------------------------------------

    def watches(self, feed):
        return ((self.ports is None or feed.rest_port in self.ports)
                and (self.vm is None or feed.vm == self.vm))

    def offer(self, entry, feed):
        if not self.watches(feed):
            return
        # /diag/eval logs every snippet it evaluates, at error severity, so it
        # echoes arbitrary test text - including the message a test is about to
        # provoke through it - back into the feed.
        if self.skip_diag_eval and entry.module == 'diag_handler' \
                and entry.function == 'handle_diag_eval':
            return
        if self.severities is not None \
                and entry.severity not in self.severities:
            return
        if self.logger is not None and entry.logger != self.logger:
            return
        if self.module is not None and entry.module != self.module:
            return
        if self.pattern is not None \
                and not text_matches(self.pattern, entry.text):
            return
        if self.predicate is not None and not self.predicate(entry):
            return
        if self.claims:
            entry.claimed = True
        with self.cond:
            self._count += 1
            if len(self._entries) < self.max_entries:
                self._entries.append(entry)
            self.cond.notify_all()

    def note_gap(self, feed, reason):
        if not self.watches(feed):
            return
        with self.cond:
            self._gaps.append(f'{feed}: {reason}')
            self.cond.notify_all()

    # -- internals ----------------------------------------------------------

    def _wait(self, predicate, timeout):
        if self.cond._is_owned():
            return self._wait_locked(predicate, timeout)
        with self.cond:
            return self._wait_locked(predicate, timeout)

    def _wait_locked(self, predicate, timeout):
        deadline = time.time() + timeout
        while not predicate():
            remaining = deadline - time.time()
            if remaining <= 0:
                return False
            self.cond.wait(remaining)
        return True

    def _assert_no_gaps(self):
        assert self._gaps == [], \
            f'{self}: cannot tell what was logged, entries were lost ' \
            f'({"; ".join(self._gaps)})'

    def _listing(self):
        listing = '\n'.join(str(e) for e in self._entries)
        if self._count > len(self._entries):
            listing += f'\n... and {self._count - len(self._entries)} more'
        return listing


def _severities(severity):
    if severity is None:
        return None
    severities = [severity] if isinstance(severity, str) else list(severity)
    for s in severities:
        assert s in LOG_LEVELS, f'unknown severity: {s}'
    return severities


def _node_ports(node):
    if node is None:
        return None
    nodes = node if isinstance(node, (list, tuple, set)) else [node]
    return {n.port for n in nodes}


def _pattern_str(pattern):
    return pattern.pattern if isinstance(pattern, re.Pattern) else pattern


@dataclass
class _Connection:
    sock: socket.socket
    lock: threading.Lock = field(default_factory=threading.Lock)

    def send(self, data):
        with self.lock:
            self.sock.sendall(data)


class NodeFeed:
    """One VM of one node: its connection, its sequence and its barrier."""

    def __init__(self, rest_port, vm):
        self.rest_port = rest_port
        self.vm = vm
        self.node = None
        self.lock = threading.Condition()
        self.conn = None
        self.next_seq = None
        self.pongs = {}
        self.token_counter = 0

    def __str__(self):
        return f'{self.vm} on {self.node or self.rest_port}'

    def connected(self, conn, hello):
        with self.lock:
            self.node = hello.get('node')
            restarted = (self.next_seq is not None
                         and hello['seq'] < self.next_seq)
            self.next_seq = hello['seq'] + 1
            self.conn = conn
            self.lock.notify_all()
        return 'node restarted' if restarted else None

    def disconnected(self, conn):
        with self.lock:
            if self.conn is conn:
                self.conn = None

    def check_seq(self, seq):
        """None, or why there is a hole in front of this entry."""
        with self.lock:
            expected = self.next_seq
            self.next_seq = seq + 1
        if expected is not None and seq != expected:
            return f'sequence jumped from {expected} to {seq}'
        return None

    def pong(self, token):
        with self.lock:
            event = self.pongs.pop(token, None)
        if event is not None:
            event.set()

    def barrier(self, timeout=BARRIER_TIMEOUT, grace=RECONNECT_GRACE):
        """Wait until everything logged before now has been read.

        Returns False if the feed never answered because nothing is connected -
        a node that is restarting gets `grace` seconds to come back, one that
        is gone gives up after that instead of blocking every later assertion.
        A connected feed that does not answer within `timeout` is a real
        problem and raises.
        """
        deadline = time.time() + timeout
        disconnected_since = None
        while True:
            with self.lock:
                conn = self.conn
                self.token_counter += 1
                token = str(self.token_counter)
                event = threading.Event()
                self.pongs[token] = event
            if conn is not None:
                disconnected_since = None
                try:
                    conn.send(f'ping {token}\n'.encode())
                except OSError:
                    pass
                else:
                    if event.wait(min(5, max(0.1, deadline - time.time()))):
                        return True
            else:
                if disconnected_since is None:
                    disconnected_since = time.time()
                elif time.time() - disconnected_since > grace:
                    return False
            with self.lock:
                self.pongs.pop(token, None)
            assert time.time() < deadline, \
                f'timed out waiting for the log feed of {self} to answer'
            time.sleep(0.2)


class LogCollector:
    """Accepts the log feeds of every node and drives the monitors."""

    def __init__(self, host='127.0.0.1', port=0):
        # Reentrant because dropping a LogMonitorRef removes its monitor, and
        # that can happen at any point, including under this lock.
        self.lock = threading.RLock()
        self.feeds = {}
        self.monitors = {}
        self.next_monitor_id = 0
        collector = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                collector._serve(self.request)

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.server = Server((host, port), Handler)
        self.host, self.port = self.server.server_address[:2]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    @property
    def endpoint(self):
        return f'{self.host}:{self.port}'

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    # -- monitors -----------------------------------------------------------

    def add_monitor(self, **kwargs):
        """Create a monitor and hand back the reference that owns it."""
        monitor = LogMonitor(self, **kwargs)
        with self.lock:
            monitor_id = self.next_monitor_id
            self.next_monitor_id += 1
            self.monitors[monitor_id] = monitor
        return LogMonitorRef(self, monitor_id)

    def remove_monitor(self, monitor_id):
        with self.lock:
            self.monitors.pop(monitor_id, None)

    def monitor_mark(self):
        """A mark for remove_monitors_since()."""
        with self.lock:
            return self.next_monitor_id

    def remove_monitors_since(self, mark):
        """Destroy every monitor created after the mark.

        A monitor is normally destroyed with the reference that owns it, but a
        failed test keeps its references alive: they are locals of the frame
        the exception's traceback holds, and that traceback lives in the run's
        error list.  This is the framework's safety net for that case, so a
        failed test cannot leave monitors claiming entries behind it.
        """
        with self.lock:
            for monitor_id in [i for i in self.monitors if i >= mark]:
                del self.monitors[monitor_id]

    def get_monitor(self, monitor_id):
        with self.lock:
            monitor = self.monitors.get(monitor_id)
        assert monitor is not None, \
            'this log monitor has been removed, it collects nothing'
        return monitor

    def active_monitors(self):
        with self.lock:
            return list(self.monitors.values())

    # -- barrier ------------------------------------------------------------

    def barrier(self, monitor=None, timeout=BARRIER_TIMEOUT,
                grace=RECONNECT_GRACE):
        """Flush the feeds a monitor watches (all of them if it is None).

        A feed the monitor names but that has never connected is waited for and
        then reported: an assertion about a node we hear nothing from has to
        fail rather than quietly hold.

        A feed that is not connected right now cannot be flushed at all - the
        node is restarting, or is gone - so it only gets `grace` seconds and
        is then noted as a hole, rather than holding everything up.
        """
        for feed in self._feeds_to_flush(monitor, timeout):
            if not feed.barrier(timeout=timeout, grace=grace):
                reason = 'the feed was not connected, so what it had to ' \
                         'say could not be flushed'
                # Only whoever asked is told: nothing was lost, and another
                # monitor may well be flushed after the node is back.
                if monitor is not None:
                    monitor.note_gap(feed, reason)
                else:
                    self._gap(feed, reason)

    def _feeds_to_flush(self, monitor, timeout):
        deadline = time.time() + timeout
        while True:
            with self.lock:
                feeds = list(self.feeds.values())
            missing = set()
            if monitor is not None:
                feeds = [f for f in feeds if monitor.watches(f)]
                missing = _missing_ports(monitor, feeds)
            if len(feeds) > 0 and len(missing) == 0:
                return feeds
            assert time.time() < deadline, \
                f'no log feed from {_missing_desc(monitor, missing)}; log ' \
                f'assertions need a cluster started by the test framework'
            time.sleep(0.2)

    # -- the connection threads ---------------------------------------------

    def _serve(self, sock):
        conn = _Connection(sock=sock)
        feed = None
        try:
            with sock.makefile('rb') as stream:
                for line in stream:
                    obj = json.loads(line)
                    if feed is None:
                        hello = obj['hello']
                        feed = self._feed(hello['rest_port'], hello['vm'])
                        self._gap(feed, feed.connected(conn, hello))
                    elif 'pong' in obj:
                        feed.pong(obj['pong'])
                    elif 'gap' in obj:
                        self._gap(feed,
                                  f'node dropped {obj["gap"]["dropped"]} '
                                  f'entries after seq '
                                  f'{obj["gap"]["since_seq"]}')
                    else:
                        self._entry(feed, obj)
        except (OSError, ValueError):
            pass
        finally:
            if feed is not None:
                feed.disconnected(conn)

    def _entry(self, feed, obj):
        self._gap(feed, feed.check_seq(obj['seq']))
        entry = LogEntry(vm=feed.vm, seq=obj['seq'], time=obj['ts'] / 1000,
                         logger=obj['logger'], severity=obj['severity'],
                         node=obj['node'], pid=obj['pid'],
                         reg_name=obj['reg_name'], module=obj['module'],
                         function=obj['function'], line=obj['line'],
                         text=obj['msg'])
        for monitor in self.active_monitors():
            monitor.offer(entry, feed)

    def _gap(self, feed, reason):
        if reason is None:
            return
        for monitor in self.active_monitors():
            monitor.note_gap(feed, reason)

    def forget_feeds(self, ports):
        """Forget the feeds of nodes that are gone for good.

        Without this the feeds of a destroyed cluster stay around with nothing
        on the other end, and every later barrier waits for them.
        """
        with self.lock:
            self.feeds = {key: feed for key, feed in self.feeds.items()
                          if key[0] not in ports}

    def _feed(self, rest_port, vm):
        key = (rest_port, vm)
        with self.lock:
            if key not in self.feeds:
                self.feeds[key] = NodeFeed(rest_port, vm)
            return self.feeds[key]


def _missing_ports(monitor, feeds):
    if monitor.ports is None:
        return set()
    return monitor.ports - {f.rest_port for f in feeds}


def _missing_desc(monitor, missing):
    if len(missing) > 0:
        return f'the node(s) on REST port {sorted(missing)}'
    if monitor is not None:
        return f'anything matching {monitor}'
    return 'any node'
