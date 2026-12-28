#!/usr/bin/python3 -I
"""One scenario of test/datasource_remote_open: a Kismet server of its own, and openfake.py
capture tools over TCP, websocket or local IPC whose open is answered late, never, or by a
stale report.  Prints "ok   SC: ..." or "FAIL SC: ..." and exits 0 or 1.

Usage: remote_open.py TREE SCENARIO HTTPPORT REMOTEPORT WORKDIR
"""

import base64
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.request
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE = os.path.join(HERE, 'openfake.py')

# kis_datasource::open_command_timeout_s, and the slack for the 100 ms timer slices, the 5 s
# ping timer and polling
DEADLINE_S = 60
SLACK_S = 6
TIMEOUT_TEXT = 'did not answer the open within %d seconds' % DEADLINE_S
REPLACED_TEXT = 'replaced by a newer remote capture connection'

USER = 'opentest'


class Fail(Exception):
    pass


def check(cond, what):
    if not cond:
        raise Fail(what)


def port_busy(port):
    # A connect to the remote capture port would be logged as a failed remote, so read the
    # listening sockets where the system lists them
    if os.path.exists('/proc/net/tcp'):
        for path in ('/proc/net/tcp', '/proc/net/tcp6'):
            try:
                with open(path) as f:
                    if any(l.split()[3] == '0A' and int(l.split()[1].rsplit(':', 1)[1], 16) == port
                           for l in f.readlines()[1:]):
                        return True
            except OSError:
                pass
        return False
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(('127.0.0.1', port)) == 0


class Server:
    def __init__(self, tree, work, port, rport, extra_conf=(), env=None):
        self.port, self.rport, self.work = port, rport, work
        self.password = base64.b16encode(os.urandom(8)).decode()
        home = os.path.join(work, 'home')
        os.makedirs(home)
        conf = os.path.join(work, 'override.conf')
        # Scenario lines first: the first copy of a key wins
        lines = list(extra_conf) + [
            'httpd_port=%d' % port, 'httpd_bind_address=127.0.0.1',
            'httpd_username=%s' % USER, 'httpd_password=%s' % self.password,
            'remote_capture_enabled=true', 'remote_capture_listen=127.0.0.1',
            'remote_capture_port=%d' % rport, 'enable_logging=false']
        with open(conf, 'w') as f:
            f.write('\n'.join(lines) + '\n')
        os.chmod(conf, 0o600)
        self.log_path = os.path.join(work, 'kismet.out')
        self.logf = open(self.log_path, 'w')
        self.proc = subprocess.Popen(
            [os.path.join(tree, 'kismet'), '--no-ncurses', '--no-plugins', '-f', os.path.join(tree, 'conf/kismet.conf'),
             '--confdir', os.path.join(tree, 'conf'), '--datadir', tree, '--homedir', home, '--override', conf],
            cwd=tree, stdout=self.logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            env=dict(os.environ, **(env or {})))
        self.auth = 'Basic ' + base64.b64encode(('%s:%s' % (USER, self.password)).encode()).decode()
        t0 = time.time()
        while time.time() - t0 < 60:
            check(self.proc.poll() is None, 'kismet exited during startup')
            if self.get('/system/status.json') is not None and port_busy(rport):
                return
            time.sleep(0.25)
        raise Fail('kismet API not up after 60 s')

    def get(self, path):
        r = urllib.request.Request('http://127.0.0.1:%d%s' % (self.port, path), headers={'Authorization': self.auth})
        try:
            with urllib.request.urlopen(r, timeout=10) as f:
                return json.loads(f.read().decode('utf-8', 'strict'))
        except (OSError, ValueError):
            return None

    def source(self, uuid=None, name=None):
        """(running, error, error_reason, hardware) of the listed source, or None"""
        for s in self.get('/datasource/all_sources.json') or []:
            if (uuid and s.get('kismet.datasource.uuid', '').lower() == uuid.lower()) or \
                    (name and s.get('kismet.datasource.name') == name):
                return (s.get('kismet.datasource.running'), s.get('kismet.datasource.error'),
                        str(s.get('kismet.datasource.error_reason', '')), str(s.get('kismet.datasource.hardware', '')))
        return None

    def log_text(self):
        self.logf.flush()
        with open(self.log_path, encoding='utf-8', errors='replace') as f:
            return f.read()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.logf.close()


class Helper:
    def __init__(self, srv, kind, uuid, tag, **of):
        self.log = os.path.join(srv.work, 'of-%s.log' % tag)
        # Without a uuid, the source's UUID is whatever the server makes of OF_UUID_TEXT
        if uuid is None:
            args = ['python3', '-I', FAKE, '--type', 'rtl433', '--source', 'rtl433-0:name=%s' % tag]
        else:
            args = ['python3', '-I', FAKE, '--type', 'rtl433', '--source', 'rtl433-0:name=%s,uuid=%s' % (tag, uuid),
                    '--uuid', uuid]
        if kind == 'tcp':
            args += ['--connect', '127.0.0.1:%d' % srv.rport]
        else:
            args += ['--connect', '127.0.0.1:%d' % srv.port, '--ws', '%s:%s' % (USER, srv.password)]
        env = dict(os.environ, OF_LOG=self.log)
        env.update({'OF_' + k.upper(): str(v) for k, v in of.items()})
        self.out = open(os.path.join(srv.work, 'of-%s.out' % tag), 'w')
        self.started = time.time()
        self.proc = subprocess.Popen(args, env=env, stdout=self.out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        self.exited = None

    def alive(self):
        if self.exited is None and self.proc.poll() is not None:
            self.exited = time.time() - self.started
        return self.exited is None

    def events(self):
        try:
            with open(self.log) as f:
                return [l.split(' ', 2)[2].strip() for l in f if l.count(' ') >= 2]
        except OSError:
            return []

    def open_seq(self):
        for e in self.events():
            if e.startswith('open seq '):
                return int(e.split()[2])
        return None

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        self.out.close()


def pid_gone(pid):
    """Exited, or a zombie waiting for the server to reap it"""
    try:
        with open('/proc/%d/stat' % pid) as f:
            return f.read().rsplit(') ', 1)[1].split()[0] == 'Z'
    except (OSError, IndexError):
        return True


def wait_for(fn, secs, step=0.25):
    t0 = time.time()
    while time.time() - t0 < secs:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return fn()


def uuid_for(sc):
    return '5d1a0374-0000-4000-8000-%012x' % zlib.crc32(sc.encode())


def first_run(srv, kind, uuid, helpers):
    """A known UUID: the source ran once and its capture tool went away"""
    h = Helper(srv, kind, uuid, 'first', hw='firsthw')
    helpers.append(h)
    check(wait_for(lambda: (srv.source(uuid) or (0,))[0] == 1, 15), 'first connection never ran')
    h.stop()
    check(wait_for(lambda: (srv.source(uuid) or (1,))[0] == 0, 10), 'source still running after its tool went away')


def expect_open_failed(srv, h, uuid, known):
    """The open's deadline fails the source and drops the connection, once"""
    if known:
        # The reconnect clears the error of the earlier drop
        st = wait_for(lambda: (srv.source(uuid) or (0, 1))[1] == 0 and srv.source(uuid), 5)
        check(st and st[1] == 0, 'failed before the deadline: %s' % (srv.source(uuid),))
    check(wait_for(lambda: not h.alive(), DEADLINE_S + SLACK_S - (time.time() - h.started)),
          'capture tool still connected %.0f s after the open' % (time.time() - h.started))
    check(h.exited >= DEADLINE_S - 1, 'dropped at %.1f s, before the deadline' % h.exited)
    st = srv.source(uuid)
    if known:
        check(st is not None and st[0] == 0 and st[1] == 1 and TIMEOUT_TEXT in st[2],
              'state after the deadline %s' % (st,))
    else:
        check(st is None, 'a new source that never opened is listed: %s' % (st,))
    check(TIMEOUT_TEXT in srv.log_text(), 'no "%s" line' % TIMEOUT_TEXT)
    return 'dropped at %.1f s, state %s' % (h.exited, st)


def sc_noreply(srv, kind, case, helpers):
    uuid = uuid_for('%s-%s-noreply' % (kind, case))
    if case == 'known':
        first_run(srv, kind, uuid, helpers)
    h = Helper(srv, kind, uuid, 'noreply', open='noreply')
    helpers.append(h)
    if case == 'known':
        # Not failed at master's 30 s command timeout
        time.sleep(DEADLINE_S - 10)
    return expect_open_failed(srv, h, uuid, case == 'known')


def sc_fail(srv, kind, case, helpers):
    uuid = uuid_for('%s-%s-fail' % (kind, case))
    if case == 'known':
        first_run(srv, kind, uuid, helpers)
    h = Helper(srv, kind, uuid, 'fail', open='fail')
    helpers.append(h)
    check(wait_for(lambda: not h.alive(), 5), 'capture tool not dropped after a failed open')
    st = srv.source(uuid)
    if case == 'known':
        check(st is not None and st[0] == 0 and st[1] == 1 and st[2] != '', 'state %s' % (st,))
    else:
        check(st is None, 'listed: %s' % (st,))
    return 'dropped at %.1f s, state %s' % (h.exited, st)


def sc_slow(srv, secs, helpers):
    uuid = uuid_for('slow%d' % secs)
    first_run(srv, 'tcp', uuid, helpers)
    h = Helper(srv, 'tcp', uuid, 'slow', open='after:%d' % secs, hw='slowhw')
    helpers.append(h)
    st = wait_for(lambda: (srv.source(uuid) or (0, 0, '', ''))[3] == 'slowhw' and srv.source(uuid), secs + 5)
    check(st and st[0] == 1 and st[1] == 0, 'not running after the answer at %d s: %s' % (secs, srv.source(uuid)))
    # Past the open's deadline, still connected and running
    time.sleep(max(0, DEADLINE_S + SLACK_S - (time.time() - h.started)))
    st = srv.source(uuid)
    check(h.alive(), 'dropped at %s s after answering at %d s' % (h.exited, secs))
    check(st[0] == 1 and st[1] == 0, 'state past the deadline %s' % (st,))
    check(TIMEOUT_TEXT not in srv.log_text(), 'open deadline logged for an answered open')
    return 'running past the deadline after answering at %d s' % secs


def sc_late(srv, helpers):
    uuid = uuid_for('late65')
    first_run(srv, 'tcp', uuid, helpers)
    h = Helper(srv, 'tcp', uuid, 'late', open='after:65', hw='latehw')
    helpers.append(h)
    res = expect_open_failed(srv, h, uuid, True)
    time.sleep(max(0, 75 - (time.time() - h.started)))
    st = srv.source(uuid)
    check(st[0] == 0 and st[1] == 1 and st[3] != 'latehw', 'revived after the deadline: %s' % (st,))
    return res


def sc_edge(srv, helpers):
    """Answered right at the deadline: either outcome, but a consistent one"""
    uuid = uuid_for('edge60')
    first_run(srv, 'tcp', uuid, helpers)
    h = Helper(srv, 'tcp', uuid, 'edge', open='after:%d' % DEADLINE_S, hw='edgehw')
    helpers.append(h)
    time.sleep(DEADLINE_S + 15)
    st = srv.source(uuid)
    alive = h.alive()
    opened = (st[0], st[1], st[3]) == (1, 0, 'edgehw') and alive
    failed = st[0] == 0 and st[1] == 1 and not alive
    check(opened or failed, 'inconsistent: state %s, capture tool %s' % (st, 'connected' if alive else 'dropped'))
    return 'opened' if opened else 'failed at the deadline'


def sc_replaced(srv, helpers):
    """A second connection takes the source over; the first open's deadline must not fail it"""
    uuid = uuid_for('replaced')
    first_run(srv, 'tcp', uuid, helpers)
    a = Helper(srv, 'tcp', uuid, 'a', open='noreply')
    helpers.append(a)
    check(wait_for(lambda: a.open_seq() is not None, 5), 'first connection got no open')
    time.sleep(10)
    b = Helper(srv, 'tcp', uuid, 'b', hw='bhw')
    helpers.append(b)
    check(wait_for(lambda: (srv.source(uuid) or (0, 0, '', ''))[3] == 'bhw', 10), 'second connection never opened')
    time.sleep(max(0, DEADLINE_S + SLACK_S + 5 - (time.time() - a.started)))
    st = srv.source(uuid)
    check(not a.alive(), 'first connection still up')
    check(b.alive(), 'second connection dropped at %s s' % b.exited)
    check(st[0] == 1 and st[1] == 0 and st[3] == 'bhw', 'state after the first open expired %s' % (st,))
    text = srv.log_text()
    check(REPLACED_TEXT not in text, 'the replaced open was logged as a failure')
    check(TIMEOUT_TEXT not in text, 'the replaced open logged the timeout')
    return 'second connection running past the first open\'s deadline'


def sc_stale(srv, helpers):
    """A websocket connection that took the source over answers the open sent on the first"""
    uuid = uuid_for('ws-stale')
    first_run(srv, 'ws', uuid, helpers)
    a = Helper(srv, 'ws', uuid, 'a', open='noreply')
    helpers.append(a)
    check(wait_for(lambda: a.open_seq() is not None, 5), 'first connection got no open')
    b = Helper(srv, 'ws', uuid, 'b', open='after:6', hw='freshhw', stale_seq=a.open_seq(), stale_hw='stalehw')
    helpers.append(b)
    check(wait_for(lambda: any(e.startswith('opened seq %d' % a.open_seq()) for e in b.events()), 10),
          'second connection never sent the stale report')
    time.sleep(3)
    st = srv.source(uuid)
    check(st is not None and st[3] != 'stalehw', 'stale report applied: %s' % (st,))
    check(REPLACED_TEXT not in srv.log_text(), 'the stale report\'s open was logged as a failure')
    st = wait_for(lambda: (srv.source(uuid) or (0, 0, '', ''))[3] == 'freshhw' and srv.source(uuid), 8)
    check(st and st[0] == 1 and st[1] == 0, 'second connection\'s own open: %s' % (srv.source(uuid),))
    check(b.alive(), 'second connection dropped')
    return 'stale report dropped, own open %s' % (st,)


def sc_stale_closed(srv, kind, helpers):
    """A report for an open whose connection closed, which cancelled the open, sent on the
    next connection.  The live takeover (ws-known-stale) reaches this state only when the
    close lands first, so there a regression shows only in some runs under load."""
    uuid = uuid_for('%s-stale-closed' % kind)
    first_run(srv, kind, uuid, helpers)
    a = Helper(srv, kind, uuid, 'a', open='noreply')
    helpers.append(a)
    check(wait_for(lambda: a.open_seq() is not None, 5), 'first connection got no open')
    a.stop()
    check(wait_for(lambda: (srv.source(uuid) or (1,))[0] == 0, 10), 'source still running after its tool went away')
    b = Helper(srv, kind, uuid, 'b', open='after:6', hw='freshhw', stale_seq=a.open_seq(), stale_hw='stalehw')
    helpers.append(b)
    check(wait_for(lambda: any(e.startswith('opened seq %d' % a.open_seq()) for e in b.events()), 10),
          'second connection never sent the stale report')
    time.sleep(3)
    st = srv.source(uuid)
    check(st is not None and st[3] != 'stalehw', 'stale report applied: %s' % (st,))
    st = wait_for(lambda: (srv.source(uuid) or (0, 0, '', ''))[3] == 'freshhw' and srv.source(uuid), 8)
    check(st and st[0] == 1 and st[1] == 0, 'second connection\'s own open: %s' % (srv.source(uuid),))
    check(b.alive(), 'second connection dropped')
    return 'stale report dropped, own open %s' % (st,)


def sc_stale_bad(srv, kind, how, helpers):
    """As ws-known-stale, with the stale report malformed: dropped as well, and neither the
    connection that took the source over nor its own open fails"""
    uuid = uuid_for('%s-stale-%s' % (kind, how))
    first_run(srv, kind, uuid, helpers)
    a = Helper(srv, kind, uuid, 'a', open='noreply')
    helpers.append(a)
    check(wait_for(lambda: a.open_seq() is not None, 5), 'first connection got no open')
    b = Helper(srv, kind, uuid, 'b', open='after:6', hw='freshhw', stale_seq=a.open_seq(), stale_bad=how)
    helpers.append(b)
    check(wait_for(lambda: any(e.startswith('opened seq %d bad' % a.open_seq()) for e in b.events()), 10),
          'second connection never sent the stale report')
    time.sleep(3)
    st = srv.source(uuid)
    check(b.alive(), 'second connection dropped %.1f s after it connected: %s' % (b.exited or 0, st))
    check(st is not None and st[1] == 0 and st[3] != 'stalehw', 'state after the stale report %s' % (st,))
    st = wait_for(lambda: (srv.source(uuid) or (0, 0, '', ''))[3] == 'freshhw' and srv.source(uuid), 8)
    check(st and st[0] == 1 and st[1] == 0, 'second connection\'s own open: %s' % (srv.source(uuid),))
    check(b.alive(), 'second connection dropped')
    return 'malformed stale report dropped, own open %s' % (st,)


def sc_stale_unreadable(srv, kind, how, helpers):
    """A stale v2 report with no readable request number, while the new connection's own open
    is pending, can't be told from that open's answer: it fails that open, as before"""
    uuid = uuid_for('%s-stale-%s' % (kind, how))
    first_run(srv, kind, uuid, helpers)
    a = Helper(srv, kind, uuid, 'a', open='noreply')
    helpers.append(a)
    check(wait_for(lambda: a.open_seq() is not None, 5), 'first connection got no open')
    b = Helper(srv, kind, uuid, 'b', open='after:6', hw='freshhw', stale_seq=a.open_seq(), stale_bad=how)
    helpers.append(b)
    check(wait_for(lambda: not b.alive(), 5), 'second connection not dropped after an unreadable report')
    st = srv.source(uuid)
    check(st is not None and st[0] == 0 and st[1] == 1 and st[3] != 'freshhw', 'state %s' % (st,))
    return 'unreadable report failed the pending open at %.1f s, state %s' % (b.exited, st)


def sc_idle_bad(srv, kind, how, helpers):
    """A malformed report for an open never sent, on a running source's connection: ignored"""
    uuid = uuid_for('%s-idle-%s' % (kind, how))
    h = Helper(srv, kind, uuid, 'idle', hw='freshhw', idle_bad=how)
    helpers.append(h)
    st = wait_for(lambda: (srv.source(uuid) or (0, 0, '', ''))[3] == 'freshhw' and srv.source(uuid), 10)
    check(st and st[0] == 1 and st[1] == 0, 'never opened: %s' % (srv.source(uuid),))
    check(wait_for(lambda: 'idle bad %s' % how in h.events(), 5), 'malformed report never sent')
    time.sleep(3)
    st = srv.source(uuid)
    check(h.alive(), 'connection dropped after the malformed report: %s' % (st,))
    check(st[0] == 1 and st[1] == 0 and st[3] == 'freshhw', 'state after the malformed report %s' % (st,))
    return 'malformed report ignored, state %s' % (st,)


def sc_badopen(srv, kind, helpers):
    """The pending open answered with a report the server can't read: that open fails"""
    uuid = uuid_for('%s-badopen' % kind)
    first_run(srv, kind, uuid, helpers)
    h = Helper(srv, kind, uuid, 'bad', open='bad', hw='badhw')
    helpers.append(h)
    check(wait_for(lambda: not h.alive(), 5), 'capture tool not dropped after an unreadable answer')
    st = srv.source(uuid)
    check(st is not None and st[0] == 0 and st[1] == 1 and 'OPENREPORT' in st[2] and st[3] != 'badhw',
          'state %s' % (st,))
    check(TIMEOUT_TEXT not in srv.log_text(), 'failed by the deadline, not the answer')
    return 'dropped at %.1f s, state %s' % (h.exited, st)


def sc_cycles(srv, helpers, cycles=3):
    """A capture tool that reconnects and never answers: one failure line per cycle at most"""
    uuid = uuid_for('cycles')
    first_run(srv, 'tcp', uuid, helpers)
    h = Helper(srv, 'tcp', uuid, 'cycles', open='noreply', retry=cycles, max_s=(DEADLINE_S + 3) * (cycles + 1))
    helpers.append(h)
    secs = (DEADLINE_S + SLACK_S) * cycles
    wait_for(lambda: sum(e == 'server closed' for e in h.events()) >= cycles, secs, step=1)
    dropped = sum(e == 'server closed' for e in h.events())
    check(dropped >= cycles, 'dropped %d times in %d s, expected %d' % (dropped, secs, cycles))
    st = srv.source(uuid)
    check(st[1] == 1 and TIMEOUT_TEXT in st[2], 'state %s' % (st,))
    # Per failure, the lines any remote error gets (each gated per minute): the source's error,
    # its SOURCEERROR line and alert; the tracker's failed-connect line is left to the error's
    lines = srv.log_text().splitlines()
    errors = [l for l in lines if l.startswith("ERROR: Data source 'cycles ") and TIMEOUT_TEXT in l]
    source_errors = [l for l in lines if l.startswith('ERROR: Source cycles ') and TIMEOUT_TEXT in l]
    alerts = [l for l in lines if l.startswith('ALERT: SOURCEERROR Source cycles ') and TIMEOUT_TEXT in l]
    connects = [l for l in lines if 'could not reconnect remote source' in l]
    for name, found in (('error', errors), ('source error', source_errors), ('alert', alerts)):
        check(1 <= len(found) <= dropped, '%d %s lines for %d failures' % (len(found), name, dropped))
    check(not connects, 'the failed connect logged as well: %s' % (connects[0][:160] if connects else ''))
    return '%d failures: %d error, %d source error, %d alert, %d connect lines' % (
        dropped, len(errors), len(source_errors), len(alerts), len(connects))


def sc_local(tree, work, port, rport, helpers):
    bindir = os.path.join(work, 'bin')
    os.makedirs(bindir)
    subprocess.run(['python3', '-I', FAKE, '--make-bin', bindir, 'kismet_cap_pcapfile'], check=True)
    oflog = os.path.join(work, 'of-local.log')
    srv = Server(tree, work, port, rport, ['helper_binary_path=%s' % bindir,
                                           'source=fake0:type=pcapfile,name=localopen,retry=true'],
                 env={'OF_OPEN': 'noreply', 'OF_LOG': oflog})
    try:
        def events(what):
            """(time, pid) of each capture tool's event"""
            try:
                with open(oflog) as f:
                    return [(float(l.split()[0]), int(l.split()[1])) for l in f if l.split(' ', 2)[2].startswith(what)]
            except (OSError, ValueError, IndexError):
                return []

        check(wait_for(lambda: events('open seq'), 30), 'capture tool never got an open')
        t_open, first = events('open seq')[0]
        failed_at = None
        while time.time() - t_open < DEADLINE_S + SLACK_S:
            st = srv.source(name='localopen')
            if st is not None and st[1] == 1:
                failed_at = time.time() - t_open
                break
            time.sleep(0.5)
        check(failed_at is not None, 'not failed by the open deadline: %s' % (srv.source(name='localopen'),))
        check(failed_at >= DEADLINE_S - 1, 'failed %.1f s after the open, before the deadline: %s' % (failed_at, st))
        check(TIMEOUT_TEXT in st[2], 'reason %s' % (st,))
        check(wait_for(lambda: pid_gone(first), 5), 'first capture tool not dropped')
        check(wait_for(lambda: len(events('local start')) >= 2, 30), 'no retry launched after the failure')
        return 'failed %.1f s after the open (%s), retry launched' % (failed_at, st[2][:60])
    finally:
        srv.stop()


def sc_local_idle(tree, work, port, rport, helpers):
    """sc_idle_bad over local IPC: the capture tool keeps running, and isn't launched again"""
    bindir = os.path.join(work, 'bin')
    os.makedirs(bindir)
    subprocess.run(['python3', '-I', FAKE, '--make-bin', bindir, 'kismet_cap_pcapfile'], check=True)
    oflog = os.path.join(work, 'of-local.log')
    srv = Server(tree, work, port, rport, ['helper_binary_path=%s' % bindir,
                                           'source=fake0:type=pcapfile,name=localidle,retry=true'],
                 env={'OF_IDLE_BAD': 'v3trunc', 'OF_LOG': oflog})
    try:
        def events(what):
            try:
                with open(oflog) as f:
                    return [l for l in f if l.split(' ', 2)[2].startswith(what)]
            except (OSError, IndexError):
                return []

        st = wait_for(lambda: (srv.source(name='localidle') or (0,))[0] == 1 and srv.source(name='localidle'), 30)
        check(st and st[1] == 0, 'never opened: %s' % (srv.source(name='localidle'),))
        check(wait_for(lambda: events('idle bad'), 5), 'malformed report never sent')
        time.sleep(3)
        st = srv.source(name='localidle')
        check(st[0] == 1 and st[1] == 0, 'state after the malformed report %s' % (st,))
        check(len(events('local start')) == 1, 'capture tool launched %d times' % len(events('local start')))
        return 'malformed report ignored, state %s' % (st,)
    finally:
        srv.stop()


# Helper-reported source UUIDs: a malformed one (nrf_52840's space-padded default) or an
# all-zero one is used as none sent; the source gets a UUID of the server's and an error names it
NRF_PADDED = '1B2C03E5-0000-0000-0000-    0A1B2C3D'
ZERO_UUID = '00000000-0000-0000-0000-000000000000'
GOOD_UUID = '5d1a0374-0000-4000-8000-00000000c0de'
BAD_UUIDS = {'malformed': NRF_PADDED, 'zero': ZERO_UUID}
BAD_UUID_TEXT = {'malformed': "reported a malformed UUID '%s'" % NRF_PADDED, 'zero': 'reported an all-zero UUID'}
UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z', re.I)


def listed_uuid(srv, name):
    """(running, uuid) of the source with this name, or None"""
    for s in srv.get('/datasource/all_sources.json') or []:
        if s.get('kismet.datasource.name') == name:
            return (s.get('kismet.datasource.running'), str(s.get('kismet.datasource.uuid', '')))
    return None


def messages(srv):
    m = srv.get('/messagebus/last-time/0/messages.json') or {}
    if isinstance(m, dict):
        m = m.get('kismet.messagebus.list', [])
    return [str(x.get('kismet.messagebus.message_string', '')) for x in m if isinstance(x, dict)]


def bad_uuid_lines(srv, name):
    """Messages naming this source's refused UUID"""
    return [l for l in messages(srv) if "for data source '%s'" % name in l and 'Kismet uses UUID' in l]


def expect_own_uuid(srv, name, how):
    """The source runs with a well-formed, non-zero UUID, and the error names it and that UUID"""
    st = wait_for(lambda: (listed_uuid(srv, name) or (0,))[0] == 1 and listed_uuid(srv, name), 15)
    check(st, 'source %s never ran: %s' % (name, listed_uuid(srv, name)))
    u = st[1]
    check(UUID_RE.match(u) and u != ZERO_UUID, '%s has UUID %r' % (name, u))
    lines = wait_for(lambda: bad_uuid_lines(srv, name), 5)
    check(len(lines) == 1, '%d error lines for %s: %s' % (len(lines), name, lines))
    check(BAD_UUID_TEXT[how] in lines[0], 'error line %r' % lines[0])
    check(('Kismet uses UUID %s ' % u).lower() in lines[0].lower(), 'error names another UUID: %r (listed %s)' % (lines[0], u))
    return u


def sc_bad_uuid(srv, kind, how, helpers):
    """Two capture tools report the same bad UUID: each source runs under a distinct UUID of its own"""
    got = []
    for tag in ('bad%sa' % how, 'bad%sb' % how):
        h = Helper(srv, kind, None, tag, hw='%shw' % tag, uuid_text=BAD_UUIDS[how])
        helpers.append(h)
        got.append(expect_own_uuid(srv, tag, how))
        check(h.alive(), 'capture tool %s dropped' % tag)
    check(got[0].lower() != got[1].lower(), 'both sources have UUID %s' % got[0])
    return 'sources run as %s and %s, one error each' % (got[0], got[1])


def sc_good_uuid(srv, kind, helpers):
    """A well-formed UUID from the capture tool is the source's, with no error"""
    h = Helper(srv, kind, None, 'gooduuid', hw='goodhw', uuid_text=GOOD_UUID)
    helpers.append(h)
    st = wait_for(lambda: (listed_uuid(srv, 'gooduuid') or (0,))[0] == 1 and listed_uuid(srv, 'gooduuid'), 15)
    check(st and st[1].lower() == GOOD_UUID, 'source state %s' % (listed_uuid(srv, 'gooduuid'),))
    time.sleep(1)
    check(not bad_uuid_lines(srv, 'gooduuid'), 'error for a good UUID: %s' % bad_uuid_lines(srv, 'gooduuid'))
    return 'source runs as %s' % st[1]


INVALID_DEF_UUID = 'Invalid UUID for data source'


def sc_def_zero_uuid(srv, kind, helpers):
    """A remote started with uuid= all zero is refused, as a malformed uuid= is"""
    h = Helper(srv, kind, ZERO_UUID, 'defzero', hw='defzerohw')
    helpers.append(h)
    check(wait_for(lambda: any(INVALID_DEF_UUID in l for l in messages(srv)), 10),
          'no "%s" line: %s' % (INVALID_DEF_UUID, messages(srv)[-5:]))
    time.sleep(2)
    st = listed_uuid(srv, 'defzero')
    check(st is None or st[0] != 1, 'source running: %s' % (st,))
    zeros = [s for s in srv.get('/datasource/all_sources.json') or []
             if str(s.get('kismet.datasource.uuid', '')) == ZERO_UUID and s.get('kismet.datasource.running')]
    check(not zeros, 'a running source has the all-zero UUID')
    return 'refused, state %s' % (st,)


def sc_bad_uuid_flood(srv, kind, helpers, n=20):
    """Remotes connecting over and over with a bad UUID: their error lines are rate limited,
    and the next one let through counts the held-back ones"""
    t0 = time.time()
    for i in range(n):
        helpers.append(Helper(srv, kind, None, 'flood%02d' % i, hw='floodhw', uuid_text=NRF_PADDED))
    check(wait_for(lambda: sum((listed_uuid(srv, 'flood%02d' % i) or (0,))[0] == 1 for i in range(n)) == n, 20),
          'not every flood source ran')
    elapsed = time.time() - t0

    def flood_lines():
        return [l for l in messages(srv) if "for data source 'flood" in l and BAD_UUID_TEXT['malformed'] in l]

    time.sleep(1)
    lines = flood_lines()
    # Burst of 5 per 10 s window
    limit = 5 * (int(elapsed // 10) + 1)
    check(1 <= len(lines) <= limit, '%d lines for %d connects in %.1f s (limit %d)' % (len(lines), n, elapsed, limit))
    # A later connect, in a new window, carries the count of the held-back lines
    time.sleep(max(0, 11 - (time.time() - t0)))
    helpers.append(Helper(srv, kind, None, 'floodlast', hw='floodhw', uuid_text=NRF_PADDED))
    last = wait_for(lambda: [l for l in messages(srv) if "for data source 'floodlast'" in l], 10)
    check(last and 'similar suppressed' in last[0], 'next line %r' % (last[0] if last else None))
    return '%d lines for %d connects in %.1f s; next: ...%s' % (len(lines), n, elapsed, last[0][-40:])


def sc_local_def_zero_uuid(tree, work, port, rport, helpers):
    """A local source line with uuid= all zero is refused, as a malformed uuid= is"""
    bindir = os.path.join(work, 'bin')
    os.makedirs(bindir)
    subprocess.run(['python3', '-I', FAKE, '--make-bin', bindir, 'kismet_cap_pcapfile'], check=True)
    srv = Server(tree, work, port, rport, ['helper_binary_path=%s' % bindir,
                                           'source=fake0:type=pcapfile,name=localdefzero,uuid=%s' % ZERO_UUID],
                 env={'OF_LOG': os.path.join(work, 'of-local.log')})
    try:
        check(wait_for(lambda: any(INVALID_DEF_UUID in l for l in messages(srv)), 15),
              'no "%s" line: %s' % (INVALID_DEF_UUID, messages(srv)[-5:]))
        time.sleep(2)
        st = listed_uuid(srv, 'localdefzero')
        check(st is None or (st[0] != 1 and st[1] != ZERO_UUID), 'source state %s' % (st,))
        return 'refused, state %s' % (st,)
    finally:
        srv.stop()


def sc_local_bad_uuid(tree, work, port, rport, helpers, how):
    """sc_bad_uuid over local IPC, where the source has a provisional UUID until it opens"""
    bindir = os.path.join(work, 'bin')
    os.makedirs(bindir)
    subprocess.run(['python3', '-I', FAKE, '--make-bin', bindir, 'kismet_cap_pcapfile'], check=True)
    name = 'localbad%s' % how
    srv = Server(tree, work, port, rport, ['helper_binary_path=%s' % bindir,
                                           'source=fake0:type=pcapfile,name=%s' % name],
                 env={'OF_UUID_TEXT': BAD_UUIDS[how], 'OF_LOG': os.path.join(work, 'of-local.log')})
    try:
        u = expect_own_uuid(srv, name, how)
        return 'source runs as %s, one error' % u
    finally:
        srv.stop()


SCENARIOS = {
    'tcp-new-noreply': lambda s, h: sc_noreply(s, 'tcp', 'new', h),
    'ws-new-noreply': lambda s, h: sc_noreply(s, 'ws', 'new', h),
    'tcp-known-noreply': lambda s, h: sc_noreply(s, 'tcp', 'known', h),
    'ws-known-noreply': lambda s, h: sc_noreply(s, 'ws', 'known', h),
    'tcp-new-fail': lambda s, h: sc_fail(s, 'tcp', 'new', h),
    'ws-new-fail': lambda s, h: sc_fail(s, 'ws', 'new', h),
    'tcp-known-fail': lambda s, h: sc_fail(s, 'tcp', 'known', h),
    'ws-known-fail': lambda s, h: sc_fail(s, 'ws', 'known', h),
    'tcp-known-slow25': lambda s, h: sc_slow(s, 25, h),
    'tcp-known-slow45': lambda s, h: sc_slow(s, 45, h),
    'tcp-known-late65': sc_late,
    'tcp-known-edge60': sc_edge,
    'tcp-known-replaced': sc_replaced,
    'ws-known-stale': sc_stale,
    'tcp-known-stale-closed': lambda s, h: sc_stale_closed(s, 'tcp', h),
    'ws-known-stale-closed': lambda s, h: sc_stale_closed(s, 'ws', h),
    'tcp-known-cycles': sc_cycles,
    'ws-known-stale-v3trunc': lambda s, h: sc_stale_bad(s, 'ws', 'v3trunc', h),
    'tcp-known-stale-v3noseq': lambda s, h: sc_stale_bad(s, 'tcp', 'v3noseq', h),
    'tcp-idle-v3trunc': lambda s, h: sc_idle_bad(s, 'tcp', 'v3trunc', h),
    'ws-idle-v3noseq': lambda s, h: sc_idle_bad(s, 'ws', 'v3noseq', h),
    'tcp-known-badopen': lambda s, h: sc_badopen(s, 'tcp', h),
    'ws-known-badopen': lambda s, h: sc_badopen(s, 'ws', h),
    'tcp-uuid-malformed': lambda s, h: sc_bad_uuid(s, 'tcp', 'malformed', h),
    'tcp-uuid-zero': lambda s, h: sc_bad_uuid(s, 'tcp', 'zero', h),
    'ws-uuid-malformed': lambda s, h: sc_bad_uuid(s, 'ws', 'malformed', h),
    'ws-uuid-zero': lambda s, h: sc_bad_uuid(s, 'ws', 'zero', h),
    'tcp-uuid-good': lambda s, h: sc_good_uuid(s, 'tcp', h),
    'tcp-uuid-defzero': lambda s, h: sc_def_zero_uuid(s, 'tcp', h),
    'ws-uuid-defzero': lambda s, h: sc_def_zero_uuid(s, 'ws', h),
    'tcp-uuid-flood': lambda s, h: sc_bad_uuid_flood(s, 'tcp', h),
    # Server built with protobuf (configure --enable-protobuf) only
    'tcp-known-stale-v2chan': lambda s, h: sc_stale_bad(s, 'tcp', 'v2chan', h),
    'ws-known-stale-v2chan': lambda s, h: sc_stale_bad(s, 'ws', 'v2chan', h),
    'tcp-known-stale-v2garbage': lambda s, h: sc_stale_unreadable(s, 'tcp', 'v2garbage', h),
    'tcp-idle-v2garbage': lambda s, h: sc_idle_bad(s, 'tcp', 'v2garbage', h),
    'ws-idle-v2chan': lambda s, h: sc_idle_bad(s, 'ws', 'v2chan', h),
}

LOCAL = {
    'local-noreply': sc_local,
    'local-idle-v3trunc': sc_local_idle,
    'local-uuid-malformed': lambda t, w, p, r, h: sc_local_bad_uuid(t, w, p, r, h, 'malformed'),
    'local-uuid-zero': lambda t, w, p, r, h: sc_local_bad_uuid(t, w, p, r, h, 'zero'),
    'local-uuid-defzero': sc_local_def_zero_uuid,
}


def main():
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    tree, sc, port, rport, work = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
    helpers = []
    srv = None
    try:
        for p in (port, rport):
            check(not port_busy(p), 'port %d already listening; refusing' % p)
        if '-v2' in sc:
            try:
                with open(os.path.join(tree, 'config.h')) as f:
                    v2 = '#define HAVE_PROTOBUF_CPP 1' in f.read()
            except OSError:
                v2 = False
            check(v2, 'needs a server built with protobuf (configure --enable-protobuf)')
        if sc in LOCAL:
            res = LOCAL[sc](tree, work, port, rport, helpers)
        elif sc in SCENARIOS:
            srv = Server(tree, work, port, rport)
            res = SCENARIOS[sc](srv, helpers)
        else:
            raise Fail('unknown scenario')
        print('ok   %s: %s' % (sc, res), flush=True)
        rc = 0
    except Fail as e:
        print('FAIL %s: %s' % (sc, e), flush=True)
        rc = 1
    finally:
        for h in helpers:
            h.stop()
        if srv is not None:
            srv.stop()
    if srv is not None and srv.proc.returncode not in (0, None):
        print('FAIL %s: kismet exited %d' % (sc, srv.proc.returncode), flush=True)
        rc = 1
    sys.exit(rc)


if __name__ == '__main__':
    main()
