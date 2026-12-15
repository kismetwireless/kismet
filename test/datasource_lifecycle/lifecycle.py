#!/usr/bin/python3 -I
"""One scenario of test/datasource_lifecycle: a Kismet server of its own and lcfake.py remote
capture tools.  Prints "ok   SC: ..." or "FAIL SC: ..." and exits 0 or 1; ok and
"skipped" when the scenario needs a server built with the shim (KIS_LIFECYCLE_SHIM=1 in the
environment).

Usage: lifecycle.py TREE SCENARIO HTTPPORT REMOTEPORT WORKDIR
"""

import base64
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE = os.path.join(HERE, 'lcfake.py')
USER = 'lctest'
CHANNELS = '1,6,11'


class Fail(Exception):
    pass


def check(cond, what):
    if not cond:
        raise Fail(what)


def port_busy(port):
    for path in ('/proc/net/tcp', '/proc/net/tcp6'):
        try:
            with open(path) as f:
                if any(l.split()[3] == '0A' and int(l.split()[1].rsplit(':', 1)[1], 16) == port
                       for l in f.readlines()[1:]):
                    return True
        except OSError:
            pass
    return False


def wait_for(fn, secs, step=0.25):
    t0 = time.time()
    while time.time() - t0 < secs:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return fn()


class Server:
    def __init__(self, tree, work, port, rport, env=None):
        self.port, self.rport, self.work = port, rport, work
        self.password = base64.b16encode(os.urandom(8)).decode()
        home = os.path.join(work, 'home')
        os.makedirs(home)
        conf = os.path.join(work, 'override.conf')
        lines = ['httpd_port=%d' % port, 'httpd_bind_address=127.0.0.1',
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

    def get(self, path, data=None):
        body = urllib.parse.urlencode({'json': json.dumps(data)}).encode() if data is not None else None
        r = urllib.request.Request('http://127.0.0.1:%d%s' % (self.port, path), data=body,
                                   headers={'Authorization': self.auth})
        try:
            with urllib.request.urlopen(r, timeout=10) as f:
                return json.loads(f.read().decode('utf-8', 'strict'))
        except (OSError, ValueError):
            return None

    def source(self, uuid):
        """The source's fields, short names, or None"""
        for s in self.get('/datasource/all_sources.json') or []:
            if s.get('kismet.datasource.uuid', '').lower() == uuid.lower():
                return {k.rsplit('.', 1)[1]: v for k, v in s.items()}
        return None

    def field(self, uuid, f, default=None):
        s = self.source(uuid)
        return default if s is None else s.get(f, default)

    def set_channel(self, uuid, data):
        return self.get('/datasource/by-uuid/%s/set_channel.cmd' % uuid, data)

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
    def __init__(self, srv, kind, uuid, tag, definition=None, **lc):
        self.log = os.path.join(srv.work, 'lc-%s.log' % tag)
        definition = definition or 'lcfake0:name=%s,uuid=%s' % (tag, uuid)
        args = ['python3', '-I', FAKE, '--type', 'linuxwifi', '--source', definition, '--uuid', uuid]
        if kind == 'tcp':
            args += ['--connect', '127.0.0.1:%d' % srv.rport]
        else:
            args += ['--connect', '127.0.0.1:%d' % srv.port, '--ws', '%s:%s' % (USER, srv.password)]
        env = dict(os.environ, LC_LOG=self.log, LC_CHANNELS=CHANNELS)
        env.update({'LC_' + k.upper(): str(v) for k, v in lc.items()})
        self.out = open(os.path.join(srv.work, 'lc-%s.out' % tag), 'w')
        self.proc = subprocess.Popen(args, env=env, stdout=self.out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)

    def events(self):
        try:
            with open(self.log) as f:
                return [l.split(' ', 2)[2].strip() for l in f if l.count(' ') >= 2]
        except OSError:
            return []

    def has(self, e):
        return any(x.startswith(e) for x in self.events())

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        self.out.close()


def uuid_for(sc, n=0):
    return '1f0c7a3e-0000-4000-8000-%012x' % ((zlib.crc32(sc.encode()) << 4) + n)


def running(srv, uuid, secs=15):
    return wait_for(lambda: srv.field(uuid, 'running') == 1, secs)


# --- T-391 ---

def sc_resplit_fixed(srv, sc, helpers, shim):
    """A hop group source whose capture tool never syncs, locked to a fixed channel before the
    re-split timer (helper_sync_timeout_s + 1) fires: the lock stays"""
    u = uuid_for(sc)
    h = Helper(srv, 'tcp', u, 'a', definition='lcfake0:name=a,uuid=%s,hopgroup=g1' % u)
    helpers.append(h)
    check(running(srv, u), 'source never ran')
    check(wait_for(lambda: srv.field(u, 'hopping') == 1, 5), 'source never hopped')
    check(srv.set_channel(u, {'channel': '6'}) is not None, 'set_channel refused')
    check(wait_for(lambda: srv.field(u, 'hopping') == 0 and srv.field(u, 'channel') == '6', 5),
          'lock to channel 6 not applied')
    locked = len(h.events())
    time.sleep(14)
    later = h.events()[locked:]
    check(not any(e.startswith('config hop') for e in later), 'hopped again after the lock: %r' % later)
    check(srv.field(u, 'hopping') == 0 and srv.field(u, 'channel') == '6',
          'lock replaced: hopping=%s channel=%s' % (srv.field(u, 'hopping'), srv.field(u, 'channel')))
    return 'lock to channel 6 kept past the re-split timer'


# --- T-392 ---

def ws_packets(srv, sc, helpers, mode, expect_packets, expect_closed):
    u = uuid_for(sc)
    h = Helper(srv, 'ws', u, 'a', send=mode)
    helpers.append(h)
    check(running(srv, u), 'source never ran')
    check(wait_for(lambda: h.has('sent'), 10), 'payload never sent')
    if expect_closed:
        check(wait_for(lambda: h.has('server closed') or h.has('connection error'), 10),
              'server kept the connection')
    else:
        time.sleep(2)
        check(not h.has('server closed'), 'server closed the connection')
    n = wait_for(lambda: srv.field(u, 'num_packets') == expect_packets, 5) and expect_packets
    check(n == expect_packets, 'packets %s, expected %d' % (srv.field(u, 'num_packets'), expect_packets))
    return '%d packets, connection %s' % (expect_packets, 'closed' if expect_closed else 'kept')


def sc_ws_multiframe(srv, sc, helpers, shim):
    return ws_packets(srv, sc, helpers, 'multi:3', 3, False)


def sc_ws_partial_tail(srv, sc, helpers, shim):
    return ws_packets(srv, sc, helpers, 'partial', 2, True)


def sc_ws_too_many_frames(srv, sc, helpers, shim):
    return ws_packets(srv, sc, helpers, 'toomany', 0, True)


def sc_ws_newsource_then_frames(srv, sc, helpers, shim):
    """NEWSOURCE and a MESSAGE in one websocket message: the MESSAGE reaches the new source"""
    u = uuid_for(sc)
    token = 'lcfake-after-newsource-%08x' % zlib.crc32(sc.encode())
    h = Helper(srv, 'ws', u, 'a', first_msg=token)
    helpers.append(h)
    check(running(srv, u), 'source never ran')
    check(wait_for(lambda: token in srv.log_text(), 5), 'MESSAGE after NEWSOURCE never logged')
    return 'frame after NEWSOURCE handled'


# --- T-405 ---

def takeover(srv, sc, helpers, a_kind, a_lc, a_event, shim_wait):
    """Remote A runs the source; remote B, same UUID, takes it over while A's connection fails
    (A logs a_event when it fails it).  B keeps running and its connection stays."""
    u = uuid_for(sc)
    flag = os.path.join(srv.work, 'b-started')
    a = Helper(srv, a_kind, u, 'a', send_wait=flag, **a_lc)
    helpers.append(a)
    check(running(srv, u), 'A never ran')
    open(flag, 'w').close()
    if shim_wait:
        # A's failure is in the shim's sleep before B connects
        check(wait_for(lambda: a.has(a_event), 5), 'A never logged %r' % a_event)
        time.sleep(shim_wait)
    b = Helper(srv, 'tcp', u, 'b')
    helpers.append(b)
    check(wait_for(lambda: b.has('opened'), 20), 'B never opened')
    time.sleep(6)
    check(not b.has('server closed') and not b.has('connection error'), 'B was disconnected: %r' % b.events())
    check(srv.field(u, 'running') == 1 and not srv.field(u, 'error'),
          'source not running after the takeover: error=%r %r' % (srv.field(u, 'error'), srv.field(u, 'error_reason')))
    return 'B kept the source'


def sc_takeover_during_teardown(srv, sc, helpers, shim):
    # With the shim, A's close error sleeps in handle_error before acting
    return takeover(srv, sc, helpers, 'tcp', {'exit_after': 1}, 'closing', 0.5 if shim else 0)


def sc_malformed_after_takeover(srv, sc, helpers, shim):
    # With the shim, A's bad-signature error sleeps in handle_error before acting
    return takeover(srv, sc, helpers, 'tcp', {'send': 'badsig', 'send_delay': 0}, 'sent', 0.5 if shim else 0)


def sc_ws_takeover_mid_message(srv, sc, helpers, shim):
    """A websocket message of 3 packets; the shim sleeps before its first, B takes the source
    over meanwhile: the rest of A's message is dropped, not handed to B's source"""
    if not shim:
        return None
    u = uuid_for(sc)
    flag = os.path.join(srv.work, 'go')
    a = Helper(srv, 'ws', u, 'a', send='multi:3', send_wait=flag)
    helpers.append(a)
    check(running(srv, u), 'A never ran')
    open(flag, 'w').close()
    check(wait_for(lambda: a.has('sent'), 5), 'A never sent')
    time.sleep(0.3)
    b = Helper(srv, 'tcp', u, 'b')
    helpers.append(b)
    check(wait_for(lambda: b.has('opened'), 20), 'B never opened')
    time.sleep(4)
    n = srv.field(u, 'num_packets')
    check(n is not None and n <= 1, 'frames after the takeover reached the source: %s packets' % n)
    check(srv.field(u, 'running') == 1 and not b.has('server closed'), 'B lost the source')
    return 'rest of the message dropped (%s packets)' % n


# --- T-376 regressions ---

def sc_remote_reconnect_fixed(srv, sc, helpers, shim):
    """A remote locked to a fixed channel reconnects: the lock is restored, not re-split"""
    u = uuid_for(sc)
    h = Helper(srv, 'tcp', u, 'a', exit_after=4, retry=1, max_s=20)
    helpers.append(h)
    check(running(srv, u), 'source never ran')
    check(srv.set_channel(u, {'channel': '6'}) is not None, 'set_channel refused')
    check(wait_for(lambda: srv.field(u, 'channel') == '6', 5), 'lock not applied')
    check(wait_for(lambda: sum(1 for e in h.events() if e.startswith('opened')) >= 2, 15), 'never reconnected')
    check(wait_for(lambda: srv.field(u, 'running') == 1 and srv.field(u, 'channel') == '6' and
                   srv.field(u, 'hopping') == 0, 5),
          'after reconnect: hopping=%s channel=%s' % (srv.field(u, 'hopping'), srv.field(u, 'channel')))
    ev = h.events()
    second = max(i for i, e in enumerate(ev) if e.startswith('opened'))
    check(any(e == 'config channel 6' for e in ev[second:]), 'lock not sent on reconnect: %r' % ev[second:])
    return 'channel 6 restored on reconnect'


def sc_split_keeps_peer_rate(srv, sc, helpers, shim):
    """A source set to rate 2 without shuffle through the API keeps both when a second source of
    its type is split with it"""
    u1, u2 = uuid_for(sc, 1), uuid_for(sc, 2)
    a = Helper(srv, 'tcp', u1, 'a')
    helpers.append(a)
    check(running(srv, u1), 'first source never ran')
    check(srv.set_channel(u1, {'channels': CHANNELS.split(','), 'rate': 2, 'shuffle': 0}) is not None,
          'set_channel refused')
    check(wait_for(lambda: srv.field(u1, 'hop_rate') == 2, 5), 'rate 2 not applied')
    b = Helper(srv, 'tcp', u2, 'b')
    helpers.append(b)
    check(running(srv, u2), 'second source never ran')
    time.sleep(3)
    check(srv.field(u1, 'hop_rate') == 2 and srv.field(u1, 'hop_shuffle') == 0,
          'first source now rate %s shuffle %s' % (srv.field(u1, 'hop_rate'), srv.field(u1, 'hop_shuffle')))
    return 'rate 2 / no shuffle kept through the split'


SCENARIOS = {
    'resplit-fixed': sc_resplit_fixed,
    'ws-multiframe': sc_ws_multiframe,
    'ws-partial-tail': sc_ws_partial_tail,
    'ws-too-many-frames': sc_ws_too_many_frames,
    'ws-newsource-then-frames': sc_ws_newsource_then_frames,
    'takeover-during-teardown': sc_takeover_during_teardown,
    'malformed-after-takeover': sc_malformed_after_takeover,
    'ws-takeover-mid-message': sc_ws_takeover_mid_message,
    'remote-reconnect-fixed': sc_remote_reconnect_fixed,
    'split-keeps-peer-rate': sc_split_keeps_peer_rate,
}

# What the shim sleeps on: handle_error for a reason with this text, and the first PACKET frame
SHIM_ENV = {
    'takeover-during-teardown': {'KIS_SHIM_ERROR_SLEEP_MS': '2000', 'KIS_SHIM_ERROR_MATCH': 'closed'},
    'malformed-after-takeover': {'KIS_SHIM_ERROR_SLEEP_MS': '2000', 'KIS_SHIM_ERROR_MATCH': 'signature'},
    'ws-takeover-mid-message': {'KIS_SHIM_PACKET_SLEEP_MS': '2000'},
}


def main():
    tree, sc, port, rport, work = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
    fn = SCENARIOS.get(sc)
    if fn is None:
        print('FAIL %s: unknown scenario' % sc)
        return 1
    shim = os.environ.get('KIS_LIFECYCLE_SHIM') == '1'
    if sc == 'ws-takeover-mid-message' and not shim:
        # A result line for shard.sh; nothing runs
        print('ok   %s: skipped, needs the shim build (KIS_LIFECYCLE_SHIM=1)' % sc)
        return 0
    for p in (port, rport):
        if port_busy(p):
            print('FAIL %s: port %d already listening' % (sc, p))
            return 1
    helpers = []
    srv = None
    try:
        srv = Server(tree, work, port, rport, SHIM_ENV.get(sc) if shim else None)
        what = fn(srv, sc, helpers, shim)
        if srv.proc.poll() is not None:
            raise Fail('kismet exited during the scenario')
        print('ok   %s: %s' % (sc, what))
        return 0
    except Fail as e:
        print('FAIL %s: %s (work dir %s)' % (sc, e, work))
        return 1
    finally:
        for h in helpers:
            h.stop()
        if srv is not None:
            srv.stop()


if __name__ == '__main__':
    sys.exit(main())
