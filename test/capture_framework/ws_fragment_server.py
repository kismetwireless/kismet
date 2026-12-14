#!/usr/bin/env python3
# Fake Kismet websocket server for split server->helper messages (T-367).
#
#   python3 -I ws_fragment_server.py --helper kismet_cap_pcapfile --pcap t.pcap \
#       --mode MODE [--log helper.log] [--timeout 20]
#
# Listens on an ephemeral 127.0.0.1 port, starts the helper as a websocket
# remote against it, waits for NEWSOURCE, sends Kismet PINGs split as MODE says
# and checks the helper's PONGs.  Prints one line, "RESULT <mode> PASS|FAIL
# <detail>", and exits 0 on PASS.  Every mode has a hard deadline, so a helper
# that hangs fails.  Any sanitizer report in the helper's stderr fails the mode.
#
# Modes (expected result with reassembly in the helper):
#   small       64 B in one frame                                  PONG
#   big         12000 B in one frame (lws hands it over in pieces)  PONG
#   cont        12000 B as 4096 B continuation frames (Beast)      PONG
#   tiny        300 B as 1 B continuation frames + empty final     PONG
#   zerofinal   64 B non-final frame, then an empty final frame    no PONG before the
#               empty frame, PONG after it (lws delivers a 0 byte final piece)
#   tcpsplit    12000 B frame written in random delayed segments    PONG
#   smallsplit  2000 B frame written in delayed segments           PONG (on master this
#               shows whether lws hands over partial pieces of short frames)
#   v2ping      a v2 PING split across continuation frames         v3 PONG
#   pingmid     cont with a websocket ping between frames          pong to the ping, PONG
#   twomsgs     split, whole, split messages back to back          3 PONGs in order
#   atcap       65536 B (the cap) split across frames              PONG
#   oversize    65537 B (cap + 1) in 4096 B frames: over on the last FATAL line, helper exits
#   oversizetail 74536 B in 4096 B frames: over mid-message        FATAL line, helper
#               exits, no "unknown protocol signature" from the dropped tail
#   closemid    half a split message, then a close frame           FATAL, helper exits
#   closerst    half a split message, then a TCP reset             FATAL, helper exits
#
# Text frames are not used: the helper treats every message as binary, as before.
# The websocket path has no ping timeout (T-363), so a server that stalls mid-message
# keeps the helper waiting; the buffer stays bounded at the cap.

import argparse
import base64
import hashlib
import os
import queue
import random
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

KIS_SIG = 0xDECAFBAD
V3_SIG = 0xA9A9
V2_SIG = 0xABCD
CMD_PING = 2
CMD_PONG = 3
KDS_NEWSOURCE = 19
WS_RX_CAP = 65536

WS_GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

SANITIZER_MARKS = ('AddressSanitizer', 'LeakSanitizer', 'runtime error:', 'ThreadSanitizer')
BAD_TAIL_MARKS = ('unknown protocol signature', 'malforned', 'too short for a Kismet header')


def v3_ping(seqno, total):
    hdr = struct.pack('>IHHIHHI', KIS_SIG, V3_SIG, 3, total - 20, CMD_PING, 0, seqno)
    return hdr + bytes(total - 20)


def v2_ping(seqno, pad):
    cmd = b'PING'.ljust(32, b'\0')
    return struct.pack('>IHHI', KIS_SIG, V2_SIG, 2, pad) + cmd + struct.pack('>I', seqno) + bytes(pad)


def ws_frame(payload, opcode, fin=True):
    b0 = (0x80 if fin else 0) | opcode
    n = len(payload)
    if n < 126:
        hdr = struct.pack('>BB', b0, n)
    elif n < 65536:
        hdr = struct.pack('>BBH', b0, 126, n)
    else:
        hdr = struct.pack('>BBQ', b0, 127, n)
    return hdr + payload


def ws_split(msg, size):
    """A binary message as continuation frames of at most size bytes"""
    out = []
    pieces = [msg[i:i + size] for i in range(0, len(msg), size)] or [b'']
    for i, p in enumerate(pieces):
        out.append(ws_frame(p, 2 if i == 0 else 0, i == len(pieces) - 1))
    return out


class Conn:
    def __init__(self, sock):
        self.s = sock
        self.events = queue.Queue()
        self.closed = threading.Event()
        self.lock = threading.Lock()

    def send(self, data):
        with self.lock:
            self.s.sendall(data)

    def reader(self):
        buf = b''
        frag = None
        try:
            while True:
                while True:
                    f = self.parse(buf)
                    if f is None:
                        break
                    used, fin, op, payload = f
                    buf = buf[used:]
                    if op == 0x9:
                        self.send(ws_frame(payload, 0xA))
                        self.events.put(('wsping', payload))
                    elif op == 0xA:
                        self.events.put(('wspong', payload))
                    elif op == 0x8:
                        self.events.put(('close', payload))
                    elif op in (1, 2):
                        if fin:
                            self.events.put(('msg', payload))
                        else:
                            frag = payload
                    elif op == 0 and frag is not None:
                        frag += payload
                        if fin:
                            self.events.put(('msg', frag))
                            frag = None
                d = self.s.recv(65536)
                if not d:
                    break
                buf += d
        except OSError:
            pass
        self.closed.set()
        self.events.put(('eof', b''))

    @staticmethod
    def parse(buf):
        if len(buf) < 2:
            return None
        b0, b1 = buf[0], buf[1]
        n = b1 & 0x7f
        off = 2
        if n == 126:
            if len(buf) < 4:
                return None
            n = struct.unpack('>H', buf[2:4])[0]
            off = 4
        elif n == 127:
            if len(buf) < 10:
                return None
            n = struct.unpack('>Q', buf[2:10])[0]
            off = 10
        mask = b''
        if b1 & 0x80:
            if len(buf) < off + 4:
                return None
            mask = buf[off:off + 4]
            off += 4
        if len(buf) < off + n:
            return None
        payload = buf[off:off + n]
        if mask:
            payload = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
        return off + n, bool(b0 & 0x80), b0 & 0x0f, payload


def handshake(sock, deadline):
    req = b''
    while b'\r\n\r\n' not in req:
        r, _, _ = select.select([sock], [], [], max(0.0, deadline - time.monotonic()))
        if not r:
            return False
        d = sock.recv(4096)
        if not d:
            return False
        req += d
        if len(req) > 16384:
            return False
    headers = {}
    for line in req.split(b'\r\n')[1:]:
        if b':' in line:
            k, v = line.split(b':', 1)
            headers[k.strip().lower()] = v.strip()
    key = headers.get(b'sec-websocket-key')
    if key is None:
        return False
    accept = base64.b64encode(hashlib.sha1(key + WS_GUID).digest())
    resp = (b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
            b'Sec-WebSocket-Accept: ' + accept + b'\r\n')
    proto = headers.get(b'sec-websocket-protocol')
    if proto:
        resp += b'Sec-WebSocket-Protocol: ' + proto.split(b',')[0].strip() + b'\r\n'
    sock.sendall(resp + b'\r\n')
    return True


class Run:
    def __init__(self, args):
        self.args = args
        self.deadline = time.monotonic() + args.timeout
        self.helper = None
        self.conn = None
        self.pongs = []
        self.other = []

    def left(self):
        return max(0.0, self.deadline - time.monotonic())

    def wait_event(self, want, limit=None):
        """Next event of a kind in want, or None at the deadline; PONG seqnos are recorded"""
        end = time.monotonic() + (self.left() if limit is None else min(limit, self.left()))
        while True:
            t = end - time.monotonic()
            if t <= 0:
                return None
            try:
                ev = self.conn.events.get(timeout=t)
            except queue.Empty:
                return None
            kind, payload = ev
            if kind == 'msg' and len(payload) >= 20:
                sig, sent, _, _, ptype, _, seq = struct.unpack('>IHHIHHI', payload[:20])
                if sig == KIS_SIG and sent == V3_SIG and ptype == CMD_PONG:
                    self.pongs.append(seq)
                    if 'pong' in want:
                        return ('pong', seq)
                    continue
                if sig == KIS_SIG and sent == V3_SIG and ptype == KDS_NEWSOURCE and 'newsource' in want:
                    return ('newsource', 0)
            if kind in want:
                return ev
            self.other.append(kind)

    def start(self):
        lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsock.bind(('127.0.0.1', 0))
        lsock.listen(4)
        port = lsock.getsockname()[1]
        log = open(self.args.log, 'wb') if self.args.log else subprocess.DEVNULL
        cmd = [self.args.helper, '--connect', '127.0.0.1:%d' % port, '--user', 'wsfrag',
               '--password', 'wsfrag', '--source', '%s:name=wsfrag' % self.args.pcap,
               '--disable-retry']
        self.helper = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                       start_new_session=True)
        # The helper opens and closes a plain TCP connection first to pick an address
        while True:
            r, _, _ = select.select([lsock], [], [], self.left())
            if not r:
                lsock.close()
                return 'no websocket connection'
            s, _ = lsock.accept()
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if handshake(s, self.deadline):
                break
            s.close()
        lsock.close()
        self.conn = Conn(s)
        threading.Thread(target=self.conn.reader, daemon=True).start()
        if self.wait_event(('newsource',)) is None:
            return 'no NEWSOURCE'
        return None

    def helper_log(self):
        if not self.args.log:
            return ''
        try:
            with open(self.args.log, 'rb') as f:
                return f.read().decode('utf-8', 'replace')
        except OSError:
            return ''

    def wait_exit(self, limit):
        end = time.monotonic() + min(limit, self.left())
        while time.monotonic() < end:
            if self.helper.poll() is not None:
                return True
            time.sleep(0.05)
        return self.helper.poll() is not None

    def stop(self):
        if self.conn is not None and not self.conn.closed.is_set():
            try:
                self.conn.send(ws_frame(struct.pack('>H', 1000), 0x8))
            except OSError:
                pass
        if self.helper is not None and not self.wait_exit(3):
            try:
                os.killpg(self.helper.pid, signal.SIGTERM)
            except OSError:
                pass
            if not self.wait_exit(2):
                try:
                    os.killpg(self.helper.pid, signal.SIGKILL)
                except OSError:
                    pass
                self.helper.wait()
        if self.conn is not None:
            try:
                self.conn.s.close()
            except OSError:
                pass

    def expect_pongs(self, seqs, limit=None):
        for want in seqs:
            ev = self.wait_event(('pong', 'eof'), limit)
            if ev is None:
                return 'no PONG for %d (pongs %s)' % (want, self.pongs)
            if ev[0] == 'eof':
                return 'connection closed waiting for PONG %d (pongs %s)' % (want, self.pongs)
            if ev[1] != want:
                return 'PONG %d, wanted %d (pongs %s)' % (ev[1], want, self.pongs)
        return None

    def expect_exit(self):
        """The helper ends the connection and exits on its own"""
        if not self.wait_exit(self.left()):
            return 'helper still running'
        return None

    # Modes; each returns None on success or a reason

    def m_small(self):
        self.conn.send(ws_frame(v3_ping(1, 64), 2))
        return self.expect_pongs([1])

    def m_big(self):
        self.conn.send(ws_frame(v3_ping(2, 12000), 2))
        return self.expect_pongs([2])

    def m_cont(self):
        for f in ws_split(v3_ping(3, 12000), 4096):
            self.conn.send(f)
        return self.expect_pongs([3])

    def m_tiny(self):
        msg = v3_ping(4, 300)
        frames = [ws_frame(msg[i:i + 1], 2 if i == 0 else 0, False) for i in range(len(msg))]
        frames.append(ws_frame(b'', 0, True))
        self.conn.send(b''.join(frames))
        return self.expect_pongs([4])

    def m_zerofinal(self):
        self.conn.send(ws_frame(v3_ping(5, 64), 2, False))
        ev = self.wait_event(('pong', 'eof'), 0.7)
        if ev is not None:
            return 'got %s before the final piece' % (ev[0],)
        self.conn.send(ws_frame(b'', 0, True))
        return self.expect_pongs([5])

    def segments(self, data, rng, lo, hi, delay):
        pos = 0
        while pos < len(data):
            n = rng.randint(lo, hi)
            self.conn.send(data[pos:pos + n])
            pos += n
            time.sleep(delay * rng.random())

    def m_tcpsplit(self):
        rng = random.Random(367)
        self.segments(ws_frame(v3_ping(6, 12000), 2), rng, 1, 1500, 0.02)
        return self.expect_pongs([6])

    def m_smallsplit(self):
        rng = random.Random(368)
        self.segments(ws_frame(v3_ping(7, 2000), 2), rng, 100, 700, 0.05)
        return self.expect_pongs([7])

    def m_v2ping(self):
        msg = v2_ping(8, 6000)
        cuts = [0, 20, 40, 4136, len(msg)]
        for i in range(len(cuts) - 1):
            self.conn.send(ws_frame(msg[cuts[i]:cuts[i + 1]], 2 if i == 0 else 0, i == len(cuts) - 2))
        return self.expect_pongs([8])

    def m_pingmid(self):
        frames = ws_split(v3_ping(9, 12000), 4096)
        self.conn.send(frames[0])
        self.conn.send(ws_frame(b'kis-ping', 0x9))
        ev = self.wait_event(('wspong',), 3)
        if ev is None or ev[1] != b'kis-ping':
            return 'no websocket pong to a ping between continuation frames'
        for f in frames[1:]:
            self.conn.send(f)
        return self.expect_pongs([9])

    def m_twomsgs(self):
        data = b''.join(ws_split(v3_ping(10, 9000), 4096))
        data += ws_frame(v3_ping(11, 64), 2)
        data += b''.join(ws_split(v3_ping(12, 5000), 1000))
        self.conn.send(data)
        return self.expect_pongs([10, 11, 12])

    def m_atcap(self):
        for f in ws_split(v3_ping(16, WS_RX_CAP), 4096):
            self.conn.send(f)
        return self.expect_pongs([16])

    def oversize(self, seq, total):
        for f in ws_split(v3_ping(seq, total), 4096):
            try:
                self.conn.send(f)
            except OSError:
                break
        r = self.expect_exit()
        if r:
            return r
        if 'FATAL: Capture source (pcapfile) refused a websocket message' not in self.helper_log():
            return 'no FATAL line for the refused message'
        if seq in self.pongs:
            return 'answered an oversized message'
        return None

    def m_oversize(self):
        return self.oversize(13, WS_RX_CAP + 1)

    def m_oversizetail(self):
        return self.oversize(17, WS_RX_CAP + 9000)

    def half_message(self, seq):
        frames = ws_split(v3_ping(seq, 12000), 4096)
        self.conn.send(frames[0])
        time.sleep(0.3)

    def m_closemid(self):
        self.half_message(14)
        self.conn.send(ws_frame(struct.pack('>H', 1000), 0x8))
        r = self.expect_exit()
        if r:
            return r
        if 'websocket closed' not in self.helper_log():
            return 'no websocket closed line'
        return None

    def m_closerst(self):
        self.half_message(15)
        # The reader thread's recv holds the socket open, so a close alone would send
        # nothing; SHUT_RD wakes it (and sends nothing), then the close with a zero
        # linger sends the reset
        self.conn.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        self.conn.s.shutdown(socket.SHUT_RD)
        if not self.conn.closed.wait(2):
            return 'reader did not stop'
        self.conn.s.close()
        r = self.expect_exit()
        if r:
            return r
        if 'FATAL' not in self.helper_log():
            return 'no FATAL line'
        return None

    def run(self):
        r = self.start()
        if r is None:
            r = getattr(self, 'm_' + self.args.mode)()
        self.stop()
        log = self.helper_log()
        for m in SANITIZER_MARKS:
            if m in log:
                r = (r + '; ' if r else '') + 'sanitizer report: ' + m
        if self.args.mode != 'oversize' or r is None:
            for m in BAD_TAIL_MARKS:
                if m in log:
                    r = (r + '; ' if r else '') + 'helper said "%s"' % m
                    break
        return r


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--helper', required=True)
    p.add_argument('--pcap', required=True)
    p.add_argument('--mode', required=True)
    p.add_argument('--log')
    p.add_argument('--timeout', type=float, default=20)
    args = p.parse_args()
    if not hasattr(Run, 'm_' + args.mode):
        print('unknown mode', args.mode)
        return 2
    run = Run(args)

    def hard_stop(signum, frame):
        if run.helper is not None:
            try:
                os.killpg(run.helper.pid, signal.SIGKILL)
            except OSError:
                pass
        print('RESULT %s FAIL hard timeout (%.0f s)' % (args.mode, args.timeout + 10), flush=True)
        os._exit(1)

    signal.signal(signal.SIGALRM, hard_stop)
    signal.alarm(int(args.timeout) + 10)
    r = run.run()
    print('RESULT %s %s %s' % (args.mode, 'FAIL' if r else 'PASS', r or 'pongs %s' % run.pongs), flush=True)
    return 1 if r else 0


if __name__ == '__main__':
    sys.exit(main())
