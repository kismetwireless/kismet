#!/usr/bin/python3 -I
"""openfake.py: a v3 capture tool that answers pings and decides how to answer an open, for
test/datasource_remote_open.  Standard library only; run with python3 -I.

Remote TCP:       openfake.py --connect HOST:PORT --source DEF --type TYPE [--uuid U]
Remote websocket: openfake.py --connect HOST:HTTPPORT --ws USER:PASS --source DEF ...
Local:            openfake.py --make-bin DIR NAME  writes DIR/NAME, which the server launches
                  with --in-fd/--out-fd; it reads OF_* from the server's environment.

Behaviour, from the environment:
  OF_OPEN=ok | fail | noreply | after:SECS | bad   answer to OPENREQ (default ok); after:
                       answers ok SECS after the request, answering pings meanwhile; bad answers
                       with a cut-off v3 report (the frame header still names the request)
  OF_HW=name           hardware in a successful OPENREPORT (default fakehw)
  OF_STALE_SEQ=N       on OPENREQ, first send a successful OPENREPORT for request N, with
                       hardware OF_STALE_HW (default stalehw): an answer to an open sent on an
                       earlier connection
  OF_STALE_BAD=how     make that stale report malformed, as in OF_IDLE_BAD
  OF_IDLE_BAD=how      2 s after its own open is answered, send a malformed open report for a
                       request that was never sent; how: v3trunc (cut-off msgpack), v3noseq (no
                       seqno field; the frame header names the request), v2chan (v2 report with
                       an unprintable capture interface), v2garbage (v2 report that isn't
                       protobuf); the v2 ones need a server built with protobuf
  OF_UUID_TEXT=text    without --uuid: the UUID sent in NEWSOURCE (remote) and OPENREPORT, as
                       sent, so it can be malformed or all zero
  OF_RETRY=N           remote: connect again 1 s after the connection ends, up to N times
  OF_LOG=file          one line per event: "<time> <pid> <event>"; "open seq N" for each OPENREQ
  OF_MAX_S=300         exit after this long whatever happens
It exits when the server closes the connection, so its exit time is when the server dropped it.
"""

import base64
import os
import select
import socket
import struct
import sys
import time

SIG = 0xDECAFBAD
V3 = 0xA9A9
V2 = 0xABCD
PING, PONG, OPENREQ, OPENREPORT, NEWSOURCE = 2, 3, 12, 13, 19
DLT_IEEE802_11 = 105

started = time.time()


def env(k, d=''):
    return os.environ.get('OF_' + k, d)


def log(s):
    p = env('LOG')
    if p:
        with open(p, 'a') as f:
            f.write('%.3f %d %s\n' % (time.time(), os.getpid(), s))


def mp(v):
    """msgpack for the values sent here: small unsigned ints, str/bytes, int-keyed maps"""
    if isinstance(v, int):
        if 0 <= v < 128:
            return bytes([v])
        return b'\xce' + struct.pack('>I', v)
    if isinstance(v, str):
        v = v.encode()
    if isinstance(v, bytes):
        if len(v) < 32:
            return bytes([0xa0 | len(v)]) + v
        return b'\xda' + struct.pack('>H', len(v)) + v
    if isinstance(v, dict):
        return b'\xdf' + struct.pack('>I', len(v)) + b''.join(mp(k) + mp(x) for k, x in v.items())
    raise TypeError(type(v))


def frame(ptype, code, seqno, payload):
    return struct.pack('>IHHIHHI', SIG, V3, 3, len(payload), ptype, code, seqno) + payload


def frame_v2(command, seqno, payload):
    return struct.pack('>IHHI32sI', SIG, V2, 2, len(payload), command.encode(), seqno) + payload


def pb_varint(n):
    out = b''
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def pb_field(num, v):
    """protobuf field: ints as varints, bytes length-delimited"""
    if isinstance(v, int):
        return pb_varint(num << 3) + pb_varint(v)
    return pb_varint((num << 3) | 2) + pb_varint(len(v)) + v


def bad_open_report(how, seqno, hw):
    """A malformed open report for request seqno, as a whole frame"""
    if how == 'v3trunc':
        body = mp({1: seqno, 2: DLT_IEEE802_11, 3: 'fake0', 7: hw, 9: 'cut off'})
        return frame(OPENREPORT, 1, seqno, body[:-4])
    if how == 'v3noseq':
        return frame(OPENREPORT, 1, seqno, mp({2: DLT_IEEE802_11, 3: 'fake0', 7: hw, 9: 'no seqno'}))
    if how == 'v2chan':
        # OpenSourceReport: success {success, seqno}, capture_interface, hardware
        body = pb_field(1, pb_field(1, 1) + pb_field(2, seqno)) + pb_field(3, b'\x01fake0') + pb_field(7, hw.encode())
        return frame_v2('KDSOPENSOURCEREPORT', seqno, body)
    if how == 'v2garbage':
        # Field 1 length-delimited, with a length running past the end
        return frame_v2('KDSOPENSOURCEREPORT', seqno, b'\x0a\x7f\x08')
    raise SystemExit('openfake: unknown malformed report %s' % how)


class Peer:
    def __init__(self, write, uuid):
        self.write = write
        self.uuid = uuid
        self.buf = b''
        self.seq = 1000
        self.pending = None
        self.idle_bad_at = None

    def send(self, ptype, code, seqno, d):
        if seqno is None:
            self.seq += 1
            seqno = self.seq
        self.write(frame(ptype, code, seqno, mp(d)))

    def open_report(self, seqno, hw):
        rep = {1: seqno, 2: DLT_IEEE802_11, 3: 'fake0', 7: hw, 9: 'openfake opened', 10: 'openfake-1'}
        u = self.uuid or env('UUID_TEXT')
        if u:
            rep[8] = u
        self.send(OPENREPORT, 1, seqno, rep)
        log('opened seq %d hw %s' % (seqno, hw))

    def frames(self):
        while len(self.buf) >= 12:
            sig, sent, _ver, sz = struct.unpack('>IHHI', self.buf[:12])
            if sig != SIG:
                raise SystemExit('openfake: bad signature from server')
            need = (48 if sent == V2 else 20) + sz
            if len(self.buf) < need:
                return
            if sent == V2:
                # the server's first ping is a v2 frame; only its sequence number matters
                yield PING, struct.unpack('>I', self.buf[44:48])[0]
            else:
                ptype, _code, seqno = struct.unpack('>HHI', self.buf[12:20])
                yield ptype, seqno
            self.buf = self.buf[need:]

    def handle(self, ptype, seqno):
        if ptype == PING:
            # v3 PONG with an empty map
            self.write(frame(PONG, 0, seqno, b'\x80'))
            return
        if ptype != OPENREQ:
            log('request %d seq %d ignored' % (ptype, seqno))
            return
        log('open seq %d' % seqno)
        if env('STALE_SEQ'):
            stale = int(env('STALE_SEQ'))
            if env('STALE_BAD'):
                self.write(bad_open_report(env('STALE_BAD'), stale, env('STALE_HW', 'stalehw')))
                log('opened seq %d bad %s' % (stale, env('STALE_BAD')))
            else:
                self.open_report(stale, env('STALE_HW', 'stalehw'))
        mode = env('OPEN', 'ok')
        if mode == 'noreply':
            return
        if mode == 'bad':
            self.write(bad_open_report('v3trunc', seqno, env('HW', 'fakehw')))
            log('bad answer seq %d' % seqno)
            return
        if mode == 'fail':
            self.send(OPENREPORT, 0, seqno, {1: seqno, 9: 'openfake open failed'})
            log('failed seq %d' % seqno)
            return
        if mode.startswith('after:'):
            self.pending = (time.time() + float(mode[6:]), seqno)
            return
        self.own_open_report(seqno)

    def own_open_report(self, seqno):
        self.open_report(seqno, env('HW', 'fakehw'))
        if env('IDLE_BAD') and self.idle_bad_at is None:
            self.idle_bad_at = time.time() + 2

    def tick(self):
        if time.time() - started > float(env('MAX_S', '300')):
            log('max time, exiting')
            raise SystemExit(0)
        if self.pending is not None and time.time() >= self.pending[0]:
            seqno = self.pending[1]
            self.pending = None
            self.own_open_report(seqno)
        if self.idle_bad_at and time.time() >= self.idle_bad_at:
            self.idle_bad_at = 0
            # A request number the server never sent
            self.write(bad_open_report(env('IDLE_BAD'), 0x7ffffff0, 'idlehw'))
            log('idle bad %s' % env('IDLE_BAD'))


def run(peer, recv):
    while True:
        chunk = recv(0.1)
        if chunk == b'':
            log('server closed')
            return
        if chunk:
            peer.buf += chunk
            for f in list(peer.frames()):
                peer.handle(*f)
        peer.tick()


def local(args):
    fin = fout = None
    for a in args:
        if a.startswith('--in-fd='):
            fin = int(a.split('=', 1)[1])
        elif a.startswith('--out-fd='):
            fout = int(a.split('=', 1)[1])
    if fin is None or fout is None:
        sys.exit('openfake: local mode needs --in-fd= and --out-fd=')

    def recv(t):
        r, _, _ = select.select([fin], [], [], t)
        return os.read(fin, 65536) if r else None

    log('local start')
    run(Peer(lambda b: os.write(fout, b), None), recv)


def ws_frame(payload, opcode=2):
    hdr = bytes([0x80 | opcode])
    n = len(payload)
    if n < 126:
        hdr += bytes([0x80 | n])
    elif n < 65536:
        hdr += bytes([0x80 | 126]) + struct.pack('>H', n)
    else:
        hdr += bytes([0x80 | 127]) + struct.pack('>Q', n)
    mask = os.urandom(4)
    return hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def ws_handshake(s, host, userpass):
    key = base64.b64encode(os.urandom(16)).decode()
    auth = base64.b64encode(userpass.encode()).decode()
    s.sendall((f'GET /datasource/remote/remotesource.ws HTTP/1.1\r\nHost: {host}\r\n'
               f'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n'
               f'Sec-WebSocket-Version: 13\r\nAuthorization: Basic {auth}\r\n\r\n').encode())
    resp = b''
    while b'\r\n\r\n' not in resp:
        c = s.recv(4096)
        if not c:
            raise SystemExit('openfake: websocket handshake closed')
        resp += c
    head, rest = resp.split(b'\r\n\r\n', 1)
    if b' 101 ' not in head.split(b'\r\n')[0]:
        raise SystemExit('openfake: websocket handshake refused')
    return rest


def remote_once(target, userpass, definition, stype, uuid):
    host, port = target.rsplit(':', 1)
    s = socket.create_connection((host, int(port)))
    state = {'raw': ws_handshake(s, target, userpass) if userpass else b''}

    def write(b):
        s.sendall(ws_frame(b) if userpass else b)

    def recv_raw(t):
        s.settimeout(t)
        try:
            return s.recv(65536)
        except socket.timeout:
            return None

    def recv(t):
        if not userpass:
            return recv_raw(t)
        out = b''
        while True:
            raw = state['raw']
            if len(raw) >= 2:
                n = raw[1] & 0x7f
                off = 2
                if n == 126:
                    n, off = (struct.unpack('>H', raw[2:4])[0], 4) if len(raw) >= 4 else (None, 0)
                elif n == 127:
                    n, off = (struct.unpack('>Q', raw[2:10])[0], 10) if len(raw) >= 10 else (None, 0)
                if n is not None and len(raw) >= off + n:
                    op = raw[0] & 0x0f
                    payload = raw[off:off + n]
                    state['raw'] = raw[off + n:]
                    if op == 8:
                        return b''
                    if op == 9:
                        s.sendall(ws_frame(payload, 10))
                    elif op in (0, 1, 2):
                        out += payload
                    continue
            if out:
                return out
            c = recv_raw(t)
            if not c:
                return c
            state['raw'] += c

    peer = Peer(write, uuid)
    log('remote start %s' % ('ws' if userpass else 'tcp'))
    ns = {1: definition, 2: stype}
    u = uuid or env('UUID_TEXT')
    if u:
        ns[3] = u
    peer.send(NEWSOURCE, 0, None, ns)
    try:
        run(peer, recv)
    except (ConnectionError, OSError) as e:
        log('connection error %s' % e)
    s.close()


def remote(args):
    opts = {'--connect': None, '--ws': None, '--source': 'fake0', '--type': 'rtl433', '--uuid': None}
    i = 0
    while i < len(args):
        if args[i] in opts and i + 1 < len(args):
            opts[args[i]] = args[i + 1]
            i += 2
        else:
            sys.exit('openfake: unknown argument %s' % args[i])
    for n in range(1 + int(env('RETRY', '0'))):
        if n:
            time.sleep(1)
        try:
            remote_once(opts['--connect'], opts['--ws'], opts['--source'], opts['--type'], opts['--uuid'])
        except (ConnectionError, OSError) as e:
            log('connect failed %s' % e)


def make_bin(d, name):
    p = os.path.join(d, name)
    with open(p, 'w') as f:
        f.write('#!/bin/sh\nexec /usr/bin/python3 -I %s "$@"\n' % os.path.abspath(__file__))
    os.chmod(p, 0o755)


def main():
    args = sys.argv[1:]
    if args and args[0] == '--make-bin' and len(args) == 3:
        make_bin(args[1], args[2])
    elif '--connect' in args:
        remote(args)
    else:
        local(args)


if __name__ == '__main__':
    main()
