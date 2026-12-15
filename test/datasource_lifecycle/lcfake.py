#!/usr/bin/python3 -I
"""lcfake.py: a v3 remote capture tool for test/datasource_lifecycle, over TCP or a websocket,
that can put several frames in one write (one websocket message).  Standard library only.

Usage: lcfake.py --connect HOST:PORT [--ws USER:PASS] --source DEF --type TYPE --uuid U

From the environment:
  LC_CHANNELS=1,6,11   channels in OPENREPORT, and CONFIGREQ answered as asked
  LC_HOP_RATE=5        OPENREPORT says it hops at that rate
  LC_SEND=MODE         after the open, one write of:
                         multi:N   N packets
                         partial   2 packets and the first 30 bytes of a third
                         toomany   257 packets
                         badsig    16 bytes that aren't a frame
  LC_SEND_DELAY=0.5    seconds after the open before LC_SEND
  LC_SEND_WAIT=FILE    send only once FILE exists
  LC_FIRST_MSG=TEXT    the NEWSOURCE write also carries an info MESSAGE frame with TEXT
  LC_EXIT_AFTER=S      close the connection S seconds after the open
  LC_RETRY=N           connect again 1 s after the connection ends, up to N times
  LC_LOG=FILE          one line per event: "<time> <pid> <event>"
  LC_MAX_S=120         exit after this long whatever happens
"""

import base64
import os
import socket
import struct
import sys
import time

SIG = 0xDECAFBAD
V3 = 0xA9A9
V2 = 0xABCD
PING, PONG, MESSAGE = 2, 3, 5
OPENREQ, OPENREPORT, PACKET, CONFIGREQ, CONFIGREPORT, NEWSOURCE = 12, 13, 16, 17, 18, 19
MSG_INFO = 2

started = time.time()


def env(k, d=''):
    return os.environ.get('LC_' + k, d)


def log(s):
    p = env('LOG')
    if p:
        with open(p, 'a') as f:
            f.write('%.3f %d %s\n' % (time.time(), os.getpid(), s))


def mp(v):
    """msgpack for what is sent here"""
    if isinstance(v, bool):
        return b'\xc3' if v else b'\xc2'
    if isinstance(v, int):
        if 0 <= v < 128:
            return bytes([v])
        return b'\xce' + struct.pack('>I', v & 0xffffffff)
    if isinstance(v, float):
        return b'\xcb' + struct.pack('>d', v)
    if isinstance(v, str):
        v = v.encode()
    if isinstance(v, bytes):
        if len(v) < 32:
            return bytes([0xa0 | len(v)]) + v
        return b'\xda' + struct.pack('>H', len(v)) + v
    if isinstance(v, bytearray):
        return b'\xc5' + struct.pack('>H', len(v)) + bytes(v)
    if isinstance(v, list):
        return b'\xdd' + struct.pack('>I', len(v)) + b''.join(mp(x) for x in v)
    if isinstance(v, dict):
        return b'\xdf' + struct.pack('>I', len(v)) + b''.join(mp(k) + mp(x) for k, x in v.items())
    raise TypeError(type(v))


def unmp(b, i=0):
    """One msgpack value at b[i:] of the kinds the server sends; (value, next index)"""
    t = b[i]
    i += 1
    if t < 0x80:
        return t, i
    if t >= 0xe0:
        return t - 256, i
    if t <= 0x8f:
        return _map(b, i, t & 0x0f)
    if t <= 0x9f:
        return _arr(b, i, t & 0x0f)
    if t <= 0xbf:
        return b[i:i + (t & 0x1f)], i + (t & 0x1f)
    if t in (0xc0, 0xc2, 0xc3):
        return {0xc0: None, 0xc2: False, 0xc3: True}[t], i
    sizes = {0xcc: '>B', 0xcd: '>H', 0xce: '>I', 0xcf: '>Q', 0xd0: '>b', 0xd1: '>h', 0xd2: '>i',
             0xd3: '>q', 0xca: '>f', 0xcb: '>d'}
    if t in sizes:
        n = struct.calcsize(sizes[t])
        return struct.unpack(sizes[t], b[i:i + n])[0], i + n
    lens = {0xc4: 1, 0xc5: 2, 0xc6: 4, 0xd9: 1, 0xda: 2, 0xdb: 4}
    if t in lens:
        n = int.from_bytes(b[i:i + lens[t]], 'big')
        i += lens[t]
        return b[i:i + n], i + n
    if t in (0xdc, 0xdd):
        w = 2 if t == 0xdc else 4
        return _arr(b, i + w, int.from_bytes(b[i:i + w], 'big'))
    if t in (0xde, 0xdf):
        w = 2 if t == 0xde else 4
        return _map(b, i + w, int.from_bytes(b[i:i + w], 'big'))
    raise ValueError('msgpack type 0x%02x' % t)


def _arr(b, i, n):
    out = []
    for _ in range(n):
        v, i = unmp(b, i)
        out.append(v)
    return out, i


def _map(b, i, n):
    out = {}
    for _ in range(n):
        k, i = unmp(b, i)
        out[k], i = unmp(b, i)
    return out, i


def frame(ptype, code, seqno, payload):
    return struct.pack('>IHHIHHI', SIG, V3, 3, len(payload), ptype, code, seqno) + payload


def beacon(n):
    mac = bytes([0x02, 0, 0, 0, (n >> 8) & 0xff, n & 0xff])
    hdr = b'\x80\x00\x00\x00' + b'\xff' * 6 + mac + mac + b'\x00\x00'
    ssid = b'lcfake%d' % n
    return hdr + b'\x00' * 8 + b'\x64\x00\x01\x04' + bytes([0, len(ssid)]) + ssid + b'\x03\x01\x06'


class Peer:
    def __init__(self, write, uuid):
        self.write = write
        self.uuid = uuid
        self.buf = b''
        self.seq = 1000
        self.opened = None
        self.sent = False

    def next_seq(self):
        self.seq += 1
        return self.seq

    def packet(self, n):
        data = beacon(n)
        sig = {1: (-50) & 0xffffffff, 5: 2437000}
        return frame(PACKET, 0, self.next_seq(), mp({2: sig, 4: {1: 105, 2: int(time.time()), 3: 0,
                                                                   4: len(data), 6: bytearray(data)}}))

    def frames(self):
        while len(self.buf) >= 12:
            sig, sent, _ver, sz = struct.unpack('>IHHI', self.buf[:12])
            if sig != SIG:
                raise SystemExit('lcfake: bad signature from server')
            need = (48 if sent == V2 else 20) + sz
            if len(self.buf) < need:
                return
            if sent == V2:
                yield PING, struct.unpack('>I', self.buf[44:48])[0], {}
            else:
                ptype, _code, seqno = struct.unpack('>HHI', self.buf[12:20])
                try:
                    d = unmp(self.buf, 20)[0] if sz else {}
                except (ValueError, IndexError, struct.error):
                    d = {}
                yield ptype, seqno, d if isinstance(d, dict) else {}
            self.buf = self.buf[need:]

    def handle(self, ptype, seqno, d):
        if ptype == PING:
            self.write(frame(PONG, 0, seqno, b'\x80'))
            return
        if ptype == OPENREQ:
            rep = {1: seqno, 2: 105, 3: 'lcfake0', 7: 'lcfakehw', 9: 'lcfake opened', 10: 'lcfake-1'}
            if self.uuid:
                rep[8] = self.uuid
            chans = [c for c in env('CHANNELS').split(',') if c]
            if chans:
                rep[4] = chans
                rep[5] = chans[0]
                if env('HOP_RATE'):
                    rep[6] = {1: float(env('HOP_RATE')), 2: False, 5: chans}
            self.write(frame(OPENREPORT, 1, seqno, mp(rep)))
            self.opened = time.time()
            log('opened seq %d' % seqno)
            return
        if ptype == CONFIGREQ:
            rep = {1: seqno}
            if isinstance(d.get(1), bytes):
                rep[2] = d[1]
                log('config channel %s' % d[1].decode('utf-8', 'replace'))
            if isinstance(d.get(2), dict):
                h = d[2]
                rep[3] = {1: float(h.get(1, 5.0)), 2: bool(h.get(2, False)), 4: int(h.get(4, 0)),
                          5: [c for c in h.get(5, []) if isinstance(c, bytes)]}
                log('config hop rate %s shuffle %s' % (h.get(1), h.get(2)))
            self.write(frame(CONFIGREPORT, 1, seqno, mp(rep)))
            return
        log('request %d seq %d' % (ptype, seqno))

    def payload(self, mode):
        if mode.startswith('multi:'):
            return b''.join(self.packet(n) for n in range(int(mode[6:])))
        if mode == 'partial':
            return self.packet(0) + self.packet(1) + self.packet(2)[:30]
        if mode == 'toomany':
            return b''.join(self.packet(n) for n in range(257))
        if mode == 'badsig':
            return b'\x55' * 16
        raise SystemExit('lcfake: unknown LC_SEND %s' % mode)

    def tick(self):
        if time.time() - started > float(env('MAX_S', '120')):
            log('max time, exiting')
            raise SystemExit(0)
        if self.opened is None:
            return True
        since = time.time() - self.opened
        if env('SEND') and not self.sent and since >= float(env('SEND_DELAY', '0.5')) and \
                (not env('SEND_WAIT') or os.path.exists(env('SEND_WAIT'))):
            self.sent = True
            self.write(self.payload(env('SEND')))
            log('sent %s' % env('SEND'))
        if env('EXIT_AFTER') and since >= float(env('EXIT_AFTER')):
            log('closing after %s s' % env('EXIT_AFTER'))
            return False
        return True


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
            raise SystemExit('lcfake: websocket handshake closed')
        resp += c
    head, rest = resp.split(b'\r\n\r\n', 1)
    if b' 101 ' not in head.split(b'\r\n')[0]:
        raise SystemExit('lcfake: websocket handshake refused')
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
    if uuid:
        ns[3] = uuid
    first = frame(NEWSOURCE, 0, peer.next_seq(), mp(ns))
    if env('FIRST_MSG'):
        first += frame(MESSAGE, 0, peer.next_seq(), mp({1: MSG_INFO, 2: env('FIRST_MSG')}))
    write(first)
    try:
        while True:
            chunk = recv(0.1)
            if chunk == b'':
                log('server closed')
                break
            if chunk:
                peer.buf += chunk
                for f in list(peer.frames()):
                    peer.handle(*f)
            if not peer.tick():
                break
    except (ConnectionError, OSError) as e:
        log('connection error %s' % e)
    s.close()


def main():
    opts = {'--connect': None, '--ws': None, '--source': 'lcfake0', '--type': 'linuxwifi', '--uuid': None}
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] in opts and i + 1 < len(args):
            opts[args[i]] = args[i + 1]
            i += 2
        else:
            sys.exit('lcfake: unknown argument %s' % args[i])
    if not opts['--connect']:
        sys.exit(__doc__)
    for n in range(1 + int(env('RETRY', '0'))):
        if n:
            time.sleep(1)
        try:
            remote_once(opts['--connect'], opts['--ws'], opts['--source'], opts['--type'], opts['--uuid'])
        except (ConnectionError, OSError) as e:
            log('connect failed %s' % e)


if __name__ == '__main__':
    main()
