"""ipcg.py: REST and process helpers for test/ipc_grace/run.sh.  Run with python3 -I.

  ipcg.py up URL CREDS PID SECS                wait for the API (PID must stay alive)
  ipcg.py running URL CREDS N SECS             wait for N running sources; prints "uuid pid" lines
  ipcg.py close URL CREDS UUID...              close the sources; prints the monotonic time
  ipcg.py open URL CREDS UUID SECS             open the source; prints "http-code monotonic-time"
                                               when the answer came (code 0: no answer)
  ipcg.py update URL CREDS UUID JSON           update_definition with JSON; prints the http code
  ipcg.py def URL CREDS UUID                   prints the source's definition
  ipcg.py closed URL CREDS UUID SECS          poll every 20 ms until the source stops; prints
                                               "monotonic-time error_reason"
  ipcg.py error URL CREDS UUID SECS            wait for an error reason; prints it
  ipcg.py gone PID SECS                        poll every 20 ms until PID is reaped (no /proc
                                               entry); prints the monotonic time, or "alive"
  ipcg.py zombies PPID                         prints the zombie children of PPID
  ipcg.py marks FILE                           prints "pid event time" lines, checked
  ipcg.py pcap FILE N                          writes N synthetic beacons (02:00:00:00:00:01)
"""

import base64
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def req(url, creds, path, data=None, timeout=5):
    r = urllib.request.Request(url + path, data=data)
    r.add_header('Authorization', 'Basic ' + base64.b64encode(creds.encode()).decode())
    with urllib.request.urlopen(r, timeout=timeout) as f:
        return f.read()


# The http code of a POST, 0 if there was no answer
def post_code(url, creds, path, data, timeout):
    try:
        req(url, creds, path, data=data, timeout=timeout)
        return 200
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0


def sources(url, creds):
    raw = req(url, creds, '/datasource/all_sources.json')
    return json.loads(raw.decode('utf-8', 'strict'))


def alive(pid):
    return os.path.exists('/proc/%d' % pid)


def state(pid):
    try:
        with open('/proc/%d/stat' % pid) as f:
            return f.read().rsplit(')', 1)[1].split()[0]
    except OSError:
        return None


def cmd_up(url, creds, pid, secs):
    end = time.monotonic() + float(secs)
    while time.monotonic() < end:
        if not alive(int(pid)) or state(int(pid)) == 'Z':
            print('server exited')
            return 1
        try:
            req(url, creds, '/system/status.json')
            return 0
        except Exception:
            time.sleep(0.25)
    print('api not up')
    return 1


def cmd_running(url, creds, n, secs):
    end = time.monotonic() + float(secs)
    while True:
        try:
            run = [s for s in sources(url, creds) if s.get('kismet.datasource.running')]
        except Exception:
            run = []
        if len(run) >= int(n):
            for s in run:
                print(s['kismet.datasource.uuid'].lower(), s.get('kismet.datasource.ipc_pid', 0))
            return 0
        if time.monotonic() > end:
            print('only %d running' % len(run))
            return 1
        time.sleep(0.1)


def cmd_close(url, creds, *uuids):
    t = time.monotonic()
    for u in uuids:
        req(url, creds, '/datasource/by-uuid/%s/close_source.cmd' % u, data=b'')
    print('%.6f' % t)
    return 0


def cmd_open(url, creds, uuid, secs):
    code = post_code(url, creds, '/datasource/by-uuid/%s/open_source.cmd' % uuid, b'', float(secs))
    print('%d %.6f' % (code, time.monotonic()))
    return 0


def cmd_update(url, creds, uuid, change):
    body = urllib.parse.urlencode({'json': change}).encode()
    print(post_code(url, creds, '/datasource/by-uuid/%s/update_definition.cmd' % uuid, body, 5))
    return 0


def cmd_def(url, creds, uuid):
    s = find(url, creds, uuid)
    print(s.get('kismet.datasource.definition', '') if s is not None else 'no source')
    return 0


def find(url, creds, uuid):
    for s in sources(url, creds):
        if s['kismet.datasource.uuid'].lower() == uuid.lower():
            return s
    return None


def cmd_closed(url, creds, uuid, secs):
    end = time.monotonic() + float(secs)
    while time.monotonic() < end:
        s = find(url, creds, uuid)
        if s is not None and not s.get('kismet.datasource.running'):
            print('%.6f %s' % (time.monotonic(), s.get('kismet.datasource.error_reason', '')))
            return 0
        time.sleep(0.02)
    print('still running')
    return 1


def cmd_error(url, creds, uuid, secs):
    end = time.monotonic() + float(secs)
    while time.monotonic() < end:
        try:
            s = find(url, creds, uuid)
        except Exception:
            s = None
        if s is not None and s.get('kismet.datasource.error_reason'):
            print(s['kismet.datasource.error_reason'])
            return 0
        time.sleep(0.1)
    print('no error')
    return 1


def cmd_gone(pid, secs):
    pid = int(pid)
    end = time.monotonic() + float(secs)
    while time.monotonic() < end:
        if not alive(pid):
            print('%.6f' % time.monotonic())
            return 0
        time.sleep(0.02)
    print('alive')
    return 1


def cmd_zombies(ppid):
    for d in os.listdir('/proc'):
        if not d.isdigit():
            continue
        try:
            with open('/proc/%s/stat' % d) as f:
                rest = f.read().rsplit(')', 1)[1].split()
        except OSError:
            continue
        if rest[1] == ppid and rest[0] == 'Z':
            print(d)
    return 0


def cmd_marks(path):
    with open(path) as f:
        for line in f:
            pid, ev, t = line.split()
            print(int(pid), ev, '%.6f' % float(t))
    return 0


def cmd_pcap(path, n):
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
        for i in range(int(n)):
            ssid = b'ipcgrace'
            body = struct.pack('<QHH', 0, 100, 0x0401) + bytes([0, len(ssid)]) + ssid + bytes([1, 1, 0x82])
            hdr = struct.pack('<HH6s6s6sH', 0x0080, 0, b'\xff' * 6, b'\x02\x00\x00\x00\x00\x01',
                              b'\x02\x00\x00\x00\x00\x01', i << 4)
            pkt = hdr + body
            f.write(struct.pack('<IIII', 1700000000 + i, 0, len(pkt), len(pkt)) + pkt)
    return 0


def main():
    cmds = {'up': cmd_up, 'running': cmd_running, 'close': cmd_close, 'open': cmd_open,
            'update': cmd_update, 'def': cmd_def, 'closed': cmd_closed,
            'error': cmd_error, 'gone': cmd_gone, 'zombies': cmd_zombies, 'marks': cmd_marks,
            'pcap': cmd_pcap}
    if len(sys.argv) < 2 or sys.argv[1] not in cmds:
        print(__doc__)
        return 2
    return cmds[sys.argv[1]](*sys.argv[2:])


if __name__ == '__main__':
    sys.exit(main())
