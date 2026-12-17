"""gracecap.py: fakecap (path in GC_FAKECAP) as a capture tool that closes gracefully, for
test/ipc_grace/run.sh.  Run with python3 -I and fakecap's own arguments.

Its OPENREPORT advertises a close grace of GC_GRACE_MS (default 8000), so the server stops it
with a CLOSEREQ; the CLOSEREQ is logged and ignored, so the server's graceful close stays
pending until its grace runs out.
"""

import os
import runpy
import sys

OPENREPORT = 13
CLOSEREQ = 20
FIELD_CLOSEGRACE = 11


def main():
    fakecap = os.environ.get('GC_FAKECAP', '')
    if not fakecap:
        sys.exit('gracecap: GC_FAKECAP is not set')
    grace = int(os.environ.get('GC_GRACE_MS', '8000'))

    g = runpy.run_path(fakecap, run_name='gracecap_fakecap')
    peer = g['Peer']
    send = peer.send
    handle = peer.handle

    def send_grace(self, ptype, code, seqno, d):
        if ptype == OPENREPORT and code and isinstance(d, dict):
            d[FIELD_CLOSEGRACE] = grace
        return send(self, ptype, code, seqno, d)

    def handle_keep(self, kind, ptype, code, seqno, d):
        if kind != 'v2' and ptype == CLOSEREQ:
            self.log('close request ignored')
            return True
        return handle(self, kind, ptype, code, seqno, d)

    peer.send = send_grace
    peer.handle = handle_keep

    sys.argv = [fakecap] + sys.argv[1:]
    g['main']()


if __name__ == '__main__':
    main()
