"""termwrap.py: a local fake capture helper for the IPC close-grace scenarios (run.sh).

Runs fakecap (path in TW_FAKECAP) in-process with the server's arguments, and records what
happens to it in TW_MARK, one "PID event monotonic-time" line each:
  start, eof (fakecap saw the server close its pipes), sigterm, cleaned, stay, exit
TW_EOF=exit (default): after the pipes close, clean up for TW_DELAY_MS, then exit
TW_EOF=stay: keep running after the pipes close (a helper that ignores them)
TW_TERM=handle (default): on SIGTERM, clean up for TW_DELAY_MS, then exit
TW_TERM=ignore: ignore SIGTERM; TW_TERM=default: the default action (dies at once)
TW_SLEEPER=secs: fork a child that keeps the IPC pipes open for that long, so the server
  notices the helper's exit from its exit status, not from the pipes closing
TW_STATUS=n: exit status for TW_EOF=exit (default 0)
Run with python3 -I.
"""

import os
import runpy
import signal
import sys
import time

mark = os.environ.get('TW_MARK', '')
delay = float(os.environ.get('TW_DELAY_MS', '500')) / 1000.0


def note(what):
    if not mark:
        return
    with open(mark, 'a') as f:
        f.write('%d %s %.6f\n' % (os.getpid(), what, time.monotonic()))


def onterm(s, f):
    note('sigterm')
    time.sleep(delay)
    note('cleaned')
    os._exit(0)


def main():
    fakecap = os.environ.get('TW_FAKECAP', '')
    if not fakecap:
        sys.exit('termwrap: TW_FAKECAP is not set')

    term = os.environ.get('TW_TERM', 'handle')
    if term == 'handle':
        signal.signal(signal.SIGTERM, onterm)
    elif term == 'ignore':
        signal.signal(signal.SIGTERM, signal.SIG_IGN)

    note('start')

    sleeper = os.environ.get('TW_SLEEPER', '')
    if sleeper and os.fork() == 0:
        time.sleep(float(sleeper))
        os._exit(0)

    sys.argv = [fakecap] + sys.argv[1:]
    try:
        runpy.run_path(fakecap, run_name='__main__')
    except SystemExit:
        pass
    note('eof')

    if os.environ.get('TW_EOF', 'exit') == 'stay':
        note('stay')
        while True:
            time.sleep(60)

    time.sleep(delay)
    note('cleaned')
    note('exit')
    os._exit(int(os.environ.get('TW_STATUS', '0')))


if __name__ == '__main__':
    main()
