# Checks one replay of the shared sequence counter scenarios (run.sh): the DOT11KARMA alerts,
# the BSSIDs flagged for reason 4 and their counter ids, and the karma view filtered by each id
# as a UI asks for one pool.  Every reply is parsed as strict UTF-8 JSON.  A pool is the test
# BSSIDs sharing the first five octets (seqstream_pcaps.py).
#
# Usage: seqstream_check.py <work dir> <port> <user:password>
# Prints: shared-counter-alerts other-karma-alerts flagged in-view wifi-devices ids problems
import base64, json, sys, urllib.parse, urllib.request

ID = "dot11.karma.seq_stream_id"
ID_PATH = "dot11.device/dot11.device.karma/" + ID
MAC = "kismet.device.base.macaddr"

def strict(raw):
    def no_constant(c):
        raise ValueError("JSON constant " + c)
    return json.loads(raw.decode("utf-8", "strict"), parse_constant=no_constant)

def load(path):
    with open(path, "rb") as f:
        return strict(f.read())

def karma(dev):
    return dev.get("dot11.device", {}).get("dot11.device.karma", {})

def pool_of(mac):
    return mac[:14]

def by_id(port, auth, sid):
    body = urllib.parse.urlencode({"json": json.dumps({"fields": [MAC], "filter": "%s == %d" % (ID_PATH, sid)})})
    req = urllib.request.Request("http://127.0.0.1:%s/devices/views/phydot11_karma/devices.json" % port,
                                 data=body.encode())
    req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    with urllib.request.urlopen(req, timeout=20) as r:
        return {d[MAC] for d in strict(r.read())}

def main():
    work, port, auth = sys.argv[1:4]
    problems = []

    alerts = [a for a in load(work + "/alerts.json") if a["kismet.alert.header"] == "DOT11KARMA"]
    seq_alerts = [a for a in alerts if "shared sequence" in a["kismet.alert.text"]]
    devs = load(work + "/devices.json")
    view = load(work + "/view.json")

    flagged = [d for d in devs if karma(d).get("dot11.karma.reason", 0) & 4]
    inview = [d for d in view if karma(d).get("dot11.karma.reason", 0) & 4]
    wifi = [d for d in devs if "dot11.device" in d]

    ids = {}
    pools = {}
    for d in flagged:
        k = karma(d)
        mac = d[MAC]
        sid = k.get(ID)
        if k.get("dot11.karma.suspect") != 1 or k.get("dot11.karma.seq_stream_bssids", 0) < 10:
            problems.append("count:" + mac)
        if type(sid) is not int or not 1 <= sid < 2 ** 53:
            problems.append("id:" + mac)
            continue
        ids.setdefault(sid, set()).add(mac)
        pools.setdefault(pool_of(mac), set()).add(sid)

    # One id per pool, a different one for each pool
    for p, s in pools.items():
        if len(s) != 1:
            problems.append("ids-in-pool:" + p)
    if len(ids) != len(pools):
        problems.append("shared-id")

    # Unflagged devices carry no id
    for d in wifi:
        if not karma(d).get("dot11.karma.reason", 0) & 4 and karma(d).get(ID, 0) != 0:
            problems.append("unflagged-id:" + d[MAC])

    # The view filtered by id lists that pool's flagged BSSIDs and nothing else
    for sid, macs in ids.items():
        try:
            if by_id(port, auth, sid) != macs:
                problems.append("filter:%d" % sid)
        except Exception as e:
            problems.append("filter-error:%s" % type(e).__name__)

    print("%d %d %d %d %d %d %s" % (len(seq_alerts), len(alerts) - len(seq_alerts), len(flagged), len(inview),
                                    len(wifi), len(ids), ",".join(problems) or "-"))

main()
