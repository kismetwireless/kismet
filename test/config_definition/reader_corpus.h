/* Source, GPS and alert definitions for the reader equivalence tests: every row of the
 * tokenizer table in the T-271 plan (1.1), the shapes each reader cares about (the ',' typo,
 * type and uuid, secrets, GPS options, alerts.startup text), and hostile lines.  Shared by
 * reader_test (out of body) and test/datasource_definition/readers_test (the real readers).
 */

#ifndef __TEST_CONFIG_DEFINITION_READER_CORPUS_H__
#define __TEST_CONFIG_DEFINITION_READER_CORPUS_H__

#include <string>
#include <vector>

inline std::vector<std::string> reader_corpus() {
    std::vector<std::string> c{
        // Tokenizer table
        "wlan0:a=1,b=2",
        "wlan0:a=1,a=2",
        "wlan0:f=\"x,y\"",
        "wlan0:f=a\"b\"c",
        "wlan0:a,b=1",
        "wlan0:a=,b=1",
        "wlan0:a=1,b=",
        "wlan0:a=1,b",
        "wlan0:Name=Mixed,NAME=Upper,name=lower",
        "wlan0: a = 1 , b=2 ",

        // Headers
        "wlan0",
        "wlan0:",
        "a:b:c=d:e",
        ":",
        "::",
        ":a=1",
        "",
        "=",
        "a=b",
        "eth0.100:type=wired",
        "1-1.2:type=usbwifi",
        "/var/tmp/x.pcap:realtime=true,name=replay",
        "WLAN0:name=Upper",

        // The ',' typo check
        ",",
        ",:",
        "wlan0,channel=6",
        "wlan0,a:b=1",
        "wlan0:a=1,b=2,c",
        "a:b,c",
        "a\",\":b=1",

        // type and uuid: the tracker reads the first, exact case; the datasource the last
        "wlan0:type=RDTEST",
        "wlan0:TYPE=nosuch,type=rdtest",
        "wlan0:type=,type=nosuch",
        "wlan0:type=nosuch,type=rdtest",
        "wlan0:type=\"rd\"test",
        "wlan0:uuid=AAAAAAAA-0000-0000-0000-00000000A001",
        "wlan0:uuid=AAAAAAAA-0000-0000-0000-00000000A001",
        "wlan0:uuid=AAAAAAAA-0000-0000-0000-00000000A002,uuid=AAAAAAAA-0000-0000-0000-00000000A003",
        "wlan0:uuid=AAAAAAAA-0000-0000-0000-00000000A003,uuid=AAAAAAAA-0000-0000-0000-00000000A004",
        "wlan0:uuid=not-a-uuid",
        "wlan0:UUID=AAAAAAAA-0000-0000-0000-00000000A005",

        // Secrets
        "wlan0:password=hunter2",
        "wlan0:key=\"a,b\",psk=x,api_key=y,apikey=z,token=t,passwd=p,secret=s,wpa_key=k",
        "wlan0:PassWord=\"q\"u\"o\"te,name=n",
        "wlan0:password=a,password=b",
        "wlan0:pass\"word=x,y\"=z",
        "wlan0:password",

        // Datasource options with meaning
        "wlan0:name=outside,channel_hop=false,channels=\"1,6,11\"",
        "wlan0:channel_hop=true,channel_hoprate=5/sec,ht_channels=false,vht_channels=false",
        "wlan0:hopgroup=g1,hopsync=false,retry=false,timestamp=false",
        "wlan0:info_antenna_type=omni,info_antenna_gain=5.5,info_amp_gain=x",

        // GPS options
        "virtual:lat=-40.0,lon=-140.0,alt=0",
        "virtual:NAME=a,name=b,Name=c",
        "virtual:priority=x",
        "virtual:priority=5,dataonly=true,reconnect=false",
        "virtual:uuid=bad",
        "gpsd:host=localhost,port=2947,reconnect=true",
        "web",
        "meta:name=meta0",

        // alerts.startup: HEADER:free text
        "STARTUP:This alert has, commas: and colons",
        "STARTUP:",
        "STARTUP",
        ":text only",
        "STARTUP:a=\"b,c\"",

        // Hostile
        "\"",
        "\"\"",
        "wlan0:\"",
        "wlan0:a=\"",
        "wlan0:a=\"\",b=\"\"",
        "wlan0:\"a\"=1",
        "wlan0:,,,",
        "wlan0:=,=,=",
        "wlan0:a=1,,b=2",
        "tab\there:a=1\tx",
        "cr\r:a=\r",
        "nl\n:a=\n",
        "utf8-\xc3\xa9:n=\xe2\x82\xac",
        "bad-\xc0\x80:n=\xff\xfe\xf5\x80",
        "fmt{}:a={},b={:x}",
        "pct%s:a=%n",
        std::string("nul\0in:a=\0b,c=d", 15),
        std::string("\0", 1),
    };

    // Long lines: a long header, a long value, and many options
    c.push_back(std::string(8190, 'h'));

    std::string longval{"wlan0:name="};
    longval.append(8000, 'v');
    c.push_back(longval);

    std::string many{"wlan0:"};
    for (unsigned i = 0; i < 500; i++)
        many.append("k").append(std::to_string(i % 50)).append("=").append(std::to_string(i)).append(",");
    c.push_back(many);

    return c;
}

#endif
