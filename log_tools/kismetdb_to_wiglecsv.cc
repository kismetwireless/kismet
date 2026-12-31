/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

/*
 * Simple tool to clean up a kismetdb log file, duplicate it, and strip the packet
 * content, in preparation to uploading to a site like wigle.
 */

#include "config.h"

#include <map>
#include <optional>
#include <iomanip>
#include <ctime>
#include <iostream>
#include <tuple>

#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>

#include <sqlite3.h>

#include "getopt.h"
#include "nlohmann/json.hpp"
#include "sqlite3_cpp11.h"
#include "kis_database_journal.h"
#include "fmt.h"
#include "freq_bounds.h"
#include "packet_ieee80211.h"
#include "phy_80211_its.h"
#include "phy_cell_decisions.h"
#include "version.h"
#include "wiglecsv_crypt.h"
#include "wiglecsv_field.h"

#ifdef HAVE_LIBPCRE1
#include <pcre.h>
#endif

#ifdef HAVE_LIBPCRE2
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#endif

// Some conversion functions from Kismet for Wi-Fi channels
int FrequencyToWifiChannel(double in_freq) {
    if (!freq_bounds::khz_valid(in_freq))
        return 0;

    in_freq = in_freq / 1000;

    if (in_freq == 2484)
        return 14;
    else if (in_freq < 2484)
        return (in_freq - 2407) / 5;
    else if (in_freq >= 4910 && in_freq <= 4980)
        return (in_freq - 4000) / 5;
    else if (in_freq <= 45000)
        return (in_freq - 5000) / 5;
    else if (in_freq >= 58320 && in_freq <= 64800)
        return (in_freq - 56160) / 2160;
    else
        return in_freq;
}

// we can't do this is as a sqlite function, as cool as that would be, because sqlite functions
// can't be part of a `where`, only a `having`, which introduces tons of problems.
double distance_meters(double lat0, double lon0, double lat1, double lon1) {
    lat0 = (M_PI / 180) * lat0;
    lon0 = (M_PI / 180) * lon0;
    lat1 = (M_PI / 180) * lat1;
    lon1 = (M_PI / 180) * lon1;

    double diff_lon = lon1 - lon0;
    double diff_lat = lat1 - lat0;

    double ret =
        (2 * asin(sqrt(pow(sin(diff_lat / 2), 2) +
                       cos(lat0) * cos(lat1) * pow(sin(diff_lon / 2), 2)))) * 6371000.0;

    return ret;
}

bool in_exclusion_zone(const std::vector<std::tuple<double, double, double>>& zones,
        double lat, double lon) {
    for (const auto& ez : zones) {
        if (distance_meters(lat, lon, std::get<0>(ez), std::get<1>(ez)) <= std::get<2>(ez))
            return true;
    }

    return false;
}

// A string field of a device record, or "" when it's missing
std::string device_string(const nlohmann::json& dev, const char *field) {
    const auto t = dev.find(field);
    if (t != dev.end() && t->is_string())
        return t->get<std::string>();

    return "";
}

// The dlt and packet columns of a packets row hold an OCB (802.11p) frame; a row with its
// packet stripped or of another link type counts as not OCB
static bool stored_frame_is_ocb(const std::shared_ptr<sqlite3_stmt>& row, unsigned int dlt_column) {
    const auto dlt = kissqlite3::sqlite3_column_as<unsigned int>(row, dlt_column);
    const auto blob = static_cast<const uint8_t *>(sqlite3_column_blob(row.get(), dlt_column + 1));
    const int len = sqlite3_column_bytes(row.get(), dlt_column + 1);

    if (blob == nullptr || len <= 0)
        return false;

    const auto frame = dot11_its::dot11_in_link(dlt,
            std::span<const uint8_t>(blob, static_cast<size_t>(len)));

    return dot11_its::frame_is_ocb(frame);
}

// A Bluetooth phy device record which holds an LE location tracker or Apple Continuity
// messages, both only sent in LE advertisements
bool bt_le_record(const nlohmann::json& dev) {
    const auto bt = dev.find("bluetooth.device");
    if (bt == dev.end() || !bt->is_object())
        return false;

    const auto tr = bt->find("bluetooth.device.tracker");
    if (tr != bt->end() && tr->is_object())
        return true;

    const auto adv = bt->find("bluetooth.device.adv");
    if (adv == bt->end() || !adv->is_object())
        return false;

    const auto c = adv->find("bluetooth.adv.continuity");
    return c != adv->end() && c->is_object();
}

void print_help(char *argv) {
    printf("Kismetdb to WigleCSV\n");
    printf("A simple tool for converting the packet data from a KismetDB log file to\n"
           "the CSV format used by Wigle\n");
    printf("usage: %s [OPTION]\n", argv);
    printf(" -i, --in [filename]          Input kismetdb file\n"
           " -o, --out [filename]         Output Wigle CSV file\n"
           " -f, --force                  Force writing to the target file, even if it exists.\n"
           " -r, --rate-limit [rate]      Limit updated records to one update per [rate] seconds\n"
           "                              per device\n"
           " -c, --cache-limit [limit]    Maximum number of device to cache, defaults to 1000.\n"
           " -v, --verbose                Verbose output\n"
           " -s, --skip-clean             Don't clean (sql vacuum) input database\n"
           " -e, --exclude lat,lon,dist   Exclude records within 'dist' *meters* of the lat,lon\n"
           "                              provided.  This can be used to exclude packets close to\n"
           "                              your home, or other sensitive locations.\n");
}

int main(int argc, char *argv[]) {
    static struct option longopt[] = {
        { "in", required_argument, 0, 'i' },
        { "out", required_argument, 0, 'o' },
        { "verbose", no_argument, 0, 'v' },
        { "force", no_argument, 0, 'f' },
        { "help", no_argument, 0, 'h' },
        { "skip-clean", no_argument, 0, 's' },
        { "rate-limit", required_argument, 0, 'r'},
        { "cache-limit", required_argument, 0, 'c'},
        { "exclude", required_argument, 0, 'e'},
        { "filter", required_argument, 0, 'F' },
        { 0, 0, 0, 0 }
    };

    struct pcre_filter {
#if defined HAVE_LIBPCRE1
        pcre_filter(const std::string& in_regex) {
            const char *compile_error, *study_error;
            int err_offt;

            re = pcre_compile(in_regex.c_str(), 0, &compile_error, &err_offt, NULL);

            if (re == nullptr)
                throw std::runtime_error(fmt::format("Could not parse PCRE Regex: {} at {}",
                            compile_error, err_offt));

            study = pcre_study(re, 0, &study_error);
            if (study_error != nullptr) {
                pcre_free(re);
                throw std::runtime_error(fmt::format("Could not parse PCRE Regex, optimization "
                            "failed: {}", study_error));
            }
        }

        ~pcre_filter() {
            if (re != NULL)
                pcre_free(re);
            if (study != NULL)
                pcre_free_study(study);
        }

        bool match(const std::string& target) {
            int rc;
            int ovector[128];

            rc = pcre_exec(re, study, target.c_str(), target.length(), 0, 0, ovector, 128);

            if (rc >= 0)
                return true;

            return false;
        }

        pcre *re;
        pcre_extra *study;
#elif defined HAVE_LIBPCRE2
        pcre_filter(const std::string& in_regex) {
            PCRE2_SIZE erroroffset;
            int errornumber;

            re = NULL;
            match_data = NULL;

            re = pcre2_compile((PCRE2_SPTR8) in_regex.c_str(),
                    PCRE2_ZERO_TERMINATED, 0, &errornumber, &erroroffset, NULL);

            if (re == nullptr) {
                PCRE2_UCHAR buffer[256];
                pcre2_get_error_message(errornumber, buffer, sizeof(buffer));
                throw std::runtime_error(fmt::format("Could not parse PCRE regex: {} at {}",
                            (int) erroroffset, (char *) buffer));
            }

			match_data = pcre2_match_data_create_from_pattern(re, NULL);
        }

        ~pcre_filter() {
            if (match_data != nullptr)
                pcre2_match_data_free(match_data);
            if (re != nullptr)
                pcre2_code_free(re);
        }

        bool match(const std::string& target) {
            int rc;

            rc = pcre2_match(re, (PCRE2_SPTR8) target.c_str(), target.length(),
                    0, 0, match_data, NULL);

            if (rc >= 0)
                return true;

            return false;
        }

        pcre2_code *re;
        pcre2_match_data *match_data;

#else
        pcre_filter(const std::string& in_regex) {}
        bool match(const std::string& target) {return false;}
#endif
    };

    std::list<std::shared_ptr<pcre_filter>> pcre_list;

    int option_idx = 0;
    optind = 0;
    opterr = 0;

    std::string in_fname, out_fname;
    bool verbose = false;
    bool force = false;
    bool skipclean = false;

    std::vector<std::tuple<double, double, double>> exclusion_zones;

    int sql_r = 0;
    sqlite3 *db = NULL;

    FILE *ofile = NULL;

    struct stat statbuf;

    unsigned int rate_limit = 1;
    unsigned int cache_limit = 1000;

    while (1) {
        int r = getopt_long(argc, argv,
                            "-hi:o:r:c:e:vfsF:",
                            longopt, &option_idx);
        if (r < 0) break;

        if (r == 'h') {
            print_help(argv[0]);
            exit(1);
        } else if (r == 'i') {
            in_fname = std::string(optarg);
        } else if (r == 'o') {
            out_fname = std::string(optarg);
        } else if (r == 'v') {
            verbose = true;
        } else if (r == 'f') {
            force = true;
        } else if (r == 's') {
            skipclean = true;
        } else if (r == 'r') {
            if (sscanf(optarg, "%u", &rate_limit) != 1) {
                fmt::print(stderr, "ERROR:  Expected a rate limit of # seconds between packets of the same device.\n");
                exit(1);
            }
        } else if (r == 'c') {
            if (sscanf(optarg, "%u", &cache_limit) != 1) {
                fmt::print(stderr, "ERROR:  Expected a cache limit number.\n");
                exit(1);
            }
        } else if (r == 'e') {
            double lat, lon, distance;

            if (sscanf(optarg, "%lf,%lf,%lf", &lat, &lon, &distance) != 3) {
                fmt::print(stderr, "ERROR:  Expected an exclusion zone of lat,lon,distance_in_meters.\n");
                exit(1);
            }

            exclusion_zones.push_back(std::make_tuple(lat, lon, distance));
        } else if (r == 'F') {
#if defined(HAVE_LIBPCRE1) == 0 && defined(HAVE_LIBPCRE2) == 0
            fmt::print(stderr, "ERROR:  We were not compiled with libpcre support, so we "
                    "can't use regex filters.");
            exit(1);
#endif

            try {
                auto regex = std::make_shared<pcre_filter>(std::string(optarg));
                pcre_list.push_back(regex);
            } catch (const std::runtime_error& e) {
                fmt::print(stderr, "ERROR:  Could not process regex: {}", e.what());
                exit(1);
            }
        }
    }

    if (out_fname == "" || in_fname == "") {
        fmt::print(stderr, "ERROR: Expected --in [kismetdb file] and --out [wigle CSV file]\n");
        exit(1);
    }

    if (stat(in_fname.c_str(), &statbuf) < 0) {
        if (errno == ENOENT)
            fmt::print(stderr, "ERROR:  Input file '{}' does not exist.\n", in_fname);
        else
            fmt::print(stderr, "ERROR:  Unexpected problem checking input "
                    "file '{}': {}\n", in_fname, strerror(errno));

        exit(1);
    }

    if (out_fname != "-") {
        if (stat(out_fname.c_str(), &statbuf) < 0) {
            if (errno != ENOENT) {
                fmt::print(stderr, "ERROR:  Unexpected problem checking output "
                        "file '{}': {}\n", out_fname, strerror(errno));
                exit(1);
            }
        } else if (force == false) {
            fmt::print(stderr, "ERROR:  Output file '{}' exists already; use --force to "
                    "clobber the file.\n", out_fname);
            exit(1);
        }
    }

    /* Open the database and run the vacuum command to clean up any stray journals */
    if (!skipclean)
        sql_r = sqlite3_open(in_fname.c_str(), &db);
    else
        sql_r = sqlite3_open_v2(in_fname.c_str(), &db, SQLITE_OPEN_READONLY, nullptr);

    if (sql_r) {
        fmt::print(stderr, "ERROR:  Unable to open '{}': {}\n", in_fname, sqlite3_errmsg(db));
        exit(1);
    }

    if (!skipclean) {
        if (verbose)
            fmt::print(stderr, "* Preparing input database '{}'...\n", in_fname);

        std::string skipped, vacuum_err;
        sql_r = kismetdb_journal::vacuum_if_finished(db, skipped, vacuum_err);

        if (!skipped.empty())
            fmt::print(stderr, "* Not cleaning '{}': {}\n", in_fname, skipped);

        if (sql_r != SQLITE_OK) {
            fmt::print(stderr, "ERROR:  Unable to clean up (vacuum) database before copying: {}\n", vacuum_err);
            sqlite3_close(db);
            exit(1);
        }
    }

    // Use our sql adapters

    using namespace kissqlite3;

    int db_version = 0;
    long int n_total_packets_db = 0L;
    long int n_packets_db = 0L;
    long int n_devices_db = 0L;
    long int n_total_data_db = 0L;
    long int n_data_db = 0L;
    long int n_cell_devices_db = 0L;

    try {
        // Get the version
        auto version_query = _SELECT(db, "KISMET", {"db_version"});
        auto version_ret = version_query.begin();
        if (version_ret == version_query.end()) {
            fmt::print(stderr, "ERROR:  Unable to fetch database version.\n");
            sqlite3_close(db);
            exit(1);
        }
        db_version = sqlite3_column_as<int>(*version_ret, 0);

        if (verbose)
            fmt::print(stderr, "* Found KismetDB version {}\n", db_version);

        // Get the total counts
        auto npackets_q = _SELECT(db, "packets",
                {"count(*), sum(case when (sourcemac != '00:00:00:00:00:00' "
                "and lat != 0 and lon != 0) then 1 else 0 end)"});
        auto npackets_ret = npackets_q.begin();
        if (npackets_ret == npackets_q.end()) {
            fmt::print(stderr, "ERROR:  Unable to fetch packet count.\n");
            sqlite3_close(db);
            exit(1);
        }

        auto ndata_q = _SELECT(db, "data",
                {
                "count(*), sum(case when (devmac != '00:00:00:00:00:00' "
                "and lat != 0 and lon != 0 and (phyname = 'Bluetooth' or phyname = 'BTLE')) then 1 else 0 end)"});
        auto ndata_ret = ndata_q.begin();
        if (ndata_ret == ndata_q.end()) {
            fmt::print(stderr, "ERROR:  Unable to fetch packet count.\n");
            sqlite3_close(db);
            exit(1);
        }

        n_total_packets_db = sqlite3_column_as<unsigned long>(*npackets_ret, 0);
        n_packets_db = sqlite3_column_as<unsigned long>(*npackets_ret, 1);
        n_total_data_db = sqlite3_column_as<unsigned long>(*ndata_ret, 0);
        n_data_db = sqlite3_column_as<unsigned long>(*ndata_ret, 1);

        auto ndevices_q = _SELECT(db, "devices", {"count(*)"});
        auto ndevices_ret = ndevices_q.begin();
        if (ndevices_ret == ndevices_q.end()) {
            fmt::print(stderr, "ERROR:  Unable to fetch device count.\n");
            sqlite3_close(db);
            exit(1);
        }
        n_devices_db = sqlite3_column_as<unsigned long>(*ndevices_ret, 0);

        if (verbose)
            fmt::print(stderr, "* Found {} devices, {} packets with GPS, {} total packets\n",
                    n_devices_db, n_packets_db + n_total_data_db, n_total_packets_db + n_total_data_db);

        // Count cell devices
        try {
            auto ncell_q = _SELECT(db, "devices", {"count(*)"},
                    _WHERE("phyname", EQ, "Cellular"));
            auto ncell_ret = ncell_q.begin();
            if (ncell_ret != ncell_q.end())
                n_cell_devices_db = sqlite3_column_as<unsigned long>(*ncell_ret, 0);
        } catch (const std::exception& e) {
            // Cell table may not exist in older databases — ignore
        }

        if (verbose && n_cell_devices_db > 0)
            fmt::print(stderr, "* Found {} cell devices\n", n_cell_devices_db);

        if (n_packets_db == 0 && n_devices_db == 0 && n_data_db == 0 && n_cell_devices_db == 0) {
            fmt::print(stderr, "ERROR:  No usable data in the provided log; Wigle export currently works\n"
                            "        with WiFi, Bluetooth, and Cell devices which were captured with GPS data.\n"
                            "        Make sure you have a GPS connected with a signal lock.\n");
            sqlite3_close(db);
            exit(1);
        }
    } catch (const std::exception& e) {
        fmt::print(stderr, "ERROR:  Could not get database information from '{}': {}\n", in_fname, e.what());
        exit(0);
    }

    if (out_fname == "-") {
        ofile = stdout;
    } else {
        ofile = fopen(out_fname.c_str(), "w");
        if (ofile == NULL) {
            fmt::print(stderr, "ERROR:  Unable to open output file {}: {}\n", out_fname, strerror(errno));
            exit(1);
        }
    }

    // Define a simple cache; we don't need to use a proper kismet macaddr here, just operate
    // on it as a string
    class cache_obj {
    public:
        cache_obj(std::string t, std::string s, std::string c) :
            first_time{t},
            name{s},
            crypto{c},
            last_time_sec{0},
            type{""},
            filtered{false} { }

        cache_obj(std::string t, std::string s, std::string c, std::string type) :
            first_time{t},
            name{s},
            crypto{c},
            last_time_sec{0},
            type{type},
            filtered{false} { }

        void filter(bool f) {
            filtered = f;
        }

        std::string first_time;
        std::string name;
        std::string crypto;
        uint64_t last_time_sec;
        std::string type;
        bool filtered;
    };

    std::map<std::string, std::shared_ptr<cache_obj>> device_cache_map;

    // Name, encryption and first time of a Wi-Fi AP device record; nullptr for other devices
    auto wifi_ap_entry = [](nlohmann::json& json) -> std::shared_ptr<cache_obj> {
        if (json["kismet.device.base.first_time"].is_null())
            throw std::runtime_error("No first_time in record");

        auto timestamp = json["kismet.device.base.first_time"].get<uint64_t>();
        auto name = std::string{""};
        auto crypt = std::string{""};
        if (device_string(json, "kismet.device.base.simple_type") != "Wi-Fi" ||
                device_string(json, "kismet.device.base.type") != "Wi-Fi AP")
            return nullptr;

        if (json["dot11.device"]["dot11.device.last_beaconed_ssid"].is_string()) {
            name = wiglecsv_munge(json["dot11.device"]["dot11.device.last_beaconed_ssid"]);
        } else if (!json["dot11.device"]["dot11.device.last_beaconed_ssid_record"].is_null()) {
            name = wiglecsv_munge(json["dot11.device"]["dot11.device.last_beaconed_ssid_record"]["dot11.advertisedssid.ssid"]);
        } else {
            name = "";
        }

        if (json["dot11.device"]["dot11.device.last_beaconed_ssid"].is_string()) {
            name = wiglecsv_munge(json["dot11.device"]["dot11.device.last_beaconed_ssid"]);
        } else if (json["dot11.device"]["dot11.device.last_beaconed_ssid_record"]["dot11.advertisedssid.ssid"].is_string()) {
            name = wiglecsv_munge(json["dot11.device"]["dot11.device.last_beaconed_ssid_record"]["dot11.advertisedssid.ssid"]);
        } else {
            name = "";
        }

        // Handle the aliased ssid_record for modern info
        if (!json["dot11.device"]["dot11.device.last_beaconed_ssid_record"].is_null()) {
            crypt = wiglecsv_crypt_string(json["dot11.device"]["dot11.device.last_beaconed_ssid_record"].value("dot11.advertisedssid.crypt_bitfield", uint64_t{0}));
        } else {
            if (json["dot11.device"]["dot11.device.last_beaconed_ssid_checksum"].is_null())
                throw std::runtime_error("No last beaconed checksum");

            auto last_ssid_key =
                json["dot11.device"]["dot11.device.last_beaconed_ssid_checksum"].get<uint64_t>();
            std::stringstream ss;

            ss << last_ssid_key;

            crypt = wiglecsv_crypt_string(json["dot11.device"]["dot11.device.advertised_ssid_map"][ss.str()].value("dot11.advertisedssid.crypt_bitfield", uint64_t{0}));
        }

        crypt += "[ESS]";


        std::time_t timet(timestamp);
        std::tm tm;
        std::stringstream ts;

        gmtime_r(&timet, &tm);

        char tmstr[256];
        strftime(tmstr, 255, "%Y-%m-%d %H:%M:%S", &tm);
        ts << tmstr;

        // because apparently gcc4 is still a thing?
        // ts << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");

        return std::make_shared<cache_obj>(ts.str(), name, crypt);
    };

    if (verbose)
        fmt::print(stderr, "* Starting to process file, max device cache {}\n", cache_limit);

    fmt::print(ofile, "WigleWifi-1.6,appRelease=Kismet{0}{1}{2}-{3},model=Kismet,"
            "release={0}.{1}.{2}-{3},device=kismet,display=kismet,board=kismet,brand=Kismet,"
            "star=Sol,body=3,subBody=0\n",
            VERSION_MAJOR, VERSION_MINOR, VERSION_TINY, VERSION_GIT_COMMIT);
    fmt::print(ofile, "MAC,SSID,AuthMode,FirstSeen,Channel,Frequency,RSSI,CurrentLatitude,CurrentLongitude,"
            "AltitudeMeters,AccuracyMeters,RCOIs,MfgrId,Type\n");

    // Prep the packet list for different kismetdb versions
    std::list<std::string> packet_fields;

    if (db_version < 5) {
        packet_fields = std::list<std::string>{"ts_sec", "sourcemac", "phyname", "lat", "lon",
            "signal", "frequency", "dlt", "packet"};
    } else {
        packet_fields = std::list<std::string>{"ts_sec", "sourcemac", "phyname", "lat", "lon",
            "signal", "frequency", "alt", "speed", "dlt", "packet"};
    }

    const unsigned int dlt_column = db_version < 5 ? 7 : 9;

    std::list<std::string> bt_fields;
    switch (db_version) {
        case 1:
        case 2:
        case 3:
        case 4:
            bt_fields = std::list<std::string>{"ts_sec", "devmac", "phyname", "lat", "lon"};
            break;
        case 5:
        case 6:
        case 7:
        case 8:
        case 9:
            bt_fields = std::list<std::string>{"ts_sec", "devmac", "phyname", "lat", "lon", "alt"};
            break;
        case 10:
        default:
            bt_fields = std::list<std::string>{"ts_sec", "devmac", "phyname", "lat", "lon", "alt", "signal"};
            break;
    }

    auto query = _SELECT(db, "packets", packet_fields,
            _WHERE("sourcemac", NEQ, "00:00:00:00:00:00",
                AND,
                "lat", NEQ, 0,
                AND,
                "lon", NEQ, 0));
    // Only Wi-Fi is exported from the packets table here; BTLE from sniffers is exported with
    // the Bluetooth records below, and the other phys have no WiGLE record type
    query.append_where(AND, _WHERE("phyname", EQ, "IEEE802.11"));
    // Oldest first, so the rate limit sees each device's packets in time order; with several
    // sources the table isn't, and a row older than the device's last one would be dropped
    query.append_clause(ORDERBY, "ts_sec, ts_usec");

    auto bt_query = _SELECT(db, "data", bt_fields,
            _WHERE("lat", NEQ, 0, AND, "lon", NEQ, 0));
    bt_query.append_where(AND, _WHERE("phyname", EQ, "Bluetooth", OR, "phyname", EQ, "BTLE"));

    // BSSs advertised in another AP's multiple BSSID element have no packets of their own,
    // and are logged with the packets of the AP advertising them; one with beacons of its
    // own is logged from those
    std::map<std::string, std::vector<std::pair<std::string, std::shared_ptr<cache_obj>>>> mbssid_hosted;

    {
        // Device records are blobs, which LIKE doesn't reliably match, so look for the field
        // before parsing the record
        auto hosted_query = _SELECT(db, "devices", {"devmac", "device"},
                _WHERE("phyname", EQ, "IEEE802.11"));

        for (auto h : hosted_query) {
            auto devmac = sqlite3_column_as<std::string>(h, 0);
            auto record = sqlite3_column_as<std::string>(h, 1);

            // MACs are written to the CSV as they are, so a damaged or crafted log
            // can't be allowed to add fields or rows
            if (!wiglecsv_valid_mac(devmac))
                continue;

            if (record.find("dot11.device.mbssid_transmitter") == std::string::npos)
                continue;

            try {
                nlohmann::json json;
                std::stringstream ss(record);
                ss >> json;

                const auto& d11 = json["dot11.device"];

                // const lookups assert on a missing key; the log may hold anything
                if (!d11.is_object() || !d11.contains("dot11.device.mbssid_transmitter") ||
                        !d11["dot11.device.mbssid_transmitter"].is_string())
                    continue;

                if (d11.value("dot11.device.last_beacon_timestamp", uint64_t{0}) != 0)
                    continue;

                auto entry = wifi_ap_entry(json);

                if (entry == nullptr)
                    continue;

#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
                for (const auto& i : pcre_list) {
                    if (i->match(entry->name))
                        entry->filter(true);
                }
#endif

                mbssid_hosted[d11["dot11.device.mbssid_transmitter"].get<std::string>()].emplace_back(
                        devmac, entry);
            } catch (const std::exception& e) {
                std::cerr <<
                    fmt::format("WARNING:  Could not process device info for {}, skipping: {}",
                            devmac, e.what()) << std::endl;
            }
        }

        if (verbose && !mbssid_hosted.empty())
            fmt::print(stderr, "* Found {} APs advertising other BSSs in multiple BSSID elements\n",
                    mbssid_hosted.size());
    }

    unsigned long n_logs = 0;
    unsigned long n_saved = 0;
    unsigned long n_discarded_logs_rate = 0;
    unsigned long n_discarded_logs_zones = 0;
    unsigned long n_division = (n_packets_db / 20);

    if (n_division <= 0)
        n_division = 1;

    for (auto p : query) {
        // Brute-force cache maintenance; if we're full at the start of the
        // processing loop, nuke the ENTIRE cache and rebuild it; this is
        // cleaner than constantly re-sorting it.
        if (device_cache_map.size() >= cache_limit) {
            if (verbose)
                fmt::print(stderr, "* Cleaning cache...\n");

            device_cache_map.clear();
        }

        n_logs++;
        if (n_logs % n_division == 0 && verbose)
            std::cerr <<
                fmt::format("* {}%% processed {} records, {} discarded from rate limiting, {} discarded from exclusion zones, {} cached",
                    (int) (((float) n_logs / (float) n_packets_db) * 100) + 1,
                    n_logs, n_discarded_logs_rate, n_discarded_logs_zones, device_cache_map.size()) << std::endl;

        auto ts = sqlite3_column_as<std::uint64_t>(p, 0);
        auto sourcemac = sqlite3_column_as<std::string>(p, 1);
        auto phy = sqlite3_column_as<std::string>(p, 2);

        if (!wiglecsv_valid_mac(sourcemac))
            continue;

        // OCB frames (802.11p) are skipped, as by the live log: they aren't networks, and the
        // sender's address may be any AP's
        if (stored_frame_is_ocb(p, dlt_column))
            continue;

        double lat = 0, lon = 0, alt = 0;

        auto signal = sqlite3_column_as<int>(p, 5);
        auto channel = sqlite3_column_as<double>(p, 6);

        // A damaged or crafted log can hold any value here
        if (!freq_bounds::khz_valid(channel))
            channel = 0;

        auto frequency = channel;

        auto crypt = std::string{""};

        // Handle the different versions
        if (db_version < 5) {
            lat = sqlite3_column_as<double>(p, 3) / 100000;
            lon = sqlite3_column_as<double>(p, 4) / 100000;
        } else {
            lat = sqlite3_column_as<double>(p, 3);
            lon = sqlite3_column_as<double>(p, 4);
            alt = sqlite3_column_as<double>(p, 7);
        }

        // Every record is checked against the exclusion zones, not just the first
        // one seen for a device
        if (in_exclusion_zone(exclusion_zones, lat, lon)) {
            auto hi = mbssid_hosted.find(sourcemac);
            n_discarded_logs_zones += 1 + (hi != mbssid_hosted.end() ? hi->second.size() : 0);
            continue;
        }

        auto hi = mbssid_hosted.find(sourcemac);

        if (hi != mbssid_hosted.end()) {
            for (const auto& h : hi->second) {
                if (h.second->filtered)
                    continue;

                if (rate_limit != 0 && h.second->last_time_sec != 0 &&
                        ts < h.second->last_time_sec + rate_limit) {
                    n_discarded_logs_rate++;
                    continue;
                }
                h.second->last_time_sec = ts;

                fmt::print(ofile, "{},{},{},{},{},{},{},{:3.6f},{:3.6f},{:f},{},{},{},{}\n",
                        h.first,
                        h.second->name,
                        h.second->crypto,
                        h.second->first_time,
                        (int) FrequencyToWifiChannel(frequency),
                        frequency / 1000,
                        signal,
                        lat, lon, alt,
                        0,
                        "",
                        "",
                        "WIFI");

                n_saved++;
            }
        }

        auto ci = device_cache_map.find(sourcemac);
        std::shared_ptr<cache_obj> cached;

        if (ci != device_cache_map.end()) {
            cached = ci->second;
        } else {
            auto dev_query = _SELECT(db, "devices", {"device"},
                    _WHERE("devmac", EQ, sourcemac,
                        AND,
                        "phyname", EQ, phy));

            auto dev = dev_query.begin();

            if (dev == dev_query.end()) {
                // printf("Could not find device record for %s\n", sqlite3_column_as<std::string>(p, 0).c_str());
                continue;
            }

            nlohmann::json json;
            std::stringstream ss(sqlite3_column_as<std::string>(*dev, 0));

            try {
                ss >> json;

                cached = wifi_ap_entry(json);

                if (cached == nullptr)
                    continue;

                device_cache_map[sourcemac] = cached;

#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
                for (const auto& i : pcre_list) {
                    if (i->match(cached->name))
                        cached->filter(true);
                }
#endif

            } catch (const std::exception& e) {
                std::cerr <<
                    fmt::format("WARNING:  Could not process device info for {}/{}, skipping: {}", sourcemac, phy, e.what()) << std::endl;
            }
        }

        if (cached == nullptr)
            continue;

        if (cached->filtered)
            continue;

        // Rate throttle: one record per device per rate_limit seconds
        if (rate_limit != 0 && cached->last_time_sec != 0) {
            if (ts < cached->last_time_sec + rate_limit) {
                n_discarded_logs_rate++;
                continue;
            }
        }
        cached->last_time_sec = ts;

        if (phy == "IEEE802.11")
            channel = FrequencyToWifiChannel(channel);

        // [BSSID],[SSID],[Capabilities],[First timestamp seen],[Channel],[Frequency],[RSSI],
        //    [Latitude],[Longitude],[Altitude],[Accuracy],[RCOIs],[MfgrId],[Type]
        fmt::print(ofile, "{},{},{},{},{},{},{},{:3.6f},{:3.6f},{:f},{},{},{},{}\n",
                sourcemac,
                cached->name,
                cached->crypto,
                cached->first_time,
                (int) channel,
                frequency / 1000,
                signal,
                lat, lon, alt,
                0, // TODO - derive a gps accuracy
                "", // rcoi blank
                "", // no mfgr id for wifi
                "WIFI");

        n_saved++;
    }

    // Clear the cache before bluetooth processing
    device_cache_map.clear();

    if (db_version < 10) {
        fmt::print(stderr, "* Not processing BT/BTLE, newer Kismet required for database with signal levels.\n");
    } else {
        // BT and BTLE from scan reports (data), and BTLE frames from sniffers such as nRF,
        // TI and Ubertooth (packets).  Both share the device cache, so a device seen both
        // ways is rate limited as one.
        auto btle_packet_query = _SELECT(db, "packets",
                {"ts_sec", "sourcemac", "phyname", "lat", "lon", "alt", "signal"},
                _WHERE("sourcemac", NEQ, "00:00:00:00:00:00",
                    AND,
                    "lat", NEQ, 0,
                    AND,
                    "lon", NEQ, 0));
        btle_packet_query.append_where(AND, _WHERE("phyname", EQ, "BTLE"));

        // Both oldest first and merged, so the rate limit sees each device's sightings in
        // time order; one source read after the other would drop every sniffer row older
        // than the device's last scan report
        bt_query.append_clause(ORDERBY, "ts_sec, ts_usec");
        btle_packet_query.append_clause(ORDERBY, "ts_sec, ts_usec");

        auto data_i = bt_query.begin();
        auto packet_i = btle_packet_query.begin();
        decltype(data_i) *consumed = nullptr;

        while (true) {
            // Step past the row the last pass used here, since the pass can end early
            if (consumed != nullptr)
                ++(*consumed);

            const bool have_data = data_i != bt_query.end();
            const bool have_packet = packet_i != btle_packet_query.end();

            if (!have_data && !have_packet)
                break;

            consumed = !have_packet || (have_data &&
                    sqlite3_column_as<std::uint64_t>(*data_i, 0) <=
                    sqlite3_column_as<std::uint64_t>(*packet_i, 0)) ? &data_i : &packet_i;

            auto p = **consumed;

            // Brute-force cache maintenance; if we're full at the start of the
            // processing loop, nuke the ENTIRE cache and rebuild it; this is
            // cleaner than constantly re-sorting it.
            if (device_cache_map.size() >= cache_limit) {
                if (verbose)
                    fmt::print(stderr, "* Cleaning cache...\n");

                device_cache_map.clear();
            }

            n_logs++;
            if (n_logs % n_division == 0 && verbose)
                std::cerr <<
                    fmt::format("* {}%% processed {} records, {} discarded from rate limiting, {} discarded from exclusion zones, {} cached",
                            (int) (((float) n_logs / (float) n_data_db) * 100) + 1,
                            n_logs, n_discarded_logs_rate, n_discarded_logs_zones, device_cache_map.size()) << std::endl;

            auto ts = sqlite3_column_as<std::uint64_t>(p, 0);
            auto sourcemac = sqlite3_column_as<std::string>(p, 1);
            auto phy = sqlite3_column_as<std::string>(p, 2);

            if (!wiglecsv_valid_mac(sourcemac))
                continue;

            double lat = 0, lon = 0, alt = 0;
            auto signal = 0;

            if (db_version < 5) {
                lat = sqlite3_column_as<double>(p, 3) / 100000;
                lon = sqlite3_column_as<double>(p, 4) / 100000;
            } else {
                lat = sqlite3_column_as<double>(p, 3);
                lon = sqlite3_column_as<double>(p, 4);
                alt = sqlite3_column_as<double>(p, 5);
            }

            if (db_version >= 10) {
                signal = sqlite3_column_as<int>(p, 6);
            }

            if (in_exclusion_zone(exclusion_zones, lat, lon)) {
                n_discarded_logs_zones++;
                continue;
            }

            auto ci = device_cache_map.find(sourcemac);
            std::shared_ptr<cache_obj> cached;

            if (ci != device_cache_map.end()) {
                cached = ci->second;
            } else {
                auto dev_query = _SELECT(db, "devices", {"device"},
                        _WHERE("devmac", EQ, sourcemac,
                            AND,
                            "phyname", EQ, phy));

                auto dev = dev_query.begin();

                if (dev == dev_query.end()) {
                    // printf("Could not find device record for %s\n", sqlite3_column_as<std::string>(p, 0).c_str());
                    continue;
                }

                nlohmann::json json;
                std::stringstream ss(sqlite3_column_as<std::string>(*dev, 0));

                try {
                    ss >> json;

                    auto timestamp = json["kismet.device.base.first_time"].get<uint64_t>();
                    const auto simple_type = device_string(json, "kismet.device.base.simple_type");
                    auto name = wiglecsv_munge(json["kismet.device.base.commonname"]);

                    if (name == sourcemac)
                        name = "";

                    std::time_t timet(timestamp);
                    std::tm tm;
                    std::stringstream ts;
                    auto crypt = std::string{""};
                    auto mod_type = std::string("");

                    gmtime_r(&timet, &tm);

                    char tmstr[256];
                    strftime(tmstr, 255, "%Y-%m-%d %H:%M:%S", &tm);
                    ts << tmstr;

                    // Every device of the BTLE phy is LE; Bluetooth phy devices are LE when
                    // their simple type is BTLE, or when they hold an LE tracker or Apple
                    // Continuity record
                    if (phy == "BTLE" || simple_type == "BTLE" || bt_le_record(json)) {
                        crypt = "Misc [LE]";
                        mod_type = "BLE";
                    } else {
                        crypt = "Misc [BT]";
                        mod_type = "BT";
                    }

                    cached = std::make_shared<cache_obj>(ts.str(), name, crypt, mod_type);

                    device_cache_map[sourcemac] = cached;

                } catch (const std::exception& e) {
                    std::cerr <<
                        fmt::format("WARNING:  Could not process device info for {}/{}, skipping", sourcemac, phy) << std::endl;
                }
            }

            if (cached == nullptr)
                continue;

            // Rate throttle: one record per device per rate_limit seconds
            if (rate_limit != 0 && cached->last_time_sec != 0) {
                if (ts < cached->last_time_sec + rate_limit) {
                    n_discarded_logs_rate++;
                    continue;
                }
            }

            cached->last_time_sec = ts;

            // [bd_addr],[device name],[capabilities],[first timestamp seen],[channel],
            //   [frequency],[rssi],[latitude],[longitude],[altitude],[accuracy],[rcois],
            //   [mfgrid],[type]

            fmt::print(ofile, "{},{},{},{},{},{},{},{:3.10f},{:3.10f},{:f},{},{},{},{}\n",
                    sourcemac,
                    cached->name,
                    cached->crypto,
                    cached->first_time,
                    0, // no channel for bluetooth
                    "", // todo - fill in device type code
                    signal,
                    lat, lon, alt,
                    0, // todo - derive accuracy from gps
                    "", // rcoi blank
                    "", // todo - fill bt mfgr id
                    cached->type);

            n_saved++;
        }
    }

    // -----------------------------------------------------------------------
    // Cell tower export — per-observation from the data table
    //
    // Two passes:
    //   1. Build a PCI+EARFCN → cell identity lookup from full-identity
    //      observations (serving cells that include PCI), and note each
    //      cell's operator name and ARFCN, which not every source reports.
    //   2. Export all observations: full-identity directly, PCI-only via
    //      the lookup table when a match exists.
    // -----------------------------------------------------------------------

    if (n_cell_devices_db > 0) {
        // Count cell data observations
        long int n_cell_data = 0;
        try {
            auto ncell_data_q = _SELECT(db, "data", {"count(*)"},
                    _WHERE("phyname", EQ, "Cellular",
                        AND, "lat", NEQ, 0,
                        AND, "lon", NEQ, 0));
            auto ncell_data_ret = ncell_data_q.begin();
            if (ncell_data_ret != ncell_data_q.end())
                n_cell_data = sqlite3_column_as<unsigned long>(*ncell_data_ret, 0);
        } catch (const std::exception& e) {
            // ignore
        }

        if (verbose)
            fmt::print(stderr, "* Processing {} cell observations...\n", n_cell_data);

        // Resolved identity for PCI-only neighbors
        struct cell_identity {
            cell_decisions::plmn_t plmn;
            uint64_t tac, cell_id;
            std::string rat;
            std::string cell_key;
        };

        // What some observation of a cell told; the live PHY keeps the same on
        // the device. By RAT and key: an NR cell may have the key of an LTE one,
        // and its ARFCN is on another scale
        struct cell_known {
            std::string cell_operator;
            std::optional<uint32_t> earfcn;
        };

        // Pass 1: build PCI+EARFCN → identity map from full-identity observations
        std::map<std::string, cell_identity> pci_identity_map;
        std::map<std::pair<std::string, std::string>, cell_known> known_map;

        // A string field, or "" -- a wrong type is absent, as in the live PHY,
        // rather than a throw that drops the whole row
        auto str_field = [](const nlohmann::json& j, const char *key) {
            auto it = j.is_object() ? j.find(key) : j.end();
            return (it != j.end() && it->is_string()) ?
                it->get<std::string>() : std::string();
        };

        auto cell_data_fields = std::list<std::string>{
            "ts_sec", "devmac", "phyname", "lat", "lon", "alt", "signal", "json"};

        auto cell_pass1 = _SELECT(db, "data", cell_data_fields,
                _WHERE("phyname", EQ, "Cellular",
                    AND, "lat", NEQ, 0,
                    AND, "lon", NEQ, 0));

        for (auto row : cell_pass1) {
            auto json_str = sqlite3_column_as<std::string>(row, 7);
            if (json_str.empty())
                continue;

            try {
                auto j = nlohmann::json::parse(json_str);
                auto plmn = cell_decisions::plmn_from_json(j);
                // The live PHY's validation (cell_decisions::cell_fields), so
                // both writers drop the same malformed numbers
                const auto f = cell_decisions::cell_fields(j);
                const auto cell_id = f.cell_id.value_or(0);

                const auto rat = str_field(j, "rat");

                if (!plmn.present || cell_id <= 0 || rat.empty())
                    continue;

                const uint64_t tac = f.tac.value_or(0);

                // Built by cell_decisions::derive_key, the SAME function the
                // live PHY keys on, so the live and offline writers cannot
                // disagree on a cell's key (MNC padding included).
                const auto cell_key = cell_decisions::derive_key(rat, plmn,
                        (int64_t) tac, (int64_t) cell_id, -1, false, 0).key;

                auto& known = known_map[{rat, cell_key}];
                if (known.cell_operator.empty())
                    known.cell_operator = str_field(j, "operator_name");
                if (!known.earfcn && f.earfcn)
                    known.earfcn = (uint32_t) *f.earfcn;

                if (f.pci && f.earfcn) {
                    // Keyed by cell_decisions::promotion_map_key -- the SAME
                    // "{rat}_{pci}_{carrier_token}" the live PHY registers a
                    // promotion under.  A local "{pci}_{earfcn}" key (raw
                    // ARFCN, no rat) would miss the cross-vendor band merges
                    // the PHY makes, and an LTE PCI/EARFCN could false-merge an
                    // NR PCI/NR-ARFCN over the overlapping ranges.
                    auto key = cell_decisions::promotion_map_key(rat,
                            *f.pci, (uint32_t) *f.earfcn);
                    pci_identity_map.try_emplace(key, cell_identity{plmn, tac,
                            (uint64_t) cell_id, rat, cell_key});
                }
            } catch (const std::exception& e) {
                // Skip unparseable JSON
            }
        }

        if (verbose)
            fmt::print(stderr, "* Built PCI+EARFCN identity map: {} unique entries\n",
                    pci_identity_map.size());

        // Pass 2: export observations
        unsigned long n_cell_saved = 0;
        unsigned long n_cell_resolved = 0;
        unsigned long n_cell_skipped_identity = 0;
        unsigned long n_cell_skipped_fields = 0;
        unsigned long n_cell_skipped_zones = 0;

        auto cell_pass2 = _SELECT(db, "data", cell_data_fields,
                _WHERE("phyname", EQ, "Cellular",
                    AND, "lat", NEQ, 0,
                    AND, "lon", NEQ, 0));

        for (auto row : cell_pass2) {
            auto ts = sqlite3_column_as<std::uint64_t>(row, 0);
            double lat = sqlite3_column_as<double>(row, 3);
            double lon = sqlite3_column_as<double>(row, 4);
            double alt = sqlite3_column_as<double>(row, 5);
            int signal = sqlite3_column_as<int>(row, 6);
            auto json_str = sqlite3_column_as<std::string>(row, 7);

            if (json_str.empty())
                continue;

            if (in_exclusion_zone(exclusion_zones, lat, lon)) {
                n_cell_skipped_zones++;
                continue;
            }

            try {
                auto j = nlohmann::json::parse(json_str);

                auto plmn = cell_decisions::plmn_from_json(j);
                const auto f = cell_decisions::cell_fields(j);
                uint64_t cell_id = f.cell_id.value_or(0);
                uint64_t tac = f.tac.value_or(0);
                uint32_t earfcn = (uint32_t) f.earfcn.value_or(0);
                auto rat = str_field(j, "rat");
                const int64_t rsrp = f.rsrp.value_or(0);
                auto oper = str_field(j, "operator_name");

                std::string cell_key;
                bool resolved = false;

                if (plmn.present && cell_id > 0 && !rat.empty()) {
                    // Full-identity observation
                    cell_key = cell_decisions::derive_key(rat, plmn,
                            (int64_t) tac, (int64_t) cell_id, -1, false, 0).key;
                } else if (f.pci && f.earfcn) {
                    // PCI-only — try to resolve via identity map, on the SAME
                    // "{rat}_{pci}_{carrier_token}" key pass 1 registered under.
                    // rat is present on every real PCI-only observation
                    // (AT neighbourcell and DIAG 0xB193/0xB97F all carry it).
                    auto lookup_key = cell_decisions::promotion_map_key(rat,
                            *f.pci, earfcn);
                    auto it = pci_identity_map.find(lookup_key);
                    if (it != pci_identity_map.end()) {
                        plmn = it->second.plmn;
                        tac = it->second.tac;
                        cell_id = it->second.cell_id;
                        cell_key = it->second.cell_key;
                        if (rat.empty())
                            rat = it->second.rat;
                        resolved = true;
                    } else {
                        n_cell_skipped_identity++;
                        continue;
                    }
                } else {
                    n_cell_skipped_fields++;
                    continue;
                }

                // Validate required fields; only WiGLE's cell types
                if (!plmn.present || cell_id == 0 || cell_key.empty() ||
                        !cell_decisions::wigle_cell_type(rat)) {
                    n_cell_skipped_fields++;
                    continue;
                }

                // Use RSRP from JSON if signal column is 0
                if (signal == 0 && rsrp != 0)
                    signal = (int) rsrp;

                // What this observation left out, from the cell's others
                if (const auto k = known_map.find({rat, cell_key}); k != known_map.end()) {
                    if (oper.empty())
                        oper = k->second.cell_operator;
                    if (!f.earfcn)
                        earfcn = k->second.earfcn.value_or(0);
                }

                cell_decisions::wigle_cell out;
                out.key = cell_key;
                out.operator_name = oper;
                out.rat = rat;
                out.plmn = plmn.joined();
                out.seen = static_cast<std::time_t>(ts);
                out.arfcn = earfcn;
                out.rssi = signal;
                out.lat = lat;
                out.lon = lon;
                out.alt = alt;

                if (!cell_decisions::wigle_cell_measured(out)) {
                    n_cell_skipped_fields++;
                    continue;
                }

                fmt::print(ofile, "{}\n", cell_decisions::wigle_cell_row(out));

                n_cell_saved++;
                if (resolved)
                    n_cell_resolved++;
                n_saved++;

            } catch (const std::exception& e) {
                // Skip unparseable records
            }
        }

        if (verbose) {
            fmt::print(stderr, "* Cell: {} exported ({} from PCI resolution), "
                    "{} skipped (unresolvable PCI-only), {} skipped (missing fields), "
                    "{} excluded by zone\n",
                    n_cell_saved, n_cell_resolved, n_cell_skipped_identity,
                    n_cell_skipped_fields, n_cell_skipped_zones);
        }
    }

    if (ofile != stdout) {
        fclose(ofile);

    }

    sqlite3_close(db);

    if (n_saved == 0) {
        fmt::print(stderr, "ERROR: No records saved, not keeping empty output file.  Your log file may have no\n"
                "packets with GPS information, no packets with recognized devices, or your exclusion\n"
                "options have blocked all possible packets ({} blocked by {} exclusion(s))\n",
                n_discarded_logs_zones, exclusion_zones.size());

        if (ofile != stdout)
            unlink(out_fname.c_str());

        exit(1);
    }

    if (verbose)  {
        fmt::print(stderr, "* Processed {} records, {} discarded from rate limiting, {} discarded from exclusion zones\n",
                n_logs, n_discarded_logs_rate, n_discarded_logs_zones);
        fmt::print(stderr, "* Done!\n");
    }

    return 0;
}

