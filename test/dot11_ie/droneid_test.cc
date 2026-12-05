/* make test/dot11_ie/droneid_test && test/dot11_ie/droneid_test */

#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <sstream>
#include <stdexcept>
#include <string>

#include "dot11_parsers/dot11_ie_113_mesh_config.h"
#include "dot11_parsers/dot11_ie_221_dji_droneid.h"
#include "dot11_parsers/dot11_ie_221_wfa_wpa.h"

using flight_reg = dot11_ie_221_dji_droneid::dji_subcommand_flight_reg;
using flight_purpose = dot11_ie_221_dji_droneid::dji_subcommand_flight_purpose;

// A cold pool acquire is new T() over reused heap; build over poisoned bytes the same way
template<typename T>
class poisoned {
public:
    poisoned() {
        std::memset(storage, 0xa5, sizeof(storage));
        obj = ::new (static_cast<void *>(storage)) T();
    }
    ~poisoned() { obj->~T(); }

    poisoned(const poisoned&) = delete;
    poisoned& operator=(const poisoned&) = delete;

    T *operator->() { return obj; }
    T& operator*() { return *obj; }

private:
    alignas(T) unsigned char storage[sizeof(T)];
    T *obj;
};

void expect(bool ok, const char *what) {
    if (!ok)
        throw std::runtime_error(what);
}

constexpr uint16_t synth_seq = 0x1234;
// Every state bit the sender can claim, including altitude, attitude and velocity
constexpr uint16_t synth_state = 0x0fff;
// Open ocean, in the record's 1e-7 radian units (degrees * 174533)
constexpr int32_t synth_raw_lat = -30 * 174533;
constexpr int32_t synth_raw_lon = -140 * 174533;
const std::string synth_serial{"SYNTH-0000000001"};

void put_le(std::string& s, uint32_t v, unsigned int len) {
    for (unsigned int i = 0; i < len; i++)
        s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

// The 29 bytes the subcommand 0x10 parser reads: version, seq, state, serial, lon, lat
std::string flight_reg_record() {
    std::string r;
    r.push_back(0x02);
    put_le(r, synth_seq, 2);
    put_le(r, synth_state, 2);
    r += synth_serial;
    put_le(r, static_cast<uint32_t>(synth_raw_lon), 4);
    put_le(r, static_cast<uint32_t>(synth_raw_lat), 4);
    return r;
}

void check_undecoded_zero(flight_reg& fr) {
    expect(fr.altitude() == 0 && fr.height() == 0, "altitude or height not zero");
    expect(fr.v_north() == 0 && fr.v_east() == 0 && fr.v_up() == 0, "velocity not zero");
    expect(fr.raw_pitch() == 0 && fr.raw_roll() == 0 && fr.raw_yaw() == 0, "attitude not zero");
    expect(fr.raw_home_lon() == 0 && fr.raw_home_lat() == 0, "home location not zero");
    expect(fr.raw_app_lon() == 0 && fr.raw_app_lat() == 0, "app location not zero");
    expect(fr.product_type() == 0 && fr.uuid_len() == 0 && fr.uuid().empty(), "product or uuid not empty");
    expect(fr.gps_time() == 0, "gps time not zero");
}

void check_decoded(flight_reg& fr) {
    expect(fr.version() == 0x02, "version");
    expect(fr.seq() == synth_seq, "seq");
    expect(fr.state_info() == synth_state, "state info");
    expect(fr.serialnumber() == synth_serial, "serial number");
    expect(fr.raw_lon() == synth_raw_lon && fr.raw_lat() == synth_raw_lat, "lat/lon");
    check_undecoded_zero(fr);
}

void check_flight_reg() {
    poisoned<flight_reg> fr;
    check_undecoded_zero(*fr);
    expect(fr->version() == 0 && fr->seq() == 0 && fr->state_info() == 0, "header not zero before parse");
    expect(fr->raw_lon() == 0 && fr->raw_lat() == 0, "lat/lon not zero before parse");

    fr->parse(flight_reg_record());
    check_decoded(*fr);

    fr->reset();
    expect(fr->version() == 0 && fr->state_info() == 0 && fr->serialnumber().empty(), "reset left header");
    check_undecoded_zero(*fr);

    const auto record = flight_reg_record();
    for (size_t len = 0; len < record.size(); len++) {
        flight_reg cut;
        bool threw = false;
        try {
            cut.parse(record.substr(0, len));
        } catch (const std::exception&) {
            threw = true;
        }
        expect(threw, "truncated flight reg record parsed");
    }
}

template<typename Parse>
void check_droneid_ie(Parse parse) {
    const std::string ie = std::string{"\x58\x62\x13\x10", 4} + flight_reg_record();

    poisoned<dot11_ie_221_dji_droneid> id;
    expect(id->vendor_type() == 0 && id->subcommand() == 0 && id->record() == nullptr, "IE not empty before parse");

    parse(*id, ie);
    expect(id->vendor_type() == 0x58 && id->unk1() == 0x62 && id->unk2() == 0x13, "IE header");
    expect(id->subcommand() == dot11_ie_221_dji_droneid::subcommand_flightreg, "subcommand");
    expect(id->raw_record_data() == flight_reg_record(), "record data");
    expect(id->flight_purpose_record() == nullptr, "flight reg parsed as purpose");

    auto fr = id->flight_reg_record();
    expect(fr != nullptr, "no flight reg record");
    check_decoded(*fr);

    for (size_t len = 0; len < ie.size(); len++) {
        dot11_ie_221_dji_droneid cut;
        bool threw = false;
        try {
            parse(cut, ie.substr(0, len));
        } catch (const std::exception&) {
            threw = true;
        }
        expect(threw, "truncated DroneID IE parsed");
    }
}

void check_cold_members() {
    poisoned<flight_purpose> fp;
    expect(fp->drone_id_len() == 0 && fp->purpose_len() == 0, "flight purpose lengths not zero");
    expect(fp->serialnumber().empty() && fp->drone_id().empty() && fp->purpose().empty(), "flight purpose strings");

    poisoned<dot11_ie_113_mesh_config> mesh;
    expect(mesh->path_select_pro() == 0 && mesh->path_select_metric() == 0 && mesh->congestion_control() == 0 &&
            mesh->sync_method() == 0 && mesh->auth_protocol() == 0 && mesh->formation_info() == 0 &&
            mesh->capability_info() == 0, "mesh config not zero");

    poisoned<dot11_ie_221_wfa_wpa::wpa_v1_cipher> cipher;
    expect(cipher->cipher_type() == 0 && cipher->oui().empty(), "wpa cipher not zero");
}

int main() {
    auto bytes = [](auto& ie, const std::string& data) { ie.parse(data); };
    auto stream = [](auto& ie, const std::string& data) {
        std::istringstream input{data};
        ie.parse(std::make_shared<kaitai::kstream>(&input));
    };

    try {
        check_flight_reg();
        check_droneid_ie(bytes);
        check_droneid_ie(stream);
        check_cold_members();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "DroneID IE test: %s\n", e.what());
        return 1;
    }
}
