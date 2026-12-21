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

#include "config.h"

#include <time.h>

#include <array>
#include <cmath>
#include <future>

#include "config_definition.h"
#include "gpsgpsd_tpv.h"
#include "gpsgpsd_v3.h"
#include "gpstracker.h"
#include "messagebus.h"
#include "timetracker.h"
#include "util.h"

#include "fmt_asio.h"

kis_gps_gpsd_v3::kis_gps_gpsd_v3(shared_gps_builder in_builder, uint64_t in_id) :
    kis_gps(in_builder, in_id),
    resolver{Globalreg::globalreg->io},
    socket{Globalreg::globalreg->io},
    strand_{Globalreg::globalreg->io.get_executor()} {

    timetracker = 
        Globalreg::fetch_mandatory_global_as<time_tracker>();

    // Defer making buffers until open, because we might be used to make a 
    // builder instance

    last_heading_time = last_data_time = time(0);

    stopped = true;

    poll_mode = 0;
    si_units = 0;
    si_raw = 0;

    error_reconnect_timer = -1;
    data_timeout_timer =
        timetracker->register_timer(SERVER_TIMESLICES_SEC * 10, NULL, 1,
                [this](int) -> int {
                kis_lock_guard<kis_mutex> lk(gps_mutex, "data timer");

                if (!stopped && time(0) - last_data_time > 30) {
                    close();

                    if (get_gps_reconnect()) {
                        _MSG_ERROR("(GPS) No usable data from gpsd in over 30 seconds, reconnecting...");
                        open_gps(get_gps_definition());
                    } else {
                        _MSG_ERROR("(GPS) No usable data from gpsd in over 30 seconds, disconnecting");
                    }
                }

                return 1;
                });

}

kis_gps_gpsd_v3::~kis_gps_gpsd_v3() {
    close_impl();

    auto timetracker = Globalreg::fetch_global_as<time_tracker>("TIMETRACKER");
    if (timetracker != nullptr) {
        timetracker->remove_timer(error_reconnect_timer);
        timetracker->remove_timer(data_timeout_timer);
    }
}

void kis_gps_gpsd_v3::handle_error() {
    set_int_device_connected(false);
    stopped = true;

    // Runs on the strand, which a timer holding gps_mutex may be waiting on; the timer
    // holds a reference to us, so cancelling is enough
    if (error_reconnect_timer > 0)
        timetracker->cancel_timer(error_reconnect_timer);

    error_reconnect_timer = 
        timetracker->register_timer(SERVER_TIMESLICES_SEC * 10, NULL, 0,
                [self = shared_from_this()](int) -> int {
                    kis_lock_guard<kis_mutex> lk(self->gps_mutex, "error timer");

                    // A failed connect can leave the socket open, so go by the connection state
                    if (self->get_device_connected() || !self->get_gps_reconnect())
                        return 0;

                    self->open_gps(self->get_gps_definition());

                    return 1;
                });
}

void kis_gps_gpsd_v3::close() {
    // This must never be executed on the gps strand because it will deadlock waiting
    // for the promise; it should only be called from timers and externally.
    kis_lock_guard<kis_mutex> lk(gps_mutex, "close");

    auto f = boost::asio::post(strand_, 
            std::packaged_task<void()>(
                [self = shared_from_this()]() {
                    self->close_impl();
                }));

    f.get();
}

void kis_gps_gpsd_v3::close_impl() {
    // This must only be called on the gps strand

    stopped = true;

    try {
        socket.cancel();
        socket.close();
    } catch (const std::exception& e) {
        // Ignore failures to close the socket, so long as its closed
        ;
    }

    while (!out_bufs.empty())
        out_bufs.pop();

    clear_quality();

    in_buf.consume(in_buf.size() + 1);
}

void kis_gps_gpsd_v3::start_connect(std::shared_ptr<kis_gps_gpsd_v3> ref,
        const boost::system::error_code& error,
        const tcp::resolver::results_type& endpoints) {

    if (error) {
        _MSG_ERROR("(GPS) Could not resolve gpsd address {} - {}", where, error.message());
        stopped = true;
        set_int_device_connected(false);
    } else {
        boost::asio::async_connect(socket, endpoints,
                [ref](const boost::system::error_code& ec, tcp::endpoint endpoint) {
                    ref->handle_connect(ref, ec, endpoint);
                });
    }
}

void kis_gps_gpsd_v3::handle_connect(std::shared_ptr<kis_gps_gpsd_v3> ref,
        const boost::system::error_code& error,
        tcp::endpoint endpoint) {

    if (stopped) {
        return;
    }

    if (error) {
        _MSG_ERROR("(GPS) Could not connect to gpsd {} - {}", where, error.message());

        handle_error();
        return;
    }

    _MSG_INFO("(GPS) Connected to gpsd server {}:{}", endpoint.address().to_string(),
            endpoint.port());

    stopped = false;
    set_int_device_connected(true);

    in_buf.consume(in_buf.size());
    skip_line_tail = false;

    boost::asio::post(strand_, [ref]() { ref->start_read(); });
}

void kis_gps_gpsd_v3::write_gpsd(const std::string& data) {
    if (stopped)
        return;

    boost::asio::post(strand_,
            [this, data]() {
                out_bufs.push(data);

                if (out_bufs.size() > 1)
                    return;

                write_impl();
            });
}

void kis_gps_gpsd_v3::write_impl() {
    if (socket.is_open()) {
        boost::asio::async_write(socket, boost::asio::buffer(out_bufs.front()),
                boost::asio::bind_executor(strand_,
                    [this](const boost::system::error_code& ec, std::size_t) {
                        out_bufs.pop();

                        if (ec) {
                            if (ec.value() == boost::asio::error::operation_aborted)
                                return;

                            _MSG_ERROR("(GPS) Error writing GPSD command: {}", ec.message());
                            close_impl();
                            handle_error();
                            return;
                        }

                        if (!out_bufs.empty())
                            return write_impl();
                    }));
    }
}

void kis_gps_gpsd_v3::start_read() {
    if (!socket.is_open() || stopped)
        return;

    boost::asio::async_read_until(socket, in_buf, '\n',
            boost::asio::bind_executor(strand_,
                [this](const boost::system::error_code& error, std::size_t t) {
                    handle_read(error, t);
                }));
}

void kis_gps_gpsd_v3::handle_read(const boost::system::error_code& error, std::size_t t) {
    if (!socket.is_open() || stopped)
        return;

    if (error) {
        // Return from aborted connections without spamming what happened
        if (error.value() == boost::asio::error::operation_aborted)
            return;

        if (error.value() == boost::asio::error::not_found) {
            // We didn't get a newline w/in our buffer size; drop what we have and the rest
            // of this line, and keep reading
            in_buf.consume(in_buf.size() + 1);
            skip_line_tail = true;
            return start_read();
        } else if (error.value() == boost::asio::error::eof) {
            _MSG_ERROR("(GPS) Error reading from GPSD connection {} - GPSD closed "
                    "the connection", where);
        } else {
            _MSG_ERROR("(GPS) Error reading from GPSD connection {} - {}",
                    where, error.message());
        }

        close_impl();
        handle_error();
        return;
    }

    if (in_buf.size() == 0 || t == 0) {
        _MSG_ERROR("(GPS) Error reading from GPSD connection {} - No data available", where);
        close_impl();
        handle_error();
        return;
    }

    // Pull the buffer
    std::string line;
    std::istream is(&in_buf);
    std::getline(is, line);

    // The end of a line that was too long for the buffer
    if (skip_line_tail) {
        skip_line_tail = false;
        return start_read();
    }

    // Ignore blank lines from gpsd
    if (line.empty()) {
        return start_read();
    }

    // Aggregate into a new location; then copy into the main location
    // depending on what we found.  Locations can come in multiple sentences
    // so if we're within a second of the previous one we can aggregate them.
   
    // We don't have to worry about mutexes here because we're the only ones 
    // who can alter this, so we can blind read and copy gps_location

    auto new_location = packetchain->new_packet_component<kis_gps_packinfo>();

    // If it's been < 1 second since the last time, inherit it
    struct timeval now;
    struct timeval tdiff;

    gettimeofday(&now, NULL);

    subtract_timeval(&gps_location->tv, &now, &tdiff);

    if (now.tv_sec < 1)
        new_location->set(gps_location);

    bool set_lat_lon = false;
    bool set_alt= false;
    bool set_fix = false;
    bool set_heading = false;
    bool set_magheading = false;

    // GPSD is the only source for this GPS, so it ranks with the binary protocols
    gps_quality_update quality;
    quality.rank = gps_quality_update::source_rank::binary;

    // We don't know what we're going to get from GPSD.  If it starts with 
    // { then it probably is json, try to parse it
    if (line[0] == '{') {
        nlohmann::json json;

        try {
            std::stringstream ss(line);
            ss >> json;

            std::string msg_class = json["class"];

            if (msg_class == "VERSION") {
                std::string version  = munge_to_printable(json["release"]);

                _MSG_INFO("(GPS) Connected to a JSON-enabled GPSD ({}), enabling JSON mode", version);

                // Set JSON mode
                poll_mode = 10;
                // We get speed in meters/sec
                si_units = 1;

                write_gpsd("?WATCH={\"json\":true};\n");
            } else if (msg_class == "TPV") {
                const auto tpv = gpsd_json::parse_tpv(json);

                if (tpv.has_fix) {
                    new_location->fix = tpv.fix;
                    set_fix = true;
                }

                if (set_fix && tpv.has_alt) {
                    new_location->alt = tpv.alt;
                    set_alt = true;
                }

                new_location->error_x = tpv.has_error_x ? tpv.error_x : 0;
                new_location->error_y = tpv.has_error_y ? tpv.error_y : 0;
                new_location->error_v = tpv.has_error_v ? tpv.error_v : 0;

                // 95% confidence estimates, meters
                if (tpv.has_error_h) {
                    quality.has_error_h = true;
                    quality.error_h = tpv.error_h;
                } else if (tpv.has_error_x && tpv.has_error_y && tpv.error_x + tpv.error_y > 0) {
                    quality.has_error_h = true;
                    quality.error_h = std::sqrt(tpv.error_x * tpv.error_x + tpv.error_y * tpv.error_y);
                }

                if (tpv.has_error_v && tpv.error_v > 0) {
                    quality.has_error_v = true;
                    quality.error_v = tpv.error_v;
                }

                if (tpv.has_position && tpv.lat != 0 && tpv.lon != 0) {
                    new_location->lat = tpv.lat;
                    new_location->lon = tpv.lon;
                    set_lat_lon = true;
                }

                // A missing or invalid field is 0, as gpsd's clients read it
                if (set_fix && new_location->fix >= 2) {
                    // A reported 0 is north, not missing
                    new_location->heading = tpv.has_heading ? tpv.heading : 0;
                    if (tpv.has_heading)
                        set_heading = true;

                    new_location->magheading = tpv.has_magheading ? tpv.magheading : 0;
                    if (tpv.has_magheading)
                        set_magheading = true;

                    new_location->speed = tpv.has_speed ? tpv.speed_kph : 0;
                }
            } else if (msg_class == "ATT") {
                double heading;
                if (gpsd_json::number(json, "heading", heading) && gpsd_json::heading_valid(heading)) {
                    last_att_heading_time = time(0);
                    last_att_heading = heading;
                }
            } else if (msg_class == "SKY") {
                double v;

                if (gpsd_json::number(json, "hdop", v) && v > 0) {
                    quality.has_hdop = true;
                    quality.hdop = v;
                }

                if (gpsd_json::number(json, "vdop", v) && v > 0) {
                    quality.has_vdop = true;
                    quality.vdop = v;
                }

                // Older GPSD only sends the satellite list
                const auto sats = json.find("satellites");
                std::array<double, 255> cn0;
                size_t ncn0 = 0;
                unsigned int listed = 0;
                unsigned int used = 0;

                if (sats != json.end() && sats->is_array()) {
                    for (const auto& sat : *sats) {
                        if (listed >= cn0.size())
                            break;

                        if (!sat.is_object())
                            continue;

                        listed++;

                        gps_satellite gs;

                        if (gpsd_json::number(sat, "ss", v) && v > 0) {
                            cn0[ncn0++] = v;
                            gs.cn0 = v;
                        }

                        const auto u = sat.find("used");
                        if (u != sat.end() && u->is_boolean()) {
                            gs.used = u->get<bool>() ? 1 : 0;
                            if (gs.used)
                                used++;
                        }

                        // Newer gpsd names the constellation; older numbers satellites across them
                        double gnss, svid, prn;
                        if (gpsd_json::number(sat, "gnssid", gnss) && gpsd_json::number(sat, "svid", svid) &&
                                gnss >= 0 && gnss < 256 && svid >= 0 && svid < 65536) {
                            gs.constellation = gps_constellation_from_gnss_id(static_cast<unsigned int>(gnss));
                            gs.id = static_cast<uint16_t>(svid);
                        } else if (gpsd_json::number(sat, "PRN", prn) && prn >= 0 && prn < 65536) {
                            gs.constellation = gps_constellation_from_prn(static_cast<unsigned int>(prn));
                            gs.id = static_cast<uint16_t>(prn);
                        }

                        if (gpsd_json::number(sat, "el", v) && v >= -90 && v <= 90)
                            gs.elevation = static_cast<int16_t>(std::max(0.0, v));
                        if (gpsd_json::number(sat, "az", v) && v >= 0 && v < 360)
                            gs.azimuth = static_cast<int16_t>(v);

                        quality.satellites.push_back(gs);
                    }

                    quality.has_satellites = true;
                    quality.has_sats_visible = true;
                    quality.sats_visible = listed;
                    quality.has_sats_used = true;
                    quality.sats_used = used;
                    quality.has_cn0 = gps_quality_update::strongest_cn0(cn0.data(), ncn0, quality.cn0);
                }

                if (gpsd_json::number(json, "nSat", v) && v >= 0 && v < 256) {
                    quality.has_sats_visible = true;
                    quality.sats_visible = static_cast<unsigned int>(v);
                }

                if (gpsd_json::number(json, "uSat", v) && v >= 0 && v < 256) {
                    quality.has_sats_used = true;
                    quality.sats_used = static_cast<unsigned int>(v);
                }
            }

        } catch (std::exception& e) {
            // The parser's text quotes what gpsd sent
            _MSG_ERROR("(GPS) Received an invalid JSON record from GPSD {} - '{}'", where,
                    config_definition_display(e.what()));
            close_impl();
            handle_error();
            return;
        }
    } else if (poll_mode == 0 && line == "GPSD") {
        // Look for a really old gpsd which doesn't do anything intelligent
        // with the L (version) command.  Only do this once, if we've already
        // figured out a poll mode then there's not much point in hammering
        // the server.  Force us into watch mode.

        poll_mode = 1;

        write_gpsd("L\n");
    } else if (poll_mode < 10 && line.substr(0, 15) == "GPSD,L=2 1.0-25") {
        // Maemo ships a broken,broken GPS which doesn't parse NMEA correctly
        // and results in no alt or fix in watcher or polling modes, so we
        // have to detect this version and kick it into debug R=1 mode
        // and do NMEA ourselves.

        write_gpsd("R=1\n");

        // Use raw for position
        si_raw = 1;
    } else if (poll_mode < 10 && line.substr(0, 7) == "GPSD,L=") {
        // Look for the version response
        std::vector<std::string> lvec = str_tokenize(line, " ");
        int gma, gmi;

        if (lvec.size() < 3) {
            poll_mode = 1;
        } else if (sscanf(lvec[1].c_str(), "%d.%d", &gma, &gmi) != 2) {
            poll_mode = 1;
        } else {
            if (gma < 2 || (gma == 2 && gmi < 34)) {
                poll_mode = 1;
            }
            // Since GPSD r2368 'O' gives the speed as m/s instead of knots
            if (gma > 2 || (gma == 2 && gmi >= 31)) {
                si_units = 1;
            }
        }

        // Don't use raw for position
        si_raw = 0;

        // If we're still in poll mode 0, write the watcher command.
        // This has been merged into one command because gpsd apparently
        // silently drops the second command sent too quickly
        write_gpsd("J=1,W=1,R=1\n");
        write_gpsd("PAVM\n");

    } else if (poll_mode < 10 && line.substr(0, 7) == "GPSD,P=") {
        // pollable_poll lines
        std::vector<std::string> pollvec = str_tokenize(line, ",");

        if (pollvec.size() < 5) {
            start_read();
            return;
        }

        if (pollvec[1].substr(0, 2) == "P=" && sscanf(pollvec[1].c_str(), "P=%lf %lf", 
                    &(new_location->lat), &(new_location->lon)) != 2) {
            start_read();
            return;
        }

        if (pollvec[4].substr(0, 2) == "M=" && sscanf(pollvec[4].c_str(), "M=%d", &(new_location->fix)) != 1) {
            start_read();
            return;
        }

        if (pollvec[2].substr(0, 2) == "A=" && sscanf(pollvec[2].c_str(), "A=%lf", &(new_location->alt)) != 1)
            set_alt = false;
        else
            set_alt = true;

        if (pollvec[3].substr(0, 2) == "V=" && sscanf(pollvec[3].c_str(), "V=%lf", &(new_location->speed)) != 1) {
        } else  {
            // Convert from knots to kph - unclear if truly knots still but lets hope; this is only in
            // an ancient gpsd
            new_location->speed *= 1.852;
        }

        if (set_alt && new_location->fix < 3)
            new_location->fix = 3;

        if (!set_alt && new_location->fix < 2)
            new_location->fix = 2;

        set_heading = false;
        set_magheading = false;
        set_fix = true;
        set_lat_lon = true;

    } else if (poll_mode < 10 && line.substr(0, 7) == "GPSD,O=") {
        // Look for O= watch lines: tag time ept lat lon alt eph epv track speed climb epd eps
        // epc mode, "?" for a field gpsd doesn't know.  Not NMEA GGA, despite the name; [8] is
        // the track (course over ground).
        std::vector<std::string> ggavec = str_tokenize(line, " ");

        if (ggavec.size() < 15) {
            start_read();
            return;
        }

        // Total fail if we can't get lat/lon/mode
        if (sscanf(ggavec[3].c_str(), "%lf", &(new_location->lat)) != 1) {
            start_read();
            return;
        }

        if (sscanf(ggavec[4].c_str(), "%lf", &(new_location->lon)) != 1) {
            start_read();
            return;
        }

        if (sscanf(ggavec[14].c_str(), "%d", &(new_location->fix)) != 1) {
            start_read();
            return;
        }

        if (sscanf(ggavec[5].c_str(), "%lf", &(new_location->alt)) != 1)
            set_alt = false;
        else
            set_alt = true;

        if (sscanf(ggavec[8].c_str(), "%lf", &(new_location->heading)) != 1)
            set_heading = false;
        else
            set_heading = true;

        if (sscanf(ggavec[9].c_str(), "%lf", &(new_location->speed)) == 1) {
            // Convert from knots to kph
            new_location->speed *= 1.852;
        }

        if (set_alt && new_location->fix < 3)
            new_location->fix = 3;

        if (!set_alt && new_location->fix < 2)
            new_location->fix = 2;


        set_fix = true;
        set_lat_lon = true;
    } else if (poll_mode < 10 && si_raw && line.substr(0, 6) == "$GPGSA") {
        std::vector<std::string> savec = str_tokenize(line, ",");

        if (savec.size() != 18) {
            start_read();
            return;
        }

        if (sscanf(savec[2].c_str(), "%d", &(new_location->fix)) != 1) {
            start_read();
            return;
        }

        set_fix = true;
    } else if (si_raw && line.substr(0, 6) == "$GPVTG") {
        std::vector<std::string> vtvec = str_tokenize(line, ",");

        if (vtvec.size() != 10) {
            start_read();
            return;
        }

        if (sscanf(vtvec[7].c_str(), "%lf", &(new_location->speed)) != 1) {
            start_read();
            return;
        }

        // Convert from knots to kph
        new_location->speed *= 1.852;
    } else if (poll_mode < 10 && si_raw && line.substr(0, 6) == "$GPGGA") {
        std::vector<std::string> gavec = str_tokenize(line, ",");
        int tint;
        float tfloat;

        if (gavec.size() != 15) {
            start_read();
            return;
        }

        if (sscanf(gavec[2].c_str(), "%2d%f", &tint, &tfloat) != 2) {
            start_read();
            return;
        }

        new_location->lat = (float) tint + (tfloat / 60);
        if (gavec[3] == "S")
            new_location->lat *= -1;

        if (sscanf(gavec[4].c_str(), "%3d%f", &tint, &tfloat) != 2) {
            start_read();
            return;
        }

        new_location->lon = (float) tint + (tfloat / 60);
        if (gavec[5] == "W")
            new_location->lon *= -1;

        if (sscanf(gavec[9].c_str(), "%f", &tfloat) != 1) {
            start_read();
            return;
        }

        new_location->alt = tfloat;

        if (new_location->fix < 3)
            new_location->fix = 3;

        set_fix = 3;
        set_alt = true;
        set_lat_lon = true;

    } else {
        start_read();
        return;
    }

    // If we've gotten this far in the parser, we've gotten usable data, even if it's not
    // actionable data (ie status w/ no valid signal is OK, but mangled unparsable nonsense isn't.)
    
    kis_unique_lock<kis_mutex> lk(data_mutex, std::defer_lock, "handle_read");

    lk.lock();

    time_t now_t = time(0);

    last_data_time = now_t;

   //  if (set_lat_lon || (set_lat_lonset_alt || set_speed || set_lat_lon || set_fix || set_heading) {

    // Only use set_lat_lon, we don't want to clobber locations with fragmented 
    // reports with 0x0 as the location!
    if (set_lat_lon) {
		new_location->gps_info_ok = true;

        set_int_gps_signal_time(last_data_time);

        gettimeofday(&(new_location->tv), NULL);

        new_location->gps_id = gps_id;

        if (set_heading) {
            new_location->heading_valid = true;
        } else {
            if (now_t - last_att_heading_time < 2 && new_location != nullptr) {
                // Favor att block heading
                new_location->heading = last_att_heading;
                new_location->heading_valid = true;
            } else if (set_magheading && new_location != nullptr) {
                // Use mag heading if present and no other location
                new_location->heading = new_location->magheading;
                new_location->heading_valid = true;
            } else {
                // Calculate from earlier location
                calc_heading_from(new_location, gps_location, last_heading_time);
            }
        }

        // Sync w/ the tracked fields
        update_locations();

        gps_last_location = gps_location;
        gps_location = new_location;
    }

    lk.unlock();

    if (!quality.empty())
        apply_quality(quality);

    // Initiate another read
    return start_read();
}

bool kis_gps_gpsd_v3::open_gps(std::string in_opts) {
    kis_unique_lock<kis_mutex> lk(gps_mutex, "gps_gpsd_v3 open_gps");

    if (!kis_gps::open_gps(in_opts))
        return false;

    // Make sure we're closed, in case we were open from a previous attempt
    close_impl();

    std::string proto_host;
    std::string proto_port;

    proto_host = fetch_opt("host", source_definition_opts);
    proto_port = fetch_opt("port", source_definition_opts);

    if (proto_host == "") {
        _MSG("(GPS) Expected a host= option for gpsd, none found.", MSGFLAG_ERROR);
        return -1;
    }

    if (proto_port == "") {
        proto_port = "2947";
        _MSG_INFO("(GPS) Defaulting to port 2947 for GPSD, set the port= option if "
                "your gpsd is on a different port");
    }

    host = proto_host;
    port = proto_port;
    where = fmt::format("{}:{}", config_definition_display_option(in_opts, "host", host),
            config_definition_display_option(in_opts, "port", port));

    // Reset the time counter
    last_data_time = time(0);

    // We're not stopped
    stopped = false;

    _MSG_INFO("(GPS) Connecting to GPSD on {}", where);

    lk.unlock();

    resolver.async_resolve(host, port,
            std::bind(&kis_gps_gpsd_v3::start_connect, this,
                std::static_pointer_cast<kis_gps_gpsd_v3>(shared_from_this()),
                boost::asio::placeholders::error,
                boost::asio::placeholders::results));

    return 1;
}

bool kis_gps_gpsd_v3::get_location_valid() {
    kis_lock_guard<kis_mutex> lg(data_mutex);

    if (stopped) {
        return false;
    }

    if (gps_location == nullptr) {
        return false;
    }

    if (gps_location->fix < 2) {
        return false;
    }

    // If a location is older than 10 seconds, it's no good anymore
    if (time(0) - gps_location->tv.tv_sec > 10) {
        return false;
    }

    return true;
}

