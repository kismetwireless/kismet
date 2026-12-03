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

#define KISMET_SERVER

#include "version.h"

#include "backward_wrapper.h"
#include "console_tui.h"

#include <cstdlib>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <vector>

#ifdef HAVE_OPENSSL
#include <openssl/crypto.h>
#endif

#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <getopt.h>
#include <stdlib.h>
#include <signal.h>
#include <pwd.h>
#include <string>
#include <vector>
#include <sstream>

#include <sys/resource.h>

#include "util.h"

#include "globalregistry.h"

#include "configfile.h"
#include "messagebus.h"

#include "plugintracker.h"

#include "kis_dlt_ppi.h"
#include "kis_dlt_radiotap.h"
#include "kis_dlt_btle_radio.h"
#include "kis_dlt_loratap.h"

#include "kis_dissector_ipdata.h"

#include "dlttracker.h"
#include "antennatracker.h"
#include "kis_datasource.h"
#include "datasourcetracker.h"

#include "datasource_pcapfile.h"
#include "datasource_kismetdb.h"
#include "datasource_linux_wifi.h"
#include "datasource_linux_bluetooth.h"
#include "datasource_openbsd_wifi.h"
#include "datasource_osx_corewlan_wifi.h"
#include "datasource_rtl433.h"
#include "datasource_rtladsb.h"
#include "datasource_rtlais.h"
#include "datasource_rtlaisadsb.h"
#include "datasource_freaklabs_zigbee.h"
#include "datasource_zigbee900.h"
#include "datasource_nrf_mousejack.h"
#include "datasource_ti_cc_2540.h"
#include "datasource_nrf_51822.h"
#include "datasource_nrf_52840.h"
#include "datasource_ubertooth_one.h"
#include "datasource_nxp_kw41z.h"
#include "datasource_ti_cc_2531.h"
#include "datasource_rz_killerbee.h"
#include "datasource_virtual.h"
#include "datasource_dot11_scan.h"
#include "datasource_bluetooth_scan.h"
#include "datasource_bladerf_wiphy.h"
#include "datasource_hak5_wifi_coconut.h"
#include "datasource_usbwifi.h"
#include "datasource_mm8108.h"
#include "datasource_mqtt.h"
#include "datasource_radview.h"
#include "datasource_radiacode.h"
#include "datasource_antsdr_droneid.h"
#include "datasource_catsniffer_zigbee.h"
#include "datasource_sniffle_ble.h"
#include "datasource_wired.h"
#include "datasource_wch_ble_analyzer_pro.h"
#include "datasource_cell_at.h"
#include "datasource_cell_diag.h"
#include "datasource_cell_qmi.h"
#include "datasource_lorapipe.h"

#include "logtracker.h"
#include "kis_ppilogfile.h"
#include "kis_databaselogfile.h"
#include "kis_pcapng_ring_logfile.h"
#include "kis_pcapnglogfile.h"
#include "kis_wiglecsvlogfile.h"

#include "timetracker.h"
#include "alertracker.h"

#include "kis_net_beast_httpd.h"

#include "system_monitor.h"
#include "channeltracker_v3.h"
#include "kis_httpd_registry.h"
#include "messagebus_restclient.h"
#include "streamtracker.h"
#include "eventbus.h"

#include "gpstracker.h"

#include "devicetracker.h"
#include "device_alerts.h"
#include "device_rules.h"
#include "range_tracker.h"
#include "entity_tracker.h"

#include "phy_80211.h"
#include "phy_802154.h"
#include "phy_adsb.h"
#include "phy_ais.h"
#include "phy_bluetooth.h"
#include "phy_btle.h"
#include "phy_meter.h"
#include "phy_nrf_mousejack.h"
#include "phy_ant.h"
#include "phy_meshtastic.h"
#include "phy_meshcore.h"
#include "phy_radiation.h"
#include "phy_cell.h"
#include "phy_ethernet.h"
#include "phy_sensor.h"
#include "phy_uav_drone.h"
#include "phy_zwave.h"

#include "ipctracker_v2.h"
#include "manuf.h"
#include "bluetooth_ids.h"
#include "entrytracker.h"
#include "json_adapter.h"

#ifdef HAVE_LIBMOSQUITTO
#include <mosquitto.h>
#endif

#ifndef exec_name
char *exec_name;
#endif

// Daemonize?
int daemonize = 0;

bool wrapper = true;

// Plugins?
int plugins = 1;

// One of our few globals in this file
int glob_linewrap = 1;
// Set by main once started, read by the eventbus thread
std::atomic<int> glob_silent{0};

// Filled by the eventbus thread, printed by main at shutdown
std::mutex fatal_msg_mutex;
std::list<std::string> fatal_msg_queue;

void print_fatal_messages() {
    std::list<std::string> msgs;

    {
        std::lock_guard<std::mutex> lk(fatal_msg_mutex);
        msgs = fatal_msg_queue;
    }

    for (const auto& m : msgs) {
        if (glob_linewrap)
            fprintf(stderr, "%s", in_line_wrap(m, 7, 80).c_str());
        else
            fprintf(stderr, "%s\n", m.c_str());
    }
}

const char *config_base = "kismet.conf";
const char *pid_base = "kismet_server.pid";

// Some globals for command line options
char *configfile = NULL;

int packnum = 0, localdropnum = 0;

// Ultimate registry of global components
global_registry *globalregistry = NULL;

// Threads running the shared io context; joined at shutdown before the globals go
std::vector<std::thread> io_threads;

void SpindownKismet() {
    // Give the terminal back before the shutdown messages
    console_tui::stop();

	// Spin down streams
	auto streamtracker = Globalreg::fetch_global_as<stream_tracker>();
	if (streamtracker != nullptr)
		streamtracker->cancel_streams();
	
    // Shut down the webserver first
    auto httpd = Globalreg::fetch_global_as<kis_net_beast_httpd>();
    if (httpd != nullptr)
        httpd->stop_httpd();

    auto devicetracker =
        Globalreg::fetch_global_as<device_tracker>();
    if (devicetracker != NULL) {
        devicetracker->databaselog_write_devices();
    }

    // shutdown everything
    globalregistry->shutdown_deferred();
    globalregistry->spindown = 1;

    // When draining, the log tracker normally drained and stopped the packet threads
    // above, and this is a no-op; stop them here regardless before the globals go
    auto packetchain = Globalreg::fetch_global_as<packet_chain>();
    if (packetchain != nullptr)
        packetchain->drain_and_stop();

    // Start a short shutdown cycle for 2 seconds
    if (daemonize == 0)
        fprintf(stderr, "\n*** KISMET IS SHUTTING DOWN ***\n");

    Globalreg::globalreg->io.stop();

    // A handler still running, or a thread still exiting, would race the globals being
    // deleted and the process's exit handlers (such as OpenSSL freeing per-thread state)
    for (auto& t : io_threads) {
        if (t.joinable() && t.get_id() != std::this_thread::get_id())
            t.join();
    }

    // Be noisy
    if (globalregistry->fatal_condition) {
        fprintf(stderr, "\n*** KISMET HAS ENCOUNTERED A FATAL ERROR AND CANNOT "
                "CONTINUE.  ***\n");
    }

    fprintf(stderr, "Shutting down plugins...\n");
    std::shared_ptr<plugin_tracker> plugintracker =
        Globalreg::fetch_global_as<plugin_tracker>(globalregistry, "PLUGINTRACKER");
    if (plugintracker != NULL)
        plugintracker->shutdown_plugins();

    // Dump fatal errors again
    print_fatal_messages();

    if (daemonize == 0) {
        fprintf(stderr, "WARNING: Kismet changes the configuration of network devices.\n"
                "         In most cases you will need to restart networking for\n"
                "         your interface (varies per distribution and OS), but \n"
                "         typically one of:\n"
                "         sudo service networking restart\n"
                "         sudo /etc/init.d/networking restart\n"
                "         or\n"
                "         nmcli device set [device] managed true\n"
                "\n");

        fprintf(stderr, "Kismet exiting.\n");
    }

    globalregistry->delete_lifetime_globals();

    globalregistry->complete = true;

    // Send a kick to unlock our service thread
    kill(getpid(), SIGTERM);

    if (globalregistry->signal_service_thread.joinable())
        globalregistry->signal_service_thread.join();

    exit(globalregistry->fatal_condition ? 1 : 0);
}

int usage(char *argv) {
    printf("usage: %s [OPTION]\n", argv);
    printf("Nearly all of these options are run-time overrides for values in the\n"
           "kismet.conf configuration file.  Permanent changes should be made to\n"
           "the configuration file.\n");

    printf(" *** Generic Options ***\n");
    printf(" -v, --version                Show version\n"
           " -h  --help                   Display this help message\n"
           "     --no-console-wrapper     Disable server console wrapper\n"
           "     --no-ncurses-wrapper     Disable server console wrapper\n"
           "     --no-ncurses             Disable server console wrapper\n"
           "     --enable-ncurses         Enable the server console wrapper even if\n"
           "                              enable_ncurses=false in the config\n"
           "     --debug                  Disable the console wrapper and the crash\n"
           "                              handling functions, for debugging\n"
           " -c <datasource>              Use the specified datasource\n"
           " -f, --config-file <file>     Use alternate configuration file\n"
           "     --no-line-wrap           Turn off linewrapping of output\n"
           "                              (for grep, speed, etc)\n"
           " -s, --silent                 Turn off stdout output after setup phase\n"
           "     --daemonize              Spawn detached in the background\n"
           "     --no-plugins             Do not load plugins\n"
           "     --homedir <path>         Use an alternate path as the home \n"
           "                               directory instead of the user entry\n"
           "     --confdir <path>         Use an alternate path as the base \n"
           "                               config directory instead of the default \n"
           "                               set at compile time\n"
           "     --datadir <path>         Use an alternate path as the data\n"
           "                               directory instead of the default set at \n"
           "                               compile time.\n"
           "     --override <flavor>      Load an alternate configuration override \n"
           "                               from {confdir}/kismet_{flavor}.conf\n"
           "                               or as a specific override file.\n"
           );

    log_tracker::usage(argv);

    for (std::vector<global_registry::usage_func>::iterator i = 
            globalregistry->usage_func_vec.begin();
            i != globalregistry->usage_func_vec.end(); ++i) {
        (*i)(argv);
    }

    exit(1);
}

// Libbackward termination handler
std::mutex backward_dump_mutex;
void TerminationHandler() {
    signal(SIGKILL, SIG_DFL);
    signal(SIGQUIT, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGABRT, SIG_DFL);
    signal(SIGCHLD, SIG_DFL);
    signal(SIGSEGV, SIG_DFL);

    backward_dump_mutex.lock();

    std::exception_ptr exc = std::current_exception();
    std::exception last_exception;

    try {
        if (exc) {
            std::rethrow_exception(exc);
        }
    } catch(const std::exception& e) {
        last_exception = e;
        std::cout << "Uncaught exception \"" << e.what() << "\"\n";
    }

#ifndef DISABLE_BACKWARD
    using namespace backward;
    StackTrace st; st.load_here(32);
    Printer p; p.print(st);
#endif

    std::cout << "Uncaught exception \"" << last_exception.what() << "\"\n";

    backward_dump_mutex.unlock();

    std::abort();
}

// Load a UUID
void Load_Kismet_UUID(global_registry *globalreg) {
    // Look for a global override
    uuid confuuid(globalreg->kismet_config->fetch_opt("server_uuid"));

    if (!confuuid.error) {
        _MSG("Setting server UUID " + confuuid.uuid_to_string() + " from kismet.conf "
                "(or included file)", MSGFLAG_INFO);
        globalreg->server_uuid->set(confuuid);
        globalreg->server_uuid_hash = confuuid.hash;
        return;
    }

    // Make a custom config
    auto config_dir_path = 
        globalreg->kismet_config->fetch_opt_path("configdir", "%h/.kismet/");

    auto uuidconfpath = fmt::format("{}/kismet_server_id.conf", config_dir_path);

    config_file uuidconf;
    uuidconf.parse_config_silent(uuidconfpath.c_str());

    // Look for a saved uuid
    confuuid = uuid(uuidconf.fetch_opt("server_uuid"));
    if (confuuid.error) {
        confuuid.generate_time_uuid((uint8_t *) "KISMET");
        _MSG("Generated server UUID " + confuuid.uuid_to_string() + " and storing in " +
                uuidconfpath, MSGFLAG_INFO);
        uuidconf.set_opt("server_uuid", confuuid.uuid_to_string(), true);
        uuidconf.save_config(uuidconfpath.c_str());
    }

    _MSG_INFO("Setting server UUID {}", confuuid.uuid_to_string());
    globalreg->server_uuid->set(confuuid);
    globalreg->server_uuid_hash = confuuid.hash;
}

static sigset_t core_signal_mask;
void signal_thread_handler() {
    int sig_caught;
    int r;

    while (!Globalreg::globalreg->complete) {
        r = sigwait(&core_signal_mask, &sig_caught);

        if (r != 0) {
            fprintf(stderr, "ERROR - Failure waiting for signal in signal service thread: %s\n", strerror(errno));
            Globalreg::globalreg->fatal_condition = true;
            Globalreg::globalreg->spindown = true;
            break;
        }

        switch (sig_caught) {
            case SIGSEGV:
                // Print termination if we can and bail
                TerminationHandler();
                exit(-11);
                break;

            case SIGINT:
            case SIGTERM:
            case SIGHUP:
            case SIGQUIT:
                // All of these are indicators it's time to shut down
                Globalreg::globalreg->spindown = true;
                break;

            case SIGPIPE:
                // We ignore sigpipes
                break;

            case SIGCHLD:
                // Flag that we need to do a waitpid to reap child processes
                Globalreg::globalreg->reap_child_procs = true;
                break;
        }
    }

    fprintf(stderr, "EXITING: Signal service thread complete.\n");
    // Globalreg::globalreg->fatal_condition = true;
    Globalreg::globalreg->spindown = true;
    Globalreg::globalreg->complete = true;
}

int main(int argc, char *argv[], char *envp[]) {
    exec_name = argv[0];

#if defined(HAVE_OPENSSL) && defined(OPENSSL_INIT_NO_ATEXIT)
    // OpenSSL's exit handler frees state other threads may still be using, so the
    // process leaves that to the OS; this has to come before any other OpenSSL call
    OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT, nullptr);
#endif
    std::string configfilename;
    bool confdir_set = false;
    config_file *conf;
    int option_idx = 0;
    global_registry *globalreg;

    bool debug_mode = false;

    // Console wrapper from the command line; -1 follows enable_ncurses in the config.
    // Debug and daemon mode always disable it.
    int cli_wrapper = -1;
    bool wrapper_forced_off = false;

    static struct option wrapper_longopt[] = {
        { "no-ncurses-wrapper", no_argument, 0, 'w' },
        { "no-console-wrapper", no_argument, 0, 'w' },
        { "no-ncurses", no_argument, 0, 'w' },
        { "enable-ncurses", no_argument, 0, 'e' },
        { "daemonize", no_argument, 0, 'D' },
        { "debug", no_argument, 0, 'd' },
        { 0, 0, 0, 0 }
    };

    // Reset the options index
    optind = 0;
    option_idx = 0;
    opterr = 0;

    while (1) {
        int r = getopt_long(argc, argv, "-", wrapper_longopt, &option_idx);
        if (r < 0) break;

        if (r == 'w') {
            cli_wrapper = 0;
        } else if (r == 'e') {
            cli_wrapper = 1;
        } else if (r == 'd') {
            debug_mode = true;
            wrapper_forced_off = true;
        } else if (r == 'D') {
            wrapper_forced_off = true;
        }
    }

    if (wrapper_forced_off || cli_wrapper == 0) {
        wrapper = false;
        glob_linewrap = false;
    }

    optind = 0;
    option_idx = 0;

    // Timer for silence
    int local_silent = 0;

    // Set a backtrace on C++ terminate errors
    if (!debug_mode) {
#ifndef DISABLE_BACKWARD
        kis_install_crash_signals();

        // Catch C++ exceptions and print a stacktrace
        std::set_terminate(&TerminationHandler);
#endif
        /*
        signal(SIGSEGV, SegVHandler);
        */
    }

    // Build the globalregistry
    Globalreg::globalreg = new global_registry;
    globalregistry = Globalreg::globalreg;
    globalreg = globalregistry;

    Globalreg::n_tracked_fields = 0;
    Globalreg::n_tracked_components = 0;

    // Block all signals across all threads, then set up a signal handling service thread
    // to deal with them
    sigemptyset(&core_signal_mask);

    // Don't mask int and quit if we're in debug mode
    if (!debug_mode) {
        sigaddset(&core_signal_mask, SIGINT);
        sigaddset(&core_signal_mask, SIGQUIT);
    }
    
    sigaddset(&core_signal_mask, SIGTERM);
    sigaddset(&core_signal_mask, SIGHUP);
    sigaddset(&core_signal_mask, SIGQUIT);
    sigaddset(&core_signal_mask, SIGCHLD);
    sigaddset(&core_signal_mask, SIGSEGV);
    sigaddset(&core_signal_mask, SIGPIPE);

    // Set thread mask for all new threads
    pthread_sigmask(SIG_BLOCK, &core_signal_mask, nullptr);

    // Fill in base globalreg elements
    globalregistry->version_major = VERSION_MAJOR;
    globalregistry->version_minor = VERSION_MINOR;
    globalregistry->version_tiny = VERSION_TINY;
    globalregistry->version_git_rev = VERSION_GIT_COMMIT;
    globalregistry->build_date = VERSION_BUILD_TIME;

    // Copy for modules
    globalregistry->argc = argc;
    globalregistry->argv = argv;
    globalregistry->envp = envp;

    // Set up usage functions
    globalregistry->RegisterUsageFunc(device_tracker::usage);

    const int nlwc = globalregistry->getopt_long_num++;
    const int dwc = globalregistry->getopt_long_num++;
    const int npwc = globalregistry->getopt_long_num++;
    const int hdwc = globalregistry->getopt_long_num++;
    const int cdwc = globalregistry->getopt_long_num++;
    const int ddwc = globalregistry->getopt_long_num++;
    const int ovwc = globalregistry->getopt_long_num++;

    std::string override_fname;

    // Standard getopt parse run
    static struct option main_longopt[] = {
        { "version", no_argument, 0, 'v' },
        { "config-file", required_argument, 0, 'f' },
        { "no-line-wrap", no_argument, 0, nlwc },
        { "silent", no_argument, 0, 's' },
        { "help", no_argument, 0, 'h' },
        { "daemonize", no_argument, 0, dwc },
        { "no-plugins", no_argument, 0, npwc },
        { "homedir", required_argument, 0, hdwc },
        { "confdir", required_argument, 0, cdwc },
        { "datadir", required_argument, 0, ddwc },
        { "override", required_argument, 0, ovwc },
        { 0, 0, 0, 0 }
    };

    // Reset the options index
    optind = 0;
    option_idx = 0;

    // Turn off the getopt error reporting
    opterr = 0;

    while (1) {
        int r = getopt_long(argc, argv, 
                            "-f:sp:hv", 
                            main_longopt, &option_idx);
        if (r < 0) break;

        if (r == 'v') {
            printf("Kismet %s.%s.%s-%s\n", VERSION_MAJOR, VERSION_MINOR, VERSION_TINY, VERSION_GIT_COMMIT);
            exit(1);
        } else if (r == 'h') {
            usage(argv[0]);
            exit(1);
        } else if (r == 'f') {
            configfilename = std::string(optarg);
        } else if (r == nlwc) {
            glob_linewrap = 0;
        } else if (r == 's') {
            local_silent = 1;
        } else if (r == dwc) {
            daemonize = 1;
            local_silent = 1;
        } else if (r == npwc) {
            plugins = 0;
        } else if (r == hdwc) {
            globalregistry->homepath = std::string(optarg);
        } else if (r == cdwc) {
            globalregistry->etc_dir = std::string(optarg);
            confdir_set = true;
        } else if (r == ddwc) {
            globalregistry->data_dir = std::string(optarg);
        } else if (r == ovwc) {
            override_fname = std::string(optarg);
        }
    }

    if (daemonize) {
        int pid = fork();
        if (pid < 0) {
            fprintf(stderr, "FATAL: Unable to fork child process: %s\n",
              strerror(errno));
            exit(1);
        } else if (pid > 0) {
            fprintf(stderr, "Silencing output and entering daemon mode...\n");
            exit(0);
        }
    }

    // Launch signal catching thread that bypasses the block.  This has to happen after
    // daemonizing: fork() only copies the calling thread, so a thread started before it
    // doesn't exist in the daemon, which then never sees SIGTERM, SIGINT or SIGHUP
    Globalreg::globalreg->signal_service_thread = std::thread(signal_thread_handler);

    // Entrytracker needs to be allocated before almost everything else, anything which
    // handles serializable data needs it
    auto entrytracker = entry_tracker::create_entrytracker();

    // Allocate the globalreg uuid as soon as we have the entrytracker
    globalreg->server_uuid = 
        globalreg->entrytracker->register_and_get_field_as<tracker_element_uuid>("kismet.server.uuid",
                tracker_element_factory<tracker_element_uuid>(),
                "unique server UUID");

    // Make the timetracker
    auto timetracker = time_tracker::create_timetracker();

	// Create the event bus used by inter-code comms
	auto eventbus = event_bus::create_eventbus();

    // First order - create our message bus and our client for outputting
    auto messagebus = message_bus::create_messagebus();
    globalreg->messagebus = messagebus;

    auto msg_listener_id = 
        eventbus->register_listener(message_bus::event_message(), 
                [](std::shared_ptr<eventbus_event> evt) {

                auto msg_k = evt->get_event_content()->find(message_bus::event_message());
                if (msg_k == evt->get_event_content()->end())
                    return;

                auto msg = std::static_pointer_cast<tracked_message>(msg_k->second);

                if (msg->get_flags() & MSGFLAG_FATAL) {
                    std::lock_guard<std::mutex> lk(fatal_msg_mutex);
                    fatal_msg_queue.push_back(fmt::format("FATAL - {}", msg->get_message()));

                    if (fatal_msg_queue.size() > 50)
                        fatal_msg_queue.pop_front();
                    }

                // The console display shows messages itself once it's running
                console_tui::add_message(msg->get_flags(), msg->get_message());

                if (glob_silent || console_tui::active())
                    return;

                if ((msg->get_flags() & MSGFLAG_DEBUG)) {
                    if (glob_linewrap)
                        fprintf(stdout, "%s", in_line_wrap("DEBUG: " + msg->get_message(), 7, 75).c_str());
                    else
                        fprintf(stdout, "DEBUG: %s\n", msg->get_message().c_str());
                    } else if ((msg->get_flags() & MSGFLAG_LOCAL)) {
                        if (glob_linewrap)
                            fprintf(stdout, "%s", in_line_wrap("LOCAL: " + msg->get_message(), 7, 75).c_str());
                        else
                            fprintf(stdout, "LOCAL: %s\n", msg->get_message().c_str());
                    } else if ((msg->get_flags() & MSGFLAG_INFO)) {
                        if (glob_linewrap)
                            fprintf(stdout, "%s", in_line_wrap("INFO: " + msg->get_message(), 6, 75).c_str());
                        else
                            fprintf(stdout, "INFO: %s\n", msg->get_message().c_str());
                    } else if ((msg->get_flags() & MSGFLAG_ERROR)) {
                        if (glob_linewrap)
                            fprintf(stdout, "%s", in_line_wrap("ERROR: " + msg->get_message(), 7, 75).c_str());
                        else
                            fprintf(stdout, "ERROR: %s\n", msg->get_message().c_str());
                    } else if ((msg->get_flags() & MSGFLAG_ALERT)) {
                        if (glob_linewrap)
                            fprintf(stdout, "%s", in_line_wrap("ALERT: " + msg->get_message(), 7, 75).c_str());
                        else
                            fprintf(stdout, "ALERT: %s\n", msg->get_message().c_str());
                    } else if ((msg->get_flags() & MSGFLAG_FATAL)) {
                        /* These now get printed out as a priority dump to stderr in the messagebus itself
                         * to make sure we don't have fatal events caught up in the queue during an abort;
                         * don't print them here.
                         */
                        /*
                        if (glob_linewrap)
                            fprintf(stderr, "%s", in_line_wrap("FATAL: " + msg->get_message(), 7, 75).c_str());
                        else
                            fprintf(stderr, "FATAL: %s\n", msg->get_message().c_str());
                        */
                    }

                    fflush(stdout);
                    fflush(stderr);
                });

    // Open, initial parse, and assign the config file
    // --confdir, then $KISMET_CONF, picks the directory for kismet.conf and the
    // files it includes, unless -f names a config file
    if (!confdir_set && getenv("KISMET_CONF") != NULL)
        globalregistry->etc_dir = std::string(getenv("KISMET_CONF"));

    if (configfilename == "")
        configfilename = fmt::format("{}/{}", globalregistry->etc_dir, config_base);

    conf = new config_file;

    if (override_fname.length() > 0) {
        struct stat sbuf;
        if (stat(override_fname.c_str(), &sbuf) == 0) {
            _MSG_INFO("Adding config override {}", override_fname);
            conf->set_final_override(override_fname);
        } else {
            auto override_fpath = 
                conf->expand_log_path(fmt::format("%E/kismet_{}.conf", override_fname), "", "", 0, 1);

            if (stat(override_fpath.c_str(), &sbuf) != 0) {
                _MSG_FATAL("Could not find override option '{}' as a file or in the Kismet config directory as '{}'.",
                        override_fname, override_fpath);
                exit(1);
            }

            _MSG_INFO("Adding config override {}", override_fpath);
            conf->set_final_override(override_fpath);
        }
    }

    if (conf->parse_config(configfilename) < 0) {
        exit(1);
    }
    globalregistry->kismet_config = conf;

    // The config can disable the console wrapper unless the command line picked; this
    // has to be read before the wrapper changes the screen
    if (wrapper && cli_wrapper < 0 && !conf->fetch_opt_bool("enable_ncurses", true)) {
        wrapper = false;
        glob_linewrap = false;
    }

    struct stat fstat;
    std::string configdir;

    if (conf->fetch_opt("configdir") != "") {
        configdir = conf->expand_log_path(conf->fetch_opt("configdir"), "", "", 0, 1);
    } else {
        _MSG("No 'configdir' option in the config file; make sure that the "
                "Kismet config files are installed and up to date.", MSGFLAG_FATAL);
        SpindownKismet();
    }

    auto etcdir = 
        globalreg->kismet_config->expand_log_path("%E", "", "", 0, 1);
    setenv("KISMET_ETC", etcdir.c_str(), 1);

    if (stat(configdir.c_str(), &fstat) == -1) {
        _MSG_INFO("Local config and cache directory '{}' does not exist; creating it.", configdir);
        if (mkdir(configdir.c_str(), S_IRUSR | S_IWUSR | S_IXUSR) < 0) {
            _MSG_FATAL("Could not create config and cache directory '{}': {}",
                    configdir, strerror(errno));
            SpindownKismet();
        }
    } else if (! S_ISDIR(fstat.st_mode)) {
        _MSG_FATAL("Local config and cache directory '{}' exists, but is a file (or otherwise not "
                "a directory)", configdir);
        SpindownKismet();
    }

    // The console status display, on a terminal
    if (wrapper && !daemonize)
        console_tui::start();

    Load_Kismet_UUID(globalregistry);

    // Set up ulimits if we define any
    std::string limits = globalregistry->kismet_config->fetch_opt("ulimit_mbytes");
    if (limits != "") {
        long limitb;
        if (sscanf(limits.c_str(), "%ld", &limitb) != 1) {
            fprintf(stderr, "WARNING:  Could not parse byte value from ulimit_mbytes\n");
        } else {
            limitb = limitb * 1024 * 1024;

            struct rlimit limit;
            limit.rlim_max = limitb;
            limit.rlim_cur = limitb;

            if (setrlimit(RLIMIT_DATA, &limit) != 0) {
                fprintf(stderr, "WARNING:  Could not set memory limit to %sMb: %s\n",
                        limits.c_str(), strerror(errno));
            } else {
                fprintf(stderr, "INFO: Set Kismet memory limit to %sMb\n", limits.c_str());
            }
        }
    }

    // HTTP BLOCK
    // Create the HTTPD server, it needs to exist before most things
    auto beast = kis_net_beast_httpd::create_httpd();

    if (globalregistry->fatal_condition) 
        SpindownKismet();

    // Create the manuf db
    globalregistry->manufdb = new kis_manuf();
    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Bluetooth company and UUID names
    kis_bt_manuf::create_bt_manuf();
    kis_bt_oid::create_bt_oid();

    // Base serializers
    entrytracker->register_serializer("json", std::make_shared<json_adapter::serializer>());
    entrytracker->register_serializer("tjson", std::make_shared<translated_adapter::serializer>());
    entrytracker->register_serializer("ekjson", std::make_shared<ek_json_adapter::serializer>());
    entrytracker->register_serializer("itjson", std::make_shared<it_json_adapter::serializer>());
    entrytracker->register_serializer("prettyjson", std::make_shared<pretty_json_adapter::serializer>());

    entrytracker->register_serializer("jcmd", std::make_shared<json_adapter::serializer>());
    entrytracker->register_serializer("cmd", std::make_shared<json_adapter::serializer>());

    if (daemonize) {
        // remove messagebus clients so we stop printing
        eventbus->remove_listener(msg_listener_id);
    }

    if (conf->fetch_opt("servername") == "") {
        char hostname[64];
        if (gethostname(hostname, 64) < 0)
            globalregistry->servername = "Kismet";
        else
            globalregistry->servername = std::string(hostname);
    } else {
        globalregistry->servername = munge_to_printable(conf->fetch_opt("servername"));
    }

#ifdef HAVE_LIBMOSQUITTO
    // If we have mqtt, initialize the library 
    mosquitto_lib_init();
#endif

    // Create the IPC handler
    ipc_tracker_v2::create_ipctracker();

    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Create the stream tracking
    stream_tracker::create_streamtracker();

    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Add the messagebus REST interface
    rest_message_client::create_messageclient();

    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Add module registry
    kis_httpd_registry::create_http_registry();

    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Create the packet chain
    auto packetchain = packet_chain::create_packetchain();

    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Create the DLT tracker
    auto dlttracker = dlt_tracker::create_dltt();

    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Create antenna mapper
    auto anttracker = antenna_tracker::create_at();

    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Add the datasource tracker
    auto datasourcetracker = datasource_tracker::create_dst();

    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Create the alert tracker
    auto alertracker = alert_tracker::create_alertracker();

    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Create the device tracker
    auto devicetracker = device_tracker::create_device_tracker();

    // Link alerts to the devices they name
    device_alert_linker::create_device_alert_linker();

    // Add channel tracking
    // channel_tracker_v2::create_channeltracker();
	channel_tracker_v3::create_channeltracker();

    if (globalregistry->fatal_condition)
        SpindownKismet();

    // Register the DLT handlers
    kis_dlt_ppi::create_dlt();
    kis_dlt_radiotap::create_dlt();
    kis_dlt_btle_radio::create_dlt();
    kis_dlt_loratap::create_dlt();

    auto ipdissector = kis_dissector_ip_data::create_dissector_ip_data();

    // Register the base PHYs
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_80211_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_sensor_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new Kis_Zwave_Phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_bluetooth_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_uav_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new Kis_Mousejack_Phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_btle_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_meter_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_adsb_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_ais_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_802154_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_radiation_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_cellular_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_meshtastic_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_meshcore_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_ant_phy()));
    devicetracker->register_phy_handler(dynamic_cast<kis_phy_handler *>(new kis_ethernet_phy()));

    if (globalregistry->fatal_condition) 
        SpindownKismet();

    kis_webhooks::create_webhooks();
    device_rules::create_device_rules();
    range_tracker::create_range_tracker();
    // After the phys it links records of
    entity_tracker::create_entity_tracker();

    // Add the datasources
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_pcapfile_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_kismetdb_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_linux_wifi_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_linux_bluetooth_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_openbsd_wifi_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_osx_corewlan_wifi_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_rtl433_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_rtladsb_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_rtlais_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_rtlaisadsb_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_freaklabs_zigbee_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_zigbee900_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_nrf_mousejack_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_ticc2540_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_nrf51822_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_ubertooth_one_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_nxpkw41z_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_nrf52840_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_rzkillerbee_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_ticc2531_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_bladerf_wiphy_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_hak5_wifi_coconut_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_usbwifi_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_mm8108_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_mqtt_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_radview_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_radiacode_usb_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_antsdr_droneid_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_catsniffer_zigbee_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_sniffle_ble_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_wch_ble_pro_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_cell_at_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_cell_diag_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_cell_qmi_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_lorapipe_builder()));
    datasourcetracker->register_datasource(shared_datasource_builder(new datasource_wired_builder()));

    // Virtual sources get a special meta-builder
    datasource_virtual_builder::create_virtualbuilder();

    // Create the database logger as a global because it's a special case
    kis_database_logfile::create_kisdatabaselog();

    auto logtracker = 
        log_tracker::create_logtracker();

    logtracker->register_log(shared_log_builder(new ppi_logfile_builder()));
    logtracker->register_log(shared_log_builder(new kis_database_logfile_builder()));
    logtracker->register_log(shared_log_builder(new pcapng_logfile_builder()));
    logtracker->register_log(shared_log_builder(new pcapng_ring_logfile_builder()));
	logtracker->register_log(shared_log_builder(new wiglecsv_logfile_builder()));

	// Create the scan-only handlers
	dot11_scan_source::create_dot11_scan_source();
    bluetooth_scan_source::create_bluetooth_scan_source();

    std::shared_ptr<plugin_tracker> plugintracker;

    // The server announce protocol was removed; old configs may still enable it
    if (globalregistry->kismet_config->fetch_opt_bool("server_announce", false))
        _MSG_ERROR("server_announce is no longer supported and is ignored.  Remote capture "
                "tools connect to the server with --connect host:port.");

    // Start the plugin handler
    if (plugins) {
        plugintracker = plugin_tracker::create_plugintracker();
    } else {
        globalregistry->messagebus->inject_message(
            "Plugins disabled on the command line, plugins will NOT be loaded...",
            MSGFLAG_INFO);
    }


    // Create the GPS components
    gps_tracker::create_gpsmanager();

    // Add system monitor 
    Systemmonitor::create_systemmonitor();

    // Start up any code that needs everything to be loaded
    globalregistry->start_deferred();

    if (globalregistry->fatal_condition) {
        _MSG_FATAL("Fatal error encountered during startup.");
        SpindownKismet();
    }

    // Set the global silence now that we're set up
    glob_silent = local_silent;

    // Load alerts from the config
    auto config_alerts = Globalreg::globalreg->kismet_config->fetch_opt_vec("load_alert");

    for (const auto& a : config_alerts) {
        header_value_config hc(a);

        if (hc.get_raw().length() == 0)
            continue;

        alertracker->raise_one_shot(hc.get_header(), "SYSTEM", kis_alert_severity::critical,
                hc.get_raw(), -1);
    }

    // Complain about running as root
    if (getuid() == 0) {
        alertracker->define_alert("ROOTUSER", sat_second, 1, sat_second, 1);
        auto userref = alertracker->activate_configured_alert("ROOTUSER",
                "SYSTEM", kis_alert_severity::high,
                "Kismet is running as root; this is less secure than running Kismet "
                "as an unprivileged user and installing it as suidroot.  Please consult "
                "the Kismet README for more information about securely installing Kismet. "
                "If you're starting Kismet on boot via systemd, be sure to use "
                "'systemctl edit kismet.service' to configure the user.");
        alertracker->raise_alert(userref, NULL, mac_addr(), mac_addr(), mac_addr(), mac_addr(), "",
                "Kismet is running as root; this is less secure.  If you are running "
                "Kismet at boot via systemd, make sure to use `systemctl edit kismet.service` to "
                "change the user.  For more information, see the Kismet README for setting up "
                "Kismet with minimal privileges.");
    }
    
    _MSG("Starting Kismet web server...", MSGFLAG_INFO);
    Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>()->start_httpd();

    if (globalreg->fatal_condition) {
        SpindownKismet();
    }

    // Throttle info messages after startup
    messagebus->set_info_throttle(25);

    // Start the main timer thread
    timetracker->spawn_timetracker_thread();

    // Start the packetchain
    packetchain->start_processing();

    // Initiate the IO threads
    io_threads.reserve(Globalreg::globalreg->n_io_threads);
    for (auto i = Globalreg::globalreg->n_io_threads - 1; i > 0; i--) {
        io_threads.emplace_back([i] () {
                thread_set_process_name(fmt::format("IO {}", i));
                Globalreg::globalreg->io.run();
                });
    }

    // Activate plugins at the end
    if (plugintracker != nullptr) {
        plugintracker->scan_plugins();
        plugintracker->activate_plugins();

        if (globalregistry->fatal_condition) {
            _MSG_FATAL("Failure activating Kismet plugins, make sure that all your plugins "
                    "are built against the same version of Kismet.");
            SpindownKismet();
        }

        // finalize any plugins which were waiting for other code to load
        plugintracker->finalize_plugins();
    }

    // Plugin device rules build in now that every plugin has registered its fields; this
    // also reports rule disables that match nothing
    Globalreg::fetch_mandatory_global_as<device_rules>()->plugins_loaded();

    // Everything is loaded and nothing is captured yet; what devices and sources cost is
    // measured from here
    Globalreg::fetch_mandatory_global_as<Systemmonitor>()->record_startup_memory();

    // Open the configured sources only now, so a source can use a type a plugin registered
    Globalreg::fetch_mandatory_global_as<datasource_tracker>()->launch_configured_sources();


    while (true) {
        if (Globalreg::globalreg->spindown || Globalreg::globalreg->fatal_condition) 
            SpindownKismet();

        usleep(500000);
    }

    for (auto& t : io_threads) {
        if (t.joinable())
            t.join();
    }

#ifdef HAVE_LIBMOSQUITTO
    mosquitto_lib_cleanup();
#endif

}

