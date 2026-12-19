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

#ifndef __LOGTRACKER_H__
#define __LOGTRACKER_H__

#include "config.h"

#include <atomic>
#include <memory>

#include "globalregistry.h"
#include "kis_mutex.h"
#include "log_disk_util.h"
#include "trackedelement.h"
#include "devicetracker_component.h"
#include "streamtracker.h"

class kis_logfile_builder;
typedef std::shared_ptr<kis_logfile_builder> shared_log_builder;

class kis_logfile;
typedef std::shared_ptr<kis_logfile> shared_logfile;

class log_disk_monitor;

// Logfile builders are responsible for telling the logging tracker what sort of 
// log we are, the type and default name, if we're a singleton log that can't have multiple
// simultaneous instances, how to actually instantiate the log, and various other
// attributes
class kis_logfile_builder : public tracker_component {
public:
    kis_logfile_builder() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    kis_logfile_builder(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    kis_logfile_builder(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
        initialize();
    }

    virtual ~kis_logfile_builder() { };

    virtual uint32_t get_signature() const override {
        return adler32_checksum("kis_logfile_builder");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>();
        r->set_id(this->get_id());
        return r;
    }

    // Take a shared_ptr reference to ourselves from the caller, because we can't 
    // consistently get a universal shared_ptr to 'this'
    virtual shared_logfile build_logfile(shared_log_builder) {
        return NULL;
    }

    virtual void initialize() { };

    __Proxy(log_class, std::string, std::string, std::string, log_class);
    __Proxy(log_name, std::string, std::string, std::string, log_name);
    __Proxy(stream, uint8_t, bool, bool, stream_log);
    __Proxy(singleton, uint8_t, bool, bool, singleton);
    __Proxy(log_description, std::string, std::string, std::string, description);

protected:
    virtual void register_fields() override {
        tracker_component::register_fields();

        auto self_id = 
            Globalreg::globalreg->entrytracker->register_field("kismet.log.type_driver",
                tracker_element_factory<tracker_element_map>(),
                "logfile driver");

        set_id(self_id);

        register_field("kismet.logfile.type.class", "class/type", &log_class);
        register_field("kismet.logfile.type.name", "base type name", &log_name);
        register_field("kismet.logfile.type.stream", "continual streaming", &stream_log);
        register_field("kismet.logfile.type.singleton", 
                "single-instance of log type permitted", &singleton);
        register_field("kismet.logfile.type.description", "base description", &description);
    }

    std::shared_ptr<tracker_element_string> log_class;
    std::shared_ptr<tracker_element_string> log_name;
    std::shared_ptr<tracker_element_uint8> stream_log;
    std::shared_ptr<tracker_element_uint8> singleton;
    std::shared_ptr<tracker_element_string> description;
};

// Logfiles written to disk can be 'block' logs (like the device log), or they can be
// streaming logs (like gps or pcapng streams); 
class kis_logfile : public tracker_component, public streaming_agent, 
    public std::enable_shared_from_this<kis_logfile> {
public:
    kis_logfile() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
    }

    kis_logfile(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
    }

    kis_logfile(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    kis_logfile(shared_log_builder in_builder) :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
        builder = in_builder;

        if (builder != nullptr)
            insert(builder);

        uuid luuid;
        luuid.generate_random_time_uuid();
        set_int_log_uuid(luuid);
    }

    // We don't implement a field cloner because we always have to get created by
    // injecting a builder

    virtual ~kis_logfile() { 
        kis_lock_guard<kis_mutex> lk(log_mutex, "~kis_logfile");

        if (builder != NULL && builder->get_stream()) {
            std::shared_ptr<stream_tracker> streamtracker = 
                Globalreg::fetch_mandatory_global_as<stream_tracker>("STREAMTRACKER");

            streamtracker->remove_streamer(get_stream_id());
        }
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("kis_logfile");
    }

    virtual bool open_log(const std::string& in_template, const std::string& in_path) { 
        kis_lock_guard<kis_mutex> lk(log_mutex, "logfile open_log");

        set_int_log_path(in_path);
        set_int_log_template(in_template);
        set_int_log_open(false);

        return false; 
    }

    virtual void close_log() { 
        kis_lock_guard<kis_mutex> lk(log_mutex, "logfile close_log");

        set_int_log_open(false);
    }

    // Start a new file soon, as a size or time limit would.  Returns false with the reason
    // in err when this log can't: it isn't open, its type doesn't start new files, or its
    // template has no %i to number them.
    virtual bool request_rotate(std::string& err) {
        err = "this log type can't start a new file";
        return false;
    }

    // Published once a log file is complete and closed: when a size or time limit or a
    // rotate request starts the next file, and when the log is closed.  A kismetdb file a
    // pcapng download is still reading is finished when that download ends.
    // kismet.logfile.wal_left is 1 when a kismetdb file was still open in another program
    // and its -wal file (path + "-wal") holds part of it; keep the two together.
    static std::string event_log_finished() {
        return "LOG_FINISHED";
    }

    // A template that can name another file
    static bool template_numbers_files(const std::string& in_template) {
        return in_template.find("%i") != std::string::npos ||
            in_template.find("%I") != std::string::npos;
    }

    __ProxyPrivSplit(log_uuid, uuid, uuid, uuid, log_uuid);
    __ProxyTrackable(builder, kis_logfile_builder, builder);
    // The path and open state change on a log's own writer path (rotation) while the disk
    // monitor reads them; path_mutex is a leaf, nothing else is taken under it
    __ProxyPrivSplitM(log_path, std::string, std::string, std::string, log_path, path_mutex);
    __ProxyPrivSplit(log_template, std::string, std::string, std::string, log_template);
    __ProxyPrivSplitM(log_open, uint8_t, bool, bool, log_open, path_mutex);
    __ProxyPrivSplit(log_desc, std::string, std::string, std::string, log_description);

    // The files this log writes and the directories whose free space it uses, for the disk
    // space monitor; called with no lock held
    virtual log_disk_footprint get_disk_footprint() {
        return log_disk_default_footprint(get_log_path());
    }

    virtual void pre_serialize() override {
        tracker_component::pre_serialize();
        log_rotate_overdue->set(rotate_overdue_since.load());

        const auto moved = path_moved_since();
        log_moved_since->set(moved);
        log_error->set(moved != 0 ? moved_error : "");
    }

protected:
    static constexpr const char *moved_error =
        "the file at this path was moved, replaced or removed while Kismet was writing it, "
        "and isn't this log; Kismet keeps logging to its own file under its new name";

    // When the file at log_path was found to no longer be this log's (unix time), 0 while it
    // is; serialized as kismet.logfile.moved_since, with the reason in kismet.logfile.error.
    // Called while serializing, so it takes no lock that serializing a log record could hold.
    virtual uint64_t path_moved_since() const {
        return 0;
    }

    // When the next file was due but held up (unix time), 0 when it isn't; serialized as
    // kismet.logfile.rotate_overdue_since
    std::atomic<uint64_t> rotate_overdue_since{0};

    // Publish event_log_finished for a file, with the log's uuid while it was written (a
    // kismetdb log takes the uuid of each new file), its path and why it ended: "size",
    // "duration", "api" or "close"
    void publish_log_finished(const uuid& in_log_uuid, const std::string& in_path,
            const std::string& in_reason, bool in_wal_left = false);

    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("kismet.logfile.uuid", "unique log id", &log_uuid);
        register_field("kismet.logfile.description", "log description", &log_description);
        register_field("kismet.logfile.path", "filesystem path to log", &log_path);
        register_field("kismet.logfile.template", "log name template", &log_template);
        register_field("kismet.logfile.open", "log is currently open", &log_open);
        register_field("kismet.logfile.rotate_overdue_since",
                "when the next file was due but held up (unix time), 0 when it isn't",
                &log_rotate_overdue);
        register_field("kismet.logfile.moved_since",
                "when the file at the log path was found moved or replaced and no longer this "
                "log (unix time), 0 when it isn't", &log_moved_since);
        register_field("kismet.logfile.error", "why the log isn't working as it should, empty "
                "when it is", &log_error);

    }

    // Builder/prototype that made us
    shared_log_builder builder;

    kis_mutex log_mutex;
    kis_mutex path_mutex{"kis_logfile path"};

    std::shared_ptr<tracker_element_uuid> log_uuid;
    std::shared_ptr<tracker_element_string> log_description;
    std::shared_ptr<tracker_element_string> log_path;
    std::shared_ptr<tracker_element_uint8> log_open;
    std::shared_ptr<tracker_element_string> log_template;
    std::shared_ptr<tracker_element_uint64> log_rotate_overdue;
    std::shared_ptr<tracker_element_uint64> log_moved_since;
    std::shared_ptr<tracker_element_string> log_error;
};

class log_tracker : public tracker_component, public lifetime_global, public deferred_startup, 
    public std::enable_shared_from_this<log_tracker> {
public:
    static std::string global_name() { return "LOGTRACKER"; }

    static std::shared_ptr<log_tracker> create_logtracker() {
        std::shared_ptr<log_tracker> mon(new log_tracker());
        Globalreg::globalreg->register_lifetime_global(mon);
        Globalreg::globalreg->register_deferred_global(mon);
        Globalreg::globalreg->insert_global(global_name(), mon);
        return mon;
    }

    virtual void trigger_deferred_startup() override;
    virtual void trigger_deferred_shutdown() override;

    // Register a log type
    int register_log(shared_log_builder in_builder);

    // Expand a template
    std::string expand_template(const std::string& in_template, const std::string& log_class);

    // Open a log
    shared_logfile open_log(std::string in_class);
    shared_logfile open_log(shared_log_builder in_builder);
    shared_logfile open_log(std::string in_class, std::string in_title);
    shared_logfile open_log(shared_log_builder in_builder, std::string in_title);

    // close a log
    int close_log(shared_logfile in_logfile);

    static void usage(const char *argv0);
private:
    log_tracker();

public:
    virtual ~log_tracker();

    __ProxyPrivSplit(logging_enabled, uint8_t, bool, bool, logging_enabled);
    __ProxyPrivSplit(log_title, std::string, std::string, std::string, log_title);
    __ProxyPrivSplit(log_prefix, std::string, std::string, std::string, log_prefix);
    __ProxyPrivSplit(log_template, std::string, std::string, std::string, log_template);

    // Held while the log list and log records are read or changed
    kis_mutex& get_tracker_mutex() { return tracker_mutex; }

protected:
    virtual void register_fields() override;
    virtual void reserve_fields(std::shared_ptr<tracker_element_map> e) override;

    // Files and directories of the open logs, and the log prefix while logging is on
    log_disk_footprint open_logs_footprint();

    kis_mutex tracker_mutex;

    std::shared_ptr<log_disk_monitor> disk_monitor;

    std::shared_ptr<stream_tracker> streamtracker;

    // Vector of prototypes
    std::shared_ptr<tracker_element_vector> logproto_vec;
    int logproto_entry_id;

    // Vector of logs
    std::shared_ptr<tracker_element_vector> logfile_vec;
    int logfile_entry_id;

    // Various global config items common to all
    std::shared_ptr<tracker_element_uint8> logging_enabled;
    std::shared_ptr<tracker_element_string> log_title;
    std::shared_ptr<tracker_element_string> log_prefix;
    std::shared_ptr<tracker_element_string> log_template;

    std::shared_ptr<tracker_element_vector> log_types_vec;
};

#endif
    

