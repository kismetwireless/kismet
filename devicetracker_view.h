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

#ifndef __DEVICE_VIEW_H__
#define __DEVICE_VIEW_H__

#include "config.h"

#include <functional>
#include <unordered_map>
#include <vector>

#include "devicetracker_view_walk.h"
#include "uuid.h"
#include "trackedelement.h"
#include "trackedcomponent.h"
#include "devicetracker_component.h"
#include "devicetracker_view_workers.h"
#include "kis_net_beast_httpd.h"

// Common view holder mechanism which handles view endpoints, view filtering, and so on.
//
// Views are optimized for maintaining independent, sorted lists of devices.  For a view to work,
// it requires assisting code in the appropriate areas (such as adding a SSID to a dot11 device).
//
// Views can be populated either by callbacks in the packet stream or by direct calls to
// add_device_direct and addRemoveDirect, depending on how the view population code is written.
//
// Views are best suited to long-term alternate representations of data, such as 'all access points',
// 'all devices of a given phy type', and so on.  The vector-backed system is not well optimized
// for frequent eviction of devices from the view.
//
// Views live under the devices tree in:
// /devices/view/[view id]/...
//
// Main device sorting/filtering/datatables view lives under:
// /devices/view/[view id]/devices.json

class kis_tracked_device;
class device_tracker_view;

// Scoped view lock; views are locked after devices and never held while locking a device
class kis_view_lock {
public:
    kis_view_lock(kis_shared_mutex& m, bool shared) :
        mutex{m},
        shared{shared} {
        if (shared)
            mutex.lock_shared();
        else
            mutex.lock();

        kis_view_locks_held++;
    }

    ~kis_view_lock() {
        kis_view_locks_held--;

        if (shared)
            mutex.unlock_shared();
        else
            mutex.unlock();
    }

    kis_view_lock(const kis_view_lock&) = delete;
    kis_view_lock& operator=(const kis_view_lock&) = delete;

protected:
    kis_shared_mutex& mutex;
    bool shared;
};

class device_tracker_view : public tracker_component {
public:
    // The new device callback is called whenever a new device is created by the devicetracker;
    // it's also called for every device when a new view is created, to perform the initial 
    // population

    // The updated device callback is called whenever a change event occurs.  Change events
    // are triggered by specific code, make sure you've integrated a change trigger for
    // the filtering you're performing.
    // Returning 'false' removes the device from the list.  This is expensive, so 
    // removing devices from filtering should be a relatively rare event
    
    using new_device_cb = std::function<bool (std::shared_ptr<kis_tracked_device_base>)>;
    using updated_device_cb = std::function<bool (std::shared_ptr<kis_tracked_device_base>)>;

    // Primary method; where the ID is the core access of the view
    device_tracker_view(const std::string& in_id, const std::string& in_description,
            new_device_cb in_new_cb, updated_device_cb in_upd_cb);

    // Secondary method, where you can specify alternate paths to access; this is used for 
    // things like the per-source view organized by uuid (/devices/views/by-uuid/[uuid]/...)
    device_tracker_view(const std::string& in_id, const std::string& in_description,
            const std::vector<std::string>& in_aux_path, 
            new_device_cb in_new_cb, updated_device_cb in_upd_cb);

    virtual ~device_tracker_view() { }

    __ProxyGet(view_id, std::string, std::string, view_id);
    __ProxyGet(view_description, std::string, std::string, view_description);
    __ProxyGet(view_indexed, uint8_t, bool, view_indexed);

    // set_present writes the size under the view lock
    uint64_t get_list_sz() {
        kis_view_lock vlk(view_mutex, true);
        return get_tracker_value<uint64_t>(list_sz);
    }

    virtual void pre_serialize() override;
    virtual void post_serialize() override;

    // Do work on the base list of all devices in this view; this makes an immutable copy
    // before performing work
    virtual std::shared_ptr<tracker_element_vector> do_device_work(device_tracker_view_worker& worker);
    // Do read-only work; this MAY NOT modify devices in the worker!
    virtual std::shared_ptr<tracker_element_vector> do_readonly_device_work(device_tracker_view_worker& worker);

    // A copy of the devices in the view, in the order they joined it
    std::shared_ptr<tracker_element_vector> copy_devices();

    // A walk over the view a batch at a time (devicetracker_view_walk.h): copies the devices
    // in up to max_slots slots and moves the cursor past them; false once it's at the end.
    // Devices in the view throughout the walk are copied at least once.
    using walk_cursor = view_walk::cursor<device_key>;
    bool copy_devices_batch(walk_cursor& c, size_t max_slots,
            std::vector<std::shared_ptr<kis_tracked_device_base>>& out);

    // Do work on a specific vector; this does NOT make an immutable copy of the vector.  You
    // must not call this on a vector which can be altered in another thread.
    virtual std::shared_ptr<tracker_element_vector> do_device_work(device_tracker_view_worker& worker,
            std::shared_ptr<tracker_element_vector> vec);
    // Do read-only work; this MAY NOT modify devices in the worker!
    virtual std::shared_ptr<tracker_element_vector> do_readonly_device_work(device_tracker_view_worker& worker,
            std::shared_ptr<tracker_element_vector> vec);

    // Called when a device undergoes a change that might make it eligible for inclusion
    // into a view; Integration with view filtering needs to be added to other locations
    // to activate this.
    virtual void update_device(std::shared_ptr<kis_tracked_device_base> device);

    // Direct calls to views that do not participate in the traditional view population 
    // and are instead directly manipulated by another component (such as the ssidscan system which
    // maintains a view by directly adding target devices)
    virtual void add_device_direct(std::shared_ptr<kis_tracked_device_base> device);
    virtual void remove_device_direct(std::shared_ptr<kis_tracked_device_base> device);

	// Look for an existing device record under read-only shared lock
    std::shared_ptr<kis_tracked_device_base> fetch_device(device_key in_key);

    // Set view to non-indexed so the UI knows not to show it in the primary list
    virtual void set_indexed(bool indexed) {
        kis_view_lock vlk(view_mutex, false);
        view_indexed->set(indexed);
    }

protected:
    std::shared_ptr<device_tracker> devicetracker;

    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("kismet.devices.view.id", "View ID/Endpoint", &view_id);
        register_field("kismet.devices.view.description", "List description", &view_description);
        register_field("kismet.devices.view.size", "Number of devices in list", &list_sz);
        register_field("kismet.devices.view.indexed", "Index view in normal displays", &view_indexed);

        // We don't register device_list as a field because we never want to dump it 
        // un-processed; use the view APIs for managing that
    }

    std::shared_ptr<tracker_element_string> view_id;
    std::shared_ptr<tracker_element_uint8> view_indexed;
    std::shared_ptr<tracker_element_uuid> view_uuid;
    std::shared_ptr<tracker_element_string> view_description;
    std::shared_ptr<tracker_element_uint64> list_sz;

    new_device_cb new_cb;
    updated_device_cb update_cb;

    // Protects device_list, device_presence_map, list_sz and view_indexed; serializing the
    // view holds it shared (pre_serialize)
    kis_shared_mutex view_mutex;

    // Index into each device's view membership bits; views past the device capacity use
    // the presence map under lock
    unsigned int view_index;
    static std::atomic<unsigned int> next_view_index;

    bool tracks_membership_on_device() const {
        return view_index < kis_tracked_device_base::view_membership_capacity;
    }

    // Record membership in both the presence map and the device; caller holds view_mutex
    // exclusively
    void set_present(const std::shared_ptr<kis_tracked_device_base>& device, bool present);
    void set_present_direct(const std::shared_ptr<kis_tracked_device_base>& device, bool present);

    // Main vector of devices.  A device that leaves the view leaves a null slot, so the
    // order holds without moving the rest; the slots are squeezed out once they're a
    // quarter of the list.  Copies of the list must skip nulls.
    std::shared_ptr<tracker_element_vector> device_list;
    size_t list_holes = 0;
    // Index of each device in device_list, and when it joined
    std::unordered_map<device_key, view_walk::place> device_presence_map;
    // Every empty slot squeezed out so far, and the serial of the next device to join, for
    // walks a batch at a time.  After the map, so the members before keep their offsets.
    uint64_t slots_squeezed = 0;
    uint32_t next_join_serial = 1;

    // Only for views whose predicate depends on the device's phy or source list alone.
    bool fixed_membership = false;
    bool track_periodic_changes = false;

    void device_endpoint_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);
    // Devices seen (last_time) or, with modified, changed (mod_time) since a timestamp
    std::shared_ptr<tracker_element> device_time_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con,
            bool modified);

    // Build the URLs
    void register_urls(const std::string& in_id);

    // device_tracker has direct access to protected methods for new devices and purging devices,
    // nobody else should be calling those
    friend class device_tracker;

    // Called when a device is created; this should only be called by devicetracker itself.
    virtual void new_device(std::shared_ptr<kis_tracked_device_base> device);

    // Remove a device from any views; this is called when the devicetracker times out a 
    // device record.
    virtual void remove_device(std::shared_ptr<kis_tracked_device_base> device);

};

#endif

