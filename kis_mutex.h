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

#ifndef __KISMET_MUTEX_H__
#define __KISMET_MUTEX_H__

#include "config.h"

#include <atomic>
#include <chrono>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

#include <limits.h>

#include "fmt.h"

#if defined(__SANITIZE_THREAD__)
#define KIS_TSAN_ANNOTATE 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define KIS_TSAN_ANNOTATE 1
#endif
#endif

#ifdef KIS_TSAN_ANNOTATE
#include <sanitizer/tsan_interface.h>
#endif

#define KIS_THREAD_TIMEOUT      30

template <>struct fmt::formatter<std::thread::id> : fmt::ostream_formatter {};

class kis_mutex : public std::recursive_timed_mutex {
public:
    std::string name;
    bool debug;

    kis_mutex() :
        name{"UNNAMED"}, debug{false} { }
    kis_mutex(const std::string& name) :
        name{name}, debug{false} { }

    kis_mutex(const kis_mutex&) = delete;
    kis_mutex& operator=(const kis_mutex&) = delete;

    ~kis_mutex() = default;

    void set_name(const std::string& name) {
        this->name = name;
    }

    const std::string& get_name() const {
        return name;
    }

    // Track the owning thread so lock ordering can tell a recursive re-lock from a new one
    void lock() {
        std::recursive_timed_mutex::lock();
        note_locked();
    }

    bool try_lock() {
        if (!std::recursive_timed_mutex::try_lock())
            return false;

        note_locked();
        return true;
    }

    template<class Rep, class Period>
    bool try_lock_for(const std::chrono::duration<Rep, Period>& timeout_duration) {
        if (!std::recursive_timed_mutex::try_lock_for(timeout_duration))
            return false;

        note_locked();
        return true;
    }

    template<class Clock, class Duration>
    bool try_lock_until(const std::chrono::time_point<Clock, Duration>& timeout_time) {
        if (!std::recursive_timed_mutex::try_lock_until(timeout_time))
            return false;

        note_locked();
        return true;
    }

    void unlock() {
        if (--depth == 0)
            owner.store(std::thread::id(), std::memory_order_relaxed);

        std::recursive_timed_mutex::unlock();
    }

    // Only the owner writes its own id, so this is exact for the calling thread
    bool owned_by_this_thread() const {
        return owner.load(std::memory_order_relaxed) == std::this_thread::get_id();
    }

    // A pooled object's mutex is a new lock each time the object is reused; tell TSan, or it
    // joins the lock order of every object that lived at this address.  Only while unlocked.
    // libc++'s recursive_timed_mutex (and libstdc++'s without timedlock) has no native_handle();
    // its inner mutex is only held inside lock()/unlock(), so TSan sees no lock order to reset.
    void recycled() {
#if defined(KIS_TSAN_ANNOTATE) && defined(__GLIBCXX__) && _GTHREAD_USE_MUTEX_TIMEDLOCK
        __tsan_mutex_destroy(native_handle(), 0);
        __tsan_mutex_create(native_handle(), 0);
#endif
    }

    // Previous workaround for gcc try_lock_for bugs here, but now we require c++14 so we don't
    // need them

    void lock_shared() {
        throw std::runtime_error("lock_shared called on non-shared mutex");
    }

    bool try_lock_shared() {
        throw std::runtime_error("try_lock_shared called on non-shared mutex");
    }

    template<class Rep, class Period>
    bool try_lock_shared_for(const std::chrono::duration<Rep, Period>& timeout_duration) {
        throw std::runtime_error("try_lock_shared_for called on non-shared mutex");
    }

    template<class Clock, class Duration>
    bool try_lock_shared_until(const std::chrono::time_point<Clock, Duration>& timeout_time) {
        throw std::runtime_error("try_lock_shared_until called on non-shared mutex");
    }

    void unlock_shared() {
        throw std::runtime_error("unlock_shared called on non-shared mutex");
    }

protected:
    void note_locked() {
        if (depth++ == 0)
            owner.store(std::this_thread::get_id(), std::memory_order_relaxed);
    }

    std::atomic<std::thread::id> owner{};

    // Only modified by the thread holding the lock
    unsigned int depth{0};
};

class kis_shared_mutex {
private:
    std::shared_timed_mutex mutex;

public:
    std::string name;
    bool debug;

    kis_shared_mutex() :
        name{"UNNAMED"}, debug{false} { }
    kis_shared_mutex(const std::string& name) :
        name{name}, debug{false} { }

    kis_shared_mutex(const kis_shared_mutex&) = delete;
    kis_shared_mutex& operator=(const kis_shared_mutex&) = delete;

    ~kis_shared_mutex() = default;

    void set_name(const std::string& name) {
        this->name = name;
    }

    const std::string& get_name() const {
        return name;
    }

    void lock() {
        mutex.lock();
    }

    bool try_lock() {
        return mutex.try_lock();
    }

    template<class Rep, class Period>
    bool try_lock_for(const std::chrono::duration<Rep, Period>& timeout_duration) {
        return mutex.try_lock_for(timeout_duration);
    }

    template<class Clock, class Duration>
    bool try_lock_until(const std::chrono::time_point<Clock, Duration>& timeout_time) {
        return mutex.try_lock_until(timeout_time);
    }

    void unlock() {
        return mutex.unlock();
    }

    void lock_shared() {
        mutex.lock_shared();
    }

    bool try_lock_shared() {
        return mutex.try_lock_shared();
    }

    template<class Rep, class Period>
    bool try_lock_shared_for(const std::chrono::duration<Rep, Period>& timeout_duration) {
        return mutex.try_lock_shared_for(timeout_duration);
    }

    template<class Clock, class Duration>
    bool try_lock_shared_until(const std::chrono::time_point<Clock, Duration>& timeout_time) {
        return mutex.try_lock_shared_until(timeout_time);
    }

    void unlock_shared() {
        return mutex.unlock_shared();
    }
};

// A reader/writer mutex a thread may lock again while it holds it: shared or exclusive
// requests nest inside an exclusive hold, and shared requests inside a shared one, so
// nested serializers and accessors called under the lock are safe.  Upgrading a shared
// hold to exclusive can't be done and throws.
//
// Writers go first: a waiting writer holds the gate, so new readers queue behind it and
// a steady stream of readers can't starve it.  Never wait for one of these while holding
// another one, in any mode, or two threads can deadlock against two waiting writers.
class kis_recursive_shared_mutex {
public:
    std::string name;
    bool debug;

    kis_recursive_shared_mutex() :
        name{"UNNAMED"}, debug{false} { }
    kis_recursive_shared_mutex(const std::string& in_name) :
        name{in_name}, debug{false} { }

    kis_recursive_shared_mutex(const kis_recursive_shared_mutex&) = delete;
    kis_recursive_shared_mutex& operator=(const kis_recursive_shared_mutex&) = delete;

    ~kis_recursive_shared_mutex() = default;

    void set_name(const std::string& in_name) {
        name = in_name;
    }

    const std::string& get_name() const {
        return name;
    }

    void lock() {
        auto h = held();

        if (h != nullptr) {
            if (h->shared) {
                const auto e = fmt::format("invalid use: thread {} attempted to upgrade shared lock {} "
                        "to exclusive", std::this_thread::get_id(), name);
                throw std::runtime_error(e);
            }

            h->depth++;
            return;
        }

        writers_waiting.fetch_add(1);
        {
            std::lock_guard<std::mutex> g(gate);
            mutex.lock();
        }
        writers_waiting.fetch_sub(1);

        held_locks.push_back({this, 1, false});
    }

    void unlock() {
        release();
    }

    void lock_shared() {
        auto h = held();

        if (h != nullptr) {
            h->depth++;
            return;
        }

        // Queue behind a waiting writer; without one, skip the gate
        if (writers_waiting.load() != 0) {
            std::lock_guard<std::mutex> g(gate);
        }

        mutex.lock_shared();

        held_locks.push_back({this, 1, true});
    }

    void unlock_shared() {
        release();
    }

    bool owned_by_this_thread() const {
        return held() != nullptr;
    }

protected:
    struct held_entry {
        const kis_recursive_shared_mutex *mutex;
        unsigned int depth;
        bool shared;
    };

    // The locks of this type the current thread holds, rarely more than one or two
    static inline thread_local std::vector<held_entry> held_locks;

    held_entry *held() const {
        for (auto& e : held_locks) {
            if (e.mutex == this)
                return &e;
        }

        return nullptr;
    }

    void release() {
        for (auto i = held_locks.begin(); i != held_locks.end(); ++i) {
            if (i->mutex != this)
                continue;

            if (--i->depth == 0) {
                const bool shared = i->shared;
                held_locks.erase(i);

                if (shared)
                    mutex.unlock_shared();
                else
                    mutex.unlock();
            }

            return;
        }

        const auto e = fmt::format("invalid use: thread {} attempted to unlock {} which it does "
                "not hold", std::this_thread::get_id(), name);
        throw std::runtime_error(e);
    }

    std::atomic<unsigned int> writers_waiting{0};
    std::mutex gate;
    std::shared_mutex mutex;
};

namespace kismet {
    typedef struct { } retain_lock_t;
    constexpr retain_lock_t retain_lock;

    typedef struct { } shared_lock_t;
    constexpr shared_lock_t shared_lock;
}

template<class M>
class kis_lock_guard {
public:
    kis_lock_guard(M& m, std::string_view op = "UNKNOWN") :
        mutex{m},
        retain{false} {
            if (mutex.debug)
                fmt::print(stderr, "DEBUG: locking {} op {}\n", mutex.name, op);

            mutex.lock();
        }

    kis_lock_guard(M& m, std::adopt_lock_t t, std::string_view op = "UNKNOWN") :
        mutex{m},
        retain{false} { }

    kis_lock_guard(M& m, kismet::retain_lock_t t, std::string_view op = "UNKNOWN") :
        mutex{m},
        retain{true} {
            if (mutex.debug)
                fmt::print(stderr, "DEBUG: locking {} op {}\n", mutex.name, op);

            mutex.lock();
        }

    kis_lock_guard(const kis_lock_guard&) = delete;
    kis_lock_guard& operator=(const kis_lock_guard&) = delete;

    ~kis_lock_guard() {
        if (!retain) {
            mutex.unlock();
        }
    }

protected:
    M& mutex;
    bool retain;
};

template<class M>
class kis_unique_lock {
public:
    kis_unique_lock(M& m, std::string_view op) :
        mutex{m} {
            if (mutex.debug)
                fmt::print(stderr, "locking {} op {}\n", mutex.name, op);

            mutex.lock();
            locked = true;
        }

    kis_unique_lock(M& m, std::defer_lock_t t, std::string_view op = "UNKNOWN") :
        mutex{m},
        locked{false} { }

    kis_unique_lock(M& m, std::adopt_lock_t, std::string_view op = "UNKNOWN") :
        mutex{m},
        locked{true} { }

    kis_unique_lock(const kis_unique_lock&) = delete;
    kis_unique_lock& operator=(const kis_unique_lock&) = delete;

    ~kis_unique_lock() {
        if (locked)
            mutex.unlock();
    }

    void lock(std::string_view op = "UNKNOWN") {
        if (locked) {
            const auto e = fmt::format("invalid use: thread {} attempted to lock "
                    "unique lock {} when already locked for {}", 
                    std::this_thread::get_id(), mutex.get_name(), op);
            throw std::runtime_error(e);
        }

        if (mutex.debug)
            fmt::print(stderr, "DEBUG: locking {} op {}\n", mutex.name, op);

        mutex.lock();
        locked = true;

    }

    bool try_lock(std::string_view op = "UNKNOWN") {
        if (locked) {
            const auto e = fmt::format("invalid use: thread {} attempted to try_lock "
                    "unique lock {} when already locked for {}", 
                    std::this_thread::get_id(), mutex.get_name(), op);
            throw std::runtime_error(e);
        }

        // auto r = mutex.try_lock_for(std::chrono::seconds(KIS_THREAD_TIMEOUT));
        auto r = mutex.try_lock();
        locked = r;

        return r;
    }

    void unlock() {
        if (!locked) {
            const auto e = fmt::format("invalid use:  thread{} attempted to unlock "
                    "unique lock {} when not locked", std::this_thread::get_id(), 
                    mutex.get_name());
            throw std::runtime_error(e);
        }

        mutex.unlock();
        locked = false;
    }

protected:
    M& mutex;
    bool locked{false};
};

template<class M>
class kis_shared_lock {
public:
    kis_shared_lock(M& m, std::string_view op) :
        mutex{m} {
            mutex.lock_shared();
            locked = true;
        }

    kis_shared_lock(M& m, std::defer_lock_t t, std::string_view op = "UNKNOWN") :
        mutex{m},
        locked{false} { }

    kis_shared_lock(M& m, std::adopt_lock_t, std::string_view op = "UNKNOWN") :
        mutex{m},
        locked{true} { }

    kis_shared_lock(const kis_shared_lock&) = delete;
    kis_shared_lock& operator=(const kis_shared_lock&) = delete;

    ~kis_shared_lock() {
        if (locked)
            mutex.unlock_shared();
    }

    void lock(std::string_view op = "UNKNOWN") {
        if (locked) {
            const auto e = fmt::format("invalid use: thread {} attempted to lock "
                    "unique lock {} when already locked for {}", 
                    std::this_thread::get_id(), mutex.get_name(), op);
            throw std::runtime_error(e);
        }
        mutex.lock_shared();
        locked = true;

    }

    void unlock() {
        if (!locked) {
            const auto e = fmt::format("unvalid use:  thread{} attempted to unlock "
                    "unique lock {} when not locked", std::this_thread::get_id(), 
                    mutex.get_name());
            throw std::runtime_error(e);
        }

        mutex.unlock_shared();
        locked = false;
    }

protected:
    M& mutex;
    bool locked{false};
};

// The lock an accessor takes to read: shared on a kis_recursive_shared_mutex, exclusive on
// any other mutex
template<class M>
using kis_read_lock = std::conditional_t<std::is_same_v<M, kis_recursive_shared_mutex>,
      kis_shared_lock<M>, kis_lock_guard<M>>;

#endif

