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

#ifndef __OBJECTPOOL_H__
#define __OBJECTPOOL_H__ 

#include <cstddef>

#include <functional>
#include <iterator>
#include <memory>
#include <new>
#include <mutex>
#include <utility>
#include <vector>

// An object built in place and never destroyed, for function-local statics that other threads
// can still use while static destructors run at exit.  What it owns stays reachable, so leak
// checkers don't report it.
template <class T>
class kis_no_destroy {
public:
    template <typename... Args>
    explicit kis_no_destroy(Args&&... args) {
        ::new (static_cast<void *>(storage_)) T(std::forward<Args>(args)...);
    }

    kis_no_destroy(const kis_no_destroy&) = delete;
    kis_no_destroy& operator=(const kis_no_destroy&) = delete;

    T& get() noexcept { return *std::launder(reinterpret_cast<T *>(storage_)); }
    T *operator->() noexcept { return &get(); }

private:
    alignas(T) unsigned char storage_[sizeof(T)] = {};
};

template <class T>
class shared_object_pool {
private:
    using reset_fn = std::function<void (T*)>;

    // A return already in progress must keep the free list alive until after reset.
    // A later return can just destroy the object once the pool is gone.
    struct pool_state {
        pool_state(size_t limit, reset_fn reset) :
            max_sz{limit}, resetter{std::move(reset)} { }

        void add(std::unique_ptr<T> obj) {
            std::lock_guard<std::recursive_mutex> lk(mutex);
            if (max_sz == 0 || objects.size() < max_sz)
                objects.push_back(std::move(obj));
        }

        // A pooled object's destructor, or a resetter's copy or destructor, can reenter the
        // pool.  The mutex is recursive, and resets and pooled object destruction run outside
        // it, so a reentry never lands in the middle of a free list update.
        std::recursive_mutex mutex;
        std::vector<std::unique_ptr<T>> objects;
        size_t max_sz;
        reset_fn resetter;
    };

    struct pool_deleter {
        std::weak_ptr<pool_state> pool;

        void operator()(T *ptr) const noexcept {
            std::unique_ptr<T> obj{ptr};
            auto owner = pool.lock();
            if (!owner)
                return;

            try {
                reset_fn reset;
                {
                    std::lock_guard<std::recursive_mutex> lk(owner->mutex);
                    reset = owner->resetter;
                }

                reset(obj.get());
                owner->add(std::move(obj));
            } catch (...) {
                // A failed reset or allocation discards the object.
            }
        }
    };

public:
    using ptr_type = std::unique_ptr<T, pool_deleter>;

    shared_object_pool() : shared_object_pool(0) { }

    shared_object_pool(size_t maxsz) :
        shared_object_pool(maxsz, [](T*) {}) { }

    shared_object_pool(size_t maxsz, reset_fn reset) :
        state{std::make_shared<pool_state>(maxsz, std::move(reset))} { }

    shared_object_pool(const shared_object_pool&) = delete;
    shared_object_pool& operator=(const shared_object_pool&) = delete;
    virtual ~shared_object_pool() = default;

    void set_max(size_t sz) {
        std::lock_guard<std::recursive_mutex> lk(state->mutex);
        state->max_sz = sz;
    }

    void set_reset(reset_fn reset) {
        std::lock_guard<std::recursive_mutex> lk(state->mutex);
        state->resetter.swap(reset);
    }

    void add(std::unique_ptr<T> t) {
        state->add(std::move(t));
    }

    void reduce(size_t sz) {
        std::vector<std::unique_ptr<T>> excess;
        {
            std::lock_guard<std::recursive_mutex> lk(state->mutex);
            if (state->objects.size() <= sz)
                return;

            const auto keep = state->objects.begin() + static_cast<std::ptrdiff_t>(sz);
            excess.assign(std::make_move_iterator(keep), std::make_move_iterator(state->objects.end()));
            state->objects.erase(keep, state->objects.end());
        }
    }

    ptr_type acquire() {
        std::unique_ptr<T> obj;
        {
            std::lock_guard<std::recursive_mutex> lk(state->mutex);
            if (!state->objects.empty()) {
                obj = std::move(state->objects.back());
                state->objects.pop_back();
            }
        }

        if (!obj)
            obj = std::make_unique<T>();
        return ptr_type{obj.release(), pool_deleter{state}};
    }

    bool empty() const {
        return size() == 0;
    }

    size_t size() const {
        std::lock_guard<std::recursive_mutex> lk(state->mutex);
        return state->objects.size();
    }

private:
    std::shared_ptr<pool_state> state;
};

#endif /* ifndef OBJECTPOOL_H */

