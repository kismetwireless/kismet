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

#ifndef __FUTURE_CHAINBUF_H__
#define __FUTURE_CHAINBUF_H__ 

#include "config.h"

#include <chrono>
#include <sstream>
#include <stdexcept>
#include <string>
#include <mutex>
#include <future>
#include <list>

#include <stdlib.h>
#include <string.h>

#include "messagebus.h"

// Future chainbuf, based on stringbuf
// Provides an inter-thread feeder/consumer model with locking based on futures
//
// Can be operated in stream (default) mode where it can be fed from a 
// std::ostream or similar, or in packet mode (set_packet()) where it operates
// in a packetized mode where each chunk is either allocated or reserved directly.
//
// Once in packet mode it can not be set to stream mode
//
// Offers two blocking interfaces:
// wait() - waits until data is *present in the buffer*, should be called by the consumer
// wait_write() - waits until the buffer *has flushed data*, should be called by a producer
//  looking to throttle size buffer size.
//
// Once cancelled, stream writes throw cancelled_error; a std::ostream turns that into
// badbit, or passes it on when its exceptions() include badbit, which lets a long
// serialize to a consumer that has gone away stop part way.
class future_chainbuf : public std::stringbuf {
public:
    class cancelled_error : public std::runtime_error {
    public:
        cancelled_error() :
            std::runtime_error{"stream cancelled"} { }
    };

protected:
    class data_chunk {
    public:
        data_chunk(size_t sz):
            sz_{sz},
            start_{0},
            end_{0} {
            chunk_ = std::shared_ptr<char>(new char[sz], std::default_delete<char[]>());
        }

        data_chunk(std::shared_ptr<char> data, size_t sz) :
            chunk_{data},
            sz_{sz},
            start_{0},
            end_{sz} { }

        ~data_chunk() { }

        size_t write(const char *data, size_t len) {
            size_t write_sz = std::min(sz_ - end_, len);

            if (write_sz == 0)
                return len;

            memcpy(chunk_.get() + end_, data, write_sz);
            end_ += write_sz;

            return write_sz;
        }

        size_t consume(size_t len) {
            size_t consume_sz = std::min(end_ - start_, len);

            start_ += consume_sz;

            return consume_sz;
        }

        char *content() {
            return chunk_.get() + start_;
        }

        bool exhausted() const {
            return sz_ == end_ && end_ == start_;
        }

        size_t available() const {
            return sz_ - end_;
        }

        size_t used() const {
            return end_ - start_;
        }

        void recycle() {
            start_ = end_ = 0;
        }

        std::shared_ptr<char> chunk_;
        size_t sz_;
        size_t start_, end_;
    };

public:
    // std::stringbuf can start with a small put area of its own (libc++ uses its inline
    // string buffer); single characters written with sputc() would land there and never
    // reach the chain, so clear it to route every write through xsputn() / overflow()
    future_chainbuf() :
        chunk_sz_{4096},
        sync_sz_{4096},
        total_sz_{0},
        waiting_{false},
        write_waiting_{false},
        complete_{false},
        cancel_{false},
        packet_{false} {
        setp(nullptr, nullptr);
    }

    future_chainbuf(size_t chunk_sz, size_t sync_sz = 1024) :
        chunk_sz_{chunk_sz},
        sync_sz_{sync_sz},
        total_sz_{0},
        waiting_{false},
        write_waiting_{false},
        complete_{false},
        cancel_{false},
        packet_{false} {
        setp(nullptr, nullptr);
    }

    ~future_chainbuf() {
        cancel();

        for (auto c : chunk_list_) {
            delete c;
        }
    }

    size_t get(char **data) {
        const std::lock_guard<std::recursive_mutex> lock(mutex_);

        if (total_sz_ == 0 || chunk_list_.size() == 0) {
            *data = nullptr;
            return 0;
        }

        data_chunk *target = chunk_list_.front();
        *data = target->content();
        return target->used();
    }

    void consume(size_t sz) {
        const std::lock_guard<std::recursive_mutex> lock(mutex_);

        if (chunk_list_.size() == 0)
            return;

        data_chunk *target = chunk_list_.front();

        size_t consumed_sz = 0;

        while (consumed_sz < sz && consumed_sz < total_sz_) {
            size_t consumed_chunk_sz;

            consumed_chunk_sz = target->consume(sz);
            consumed_sz += consumed_chunk_sz;

            if (target->exhausted()) {
                if (chunk_list_.size() == 1) {
                    if (packet_) {
                        chunk_list_.pop_front();
                        delete target;
                        target = nullptr;
                    } else {
                        target->recycle();
                    }

                    break;
                } else {
                    chunk_list_.pop_front();
                    delete target;
                    target = chunk_list_.front();
                }
            }
        }

        if (consumed_sz > total_sz_)
            total_sz_ = 0;
        else
            total_sz_-= consumed_sz;

        notify_write_locked();
    }

    void put_data(const char *data, size_t sz) {
        const std::lock_guard<std::recursive_mutex> lock(mutex_);

        // Don't even try if we're shut down
        if (!running())
            return;

        if (packet_)
            throw std::runtime_error("can't put char* in packet mode");

        data_chunk *target;

        if (chunk_list_.size() != 0) {
            target = chunk_list_.back();
        } else {
            target = new data_chunk(chunk_sz_);
            chunk_list_.push_back(target);
        }

        size_t written_sz = 0;

        while (written_sz < sz) {
            size_t written_chunk_sz;

            written_chunk_sz = target->write(data + written_sz, sz - written_sz);
            written_sz += written_chunk_sz;

            if (target->available() == 0) {
                target = new data_chunk(chunk_sz_);
                chunk_list_.push_back(target);
            }
        }

        total_sz_ += sz;

        if (total_sz_ > sync_sz_)
            notify_locked();
    }

    // Secondary put_data that takes a shared buffer pointer and directly applies it
    // without a copy
    void put_data(std::shared_ptr<char> data, size_t sz) {
        const std::lock_guard<std::recursive_mutex> lock(mutex_);

        // Don't even try
        if (!running())
            return;

        if (packet_) {
            data_chunk *target = new data_chunk(data, sz);
            chunk_list_.push_back(target);
            total_sz_ += sz;

            notify_locked();

            return;
        }

        data_chunk *target;

        if (chunk_list_.size() != 0) {
            target = chunk_list_.back();
        } else {
            target = new data_chunk(chunk_sz_);
            chunk_list_.push_back(target);
        }

        size_t written_sz = 0;

        while (written_sz < sz) {
            size_t written_chunk_sz;

            written_chunk_sz = target->write(data.get() + written_sz, sz - written_sz);
            written_sz += written_chunk_sz;

            if (target->available() == 0) {
                target = new data_chunk(chunk_sz_);
                chunk_list_.push_back(target);
            }
        }

        total_sz_ += sz;

        if (total_sz_ > sync_sz_)
            notify_locked();
    }

    virtual std::streamsize xsputn(const char_type *s, std::streamsize n) override {
        if (packet_)
            throw std::runtime_error("cannot use stream methods in packet mode");

        if (cancel_)
            throw cancelled_error();

        // put_data wakes the consumer once enough data is buffered
        put_data(s, n);

        return n;
    }

    virtual int_type overflow(int_type ch) override {
        if (packet_)
            throw std::runtime_error("cannot use stream methods in packet mode");

        if (traits_type::eq_int_type(ch, traits_type::eof()))
            return traits_type::not_eof(ch);

        if (cancel_)
            throw cancelled_error();

        const char c = traits_type::to_char_type(ch);
        put_data(&c, 1);

        return ch;
    }

    int sync() override {
        const std::lock_guard<std::recursive_mutex> lock(mutex_);
        notify_locked();
        return 1;
    }

    bool running() const {
        return (!complete_ && !cancel_);
    }

    // The consumer gave up, such as an http client that went away
    bool cancelled() const {
        return cancel_;
    }

    size_t size() {
        const std::lock_guard<std::recursive_mutex> lock(mutex_);
        return total_sz_;
    }

    void reset() {
        const std::lock_guard<std::recursive_mutex> lock(mutex_);

        if (waiting_)
            throw std::runtime_error("reset futurechainbuf while waiting");

        for (auto c : chunk_list_)
            delete c;
        chunk_list_.clear();
        chunk_list_.push_front(new data_chunk(chunk_sz_));

        total_sz_ = 0;
        complete_ = false;
        cancel_ = false;
        waiting_ = false;
    }

    void cancel() {
        const std::lock_guard<std::recursive_mutex> lock(mutex_);
        cancel_ = true;
        notify_locked();
        notify_write_locked();
    }

    void complete() {
        mutex_.lock();
        complete_ = true;
        mutex_.unlock();
        sync();
    }

    void set_packetmode() {
        packet_ = true;
    }

    // Each HTTP chunk costs a separate timed write. Once a producer knows
    // the response is large, grow subsequent allocations without moving
    // the chunk a consumer may be sending or changing the wake threshold.
    void use_bulk_chunks() {
        if (chunk_sz_ == 4096)
            chunk_sz_ = 64 * 1024;
    }

    size_t wait() {
        std::unique_lock<std::recursive_mutex> lk(mutex_);
        if (waiting_)
            throw std::runtime_error("future_stream already blocking");

        if (total_sz_ > 0 || !running()) {
            return total_sz_;
        }

        waiting_ = true;
        wait_promise_ = std::promise<void>();
        auto ft = wait_promise_.get_future();
        lk.unlock();

        ft.wait();

        return total_sz_;
    }

    // As wait(), but gives up after timeout, so the consumer can look in on its own peer
    // while a slow producer has nothing for it yet
    size_t wait_for(std::chrono::milliseconds timeout) {
        std::unique_lock<std::recursive_mutex> lk(mutex_);
        if (waiting_)
            throw std::runtime_error("future_stream already blocking");

        if (total_sz_ > 0 || !running()) {
            return total_sz_;
        }

        waiting_ = true;
        wait_promise_ = std::promise<void>();
        auto ft = wait_promise_.get_future();
        lk.unlock();

        if (ft.wait_for(timeout) == std::future_status::timeout) {
            // A notify between the timeout and here has already cleared it
            lk.lock();
            waiting_ = false;
        }

        return total_sz_;
    }

    size_t wait_write() {
        std::unique_lock<std::recursive_mutex> lk(mutex_);

        if (write_waiting_)
            throw std::runtime_error("future_stream already blocking for write");

        // With nothing buffered no consume() is coming to wake us
        if (!running() || total_sz_ == 0)
            return total_sz_;

        write_waiting_ = true;
        write_wait_promise_ = std::promise<void>();
        auto ft = write_wait_promise_.get_future();
        lk.unlock();

        ft.wait();

        return total_sz_;
    }

protected:
    // Wake a blocked consumer; mutex_ must be held.  The promise is only set while
    // wait() is blocked on it, since setting an already satisfied promise throws
    void notify_locked() {
        if (!waiting_)
            return;

        waiting_ = false;

        try {
            wait_promise_.set_value();
        } catch (const std::future_error& e) {
            ;
        }
    }

    // Wake a producer blocked in wait_write(); mutex_ must be held
    void notify_write_locked() {
        if (!write_waiting_)
            return;

        write_waiting_ = false;

        try {
            write_wait_promise_.set_value();
        } catch (const std::future_error& e) {
            ;
        }
    }

    std::recursive_mutex mutex_;

    std::list<data_chunk *> chunk_list_;

    std::atomic<size_t> chunk_sz_;
    std::atomic<size_t> sync_sz_;
    std::atomic<size_t> total_sz_{0};

    std::promise<void> wait_promise_;
    std::atomic<bool> waiting_{false};

    std::promise<void> write_wait_promise_;
    std::atomic<bool> write_waiting_{false};

    std::atomic<bool> complete_{false};
    std::atomic<bool> cancel_{false};

    std::atomic<bool> packet_{false};

};

// True while a consumer has more to read: the producer is still running, or it left data
// buffered when it completed.  running() has to be read first: complete() comes after the
// producer's last write, so once running() reads false all of it shows in size().  Reading
// size() first can see 0, then the producer writes and completes, and running() reads false
// with the data still buffered.  A template so tests can step a producer between the reads.
template <typename chainbuf_t>
inline bool future_chainbuf_pending(chainbuf_t& buf) {
    return buf.running() || buf.size() > 0;
}


#endif /* ifndef FUTURE_CHAINBUF_H */
