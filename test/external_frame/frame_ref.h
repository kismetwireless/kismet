// What the stream reader (kis_external_io::dispatch_frames) and handle_packet decided together
// before kis_external_scan_frame, for the differential checks in frame_scan_test and
// frame_scan_fuzz.  A protobuf build: v2 frames are read.

#ifndef __TEST_EXTERNAL_FRAME_REF_H__
#define __TEST_EXTERNAL_FRAME_REF_H__

#include <cstddef>
#include <cstdint>

#include "kis_external_frame.h"

enum class frame_ref_result : uint8_t {
    need_more,
    error,
    complete,
};

struct frame_ref {
    frame_ref_result result = frame_ref_result::need_more;
    size_t length = 0;
};

inline frame_ref frame_ref_classify(const uint8_t *p, size_t avail) {
    using kis_external_frame::read_be16;
    using kis_external_frame::read_be32;

    frame_ref ret;

    // The stream reader
    if (avail < sizeof(kismet_external_frame_stub_t))
        return ret;

    if (read_be32(p) != KIS_EXTERNAL_PROTO_SIG) {
        ret.result = frame_ref_result::error;
        return ret;
    }

    const size_t data_sz = read_be32(p + 8);
    size_t total_length = data_sz;
    const auto sentinel = read_be16(p + 4);
    const auto version = read_be16(p + 6);
    const bool v2 = sentinel == KIS_EXTERNAL_V2_SIG && version == 2;

    if (v2)
        total_length += sizeof(kismet_external_frame_v2_t);
    else if (sentinel == KIS_EXTERNAL_V3_SIG)
        total_length += sizeof(kismet_external_frame_v3_t);

    if (data_sz > MAX_EXTERNAL_FRAME_LEN || total_length < sizeof(kismet_external_frame_stub_t) ||
            total_length - sizeof(kismet_external_frame_stub_t) > MAX_EXTERNAL_FRAME_LEN) {
        ret.result = frame_ref_result::error;
        return ret;
    }

    if (avail < total_length)
        return ret;

    // handle_packet on the frame's own total_length bytes
    if (total_length < sizeof(kismet_external_frame_t)) {
        ret.result = frame_ref_result::error;
        return ret;
    }

    size_t header_sz;
    if (v2)
        header_sz = sizeof(kismet_external_frame_v2_t);
    else if (sentinel == KIS_EXTERNAL_V3_SIG && version == 3)
        header_sz = sizeof(kismet_external_frame_v3_t);
    else {
        ret.result = frame_ref_result::error;
        return ret;
    }

    if (data_sz >= MAX_EXTERNAL_FRAME_LEN - header_sz || data_sz + header_sz > total_length) {
        ret.result = frame_ref_result::error;
        return ret;
    }

    ret.result = frame_ref_result::complete;
    ret.length = total_length;
    return ret;
}

// The scanner against the reference on these bytes: the same frames accepted, at the same
// length; an error from the reference is an error from the scanner; the scanner may refuse a
// frame sooner, at its header, but only one the reference refuses once the rest arrives.
// Returns nullptr or what differs.
inline const char *frame_ref_compare(const uint8_t *p, size_t avail) {
    const auto ref = frame_ref_classify(p, avail);
    const auto scan = kis_external_scan_frame(p, avail);
    const bool scan_complete = scan.status == kis_external_frame_status::complete;
    const bool scan_need = scan.status == kis_external_frame_status::need_more;

    if ((ref.result == frame_ref_result::complete) != scan_complete)
        return "accepted by only one";

    if (scan_complete && ref.length != scan.length)
        return "accepted at different lengths";

    if (ref.result == frame_ref_result::error && (scan_complete || scan_need))
        return "reference refuses, scanner doesn't";

    if (!scan_complete && !scan_need && ref.result == frame_ref_result::need_more) {
        // What the reference decides with every byte its header asks for (zeros)
        static uint8_t big[MAX_EXTERNAL_FRAME_LEN * 2 + 64];
        const size_t n = avail < sizeof(big) ? avail : sizeof(big);
        for (size_t i = 0; i < sizeof(big); i++)
            big[i] = i < n ? p[i] : 0;
        if (frame_ref_classify(big, sizeof(big)).result != frame_ref_result::error)
            return "scanner refuses a frame the reference takes";
    }

    return nullptr;
}

#endif
