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

#ifndef __CAPTURE_FRAMEWORK_H__
#define __CAPTURE_FRAMEWORK_H__

/* A simple pure-c implementation of a datasource handler.
 *
 * This should provide a simple way to implement pure-c capture binaries with
 * a minimum of code duplication.
 *
 * This uses the simple datasource protocol to communicate over IPC or TCP,
 * and a basic ringbuffer to allocate the data.
 *
 * In this model, the actual data capture happens asynchronously in a capture
 * thread, while the protocol IO and incoming commands are handled by the
 * thread which calls the cf_handler_loop(..) function.
 *
 * Capture may be completely blocking - for example using pcap_loop directly -
 * because it is isolated from the protocol control thread.
 */

#include "config.h"

#include <getopt.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <fcntl.h>

/* According to POSIX.1-2001, POSIX.1-2008 */
#include <sys/select.h>

/* According to earlier standards */
#include <sys/time.h>
#include <sys/types.h>

#include <unistd.h>
#include <errno.h>

#include <arpa/inet.h>

#ifdef HAVE_LIBWEBSOCKETS
#include <libwebsockets.h>
#endif

#include "simple_ringbuf_c.h"
#include "capture_env.h"

#include "kis_external_packet.h"

struct kis_capture_handler;
typedef struct kis_capture_handler kis_capture_handler_t;

struct cf_params_interface;
typedef struct cf_params_interface cf_params_interface_t;

struct cf_params_list_interface;
typedef struct cf_params_list_interface cf_params_list_interface_t;

struct cf_params_spectrum;
typedef struct cf_params_spectrum cf_params_spectrum_t;

struct cf_ipc;
typedef struct cf_ipc cf_ipc_t;

#ifdef HAVE_LIBWEBSOCKETS
struct cf_ws_msg {
    char *payload;
    size_t len;
};
#endif

#define CAP_FRAMEWORK_RINGBUF_IN_SZ     (1024 * 64)
#define CAP_FRAMEWORK_RINGBUF_OUT_SZ    (1024 * 1024 * 4)
#define CAP_FRAMEWORK_WS_BUF_SZ         (1024 * 4)

/* Largest server message a websocket remote reassembles; the same frame size
 * the TCP path accepts from the server */
#define CAP_FRAMEWORK_WS_RX_MAX         CAP_FRAMEWORK_RINGBUF_IN_SZ

/* One websocket message, collected from the pieces libwebsockets delivers: the
 * server sends long messages as continuation frames, and lws hands large frames
 * over in chunks.  The cap is fixed by cf_ws_rx_init; buf is allocated at cap
 * on the first split message and never grows. */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    /* Dropping the rest of a message that went over cap, up to its final piece */
    int discard;
} cf_ws_rx_t;

/* Outbound space data frames can't use, so pongs, responses and messages still
 * queue while a busy source keeps the rest full.  Helper notices (messages, hop
 * and sync reports) leave the reply share free; replies (pong, error, probe/open/
 * list/config reports) are bounded by the server's requests and may use it all.
 * Bytes of the TCP/IPC ring, messages of the websocket ring. */
#define CAP_FRAMEWORK_RINGBUF_OUT_CTL_RESERVE   (1024 * 256)
#define CAP_FRAMEWORK_RINGBUF_OUT_REPLY_RESERVE (1024 * 64)
#define CAP_FRAMEWORK_WS_CTL_RESERVE            64
#define CAP_FRAMEWORK_WS_REPLY_RESERVE          16

/* List devices callback
 * Called to list devices available
 *
 * *msg is allocated by the framework and can hold STATUS_MAX characters and should
 * be populated with any message the listcb wants to return.
 * **interfaces must be allocated by the list cb and should contain valid
 * list_iterface_t objects
 *
 * Return values:
 * -1   error occurred while listing
 *  0   no error occurred but no interfaces found
 *  1+  number of interfaces present in *interfaces
 */
typedef int (*cf_callback_listdevices)(kis_capture_handler_t *, uint32_t seqno,
        char *msg, cf_params_list_interface_t ***interfaces);

/* Probe definition callback
 * Called to determine if definition is supported by this datasource; the complete command
 * is passed to the datasource in case a future custom definition needs access to data
 * stored there.
 *
 * *msg is allocated by the framework and can hold STATUS_MAX characters and should
 * be populated with any message the listcb wants to return.
 *
 * **ret_interface and **ret_spectrum are to be allocated by the callback
 * function if the results are populated.
 *
 * **uuid should be allocated by the callback if it is populated during
 * probing of the device.
 *
 * Return values:
 * -1   error occurred while probing
 *  0   no error occurred, interface is not supported
 *  1   interface supported
 */
typedef int (*cf_callback_probe)(kis_capture_handler_t *, uint32_t seqno,
        char *definition, char *msg, char **uuid,
        cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum);

/* Open callback
 * Called to open a datasource
 *
 * *msg is allocated by the framework and can hold STATUS_MAX characters and should
 * be populated with any message the listcb wants to return
 *
 * *dlt is allocated by the framework, and should be filled with the interface DLT
 * or link type (typically from pcap_get_linktype or a known fixed value);
 *
 * **uuid is to be allocated by the cb and should hold the interface UUID
 *
 * **ret_interface and **ret_spectrum are to be allocated by the callback function
 * if the results are populated.  They will be freed by the framework.
 *
 * Return values:
 * -1   error occurred while opening
 *  0   success
 */
typedef int (*cf_callback_open)(kis_capture_handler_t *, uint32_t seqno,
        char *definition, char *msg, uint32_t *dlt, char **uuid,
        cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum);

/* Channel translate
 * Called to translate a channel from a generic string to a local representation
 * suitable for controlling a capture interface.  This is used to prevent
 * constant heavy parsing of strings during channel hopping, etc.
 *
 * The callback should allocate a custom structure containing the information and
 * return it as a void*.  This structure will be passed to future callback operations.
 *
 * If the structure is complex and cannot be freed with a simple free() operation,
 * the datasource binary must provide cf_callback_chanfree.
 *
 * Returns:
 * NULL     Unable to translate channel
 * Pointer  callback-allocated structure containing the channel info.
 */
typedef void *(*cf_callback_chantranslate)(kis_capture_handler_t *, const char *chanstr);

/* Channel set
 * Actually set a physical channel on an interface.
 *
 * Called as part of a channel hopping pattern (seqno == 0) or in response to a
 * direct channel set command (seqno != 0).
 *
 * Appropriate classification of tuning errors is left to the discretion of the
 * callback; typically an error during hopping may be allowable while an error
 * during an explicit channel set is not.
 *
 * msg is allocated by the framework and can hold up to STATUS_MAX characters.  It
 * will be transmitted along with success or failure if seqno != 0.
 *
 * In all other situations, the callback may communicate to the user status
 * changes via cf_send_message(...)
 *
 * Returns:
 * -1   Fatal error occurred
 *  0   Unable to tune to this channel, exclude it from future channel hopping
 *      attempts
 *  1+  Success
 */
typedef int (*cf_callback_chancontrol)(kis_capture_handler_t *, uint32_t seqno,
        void *privchan, char *msg);

/* Channel free
 * Called to free an allocated private channel struct.
 *
 * This callback is needed only when the private channel structure defined by the
 * datasource cannot be deallocated with a simple free()
 */
typedef void (*cf_callback_chanfree)(void *);

/* Channel band
 * Optional.  Called with a private channel struct; returns an id for the band the
 * channel is in (any value the source likes, such as the band's base frequency in
 * MHz), or 0 if unknown.  Changes between two known, different bands are timed as
 * band switches in the hop timing report.
 */
typedef unsigned int (*cf_callback_chanband)(kis_capture_handler_t *, void *privchan);

/* Unknown frame callback
 * Called when an unknown frame is received on the protocol
 *
 * This callback is only needed to handle custom frames.  This allows a capture
 * handler to define its own custom frames and receive them from the comms later.
 *
 * Callbacks are passed:
 *    - Capture framework
 *    - Sequence
 *    - Command number
 *    - Data
 *    - Data length
 *
 * Returns:
 * -1   Error occurred, close source
 *  0   Success, or frame ignored
 */
typedef int (*cf_callback_unknown)(kis_capture_handler_t *, uint32_t,
        unsigned int, const char *, uint32_t);

/* Capture callback
 * Called inside the capture thread as the primary capture mechanism for the source.
 *
 * This callback should loop as long as the source is running, and will be placed
 * in its own thread.  This callback may block, and does not need to be aware of
 * other network IO.
 *
 * This callback should perform locking on the handler_lock mutexes if changing
 * data in the handler.
 *
 * Returns:
 *      On returning, the capture thread is cancelled and the source is closed.
 */
typedef void (*cf_callback_capture)(kis_capture_handler_t *);

/* Spectrum configure callback
 * Configures the basic parameters of a spectrum-capable device
 *
 * Called in response to a SPECSET block in a CONFIGURE command
 *
 * msg is allocated by the framework and can hold up to STATUS_MAX characters.  It
 * will be transmitted along with the success or failure value if seqno != 0
 *
 * In all other situations, the callback may communicate status to the user
 * via cf_send_message(...)
 *
 * Returns:
 * -1   Error occurred
 *  0   Success
 */
typedef int (*cf_callback_spectrumconfig)(kis_capture_handler_t *, uint32_t seqno,
    uint64_t start_mhz, uint64_t end_mhz, uint64_t num_per_freq, uint64_t bin_width,
    unsigned int amp, uint64_t if_amp, uint64_t baseband_amp);

struct kis_capture_handler {
    /* Capture source type */
    char *capsource_type;

    /* Does this driver support remote capture?  Most should, and it defaults to true. */
    int remote_capable;

    /* Last PING from the server, CLOCK_MONOTONIC ms; loop/service thread only (connect
     * sets it before the loop starts) */
    uint64_t last_ping_ms;

    /* Sequence number counter */
    uint32_t seqno;

    /* Descriptor pair in IPC mode*/
    int in_fd;
    int out_fd;

	/* Child process in monitor mode, under handler_lock; 0 once reaped */
	pid_t monitor_pid;

	/* Unused, always 0: IPC children are tracked on ipc_list */
	pid_t child_pid;

    /* Use legacy tcp mode */
    int use_tcp;

    /* Set once a valid frame arrives from the server */
    int remote_rx_valid;

    /* Use IPC mode */
    int use_ipc;

    /* Use websockets mode */
    int use_ws;

    /* Remote host and port if acting as a remote drone in TCP mode, also used to
     * synthesize the websocket info */
    char *remote_host;
    unsigned int remote_port;

    /* Remote host for websocket api */
#ifdef HAVE_LIBWEBSOCKETS
    struct lws_context *lwscontext;
    struct lws_vhost *lwsvhost;
    const struct lws_protocols *lwsprotocol;

    struct lws_ring *lwsring;
    uint32_t lwstail;
    /* A wake or a chain of writeable callbacks is pending, under out_ringbuf_lock */
    int lwswake;

    struct lws_client_connect_info lwsci;
    struct lws *lwsclientwsi;

    int lwsestablished;

    /* Service thread only: when the loop next checks its deadlines (CLOCK_MONOTONIC
     * ms), whether the ping timeout ended the loop, and whether the connection
     * attempt failed (both fatal, however the loop ends) */
    uint64_t lwstick_due_ms;
    int lwspingtimeout;
    int lwsconnfail;

    char *lwsuri;

    int lwsusessl;
    char *lwssslcapath;

    struct lws_context_creation_info lwsinfo;

    char *lwsuuid;

    /* Numeric address of the remote host which answered */
    char lwsaddress[64];

    /* Partial server message; lws service thread only */
    cf_ws_rx_t lwsrx;
#endif


    /* Names the open source in the framework's own messages; under handler_lock */
    char source_label[65];

    /* Specified commandline source, used for remote cap */
    char *cli_sourcedef;

    /* Retry remote connections */
    int remote_retry;

    /* Kick into daemon mode for remote connections */
    int daemonize;

    /* --list: cf_handler_loop lists and exits, so the helper has already jailed
     * itself and dropped its privileges as it would for a server launch */
    int list_devices;

    /* TCP client connection */
    int tcp_fd;

    /* Die when we hit the end of our write buffer.  Changed under handler_lock and
     * out_ringbuf_lock (cf_handler_spindown_locked), so it holds still under either */
    atomic_int spindown;

    /* Graceful close.  close_grace_ms > 0 means the source opted in with
     * cf_handler_set_close_grace() and advertises it in its OPENREPORT.  When the
     * server's CLOSEREQ arrives, close_requested is set; the capture thread is
     * expected to leave its loop, run its teardown, and cf_handler_spindown().
     * If it has not by close_deadline_ms (CLOCK_MONOTONIC), the loop spins down
     * by itself so a stuck capture thread cannot hold the source open. */
    unsigned int close_grace_ms;
    int close_requested;
    uint64_t close_deadline_ms;

    /* Set when the loop spins down at close_deadline_ms: from then on every send is
     * refused (-1) so a capture thread that keeps producing can't hold the close open;
     * nothing more is needed to finish it.  Counted, and when one was last logged.
     * Under out_ringbuf_lock; cleared with spindown for a new connection. */
    int out_refuse;
    uint64_t out_refused;
    uint64_t out_refuse_log_ns;

    /* TCP/IPC buffers */
    kis_simple_ringbuf_t *in_ringbuf;
    kis_simple_ringbuf_t *out_ringbuf;

    /* websocket packet queue */
#ifdef HAVE_LIBWEBSOCKETS
    struct lws_ring *ring;
    uint32_t tail;
#endif


    /* Lock for output buffer or output ws ring */
    pthread_mutex_t out_ringbuf_lock;

    /* conditional waiter for ringbuf flushing data; broadcast with the mutex held */
    pthread_cond_t out_ringbuf_flush_cond;
    pthread_mutex_t out_ringbuf_flush_cond_mutex;

    /* Self-pipe that wakes cf_handler_loop() out of select() when data is
     * committed to out_ringbuf; -1 if it couldn't be made, non-blocking.  In
     * websocket mode it only wakes the ipc thread to stop.  Made before the remote
     * monitor forks, so retry captures share it: a byte one of them left, or took
     * from another, costs one spurious pass or one 500 ms select timeout, never a
     * hang, since every read is non-blocking. */
    int out_ringbuf_wake[2];

    /* Set while the loop may block in select(); a commit only writes the pipe
     * when it clears this */
    int out_ringbuf_wake_armed;

    /* Control frames refused for lack of room, how many of those the server was
     * told about, and when one was last logged; under out_ringbuf_lock.  While
     * out_ctl_reporting is set, a refusal of out_ctl_report_thread's report isn't
     * counted. */
    uint64_t out_ctl_dropped;
    uint64_t out_ctl_dropped_reported;
    uint64_t out_ctl_drop_log_ns;
    int out_ctl_reporting;
    pthread_t out_ctl_report_thread;

    /* Are we shutting down? */
    atomic_int shutdown;
    pthread_mutex_t handler_lock;

    /* Callbacks called for various incoming packets */
    cf_callback_listdevices listdevices_cb;
    cf_callback_probe probe_cb;
    cf_callback_open open_cb;

    cf_callback_chantranslate chantranslate_cb;
    cf_callback_chancontrol chancontrol_cb;
    cf_callback_chanfree chanfree_cb;

    cf_callback_unknown unknown_cb;

    cf_callback_capture capture_cb;

    cf_callback_spectrumconfig spectrumconfig_cb;

    /* Arbitrary data blob for capture specific content */
    void *userdata;

    /* Capture thread.  capture_running: still in the capture callback, so it may
     * be cancelled */
    int capture_running;
    pthread_t capturethread;

    /* Signal reaping thread */
    pthread_t signalthread;
	int signal_running;

    /* Framework threads that haven't left yet (hop threads are counted, an old
     * generation can still be finishing).  Atomic; each thread drops its count
     * as its last touch of the handler, under thread_exit_lock with a signal on
     * thread_exit_cond, except from a cancel's cleanup handler (waiters poll).
     * *_exit_timed_out: a wait already gave up on that thread, later waits don't
     * wait for it again.  exit_deadline_ns: one budget for every exit wait, from
     * the first close or shutdown, 0 when unset (thread_exit_clock).  All under
     * thread_exit_lock, a leaf: take nothing while holding it. */
    pthread_mutex_t thread_exit_lock;
    pthread_cond_t thread_exit_cond;
    clockid_t thread_exit_clock;
    unsigned int capture_live;
    unsigned int signal_live;
    unsigned int hop_live;
    int capture_exit_timed_out;
    int signal_exit_timed_out;
    int hop_exit_timed_out;
    uint64_t exit_deadline_ns;

    /* cf_handler_shutdown has run; under handler_lock */
    int shutdown_done;

    /* A shutdown is still running in shutdown_thread, a later caller waits for it
     * on thread_exit_cond; under thread_exit_lock */
    int shutdown_busy;
    pthread_t shutdown_thread;

    /* Services child programs while the websocket loop runs, which can't; stop is
     * set under the handler lock */
    pthread_t ipcthread;
    int ipcthread_running;
    int ipcthread_stop;

    /* Non-hopping channel */
    char *channel;

    /* Hopping thread */
    int hopping_running;
    pthread_t hopthread;

    /* Hop information:  Original channel list, custom converted hop list (which
     * MUST be the same length as channel hop list; if a channel cannot be parsed,
     * put a NULL), hop list size, and rate. */
    char **channel_hop_list;
    void **custom_channel_hop_list;
    size_t channel_hop_list_sz;
    double channel_hop_rate;

    /* Maximum hop rate; if 0, ignored, if not zero, hop commands are forced to this
     * rate.
     */
    double max_channel_hop_rate;

    /* Linked list of failed channel sets so we can flush the channel array out */
    void *channel_hop_failure_list;
    size_t channel_hop_failure_list_sz;

    /* Do we shuffle?  Do we have a shuffle spacing from the driver? */
    int channel_hop_shuffle;
    unsigned int channel_hop_shuffle_spacing;

    int channel_hop_offset;

    /* Bumped by every new hop configuration; a hop thread which finds it changed
     * exits without touching the shared state */
    unsigned int hop_generation;

    cf_callback_chanband chanband_cb;

    /* Hop on the shared slot grid (the server sent a sync epoch) */
    int hop_sync;
    uint64_t hop_sync_epoch_ns;

    /* Send hop timing reports this often; 0 if the server doesn't take them */
    unsigned int hop_report_ms;

    /* Send sensor reports at most this often, and when the last one went (monotonic
     * ms); 0 if the server doesn't take them.  Set under handler_lock before the open
     * callback runs, read with atomics by cf_send_envreport. */
    unsigned int env_report_ms;
    uint64_t env_last_report_ms;

    /* Clock estimate and switch timing, under handler_lock */
    struct cf_hop_clock *hop_clock;
    struct cf_hop_timing *hop_timing;

    /* Recent switch windows, for tagging packets.  Written under handler_lock,
     * read lock-free on the packet path: a capture thread can be cancelled at
     * any point, so it must never hold a lock the hop thread needs. */
    struct cf_switch_window *switch_windows;
    _Atomic unsigned int switch_window_pos;

    /* Realtime ns: start of the switch in progress (0 when none), and end of
     * the last one */
    _Atomic uint64_t switch_busy_start_ns;
    _Atomic uint64_t switch_last_end_ns;

    /* Fixed GPS location from command line */
    double gps_fixed_lat, gps_fixed_lon, gps_fixed_alt;

    /* Fixed GPS name */
    char *gps_name;

    /* Are we in remote/verbose mode */
    int verbose;


    /* Any exec'd child processes we monitor */
    cf_ipc_t *ipc_list;
};


struct cf_params_interface {
    char *capif;
    char *chanset;
    char **channels;
    size_t channels_len;
    char *hardware;
    /* Optional hardware attachment, see cf_hwid_ok; sent in the open report */
    char *hw_id;
};

struct cf_params_list_interface {
    char *interface;
    char *flags;
    char *hardware;
    /* Optional hardware attachment, see cf_hwid_ok */
    char *hw_id;
};

/* Longest hardware attachment id a helper may send */
#define CF_HWID_MAX_LEN     64

struct cf_params_spectrum {
    uint64_t start_mhz;
    uint64_t end_mhz;
    uint64_t samples_per_freq;
    uint64_t bin_width;
    uint8_t amp;
    uint64_t if_amp;
    uint64_t baseband_amp;
};

struct cf_params_gps {
    double lat;
    double lon;
    float alt;
    unsigned int fix;
    float speed;
    double heading;
    float precision;
    uint64_t ts_sec;
    uint32_t ts_usec;
    char *gps_type;
    char *gps_name;
    char *gps_uuid;
};

struct cf_params_signal {
    uint32_t signal_dbm;
    uint32_t noise_dbm;
    uint32_t signal_rssi;
    uint32_t noise_rssi;
    uint64_t freq_khz;
    uint64_t datarate;
    char *channel;
};

/* Exceedingly simple linked list structure for errors setting channels
 * so we can screen them out */
struct cf_channel_error {
    unsigned long channel_pos;
    struct cf_channel_error *next;
};

/* Set remote capability flags.
 * Most sources should support remote capture as nearly no extra work is required,
 * however sources which for some reason cannot can set the flag to 0.
 *
 */
void cf_set_remote_capable(kis_capture_handler_t *caph, int in_capable);

/* Parse an interface name from a definition string.
 * Returns a pointer to the start of the interface name in the definition in
 * ret_interface, and the length of the interface name.
 *
 * CALLERS SHOULD ALLOCATE AN ADDITIONAL BYTE FOR NULL TERMINATION when extracting
 * this string, the LENGTH RETURNED IS THE ABSOLUTE LENGTH INSIDE THE DEFINITION.
 *
 * Returns:
 * -1   Error
 *  1+  Length of interface name in the definition
 */
int cf_parse_interface(char **ret_interface, char *definition);

/* Parse a definition string looking for a specific flag and returns a pointer to
 * the start of the flag value in definition in ret_value, and the length of the
 * flag.
 *
 * Parameter lists may include quoted strings; the quotes will not be returned;
 * for instance channels="1,2,3,4",foo=bar will return 1,2,3,4 for 'channels'.
 *
 * CALLERS SHOULD ALLOCATE AN ADDITIONAL BYTE FOR NULL TERMINATION when extracting
 * this string, the LENGTH RETURNED IS THE ABSOLUTE LENGTH INSIDE THE DEFINITION.
 *
 * Returns:
 * -1   Error
 *  0   Flag not found
 *  1+  Length of flag value in definition
 */
int cf_find_flag(char **ret_value, const char *flag, char *definition);

/* Count how many flags of the same name are in a source definition
 *
 * Returns:
 * -1   Error
 *  0   Flag not found
 *  1+  Number of instances of flag found in definition
 */
int cf_count_flag(const char *flag, char *definition);

/* Write device or helper text to a terminal (--list output): printable ASCII and
 * printable UTF-8 pass, a backslash is doubled, and every other byte (controls,
 * C1 and bidi controls, malformed UTF-8) is written as \xNN.  Text past max_len
 * bytes is replaced with "...".  NULL writes nothing.
 */
void cf_fputs_printable(FILE *f, const char *str, size_t max_len);


/* Parse a comma separated list of strings, such as channels, into an array of char*.
 *
 * Expects the size of the incoming string in in_sz, allowing for direct passing
 * of values extracted via cf_find_flag which are not null terminated
 *
 * Parsed list is placed into *ret_splitlist and the length is placed into
 * *ret_splitlist_sz.  The caller is responsible for freeing the strings and
 * the array.
 *
 * Returns:
 * -1   Error
 *  0   Success
 */
int cf_split_list(char *in_str, size_t in_sz, char in_split, char ***ret_splitlist,
        size_t *ret_splitlist_sz);

/* Merge two string arrays of strings, such as channels, into a single array of
 * unique values.
 *
 * Passed elements *are copied*.  Caller is responsible for freeing original
 * copies.
 *
 * The resulting list is dynamically allocated.  Caller is responsible for
 * freeing returned list after use.
 *
 * Strings are compared with a case-insensitive compare.
 *
 * Returns:
 *  0   Error / Empty lists passed
 *  sz  Size of *ret_list
 */
size_t cf_append_unique_chans(char **in_list1, size_t in_list1_sz,
        char **in_list2, size_t in_list2_sz, char ***ret_list);


/* Initialize a caphandler
 *
 * Call before starting any thread: it blocks SIGALRM, SIGQUIT, SIGCHLD and
 * SIGPIPE for the framework's signal thread and gives SIGCHLD a handler.  A
 * helper must not set SIGCHLD to SIG_IGN after this; until the capture thread
 * launch replaces it, children exiting are discarded unseen by the reaper.
 *
 * Returns:
 * Pointer to handler or NULL on failure to allocate
 */
kis_capture_handler_t *cf_handler_init(const char *in_type);

/* Destroy a caphandler
 *
 * Closes any sockets/descriptors and destroys ringbuffers
 */
void cf_handler_free(kis_capture_handler_t *caph);


/* Optional per-binary suffix on the reported version string, or NULL (default).
 *
 * version.c is generated once at the top level and linked into the server, every
 * capture binary and the log tools alike, so it cannot describe anything that
 * varies BETWEEN those binaries.  The celldiag helper's decoder is exactly such
 * a thing: it is a property of capture_cell_diag's own build, and changing it
 * does not (and must not) regenerate the shared version.c.
 *
 * A capture binary that has such a distinction sets this before parsing argv;
 * cf_version_string() then appends it.  The server stores whatever the helper
 * reports as that source's kismet.datasource.probed.datasource_version, so the
 * distinction lands PER SOURCE in /datasource/all_sources.json -- which is where
 * "which decoder produced these packets?" is actually asked.
 */
extern const char *cf_version_extra;

/* Render this binary's full version into buf: the numeric triple, the git revision and
 * cf_version_extra when set.  Always NUL-terminated. */
void cf_version_string(char *buf, size_t len);


/* Initialize an interface param
 *
 * Returns:
 * Pointer to interface parameter struct or NULL
 */
cf_params_interface_t *cf_params_interface_new();

/* Destroy an interface parameter and it's internal fields */
void cf_params_interface_free(cf_params_interface_t *pi);

/* Destroy a listed interface and its fields; NULL is ignored */
void cf_params_list_interface_free(cf_params_list_interface_t *li);

/* Whether a hardware attachment id may be sent: 1 to CF_HWID_MAX_LEN bytes of
 * [A-Za-z0-9:._-].  The server checks the full grammar; this keeps a helper bug from
 * sending text, or more than the frame estimate allows for. */
int cf_hwid_ok(const char *hw_id);

/* Initialize a spectrum param
 *
 * Returns:
 * Pointer to spectrum parameter struct or NULL
 */
cf_params_spectrum_t *cf_params_spectrum_new();

/* Destroy an interface parameter and it's internal fields */
void cf_params_spectrum_free(cf_params_spectrum_t *si);


/* shutdown immediately - dies at the start of the next select() loop, regardless
 * of pending data.
 *
 * It is not safe to destroy the capture_handler record until the select() blocking
 * loop has exited.
 */
void cf_handler_shutdown(kis_capture_handler_t *caph);

/* Spindown gracefully - flushes any pending data in the write buffer and then
 * exits the select() loop.
 *
 * It is not safe to destroy the capture_handler record until the select() blocking
 * loop has exited.
 */
void cf_handler_spindown(kis_capture_handler_t *caph);

/* Graceful close.
 *
 * cf_handler_set_close_grace() opts a source in: its OPENREPORT advertises
 * grace_ms, and the server then stops it with a CLOSEREQ instead of closing the
 * pipe.  Call it before cf_handler_loop().  grace_ms must cover the source's
 * whole teardown; it is also the helper-side deadline after which the loop
 * spins down on its own.  Keep it under 10 s: the server caps the grace at 10 s
 * and stops pinging once it asks for the close, and the loop's 15 s ping
 * timeout still runs during a close.
 *
 * cf_handler_close_requested() is what a capture loop polls, next to
 * caph->shutdown: once it is true, leave the loop, run the teardown (anything
 * sent now still reaches the server), and finish with cf_handler_spindown().
 * Past the deadline every cf_send_* call returns -1 at once, as an error, and
 * cf_handler_wait_ringbuffer() no longer waits, so a send loop stops. */
void cf_handler_set_close_grace(kis_capture_handler_t *caph, unsigned int grace_ms);
int cf_handler_close_requested(kis_capture_handler_t *caph);

/* Pivot into a new mount namespace where every filesystem is read-only except
 * /dev, /proc, /sys, /run, /tmp, /var/tmp and the lock dirs; this should be used
 * whenever possible by data sources on Linux which can be installed as suidroot,
 * and must be called before cf_drop_most_caps.
 *
 * cf_jail_filesystem_keep also keeps a NULL-terminated list of directories
 * writable, for a source which saves state elsewhere.
 *
 * Returns
 * -1   Error pivoting into restricted namespace
 *  0   Not compiled on Linux, not running as root, or new namespaces are denied
 *      (unshare fails with EPERM or ENOSYS, as in a container without CAP_SYS_ADMIN)
 *  1   Success
 */
int cf_jail_filesystem(kis_capture_handler_t *caph);
int cf_jail_filesystem_keep(kis_capture_handler_t *caph, const char **writable);

/* Drop most root capabilities - this should be used whenever possible by data
 * sources which can be installed as suidroot; this removes all capabilities except
 * NET_ADMIN and NET_RAW.
 *
 * Returns:
 * -1   Error dropping capabilities
 *  0   Capability support not compiled in
 *  1   Success
 */
int cf_drop_most_caps(kis_capture_handler_t *caph);

/* As cf_drop_most_caps, keeping only the listed capabilities (CAP_* values from
 * linux/capability.h, at most 8), for a source which needs fewer than both.  Unlike
 * it, this runs whatever the uid, since lowering needs no privilege: it clears the
 * ambient and inheritable sets, and cuts the permitted and effective sets to the
 * listed capabilities the process holds (a file capability's, or root's).  It
 * doesn't set keep-caps, so it works under a locked SECBIT_KEEP_CAPS, and doesn't
 * change the uid; a root caller which switches uid afterwards sets keep-caps itself.
 *
 * Returns:
 * -1   Error dropping capabilities, or none or too many listed
 *  0   Capability support not compiled in (the ambient set is still cleared)
 *  1   Success
 *  2   Success, but none of the listed capabilities was held, so none is left
 */
int cf_drop_caps_keep(kis_capture_handler_t *caph, const int *keep, size_t n_keep);

/* Clears the keep-caps flag cf_drop_most_caps sets, so a later uid change away from root
 * clears every capability.  The flag is per thread and threads inherit it: a helper which
 * will call cf_drop_to_real_ids calls this in main, after the cap drop and before any thread
 * starts.  Returns 0, or -1 if it can't be cleared (a parent locked it); a no-op off Linux. */
int cf_clear_keepcaps(void);

/* For a setuid or setgid helper which needed root only to open its device: drops every
 * thread to the real uid and gid for good, saved ids included, and clears the calling
 * thread's capabilities.  Other threads lose theirs with the uid change only if keep-caps
 * was cleared before they started (cf_clear_keepcaps).  Opened descriptors stay usable.
 * Call it from main (the thread that runs cf_handler_loop): a remote retry child's
 * parent-death signal, which the drop clears, is armed again only for the calling
 * thread, and is lost when that thread exits.
 *
 * Returns:
 * -1   Error; the ids may be partly changed, so the caller should fail
 *  0   Not setuid or setgid, nothing to drop
 *  1   Dropped, and verified that root and the effective group can't be regained
 */
int cf_drop_to_real_ids(void);

/* Assign a channel hopping list processed by a capture binary */
void cf_handler_assign_hop_channels(kis_capture_handler_t *caph, char **stringchans,
        void **privchans, size_t chan_sz, double rate, int shuffle, int shuffle_spacing,
        int offset);

/* Set a channel hop shuffle spacing */
void cf_handler_set_hop_shuffle_spacing(kis_capture_handler_t *capf, int spacing);


/* Parse command line options
 *
 * Parse command line for --in-fd, --out-fd, --connect, --source, --host, and populate
 * the caph config.
 *
 * Returns:
 * -1   Missing in-fd/out-fd or --connect, or unknown argument, caller should print
 *      help and exit
 *  1   Success, using interproc IPC
 *  2   Success, using TCP remote connection
 *  3   Success, using TCP reverse (server) remote connection
 */
int cf_handler_parse_opts(kis_capture_handler_t *caph, int argc, char *argv[]);

/* Print the standard help header */
void cf_print_help(kis_capture_handler_t *caph, const char *argv0);

/* Set callbacks; pass NULL to remove a callback. */
void cf_handler_set_listdevices_cb(kis_capture_handler_t *capf,
        cf_callback_listdevices cb);
void cf_handler_set_probe_cb(kis_capture_handler_t *capf, cf_callback_probe cb);
void cf_handler_set_open_cb(kis_capture_handler_t *capf, cf_callback_open cb);

void cf_handler_set_chantranslate_cb(kis_capture_handler_t *capf,
        cf_callback_chantranslate cb);
void cf_handler_set_chancontrol_cb(kis_capture_handler_t *capf,
        cf_callback_chancontrol cb);
void cf_handler_set_chanfree_cb(kis_capture_handler_t *capf, cf_callback_chanfree cb);
void cf_handler_set_chanband_cb(kis_capture_handler_t *capf, cf_callback_chanband cb);

void cf_handler_set_spectrumconfig_cb(kis_capture_handler_t *capf,
        cf_callback_spectrumconfig cb);

void cf_handler_set_unknown_cb(kis_capture_handler_t *capf, cf_callback_unknown cb);

/* Set the capture function, which runs inside its own thread */
void cf_handler_set_capture_cb(kis_capture_handler_t *capf, cf_callback_capture cb);


/* Set random data blob */
void cf_handler_set_userdata(kis_capture_handler_t *capf, void *userdata);


/* Initiate the capture thread, which will call the capture callback function in
 * its own thread */
int cf_handler_launch_capture_thread(kis_capture_handler_t *caph);

/* Initiate the channel hopping thread, which will call the channel set function
 * its own thread */
int cf_handler_launch_hopping_thread(kis_capture_handler_t *caph);


/* Perform a blocking wait, waiting for the ringbuffer to free data; returns at
 * once if the ring is empty or sends are refused (past a close deadline), otherwise
 * after a flush or at most 100ms */
void cf_handler_wait_ringbuffer(kis_capture_handler_t *caph);


/* Handle content in a data frame; called from rb rx or ws rx
 */
int cf_handle_rx_content(kis_capture_handler_t *caph, const uint8_t *buffer, size_t len);

/* Websocket message reassembly.  cf_ws_rx_init sets the cap on a new or freed
 * collector.  cf_ws_rx_collect takes the next piece of a message; final is set on
 * its last piece.  Returns 1 with *msg and *msg_len set to the whole message (in
 * itself when it came in one piece, valid only as long as that input buffer; else
 * valid until the next call on rx), 0 while more
 * is coming or a dropped message ends, and -1 when the message is over cap or
 * memory runs out; the rest of that message is then dropped up to its final piece.
 * cf_ws_rx_reset drops a partial message and keeps the buffer; cf_ws_rx_free
 * releases it and keeps the cap. */
void cf_ws_rx_init(cf_ws_rx_t *rx, size_t cap);
int cf_ws_rx_collect(cf_ws_rx_t *rx, const uint8_t *in, size_t len, int final,
        const uint8_t **msg, size_t *msg_len);
void cf_ws_rx_reset(cf_ws_rx_t *rx);
void cf_ws_rx_free(cf_ws_rx_t *rx);

/* Handle data in the rx ringbuffer; called from the select/poll loop.
 * Calls callbacks for packet types automatically when a complete packet is
 * received.
 */
int cf_handle_rb_rx_data(kis_capture_handler_t *caph);


/* Connect to a network socket, if remote connection is specified; this should
 * not be needed by capture tools using the framework; the capture loop will
 * be managed directly via cf_handler_remote_capture
 *
 * Returns:
 * -1   Error, could not connect, process should exit
 *  0   No remote connection specified
 *  1   Successful remote connection
 */
int cf_handler_tcp_remote_connect(kis_capture_handler_t *caph);

/* Connect to a websocket endpoint, if remote connection in ws mode;
 * this should not be needed by capture tools using the framework, the
 * capture loop will be managed directly via cf_handler_remote_capture
 *
 * Returns:
 * -1   Error, could not connect, process should exit
 *  0   No remote connection specified
 *  1   Successful remote connection
 */
int cf_handler_ws_remote_connect(kis_capture_handler_t *caph);


/* Set up a fork loop for remote capture processes.  The normal capture code
 * is run in an independently executed process, allowing for one-shot privilege
 * dropping and eliminating potential memory leaks from interfering with reloading
 * the capture process.
 *
 * Capture drivers should call this after configuring callbacks and parsing options,
 * but before dropping privileges, setting up any unique state inside the main loop,
 * or running cf_handler_loop.
 *
 * With retries on, SIGTERM, SIGINT and SIGHUP to the monitor go to the capture child;
 * the monitor waits for it (SIGKILL after 5 s, and gives up 5 s after that) and then
 * exits by that signal; a second stop signal kills the child and exits at once.  On
 * Linux the child also gets SIGTERM (SIGKILL while SIGTERM is ignored or blocked) if
 * the monitor dies; the kernel clears that on an id change, so the framework arms it
 * again on the loop thread after main's drop and after an open, and in
 * cf_drop_to_real_ids, which must run on main for it to last.  A helper that changes
 * ids anywhere else (a capture thread), or ignores SIGTERM after the loop starts,
 * outlives a killed monitor.
 *
 * On Linux the monitor drops every privilege once the first capture child is running
 * (a set-user-id helper to the user who ran it, a root one to uid 0 with no
 * capabilities), and starts each later child by running /proc/self/exe again with the
 * original argv and environment plus the internal --retry-child=<monitor pid> option, so
 * that child starts exactly as a fresh launch would, main included; descriptors from 3 up
 * are closed and signals are as the process started.  Where a fresh launch would not get
 * back what the monitor holds (no_new_privs, securebits, ambient capabilities, a helper
 * that already changed its capabilities or ids or started a thread, such as libusb's,
 * whose capabilities the drop can't reach, no /proc/self/exe, a start through ld.so or
 * valgrind, a monitor that is pid 1) and on macOS and the BSDs, the monitor keeps its
 * privileges and forks children from itself, and says so once; a monitor with nothing
 * to drop forks them quietly.  A monitor that can't signal a child which moved to
 * another user exits on a stop, and the death signal stops the child.  A monitor
 * dropped to the user counts against that user's RLIMIT_NPROC, which root ignored,
 * when it forks; and it exits after 3 fresh children in a row fail to start (exec
 * failed, or exit 255 from their own option checks), since it can't fork them instead.
 *
 * Between children the monitor waits cf_remote_retry_delay_ms: 5 s, doubling for each
 * child in a row that ended within a minute of starting (a failed connect or open, or a
 * source that fell over soon after), up to 60 s, and 5 s again after one that ran for a
 * minute or more.
 */
void cf_handler_remote_capture(kis_capture_handler_t *caph);

/* The count of capture children in a row that ended within a minute of starting, after
 * one that ran lived_ms; count is the count before it.  Saturates. */
unsigned int cf_remote_retry_count(unsigned int count, uint64_t lived_ms);

/* The retry monitor's wait before the next capture child, after count such children */
unsigned int cf_remote_retry_delay_ms(unsigned int count);

/* A service loop ends when the server has sent no PING for longer than this */
#define CF_PING_TIMEOUT_MS          15000U

/* What a service loop owes its deadlines at now_ms; exposed for tests.  last_ping_ms 0
 * means no ping clock yet, close_deadline_ms 0 no close pending.  A ping timeout wins
 * over a close deadline. */
enum cf_loop_due {
    CF_LOOP_DUE_NONE = 0,
    CF_LOOP_DUE_PING,
    CF_LOOP_DUE_CLOSE
};

enum cf_loop_due cf_loop_deadline_due(uint64_t now_ms, uint64_t last_ping_ms,
        uint64_t close_deadline_ms);

/* How long a loop may wait before its next deadline check: the time to the nearest
 * pending deadline, at most max_ms and at least 1 ms */
unsigned int cf_loop_deadline_wait_ms(uint64_t now_ms, uint64_t last_ping_ms,
        uint64_t close_deadline_ms, unsigned int max_ms);

/* The daemon fork cf_handler_remote_capture starts with, for a capture tool which
 * has to fork its own processes after it and before the remote capture; only the
 * first call forks */
void cf_handler_daemonize(kis_capture_handler_t *caph);

/* Handle the sockets in a select() loop; this function will block until it
 * encounters an error or gets a shutdown command.
 *
 * Capture drivers should typically define their IO in a callback which will
 * be run in a thread automatically via cf_handler_set_capture_cb.
 * cf_handler_loop() should be called in the main() function.
 *
 * Returns:
 * -1   Error, process should exit
 *  0   No error, process should wait to be killed
 */
int cf_handler_loop(kis_capture_handler_t *caph);


/* Frame metadata, passed around by the prepare/commit system.
 * Callers should only expect *frame to be available or sensical. */
typedef struct _cf_frame_metadata {
    void *metadata;
    void (*free_record)(kis_capture_handler_t *caph,
            struct _cf_frame_metadata *meta);
    kismet_external_frame_v3_t *frame;
} cf_frame_metadata;


/* Prepare a frame; it may go over IPC, TCP, or websockets.
 *
 * The packet *must* be committed for transmission or cancelled.
 *
 * For the duration of the packet being prepared, the capture framework
 * handler will be locked.
 *
 * The estimated length must be long enough to contain the serialized
 * data, and can not be grown dynamically.
 *
 * The packet must be committed with the final size of the payload.
 *
 * Returns:
 *  cf_frame_metadata   *frame is considered valid for use
 *  NULL                Unable to prepare frame
 */
cf_frame_metadata *cf_prepare_packet(kis_capture_handler_t *caph,
        unsigned int command, uint32_t seqno, uint16_t code,
        size_t estimated_len);

/* Cancel a frame; this frees any memory associated with it and
 * unlocks the capture framework */
void cf_cancel_packet(kis_capture_handler_t *caph,
        cf_frame_metadata *meta);

/* Commit a frame, this queues the frame for transmission and
 * unlocks the capture framework.
 *
 * The final length of the content is updated in the protocol frame
 * before transmission.
 *
 * At the end of queueing, the meta data is freed and is no longer
 * valid for use.
 *
 * Returns:
 *  0       No error
 *  other   Queuing could not be completed.
 */
int cf_commit_packet(kis_capture_handler_t *caph, cf_frame_metadata *meta,
        size_t final_len);

/* Lock-safe way to get the next sequence number
 *
 * Returns:
 *  Next sequence number
 */
uint32_t cf_get_next_seqno(kis_capture_handler_t *caph);


/* Send a blob of data.  This must be a formatted packet created by one of the
 * other functions.
 *
 * May be called from any thread.
 *
 * Returns:
 * -1   An error occurred
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_raw_bytes(kis_capture_handler_t *caph, uint8_t *data, size_t len);

/* Wrap a serialized sub-packet into a v2 frame, and send it.
 * May be called from any thread.
 *
 * The supplied data buffer will be put into the command payload.
 *
 * The supplied data WILL BE FREED regardless of the success of transmitting
 * the packet.
 *
 * Returns:
 * -1   An error occurred
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_packet(kis_capture_handler_t *caph, unsigned int packtype,
        uint16_t code, uint8_t *data, size_t len);

/* Send a MESSAGE
 * Can be called from any thread.
 *
 * Flags are expected to match the MSGFLAG_ flags in simple_datasource.h
 *
 * Returns:
 * -1   An error occurred writing the frame
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_message(kis_capture_handler_t *caph, const char *message,
        unsigned int flags);

/* Send a MESSAGE+WARNING
 * Can be called from any thread.
 *
 * Flags are expected to match the MSGFLAG_ flags in simple_datasource.h
 * Additionally a WARNING message may be attached which will be stored in the
 * source warning field
 *
 * Returns:
 * -1   An error occurred writing the frame
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_warning(kis_capture_handler_t *caph, const char *warning);

/* Send an ERROR
 * Can be called from any thread
 *
 * Report an error, usually just before the source spins down.  The server logs
 * it and, if the connection closes soon after, gives it as the reason the
 * source closed; the ERROR alone doesn't close the source.  Older servers drop
 * it, so helpers that must be seen there send the text as an error MESSAGE
 * first.
 *
 * Returns:
 * -1   An error occurred writing the frame
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_error(kis_capture_handler_t *caph, uint32_t in_seqno, const char *message);

/* Send a LISTRESP response
 * Can be called from any thread.
 *
 * interfaces and flags are expected to be of equal lengths: if there are no
 * corresponding flags for an interface, a NULL should be placed in that slot.
 *
 * Returns:
 * -1   An error occurred writing the frame
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_listresp(kis_capture_handler_t *caph, uint32_t seq, unsigned int success,
        const char *msg, cf_params_list_interface_t **interfaces, size_t len);

/* Send a PROBERESP response; can contain traditional interface data, spectrum interface
 * data, both, or neither in the case of an error.
 *
 * Can be called from any thread
 *
 * Returns:
 * -1   An error occurred while creating the packet
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_proberesp(kis_capture_handler_t *caph, uint32_t seq, unsigned int success,
        const char *msg, cf_params_interface_t *interface, cf_params_spectrum_t *spectrum);

/* Send an OPENRESP response
 * Can be called from any thread
 *
 * To send supported channels list, provide channels and channels_len, otherwise set
 * channels_len to 0
 *
 * Returns:
 * -1   An error occurred while creating the packet
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_openresp(kis_capture_handler_t *caph, uint32_t seq, unsigned int success,
        const char *msg, const uint32_t dlt, const char *uuid,
        cf_params_interface_t *interface, cf_params_spectrum_t *spectrum);

/* Send a DATA frame with packet data
 * Can be called from any thread
 *
 * If present, include message_kv, signal_kv, or gps_kv along with the packet data.
 *
 * original_sz is the original length (such as reported by libpcap)
 * packet_sz is the actual captured size, if trimmed (such as caplen reported
 * by libpcap, or other trimmed data not sending the entire content)
 *
 * Returns:
 * -1   An error occurred
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_data(kis_capture_handler_t *caph,
        const char *msg, unsigned int msg_type,
        struct cf_params_signal *signal, struct cf_params_gps *gps,
        struct timeval ts, uint32_t dlt, uint32_t original_sz,
        uint32_t packet_sz, uint8_t *pack);

/* Send a DATA frame composed of a header and a packet; useful when synthesizing
 * custom headers.  The final packet size and captured size is synthesized from
 * the header_sz + original_sz + footer_sz and header_sz + packet_sz + footer_sz.
 * The contents of the header and packet are delivered to Kismet as a single packet.
 *
 * Returns:
 * -1   An error occurred
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_data_multi(kis_capture_handler_t *caph,
        const char *msg, unsigned int msg_type,
        struct cf_params_signal *signal, struct cf_params_gps *gps,
        struct timeval ts, uint32_t dlt,
        uint32_t header_sz, uint8_t *hdr,
        uint32_t original_sz, uint32_t packet_sz, uint8_t *pack,
        uint32_t footer_sz, uint8_t *foot);

/* Send a DATA frame with JSON non-packet data
 * Can be called from any thread
 *
 * If present, include message_kv, signal_kv, or gps_kv along with the json data.
 *
 * Returns:
 * -1   An error occurred
 *  0   Insufficient space in buffer, try again
 *  1   Success
 */
int cf_send_json(kis_capture_handler_t *caph,
        const char *msg, unsigned int msg_type,
        struct cf_params_signal *signal,
        struct cf_params_gps *gps,
        struct timeval ts, const char *type,
        const char *json);

/* Send a CONFIGRESP with only a success and optional message
 *
 * Returns:
 * -1   An error occurred
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_configresp(kis_capture_handler_t *caph, unsigned int seq,
        unsigned int success, const char *msg);

/* Send a PING request
 *
 * Returns:
 * -1   An error occurred
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_ping(kis_capture_handler_t *caph);

/* Send a PONG response
 *
 * Returns:
 * -1   An error occurred
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_pong(kis_capture_handler_t *caph, uint32_t in_seqno);

/* Hop sync exchange and hop timing report; the framework sends these itself */
int cf_send_timesyncreq(kis_capture_handler_t *caph, uint64_t t1);
int cf_send_hopreport(kis_capture_handler_t *caph);

/* Send the current sensor readings (cf_env_reading_t, in capture_env.h), if the server takes them.  Invalid readings are
 * left out, and at most KIS_EXTERNAL_V3_ENV_MAX_READINGS are sent.  Reports are rate
 * limited to the interval the server asked for, so put every reading in one call.
 *
 * Can be called from the capture thread, like cf_send_json; never from a libusb
 * reader thread, a hop callback, or with handler_lock held.
 *
 * Returns:
 * -1   An error occurred
 *  0   Not sent: the server doesn't take reports, too soon after the last one, no
 *      valid readings, or no space in the buffer
 *  1   Sent
 */
int cf_send_envreport(kis_capture_handler_t *caph, const cf_env_reading_t *readings, size_t n);

/* Send a NEWSOURCE command to initiate connecting to a remote server
 *
 * Returns:
 * -1   An error occurred
 *  0   Insufficient space in buffer
 *  1   Success
 */
int cf_send_newsource(kis_capture_handler_t *caph, const char *uuid);

/* Simple frequency parser, returns the frequency in khz from multiple input
 * formats, such as:
 * 123KHz
 * 123000Hz
 * 1.23MHz
 * 1.23e5KHz
 */
double cf_parse_frequency(const char *freq);

/* Set verbosity */
void cf_set_verbose(kis_capture_handler_t *caph, int verbosity);

/* Simple redefinition of message flags */
#define MSGFLAG_DEBUG  KIS_EXTERNAL_V3_MSG_DEBUG
#define MSGFLAG_INFO   KIS_EXTERNAL_V3_MSG_INFO
#define MSGFLAG_ERROR  KIS_EXTERNAL_V3_MSG_ERROR
#define MSGFLAG_ALERT  KIS_EXTERNAL_V3_MSG_ALERT
#define MSGFLAG_FATAL  KIS_EXTERNAL_V3_MSG_FATAL

uint32_t adler32_append_csum(uint8_t *in_buf, size_t in_len, uint32_t cs);
uint32_t adler32_csum(uint8_t *in_buf, size_t in_len);

/* The system firmware directories, in the order the Linux kernel's firmware loader searches
 * them: the firmware_class.path parameter, /lib/firmware/updates/<release>,
 * /lib/firmware/updates, /lib/firmware/<release>, then /lib/firmware.  Files are laid out
 * as in linux-firmware (https://gitlab.com/kernel-firmware/linux-firmware), by the name
 * drivers request, such as mediatek/WIFI_RAM_CODE_MT7961_1.bin.  Returns the number of
 * directories filled in; none on other platforms. */
#define CF_FIRMWARE_PATH_LEN    256
#define CF_FIRMWARE_MAX_DIRS    5
size_t cf_system_firmware_dirs(char dirs[CF_FIRMWARE_MAX_DIRS][CF_FIRMWARE_PATH_LEN]);

/* websockets interface */
#ifdef HAVE_LIBWEBSOCKETS
static int ws_remotecap_broker(struct lws *wsi, enum lws_callback_reasons reason,
        void *user, void *in, size_t len);

static void ws_destroy_msg(void *in_msg);
#endif

/* IPC RX callback
 *
 * Called when new data comes from an exec'd process
 *
 * Return values:
 * -1   error occurred with processing data, kill ipc exec
 *  0   no error occurred, continue processing
 */
typedef int (*cf_callback_ipc_data)(kis_capture_handler_t *, cf_ipc_t *, uint32_t read_sz);

/* IPC termination callback
 *
 * Called if a spawned process terminates, with handler_lock held (and
 * out_ringbuf_lock, from the reaper); it may send to Kismet, but must not wait
 * on another thread that takes either lock.  The reaper doesn't call it once shutdown
 * starts.
 */
typedef void (*cf_callback_ipc_term)(kis_capture_handler_t *, cf_ipc_t *, int rc);

/* fork-exec handlers */
struct cf_ipc {
    pid_t pid;

    int running;

    /* Reaped during shutdown, left on the list for it to free; never signal it.
     * Under the handler's out_ringbuf_lock */
    int reaped;

    int in_fd;
    int out_fd;
    int err_fd;

    kis_simple_ringbuf_t *in_ringbuf;
    kis_simple_ringbuf_t *out_ringbuf;
    kis_simple_ringbuf_t *err_ringbuf;

    int retry_rx;

    pthread_mutex_t out_ringbuf_lock;

    cf_callback_ipc_data rx_callback;
    cf_callback_ipc_data err_callback;
    cf_callback_ipc_term term_callback;

    struct cf_ipc *next;
};

#define wrap_cond_signal(n, m) pthread_mutex_lock(m); pthread_cond_signal(n); pthread_mutex_unlock(m)
#define wrap_cond_wait(n, m) pthread_mutex_lock(m); pthread_cond_wait(n, m); pthread_mutex_unlock(m)

/* Find a program in $PATH
 *
 * Search the $PATH environment for the given executable, and see if it IS executable.
 *
 * Returns 1 (success) or 0 (failure)
 */
int cf_ipc_find_exec(kis_capture_handler_t *caph, char *program);

/* Launch an IPC process with file descriptors mapped to stdin/out
 *
 * Returns a populated struct of the child information.
 * Caller is responsible for free()ing this data.
 *
 */
cf_ipc_t *cf_ipc_exec(kis_capture_handler_t *, int argc, char **argv);

/* Free an IPC record
 */
void cf_ipc_free(kis_capture_handler_t *, cf_ipc_t *);

/* Kill (or signal) a process
 */
void cf_ipc_signal(kis_capture_handler_t *, cf_ipc_t *, int signal);

/* Set an IPC read handler
 */
void cf_ipc_set_rx(kis_capture_handler_t *, cf_ipc_t *, cf_callback_ipc_data cb);

/* Set an IPC termination handler
 */
void cf_ipc_set_term(kis_capture_handler_t *, cf_ipc_t *, cf_callback_ipc_term cb);

/* Add the IPC to the central tracking
 */
void cf_ipc_add_process(kis_capture_handler_t *, cf_ipc_t *);

/* Remove an IPC process from the central tracking; this process should already
 * be killed.  This will close the file descriptors and free the buffers.
 */
void cf_ipc_remove_process(kis_capture_handler_t *, cf_ipc_t *);

/* Clean and sanitize a sdtring for use in JSON.
 *
 * Returns either a pointer to a new string which must be free'd by the caller,
 * or the pointer to the string provided if no copying was necessary.
 */
char *json_sanitize_string(char *s);

#endif

