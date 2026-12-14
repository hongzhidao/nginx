
/*
 * Copyright (C) Maxim Dounin
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 * Copyright (C) Zhidao HONG
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_http_proxy_module.h>
#include <ngx_http_upstream_keepalive_module.h>


/* Upstream's initial header/trailer arrays and amortized list growth. */

#define NGX_HTTP_PROXY_V2_HEADER_BLOCK_COST                                   \
    (ngx_align(8 * sizeof(ngx_table_elt_t), NGX_ALIGNMENT)                     \
     + ngx_align(2 * sizeof(ngx_table_elt_t), NGX_ALIGNMENT))

#define NGX_HTTP_PROXY_V2_HEADER_FIELD_COST                                   \
    (ngx_align(sizeof(ngx_table_elt_t), NGX_ALIGNMENT)                         \
     + ngx_align(sizeof(ngx_list_part_t), NGX_ALIGNMENT))

#define NGX_HTTP_PROXY_V2_MAX_REPLIES    64
#define NGX_HTTP_PROXY_V2_MAX_STREAMS    128
#define NGX_HTTP_PROXY_V2_SEND_LIMIT     65536
#define NGX_HTTP_PROXY_V2_READ_LIMIT     262144
#define NGX_HTTP_PROXY_V2_READ_BUFFER    65536
#define NGX_HTTP_PROXY_V2_READ_DIRECT    16384
#define NGX_HTTP_PROXY_V2_READ_BUFS      16
#define NGX_HTTP_PROXY_V2_FRAME_LIMIT    32
#define NGX_HTTP_PROXY_V2_CONTROL_BURST  8

#define NGX_HTTP_PROXY_V2_PROTOCOL_ERROR   0x1
#define NGX_HTTP_PROXY_V2_INTERNAL_ERROR   0x2
#define NGX_HTTP_PROXY_V2_FLOW_CTRL_ERROR  0x3
#define NGX_HTTP_PROXY_V2_CANCEL           0x8


typedef enum {
    ngx_http_proxy_v2_st_start = 0,
    ngx_http_proxy_v2_st_length_2,
    ngx_http_proxy_v2_st_length_3,
    ngx_http_proxy_v2_st_type,
    ngx_http_proxy_v2_st_flags,
    ngx_http_proxy_v2_st_stream_id,
    ngx_http_proxy_v2_st_stream_id_2,
    ngx_http_proxy_v2_st_stream_id_3,
    ngx_http_proxy_v2_st_stream_id_4,
    ngx_http_proxy_v2_st_payload,
    ngx_http_proxy_v2_st_padding
} ngx_http_proxy_v2_state_e;


typedef struct {
    ngx_queue_t                    idle;
    ngx_uint_t                     nconns;
    ngx_uint_t                     max_conns;
} ngx_http_proxy_v2_srv_conf_t;


typedef enum {
    ngx_http_proxy_v2_output_none = 0,
    ngx_http_proxy_v2_output_preface,
    ngx_http_proxy_v2_output_control,
    ngx_http_proxy_v2_output_headers,
    ngx_http_proxy_v2_output_data
} ngx_http_proxy_v2_output_e;


typedef enum {
    ngx_http_proxy_v2_feedback_none = 0,
    ngx_http_proxy_v2_feedback_rx,
    ngx_http_proxy_v2_feedback_delivery,
    ngx_http_proxy_v2_feedback_due
} ngx_http_proxy_v2_feedback_e;


typedef struct {
    ngx_http_proxy_v2_output_e     kind;
    ngx_uint_t                     stream_id;
    size_t                         length;
    size_t                         payload;
    ngx_buf_t                     *source;
    ngx_buf_t                      buf[2];
    ngx_chain_t                    chain[2];
    ngx_chain_t                   *out;
    ngx_chain_t                   *control;
    ngx_file_t                     file;
    size_t                         accepted;
    size_t                         sent;
    ngx_msec_t                     deadline;
    u_char                         frame[NGX_HTTP_V2_FRAME_HEADER_SIZE];
    unsigned                       started:1;
    unsigned                       end_stream:1;
    unsigned                       initial_window:1;
    unsigned                       detached:1;
    unsigned                       progress:1;
} ngx_http_proxy_v2_output_t;


typedef struct {
    ngx_http_proxy_v2_output_t      output[NGX_HTTP_PROXY_V2_FRAME_LIMIT];
    ngx_chain_t                    chain[NGX_HTTP_PROXY_V2_FRAME_LIMIT];
    ngx_uint_t                     n;
} ngx_http_proxy_v2_batch_t;


typedef struct {
    ngx_chain_t                    chain;
    ngx_queue_t                    queue;
    ngx_buf_t                      buf;
    ngx_msec_t                     deadline;
    ngx_uint_t                     type;
    ngx_uint_t                     stream_id;
    size_t                         increment;
    u_char                         data[NGX_HTTP_V2_FRAME_HEADER_SIZE + 8];
    unsigned                       reserved:1;
    unsigned                       queued:1;
    unsigned                       deferred:1;
} ngx_http_proxy_v2_control_t;


typedef struct {
    ngx_rbtree_node_t                          node;
    ngx_queue_t                                queue;
    ngx_http_proxy_v2_srv_conf_t              *srv_conf;
    ngx_http_upstream_srv_conf_t              *upstream;
    ngx_http_upstream_conf_t                  *conf;

    const ngx_http_upstream_keepalive_conf_t  *keepalive;
#if (NGX_HTTP_UPSTREAM_KEEPALIVE)
    ngx_http_upstream_keepalive_cache_t       *idle_slot;
#endif

    ngx_sockaddr_t                             sockaddr;
    socklen_t                                  socklen;

    ngx_sockaddr_t                             local_sockaddr;
    socklen_t                                  local_socklen;
    int                                        socket_type;
    int                                        rcvbuf;
    int                                        sndbuf;

    ngx_log_t                                  log;
    ngx_connection_t                          *connection;
    ngx_pool_t                                *pool;
    ngx_queue_t                                sessions_queue;
    ngx_uint_t                                 ref_count;

    size_t                                     send_limit;
    ngx_buf_t                                  preface;
    ngx_http_proxy_v2_output_t                 output;
    ngx_http_proxy_v2_batch_t                 *batch;
    u_char                                    *data_buffer;

    ngx_chain_t                               *control;
    ngx_chain_t                              **control_last;
    ngx_queue_t                                controls;
    ngx_uint_t                                 pending_controls;
    ngx_uint_t                                 pending_resets;
    ngx_uint_t                                 control_burst;
    ngx_http_proxy_v2_feedback_e               feedback;
    ngx_chain_t                               *reply_free;
    ngx_uint_t                                 replies;
    ngx_chain_t                               *window_free;
    ngx_uint_t                                 windows;
    ngx_chain_t                               *reset_free;
    ngx_uint_t                                 nreserved;

    ngx_event_t                                write;
    ngx_event_t                                next_write;
    ngx_event_t                                output_timer;
    ngx_event_t                                control_timer;
    ngx_event_t                                read;
    ngx_event_t                                next_read;
    ngx_event_t                                deliver;
    ngx_event_t                                idle_timer;
    ngx_uint_t                                 output_frames;
    size_t                                     output_bytes;
    ngx_msec_t                                 output_deadline;
    ngx_msec_t                                 startup_deadline;
    ngx_msec_t                                 finish_deadline;
    ngx_msec_t                                 control_deadline;
    ngx_msec_t                                 idle_deadline;
    ngx_buf_t                                 *buffer;
    ngx_http_proxy_v2_control_t               *input_reply;
    ngx_uint_t                                 input_stream_id;
    ngx_uint_t                                 ending_stream_id;
    ngx_uint_t                                 input_frames;
    ngx_uint_t                                 parse_count;
    size_t                                     input_bytes;

    ngx_rbtree_t                               streams;
    ngx_rbtree_node_t                          sentinel;
    ngx_queue_t                                opening;
    ngx_queue_t                                ready;
    ngx_queue_t                                delivery;
    ngx_uint_t                                 nopening;
    ngx_uint_t                                 nready;
    ngx_uint_t                                 nstreams;
    ngx_uint_t                                 nactive;
    ngx_uint_t                                 max_streams;

#if (NGX_HTTP_SSL)
    ngx_str_t                                  ssl_name;  /* completed-handshake lookup */
#endif

    ngx_http_proxy_v2_state_e                  state;
    ngx_uint_t                                 frame_state;
    size_t                                     rest;
    ngx_uint_t                                 stream_id;
    ngx_uint_t                                 header_stream_id;
    ngx_uint_t                                 read_frame_id;
    ngx_uint_t                                 read_header_id;
    u_char                                     type;
    u_char                                     flags;
    u_char                                     padding;

    ngx_uint_t                                 error;
    ngx_uint_t                                 frame_goaway_last_stream_id;
    ngx_uint_t                                 window_update;
    ngx_uint_t                                 setting_id;
    ngx_uint_t                                 setting_value;

    ngx_uint_t                                 fragment_state;
    ngx_uint_t                                 index;

    ngx_str_t                                  name;
    ngx_str_t                                  value;
    ngx_str_t                                 *field;
    u_char                                    *field_end;

    size_t                                     header_limit;
    size_t                                     header_block_limit;
    size_t                                     header_size;
    size_t                                     field_length;
    size_t                                     field_rest;
    u_char                                     field_state;

    size_t                                     init_window;
    size_t                                     send_window;
    size_t                                     recv_window;
    size_t                                     recv_queued;
    size_t                                     recv_credit;
    ngx_uint_t                                 last_stream_id;
    ngx_uint_t                                 last_opened_id;

    ngx_uint_t                                 goaway_last_stream_id;
    ngx_uint_t                                 goaway_error;

    unsigned                                   literal:1;
    unsigned                                   field_huffman:1;
    unsigned                                   header_discard:1;
    unsigned                                   goaway:1;
    unsigned                                   registered:1;
    unsigned                                   idle:1;
    unsigned                                   closing:1;
    unsigned                                   writing:1;
    unsigned                                   output_yield:1;
    unsigned                                   reading:1;
    unsigned                                   delivering:1;
    unsigned                                   input_blocked:1;
    unsigned                                   input_yield:1;
    unsigned                                   input_error:1;
    unsigned                                   preface_sent:1;
    unsigned                                   finishing:1;
    unsigned                                   transparent:1;
    unsigned                                   so_keepalive:1;
    unsigned                                   tcp_nodelay:1;
    unsigned                                   charged:1;
} ngx_http_proxy_v2_session_t;


typedef struct {
    ngx_connection_t               connection;
    ngx_event_t                    read;
    ngx_event_t                    write;
    ngx_rbtree_node_t              node;
    ngx_queue_t                    opening_queue;
    ngx_queue_t                    ready_queue;
    ngx_queue_t                    delivery_queue;
    ngx_http_proxy_v2_session_t   *session;
    ngx_http_request_t            *request;
    ngx_uint_t                     id;
    ngx_http_proxy_v2_control_t   *reset;

    size_t                         header_budget;

    ngx_chain_t                   *in;
    ngx_msec_t                     send_deadline;
    ngx_msec_t                     read_deadline;
    ngx_msec_t                     read_remaining;

    ssize_t                        send_window;
    size_t                         recv_window;
    size_t                         recv_queued;

    off_t                          length;

    ngx_uint_t                     error;
    ngx_uint_t                     failure;

    unsigned                       header_started:1;
    unsigned                       header_sent:1;
    unsigned                       output_closed:1;
    unsigned                       response_received:1;
    unsigned                       end_stream:1;
    unsigned                       input_closed:1;
    unsigned                       done:1;
    unsigned                       rst:1;
    unsigned                       send_waiting:1;
    unsigned                       send_expired:1;
    unsigned                       output_stopped:1;
    unsigned                       body_started:1;
    unsigned                       read_waiting:1;
    unsigned                       read_expired:1;
    unsigned                       active:1;
    unsigned                       opening:1;
    unsigned                       ready:1;
    unsigned                       delivery_queued:1;
    unsigned                       exited:1;
    unsigned                       reset_sent:1;
    unsigned                       goaway_excluded:1;
} ngx_http_proxy_v2_stream_t;


typedef struct ngx_http_proxy_v2_pipe_block_s  ngx_http_proxy_v2_pipe_block_t;

/*
 * A retained output prefix leaves the tail writable for the next DATA frame.
 * The tail waits for that prefix before going to the output filter, but can
 * spill to a temporary file in FIFO order when all blocks are full.
 */

struct ngx_http_proxy_v2_pipe_block_s {
    ngx_buf_t                         output;  /* must be first */
    ngx_chain_t                       chain;
    ngx_buf_t                         recv_buf;
    ngx_chain_t                       receive;

    ngx_http_proxy_v2_pipe_block_t   *next;
    ngx_http_proxy_v2_pipe_block_t   *recv_next;
    u_char                           *start;
    u_char                           *pos;
    u_char                           *last;
    u_char                           *end;
    size_t                            reserved;

    unsigned                          busy:1;
    unsigned                          spilling:1;
    unsigned                          in_queue:1;
};


typedef struct {
    ngx_buf_t                         buf;
    ngx_chain_t                       chain;
} ngx_http_proxy_v2_pipe_file_t;


typedef struct {
    ngx_event_pipe_t                  pipe;  /* must be first */
    ngx_http_proxy_v2_stream_t       *stream;

    ngx_http_proxy_v2_pipe_block_t   *free;
    ngx_uint_t                        allocated;
    size_t                            capacity;

    ngx_http_proxy_v2_pipe_block_t   *recv_block;
    ngx_http_proxy_v2_pipe_block_t   *receiving;
    size_t                            reserved;

    ngx_http_proxy_v2_pipe_block_t   *in;
    ngx_http_proxy_v2_pipe_block_t  **last_in;

    ngx_chain_t                      *busy;
    ngx_chain_t                     **last_busy;

    ngx_http_proxy_v2_pipe_file_t     file_chains[2];
    ngx_chain_t                      *free_file;
    ngx_chain_t                       cache_header;
    size_t                            cache_header_size;
    size_t                            file_write_size;
    ngx_file_t                        read_file;
    ngx_chain_t                      *file_out;
    ngx_uint_t                        file_busy;

    ngx_int_t                         terminal;
    unsigned                          initialized:1;
    unsigned                          complete:1;
    unsigned                          cancelled:1;
    unsigned                          progress:1;
} ngx_http_proxy_v2_pipe_t;


typedef struct {
    ngx_buf_t                     *buf;
    u_char                        *pos;
    u_char                        *last;
    off_t                          file_pos;
    off_t                          file_last;
    unsigned                       in_file:1;
} ngx_http_proxy_v2_request_buf_t;


typedef struct {
    ngx_http_proxy_ctx_t           ctx;

    ngx_http_proxy_v2_stream_t    *stream;
    ngx_array_t                    request_bufs;

    unsigned                       status:1;
#if (NGX_HTTP_CACHE)
    unsigned                       cache_header_failed:1;
#endif
} ngx_http_proxy_v2_ctx_t;


typedef struct {
    ngx_http_request_t             *request;
    ngx_http_proxy_v2_ctx_t        *ctx;
    ngx_http_proxy_v2_stream_t     *stream;
    ngx_http_proxy_v2_session_t    *session;

    ngx_http_proxy_v2_srv_conf_t   *conf;
    ngx_queue_t                     queue;
    unsigned                        reserved:1;

    void                           *data;
    ngx_event_get_peer_pt           get;
    ngx_event_free_peer_pt          free;
    ngx_event_notify_peer_pt        notify;

#if (NGX_HTTP_SSL)
    ngx_event_set_peer_session_pt   set_session;
    ngx_event_save_peer_session_pt  save_session;
#endif
} ngx_http_proxy_v2_peer_t;


typedef struct {
    u_char                        length_0;
    u_char                        length_1;
    u_char                        length_2;
    u_char                        type;
    u_char                        flags;
    u_char                        stream_id_0;
    u_char                        stream_id_1;
    u_char                        stream_id_2;
    u_char                        stream_id_3;
} ngx_http_proxy_v2_frame_t;


static ngx_int_t ngx_http_proxy_v2_create_request(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_reinit_request(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_save_request(ngx_http_request_t *r);
static void ngx_http_proxy_v2_restore_request(ngx_http_proxy_v2_ctx_t *ctx);
static ngx_int_t ngx_http_proxy_v2_init_header_budget(ngx_http_request_t *r,
    size_t *budget);
static ngx_int_t ngx_http_proxy_v2_account_header(ngx_http_request_t *r,
    size_t *budget, size_t size);
static u_char *ngx_http_proxy_v2_alloc_header(ngx_http_request_t *r,
    size_t *budget, size_t len);
static ngx_int_t ngx_http_proxy_v2_read_session(
    ngx_http_proxy_v2_session_t *sess, ngx_http_proxy_v2_stream_t **stream);
static ngx_int_t ngx_http_proxy_v2_check_input_budget(
    ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_finish_input(ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_release_input(ngx_http_proxy_v2_session_t *sess);
static ngx_int_t ngx_http_proxy_v2_read_stream(
    ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_publish_input(ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_close_input(ngx_http_proxy_v2_stream_t *stream);
static ngx_uint_t ngx_http_proxy_v2_read_expired(
    ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_read_timer(ngx_http_request_t *r);
static void ngx_http_proxy_v2_write_timer(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_check_deadlines(
    ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_drain_output(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_output_t *out);
static void ngx_http_proxy_v2_read_progress(ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_read_input(
    ngx_http_proxy_v2_session_t *sess);
static ngx_int_t ngx_http_proxy_v2_read_ready(
    ngx_http_proxy_v2_session_t *sess);
static ngx_int_t ngx_http_proxy_v2_handle_session_read(
    ngx_http_proxy_v2_session_t *sess, ssize_t n);
static ngx_int_t ngx_http_proxy_v2_init_peer(ngx_http_request_t *r,
    ngx_http_upstream_srv_conf_t *us);
static ngx_int_t ngx_http_proxy_v2_init_stream(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_create_stream(ngx_http_request_t *r,
    ngx_http_proxy_v2_peer_t *peer, ngx_http_proxy_v2_session_t *session,
    ngx_uint_t reuse);
static void ngx_http_proxy_v2_init_stream_connection(
    ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_connection_handler(ngx_event_t *ev);
static void ngx_http_proxy_v2_stream_handler(ngx_event_t *ev);
static void ngx_http_proxy_v2_queue_delivery(ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_deliver_handler(ngx_event_t *ev);
static ngx_int_t ngx_http_proxy_v2_read_response(
    ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_init_input(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_set_read_handler(
    ngx_connection_t *c, ngx_event_handler_pt handler);
static void ngx_http_proxy_v2_set_write_handler(
    ngx_connection_t *c, ngx_event_handler_pt handler);
static ssize_t ngx_http_proxy_v2_recv(ngx_connection_t *c, u_char *buf,
    size_t size);
static ngx_int_t ngx_http_proxy_v2_body_output_filter(void *data,
    ngx_chain_t *in);
static ngx_int_t ngx_http_proxy_v2_process_header(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_process_headers(ngx_http_request_t *r);
static void ngx_http_proxy_v2_set_failure(
    ngx_http_proxy_v2_stream_t *stream, ngx_uint_t failure, ngx_uint_t error);
static ngx_int_t ngx_http_proxy_v2_check_failure(
    ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_fail_stream(
    ngx_http_proxy_v2_stream_t *stream, ngx_uint_t failure, ngx_uint_t error);
static void ngx_http_proxy_v2_cancel_stream(
    ngx_http_proxy_v2_stream_t *stream, ngx_uint_t error);
static void ngx_http_proxy_v2_release_stream(
    ngx_http_proxy_v2_stream_t *stream);
#if (NGX_HTTP_CACHE)
static ngx_int_t ngx_http_proxy_v2_cache_header(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_cache_frame(ngx_http_request_t *r,
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b);
#endif
static ngx_int_t ngx_http_proxy_v2_filter_init(void *data);
static ngx_int_t ngx_http_proxy_v2_finish_response(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_process_control_frame(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_process_body(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_read_body(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_read_trailers(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_check_goaway(
    ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_record_goaway(
    ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_process_frame(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b,
    ngx_http_proxy_v2_stream_t **stream);
static ngx_int_t ngx_http_proxy_v2_process_closed_frame(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_process_data_frame(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b,
    ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_commit_data(
    ngx_http_proxy_v2_stream_t *stream, size_t size);
static ngx_int_t ngx_http_proxy_v2_skip_frame(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_process_header_frame(ngx_http_request_t *r,
    ngx_http_proxy_v2_ctx_t *ctx, ngx_buf_t *b, ngx_uint_t cache);

static ngx_event_pipe_t *ngx_http_proxy_v2_pipe_create(ngx_pool_t *pool);
static ngx_int_t ngx_http_proxy_v2_pipe_reserve(ngx_event_pipe_t *p,
    ngx_uint_t n);
static size_t ngx_http_proxy_v2_pipe_capacity(ngx_event_pipe_t *p,
    size_t *size);
static ngx_chain_t *ngx_http_proxy_v2_pipe_alloc_bufs(ngx_event_pipe_t *p,
    size_t limit);
static ngx_int_t ngx_http_proxy_v2_pipe_commit(ngx_event_pipe_t *p, size_t n);
static ngx_int_t ngx_http_proxy_v2_pipe_finish(ngx_event_pipe_t *p,
    ngx_int_t status);
static ngx_int_t ngx_http_proxy_v2_pipe_run(ngx_event_pipe_t *p,
    ngx_int_t do_write);
static ngx_uint_t ngx_http_proxy_v2_pipe_complete(ngx_event_pipe_t *p);
static void ngx_http_proxy_v2_pipe_error(ngx_event_pipe_t *p);
static void ngx_http_proxy_v2_pipe_cancel(ngx_event_pipe_t *p);
static void ngx_http_proxy_v2_pipe_release_block(ngx_http_proxy_v2_pipe_t *q,
    ngx_http_proxy_v2_pipe_block_t *block);
static ngx_chain_t *ngx_http_proxy_v2_pipe_take_chain(
    ngx_http_proxy_v2_pipe_t *q, ngx_uint_t spill);
static ngx_uint_t ngx_http_proxy_v2_pipe_recycle_busy(
    ngx_http_proxy_v2_pipe_t *q);
static void ngx_http_proxy_v2_pipe_discard(ngx_http_proxy_v2_pipe_t *q);
static ngx_int_t ngx_http_proxy_v2_pipe_write_temp_file(
    ngx_http_proxy_v2_pipe_t *q);
static void ngx_http_proxy_v2_pipe_release_file_chain(
    ngx_http_proxy_v2_pipe_t *q, ngx_chain_t *cl);
static ngx_int_t ngx_http_proxy_v2_pipe_output(ngx_http_proxy_v2_pipe_t *q,
    ngx_uint_t terminal, ngx_int_t flush);

static ngx_int_t ngx_http_proxy_v2_parse_frame(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_validate_frame(
    ngx_http_proxy_v2_session_t *sess);
static ngx_int_t ngx_http_proxy_v2_account_header_frame(
    ngx_http_proxy_v2_session_t *sess);
static ngx_int_t ngx_http_proxy_v2_account_data_frame(
    ngx_http_proxy_v2_session_t *sess, ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_parse_data(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b, size_t *size);
static ngx_int_t ngx_http_proxy_v2_process_data(
    ngx_http_proxy_v2_session_t *sess, size_t size);
static ngx_int_t ngx_http_proxy_v2_parse_header(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_parse_fragment(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_parse_field(
    ngx_http_proxy_v2_session_t *sess, ngx_str_t *field, u_char *p,
    size_t size);
static ngx_int_t ngx_http_proxy_v2_alloc_field(ngx_http_request_t *r,
    ngx_http_proxy_v2_session_t *sess, size_t *budget);
static ngx_int_t ngx_http_proxy_v2_process_field(ngx_http_request_t *r,
    ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_clear_header(ngx_http_proxy_v2_session_t *sess);
static ngx_int_t ngx_http_proxy_v2_validate_header_name(ngx_str_t *s);
static ngx_int_t ngx_http_proxy_v2_validate_header_value(ngx_str_t *s);
static ngx_int_t ngx_http_proxy_v2_parse_rst_stream(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_parse_goaway(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_parse_window_update(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_parse_settings(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_parse_ping(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *b);
static void ngx_http_proxy_v2_queue_reply(ngx_http_proxy_v2_session_t *sess);

static void ngx_http_proxy_v2_send_rst_stream(
    ngx_http_proxy_v2_stream_t *stream, ngx_uint_t error);
static ngx_int_t ngx_http_proxy_v2_send_window_update(
    ngx_http_proxy_v2_session_t *sess, ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_queue_window_update(
    ngx_http_proxy_v2_session_t *sess, ngx_http_proxy_v2_stream_t *stream,
    size_t increment, ngx_http_proxy_v2_control_t **initial);
static ngx_int_t ngx_http_proxy_v2_window_available(
    ngx_http_proxy_v2_session_t *sess, ngx_http_proxy_v2_stream_t *stream,
    size_t *available);
static ngx_int_t ngx_http_proxy_v2_get_control(
    ngx_http_proxy_v2_session_t *sess, ngx_uint_t type, ngx_uint_t id,
    ngx_http_proxy_v2_control_t **control);
static ngx_int_t ngx_http_proxy_v2_reserve_reply(
    ngx_http_proxy_v2_session_t *sess, size_t length);
static void ngx_http_proxy_v2_set_control_header(
    ngx_http_proxy_v2_control_t *control, size_t length, ngx_uint_t flags);
static ngx_int_t ngx_http_proxy_v2_reserve_reset(
    ngx_http_proxy_v2_session_t *sess, ngx_http_proxy_v2_control_t **reset);
static void ngx_http_proxy_v2_release_reset(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_control_t *control);
static void ngx_http_proxy_v2_queue_control(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_control_t *control, ngx_msec_t deadline);
static void ngx_http_proxy_v2_free_control(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_control_t *control, ngx_uint_t sent);
static void ngx_http_proxy_v2_cancel_window_updates(
    ngx_http_proxy_v2_session_t *sess, ngx_uint_t id);
static ngx_uint_t ngx_http_proxy_v2_write_ready(ngx_connection_t *c);
static ngx_uint_t ngx_http_proxy_v2_output_pending(
    ngx_http_proxy_v2_session_t *sess);
static size_t ngx_http_proxy_v2_send_window(ngx_http_proxy_v2_stream_t *stream);
static ngx_uint_t ngx_http_proxy_v2_stream_ready(
    ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_queue_stream(ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_remove_opening(ngx_http_proxy_v2_stream_t *stream);
static ngx_http_proxy_v2_stream_t *ngx_http_proxy_v2_select_stream(
    ngx_http_proxy_v2_session_t *sess);
static ngx_int_t ngx_http_proxy_v2_send(ngx_http_proxy_v2_session_t *sess);
static ngx_int_t ngx_http_proxy_v2_prepare_batch(
    ngx_http_proxy_v2_session_t *sess, ngx_uint_t budget, off_t limit);
static ngx_int_t ngx_http_proxy_v2_write_batch(
    ngx_http_proxy_v2_session_t *sess, off_t limit);
static ngx_uint_t ngx_http_proxy_v2_batch_pending(
    ngx_http_proxy_v2_session_t *sess);
static ngx_uint_t ngx_http_proxy_v2_output_started(
    ngx_http_proxy_v2_session_t *sess);
static ngx_http_proxy_v2_output_t *ngx_http_proxy_v2_stream_output(
    ngx_http_proxy_v2_stream_t *stream);
static ngx_chain_t *ngx_http_proxy_v2_send_chain(ngx_connection_t *c,
    ngx_chain_t *in, off_t limit);
static ngx_int_t ngx_http_proxy_v2_prepare_headers(
    ngx_http_proxy_v2_stream_t *stream, ngx_http_proxy_v2_output_t *out);
static void ngx_http_proxy_v2_next_header_frame(ngx_http_proxy_v2_output_t *out);
static ngx_int_t ngx_http_proxy_v2_prepare_data(
    ngx_http_proxy_v2_stream_t *stream);
static ngx_int_t ngx_http_proxy_v2_prepare_file(
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *src, size_t len);
static void ngx_http_proxy_v2_set_data_frame(ngx_http_proxy_v2_frame_t *f,
    ngx_uint_t id, size_t len, ngx_uint_t last);
static ngx_int_t ngx_http_proxy_v2_write(ngx_http_proxy_v2_session_t *sess,
    off_t limit);
static void ngx_http_proxy_v2_finish_output(
    ngx_http_proxy_v2_session_t *sess, ngx_http_proxy_v2_output_t *out);
static void ngx_http_proxy_v2_free_output(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_output_t *out);
static void ngx_http_proxy_v2_cancel_output(ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_stop_output(ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_block_reading(ngx_http_request_t *r);
static void ngx_http_proxy_v2_notify_output(ngx_http_proxy_v2_stream_t *stream);
static ngx_uint_t ngx_http_proxy_v2_send_expired(
    ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_finish_session(ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_update_output_timer(
    ngx_http_proxy_v2_session_t *sess);
static ngx_int_t ngx_http_proxy_v2_writer(
    ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_post_write(ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_post_feedback(ngx_http_proxy_v2_session_t *sess);
static ngx_uint_t ngx_http_proxy_v2_defer_feedback(
    ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_write_handler(ngx_event_t *ev);
static void ngx_http_proxy_v2_next_write_handler(ngx_event_t *ev);
static void ngx_http_proxy_v2_output_timeout(ngx_event_t *ev);
static void ngx_http_proxy_v2_update_control_timer(
    ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_control_timeout(ngx_event_t *ev);
static void ngx_http_proxy_v2_post_read(ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_read_handler(ngx_event_t *ev);
static void ngx_http_proxy_v2_next_read_handler(ngx_event_t *ev);
static void ngx_http_proxy_v2_update_read_timers(
    ngx_http_proxy_v2_session_t *sess);
static ngx_int_t ngx_http_proxy_v2_read_data(
    ngx_http_proxy_v2_stream_t *stream);

static void ngx_http_proxy_v2_detach_stream(
    ngx_http_proxy_v2_stream_t *stream);
static ngx_http_proxy_v2_stream_t *ngx_http_proxy_v2_find_stream(
    ngx_http_proxy_v2_session_t *session, ngx_uint_t id);
static ngx_rbtree_key_t ngx_http_proxy_v2_session_key(ngx_http_upstream_t *u);
static ngx_http_proxy_v2_session_t *
    ngx_http_proxy_v2_find_session(ngx_http_upstream_t *u,
    ngx_connection_t *completed);
static ngx_int_t ngx_http_proxy_v2_match_session(
    ngx_http_proxy_v2_session_t *session, ngx_http_upstream_t *u);
static ngx_int_t ngx_http_proxy_v2_match_completed(
    ngx_http_proxy_v2_session_t *session, ngx_http_upstream_t *u,
    ngx_connection_t *completed);
static ngx_int_t ngx_http_proxy_v2_reusable_session(
    ngx_http_proxy_v2_session_t *session, ngx_uint_t reserved);
static ngx_int_t ngx_http_proxy_v2_stream_capacity(
    ngx_http_proxy_v2_session_t *session, ngx_uint_t reserved);
static ngx_int_t ngx_http_proxy_v2_check_session(
    ngx_http_proxy_v2_session_t *session);
static ngx_int_t ngx_http_proxy_v2_retain_session(
    ngx_http_proxy_v2_session_t *session);
static ngx_http_proxy_v2_session_t *
    ngx_http_proxy_v2_create_session(ngx_http_request_t *r);
static void ngx_http_proxy_v2_init_session(
    ngx_http_proxy_v2_session_t *session);
static u_char *ngx_http_proxy_v2_log_error(ngx_log_t *log, u_char *buf,
    size_t len);
static void ngx_http_proxy_v2_close_connection(ngx_connection_t *c);
static ngx_int_t ngx_http_proxy_v2_shutdown(ngx_connection_t *c,
    ngx_connection_handler_pt handler);
static void ngx_http_proxy_v2_discard_connection(ngx_connection_t *c,
    ngx_http_proxy_v2_srv_conf_t *conf);
static void ngx_http_proxy_v2_close_peer_connection(ngx_connection_t *c);
static void ngx_http_proxy_v2_clear_peer_connection(ngx_http_upstream_t *u,
    ngx_connection_t *c);
static void ngx_http_proxy_v2_fail_transport(ngx_http_proxy_v2_session_t *sess);
static void ngx_http_proxy_v2_close_session(ngx_http_proxy_v2_session_t *session);
static void ngx_http_proxy_v2_release_session(
    ngx_http_proxy_v2_session_t *session);
static void ngx_http_proxy_v2_remove_idle(ngx_http_proxy_v2_session_t *session);
#if (NGX_HTTP_UPSTREAM_KEEPALIVE)
static void ngx_http_proxy_v2_evict(ngx_connection_t *c);
#endif
static void ngx_http_proxy_v2_idle_session(ngx_http_proxy_v2_session_t *session);
static void ngx_http_proxy_v2_idle_timeout(ngx_event_t *ev);
static ngx_int_t ngx_http_proxy_v2_get_peer(ngx_peer_connection_t *pc,
    void *data);
static ngx_int_t ngx_http_proxy_v2_reserve_connection(ngx_http_upstream_t *u);
static void ngx_http_proxy_v2_release_connection(
    ngx_http_proxy_v2_srv_conf_t *conf);
static void ngx_http_proxy_v2_free_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t state);
static void ngx_http_proxy_v2_notify_peer(ngx_peer_connection_t *pc,
    void *data, ngx_uint_t type);

#if (NGX_HTTP_SSL)
static ngx_int_t ngx_http_proxy_v2_set_session(ngx_peer_connection_t *pc,
    void *data);
static void ngx_http_proxy_v2_save_session(ngx_peer_connection_t *pc,
    void *data);
static void ngx_http_proxy_v2_ssl_save_session(ngx_connection_t *c);
#endif

static void ngx_http_proxy_v2_session_cleanup(void *data);

static void ngx_http_proxy_v2_abort_request(ngx_http_request_t *r);
static void ngx_http_proxy_v2_finalize_request(ngx_http_request_t *r,
    ngx_int_t rc);
static void *ngx_http_proxy_v2_create_srv_conf(ngx_conf_t *cf);
static ngx_int_t ngx_http_proxy_v2_init_process(ngx_cycle_t *cycle);
static void ngx_http_proxy_v2_exit_process(ngx_cycle_t *cycle);


static ngx_command_t  ngx_http_proxy_v2_commands[] = {

    { ngx_string("proxy_http2_max_conns"),
      NGX_HTTP_UPS_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_proxy_v2_srv_conf_t, max_conns),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_proxy_v2_module_ctx = {
    NULL,                                  /* preconfiguration */
    NULL,                                  /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    ngx_http_proxy_v2_create_srv_conf,     /* create server configuration */
    NULL,                                  /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


ngx_module_t  ngx_http_proxy_v2_module = {
    NGX_MODULE_V1,
    &ngx_http_proxy_v2_module_ctx,         /* module context */
    ngx_http_proxy_v2_commands,            /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    ngx_http_proxy_v2_init_process,        /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    ngx_http_proxy_v2_exit_process,        /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_rbtree_t       ngx_http_proxy_v2_sessions;
static ngx_rbtree_node_t  ngx_http_proxy_v2_sessions_sentinel;
static ngx_queue_t        ngx_http_proxy_v2_sessions_queue;
static ngx_queue_t        ngx_http_proxy_v2_connecting;
static ngx_queue_t        ngx_http_proxy_v2_closing;


static const ngx_event_pipe_ops_t  ngx_http_proxy_v2_pipe_ops = {
    ngx_http_proxy_v2_pipe_run,
    ngx_http_proxy_v2_pipe_complete,
    ngx_http_proxy_v2_pipe_error,
    ngx_http_proxy_v2_pipe_cancel
};


static u_char  ngx_http_proxy_v2_connection_start[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"         /* connection preface */

    "\x00\x00\x12\x04\x00\x00\x00\x00\x00"     /* settings frame */
    "\x00\x01\x00\x00\x00\x00"                 /* header table size */
    "\x00\x02\x00\x00\x00\x00"                 /* disable push */
    "\x00\x04\x00\x00\x00\x00"                 /* initial window */

    "\x00\x00\x04\x08\x00\x00\x00\x00\x00"     /* window update frame */
    "\x7f\xff\x00\x00";


ngx_int_t
ngx_http_proxy_v2_handler(ngx_http_request_t *r)
{
    ngx_int_t                    rc;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_ctx_t     *ctx;
    ngx_http_proxy_loc_conf_t   *plcf;
#if (NGX_HTTP_CACHE)
    ngx_http_proxy_main_conf_t  *pmcf;
#endif

    if (ngx_http_upstream_create(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_proxy_v2_ctx_t));
    if (ctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_http_set_ctx(r, ctx, ngx_http_proxy_v2_module);

    ngx_http_set_ctx(r, &ctx->ctx, ngx_http_proxy_module);

    plcf = ngx_http_get_module_loc_conf(r, ngx_http_proxy_module);

    plcf->upstream.preserve_output = 1;

    u = r->upstream;

    if (plcf->proxy_lengths == NULL) {
        ctx->ctx.vars = plcf->vars;
        u->schema = plcf->vars.schema;
#if (NGX_HTTP_SSL)
        u->ssl = plcf->ssl;
#endif

    } else {
        if (ngx_http_proxy_eval(r, &ctx->ctx, plcf) != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }

#if (NGX_HTTP_SSL)
    ngx_str_set(&u->ssl_alpn_protocol, NGX_HTTP_V2_ALPN_PROTO);
#endif

    u->output.tag = (ngx_buf_tag_t) &ngx_http_proxy_v2_module;

    u->conf = &plcf->upstream;

#if (NGX_HTTP_CACHE)
    pmcf = ngx_http_get_module_main_conf(r, ngx_http_proxy_module);

    u->caches = &pmcf->caches;
    u->create_key = ngx_http_proxy_create_key;
#endif

    u->create_request = ngx_http_proxy_v2_create_request;
    u->reinit_request = ngx_http_proxy_v2_reinit_request;
    u->init_peer = ngx_http_proxy_v2_init_peer;
    u->init_connection = ngx_http_proxy_v2_init_stream;
    u->process_header = ngx_http_proxy_v2_process_header;
    u->abort_request = ngx_http_proxy_v2_abort_request;
    u->finalize_request = ngx_http_proxy_v2_finalize_request;

    if (plcf->redirects) {
        u->rewrite_redirect = ngx_http_proxy_rewrite_redirect;
    }

    if (plcf->cookie_domains || plcf->cookie_paths || plcf->cookie_flags) {
        u->rewrite_cookie = ngx_http_proxy_rewrite_cookie;
    }

    u->buffering = 1;

    u->pipe = ngx_http_proxy_v2_pipe_create(r->pool);
    if (u->pipe == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    u->pipe->input_ctx = r;
    u->pipe->bufs = u->conf->bufs;
    u->pipe->pool = r->pool;

    u->input_filter_init = ngx_http_proxy_v2_filter_init;
    u->input_filter_ctx = r;

    u->accel = 1;

    if (!plcf->upstream.request_buffering
        && plcf->body_values == NULL && plcf->upstream.pass_request_body)
    {
        r->request_body_no_buffering = 1;
    }

    rc = ngx_http_read_client_request_body(r, ngx_http_upstream_init);

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        return rc;
    }

    return NGX_DONE;
}


static ngx_int_t
ngx_http_proxy_v2_create_request(ngx_http_request_t *r)
{
    u_char                       *p, *tmp, *key_tmp, *val_tmp, *headers_frame,
                                 *headers_end;
    size_t                        len, headers_len, tmp_len,
                                  key_len, val_len, uri_len,
                                  loc_len, body_len;
    uintptr_t                     escape;
    ngx_buf_t                    *b;
    ngx_str_t                     method, host;
    ngx_uint_t                    i, next, unparsed_uri;
    ngx_chain_t                  *cl, *body;
    ngx_list_part_t              *part;
    ngx_table_elt_t              *header;
    ngx_http_upstream_t          *u;
    ngx_http_proxy_v2_ctx_t      *ctx;
    ngx_http_script_code_pt       code;
    ngx_http_script_engine_t      e, le;
    ngx_http_proxy_headers_t     *headers;
    ngx_http_proxy_v2_frame_t    *f;
    ngx_http_proxy_loc_conf_t    *plcf;
    ngx_http_script_len_code_pt   lcode;

    u = r->upstream;

    plcf = ngx_http_get_module_loc_conf(r, ngx_http_proxy_module);

#if (NGX_HTTP_CACHE)
    headers = u->cacheable ? &plcf->headers_cache : &plcf->headers;
#else
    headers = &plcf->headers;
#endif

    if (u->method.len) {
        /* HEAD was changed to GET to cache response */
        method = u->method;

    } else if (plcf->method) {
        if (ngx_http_complex_value(r, plcf->method, &method) != NGX_OK) {
            return NGX_ERROR;
        }

    } else {
        method = r->method_name;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    if (method.len == 4
        && ngx_strncasecmp(method.data, (u_char *) "HEAD", 4) == 0)
    {
        ctx->ctx.head = 1;
    }

    len = sizeof(ngx_http_proxy_v2_frame_t);               /* headers frame */

    headers_len = 0;

    /* :method header */

    if ((method.len == 3 && ngx_strncmp(method.data, "GET", 3) == 0)
        || (method.len == 4 && ngx_strncmp(method.data, "POST", 4) == 0))
    {
        len += 1;
        tmp_len = 0;

    } else {
        if (method.len > NGX_HTTP_V2_MAX_FIELD) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "too long http2 method: \"%V\"", &method);
            return NGX_ERROR;
        }

        len += 1 + NGX_HTTP_V2_INT_OCTETS + method.len;
        tmp_len = method.len;
    }

    /* :scheme header */

    len += 1;

    /* :path header */

    escape = 0;
    loc_len = 0;
    unparsed_uri = 0;

    if (plcf->proxy_lengths && ctx->ctx.vars.uri.len) {
        uri_len = ctx->ctx.vars.uri.len;

    } else if (ctx->ctx.vars.uri.len == 0 && r->valid_unparsed_uri) {
        unparsed_uri = 1;
        uri_len = r->unparsed_uri.len;

    } else {
        loc_len = (r->valid_location && ctx->ctx.vars.uri.len)
                  ? ngx_min(plcf->location.len, r->uri.len) : 0;

        if (r->quoted_uri || r->internal) {
            escape = 2 * ngx_escape_uri(NULL, r->uri.data + loc_len,
                                        r->uri.len - loc_len, NGX_ESCAPE_URI);
        }

        uri_len = ctx->ctx.vars.uri.len + r->uri.len - loc_len + escape
                  + sizeof("?") - 1 + r->args.len;
    }

    if (uri_len == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "zero length URI to proxy");
        return NGX_ERROR;
    }

    if (uri_len > NGX_HTTP_V2_MAX_FIELD) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "too long http2 URI");
        return NGX_ERROR;
    }

    len += 1 + NGX_HTTP_V2_INT_OCTETS + uri_len;

    if (tmp_len < uri_len) {
        tmp_len = uri_len;
    }

    /* :authority header */

    host.len = 0;
#if (NGX_SUPPRESS_WARN)
    host.data = NULL;
#endif

    if (plcf->host_value
        && ngx_http_complex_value(r, plcf->host_value, &host) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (host.len == 0) {
        host = ctx->ctx.vars.host_header;
    }

    if (host.len > NGX_HTTP_V2_MAX_FIELD) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "too long http2 host: \"%V\"", &host);
        return NGX_ERROR;
    }

    len += 1 + NGX_HTTP_V2_INT_OCTETS + host.len;

    if (tmp_len < host.len) {
        tmp_len = host.len;
    }

    /* other headers */

    ngx_memzero(&le, sizeof(ngx_http_script_engine_t));

    ngx_http_script_flush_no_cacheable_variables(r, plcf->body_flushes);
    ngx_http_script_flush_no_cacheable_variables(r, headers->flushes);

    body_len = 0;

    if (plcf->body_lengths) {
        le.ip = plcf->body_lengths->elts;
        le.request = r;
        le.flushed = 1;

        while (*(uintptr_t *) le.ip) {
            lcode = *(ngx_http_script_len_code_pt *) le.ip;
            body_len += lcode(&le);
        }

        ctx->ctx.internal_body_length = body_len;

    } else if (r->headers_in.chunked && r->reading_body) {
        ctx->ctx.internal_body_length = -1;

    } else if (r->discard_body) {
        ctx->ctx.internal_body_length = 0;

    } else {
        ctx->ctx.internal_body_length = r->headers_in.content_length_n;
    }

    le.ip = headers->lengths->elts;
    le.request = r;
    le.flushed = 1;

    while (*(uintptr_t *) le.ip) {

        lcode = *(ngx_http_script_len_code_pt *) le.ip;
        key_len = lcode(&le);

        for (val_len = 0; *(uintptr_t *) le.ip; val_len += lcode(&le)) {
            lcode = *(ngx_http_script_len_code_pt *) le.ip;
        }
        le.ip += sizeof(uintptr_t);

        if (val_len == 0) {
            continue;
        }

        if (key_len > NGX_HTTP_V2_MAX_FIELD) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "too long http2 header name");
            return NGX_ERROR;
        }

        if (val_len > NGX_HTTP_V2_MAX_FIELD) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "too long http2 header value");
            return NGX_ERROR;
        }

        headers_len += 1 + NGX_HTTP_V2_INT_OCTETS + key_len
                         + NGX_HTTP_V2_INT_OCTETS + val_len;

        if (tmp_len < key_len) {
            tmp_len = key_len;
        }

        if (tmp_len < val_len) {
            tmp_len = val_len;
        }
    }

    len += headers_len;

    if (plcf->upstream.pass_request_headers) {
        part = &r->headers_in.headers.part;
        header = part->elts;

        for (i = 0; /* void */; i++) {

            if (i >= part->nelts) {
                if (part->next == NULL) {
                    break;
                }

                part = part->next;
                header = part->elts;
                i = 0;
            }

            if (ngx_hash_find(&headers->hash, header[i].hash,
                              header[i].lowcase_key, header[i].key.len))
            {
                continue;
            }

            if (header[i].key.len > NGX_HTTP_V2_MAX_FIELD) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "too long http2 header name: \"%V\"",
                              &header[i].key);
                return NGX_ERROR;
            }

            if (header[i].value.len > NGX_HTTP_V2_MAX_FIELD) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "too long http2 header value: \"%V: %V\"",
                              &header[i].key, &header[i].value);
                return NGX_ERROR;
            }

            len += 1 + NGX_HTTP_V2_INT_OCTETS + header[i].key.len
                     + NGX_HTTP_V2_INT_OCTETS + header[i].value.len;

            if (tmp_len < header[i].key.len) {
                tmp_len = header[i].key.len;
            }

            if (tmp_len < header[i].value.len) {
                tmp_len = header[i].value.len;
            }
        }
    }

    /* continuation frames */

    len += sizeof(ngx_http_proxy_v2_frame_t)
           * (len / NGX_HTTP_V2_DEFAULT_FRAME_SIZE);


    b = ngx_create_temp_buf(r->pool, len);
    if (b == NULL) {
        return NGX_ERROR;
    }

    cl = ngx_alloc_chain_link(r->pool);
    if (cl == NULL) {
        return NGX_ERROR;
    }

    cl->buf = b;
    cl->next = NULL;

    tmp = ngx_palloc(r->pool, tmp_len * 3);
    if (tmp == NULL) {
        return NGX_ERROR;
    }

    key_tmp = tmp + tmp_len;
    val_tmp = tmp + 2 * tmp_len;

    /* headers frame */

    headers_frame = b->last;

    f = (ngx_http_proxy_v2_frame_t *) b->last;
    b->last += sizeof(ngx_http_proxy_v2_frame_t);

    f->length_0 = 0;
    f->length_1 = 0;
    f->length_2 = 0;
    f->type = NGX_HTTP_V2_HEADERS_FRAME;
    f->flags = 0;
    f->stream_id_0 = 0;
    f->stream_id_1 = 0;
    f->stream_id_2 = 0;
    f->stream_id_3 = 1;

    if (method.len == 3 && ngx_strncmp(method.data, "GET", 3) == 0) {
        *b->last++ = ngx_http_v2_indexed(NGX_HTTP_V2_METHOD_GET_INDEX);

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy header: \":method: GET\"");

    } else if (method.len == 4 && ngx_strncmp(method.data, "POST", 4) == 0) {
        *b->last++ = ngx_http_v2_indexed(NGX_HTTP_V2_METHOD_POST_INDEX);

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy header: \":method: POST\"");

    } else {
        *b->last++ = ngx_http_v2_inc_indexed(NGX_HTTP_V2_METHOD_INDEX);
        b->last = ngx_http_v2_write_value(b->last, method.data,
                                          method.len, tmp);

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy header: \":method: %V\"", &method);
    }

#if (NGX_HTTP_SSL)
    if (u->ssl) {
        *b->last++ = ngx_http_v2_indexed(NGX_HTTP_V2_SCHEME_HTTPS_INDEX);

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy header: \":scheme: https\"");
    } else
#endif
    {
        *b->last++ = ngx_http_v2_indexed(NGX_HTTP_V2_SCHEME_HTTP_INDEX);

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy header: \":scheme: http\"");
    }

    if (plcf->proxy_lengths && ctx->ctx.vars.uri.len) {

        *b->last++ = ngx_http_v2_inc_indexed(NGX_HTTP_V2_PATH_INDEX);
        b->last = ngx_http_v2_write_value(b->last, ctx->ctx.vars.uri.data,
                                          ctx->ctx.vars.uri.len, tmp);

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy header: \":path: %V\"", &ctx->ctx.vars.uri);

    } else if (unparsed_uri) {

        if (r->unparsed_uri.len == 1 && r->unparsed_uri.data[0] == '/') {
            *b->last++ = ngx_http_v2_indexed(NGX_HTTP_V2_PATH_ROOT_INDEX);

        } else {
            *b->last++ = ngx_http_v2_inc_indexed(NGX_HTTP_V2_PATH_INDEX);
            b->last = ngx_http_v2_write_value(b->last, r->unparsed_uri.data,
                                              r->unparsed_uri.len, tmp);
        }

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy header: \":path: %V\"", &r->unparsed_uri);

    } else {
        p = val_tmp;

        if (r->valid_location) {
            p = ngx_copy(p, ctx->ctx.vars.uri.data, ctx->ctx.vars.uri.len);
        }

        if (escape) {
            ngx_escape_uri(p, r->uri.data + loc_len,
                           r->uri.len - loc_len, NGX_ESCAPE_URI);
            p += r->uri.len - loc_len + escape;

        } else {
            p = ngx_copy(p, r->uri.data + loc_len, r->uri.len - loc_len);
        }

        if (r->args.len > 0) {
            *p++ = '?';
            p = ngx_copy(p, r->args.data, r->args.len);
        }

        *b->last++ = ngx_http_v2_inc_indexed(NGX_HTTP_V2_PATH_INDEX);
        b->last = ngx_http_v2_write_value(b->last, val_tmp, p - val_tmp, tmp);

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy header: \":path: %*s\"", p - val_tmp,
                       val_tmp);
    }

    *b->last++ = ngx_http_v2_inc_indexed(NGX_HTTP_V2_AUTHORITY_INDEX);
    b->last = ngx_http_v2_write_value(b->last, host.data, host.len, tmp);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy header: \":authority: %V\"", &host);

    ngx_memzero(&e, sizeof(ngx_http_script_engine_t));

    e.ip = headers->values->elts;
    e.request = r;
    e.flushed = 1;

    le.ip = headers->lengths->elts;

    headers_end = b->last + headers_len;

    while (*(uintptr_t *) le.ip) {

        lcode = *(ngx_http_script_len_code_pt *) le.ip;
        key_len = lcode(&le);

        for (val_len = 0; *(uintptr_t *) le.ip; val_len += lcode(&le)) {
            lcode = *(ngx_http_script_len_code_pt *) le.ip;
        }
        le.ip += sizeof(uintptr_t);

        if (val_len == 0) {
            e.skip = 1;

            while (*(uintptr_t *) e.ip) {
                code = *(ngx_http_script_code_pt *) e.ip;
                code((ngx_http_script_engine_t *) &e);
            }
            e.ip += sizeof(uintptr_t);

            e.skip = 0;

            continue;
        }

        if (headers_end - b->last < 1) {
            ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                          "no buffer space in HTTP/2 create request");
            return NGX_ERROR;
        }

        *b->last++ = 0;

        e.pos = key_tmp;
        e.end = key_tmp + tmp_len;

        code = *(ngx_http_script_code_pt *) e.ip;
        code((ngx_http_script_engine_t *) &e);

        if (e.status) {
            return NGX_ERROR;
        }

        key_len = e.pos - key_tmp;

        if (headers_end - b->last
            < (ssize_t) (NGX_HTTP_V2_INT_OCTETS + key_len))
        {
            ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                          "no buffer space in HTTP/2 create request");
            return NGX_ERROR;
        }

        b->last = ngx_http_v2_write_name(b->last, key_tmp, key_len, tmp);

        e.pos = val_tmp;
        e.end = val_tmp + tmp_len;

        while (*(uintptr_t *) e.ip) {
            code = *(ngx_http_script_code_pt *) e.ip;
            code((ngx_http_script_engine_t *) &e);
        }
        e.ip += sizeof(uintptr_t);

        if (e.status) {
            return NGX_ERROR;
        }

        val_len = e.pos - val_tmp;

        if (headers_end - b->last
            < (ssize_t) (NGX_HTTP_V2_INT_OCTETS + val_len))
        {
            ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                          "no buffer space in HTTP/2 create request");
            return NGX_ERROR;
        }

        b->last = ngx_http_v2_write_value(b->last, val_tmp, val_len, tmp);

#if (NGX_DEBUG)
        if (r->connection->log->log_level & NGX_LOG_DEBUG_HTTP) {
            ngx_strlow(key_tmp, key_tmp, key_len);

            ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy header: \"%*s: %*s\"",
                           key_len, key_tmp, val_len, val_tmp);
        }
#endif
    }

    if (plcf->upstream.pass_request_headers) {
        part = &r->headers_in.headers.part;
        header = part->elts;

        for (i = 0; /* void */; i++) {

            if (i >= part->nelts) {
                if (part->next == NULL) {
                    break;
                }

                part = part->next;
                header = part->elts;
                i = 0;
            }

            if (ngx_hash_find(&headers->hash, header[i].hash,
                              header[i].lowcase_key, header[i].key.len))
            {
                continue;
            }

            *b->last++ = 0;

            b->last = ngx_http_v2_write_name(b->last, header[i].key.data,
                                             header[i].key.len, tmp);

            b->last = ngx_http_v2_write_value(b->last, header[i].value.data,
                                              header[i].value.len, tmp);

#if (NGX_DEBUG)
            if (r->connection->log->log_level & NGX_LOG_DEBUG_HTTP) {
                ngx_strlow(tmp, header[i].key.data, header[i].key.len);

                ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                               "http proxy header: \"%*s: %V\"",
                               header[i].key.len, tmp, &header[i].value);
            }
#endif
        }
    }

    /* update headers frame length */

    len = b->last - headers_frame - sizeof(ngx_http_proxy_v2_frame_t);

    if (len > NGX_HTTP_V2_DEFAULT_FRAME_SIZE) {
        len = NGX_HTTP_V2_DEFAULT_FRAME_SIZE;
        next = 1;

    } else {
        next = 0;
    }

    f = (ngx_http_proxy_v2_frame_t *) headers_frame;

    f->length_0 = (u_char) ((len >> 16) & 0xff);
    f->length_1 = (u_char) ((len >> 8) & 0xff);
    f->length_2 = (u_char) (len & 0xff);

    /* create additional continuation frames */

    p = headers_frame;

    while (next) {
        p += sizeof(ngx_http_proxy_v2_frame_t) + NGX_HTTP_V2_DEFAULT_FRAME_SIZE;
        len = b->last - p;

        ngx_memmove(p + sizeof(ngx_http_proxy_v2_frame_t), p, len);
        b->last += sizeof(ngx_http_proxy_v2_frame_t);

        if (len > NGX_HTTP_V2_DEFAULT_FRAME_SIZE) {
            len = NGX_HTTP_V2_DEFAULT_FRAME_SIZE;
            next = 1;

        } else {
            next = 0;
        }

        f = (ngx_http_proxy_v2_frame_t *) p;

        f->length_0 = (u_char) ((len >> 16) & 0xff);
        f->length_1 = (u_char) ((len >> 8) & 0xff);
        f->length_2 = (u_char) (len & 0xff);
        f->type = NGX_HTTP_V2_CONTINUATION_FRAME;
        f->flags = 0;
        f->stream_id_0 = 0;
        f->stream_id_1 = 0;
        f->stream_id_2 = 0;
        f->stream_id_3 = 1;
    }

    f->flags |= NGX_HTTP_V2_END_HEADERS_FLAG;

    ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy header: %*xs%s, len: %uz",
                   (size_t) ngx_min(b->last - b->pos, 256), b->pos,
                   b->last - b->pos > 256 ? "..." : "",
                   b->last - b->pos);

    if (r->request_body_no_buffering) {

        u->request_bufs = cl;

    } else if (plcf->body_values == NULL && plcf->upstream.pass_request_body) {

        body = u->request_bufs;
        u->request_bufs = cl;

        if (body == NULL) {
            f = (ngx_http_proxy_v2_frame_t *) headers_frame;
            f->flags |= NGX_HTTP_V2_END_STREAM_FLAG;
        }

        while (body) {
            b = ngx_alloc_buf(r->pool);
            if (b == NULL) {
                return NGX_ERROR;
            }

            ngx_memcpy(b, body->buf, sizeof(ngx_buf_t));

            cl->next = ngx_alloc_chain_link(r->pool);
            if (cl->next == NULL) {
                return NGX_ERROR;
            }

            cl = cl->next;
            cl->buf = b;

            body = body->next;
        }

        b->last_buf = 1;

    } else if (body_len) {

        u->request_bufs = cl;

        b = ngx_create_temp_buf(r->pool, body_len);
        if (b == NULL) {
            return NGX_ERROR;
        }

        cl->next = ngx_alloc_chain_link(r->pool);
        if (cl->next == NULL) {
            return NGX_ERROR;
        }

        cl = cl->next;
        cl->buf = b;

        e.ip = plcf->body_values->elts;
        e.pos = b->last;
        e.end = b->last + body_len;
        e.request = r;
        e.flushed = 1;
        e.skip = 0;

        while (*(uintptr_t *) e.ip) {
            code = *(ngx_http_script_code_pt *) e.ip;
            code((ngx_http_script_engine_t *) &e);
        }

        if (e.status) {
            return NGX_ERROR;
        }

        b->last = e.pos;
        b->last_buf = 1;

    } else {
        u->request_bufs = cl;

        f = (ngx_http_proxy_v2_frame_t *) headers_frame;
        f->flags |= NGX_HTTP_V2_END_STREAM_FLAG;

        b->last_buf = 1;
    }

    u->output.output_filter = ngx_http_proxy_v2_body_output_filter;
    u->output.filter_ctx = r;

    b->flush = 1;
    cl->next = NULL;

    return ngx_http_proxy_v2_save_request(r);
}


static ngx_int_t
ngx_http_proxy_v2_save_request(ngx_http_request_t *r)
{
    ngx_chain_t                      *cl;
    ngx_http_proxy_v2_ctx_t          *ctx;
    ngx_http_proxy_v2_request_buf_t  *saved;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    if (ngx_array_init(&ctx->request_bufs, r->pool, 4,
                       sizeof(ngx_http_proxy_v2_request_buf_t))
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    for (cl = r->upstream->request_bufs; cl; cl = cl->next) {
        saved = ngx_array_push(&ctx->request_bufs);
        if (saved == NULL) {
            return NGX_ERROR;
        }

        saved->buf = cl->buf;
        saved->pos = cl->buf->pos;
        saved->last = cl->buf->last;
        saved->file_pos = cl->buf->file_pos;
        saved->file_last = cl->buf->file_last;
        saved->in_file = cl->buf->in_file;
    }

    return NGX_OK;
}


static void
ngx_http_proxy_v2_restore_request(ngx_http_proxy_v2_ctx_t *ctx)
{
    ngx_uint_t                        i;
    ngx_http_proxy_v2_request_buf_t  *saved;

    saved = ctx->request_bufs.elts;

    for (i = 0; i < ctx->request_bufs.nelts; i++) {
        saved[i].buf->pos = saved[i].pos;
        saved[i].buf->last = saved[i].last;
        saved[i].buf->file_pos = saved[i].file_pos;
        saved[i].buf->file_last = saved[i].file_last;
        saved[i].buf->in_file = saved[i].in_file;
    }
}


static ngx_int_t
ngx_http_proxy_v2_reinit_request(ngx_http_request_t *r)
{
    ngx_http_proxy_v2_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    if (ctx == NULL) {
        return NGX_OK;
    }

    ctx->status = 0;
    ctx->stream = NULL;

#if (NGX_HTTP_CACHE)
    if (ctx->cache_header_failed) {
        /* Only undo this attempt's cache prefix overflow. */
        r->upstream->cacheable = 1;
        ctx->cache_header_failed = 0;
    }
#endif

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_init_header_budget(ngx_http_request_t *r, size_t *budget)
{
    size_t  size;

    /*
     * Nonempty names bound the field count by the decoded header limit.
     * A Huffman code uses at most 30 bits per decoded byte; the decoder's
     * 8/5 expansion buffer therefore needs at most six times the decoded
     * length plus one byte.  Allow two terminated, aligned strings per
     * field in addition to the amortized list storage.
     *
     * Reserve two initial array pairs outside the remaining allowance:
     * upstream reinitialization can allocate them before the first read
     * allocates them again.  Subsequent 103 responses prepay the next pair.
     */

    size = NGX_HTTP_PROXY_V2_HEADER_FIELD_COST + 2 * (NGX_ALIGNMENT + 1) + 6;

    if (r->upstream->conf->buffer_size
        > (NGX_MAX_SIZE_T_VALUE - 2 * NGX_HTTP_PROXY_V2_HEADER_BLOCK_COST)
          / size)
    {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "too large http2 header buffer size");
        return NGX_ERROR;
    }

    *budget = r->upstream->conf->buffer_size * size;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_account_header(ngx_http_request_t *r, size_t *budget,
    size_t size)
{
    ngx_http_proxy_v2_ctx_t  *ctx;

    if (size > *budget) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "upstream sent too much http2 header data");

        ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

        if (ctx->stream && budget == &ctx->stream->header_budget) {
            ngx_http_proxy_v2_fail_stream(ctx->stream,
                                         NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
                                         NGX_HTTP_PROXY_V2_INTERNAL_ERROR);
        }

        return NGX_ERROR;
    }

    *budget -= size;

    return NGX_OK;
}


static u_char *
ngx_http_proxy_v2_alloc_header(ngx_http_request_t *r,
    size_t *budget, size_t len)
{
    if (len > NGX_MAX_SIZE_T_VALUE - NGX_ALIGNMENT
        || ngx_http_proxy_v2_account_header(r, budget,
                                     ngx_align(len + 1, NGX_ALIGNMENT))
           != NGX_OK)
    {
        return NULL;
    }

    return ngx_pnalloc(r->pool, len + 1);
}


static ngx_int_t
ngx_http_proxy_v2_body_output_filter(void *data, ngx_chain_t *in)
{
    ngx_http_request_t  *r = data;

    ngx_http_proxy_v2_ctx_t      *ctx;
    ngx_http_proxy_v2_stream_t   *stream;
    ngx_http_proxy_v2_session_t  *sess;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy output filter");

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    if (ctx == NULL || ctx->stream == NULL) {
        return NGX_ERROR;
    }

    stream = ctx->stream;
    sess = stream->session;

    if (stream->failure) {
        ngx_post_event(&stream->read, &ngx_posted_events);
        return NGX_AGAIN;
    }

    if (sess->closing) {
        return stream->done ? NGX_OK : NGX_ERROR;
    }

    if (stream->output_stopped) {
        return NGX_OK;
    }

    if (ngx_http_proxy_v2_send_expired(stream)) {
        return NGX_AGAIN;
    }

    if (in) {
        if (ngx_chain_add_copy(r->pool, &stream->in, in) != NGX_OK) {
            return NGX_ERROR;
        }

        if (!stream->ready) {
            ngx_http_proxy_v2_queue_stream(stream);
        }
    }

    if (stream->in || ngx_http_proxy_v2_stream_output(stream))
    {
        if (!stream->send_waiting) {
            stream->send_waiting = 1;
            stream->send_deadline = ngx_current_msec
                                   + r->upstream->conf->send_timeout;
        }

        stream->write.ready = 0;
        ngx_http_proxy_v2_post_write(sess);
        return NGX_AGAIN;
    }

    stream->send_waiting = 0;
    stream->write.ready = 1;

    if (stream->write.timer_set) {
        ngx_del_timer(&stream->write);
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_process_header(ngx_http_request_t *r)
{
    ngx_int_t                    rc;
    ngx_http_proxy_v2_ctx_t     *ctx;
    ngx_http_proxy_v2_stream_t  *stream;

#if (NGX_HTTP_CACHE)
    if (r->cached) {
        return ngx_http_proxy_v2_cache_header(r);
    }
#endif

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);
    if (ctx == NULL || ctx->stream == NULL) {
        return NGX_ERROR;
    }

    stream = ctx->stream;
    rc = ngx_http_proxy_v2_check_failure(stream);
    if (rc != NGX_OK) {
        ngx_http_proxy_v2_fail_stream(stream, stream->failure, stream->error);
        return rc;
    }

    rc = ngx_http_proxy_v2_process_headers(r);

    if (rc == NGX_HTTP_UPSTREAM_INVALID_HEADER) {
        ngx_http_proxy_v2_fail_stream(
            stream, NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
            NGX_HTTP_PROXY_V2_PROTOCOL_ERROR);

    } else if (rc == NGX_HTTP_UPSTREAM_CONNECTION_ERROR || rc == NGX_ERROR) {
        ngx_http_proxy_v2_fail_stream(stream, NGX_HTTP_UPSTREAM_FT_ERROR,
                                      NGX_HTTP_PROXY_V2_INTERNAL_ERROR);
    }

    if (rc == NGX_ERROR && stream->failure != NGX_HTTP_UPSTREAM_FT_TIMEOUT) {
        return NGX_ERROR;
    }

    return stream->failure ? ngx_http_proxy_v2_check_failure(stream) : rc;
}


static ngx_int_t
ngx_http_proxy_v2_process_headers(ngx_http_request_t *r)
{
    ngx_str_t                      *status_line;
    ngx_int_t                       rc, status, goaway_rc;
    ngx_buf_t                      *b;
    ngx_table_elt_t                *h;
    ngx_http_upstream_t            *u;
    ngx_http_proxy_v2_ctx_t        *ctx;
    ngx_http_proxy_v2_stream_t     *stream;
    ngx_http_upstream_header_t     *hh;
    ngx_http_proxy_v2_session_t    *sess;
    ngx_http_upstream_main_conf_t  *umcf;

    u = r->upstream;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    if (ctx == NULL || ctx->stream == NULL) {
        return NGX_ERROR;
    }

    stream = ctx->stream;
    sess = stream->session;
    umcf = ngx_http_get_module_main_conf(r, ngx_http_upstream_module);

    for ( ;; ) {

        rc = ngx_http_proxy_v2_read_stream(stream);

        if (sess->input_error || rc == NGX_ERROR) {
            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        if (stream->rst) {
            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        goaway_rc = ngx_http_proxy_v2_check_goaway(stream);

        if (goaway_rc != NGX_OK) {
            return goaway_rc == NGX_ERROR ? NGX_HTTP_UPSTREAM_INVALID_HEADER
                                         : goaway_rc;
        }

        if (rc != NGX_OK) {
            return rc;
        }

        b = sess->buffer;

        /* DATA, including an empty frame, requires final response headers. */

        if (sess->type == NGX_HTTP_V2_DATA_FRAME) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent unexpected http2 frame: %d",
                          sess->type);
            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        /* headers */

        /* control frames do not count as a response to this attempt */

        stream->response_received = 1;

        for ( ;; ) {

            rc = ngx_http_proxy_v2_process_header_frame(r, ctx, b, 1);

            if (rc == NGX_HTTP_UPSTREAM_CONNECTION_ERROR) {
                return rc;
            }

            if (rc == NGX_AGAIN) {
                break;
            }

            if (rc == NGX_OK) {

                /* a header line has been parsed successfully */

                ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                               "http proxy header: \"%V: %V\"",
                               &sess->name, &sess->value);

                if (sess->name.len && sess->name.data[0] == ':') {

                    if (sess->name.len != sizeof(":status") - 1
                        || ngx_strncmp(sess->name.data, ":status",
                                       sizeof(":status") - 1)
                           != 0)
                    {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "upstream sent invalid header \"%V: %V\"",
                                      &sess->name, &sess->value);
                        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                    }

                    if (ctx->status) {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "upstream sent duplicate :status header");
                        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                    }

                    status_line = &sess->value;

                    if (status_line->len != 3) {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "upstream sent invalid :status \"%V\"",
                                      status_line);
                        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                    }

                    status = ngx_atoi(status_line->data, 3);

                    if (status == NGX_ERROR) {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "upstream sent invalid :status \"%V\"",
                                      status_line);
                        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                    }

                    if (status < NGX_HTTP_OK && status != NGX_HTTP_EARLY_HINTS)
                    {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "upstream sent unexpected :status \"%V\"",
                                      status_line);
                        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                    }

                    u->headers_in.status_n = status;

                    if (u->state && u->state->status == 0) {
                        u->state->status = status;
                    }

                    ctx->status = 1;

                    continue;

                } else if (!ctx->status) {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent no :status header");
                    return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                }

                if (ngx_http_proxy_v2_account_header(r, &stream->header_budget,
                                        NGX_HTTP_PROXY_V2_HEADER_FIELD_COST)
                    != NGX_OK)
                {
                    return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                }

                h = ngx_list_push(&u->headers_in.headers);
                if (h == NULL) {
                    return NGX_ERROR;
                }

                h->key = sess->name;
                h->value = sess->value;
                h->lowcase_key = h->key.data;
                h->hash = ngx_hash_key(h->key.data, h->key.len);

                if (u->headers_in.status_n == NGX_HTTP_EARLY_HINTS) {
                    continue;
                }

                hh = ngx_hash_find(&umcf->headers_in_hash, h->hash,
                                   h->lowcase_key, h->key.len);

                if (hh) {
                    rc = hh->handler(r, h, hh->offset);

                    if (rc != NGX_OK) {
                        return rc;
                    }
                }

                continue;
            }

            if (rc == NGX_HTTP_PARSE_HEADER_DONE) {

                /* a whole header has been parsed successfully */

                if (!ctx->status) {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent no :status header");
                    return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                }

                ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                               "http proxy header done");

                if (u->headers_in.status_n == NGX_HTTP_EARLY_HINTS) {
                    if (stream->end_stream) {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "upstream prematurely closed stream");
                        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                    }

                    if (ngx_http_proxy_v2_account_header(r, &stream->header_budget,
                                        NGX_HTTP_PROXY_V2_HEADER_BLOCK_COST)
                        != NGX_OK)
                    {
                        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                    }

                    ctx->status = 0;
                    return NGX_HTTP_UPSTREAM_EARLY_HINTS;
                }

#if (NGX_HTTP_CACHE)
                if (u->cacheable
                    && (size_t) (u->buffer.pos - u->buffer.start)
                       != r->cache->header_start + sess->header_size)
                {
                    ctx->cache_header_failed = 1;
                    u->cacheable = 0;
                }
#endif

                if (stream->end_stream) {
                    ngx_http_proxy_v2_close_input(stream);

                    if (stream->failure) {
                        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                    }

                    if (stream->in == NULL && stream->output_closed
                        && !sess->closing && !sess->finishing && !sess->goaway)
                    {
                        u->keepalive = 1;
                    }
                }

                return NGX_OK;
            }

            /* there was error while a header line parsing */

            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent invalid header");

            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        /* rc == NGX_AGAIN */

        if (sess->state == ngx_http_proxy_v2_st_start && !sess->input_yield) {
            continue;
        }

        return NGX_AGAIN;
    }
}


#if (NGX_HTTP_CACHE)

static ngx_int_t
ngx_http_proxy_v2_cache_header(ngx_http_request_t *r)
{
    size_t                          budget;
    ngx_int_t                       rc, status;
    ngx_uint_t                      i;
    ngx_buf_t                       b;
    ngx_str_t                      *name, *value;
    ngx_list_part_t                *part;
    ngx_table_elt_t                *h;
    ngx_http_upstream_t            *u;
    ngx_http_proxy_v2_session_t     sess;
    ngx_http_upstream_header_t     *hh;
    ngx_http_upstream_main_conf_t  *umcf;

    u = r->upstream;
    b = u->buffer;

    if (r->cache->body_start <= r->cache->header_start
        || (size_t) (b.last - b.start) < r->cache->body_start)
    {
        goto invalid;
    }

    if (ngx_http_proxy_v2_init_header_budget(r, &budget) != NGX_OK) {
        return NGX_ERROR;
    }

    ngx_memzero(&sess, sizeof(ngx_http_proxy_v2_session_t));
    sess.log = *r->connection->log;
    sess.last_opened_id = 0x7fffffff;
    sess.conf = u->conf;

    umcf = ngx_http_get_module_main_conf(r, ngx_http_upstream_module);

    b.last = b.start + r->cache->body_start;
    status = 0;

    while (b.pos < b.last) {
        if (ngx_http_proxy_v2_parse_frame(&sess, &b) != NGX_OK
            || sess.rest > (size_t) (b.last - b.pos))
        {
            goto invalid;
        }

        if (sess.type == NGX_HTTP_V2_DATA_FRAME) {
            goto invalid;
        }

        if (sess.type != NGX_HTTP_V2_HEADERS_FRAME
            && sess.type != NGX_HTTP_V2_CONTINUATION_FRAME)
        {
            /* Older entries can include controls before HEADERS. */
            b.pos += sess.rest;
            sess.state = ngx_http_proxy_v2_st_start;
            continue;
        }

        for ( ;; ) {
            rc = ngx_http_proxy_v2_parse_header(&sess, &b);
            if (rc == NGX_BUSY) {
                if (ngx_http_proxy_v2_alloc_field(r, &sess, &budget) != NGX_OK)
                {
                    return NGX_ERROR;
                }

                continue;
            }

            if (rc != NGX_OK) {
                break;
            }

            if (ngx_http_proxy_v2_process_field(r, &sess) != NGX_OK) {
                goto invalid;
            }

            name = &sess.name;
            value = &sess.value;

            if (name->len && name->data[0] == ':') {
                if (status || name->len != sizeof(":status") - 1
                    || ngx_strncmp(name->data, ":status", name->len) != 0
                    || value->len != 3)
                {
                    goto invalid;
                }

                status = ngx_atoi(value->data, 3);
                if (status < NGX_HTTP_OK) {
                    goto invalid;
                }

                continue;
            }

            if (!status || budget < NGX_HTTP_PROXY_V2_HEADER_FIELD_COST) {
                goto invalid;
            }

            budget -= NGX_HTTP_PROXY_V2_HEADER_FIELD_COST;
            h = ngx_list_push(&u->headers_in.headers);
            if (h == NULL) {
                return NGX_ERROR;
            }

            h->key = *name;
            h->value = *value;
            h->lowcase_key = h->key.data;
            h->hash = ngx_hash_key(h->key.data, h->key.len);

            if ((name->len == sizeof("content-length") - 1
                 && ngx_strncmp(name->data, "content-length", name->len) == 0)
                || (name->len == sizeof("transfer-encoding") - 1
                    && ngx_strncmp(name->data, "transfer-encoding",
                                   name->len) == 0))
            {
                hh = ngx_hash_find(&umcf->headers_in_hash, h->hash,
                                   h->lowcase_key, name->len);
                if (hh->handler(r, h, hh->offset) != NGX_OK) {
                    goto invalid;
                }
            }
        }

        if (rc == NGX_AGAIN && sess.state == ngx_http_proxy_v2_st_start) {
            continue;
        }

        if (rc != NGX_HTTP_PARSE_HEADER_DONE || !status || b.pos != b.last) {
            goto invalid;
        }

        u->headers_in.status_n = status;
        u->buffer.pos = b.pos;

        if (u->state && u->state->status == 0) {
            u->state->status = status;
        }

        /* Apply the fields only after the entire cached block is valid. */
        part = &u->headers_in.headers.part;
        h = part->elts;

        for (i = 0; /* void */; i++) {
            if (i >= part->nelts) {
                if (part->next == NULL) {
                    break;
                }

                part = part->next;
                h = part->elts;
                i = 0;
            }

            if (&h[i] == u->headers_in.content_length
                || &h[i] == u->headers_in.transfer_encoding)
            {
                continue;
            }

            hh = ngx_hash_find(&umcf->headers_in_hash, h[i].hash,
                               h[i].lowcase_key, h[i].key.len);
            if (hh && hh->handler(r, &h[i], hh->offset) != NGX_OK) {
                return NGX_ERROR;
            }
        }

        return NGX_OK;
    }

invalid:

    /* A replacement response must supply its own cache policy. */
    r->cache->valid_sec = 0;
    r->cache->updating_sec = 0;
    r->cache->error_sec = 0;
    r->cache->valid_msec = 0;
    r->cache->stale_updating = 0;
    r->cache->stale_error = 0;
    ngx_str_null(&r->cache->vary);

    return NGX_HTTP_UPSTREAM_INVALID_HEADER;
}


static ngx_int_t
ngx_http_proxy_v2_cache_frame(ngx_http_request_t *r,
    ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b)
{
    u_char     *pos, *p;
    size_t      limit;
    ngx_int_t   rc;
    ngx_buf_t  *dst;

    dst = &r->upstream->buffer;
    limit = ngx_min((size_t) (dst->end - dst->start), (size_t) (u_short) -1);

    if (r->cache->header_start > limit
        || sess->header_size > limit - r->cache->header_start)
    {
        return ngx_http_proxy_v2_parse_header(sess, b);
    }

    /* header_size includes this frame; rest starts at its payload. */
    p = dst->start + r->cache->header_start + sess->header_size - sess->rest;

    if (sess->frame_state == 0) {
        p -= NGX_HTTP_V2_FRAME_HEADER_SIZE;
        p = ngx_http_v2_write_uint32(p, (sess->rest << 8) | sess->type);
        *p++ = (u_char) sess->flags;
        p = ngx_http_v2_write_sid(p, sess->stream_id);
    }

    pos = b->pos;
    rc = ngx_http_proxy_v2_parse_header(sess, b);

    dst->last = ngx_cpymem(p, pos, b->pos - pos);
    dst->pos = dst->last;

    return rc;
}


#endif


static ngx_int_t
ngx_http_proxy_v2_filter_init(void *data)
{
    ngx_http_request_t          *r = data;
    size_t                       size, maximum;
    ngx_uint_t                   n;
    ngx_event_pipe_t            *p;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_ctx_t     *ctx;
    ngx_http_proxy_v2_stream_t  *stream;

    u = r->upstream;
    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    if (ctx == NULL || ctx->stream == NULL) {
        return NGX_ERROR;
    }

    stream = ctx->stream;

    if (u->headers_in.status_n == NGX_HTTP_NO_CONTENT
        || u->headers_in.status_n == NGX_HTTP_NOT_MODIFIED
        || ctx->ctx.head)
    {
        stream->length = 0;

    } else {
        stream->length = u->headers_in.content_length_n;
    }

    if (ngx_http_proxy_v2_finish_response(r, stream) != NGX_OK) {
        return NGX_ERROR;
    }

    p = u->pipe;

    if (!stream->input_closed && !stream->failure) {
        maximum = p->bufs.size * p->bufs.num;
        size = maximum;

        if (stream->length >= 0 && (uint64_t) stream->length < maximum) {
            size = (size_t) stream->length;
            size += ngx_min((size_t) 256, maximum - size);
        }

        n = 1 + (size - 1) / p->bufs.size;

        if (ngx_http_proxy_v2_pipe_reserve(p, n) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    u->length = stream->done ? 0 : 1;
    p->length = u->length;

    stream->body_started = 1;
    ngx_http_proxy_v2_queue_delivery(stream);

    ngx_http_proxy_v2_read_timer(r);

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_finish_response(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *stream)
{
    if (stream->failure || !stream->input_closed || stream->done) {
        return NGX_OK;
    }

    if (stream->length > 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "upstream prematurely closed stream");
        return NGX_ERROR;
    }

    stream->done = 1;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_process_body(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *stream)
{
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;

    /* Valid committed DATA still drains after an attempt failure. */

    if (stream->failure) {
        return NGX_AGAIN;
    }

    if (ngx_http_proxy_v2_finish_response(r, stream) != NGX_OK) {
        return NGX_ERROR;
    }

    if (!stream->done) {
        return NGX_AGAIN;
    }

    r->upstream->length = 0;
    r->upstream->pipe->length = 0;

    if (stream->in == NULL
        && stream->output_closed
        && !sess->closing && !sess->finishing
        && !sess->goaway)
    {
        r->upstream->keepalive = 1;
    }

    return NGX_DONE;
}


static ngx_int_t
ngx_http_proxy_v2_check_failure(ngx_http_proxy_v2_stream_t *stream)
{
    (void) ngx_http_proxy_v2_send_expired(stream);
    (void) ngx_http_proxy_v2_read_expired(stream);

    switch (stream->failure) {

    case 0:
        return NGX_OK;

    case NGX_HTTP_UPSTREAM_FT_TIMEOUT:
        stream->read.timedout = 1;
        ngx_post_event(&stream->read, &ngx_posted_events);
        return NGX_AGAIN;

    case NGX_HTTP_UPSTREAM_FT_INVALID_HEADER:
        return NGX_HTTP_UPSTREAM_INVALID_HEADER;

    default:
        return NGX_HTTP_UPSTREAM_CONNECTION_ERROR;
    }
}


static void
ngx_http_proxy_v2_set_failure(ngx_http_proxy_v2_stream_t *stream,
    ngx_uint_t failure, ngx_uint_t error)
{
    /* The first failure owns the attempt, independently of event flags. */

    if (stream->failure) {
        return;
    }

    /* Settle elapsed waits before another event can replace their outcome. */

    if (stream->send_waiting && !stream->output_stopped
        && (ngx_msec_int_t) (stream->send_deadline - ngx_current_msec) <= 0)
    {
        stream->send_expired = 1;
    }

    if (stream->read_waiting
        && (ngx_msec_int_t) (stream->read_deadline - ngx_current_msec) <= 0)
    {
        stream->read_expired = 1;
    }

    if (stream->send_expired || stream->read_expired) {
        failure = NGX_HTTP_UPSTREAM_FT_TIMEOUT;
        error = 0;
    }

    stream->failure = failure;
    stream->error = error;
}


static void
ngx_http_proxy_v2_release_stream(ngx_http_proxy_v2_stream_t *stream)
{
    if (stream->active
        && (stream->exited || (stream->input_closed && stream->output_closed)))
    {
        stream->active = 0;
        stream->session->nactive--;

        if (!stream->session->closing && !stream->session->writing) {
            ngx_http_proxy_v2_post_write(stream->session);
        }
    }
}


static void
ngx_http_proxy_v2_cancel_stream(ngx_http_proxy_v2_stream_t *stream,
    ngx_uint_t error)
{
    ngx_uint_t                    end_stream;
    ngx_http_proxy_v2_output_t   *out;
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;
    out = ngx_http_proxy_v2_stream_output(stream);
    end_stream = stream->output_closed
                 || (out && out->started && out->end_stream);

    ngx_http_proxy_v2_stop_output(stream);

    /* Queue the reset before removing grants to preserve the backlog deadline. */

    if (stream->header_started && !stream->rst && !stream->reset_sent
        && (error != NGX_HTTP_PROXY_V2_CANCEL
            || !stream->input_closed || !end_stream)
        && !sess->closing && !sess->input_error)
    {
        ngx_http_proxy_v2_send_rst_stream(stream, error);
        stream->reset_sent = 1;
    }

    ngx_http_proxy_v2_cancel_window_updates(sess, stream->id);

    if (sess->header_stream_id == stream->id) {
        sess->header_discard = 1;
        ngx_http_proxy_v2_clear_header(sess);
    }

    if (sess->input_stream_id == stream->id) {
        ngx_http_proxy_v2_release_input(sess);
    }

    stream->exited = 1;
    ngx_http_proxy_v2_release_stream(stream);
}


static ngx_int_t
ngx_http_proxy_v2_fail_stream(ngx_http_proxy_v2_stream_t *stream,
    ngx_uint_t failure, ngx_uint_t error)
{
    ngx_int_t             rc;
    ngx_http_upstream_t  *u;

    ngx_http_proxy_v2_set_failure(stream, failure, error);

    stream->connection.error = 1;
    stream->read.error = 1;
    stream->read.ready = 1;
    stream->read.delayed = 0;
    stream->read_waiting = 0;

    error = stream->failure == NGX_HTTP_UPSTREAM_FT_TIMEOUT
            ? NGX_HTTP_PROXY_V2_CANCEL : stream->error;

    if (!stream->exited) {
        ngx_http_proxy_v2_cancel_stream(stream, error);
    }

    /* Protocol cancellation can precede input completion on an ended stream. */

    u = stream->request->upstream;
    u->keepalive = 0;
    u->length = 1;
    u->pipe->length = 1;
    stream->done = 0;

    rc = ngx_http_proxy_v2_pipe_finish(u->pipe, NGX_ERROR);

    if (stream->read.timer_set) {
        ngx_del_timer(&stream->read);
    }

    ngx_post_event(&stream->read, &ngx_posted_events);
    ngx_http_proxy_v2_post_read(stream->session);

    return rc;
}


static ngx_int_t
ngx_http_proxy_v2_check_goaway(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_int_t  rc;

    rc = ngx_http_proxy_v2_record_goaway(stream);

    if (rc != NGX_OK) {
        ngx_http_proxy_v2_fail_stream(stream, stream->failure, stream->error);
    }

    return rc;
}


static ngx_int_t
ngx_http_proxy_v2_record_goaway(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_uint_t                    failure;
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;

    if (sess->goaway) {
        stream->request->upstream->keepalive = 0;

        if (stream->input_closed) {
            return NGX_OK;
        }

        if (!stream->header_started
            || sess->goaway_last_stream_id < stream->id)
        {
            if (!stream->failure) {
                failure = stream->response_received
                          ? NGX_HTTP_UPSTREAM_FT_INVALID_HEADER
                          : NGX_HTTP_UPSTREAM_FT_ERROR;

                ngx_http_proxy_v2_set_failure(stream, failure,
                                              sess->goaway_error);

                stream->goaway_excluded =
                    (stream->failure == NGX_HTTP_UPSTREAM_FT_ERROR
                     && sess->goaway_error == 0);
            }

            if (sess->goaway_error || stream->response_received) {
                ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                              "upstream sent goaway with error %ui",
                              sess->goaway_error);
            }

            if (!stream->response_received) {
                return NGX_HTTP_UPSTREAM_CONNECTION_ERROR;
            }

            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


/* NGX_DECLINED hands a header block to its request-side consumer. */

static ngx_int_t
ngx_http_proxy_v2_process_frame(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *b, ngx_http_proxy_v2_stream_t **stream)
{
    ngx_int_t                    rc;
    ngx_uint_t                   header;
    ngx_http_proxy_v2_stream_t  *target;

    *stream = NULL;

    header = sess->state < ngx_http_proxy_v2_st_payload;

    if (header) {
        rc = ngx_http_proxy_v2_parse_frame(sess, b);
        if (rc != NGX_OK) {
            return rc;
        }

        sess->padding = 0;
    }

    target = ngx_http_proxy_v2_find_stream(sess, sess->stream_id);

    if (target && (target->exited || target->input_closed)
        && (target->id != sess->ending_stream_id || target->failure))
    {
        target = NULL;
    }

    if (target == NULL && sess->stream_id) {
        return ngx_http_proxy_v2_process_closed_frame(sess, b);
    }

    rc = ngx_http_proxy_v2_process_control_frame(sess, b);
    if (rc != NGX_DECLINED) {
        return rc;
    }

    if (sess->type == NGX_HTTP_V2_HEADERS_FRAME
        || sess->type == NGX_HTTP_V2_CONTINUATION_FRAME
        || sess->type == NGX_HTTP_V2_DATA_FRAME)
    {
        if (target->input_closed) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent frame for closed stream %ui",
                          sess->stream_id);
            ngx_http_proxy_v2_fail_stream(
                target, NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
                NGX_HTTP_PROXY_V2_PROTOCOL_ERROR);

            return ngx_http_proxy_v2_process_closed_frame(sess, b);
        }

        if (sess->ending_stream_id) {
            ngx_http_proxy_v2_publish_input(sess);
        }

        if (sess->type == NGX_HTTP_V2_DATA_FRAME) {
            rc = ngx_http_proxy_v2_account_data_frame(sess, target);
            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }

            if (rc == NGX_DECLINED) {
                return ngx_http_proxy_v2_process_closed_frame(sess, b);
            }
        }

        if (header) {
            target->request->upstream->response_received = 1;
            target->request->upstream->state->bytes_received +=
                                                NGX_HTTP_V2_FRAME_HEADER_SIZE;

            if (sess->type != NGX_HTTP_V2_DATA_FRAME) {
                target->response_received = 1;
                target->request->upstream->headers_in.header_size +=
                                       NGX_HTTP_V2_FRAME_HEADER_SIZE + sess->rest;
            }

            ngx_http_proxy_v2_read_progress(target);
        }

        if (sess->type == NGX_HTTP_V2_DATA_FRAME) {
            if (ngx_http_proxy_v2_read_expired(target) || target->failure) {
                ngx_http_proxy_v2_fail_stream(target, target->failure,
                                              target->error);
                return ngx_http_proxy_v2_process_closed_frame(sess, b);
            }

            return ngx_http_proxy_v2_process_data_frame(sess, b, target);
        }

        *stream = target;
        return NGX_DECLINED;
    }

    return ngx_http_proxy_v2_skip_frame(sess, b);
}


static ngx_int_t
ngx_http_proxy_v2_process_control_frame(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *b)
{
    ssize_t                      window_update;
    ngx_int_t                    rc;
    ngx_uint_t                   failure;
    ngx_rbtree_t                *tree;
    ngx_rbtree_node_t           *node;
    ngx_http_proxy_v2_stream_t  *stream;

    if (sess->type == NGX_HTTP_V2_RST_STREAM_FRAME) {
        rc = ngx_http_proxy_v2_parse_rst_stream(sess, b);
        if (rc != NGX_OK) {
            return rc;
        }

        stream = ngx_http_proxy_v2_find_stream(sess, sess->stream_id);
        if (stream == NULL) {
            return NGX_OK;
        }

        if (stream->input_closed) {
            if (!stream->rst && sess->error == 0) {
                stream->rst = 1;
                return NGX_OK;
            }

            failure = NGX_HTTP_UPSTREAM_FT_INVALID_HEADER;

        } else {
            failure = NGX_HTTP_UPSTREAM_FT_ERROR;
        }

        stream->rst = 1;
        ngx_log_error(NGX_LOG_ERR, stream->request->connection->log, 0,
                      "upstream rejected request with error %ui", sess->error);

        ngx_http_proxy_v2_fail_stream(stream, failure, sess->error);
        return NGX_OK;
    }

    if (sess->type == NGX_HTTP_V2_GOAWAY_FRAME) {

        rc = ngx_http_proxy_v2_parse_goaway(sess, b);

        if (rc == NGX_AGAIN) {
            return NGX_AGAIN;
        }

        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }

        if (sess->goaway
            && sess->frame_goaway_last_stream_id > sess->goaway_last_stream_id)
        {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent goaway with increasing stream id");
            return NGX_ERROR;
        }

        sess->goaway_last_stream_id = sess->frame_goaway_last_stream_id;

        if (sess->goaway_error == 0) {
            sess->goaway_error = sess->error;
        }

        sess->goaway = 1;

        tree = &sess->streams;

        if (tree->root != tree->sentinel) {
            for (node = ngx_rbtree_min(tree->root, tree->sentinel);
                 node;
                 node = ngx_rbtree_next(tree, node))
            {
                stream = ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);
                (void) ngx_http_proxy_v2_record_goaway(stream);

                if (stream->failure) {
                    ngx_http_proxy_v2_fail_stream(stream, stream->failure,
                                                  stream->error);
                }

                stream->read.ready = 1;
                ngx_post_event(&stream->read, &ngx_posted_events);
            }
        }

        return NGX_OK;
    }

    if (sess->type == NGX_HTTP_V2_WINDOW_UPDATE_FRAME) {

        rc = ngx_http_proxy_v2_parse_window_update(sess, b);

        if (rc == NGX_AGAIN) {
            return NGX_AGAIN;
        }

        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }

        if (sess->window_update == 0) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent zero window update");

            stream = ngx_http_proxy_v2_find_stream(sess, sess->stream_id);
            if (stream) {
                ngx_http_proxy_v2_fail_stream(
                    stream, NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
                    NGX_HTTP_PROXY_V2_PROTOCOL_ERROR);
                return NGX_OK;
            }

            return NGX_ERROR;
        }

        if (sess->stream_id) {

            stream = ngx_http_proxy_v2_find_stream(sess, sess->stream_id);

            if (stream == NULL) {
                ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                              "upstream sent frame for unknown stream %ui",
                              sess->stream_id);
                return NGX_ERROR;
            }

            if (sess->window_update > (size_t) NGX_HTTP_V2_MAX_WINDOW
                                      - stream->send_window)
            {
                ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                              "upstream sent too large window update");
                ngx_http_proxy_v2_fail_stream(
                    stream, NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
                    NGX_HTTP_PROXY_V2_FLOW_CTRL_ERROR);
                return NGX_OK;
            }

            stream->send_window += sess->window_update;

        } else {

            if (sess->window_update > NGX_HTTP_V2_MAX_WINDOW
                                      - sess->send_window)
            {
                ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                              "upstream sent too large window update");
                return NGX_ERROR;
            }

            sess->send_window += sess->window_update;
        }

        ngx_http_proxy_v2_post_write(sess);

        return NGX_OK;
    }

    if (sess->type == NGX_HTTP_V2_SETTINGS_FRAME) {

        tree = &sess->streams;

        for ( ;; ) {
            rc = ngx_http_proxy_v2_parse_settings(sess, b);

            if (rc == NGX_AGAIN) {
                break;
            }

            if (rc == NGX_ERROR || rc == NGX_BUSY) {
                return rc;
            }

            if (rc == NGX_DONE) {
                break;
            }

            /* consume each setting before the parser reuses its result */

            if (sess->setting_id == 0x03) {
                /* SETTINGS_MAX_CONCURRENT_STREAMS, including zero */

                sess->max_streams = sess->setting_value;

                ngx_http_proxy_v2_post_write(sess);
            }

            if (sess->setting_id == 0x04) {
                /* SETTINGS_INITIAL_WINDOW_SIZE */

                window_update = (ssize_t) sess->setting_value
                                - (ssize_t) sess->init_window;

                if (tree->root != tree->sentinel) {
                    for (node = ngx_rbtree_min(tree->root, tree->sentinel);
                         node;
                         node = ngx_rbtree_next(tree, node))
                    {
                        stream = ngx_rbtree_data(node,
                                                ngx_http_proxy_v2_stream_t,
                                                node);

                        if (stream->exited
                            || (stream->input_closed && stream->output_closed))
                        {
                            continue;
                        }

                        if (stream->send_window > 0
                            && window_update > (ssize_t) NGX_HTTP_V2_MAX_WINDOW
                                               - stream->send_window)
                        {
                            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                                          "upstream sent settings frame "
                                          "with too large initial window "
                                          "size: %ui", sess->setting_value);
                            return NGX_ERROR;
                        }

                        stream->send_window += window_update;
                    }
                }

                sess->init_window = sess->setting_value;

                ngx_http_proxy_v2_post_write(sess);
            }
        }

        if (rc == NGX_AGAIN) {
            return NGX_AGAIN;
        }

        if (!(sess->flags & NGX_HTTP_V2_ACK_FLAG)) {
            ngx_http_proxy_v2_queue_reply(sess);
        }

        return NGX_OK;
    }

    if (sess->type == NGX_HTTP_V2_PING_FRAME) {

        rc = ngx_http_proxy_v2_parse_ping(sess, b);

        if (rc != NGX_OK) {
            return rc;
        }

        ngx_http_proxy_v2_queue_reply(sess);

        return NGX_OK;
    }

    if (sess->type == NGX_HTTP_V2_PUSH_PROMISE_FRAME) {
        ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                      "upstream sent unexpected push promise frame");
        return NGX_ERROR;
    }

    return NGX_DECLINED;
}


static ngx_int_t
ngx_http_proxy_v2_process_closed_frame(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *b)
{
    size_t     size;
    ngx_int_t  rc;

    switch (sess->type) {

    case NGX_HTTP_V2_DATA_FRAME:

        if (ngx_http_proxy_v2_account_data_frame(sess, NULL) != NGX_OK) {
            return NGX_ERROR;
        }

        for ( ;; ) {
            rc = ngx_http_proxy_v2_parse_data(sess, b, &size);

            if (rc != NGX_OK) {
                break;
            }

            if (ngx_http_proxy_v2_process_data(sess, size) != NGX_OK) {
                return NGX_ERROR;
            }

            b->pos += size;
        }

        if (rc == NGX_ERROR
            || ngx_http_proxy_v2_send_window_update(sess, NULL) != NGX_OK)
        {
            return NGX_ERROR;
        }

        return rc == NGX_DONE ? NGX_OK : rc;

    case NGX_HTTP_V2_HEADERS_FRAME:
    case NGX_HTTP_V2_CONTINUATION_FRAME:

        if (sess->frame_state == 0 && sess->type == NGX_HTTP_V2_HEADERS_FRAME) {
            sess->header_discard = 1;
            ngx_http_proxy_v2_clear_header(sess);
        }

        rc = ngx_http_proxy_v2_parse_header(sess, b);

        if (rc == NGX_HTTP_PARSE_HEADER_DONE
            || (rc == NGX_AGAIN && sess->state == ngx_http_proxy_v2_st_start))
        {
            return NGX_OK;
        }

        return rc;

    case NGX_HTTP_V2_RST_STREAM_FRAME:
        return ngx_http_proxy_v2_parse_rst_stream(sess, b);

    case NGX_HTTP_V2_WINDOW_UPDATE_FRAME:
        return ngx_http_proxy_v2_parse_window_update(sess, b);

    case NGX_HTTP_V2_PUSH_PROMISE_FRAME:
        return NGX_ERROR;
    }

    return ngx_http_proxy_v2_skip_frame(sess, b);
}


static ngx_int_t
ngx_http_proxy_v2_skip_frame(ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b)
{
    if (b->last - b->pos < (ssize_t) sess->rest) {
        sess->rest -= b->last - b->pos;
        b->pos = b->last;
        return NGX_AGAIN;
    }

    b->pos += sess->rest;
    sess->rest = 0;
    sess->state = ngx_http_proxy_v2_st_start;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_process_data_frame(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *b, ngx_http_proxy_v2_stream_t *stream)
{
    u_char            *pos;
    size_t             size, writable;
    ngx_int_t          rc;
    ngx_chain_t       *chain;
    ngx_event_pipe_t  *p;

    p = stream->request->upstream->pipe;

    for ( ;; ) {
        pos = b->pos;
        rc = ngx_http_proxy_v2_parse_data(sess, b, &size);

        if (b->pos != pos) {
            /* DATA padding is protocol input; the pipe accounts body bytes. */

            stream->request->upstream->state->bytes_received += b->pos - pos;
            ngx_http_proxy_v2_read_progress(stream);

            /* Padding releases reservations even without a body-buffer event. */

            stream->read.ready = 1;
            ngx_http_proxy_v2_queue_delivery(stream);
        }

        if (rc != NGX_OK) {
            break;
        }

        chain = ngx_http_proxy_v2_pipe_alloc_bufs(p, size);
        if (chain == NULL) {
            ngx_log_error(NGX_LOG_ALERT, &sess->log, 0,
                          "no storage for admitted http2 data");
            return NGX_ERROR;
        }

        /* Advertised stream credit reserves these writable pipe tails. */

        writable = chain->buf->end - chain->buf->last;
        size = ngx_min(size, writable);
        ngx_memcpy(chain->buf->last, b->pos, size);

        rc = ngx_http_proxy_v2_commit_data(stream, size);
        b->pos += size;

        if (rc != NGX_OK) {
            return rc == NGX_DECLINED ? NGX_OK : NGX_ERROR;
        }
    }

    if (rc == NGX_DONE && (sess->flags & NGX_HTTP_V2_END_STREAM_FLAG)) {
        ngx_http_proxy_v2_close_input(stream);
        stream->read.ready = 1;
        ngx_http_proxy_v2_queue_delivery(stream);
    }

    if (rc == NGX_ERROR
        || ngx_http_proxy_v2_send_window_update(sess, NULL) != NGX_OK)
    {
        return NGX_ERROR;
    }

    return rc == NGX_DONE ? NGX_OK : rc;
}


static ngx_int_t
ngx_http_proxy_v2_commit_data(ngx_http_proxy_v2_stream_t *stream, size_t size)
{
    ngx_event_pipe_t  *p;

    /* Both copied and directly received DATA publish the borrowed prefix. */

    p = stream->request->upstream->pipe;

    if (stream->length != -1 && (off_t) size > stream->length) {
        if (ngx_http_proxy_v2_pipe_commit(p, 0) != NGX_OK
            || ngx_http_proxy_v2_process_data(stream->session, size) != NGX_OK)
        {
            return NGX_ERROR;
        }

        stream->request->upstream->state->bytes_received += size;
        ngx_log_error(NGX_LOG_ERR, stream->request->connection->log, 0,
                      "upstream sent response body larger "
                      "than indicated content length");
        ngx_http_proxy_v2_fail_stream(stream, NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
                                      NGX_HTTP_PROXY_V2_PROTOCOL_ERROR);
        return NGX_DECLINED;
    }

    if (ngx_http_proxy_v2_pipe_commit(p, size) != NGX_OK) {
        return NGX_ERROR;
    }

    if (stream->length != -1) {
        stream->length -= size;
    }

    if (ngx_http_proxy_v2_process_data(stream->session, size) != NGX_OK) {
        return NGX_ERROR;
    }

    ngx_http_proxy_v2_read_progress(stream);

    stream->read.ready = 1;
    ngx_http_proxy_v2_queue_delivery(stream);

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_read_body(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *stream)
{
    ngx_int_t                     rc;
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;

    for ( ;; ) {
        if (ngx_http_proxy_v2_read_expired(stream)) {
            return NGX_AGAIN;
        }

        if (stream->input_closed) {
            return NGX_DONE;
        }

        if (stream->connection.error || sess->input_error || stream->rst
            || ngx_http_proxy_v2_check_goaway(stream) != NGX_OK)
        {
            return NGX_ERROR;
        }

        rc = ngx_http_proxy_v2_read_stream(stream);

        /* Demux may finish this stream before a later frame or transport error. */

        if (stream->input_closed && !stream->failure) {
            return NGX_DONE;
        }

        if (rc != NGX_OK) {
            return rc == NGX_AGAIN ? NGX_AGAIN : NGX_ERROR;
        }

        /* Dispatch can discover a reset or GOAWAY before the next header. */

        if (stream->connection.error || sess->input_error || stream->rst
            || ngx_http_proxy_v2_check_goaway(stream) != NGX_OK)
        {
            return NGX_ERROR;
        }

        if (ngx_http_proxy_v2_check_input_budget(sess) != NGX_OK) {
            stream->read.ready = 0;
            return NGX_AGAIN;
        }

        rc = ngx_http_proxy_v2_read_trailers(r, stream);
        if (rc != NGX_DONE) {
            return rc;
        }
    }
}


static ngx_int_t
ngx_http_proxy_v2_read_trailers(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *stream)
{
    ngx_int_t                     rc;
    ngx_table_elt_t              *h;
    ngx_http_proxy_v2_ctx_t      *ctx;
    ngx_http_proxy_v2_session_t  *sess;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);
    sess = stream->session;

    for ( ;; ) {
        rc = ngx_http_proxy_v2_process_header_frame(r, ctx, sess->buffer, 0);
        if (rc != NGX_OK) {
            break;
        }

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy trailer: \"%V: %V\"",
                       &sess->name, &sess->value);

        if (sess->name.len && sess->name.data[0] == ':') {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent invalid trailer \"%V: %V\"",
                          &sess->name, &sess->value);
            return NGX_ERROR;
        }

        if (ngx_http_proxy_v2_account_header(r, &stream->header_budget,
                                            NGX_HTTP_PROXY_V2_HEADER_FIELD_COST)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        h = ngx_list_push(&r->upstream->headers_in.trailers);
        if (h == NULL) {
            return NGX_ERROR;
        }

        h->key = sess->name;
        h->value = sess->value;
        h->lowcase_key = h->key.data;
        h->hash = ngx_hash_key(h->key.data, h->key.len);
    }

    if (rc == NGX_AGAIN) {
        return (sess->state == ngx_http_proxy_v2_st_start && !sess->input_yield)
               ? NGX_DONE : NGX_AGAIN;
    }

    if (rc == NGX_HTTP_PARSE_HEADER_DONE) {
        if (stream->end_stream) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy trailer done");
            ngx_http_proxy_v2_close_input(stream);
            return NGX_DONE;
        }

        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "upstream sent trailer without end stream flag");

    } else {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "upstream sent invalid trailer");
    }

    return NGX_ERROR;
}


static ngx_int_t
ngx_http_proxy_v2_account_data_frame(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_stream_t *stream)
{
    ngx_uint_t  error;

    /* Charge the frame once, even if reads resume after stream detachment. */

    if (sess->frame_state) {
        return NGX_OK;
    }

    if (sess->rest > sess->recv_window) {
        ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                      "upstream violated connection flow control, "
                      "received %uz data frame with window %uz",
                      sess->rest, sess->recv_window);
        return NGX_ERROR;
    }

    sess->recv_window -= sess->rest;
    sess->frame_state = 1;
    sess->padding = 0;

    if (stream) {
        if (!stream->body_started || sess->rest > stream->recv_window) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent unexpected http2 data: "
                          "%uz bytes with window %uz",
                          sess->rest, stream->recv_window);

            error = stream->body_started ? NGX_HTTP_PROXY_V2_FLOW_CTRL_ERROR
                                         : NGX_HTTP_PROXY_V2_PROTOCOL_ERROR;

            ngx_http_proxy_v2_fail_stream(stream,
                                          NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
                                          error);

            return NGX_DECLINED;
        }

        stream->recv_window -= sess->rest;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_data(ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b,
    size_t *size)
{
    /*
     * data frame:
     *
     * +---------------+
     * |Pad Length? (8)|
     * +---------------+-----------------------------------------------+
     * |                            Data (*)                         ...
     * +---------------------------------------------------------------+
     * |                           Padding (*)                       ...
     * +---------------------------------------------------------------+
     */

    for ( ;; ) {

        if (sess->state == ngx_http_proxy_v2_st_padding) {

            if (b->last - b->pos < (ssize_t) sess->rest) {
                sess->recv_credit += b->last - b->pos;
                sess->rest -= b->last - b->pos;
                b->pos = b->last;
                return NGX_AGAIN;
            }

            sess->recv_credit += sess->rest;
            b->pos += sess->rest;
            sess->rest = 0;
            sess->state = ngx_http_proxy_v2_st_start;

            return NGX_DONE;
        }

        if (sess->flags & NGX_HTTP_V2_PADDED_FLAG) {

            if (sess->rest == 0) {
                ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                              "upstream sent too short http2 frame");
                return NGX_ERROR;
            }

            if (b->pos == b->last) {
                return NGX_AGAIN;
            }

            sess->flags &= ~NGX_HTTP_V2_PADDED_FLAG;
            sess->padding = *b->pos++;
            sess->rest -= 1;
            sess->recv_credit++;

            if (sess->padding > sess->rest) {
                ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                              "upstream sent http2 frame with too long "
                              "padding: %d in frame %uz",
                              sess->padding, sess->rest);
                return NGX_ERROR;
            }

            continue;
        }

        if (sess->padding == sess->rest) {

            if (sess->padding) {
                sess->state = ngx_http_proxy_v2_st_padding;

            } else {
                sess->state = ngx_http_proxy_v2_st_start;

                return NGX_DONE;
            }

            continue;
        }

        if (b->pos == b->last) {
            return NGX_AGAIN;
        }

        *size = ngx_min((size_t) (b->last - b->pos),
                        sess->rest - sess->padding);

        return NGX_OK;
    }
}


static ngx_int_t
ngx_http_proxy_v2_process_data(ngx_http_proxy_v2_session_t *sess, size_t size)
{
    if (sess->type != NGX_HTTP_V2_DATA_FRAME
        || sess->state != ngx_http_proxy_v2_st_payload
        || (sess->flags & NGX_HTTP_V2_PADDED_FLAG)
        || size == 0
        || sess->rest < sess->padding
        || size > sess->rest - sess->padding)
    {
        ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                      "invalid http2 data consumption: %uz", size);
        return NGX_ERROR;
    }

    sess->rest -= size;
    sess->recv_credit += size;

    return NGX_OK;
}


/*
 * Each stream attempt has its own bounded response pipe.  A receive borrows
 * writable views of the reserved blocks; commit publishes a prefix (zero
 * returns the reservation).  The stream validates framing and body length.
 *
 * Completion follows output handoff and required file writes.  Cancellation
 * detaches the stream but leaves submitted output and in-flight writes owned
 * until they finish.
 */

static ngx_event_pipe_t *
ngx_http_proxy_v2_pipe_create(ngx_pool_t *pool)
{
    ngx_uint_t                 i;
    ngx_http_proxy_v2_pipe_t  *q;

    q = ngx_pcalloc(pool, sizeof(ngx_http_proxy_v2_pipe_t));
    if (q == NULL) {
        return NULL;
    }

    q->pipe.ops = &ngx_http_proxy_v2_pipe_ops;
    q->pipe.pool = pool;
    q->last_in = &q->in;
    q->last_busy = &q->busy;
    q->read_file.fd = NGX_INVALID_FILE;

    /* One submitted file extent and one accumulating extent suffice. */

    for (i = 0; i < 2; i++) {
        q->file_chains[i].chain.buf = &q->file_chains[i].buf;
        q->file_chains[i].chain.next = q->free_file;
        q->free_file = &q->file_chains[i].chain;
    }

    return &q->pipe;
}


static ngx_uint_t
ngx_http_proxy_v2_pipe_complete(ngx_event_pipe_t *p)
{
    return ((ngx_http_proxy_v2_pipe_t *) p)->complete;
}


static ngx_int_t
ngx_http_proxy_v2_pipe_reserve(ngx_event_pipe_t *p, ngx_uint_t n)
{
    ngx_http_proxy_v2_pipe_t        *q;
    ngx_http_proxy_v2_pipe_block_t  *block;

    q = (ngx_http_proxy_v2_pipe_t *) p;

    if (!q->initialized || q->cancelled || q->terminal || q->receiving
        || p->bufs.num <= 0 || p->bufs.size == 0
        || n > (ngx_uint_t) p->bufs.num
        || p->bufs.size > NGX_MAX_SIZE_T_VALUE / (size_t) p->bufs.num)
    {
        return NGX_ERROR;
    }

    while (q->allocated < n) {
        block = ngx_pcalloc(p->pool, sizeof(ngx_http_proxy_v2_pipe_block_t));
        if (block == NULL) {
            return NGX_ERROR;
        }

        block->start = ngx_palloc(p->pool, p->bufs.size);
        if (block->start == NULL) {
            return NGX_ERROR;
        }

        block->pos = block->start;
        block->last = block->start;
        block->end = block->start + p->bufs.size;
        block->next = q->free;
        q->free = block;
        q->allocated++;
        q->capacity += p->bufs.size;
    }

    return NGX_OK;
}


static size_t
ngx_http_proxy_v2_pipe_capacity(ngx_event_pipe_t *p, size_t *size)
{
    ngx_http_proxy_v2_pipe_t  *q;

    q = (ngx_http_proxy_v2_pipe_t *) p;

    if (size) {
        *size = q->allocated * p->bufs.size;
    }

    return q->cancelled || q->terminal ? 0 : q->capacity - q->reserved;
}


static ngx_chain_t *
ngx_http_proxy_v2_pipe_alloc_bufs(ngx_event_pipe_t *p, size_t limit)
{
    size_t                           n;
    ngx_chain_t                     *chain, **last;
    ngx_http_proxy_v2_pipe_t        *q;
    ngx_http_proxy_v2_pipe_block_t  *block, *next, **last_recv;

    q = (ngx_http_proxy_v2_pipe_t *) p;

    if (!q->initialized || q->cancelled || q->terminal || q->receiving) {
        return NULL;
    }

    chain = NULL;
    last = &chain;
    last_recv = &q->receiving;
    block = q->recv_block ? q->recv_block : q->free;

    for ( ; block && limit; block = next) {
        next = block == q->recv_block ? q->free : block->next;
        n = ngx_min(limit, (size_t) (block->end - block->last));
        if (n == 0) {
            continue;
        }

        if (block != q->recv_block) {
            q->free = next;
        }

        ngx_memzero(&block->recv_buf, sizeof(ngx_buf_t));
        block->recv_buf.start = block->last;
        block->recv_buf.pos = block->last;
        block->recv_buf.last = block->last;
        block->recv_buf.end = block->last + n;
        block->recv_buf.temporary = 1;
        block->receive.buf = &block->recv_buf;
        block->receive.next = NULL;
        block->recv_next = NULL;
        block->reserved = n;
        *last_recv = block;
        last_recv = &block->recv_next;
        *last = &block->receive;
        last = &block->receive.next;
        q->reserved += n;
        limit -= n;
    }

    return chain;
}


static ngx_int_t
ngx_http_proxy_v2_pipe_commit(ngx_event_pipe_t *p, size_t n)
{
    size_t                           size;
    ngx_http_proxy_v2_pipe_t        *q;
    ngx_http_proxy_v2_pipe_block_t  *block, *next;

    q = (ngx_http_proxy_v2_pipe_t *) p;

    if (q->cancelled || q->receiving == NULL || n > q->reserved) {
        return NGX_ERROR;
    }

    p->read_length += n;
    q->capacity -= n;

    for (block = q->receiving; block; block = next) {
        next = block->recv_next;
        size = ngx_min(n, block->reserved);
        block->reserved = 0;
        n -= size;

        if (size) {
            if (block != q->recv_block) {
                q->recv_block = block;
            }

            block->last += size;

            if (!block->in_queue) {
                block->in_queue = 1;
                block->next = NULL;
                *q->last_in = block;
                q->last_in = &block->next;
            }
        }

        if (!block->busy && !block->in_queue) {
            ngx_http_proxy_v2_pipe_release_block(q, block);
        }
    }

    q->receiving = NULL;
    q->reserved = 0;

    return NGX_OK;
}


static void
ngx_http_proxy_v2_pipe_error(ngx_event_pipe_t *p)
{
    ngx_http_proxy_v2_pipe_t  *q;

    q = (ngx_http_proxy_v2_pipe_t *) p;

    if (!q->cancelled) {
        q->terminal = NGX_ERROR;
        p->upstream_done = 0;
        p->upstream_eof = 0;
        p->upstream_error = 1;
    }
}


static ngx_int_t
ngx_http_proxy_v2_pipe_finish(ngx_event_pipe_t *p, ngx_int_t status)
{
    ngx_http_proxy_v2_pipe_t  *q;

    q = (ngx_http_proxy_v2_pipe_t *) p;

    if (q->cancelled) {
        return NGX_ERROR;
    }

    if (status == NGX_ERROR) {
        ngx_http_proxy_v2_pipe_error(p);
        return NGX_OK;
    }

    if (status != NGX_DONE || !q->initialized || q->receiving) {
        return NGX_ERROR;
    }

    if (q->terminal == 0) {
        q->terminal = status;
    }

    return NGX_OK;
}


static void
ngx_http_proxy_v2_pipe_cancel(ngx_event_pipe_t *p)
{
    ngx_http_proxy_v2_pipe_t        *q;
    ngx_http_proxy_v2_pipe_block_t  *block;

    q = (ngx_http_proxy_v2_pipe_t *) p;

    if (q->cancelled) {
        return;
    }

    q->cancelled = 1;
    q->stream = NULL;

    for (block = q->receiving; block; block = block->recv_next) {
        block->reserved = 0;
    }

    q->receiving = NULL;
    q->reserved = 0;
    ngx_http_proxy_v2_pipe_discard(q);
}


static void
ngx_http_proxy_v2_pipe_release_block(ngx_http_proxy_v2_pipe_t *q,
    ngx_http_proxy_v2_pipe_block_t *block)
{
    block->busy = 0;
    q->progress = 1;

    if (block->in_queue || block->reserved || block->spilling) {
        return;
    }

    if (block == q->recv_block) {
        q->recv_block = NULL;
    }

    q->capacity += block->last - block->start;
    block->pos = block->start;
    block->last = block->start;
    block->next = q->free;
    q->free = block;
}


static ngx_chain_t *
ngx_http_proxy_v2_pipe_take_chain(ngx_http_proxy_v2_pipe_t *q,
    ngx_uint_t spill)
{
    ngx_buf_t                       *b;
    ngx_chain_t                     *cl;
    ngx_http_proxy_v2_pipe_block_t  *block;

    block = q->in;
    q->in = block->next;

    if (q->in == NULL) {
        q->last_in = &q->in;
    }

    block->in_queue = 0;

    if (spill) {
        /*
         * At zero capacity all blocks are full and their receive views have
         * been returned.  The output filter may still hold a prefix.
         */
        block->spilling = 1;
        b = &block->recv_buf;
        cl = &block->receive;

    } else {
        block->busy = 1;
        b = &block->output;
        cl = &block->chain;
    }

    ngx_memzero(b, sizeof(ngx_buf_t));
    b->start = block->start;
    b->end = block->end;
    b->pos = block->pos;
    b->last = block->last;
    b->temporary = 1;
    b->recycled = 1;
    b->flush = 1;
    b->tag = q->pipe.tag;
    cl->buf = b;
    cl->next = NULL;
    block->pos = block->last;

    return cl;
}


static ngx_uint_t
ngx_http_proxy_v2_pipe_recycle_busy(ngx_http_proxy_v2_pipe_t *q)
{
    ngx_uint_t                       progress;
    ngx_chain_t                     *cl;
    ngx_http_proxy_v2_pipe_block_t  *block;

    progress = 0;

    while (q->busy && ngx_buf_size(q->busy->buf) == 0) {
        cl = q->busy;
        q->busy = cl->next;
        progress = 1;

        if (cl->buf->in_file) {
            q->file_busy--;
            cl->next = q->free_file;
            q->free_file = cl;

        } else {
            block = (ngx_http_proxy_v2_pipe_block_t *) cl->buf;
            ngx_http_proxy_v2_pipe_release_block(q, block);
        }
    }

    if (q->busy == NULL) {
        q->last_busy = &q->busy;
    }

    if (!q->pipe.cacheable && q->pipe.cyclic_temp_file
        && q->file_busy == 0 && q->file_out == NULL && !q->pipe.writing)
    {
        q->pipe.temp_file->offset = 0;
    }

    return progress;
}


static void
ngx_http_proxy_v2_pipe_discard(ngx_http_proxy_v2_pipe_t *q)
{
    ngx_http_proxy_v2_pipe_block_t  *block;

    if (q->file_out) {
        q->file_out->next = q->free_file;
        q->free_file = q->file_out;
        q->file_out = NULL;
    }

    if (q->pipe.cacheable && !q->cancelled) {
        return;
    }

    while (q->in) {
        block = q->in;
        q->in = block->next;
        block->in_queue = 0;
        block->pos = block->last;

        if (!block->busy) {
            ngx_http_proxy_v2_pipe_release_block(q, block);
        }
    }

    q->last_in = &q->in;
}


static ngx_int_t
ngx_http_proxy_v2_pipe_write_temp_file(ngx_http_proxy_v2_pipe_t *q)
{
    size_t                           size, limit;
    ssize_t                          n;
    off_t                            offset;
    ngx_buf_t                       *buf;
    ngx_chain_t                     *cl, **last;
    ngx_event_pipe_t                *p;
    ngx_http_proxy_v2_pipe_block_t  *block;

    p = &q->pipe;

    if (p->writing) {
#if (NGX_THREADS)
        if (!p->temp_file->file.thread_task->event.complete) {
            return NGX_AGAIN;
        }
#endif
        n = ngx_write_chain_to_temp_file(p->temp_file, NULL);
        goto done;
    }

    if (p->aio) {
        return NGX_AGAIN;
    }

    limit = p->temp_file_write_size;
    if (!p->cacheable) {
        limit = ngx_min((off_t) limit,
                       p->max_temp_file_size - p->temp_file->offset);
    }

    q->file_write_size = 0;
    q->cache_header_size = 0;
    last = &p->writing;

    if (p->buf_to_file) {
        q->cache_header.buf = p->buf_to_file;
        q->cache_header.next = NULL;
        q->cache_header_size = p->buf_to_file->last - p->buf_to_file->pos;
        *last = &q->cache_header;
        last = &q->cache_header.next;
        q->file_write_size = q->cache_header_size;
    }

    while (q->in) {
        block = q->in;
        size = block->last - block->pos;

        if (size > limit && (!p->cacheable || q->file_write_size)) {
            break;
        }

        cl = ngx_http_proxy_v2_pipe_take_chain(q, !p->cacheable);
        *last = cl;
        last = &cl->next;
        q->file_write_size += size;
        limit -= ngx_min(size, limit);
    }

    if (p->writing == NULL) {
        return NGX_BUSY;
    }

#if (NGX_THREADS)
    if (p->thread_handler) {
        p->temp_file->thread_write = 1;
        p->temp_file->file.thread_handler = p->thread_handler;
        p->temp_file->file.thread_ctx = p->thread_ctx;
    }
#endif

    p->temp_file->file.sys_offset = -1;
    n = ngx_write_chain_to_temp_file(p->temp_file, p->writing);

    if (n == NGX_AGAIN) {
        return NGX_AGAIN;
    }

done:

    if (n == NGX_ERROR || n != (ssize_t) q->file_write_size) {
        ngx_log_error(NGX_LOG_CRIT, p->log, 0,
                      "http2 proxy temporary file write failed: %z of %uz",
                      n, q->file_write_size);
        cl = p->writing;
        p->writing = NULL;
        if (p->buf_to_file) {
            cl = cl->next;
        }
        ngx_http_proxy_v2_pipe_release_file_chain(q, cl);
        return NGX_ABORT;
    }

    offset = p->temp_file->offset + q->cache_header_size;
    p->temp_file->offset += n;

    /* The same fd has separate read and write task ownership. */

    if (q->read_file.fd == NGX_INVALID_FILE) {
        q->read_file = p->temp_file->file;
#if (NGX_THREADS)
        q->read_file.thread_task = NULL;
#endif
    }

    q->read_file.sys_offset = -1;

    if ((off_t) n > (off_t) q->cache_header_size && !q->cancelled) {
        if (q->file_out == NULL) {
            cl = q->free_file;
            if (cl == NULL) {
                return NGX_ABORT;
            }
            q->free_file = cl->next;
            cl->next = NULL;
            q->file_out = cl;
            buf = cl->buf;
            ngx_memzero(buf, sizeof(ngx_buf_t));
            buf->file = &q->read_file;
            buf->file_pos = offset;
            buf->in_file = 1;
            buf->temp_file = 1;
            buf->flush = 1;
            buf->tag = p->tag;
        }

        q->file_out->buf->file_last = p->temp_file->offset;
    }

    cl = p->writing;
    p->writing = NULL;

    if (p->buf_to_file) {
        p->buf_to_file = NULL;
        cl = cl->next;
    }

    ngx_http_proxy_v2_pipe_release_file_chain(q, cl);

    return NGX_OK;
}


static void
ngx_http_proxy_v2_pipe_release_file_chain(ngx_http_proxy_v2_pipe_t *q,
    ngx_chain_t *cl)
{
    ngx_chain_t                     *next;
    ngx_http_proxy_v2_pipe_block_t  *block;

    while (cl) {
        next = cl->next;

        if (q->pipe.cacheable) {
            block = (ngx_http_proxy_v2_pipe_block_t *) cl->buf;
            ngx_http_proxy_v2_pipe_release_block(q, block);

        } else {
            block = (ngx_http_proxy_v2_pipe_block_t *)
                    ((u_char *) cl
                     - offsetof(ngx_http_proxy_v2_pipe_block_t, receive));
            block->spilling = 0;

            if (!block->busy) {
                ngx_http_proxy_v2_pipe_release_block(q, block);
            }
        }

        cl = next;
    }
}


static ngx_int_t
ngx_http_proxy_v2_pipe_output(ngx_http_proxy_v2_pipe_t *q, ngx_uint_t terminal,
    ngx_int_t flush)
{
    size_t             busy;
    ngx_int_t          rc;
    ngx_chain_t       *out, *cl, **last;
    ngx_event_pipe_t  *p;

    p = &q->pipe;
    out = NULL;
    last = &out;
    busy = 0;

    for (cl = q->busy; cl; cl = cl->next) {
        if (terminal) {
            cl->buf->recycled = 0;
        }
        if (!cl->buf->in_file) {
            busy += cl->buf->end - cl->buf->start;
        }
    }

    if (q->file_out
        && (q->file_busy == 0
            || (terminal && (!p->cacheable || q->in == NULL))))
    {
        out = q->file_out;
        q->file_out = NULL;
        q->file_busy++;
        last = &out->next;
    }

    while (!q->file_out && !p->cacheable && q->in && !q->in->busy) {
        if (!terminal && busy + p->bufs.size > (size_t) p->busy_size) {
            break;
        }

        cl = ngx_http_proxy_v2_pipe_take_chain(q, 0);
        cl->buf->recycled = !terminal;
        *last = cl;
        last = &cl->next;
        busy += p->bufs.size;
    }

    if (out == NULL && (!flush || q->busy == NULL)) {
        return NGX_BUSY;
    }

    if (out) {
        *q->last_busy = out;
        q->last_busy = last;
    }

    rc = p->output_filter(p->output_ctx, out);

    if (rc == NGX_ERROR) {
        p->downstream_error = 1;
        ngx_http_proxy_v2_pipe_discard(q);
    }

    return ngx_http_proxy_v2_pipe_recycle_busy(q) || out ? NGX_OK : NGX_BUSY;
}


static ngx_inline ngx_uint_t
ngx_http_proxy_v2_pipe_downstream_ready(ngx_event_pipe_t *p)
{
    return p->downstream->data == p->output_ctx && p->downstream->write->ready
           && !p->downstream->write->delayed;
}


static ngx_int_t
ngx_http_proxy_v2_pipe_run(ngx_event_pipe_t *p, ngx_int_t do_write)
{
    ngx_int_t                  rc;
    ngx_uint_t                 progress, terminal;
    ngx_event_t               *wev;
    ngx_http_proxy_v2_pipe_t  *q;

    q = (ngx_http_proxy_v2_pipe_t *) p;

    if (!q->initialized || p->downstream == NULL) {
        return NGX_ABORT;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_EVENT, p->log, 0,
                   "http2 proxy pipe: %i", do_write);

    do_write |= (q->busy != NULL);

    for ( ;; ) {
        progress = ngx_http_proxy_v2_pipe_recycle_busy(q);

        if (p->writing) {
            rc = ngx_http_proxy_v2_pipe_write_temp_file(q);
            if (rc == NGX_ABORT) {
                return NGX_ABORT;
            }
            if (rc == NGX_AGAIN) {
                break;
            }
            progress = 1;
        }

        if (q->cancelled) {
            break;
        }

        if (p->downstream_error) {
            ngx_http_proxy_v2_pipe_discard(q);
        }

        terminal = q->terminal && !q->receiving;

        if (!p->aio && !p->downstream_error
            && (terminal || ngx_http_proxy_v2_pipe_downstream_ready(p)))
        {
            rc = ngx_http_proxy_v2_pipe_output(q, terminal,
                                               do_write || progress);
            progress |= (rc == NGX_OK);
            do_write = 0;
        }

        /* Hand off completed output before the next asynchronous write. */

        if ((p->cacheable && (q->in || p->buf_to_file))
            || (!p->cacheable && q->in && !q->terminal
                && q->capacity == 0
                && !ngx_http_proxy_v2_pipe_downstream_ready(p)
                && p->temp_file->offset < p->max_temp_file_size))
        {
            rc = ngx_http_proxy_v2_pipe_write_temp_file(q);
            if (rc == NGX_ABORT) {
                return NGX_ABORT;
            }
            if (rc == NGX_AGAIN) {
                break;
            }
            progress |= (rc == NGX_OK);
        }

        if (terminal && q->in == NULL && q->file_out == NULL
            && (!p->cacheable || p->buf_to_file == NULL))
        {
            q->complete = 1;
            p->upstream_done = q->terminal == NGX_DONE;
            p->upstream_eof = p->upstream_done;
            p->upstream_error = !p->upstream_done;
            p->downstream_done = !p->downstream_error;
        }

        if (!progress) {
            break;
        }

        do_write = 1;
    }

    if (!q->cancelled && p->downstream->fd != (ngx_socket_t) -1
        && p->downstream->data == p->output_ctx)
    {
        wev = p->downstream->write;
        if (ngx_handle_write_event(wev, p->send_lowat) != NGX_OK) {
            return NGX_ABORT;
        }

        if (!wev->delayed) {
            if (wev->active && !wev->ready) {
                ngx_add_timer(wev, p->send_timeout);

            } else if (wev->timer_set) {
                ngx_del_timer(wev);
            }
        }
    }

    if (q->progress) {
        q->progress = 0;
        if (q->stream) {
            ngx_http_proxy_v2_queue_delivery(q->stream);
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_frame(ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b)
{
    u_char                     ch, *p;
    ngx_http_proxy_v2_state_e  state;

    state = sess->state;

    for (p = b->pos; p < b->last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                       "http proxy frame byte: %02Xd, s:%d", ch, state);
#endif

        switch (state) {

        case ngx_http_proxy_v2_st_start:
            sess->rest = ch << 16;
            state = ngx_http_proxy_v2_st_length_2;
            break;

        case ngx_http_proxy_v2_st_length_2:
            sess->rest |= ch << 8;
            state = ngx_http_proxy_v2_st_length_3;
            break;

        case ngx_http_proxy_v2_st_length_3:
            sess->rest |= ch;

            if (sess->rest > NGX_HTTP_V2_DEFAULT_FRAME_SIZE) {
                ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                              "upstream sent too large http2 frame: %uz",
                              sess->rest);
                return NGX_ERROR;
            }

            state = ngx_http_proxy_v2_st_type;
            break;

        case ngx_http_proxy_v2_st_type:
            sess->type = ch;
            state = ngx_http_proxy_v2_st_flags;
            break;

        case ngx_http_proxy_v2_st_flags:
            sess->flags = ch;
            state = ngx_http_proxy_v2_st_stream_id;
            break;

        case ngx_http_proxy_v2_st_stream_id:
            sess->stream_id = (ch & 0x7f) << 24;
            state = ngx_http_proxy_v2_st_stream_id_2;
            break;

        case ngx_http_proxy_v2_st_stream_id_2:
            sess->stream_id |= ch << 16;
            state = ngx_http_proxy_v2_st_stream_id_3;
            break;

        case ngx_http_proxy_v2_st_stream_id_3:
            sess->stream_id |= ch << 8;
            state = ngx_http_proxy_v2_st_stream_id_4;
            break;

        case ngx_http_proxy_v2_st_stream_id_4:
            sess->stream_id |= ch;

            ngx_log_debug4(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                           "http proxy frame: %d, len: %uz, f:%d, i:%ui",
                           sess->type, sess->rest, sess->flags,
                           sess->stream_id);

            b->pos = p + 1;

            sess->state = ngx_http_proxy_v2_st_payload;
            sess->frame_state = 0;

            if (ngx_http_proxy_v2_validate_frame(sess) != NGX_OK) {
                return NGX_ERROR;
            }

            if (sess->type == NGX_HTTP_V2_HEADERS_FRAME
                || sess->type == NGX_HTTP_V2_CONTINUATION_FRAME)
            {
                return ngx_http_proxy_v2_account_header_frame(sess);
            }

            return NGX_OK;

        /* suppress warning */
        case ngx_http_proxy_v2_st_payload:
        case ngx_http_proxy_v2_st_padding:
            break;
        }
    }

    b->pos = p;
    sess->state = state;

    return NGX_AGAIN;
}


static ngx_int_t
ngx_http_proxy_v2_validate_frame(ngx_http_proxy_v2_session_t *sess)
{
    /* Even unknown frame types cannot interrupt a header block. */

    if ((sess->type == NGX_HTTP_V2_CONTINUATION_FRAME
         && sess->header_stream_id == 0)
        || (sess->type != NGX_HTTP_V2_CONTINUATION_FRAME
            && sess->header_stream_id))
    {
        ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                      "upstream sent unexpected http2 frame: %d", sess->type);
        return NGX_ERROR;
    }

    if (sess->type == NGX_HTTP_V2_CONTINUATION_FRAME
        && sess->stream_id != sess->header_stream_id)
    {
        ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                      "upstream sent continuation frame "
                      "for wrong stream %ui, expected %ui",
                      sess->stream_id, sess->header_stream_id);
        return NGX_ERROR;
    }

    switch (sess->type) {

    case NGX_HTTP_V2_DATA_FRAME:
    case NGX_HTTP_V2_HEADERS_FRAME:
    case NGX_HTTP_V2_PRIORITY_FRAME:
    case NGX_HTTP_V2_RST_STREAM_FRAME:
    case NGX_HTTP_V2_CONTINUATION_FRAME:

        if (sess->stream_id == 0) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent http2 frame %d with zero stream id",
                          sess->type);
            return NGX_ERROR;
        }

        break;

    case NGX_HTTP_V2_SETTINGS_FRAME:
    case NGX_HTTP_V2_PING_FRAME:
    case NGX_HTTP_V2_GOAWAY_FRAME:

        if (sess->stream_id) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent http2 frame %d with nonzero stream id",
                          sess->type);
            return NGX_ERROR;
        }

        break;
    }

    if (sess->type == NGX_HTTP_V2_PRIORITY_FRAME && sess->rest != 5) {
        ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                      "upstream sent priority frame with invalid length: %uz",
                      sess->rest);
        return NGX_ERROR;
    }

    switch (sess->type) {

    case NGX_HTTP_V2_DATA_FRAME:
    case NGX_HTTP_V2_HEADERS_FRAME:
    case NGX_HTTP_V2_RST_STREAM_FRAME:
    case NGX_HTTP_V2_CONTINUATION_FRAME:
    case NGX_HTTP_V2_WINDOW_UPDATE_FRAME:

        if (sess->stream_id
            && (!(sess->stream_id & 1)
                || sess->stream_id > sess->last_opened_id))
        {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent frame for unknown stream %ui",
                          sess->stream_id);
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_account_header_frame(ngx_http_proxy_v2_session_t *sess)
{
    size_t  size;

    if (sess->type == NGX_HTTP_V2_HEADERS_FRAME) {
        sess->header_limit = sess->conf->buffer_size;
        sess->header_block_limit = sess->header_limit;
        sess->header_size = 0;
    }

    /* Count the whole frame against the block limit before reading payload. */

    size = NGX_HTTP_V2_FRAME_HEADER_SIZE + sess->rest;

    if (size > sess->header_block_limit
        || sess->header_size > sess->header_block_limit - size)
    {
        ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                      "upstream sent too large http2 header block");
        return NGX_ERROR;
    }

    sess->header_size += size;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_process_header_frame(ngx_http_request_t *r,
    ngx_http_proxy_v2_ctx_t *ctx, ngx_buf_t *b, ngx_uint_t cache)
{
    u_char                       *pos;
    ngx_int_t                     rc;
    ngx_http_proxy_v2_stream_t   *stream;
    ngx_http_proxy_v2_session_t  *sess;

    stream = ctx->stream;
    sess = stream->session;

    if (sess->header_discard || sess->stream_id != stream->id
        || (sess->header_stream_id && sess->header_stream_id != stream->id))
    {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "invalid http2 header consumer for stream %ui",
                      sess->stream_id);
        return NGX_ERROR;
    }

    if (sess->frame_state == 0 && sess->type == NGX_HTTP_V2_HEADERS_FRAME) {
        if (sess->flags & NGX_HTTP_V2_END_STREAM_FLAG) {
            stream->end_stream = 1;
        }
    }

    for ( ;; ) {
        if (ngx_http_proxy_v2_read_expired(stream)
            || ngx_http_proxy_v2_check_input_budget(sess) != NGX_OK)
        {
            stream->read.ready = 0;
            return NGX_AGAIN;
        }

        pos = b->pos;
#if (NGX_HTTP_CACHE)
        if (cache && r->upstream->cacheable) {
            rc = ngx_http_proxy_v2_cache_frame(r, sess, b);

        } else
#endif
        {
            rc = ngx_http_proxy_v2_parse_header(sess, b);
        }

        if (b->pos != pos) {
            r->upstream->state->bytes_received += b->pos - pos;
            ngx_http_proxy_v2_read_progress(stream);
        }

        if (rc == NGX_ERROR) {
            sess->input_error = 1;
            ngx_http_proxy_v2_close_session(sess);
            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        ngx_http_proxy_v2_update_read_timers(sess);

        if (rc == NGX_AGAIN && sess->rest && !sess->input_yield) {
            rc = ngx_http_proxy_v2_read_input(sess);
            if (rc == NGX_ERROR) {
                ngx_http_proxy_v2_close_session(sess);
                return NGX_HTTP_UPSTREAM_CONNECTION_ERROR;
            }

            if (rc == NGX_AGAIN) {
                stream->read.ready = 0;
                return NGX_AGAIN;
            }

            continue;
        }

        if (rc != NGX_BUSY) {
            break;
        }

        if (ngx_http_proxy_v2_alloc_field(r, sess, &stream->header_budget)
            != NGX_OK)
        {
            ngx_http_proxy_v2_fail_stream(
                stream, NGX_HTTP_UPSTREAM_FT_ERROR,
                NGX_HTTP_PROXY_V2_INTERNAL_ERROR);
            return NGX_ERROR;
        }
    }

    if (rc == NGX_OK) {
        return ngx_http_proxy_v2_process_field(r, sess);
    }

    if (sess->state == ngx_http_proxy_v2_st_start) {
        ngx_http_proxy_v2_release_input(sess);
    }

    return rc;
}


static ngx_int_t
ngx_http_proxy_v2_parse_header(ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b)
{
    u_char      ch, *p, *last;
    size_t      min;
    ngx_int_t   rc;
    ngx_log_t  *log;
    enum {
        sw_start = 0,
        sw_padding_length,
        sw_dependency,
        sw_dependency_2,
        sw_dependency_3,
        sw_dependency_4,
        sw_weight,
        sw_fragment,
        sw_padding
    } state;

    log = &sess->log;
    state = sess->frame_state;

    if (state == sw_start) {

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, log, 0,
                       "http proxy parse header: start");

        if (sess->type == NGX_HTTP_V2_HEADERS_FRAME) {
            sess->header_stream_id = sess->stream_id;
            sess->fragment_state = 0;

            min = (sess->flags & NGX_HTTP_V2_PADDED_FLAG ? 1 : 0)
                  + (sess->flags & NGX_HTTP_V2_PRIORITY_FLAG ? 5 : 0);

            if (sess->rest < min) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                              "upstream sent headers frame "
                              "with invalid length: %uz",
                              sess->rest);
                return NGX_ERROR;
            }

            if (sess->flags & NGX_HTTP_V2_PADDED_FLAG) {
                state = sw_padding_length;

            } else if (sess->flags & NGX_HTTP_V2_PRIORITY_FLAG) {
                state = sw_dependency;

            } else {
                state = sw_fragment;
            }

        } else if (sess->type == NGX_HTTP_V2_CONTINUATION_FRAME) {
            state = sw_fragment;
        }

        sess->padding = 0;
        sess->frame_state = state;
    }

    if (state < sw_fragment) {

        if (b->last - b->pos < (ssize_t) sess->rest) {
            last = b->last;

        } else {
            last = b->pos + sess->rest;
        }

        for (p = b->pos; p < last; p++) {
            ch = *p;

#if 0
            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                           "http proxy header byte: %02Xd s:%d", ch, state);
#endif

            /*
             * headers frame:
             *
             * +---------------+
             * |Pad Length? (8)|
             * +-+-------------+----------------------------------------------+
             * |E|                 Stream Dependency? (31)                    |
             * +-+-------------+----------------------------------------------+
             * |  Weight? (8)  |
             * +-+-------------+----------------------------------------------+
             * |                   Header Block Fragment (*)                ...
             * +--------------------------------------------------------------+
             * |                           Padding (*)                      ...
             * +--------------------------------------------------------------+
             */

            switch (state) {

            case sw_padding_length:

                sess->padding = ch;

                if (sess->flags & NGX_HTTP_V2_PRIORITY_FLAG) {
                    state = sw_dependency;
                    break;
                }

                goto fragment;

            case sw_dependency:
                state = sw_dependency_2;
                break;

            case sw_dependency_2:
                state = sw_dependency_3;
                break;

            case sw_dependency_3:
                state = sw_dependency_4;
                break;

            case sw_dependency_4:
                state = sw_weight;
                break;

            case sw_weight:
                goto fragment;

            /* suppress warning */
            case sw_start:
            case sw_fragment:
            case sw_padding:
                break;
            }
        }

        sess->rest -= p - b->pos;
        b->pos = p;

        sess->frame_state = state;
        return NGX_AGAIN;

    fragment:

        p++;
        sess->rest -= p - b->pos;
        b->pos = p;

        if (sess->padding > sess->rest) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent http2 frame with too long "
                          "padding: %d in frame %uz",
                          sess->padding, sess->rest);
            return NGX_ERROR;
        }

        state = sw_fragment;
        sess->frame_state = state;
    }

    if (state == sw_fragment) {

        for ( ;; ) {
            if (sess->reading
                && ngx_http_proxy_v2_check_input_budget(sess) != NGX_OK)
            {
                return NGX_AGAIN;
            }

            rc = ngx_http_proxy_v2_parse_fragment(sess, b);

            if (rc == NGX_BUSY) {
                if (!sess->header_discard) {
                    return NGX_BUSY;
                }

                sess->field = NULL;
                continue;
            }

            if (rc != NGX_OK) {
                break;
            }

            if (!sess->header_discard) {
                return NGX_OK;
            }

            ngx_http_proxy_v2_clear_header(sess);
        }

        if (rc == NGX_AGAIN) {
            return NGX_AGAIN;
        }

        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }

        /* rc == NGX_DONE */

        state = sw_padding;
        sess->frame_state = state;
    }

    if (state == sw_padding) {

        if (b->last - b->pos < (ssize_t) sess->rest) {

            sess->rest -= b->last - b->pos;
            b->pos = b->last;

            return NGX_AGAIN;
        }

        b->pos += sess->rest;
        sess->rest = 0;

        sess->state = ngx_http_proxy_v2_st_start;

        if (sess->flags & NGX_HTTP_V2_END_HEADERS_FLAG) {

            if (sess->fragment_state) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                              "upstream sent truncated http2 header");
                return NGX_ERROR;
            }

            ngx_http_proxy_v2_clear_header(sess);
            sess->header_stream_id = 0;
            sess->header_discard = 0;

            return NGX_HTTP_PARSE_HEADER_DONE;
        }

        return NGX_AGAIN;
    }

    /* unreachable */

    return NGX_ERROR;
}


static ngx_int_t
ngx_http_proxy_v2_parse_fragment(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *b)
{
    u_char      ch, *p, *last;
    size_t      len, size;
    ngx_log_t  *log;
    ngx_uint_t  index, size_update;
    enum {
        sw_start = 0,
        sw_index,
        sw_name_length,
        sw_name_length_2,
        sw_name_length_3,
        sw_name_length_4,
        sw_name,
        sw_name_bytes,
        sw_value_length,
        sw_value_length_2,
        sw_value_length_3,
        sw_value_length_4,
        sw_value,
        sw_value_bytes
    } state;

    log = &sess->log;

    /* header block fragment */

#if 0
    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, log, 0,
                   "http proxy header fragment %p:%p rest:%uz",
                   b->pos, b->last, sess->rest);
#endif

    if (b->last - b->pos < (ssize_t) sess->rest - sess->padding) {
        last = b->last;

    } else {
        last = b->pos + sess->rest - sess->padding;
    }

    state = sess->fragment_state;

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                       "http proxy header byte: %02Xd s:%d", ch, state);
#endif

        switch (state) {

        case sw_start:
            sess->index = 0;

            if ((ch & 0x80) == 0x80) {
                /*
                 * indexed header:
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 1 |        Index (7+)         |
                 * +---+---------------------------+
                 */

                index = ch & ~0x80;

                if (index == 0 || index > 61) {
                    ngx_log_error(NGX_LOG_ERR, log, 0,
                                  "upstream sent invalid http2 "
                                  "table index: %ui", index);
                    return NGX_ERROR;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                               "http proxy indexed header: %ui", index);

                sess->index = index;
                sess->literal = 0;

                goto done;

            } else if ((ch & 0xc0) == 0x40) {
                /*
                 * literal header with incremental indexing:
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 1 |      Index (6+)       |
                 * +---+---+-----------------------+
                 * | H |     Value Length (7+)     |
                 * +---+---------------------------+
                 * | Value String (Length octets)  |
                 * +-------------------------------+
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 1 |           0           |
                 * +---+---+-----------------------+
                 * | H |     Name Length (7+)      |
                 * +---+---------------------------+
                 * |  Name String (Length octets)  |
                 * +---+---------------------------+
                 * | H |     Value Length (7+)     |
                 * +---+---------------------------+
                 * | Value String (Length octets)  |
                 * +-------------------------------+
                 */

                index = ch & ~0xc0;

                if (index > 61) {
                    ngx_log_error(NGX_LOG_ERR, log, 0,
                                  "upstream sent invalid http2 "
                                  "table index: %ui", index);
                    return NGX_ERROR;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                               "http proxy literal header: %ui", index);

                if (index == 0) {
                    state = sw_name_length;
                    break;
                }

                sess->index = index;
                sess->literal = 1;

                state = sw_value_length;
                break;

            } else if ((ch & 0xe0) == 0x20) {
                /*
                 * dynamic table size update:
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 0 | 1 |   Max size (5+)   |
                 * +---+---------------------------+
                 */

                size_update = ch & ~0xe0;

                if (size_update > 0) {
                    ngx_log_error(NGX_LOG_ERR, log, 0,
                                  "upstream sent invalid http2 "
                                  "dynamic table size update: %ui",
                                  size_update);
                    return NGX_ERROR;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                               "http proxy table size update: %ui",
                               size_update);

                break;

            } else if ((ch & 0xf0) == 0x10) {
                /*
                 *  literal header field never indexed:
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 0 | 0 | 1 |  Index (4+)   |
                 * +---+---+-----------------------+
                 * | H |     Value Length (7+)     |
                 * +---+---------------------------+
                 * | Value String (Length octets)  |
                 * +-------------------------------+
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 0 | 0 | 1 |       0       |
                 * +---+---+-----------------------+
                 * | H |     Name Length (7+)      |
                 * +---+---------------------------+
                 * |  Name String (Length octets)  |
                 * +---+---------------------------+
                 * | H |     Value Length (7+)     |
                 * +---+---------------------------+
                 * | Value String (Length octets)  |
                 * +-------------------------------+
                 */

                index = ch & ~0xf0;

                if (index == 0x0f) {
                    sess->index = index;
                    sess->literal = 1;
                    state = sw_index;
                    break;
                }

                if (index == 0) {
                    state = sw_name_length;
                    break;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                               "http proxy literal header never indexed: %ui",
                               index);

                sess->index = index;
                sess->literal = 1;

                state = sw_value_length;
                break;

            } else if ((ch & 0xf0) == 0x00) {
                /*
                 * literal header field without indexing:
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 0 | 0 | 0 |  Index (4+)   |
                 * +---+---+-----------------------+
                 * | H |     Value Length (7+)     |
                 * +---+---------------------------+
                 * | Value String (Length octets)  |
                 * +-------------------------------+
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 0 | 0 | 0 |       0       |
                 * +---+---+-----------------------+
                 * | H |     Name Length (7+)      |
                 * +---+---------------------------+
                 * |  Name String (Length octets)  |
                 * +---+---------------------------+
                 * | H |     Value Length (7+)     |
                 * +---+---------------------------+
                 * | Value String (Length octets)  |
                 * +-------------------------------+
                 */

                index = ch & ~0xf0;

                if (index == 0x0f) {
                    sess->index = index;
                    sess->literal = 1;
                    state = sw_index;
                    break;
                }

                if (index == 0) {
                    state = sw_name_length;
                    break;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                             "http proxy literal header without indexing: %ui",
                               index);

                sess->index = index;
                sess->literal = 1;

                state = sw_value_length;
                break;
            }

            /* not reached */

            return NGX_ERROR;

        case sw_index:
            sess->index = sess->index + (ch & ~0x80);

            if (ch & 0x80) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                              "upstream sent http2 table index "
                              "with continuation flag");
                return NGX_ERROR;
            }

            if (sess->index > 61) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                              "upstream sent invalid http2 "
                              "table index: %ui", sess->index);
                return NGX_ERROR;
            }

            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                           "http proxy header index: %ui", sess->index);

            state = sw_value_length;
            break;

        case sw_name_length:
            sess->field_huffman = ch & 0x80 ? 1 : 0;
            sess->field_length = ch & ~0x80;

            if (sess->field_length == 0x7f) {
                state = sw_name_length_2;
                break;
            }

            if (sess->field_length == 0) {
                ngx_str_set(&sess->name, "");
                state = sw_value_length;
                break;
            }

            state = sw_name;
            break;

        case sw_name_length_2:
            sess->field_length += ch & ~0x80;

            if (ch & 0x80) {
                state = sw_name_length_3;
                break;
            }

            state = sw_name;
            break;

        case sw_name_length_3:
            sess->field_length += (ch & ~0x80) << 7;

            if (ch & 0x80) {
                state = sw_name_length_4;
                break;
            }

            state = sw_name;
            break;

        case sw_name_length_4:
            sess->field_length += (ch & ~0x80) << 14;

            if (ch & 0x80) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                              "upstream sent too large http2 "
                              "header name length");
                return NGX_ERROR;
            }

            state = sw_name;
            break;

        case sw_name:
            sess->field = &sess->name;
            state = sw_name_bytes;
            goto allocate;

        case sw_name_bytes:

            ngx_log_debug4(NGX_LOG_DEBUG_HTTP, log, 0,
                           "http proxy name: len:%uz h:%d last:%uz, rest:%uz",
                           sess->field_length,
                           sess->field_huffman,
                           last - p,
                           sess->rest - (p - b->pos));

            size = ngx_min(last - p, (ssize_t) sess->field_rest);

            if (ngx_http_proxy_v2_parse_field(sess, &sess->name, p, size)
                != NGX_OK)
            {
                return NGX_ERROR;
            }

            p += size - 1;

            if (sess->field_rest == 0) {
                state = sw_value_length;
            }

            break;

        case sw_value_length:
            sess->field_huffman = ch & 0x80 ? 1 : 0;
            sess->field_length = ch & ~0x80;

            if (sess->field_length == 0x7f) {
                state = sw_value_length_2;
                break;
            }

            if (sess->field_length == 0) {
                ngx_str_set(&sess->value, "");
                goto done;
            }

            state = sw_value;
            break;

        case sw_value_length_2:
            sess->field_length += ch & ~0x80;

            if (ch & 0x80) {
                state = sw_value_length_3;
                break;
            }

            state = sw_value;
            break;

        case sw_value_length_3:
            sess->field_length += (ch & ~0x80) << 7;

            if (ch & 0x80) {
                state = sw_value_length_4;
                break;
            }

            state = sw_value;
            break;

        case sw_value_length_4:
            sess->field_length += (ch & ~0x80) << 14;

            if (ch & 0x80) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                              "upstream sent too large http2 "
                              "header value length");
                return NGX_ERROR;
            }

            state = sw_value;
            break;

        case sw_value:
            sess->field = &sess->value;
            state = sw_value_bytes;
            goto allocate;

        case sw_value_bytes:

            ngx_log_debug4(NGX_LOG_DEBUG_HTTP, log, 0,
                           "http proxy value: len:%uz h:%d last:%uz, rest:%uz",
                           sess->field_length,
                           sess->field_huffman,
                           last - p,
                           sess->rest - (p - b->pos));

            size = ngx_min(last - p, (ssize_t) sess->field_rest);

            if (ngx_http_proxy_v2_parse_field(sess, &sess->value, p, size)
                != NGX_OK)
            {
                return NGX_ERROR;
            }

            p += size - 1;

            if (sess->field_rest == 0) {
                goto done;
            }

            break;
        }

        continue;

    allocate:

        sess->field->len = sess->field_huffman ?
                          sess->field_length * 8 / 5 : sess->field_length;

        if (sess->field->len > sess->header_limit) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent too large http2 header %s length: %uz",
                          sess->field == &sess->name ? "name" : "value",
                          sess->field->len);
            return NGX_ERROR;
        }

        sess->field->data = NULL;
        sess->field_end = NULL;
        sess->field_rest = sess->field_length;
        sess->field_state = 0;

        sess->rest -= p - b->pos;
        sess->fragment_state = state;
        b->pos = p;

        return NGX_BUSY;

    done:

        p++;
        sess->rest -= p - b->pos;
        sess->fragment_state = sw_start;
        b->pos = p;

        if (sess->index) {
            sess->name = *ngx_http_v2_get_static_name(sess->index);
        }

        if (sess->index && !sess->literal) {
            sess->value = *ngx_http_v2_get_static_value(sess->index);
        }

        len = sess->name.len + sess->value.len;

        if (len > sess->header_limit) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent too large http2 header");
            return NGX_ERROR;
        }

        sess->header_limit -= len;

        return NGX_OK;
    }

    sess->rest -= p - b->pos;
    sess->fragment_state = state;
    b->pos = p;

    if (sess->rest > sess->padding) {
        return NGX_AGAIN;
    }

    return NGX_DONE;
}


static ngx_int_t
ngx_http_proxy_v2_parse_field(ngx_http_proxy_v2_session_t *sess,
    ngx_str_t *field, u_char *p, size_t size)
{
    size_t   n;
    u_char  *dst, *start, scratch[256];

    if (sess->field_huffman && sess->field_rest == sess->field_length) {
        field->len = 0;
    }

    sess->field_rest -= size;

    if (!sess->field_huffman) {
        if (!sess->header_discard) {
            sess->field_end = ngx_cpymem(sess->field_end, p, size);
            field->data[field->len] = '\0';
        }

        return NGX_OK;
    }

    do {
        n = sess->header_discard ? ngx_min(size, sizeof(scratch) / 2) : size;
        start = sess->header_discard ? scratch : sess->field_end;
        dst = start;

        if (ngx_http_huff_decode(&sess->field_state, p, n, &dst,
                                sess->field_rest == 0 && n == size,
                                &sess->log)
            != NGX_OK)
        {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent invalid encoded header");
            return NGX_ERROR;
        }

        field->len += dst - start;

        if (!sess->header_discard) {
            sess->field_end = dst;
            *dst = '\0';
        }

        p += n;
        size -= n;
    } while (size);

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_alloc_field(ngx_http_request_t *r,
    ngx_http_proxy_v2_session_t *sess, size_t *budget)
{
    ngx_str_t  *field;

    field = sess->field;

    field->data = ngx_http_proxy_v2_alloc_header(r, budget, field->len);
    if (field->data == NULL) {
        return NGX_ERROR;
    }

    sess->field_end = field->data;
    sess->field = NULL;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_process_field(ngx_http_request_t *r,
    ngx_http_proxy_v2_session_t *sess)
{
    if ((!sess->index
         && ngx_http_proxy_v2_validate_header_name(&sess->name) != NGX_OK)
        || ((!sess->index || sess->literal)
            && ngx_http_proxy_v2_validate_header_value(&sess->value)
               != NGX_OK))
    {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "upstream sent invalid header: \"%V: %V\"",
                      &sess->name, &sess->value);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_http_proxy_v2_clear_header(ngx_http_proxy_v2_session_t *sess)
{
    /* Keep decoding progress and lengths for request-independent discard. */

    sess->name.data = NULL;
    sess->value.data = NULL;
    sess->field = NULL;
    sess->field_end = NULL;
}


static ngx_int_t
ngx_http_proxy_v2_validate_header_name(ngx_str_t *s)
{
    u_char      ch;
    ngx_uint_t  i;

    if (s->len == 0) {
        return NGX_ERROR;
    }

    for (i = 0; i < s->len; i++) {
        ch = s->data[i];

        if (ch == ':' && i > 0) {
            return NGX_ERROR;
        }

        if (ch >= 'A' && ch <= 'Z') {
            return NGX_ERROR;
        }

        if (ch <= 0x20 || ch == 0x7f) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_validate_header_value(ngx_str_t *s)
{
    u_char      ch;
    ngx_uint_t  i;

    for (i = 0; i < s->len; i++) {
        ch = s->data[i];

        if (ch == '\0' || ch == CR || ch == LF) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_rst_stream(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *b)
{
    u_char  ch, *p, *last;
    enum {
        sw_start = 0,
        sw_error_2,
        sw_error_3,
        sw_error_4
    } state;

    if (b->last - b->pos < (ssize_t) sess->rest) {
        last = b->last;

    } else {
        last = b->pos + sess->rest;
    }

    state = sess->frame_state;

    if (state == sw_start) {
        if (sess->rest != 4) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent rst stream frame "
                          "with invalid length: %uz",
                          sess->rest);
            return NGX_ERROR;
        }
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                       "http proxy rst byte: %02Xd s:%d", ch, state);
#endif

        switch (state) {

        case sw_start:
            sess->error = (ngx_uint_t) ch << 24;
            state = sw_error_2;
            break;

        case sw_error_2:
            sess->error |= ch << 16;
            state = sw_error_3;
            break;

        case sw_error_3:
            sess->error |= ch << 8;
            state = sw_error_4;
            break;

        case sw_error_4:
            sess->error |= ch;
            state = sw_start;

            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                           "http proxy error: %ui", sess->error);

            break;
        }
    }

    sess->rest -= p - b->pos;
    sess->frame_state = state;
    b->pos = p;

    if (sess->rest > 0) {
        return NGX_AGAIN;
    }

    sess->state = ngx_http_proxy_v2_st_start;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_goaway(ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b)
{
    u_char  ch, *p, *last;
    enum {
        sw_start = 0,
        sw_last_stream_id_2,
        sw_last_stream_id_3,
        sw_last_stream_id_4,
        sw_error,
        sw_error_2,
        sw_error_3,
        sw_error_4,
        sw_debug
    } state;

    if (b->last - b->pos < (ssize_t) sess->rest) {
        last = b->last;

    } else {
        last = b->pos + sess->rest;
    }

    state = sess->frame_state;

    if (state == sw_start) {

        if (sess->stream_id) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent goaway frame "
                          "with non-zero stream id: %ui",
                          sess->stream_id);
            return NGX_ERROR;
        }

        if (sess->rest < 8) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent goaway frame "
                          "with invalid length: %uz",
                          sess->rest);
            return NGX_ERROR;
        }
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                       "http proxy goaway byte: %02Xd s:%d", ch, state);
#endif

        switch (state) {

        case sw_start:
            sess->frame_goaway_last_stream_id = (ch & 0x7f) << 24;
            state = sw_last_stream_id_2;
            break;

        case sw_last_stream_id_2:
            sess->frame_goaway_last_stream_id |= ch << 16;
            state = sw_last_stream_id_3;
            break;

        case sw_last_stream_id_3:
            sess->frame_goaway_last_stream_id |= ch << 8;
            state = sw_last_stream_id_4;
            break;

        case sw_last_stream_id_4:
            sess->frame_goaway_last_stream_id |= ch;
            state = sw_error;
            break;

        case sw_error:
            sess->error = (ngx_uint_t) ch << 24;
            state = sw_error_2;
            break;

        case sw_error_2:
            sess->error |= ch << 16;
            state = sw_error_3;
            break;

        case sw_error_3:
            sess->error |= ch << 8;
            state = sw_error_4;
            break;

        case sw_error_4:
            sess->error |= ch;
            state = sw_debug;
            break;

        case sw_debug:
            break;
        }
    }

    sess->rest -= p - b->pos;
    sess->frame_state = state;
    b->pos = p;

    if (sess->rest > 0) {
        return NGX_AGAIN;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                   "http proxy goaway: %ui, stream %ui",
                   sess->error, sess->frame_goaway_last_stream_id);

    sess->state = ngx_http_proxy_v2_st_start;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_window_update(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *b)
{
    u_char  ch, *p, *last;
    enum {
        sw_start = 0,
        sw_size_2,
        sw_size_3,
        sw_size_4
    } state;

    if (b->last - b->pos < (ssize_t) sess->rest) {
        last = b->last;

    } else {
        last = b->pos + sess->rest;
    }

    state = sess->frame_state;

    if (state == sw_start) {
        if (sess->rest != 4) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent window update frame "
                          "with invalid length: %uz",
                          sess->rest);
            return NGX_ERROR;
        }
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                       "http proxy window update byte: %02Xd s:%d", ch, state);
#endif

        switch (state) {

        case sw_start:
            sess->window_update = (ch & 0x7f) << 24;
            state = sw_size_2;
            break;

        case sw_size_2:
            sess->window_update |= ch << 16;
            state = sw_size_3;
            break;

        case sw_size_3:
            sess->window_update |= ch << 8;
            state = sw_size_4;
            break;

        case sw_size_4:
            sess->window_update |= ch;
            state = sw_start;
            break;
        }
    }

    sess->rest -= p - b->pos;
    sess->frame_state = state;
    b->pos = p;

    if (sess->rest > 0) {
        return NGX_AGAIN;
    }

    sess->state = ngx_http_proxy_v2_st_start;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                   "http proxy window update: %ui", sess->window_update);

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_settings(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *b)
{
    u_char      ch, *p, *last;
    ngx_int_t   rc;
    ngx_log_t  *log;
    enum {
        sw_start = 0,
        sw_id,
        sw_id_2,
        sw_value,
        sw_value_2,
        sw_value_3,
        sw_value_4
    } state;

    log = &sess->log;

    if (b->last - b->pos < (ssize_t) sess->rest) {
        last = b->last;

    } else {
        last = b->pos + sess->rest;
    }

    state = sess->frame_state;

    if (state == sw_start) {

        if (sess->stream_id) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent settings frame "
                          "with non-zero stream id: %ui",
                          sess->stream_id);
            return NGX_ERROR;
        }

        if (sess->flags & NGX_HTTP_V2_ACK_FLAG) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, log, 0,
                           "http proxy settings ack");

            if (sess->rest != 0) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                              "upstream sent settings frame "
                              "with ack flag and non-zero length: %uz",
                              sess->rest);
                return NGX_ERROR;
            }

            sess->state = ngx_http_proxy_v2_st_start;

            return NGX_DONE;
        }

        if (sess->rest % 6 != 0) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent settings frame "
                          "with invalid length: %uz",
                          sess->rest);
            return NGX_ERROR;
        }

        rc = ngx_http_proxy_v2_reserve_reply(sess, 0);
        if (rc != NGX_OK) {
            return rc;
        }

        state = sw_id;
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                       "http proxy settings byte: %02Xd s:%d", ch, state);
#endif

        switch (state) {

        case sw_start:
        case sw_id:
            sess->setting_id = ch << 8;
            state = sw_id_2;
            break;

        case sw_id_2:
            sess->setting_id |= ch;
            state = sw_value;
            break;

        case sw_value:
            sess->setting_value = (ngx_uint_t) ch << 24;
            state = sw_value_2;
            break;

        case sw_value_2:
            sess->setting_value |= ch << 16;
            state = sw_value_3;
            break;

        case sw_value_3:
            sess->setting_value |= ch << 8;
            state = sw_value_4;
            break;

        case sw_value_4:
            sess->setting_value |= ch;

            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                           "http proxy setting: %ui %ui",
                           sess->setting_id, sess->setting_value);

            if (sess->setting_id == 0x04
                && sess->setting_value > NGX_HTTP_V2_MAX_WINDOW)
            {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                              "upstream sent settings frame "
                              "with too large initial window size: %ui",
                              sess->setting_value);
                return NGX_ERROR;
            }

            p++;
            sess->rest -= p - b->pos;
            sess->frame_state = sw_id;
            b->pos = p;

            return NGX_OK;
        }
    }

    sess->rest -= p - b->pos;
    sess->frame_state = state;
    b->pos = p;

    if (sess->rest > 0) {
        return NGX_AGAIN;
    }

    sess->state = ngx_http_proxy_v2_st_start;

    return NGX_DONE;
}


static ngx_int_t
ngx_http_proxy_v2_parse_ping(ngx_http_proxy_v2_session_t *sess, ngx_buf_t *b)
{
    size_t      n;
    ngx_int_t   rc;
    ngx_buf_t  *reply;

    if (sess->frame_state == 0) {
        if (sess->stream_id) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent ping frame "
                          "with non-zero stream id: %ui",
                          sess->stream_id);
            return NGX_ERROR;
        }

        if (sess->rest != 8) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent ping frame "
                          "with invalid length: %uz",
                          sess->rest);
            return NGX_ERROR;
        }

        if (sess->flags & NGX_HTTP_V2_ACK_FLAG) {
            ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                          "upstream sent ping frame with ack flag");
            return NGX_ERROR;
        }

        rc = ngx_http_proxy_v2_reserve_reply(sess, 8);
        if (rc != NGX_OK) {
            return rc;
        }

        sess->frame_state = 1;
    }

    n = ngx_min((size_t) (b->last - b->pos), sess->rest);
    if (sess->input_reply) {
        reply = &sess->input_reply->buf;
        reply->last = ngx_cpymem(reply->last, b->pos, n);
    }

    b->pos += n;
    sess->rest -= n;

    if (sess->rest > 0) {
        return NGX_AGAIN;
    }

    sess->state = ngx_http_proxy_v2_st_start;

    return NGX_OK;
}


static void
ngx_http_proxy_v2_queue_reply(ngx_http_proxy_v2_session_t *sess)
{
    if (sess->connection->error) {
        if (sess->input_reply) {
            ngx_http_proxy_v2_free_control(sess, sess->input_reply, 0);
            sess->input_reply = NULL;
        }

        return;
    }

    ngx_http_proxy_v2_queue_control(sess, sess->input_reply,
                                  ngx_current_msec + sess->conf->send_timeout);
    sess->input_reply = NULL;
}


static void
ngx_http_proxy_v2_send_rst_stream(ngx_http_proxy_v2_stream_t *stream,
    ngx_uint_t error)
{
    ngx_msec_t                    deadline;
    ngx_http_proxy_v2_control_t  *control;
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;
    control = stream->reset;
    control->stream_id = stream->id;
    deadline = ngx_current_msec + sess->conf->send_timeout;

    /* Replacing outstanding grants must not extend their existing wait. */

    if (stream->recv_queued && sess->control_timer.timer_set
        && (ngx_msec_int_t) (sess->control_deadline - deadline) < 0)
    {
        deadline = sess->control_deadline;
    }

    ngx_http_proxy_v2_set_control_header(control, sizeof(uint32_t), 0);
    control->buf.last = ngx_http_v2_write_uint32(control->buf.last, error);
    ngx_http_proxy_v2_queue_control(sess, control, deadline);
}


static ngx_int_t
ngx_http_proxy_v2_send_window_update(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_stream_t *stream)
{
    size_t             n, window, capacity, quantum;
    ngx_event_pipe_t  *p;

    if (sess->closing || sess->connection->error) {
        return NGX_OK;
    }

    if (stream) {
        if (!stream->header_sent || stream->input_closed || stream->rst
            || stream->exited || stream->failure
            || stream->connection.error)
        {
            return NGX_OK;
        }

        if (ngx_http_proxy_v2_window_available(sess, stream, &n) != NGX_OK) {
            return NGX_ERROR;
        }

        /* Batch against allocated storage, not its writable remainder. */

        p = stream->request->upstream->pipe;
        (void) ngx_http_proxy_v2_pipe_capacity(p, &capacity);
        capacity = ngx_min(capacity, NGX_HTTP_V2_MAX_WINDOW);
        window = stream->recv_window + stream->recv_queued;

        /* Allow one frame of lookahead without losing small-window batching. */

        quantum = capacity / 2;
        quantum -= ngx_min(quantum / 2, NGX_HTTP_V2_DEFAULT_FRAME_SIZE);

        /* Low credit must make progress even with a sub-batch replenishment. */

        if (n < quantum && window > NGX_HTTP_V2_DEFAULT_FRAME_SIZE) {
            return NGX_OK;
        }

    } else {
        window = sess->recv_window + sess->recv_queued;

        if (window >= NGX_HTTP_V2_MAX_WINDOW / 4) {
            return NGX_OK;
        }

        /* Only consumed or discarded payload restores connection credit. */

        n = sess->recv_credit;
    }

    if (n == 0) {
        return NGX_OK;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                   "http proxy send window update: %uz %uz",
                   sess->recv_window, stream ? stream->recv_window : 0);

    if (ngx_http_proxy_v2_queue_window_update(sess, stream, n, NULL) != NGX_OK) {
        return NGX_ERROR;
    }

    if (stream == NULL) {
        sess->recv_credit -= n;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_window_available(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_stream_t *stream, size_t *available)
{
    size_t             window, capacity;
    ngx_event_pipe_t  *p;

    p = stream->request->upstream->pipe;
    *available = 0;

    if (stream->failure || stream->input_closed || stream->exited) {
        return NGX_OK;
    }

    /* Synchronous receives settle their reservation before updating credit. */

    capacity = ngx_http_proxy_v2_pipe_capacity(p, NULL);
    capacity = ngx_min(capacity, NGX_HTTP_V2_MAX_WINDOW);
    window = stream->recv_window + stream->recv_queued;

    /* Count admitted DATA in the RX buffer or transport, including padding. */

    if (sess->type == NGX_HTTP_V2_DATA_FRAME
        && sess->state >= ngx_http_proxy_v2_st_payload
        && sess->frame_state && sess->stream_id == stream->id)
    {
        window += sess->rest;
    }

    if (window > capacity) {
        ngx_log_error(NGX_LOG_ALERT, &sess->log, 0,
                      "http2 receive reservation exceeds capacity");
        return NGX_ERROR;
    }

    *available = capacity - window;
    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_queue_window_update(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_stream_t *stream, size_t increment,
    ngx_http_proxy_v2_control_t **initial)
{
    u_char                       *p;
    size_t                        window, *queued;
    ngx_uint_t                    id;
    ngx_chain_t                  *cl;
    ngx_http_proxy_v2_control_t   *control;

    id = stream ? stream->id : 0;
    window = stream ? stream->recv_window : sess->recv_window;
    queued = stream ? &stream->recv_queued : &sess->recv_queued;

    if (increment == 0 || window > NGX_HTTP_V2_MAX_WINDOW
        || *queued > NGX_HTTP_V2_MAX_WINDOW - window
        || increment > NGX_HTTP_V2_MAX_WINDOW - window - *queued)
    {
        return NGX_ERROR;
    }

    /* Selected output is immutable, including bytes accepted by TLS. */

    for (cl = initial ? NULL : sess->control; cl; cl = cl->next) {
        control = (ngx_http_proxy_v2_control_t *) cl;

        if (control->type == NGX_HTTP_V2_WINDOW_UPDATE_FRAME
            && control->stream_id == id)
        {
            break;
        }
    }

    if (cl == NULL) {
        if (ngx_http_proxy_v2_get_control(sess, NGX_HTTP_V2_WINDOW_UPDATE_FRAME,
                                          id, &control)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        control->deferred = (initial != NULL);
        ngx_http_proxy_v2_set_control_header(control, sizeof(uint32_t), 0);
    }

    control->increment += increment;
    p = control->data + NGX_HTTP_V2_FRAME_HEADER_SIZE;
    control->buf.last = ngx_http_v2_write_uint32(p, control->increment);
    *queued += increment;

    if (cl == NULL) {
        ngx_http_proxy_v2_queue_control(sess, control,
                                  ngx_current_msec + sess->conf->send_timeout);
    }

    if (initial) {
        *initial = control;
    }

    if (stream) {
        ngx_http_proxy_v2_read_timer(stream->request);
    }

    return NGX_OK;
}


static void
ngx_http_proxy_v2_init_control(ngx_http_proxy_v2_control_t *control,
    ngx_uint_t type, ngx_uint_t id)
{
    ngx_buf_t  *b;

    ngx_memzero(control, sizeof(ngx_http_proxy_v2_control_t));
    control->type = type;
    control->stream_id = id;

    b = &control->buf;
    control->chain.buf = b;
    b->start = control->data;
    b->pos = b->start;
    b->last = b->start;
    b->end = b->start + sizeof(control->data);
    b->tag = (ngx_buf_tag_t) &ngx_http_proxy_v2_get_control;
    b->temporary = 1;
    b->flush = 1;
}


static ngx_int_t
ngx_http_proxy_v2_get_control(ngx_http_proxy_v2_session_t *sess, ngx_uint_t type,
    ngx_uint_t id, ngx_http_proxy_v2_control_t **result)
{
    ngx_uint_t                     limit, *allocated;
    ngx_chain_t                  **free;
    ngx_http_proxy_v2_control_t   *control;

    if (sess->closing) {
        return NGX_ERROR;
    }

    if (type == NGX_HTTP_V2_WINDOW_UPDATE_FRAME) {
        /* Queued stream/connection grants plus bounded selected output. */

        free = &sess->window_free;
        allocated = &sess->windows;
        limit = sess->nstreams + 2 + NGX_HTTP_PROXY_V2_FRAME_LIMIT;

    } else {
        free = &sess->reply_free;
        allocated = &sess->replies;
        limit = NGX_HTTP_PROXY_V2_MAX_REPLIES;
    }

    if (*free) {
        control = (ngx_http_proxy_v2_control_t *) *free;
        *free = control->chain.next;

    } else {
        if (*allocated >= limit) {
            if (type == NGX_HTTP_V2_WINDOW_UPDATE_FRAME) {
                ngx_log_error(NGX_LOG_ALERT, &sess->log, 0,
                              "http2 window update capacity exhausted");
                return NGX_ERROR;
            }

            return NGX_BUSY;
        }

        control = ngx_palloc(sess->pool, sizeof(ngx_http_proxy_v2_control_t));
        if (control == NULL) {
            return NGX_ERROR;
        }

        (*allocated)++;
    }

    ngx_http_proxy_v2_init_control(control, type, id);
    *result = control;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_reserve_reply(ngx_http_proxy_v2_session_t *sess, size_t length)
{
    ngx_int_t  rc;

    /* Drain RX on a failed transport without waiting for unsendable ACKs. */

    if (sess->connection->error) {
        return NGX_OK;
    }

    if (sess->input_reply) {
        return NGX_OK;
    }

    /* Reserve before consuming any payload or applying SETTINGS. */

    rc = ngx_http_proxy_v2_get_control(sess, sess->type, 0, &sess->input_reply);

    if (rc == NGX_BUSY) {
        sess->input_blocked = 1;

    } else if (rc == NGX_OK) {
        ngx_http_proxy_v2_set_control_header(sess->input_reply, length,
                                             NGX_HTTP_V2_ACK_FLAG);
    }

    return rc;
}


static ngx_int_t
ngx_http_proxy_v2_reserve_reset(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_control_t **reset)
{
    ngx_http_proxy_v2_control_t  *control;

    /* Attached streams and detached, unfinished resets each retain a slot. */

    if (sess->nreserved >= NGX_HTTP_PROXY_V2_MAX_STREAMS) {
        return NGX_BUSY;
    }

    if (sess->reset_free) {
        control = (ngx_http_proxy_v2_control_t *) sess->reset_free;
        sess->reset_free = control->chain.next;

    } else {
        control = ngx_palloc(sess->pool, sizeof(ngx_http_proxy_v2_control_t));
        if (control == NULL) {
            return NGX_ERROR;
        }
    }

    ngx_http_proxy_v2_init_control(control, NGX_HTTP_V2_RST_STREAM_FRAME, 0);
    control->reserved = 1;
    sess->nreserved++;
    *reset = control;

    return NGX_OK;
}


static void
ngx_http_proxy_v2_release_reset(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_control_t *control)
{
    if (!control->reserved && !control->queued) {
        control->chain.next = sess->reset_free;
        sess->reset_free = &control->chain;
        sess->nreserved--;
    }
}


static void
ngx_http_proxy_v2_set_control_header(ngx_http_proxy_v2_control_t *control,
    size_t length, ngx_uint_t flags)
{
    u_char  *p;

    p = control->data;
    p = ngx_http_v2_write_uint32(p, (length << 8) | control->type);
    *p++ = (u_char) flags;
    control->buf.last = ngx_http_v2_write_sid(p, control->stream_id);
}


static void
ngx_http_proxy_v2_queue_control(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_control_t *control, ngx_msec_t deadline)
{
    ngx_chain_t  *cl;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                   "http proxy queue control frame: %ui, sid: %ui",
                   control->type, control->stream_id);

    cl = &control->chain;
    cl->next = NULL;
    *sess->control_last = cl;
    sess->control_last = &cl->next;
    control->queued = 1;
    sess->pending_controls++;
    control->deadline = deadline;
    ngx_queue_insert_tail(&sess->controls, &control->queue);

    if (control->type == NGX_HTTP_V2_RST_STREAM_FRAME) {
        sess->pending_resets++;
    }

    ngx_http_proxy_v2_update_control_timer(sess);
    ngx_http_proxy_v2_post_write(sess);
}


static void
ngx_http_proxy_v2_finish_window_update(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_control_t *control, ngx_uint_t sent)
{
    size_t                      *window, *queued;
    ngx_http_proxy_v2_stream_t   *stream;

    stream = NULL;

    if (control->stream_id == 0) {
        window = &sess->recv_window;
        queued = &sess->recv_queued;

    } else {
        stream = ngx_http_proxy_v2_find_stream(sess, control->stream_id);
        if (stream == NULL) {
            return;
        }

        window = &stream->recv_window;
        queued = &stream->recv_queued;
    }

    *queued -= control->increment;
    if (sent) {
        *window += control->increment;
    }

    if (stream && !sess->closing) {
        ngx_http_proxy_v2_read_timer(stream->request);
    }
}


static void
ngx_http_proxy_v2_free_control(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_control_t *control, ngx_uint_t sent)
{
    if (control->type == NGX_HTTP_V2_WINDOW_UPDATE_FRAME) {
        ngx_http_proxy_v2_finish_window_update(sess, control, sent);
    }

    if (control->queued) {
        control->queued = 0;
        sess->pending_controls--;
        ngx_queue_remove(&control->queue);

        if (control->type == NGX_HTTP_V2_RST_STREAM_FRAME) {
            sess->pending_resets--;

            if (!sess->pending_resets && !sess->closing && !sess->writing) {
                ngx_http_proxy_v2_post_write(sess);
            }
        }

        ngx_http_proxy_v2_update_control_timer(sess);
    }

    if (control->type == NGX_HTTP_V2_WINDOW_UPDATE_FRAME) {
        control->chain.next = sess->window_free;
        sess->window_free = &control->chain;

    } else if (control->type == NGX_HTTP_V2_RST_STREAM_FRAME) {
        ngx_http_proxy_v2_release_reset(sess, control);

    } else {
        control->chain.next = sess->reply_free;
        sess->reply_free = &control->chain;

        if (sess->input_blocked) {
            sess->input_blocked = 0;
            ngx_http_proxy_v2_post_read(sess);
        }
    }
}


static void
ngx_http_proxy_v2_cancel_window_updates(ngx_http_proxy_v2_session_t *sess,
    ngx_uint_t id)
{
    ngx_uint_t                    i;
    ngx_chain_t                  *cl, **ll;
    ngx_http_proxy_v2_output_t   *out;
    ngx_http_proxy_v2_control_t  *control;

    out = &sess->output;
    if (out->control && !out->started) {
        control = (ngx_http_proxy_v2_control_t *) out->control;
        if (control->type == NGX_HTTP_V2_WINDOW_UPDATE_FRAME
            && control->stream_id == id)
        {
            ngx_http_proxy_v2_free_output(sess, out);
        }
    }

    if (sess->batch) {
        for (i = 0; i < sess->batch->n; i++) {
            out = &sess->batch->output[i];
            if (out->control && !out->started) {
                control = (ngx_http_proxy_v2_control_t *) out->control;
                if (control->type == NGX_HTTP_V2_WINDOW_UPDATE_FRAME
                    && control->stream_id == id)
                {
                    ngx_http_proxy_v2_free_output(sess, out);
                }
            }
        }
    }

    ll = &sess->control;

    while (*ll) {
        cl = *ll;
        control = (ngx_http_proxy_v2_control_t *) cl;

        if (control->type == NGX_HTTP_V2_WINDOW_UPDATE_FRAME
            && control->stream_id == id)
        {
            *ll = cl->next;
            ngx_http_proxy_v2_free_control(sess, control, 0);

        } else {
            ll = &cl->next;
        }
    }

    sess->control_last = ll;
}


static ngx_uint_t
ngx_http_proxy_v2_write_ready(ngx_connection_t *c)
{
#if (NGX_HTTP_SSL)
    if (c->ssl && c->ssl->saved_write_handler) {
        return 0;
    }

    if (c->ssl && c->ssl->saved_read_handler) {
        return c->read->ready;
    }
#endif

    return c->write->ready;
}


static ngx_uint_t
ngx_http_proxy_v2_output_pending(ngx_http_proxy_v2_session_t *sess)
{
    return !sess->preface_sent || sess->control
           || sess->output.kind != ngx_http_proxy_v2_output_none
           || ngx_http_proxy_v2_batch_pending(sess)
           || sess->connection->buffered;
}


static size_t
ngx_http_proxy_v2_send_window(ngx_http_proxy_v2_stream_t *stream)
{
    size_t  window;

    window = (size_t) ngx_max(0, stream->send_window);

    return ngx_min(window, stream->session->send_window);
}


static ngx_uint_t
ngx_http_proxy_v2_stream_ready(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_http_proxy_v2_session_t  *sess;

    if (stream == NULL || stream->in == NULL || stream->rst
        || stream->connection.error || stream->output_stopped
        || stream->failure)
    {
        return 0;
    }

    if (!stream->header_sent) {
        sess = stream->session;

        return stream->header_started
               || (!sess->goaway && !sess->pending_resets
                   && sess->nactive < sess->max_streams
                   && stream->opening
                   && ngx_queue_head(&sess->opening)
                      == &stream->opening_queue);
    }

    return ngx_buf_size(stream->in->buf) <= 0
           || ngx_http_proxy_v2_send_window(stream);
}


static void
ngx_http_proxy_v2_queue_stream(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;

    if (stream->ready) {
        ngx_queue_remove(&stream->ready_queue);
        stream->ready = 0;
        sess->nready--;
    }

    if (stream->in && !stream->output_stopped) {
        ngx_queue_insert_tail(&sess->ready, &stream->ready_queue);
        stream->ready = 1;
        sess->nready++;
    }
}


static void
ngx_http_proxy_v2_remove_opening(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_http_proxy_v2_session_t  *sess;

    if (!stream->opening) {
        return;
    }

    sess = stream->session;
    ngx_queue_remove(&stream->opening_queue);
    stream->opening = 0;
    sess->nopening--;

    if (!sess->closing && !sess->writing) {
        ngx_http_proxy_v2_post_write(sess);
    }
}


static ngx_http_proxy_v2_stream_t *
ngx_http_proxy_v2_select_stream(ngx_http_proxy_v2_session_t *sess)
{
    ngx_uint_t                   budget;
    ngx_queue_t                 *q;
    ngx_http_proxy_v2_stream_t  *stream;

    /* Each of the bounded frame turns scans at most one ready snapshot. */

    budget = sess->nready;

    for (q = ngx_queue_head(&sess->ready); budget; q = ngx_queue_next(q)) {
        budget--;
        stream = ngx_queue_data(q, ngx_http_proxy_v2_stream_t, ready_queue);

        if (ngx_http_proxy_v2_stream_ready(stream)) {
            return stream;
        }
    }

    return NULL;
}


static ngx_uint_t
ngx_http_proxy_v2_batch_pending(ngx_http_proxy_v2_session_t *sess)
{
    ngx_uint_t  i;

    if (sess->batch) {
        for (i = 0; i < sess->batch->n; i++) {
            if (sess->batch->output[i].kind != ngx_http_proxy_v2_output_none) {
                return 1;
            }
        }
    }

    return 0;
}


static ngx_uint_t
ngx_http_proxy_v2_output_started(ngx_http_proxy_v2_session_t *sess)
{
    ngx_uint_t  i;

    if (sess->output.started) {
        return 1;
    }

    if (sess->batch) {
        for (i = 0; i < sess->batch->n; i++) {
            if (sess->batch->output[i].started) {
                return 1;
            }
        }
    }

    return 0;
}


static ngx_http_proxy_v2_output_t *
ngx_http_proxy_v2_stream_output(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_uint_t                    i;
    ngx_http_proxy_v2_output_t   *out;
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;
    out = &sess->output;

    if (out->stream_id == stream->id
        && (out->kind == ngx_http_proxy_v2_output_headers
            || out->kind == ngx_http_proxy_v2_output_data))
    {
        return out;
    }

    if (sess->batch) {
        for (i = 0; i < sess->batch->n; i++) {
            out = &sess->batch->output[i];
            if (out->kind == ngx_http_proxy_v2_output_headers
                && out->stream_id == stream->id)
            {
                return out;
            }
        }
    }

    return NULL;
}


static ngx_int_t
ngx_http_proxy_v2_prepare_batch(ngx_http_proxy_v2_session_t *sess,
    ngx_uint_t budget, off_t limit)
{
    off_t                        size;
    size_t                       capacity;
    ngx_uint_t                   n, opening, burst;
    ngx_buf_t                   *b;
    ngx_chain_t                 *cl, **last;
    ngx_queue_t                 *q, *next;
    ngx_http_proxy_v2_batch_t    *batch;
    ngx_http_proxy_v2_output_t   *out;
    ngx_http_proxy_v2_control_t  *control;
    ngx_http_proxy_v2_stream_t   *stream;

    if (sess->batch == NULL) {
        sess->batch = ngx_pcalloc(sess->pool, sizeof(ngx_http_proxy_v2_batch_t));
        if (sess->batch == NULL) {
            return NGX_ERROR;
        }
    }

    batch = sess->batch;
    next = ngx_queue_head(&sess->opening);
    opening = 0;
    burst = sess->control_burst;

    while (batch->n < budget && limit > 0) {
        stream = NULL;
        n = sess->nready;

        /* Opening reservations are local until transport acceptance. */

        for (q = ngx_queue_head(&sess->ready); n; q = ngx_queue_next(q)) {
            n--;
            stream = ngx_queue_data(q, ngx_http_proxy_v2_stream_t, ready_queue);

            if (stream->header_sent || stream->header_started) {
                if (ngx_http_proxy_v2_stream_ready(stream)) {
                    break;
                }

            } else if (stream->in && !stream->output_stopped
                       && !stream->failure && !stream->rst
                       && !stream->connection.error && !sess->goaway
                       && !sess->pending_resets
                       && sess->nactive + opening < sess->max_streams
                       && stream->opening && next == &stream->opening_queue)
            {
                break;
            }

            stream = NULL;
        }

        out = &batch->output[batch->n];

        if (sess->control
            && (burst < NGX_HTTP_PROXY_V2_CONTROL_BURST || stream == NULL))
        {
            cl = sess->control;
            size = ngx_buf_size(cl->buf);
            if (size > limit) {
                break;
            }

            sess->control = cl->next;
            if (sess->control == NULL) {
                sess->control_last = &sess->control;
            }

            cl->next = NULL;
            out->kind = ngx_http_proxy_v2_output_control;
            out->control = cl;
            out->out = cl;
            out->length = size;
            batch->n++;
            limit -= size;
            burst = ngx_min(burst + 1, NGX_HTTP_PROXY_V2_CONTROL_BURST);
            continue;
        }

        if (stream == NULL || stream->header_sent || stream->header_started) {
            break;
        }

        b = stream->in->buf;
        size = ngx_buf_size(b);

        /* Fragmented headers retain the exclusive, full-block drain path. */

        if (!ngx_buf_in_memory(b) || size < NGX_HTTP_V2_FRAME_HEADER_SIZE
            || !(b->pos[4] & NGX_HTTP_V2_END_HEADERS_FLAG)
            || budget - batch->n < 2
            || size + NGX_HTTP_V2_FRAME_HEADER_SIZE + 4 > limit
            || (stream->send_waiting
                && (ngx_msec_int_t) (stream->send_deadline - ngx_current_msec)
                   <= 0))
        {
            break;
        }

        if (ngx_http_proxy_v2_prepare_headers(stream, out) != NGX_OK) {
            break;
        }

        batch->n++;
        limit -= size;
        opening++;
        next = ngx_queue_next(next);
        burst = 0;

        /* Reserve the initial grant behind END_HEADERS, without publishing it. */

        if (ngx_http_proxy_v2_window_available(sess, stream, &capacity)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        if (capacity == 0) {
            continue;
        }

        last = sess->control_last;

        if (ngx_http_proxy_v2_queue_window_update(sess, stream, capacity,
                                                &control)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        cl = &control->chain;
        *last = NULL;
        sess->control_last = last;

        out = &batch->output[batch->n++];
        out->kind = ngx_http_proxy_v2_output_control;
        out->control = cl;
        out->out = cl;
        out->length = ngx_buf_size(cl->buf);
        out->initial_window = 1;
        limit -= out->length;
        burst++;
    }

    return batch->n;
}


static ngx_int_t
ngx_http_proxy_v2_write_batch(ngx_http_proxy_v2_session_t *sess, off_t limit)
{
    off_t                        sent;
    size_t                       accepted, n;
    ngx_uint_t                   i;
    ngx_chain_t                 *cl, *chain, **last;
    ngx_connection_t            *c;
    ngx_http_proxy_v2_batch_t    *batch;
    ngx_http_proxy_v2_output_t   *out;
    ngx_http_proxy_v2_control_t  *control;
    ngx_http_proxy_v2_stream_t   *stream;

    c = sess->connection;
    batch = sess->batch;
    chain = NULL;
    last = &chain;

    for (i = 0; i < batch->n; i++) {
        out = &batch->output[i];
        if (out->kind == ngx_http_proxy_v2_output_none) {
            continue;
        }

        if (ngx_buf_size(out->out->buf)) {
            cl = &batch->chain[i];
            cl->buf = out->out->buf;
            cl->next = NULL;
            *last = cl;
            last = &cl->next;
        }
    }

    sent = c->sent;

    if (chain || c->buffered) {
        chain = ngx_http_proxy_v2_send_chain(c, c->buffered ? NULL : chain,
                                             limit);
    }

    sent = c->sent - sent;

    /* Account every accepted frame before a callback can cancel another one. */

    for (i = 0; i < batch->n; i++) {
        out = &batch->output[i];
        if (out->kind == ngx_http_proxy_v2_output_none) {
            continue;
        }

        accepted = out->length - ngx_buf_size(out->out->buf);
        out->progress = accepted != out->accepted;
        out->accepted = accepted;

        if (!out->started && accepted) {
            out->started = 1;

            if (out->kind == ngx_http_proxy_v2_output_headers) {
                stream = ngx_http_proxy_v2_find_stream(sess, out->stream_id);
                stream->header_started = 1;
                stream->active = 1;
                sess->nactive++;
                sess->last_opened_id = stream->id;
                ngx_http_proxy_v2_remove_opening(stream);
                sess->control_burst = 0;

            } else if (sess->control_burst < NGX_HTTP_PROXY_V2_CONTROL_BURST) {
                sess->control_burst++;
            }
        }

        /* SSL can retain a later record after an earlier grant reached the wire. */

        n = (size_t) ngx_min(sent, (off_t) (out->length - out->sent));
        out->sent += n;
        sent -= n;

        if (n && out->source) {
            stream = ngx_http_proxy_v2_find_stream(sess, out->stream_id);
            stream->connection.sent += n;
            out->progress = 1;
        }
    }

    if (ngx_http_proxy_v2_check_deadlines(sess) != NGX_OK
        || chain == NGX_CHAIN_ERROR)
    {
        return NGX_ERROR;
    }

    /* Reconsider untouched independent output after SETTINGS or cancellation. */

    for (i = batch->n; i; i--) {
        out = &batch->output[i - 1];
        if (out->kind == ngx_http_proxy_v2_output_none || out->started) {
            continue;
        }

        if (out->kind == ngx_http_proxy_v2_output_headers) {
            if (i < batch->n && batch->output[i].initial_window) {
                ngx_http_proxy_v2_free_output(sess, &batch->output[i]);
            }

        } else {
            if (out->initial_window) {
                continue;
            }

            cl = out->control;
            cl->next = sess->control;
            sess->control = cl;
            if (cl->next == NULL) {
                sess->control_last = &cl->next;
            }
            out->control = NULL;
        }

        ngx_http_proxy_v2_free_output(sess, out);
    }

    for (i = 0; i < batch->n; i++) {
        out = &batch->output[i];
        if (out->kind == ngx_http_proxy_v2_output_none) {
            continue;
        }

        stream = ngx_http_proxy_v2_find_stream(sess, out->stream_id);

        if (stream && out->source && !ngx_http_proxy_v2_send_expired(stream)
            && !stream->failure && out->progress)
        {
            stream->send_deadline = ngx_current_msec + sess->conf->send_timeout;
            ngx_http_proxy_v2_write_timer(stream->request);
        }

        if (out->sent == out->length) {
            if (out->kind == ngx_http_proxy_v2_output_headers
                && i + 1 < batch->n && batch->output[i + 1].initial_window)
            {
                control = (ngx_http_proxy_v2_control_t *)
                                                batch->output[i + 1].control;
                control->deferred = 0;
                control->deadline = ngx_current_msec + sess->conf->send_timeout;
                ngx_http_proxy_v2_update_control_timer(sess);
            }

            ngx_http_proxy_v2_finish_output(sess, out);

            if (stream
                && ngx_http_proxy_v2_send_window_update(sess, stream) != NGX_OK)
            {
                return NGX_ERROR;
            }
        }
    }

    if (ngx_http_proxy_v2_batch_pending(sess)) {
        return NGX_AGAIN;
    }

    batch->n = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_send(ngx_http_proxy_v2_session_t *sess)
{
    off_t                        sent, left;
    ngx_int_t                    rc;
    ngx_uint_t                   budget, frames;
    ngx_chain_t                 *cl;
    ngx_connection_t            *c;
    ngx_http_proxy_v2_output_t  *out;
    ngx_http_proxy_v2_stream_t  *stream;

    c = sess->connection;
    out = &sess->output;

    while (!sess->output_yield
           && sess->output_frames < NGX_HTTP_PROXY_V2_FRAME_LIMIT
           && sess->output_bytes < sess->send_limit)
    {
        left = sess->send_limit - sess->output_bytes;
        budget = NGX_HTTP_PROXY_V2_FRAME_LIMIT - sess->output_frames;

        if (ngx_http_proxy_v2_check_deadlines(sess) != NGX_OK) {
            return NGX_ERROR;
        }

        if (!ngx_http_proxy_v2_write_ready(c)) {
            break;
        }

        if (out->kind == ngx_http_proxy_v2_output_none && sess->preface_sent
            && (!c->buffered || (sess->batch && sess->batch->n)))
        {
            if (sess->batch == NULL || sess->batch->n == 0) {
                if (sess->finishing) {
                    return NGX_OK;
                }

                if (ngx_http_proxy_v2_prepare_batch(sess, budget, left)
                    == NGX_ERROR)
                {
                    return NGX_ERROR;
                }
            }

            if (sess->batch->n) {
                frames = sess->batch->n;

                if (frames > budget) {
                    /* A retained batch traverses every slot on each retry. */

                    sess->output_yield = 1;
                    break;
                }

                sent = c->sent;
                rc = ngx_http_proxy_v2_write_batch(sess, left);
                sess->output_bytes += c->sent - sent;
                sess->output_frames += frames;

                if (rc == NGX_ERROR) {
                    return NGX_ERROR;
                }

                if (rc == NGX_AGAIN) {
                    break;
                }

                continue;
            }
        }

        /* Charge selection and no-progress work across all writer callbacks. */

        if (!sess->preface_sent && budget < 2) {
            sess->output_yield = 1;
            break;
        }

        /* The preface buffer carries both SETTINGS and WINDOW_UPDATE. */
        sess->output_frames += sess->preface_sent ? 1 : 2;

        stream = ngx_http_proxy_v2_find_stream(sess, out->stream_id);

        if (out->source && stream) {
            if (ngx_http_proxy_v2_send_expired(stream) || stream->failure) {
                ngx_http_proxy_v2_fail_stream(stream, stream->failure,
                                              stream->error);
            }

            if (out->source && !out->started
                && (!ngx_http_proxy_v2_stream_ready(stream)
                    || (sess->control
                        && sess->control_burst < NGX_HTTP_PROXY_V2_CONTROL_BURST)
                    || (out->kind == ngx_http_proxy_v2_output_data
                        && out->payload
                           > ngx_http_proxy_v2_send_window(stream))))
            {
                ngx_http_proxy_v2_free_output(sess, out);
            }
        }

        if (!ngx_http_proxy_v2_write_ready(c)) {
            break;
        }

        if (out->kind == ngx_http_proxy_v2_output_none && !c->buffered) {
            if (sess->finishing) {
                return NGX_OK;
            }

            if (!sess->preface_sent) {
                out->kind = ngx_http_proxy_v2_output_preface;
                out->chain[0].buf = &sess->preface;
                out->out = &out->chain[0];
                out->length = ngx_buf_size(&sess->preface);

            } else {
                stream = ngx_http_proxy_v2_select_stream(sess);

                if (sess->control
                    && (sess->control_burst < NGX_HTTP_PROXY_V2_CONTROL_BURST
                        || stream == NULL))
                {
                    cl = sess->control;
                    sess->control = cl->next;
                    if (sess->control == NULL) {
                        sess->control_last = &sess->control;
                    }

                    cl->next = NULL;
                    out->kind = ngx_http_proxy_v2_output_control;
                    out->control = cl;
                    out->out = cl;
                    out->length = ngx_buf_size(cl->buf);

                    goto write;
                }

                if (stream == NULL) {
                    return NGX_OK;
                }

                if (ngx_http_proxy_v2_send_expired(stream)) {
                    ngx_http_proxy_v2_fail_stream(stream, stream->failure,
                                                  stream->error);
                    continue;
                }

                if (stream->header_sent) {
                    rc = ngx_http_proxy_v2_prepare_data(stream);

                } else {
                    rc = ngx_http_proxy_v2_prepare_headers(stream, out);
                }

                if (rc == NGX_ERROR) {
                    /* Settle send expiry before preserving completed input. */

                    ngx_http_proxy_v2_stop_output(stream);

                    if (stream->input_closed && !stream->failure) {
                        ngx_http_proxy_v2_cancel_stream(
                            stream, NGX_HTTP_PROXY_V2_CANCEL);

                        stream->read.ready = 1;
                        ngx_post_event(&stream->read, &ngx_posted_events);

                    } else {
                        ngx_http_proxy_v2_fail_stream(
                            stream, NGX_HTTP_UPSTREAM_FT_ERROR,
                            NGX_HTTP_PROXY_V2_INTERNAL_ERROR);
                    }

                    continue;
                }

                if (rc == NGX_AGAIN) {
                    continue;
                }
            }
        }

write:

        sent = c->sent;
        rc = ngx_http_proxy_v2_write(sess, left);
        sess->output_bytes += c->sent - sent;

        if (rc != NGX_OK) {
            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }

            break;
        }
    }

    return ngx_http_proxy_v2_output_pending(sess) ? NGX_AGAIN : NGX_OK;
}


static ngx_chain_t *
ngx_http_proxy_v2_send_chain(ngx_connection_t *c, ngx_chain_t *in, off_t limit)
{
    off_t         left, size;
    ngx_buf_t    *b;
    ngx_chain_t  *cl, *next, *unsent;

    /* Some transports send whole buffers or round file ranges up to a page. */

    left = limit;
    for (cl = in; cl; cl = cl->next) {
        size = ngx_buf_size(cl->buf);
        if (size >= left) {
            break;
        }

        left -= size;
    }

    if (cl == NULL || (size == left && cl->next == NULL)) {
        return c->send_chain(c, in, limit);
    }

    b = cl->buf;
    next = cl->next;
    cl->next = NULL;
    if (b->in_file) {
        b->file_last -= size - left;

    } else {
        b->last -= size - left;
    }

    unsent = c->send_chain(c, in, limit);

    cl->next = next;
    if (b->in_file) {
        b->file_last += size - left;

    } else {
        b->last += size - left;
    }

    if (unsent) {
        return unsent;
    }

    return size == left ? next : cl;
}


static ngx_int_t
ngx_http_proxy_v2_prepare_headers(ngx_http_proxy_v2_stream_t *stream,
    ngx_http_proxy_v2_output_t *out)
{
    u_char                     *p, *start, *end, type;
    size_t                     len;
    ngx_buf_t                  *b;
    ngx_http_proxy_v2_frame_t  *f;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, &stream->session->log, 0,
                   "http proxy output header");

    b = stream->in->buf;
    if (!ngx_buf_in_memory(b) || b->last <= b->pos) {
        return NGX_ERROR;
    }

    len = b->last - b->pos;
    start = ngx_alloc(len, &stream->session->log);
    if (start == NULL) {
        return NGX_ERROR;
    }

    /* Keep the original frame bytes available for retries on another stream. */

    end = ngx_cpymem(start, b->pos, len);
    type = NGX_HTTP_V2_HEADERS_FRAME;

    for (p = start; p < end; p += len) {
        if ((size_t) (end - p) < sizeof(*f)) {
            goto invalid;
        }

        f = (ngx_http_proxy_v2_frame_t *) p;
        p += sizeof(*f);
        len = (f->length_0 << 16) + (f->length_1 << 8) + f->length_2;

        if (f->type != type || len > (size_t) (end - p)
            || !!(f->flags & NGX_HTTP_V2_END_HEADERS_FLAG)
               != (len == (size_t) (end - p)))
        {
            goto invalid;
        }

        f->stream_id_0 = (u_char) (stream->id >> 24);
        f->stream_id_1 = (u_char) (stream->id >> 16);
        f->stream_id_2 = (u_char) (stream->id >> 8);
        f->stream_id_3 = (u_char) stream->id;
        type = NGX_HTTP_V2_CONTINUATION_FRAME;
    }

    out->source = b;
    out->end_stream = b->last_buf;
    b = &out->buf[0];
    b->start = start;
    b->pos = start;
    b->end = end;
    b->temporary = 1;
    b->flush = 1;

    out->kind = ngx_http_proxy_v2_output_headers;
    out->stream_id = stream->id;
    out->chain[0].buf = b;
    ngx_http_proxy_v2_next_header_frame(out);

    return NGX_OK;

invalid:

    ngx_log_error(NGX_LOG_ALERT, &stream->session->log, 0,
                  "invalid http2 proxy request header block");
    ngx_free(start);

    return NGX_ERROR;
}


static void
ngx_http_proxy_v2_next_header_frame(ngx_http_proxy_v2_output_t *out)
{
    ngx_buf_t                  *b;
    ngx_http_proxy_v2_frame_t  *f;

    /* The whole block was validated before its first frame was selected. */

    b = &out->buf[0];
    f = (ngx_http_proxy_v2_frame_t *) b->pos;
    b->last = b->pos + sizeof(*f) + (f->length_0 << 16)
              + (f->length_1 << 8) + f->length_2;
    out->length = b->last - b->pos;
    out->out = &out->chain[0];
}


static ngx_int_t
ngx_http_proxy_v2_prepare_data(ngx_http_proxy_v2_stream_t *stream)
{
    off_t                         size;
    size_t                        len;
    ngx_buf_t                    *b, *src;
    ngx_chain_t                  *cl;
    ngx_http_proxy_v2_frame_t    *f;
    ngx_http_proxy_v2_output_t   *out;
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;
    cl = stream->in;
    src = cl->buf;
    size = ngx_buf_size(src);

    if (size < 0) {
        ngx_log_error(NGX_LOG_ALERT, &sess->log, 0,
                      "negative size http2 request buffer");
        return NGX_ERROR;
    }

    if (size == 0 && !src->last_buf) {
        stream->in = cl->next;
        ngx_free_chain(stream->request->pool, cl);

        if (stream->in == NULL) {
            stream->send_waiting = 0;
        }

        ngx_http_proxy_v2_queue_stream(stream);
        ngx_http_proxy_v2_notify_output(stream);
        return NGX_AGAIN;
    }

    len = ngx_min(ngx_http_proxy_v2_send_window(stream),
                  NGX_HTTP_V2_DEFAULT_FRAME_SIZE);
    len = (size_t) ngx_min((off_t) len, size);

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, &sess->log, 0,
                   "http proxy output DATA sid:%ui len:%uz", stream->id, len);

    out = &sess->output;

    if (len) {
        b = &out->buf[1];

        if (ngx_buf_in_memory(src)) {
            if (sess->data_buffer == NULL) {
                sess->data_buffer = ngx_palloc(sess->pool,
                                               NGX_HTTP_V2_DEFAULT_FRAME_SIZE);
                if (sess->data_buffer == NULL) {
                    return NGX_ERROR;
                }
            }

            b->pos = sess->data_buffer;
            b->last = ngx_cpymem(b->pos, src->pos, len);
            b->temporary = 1;

        } else if (ngx_http_proxy_v2_prepare_file(sess, src, len) != NGX_OK) {
            return NGX_ERROR;
        }

        b->flush = 1;
        out->chain[1].buf = b;
        out->chain[0].next = &out->chain[1];
    }

    f = (ngx_http_proxy_v2_frame_t *) out->frame;
    out->end_stream = src->last_buf && size == (off_t) len;
    ngx_http_proxy_v2_set_data_frame(f, stream->id, len, out->end_stream);

    b = &out->buf[0];
    b->pos = out->frame;
    b->last = out->frame + sizeof(*f);
    b->temporary = 1;
    b->flush = 1;
    out->chain[0].buf = b;

    out->source = src;
    out->length = sizeof(*f) + len;
    out->kind = ngx_http_proxy_v2_output_data;
    out->stream_id = stream->id;
    out->payload = len;
    out->out = &out->chain[0];

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_prepare_file(ngx_http_proxy_v2_session_t *sess,
    ngx_buf_t *src, size_t len)
{
    ngx_buf_t                   *b;
    ngx_http_proxy_v2_output_t  *out;

    out = &sess->output;

#if (NGX_WIN32)
    if (!DuplicateHandle(GetCurrentProcess(), src->file->fd,
                         GetCurrentProcess(), &out->file.fd, 0, 0,
                         DUPLICATE_SAME_ACCESS))
    {
        ngx_log_error(NGX_LOG_ERR, &sess->log, ngx_errno,
                      "DuplicateHandle() failed");
        return NGX_ERROR;
    }
#else
    out->file.fd = dup(src->file->fd);
    if (out->file.fd == NGX_INVALID_FILE) {
        ngx_log_error(NGX_LOG_ERR, &sess->log, ngx_errno,
                      "dup() failed");
        return NGX_ERROR;
    }
#endif

    /* The name and I/O callbacks in the source file belong to the request. */

    ngx_str_set(&out->file.name, "http2 request body");
    out->file.log = &sess->log;
    out->file.directio = src->file->directio;

    b = &out->buf[1];
    b->file = &out->file;
    b->in_file = 1;
    b->file_pos = src->file_pos;
    b->file_last = src->file_pos + len;

    return NGX_OK;
}


static void
ngx_http_proxy_v2_set_data_frame(ngx_http_proxy_v2_frame_t *f, ngx_uint_t id,
    size_t len, ngx_uint_t last)
{
    f->length_0 = (u_char) (len >> 16);
    f->length_1 = (u_char) (len >> 8);
    f->length_2 = (u_char) len;
    f->type = NGX_HTTP_V2_DATA_FRAME;
    f->flags = last ? NGX_HTTP_V2_END_STREAM_FLAG : 0;
    f->stream_id_0 = (u_char) (id >> 24);
    f->stream_id_1 = (u_char) (id >> 16);
    f->stream_id_2 = (u_char) (id >> 8);
    f->stream_id_3 = (u_char) id;
}


static ngx_int_t
ngx_http_proxy_v2_write(ngx_http_proxy_v2_session_t *sess, off_t limit)
{
    off_t                        sent, rest, size;
    ngx_chain_t                 *cl, *chain;
    ngx_connection_t            *c;
    ngx_http_proxy_v2_output_t  *out;
    ngx_http_proxy_v2_stream_t  *stream;

    c = sess->connection;
    out = &sess->output;
    stream = ngx_http_proxy_v2_find_stream(sess, out->stream_id);
    sent = c->sent;

    while (out->out && ngx_buf_size(out->out->buf) == 0) {
        out->out = out->out->next;
    }

    chain = out->out;
    size = 0;

    for (cl = chain; cl; cl = cl->next) {
        size += ngx_buf_size(cl->buf);
    }

    if (chain || c->buffered) {
        /* Preserve the address and length of an outstanding SSL_write(). */

        chain = ngx_http_proxy_v2_send_chain(c, c->buffered ? NULL : chain,
                                             limit);
    }

    if (stream && out->source) {
        stream->connection.sent += c->sent - sent;
    }

    /* A later error does not undo bytes already accepted by the transport. */

    rest = 0;
    for (cl = out->out; cl; cl = cl->next) {
        rest += ngx_buf_size(cl->buf);
    }

    if (!out->started && rest != (off_t) out->length) {
        out->started = 1;

        if (out->kind == ngx_http_proxy_v2_output_headers
            || out->kind == ngx_http_proxy_v2_output_data)
        {
            sess->control_burst = 0;

        } else if (out->kind == ngx_http_proxy_v2_output_control
                   && sess->control_burst < NGX_HTTP_PROXY_V2_CONTROL_BURST)
        {
            sess->control_burst++;
        }

        if (out->kind == ngx_http_proxy_v2_output_headers && stream) {
            stream->header_started = 1;
            stream->active = 1;
            sess->nactive++;
            sess->last_opened_id = stream->id;
            ngx_http_proxy_v2_remove_opening(stream);

        } else if (out->kind == ngx_http_proxy_v2_output_data) {
            sess->send_window -= out->payload;
            if (stream) {
                stream->send_window -= out->payload;
            }
        }
    }

    if (ngx_http_proxy_v2_check_deadlines(sess) != NGX_OK) {
        return NGX_ERROR;
    }

    if (stream && out->source && !ngx_http_proxy_v2_send_expired(stream)
        && !stream->failure
        && (rest != size || c->sent != sent))
    {
        stream->send_deadline = ngx_current_msec + sess->conf->send_timeout;
        ngx_http_proxy_v2_write_timer(stream->request);
    }

    if (chain == NGX_CHAIN_ERROR) {
        return NGX_ERROR;
    }

    while (out->out && ngx_buf_size(out->out->buf) == 0) {
        out->out = out->out->next;
    }

    if (out->out || c->buffered) {
        return NGX_AGAIN;
    }

    if (out->kind == ngx_http_proxy_v2_output_none) {
        return NGX_OK;
    }

    if (out->kind == ngx_http_proxy_v2_output_headers
        && out->buf[0].pos < out->buf[0].end)
    {
        ngx_http_proxy_v2_next_header_frame(out);
        return NGX_OK;
    }

    ngx_http_proxy_v2_finish_output(sess, out);

    return stream ? ngx_http_proxy_v2_send_window_update(sess, stream) : NGX_OK;
}


static void
ngx_http_proxy_v2_finish_output(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_output_t *out)
{
    ngx_buf_t                   *b;
    ngx_chain_t                 *cl;
    ngx_http_proxy_v2_stream_t  *stream;

    stream = ngx_http_proxy_v2_find_stream(sess, out->stream_id);
    b = out->source;

    if (stream && b) {
        if (out->kind == ngx_http_proxy_v2_output_headers) {
            b->pos = b->last;
            stream->header_sent = 1;

        } else {
            if (ngx_buf_in_memory(b)) {
                b->pos += out->payload;
            }

            if (b->in_file) {
                b->file_pos += out->payload;
            }
        }

        if (ngx_buf_size(b) == 0) {
            cl = stream->in;
            stream->in = cl->next;
            ngx_free_chain(stream->request->pool, cl);

            if (stream->in == NULL) {
                stream->send_waiting = 0;
            }
        }

        ngx_http_proxy_v2_queue_stream(stream);
    }

    if (stream && out->end_stream) {
        stream->output_closed = 1;
        ngx_http_proxy_v2_release_stream(stream);
    }

    if (stream && b) {
        ngx_http_proxy_v2_notify_output(stream);
    }

    if (out->kind == ngx_http_proxy_v2_output_preface) {
        sess->recv_queued -= NGX_HTTP_V2_MAX_WINDOW - NGX_HTTP_V2_DEFAULT_WINDOW;
        sess->recv_window += NGX_HTTP_V2_MAX_WINDOW - NGX_HTTP_V2_DEFAULT_WINDOW;
        sess->preface_sent = 1;
        ngx_http_proxy_v2_update_output_timer(sess);
    }

    if (out->control) {
        ngx_http_proxy_v2_free_control(sess,
                         (ngx_http_proxy_v2_control_t *) out->control, 1);
        out->control = NULL;
    }

    ngx_http_proxy_v2_free_output(sess, out);
}


static void
ngx_http_proxy_v2_free_output(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_output_t *out)
{
    ngx_uint_t  detached;

    detached = out->detached;

    if (out->kind == ngx_http_proxy_v2_output_headers) {
        ngx_free(out->buf[0].start);
    }

    if (out->buf[1].file && ngx_close_file(out->file.fd) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_ALERT, &sess->log, ngx_errno,
                      ngx_close_file_n " failed");
    }

    if (out->control) {
        ngx_http_proxy_v2_free_control(sess,
                         (ngx_http_proxy_v2_control_t *) out->control, 0);
    }

    ngx_memzero(out, sizeof(*out));

    if (detached) {
        ngx_http_proxy_v2_update_output_timer(sess);
    }
}


static void
ngx_http_proxy_v2_cancel_output(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_chain_t                 *cl;
    ngx_http_proxy_v2_output_t  *out;

    out = ngx_http_proxy_v2_stream_output(stream);

    if (out && out->source) {
        if (!out->started) {
            ngx_http_proxy_v2_free_output(stream->session, out);

        } else {
            out->source = NULL;
            ngx_http_proxy_v2_drain_output(stream->session, out);
        }
    }

    while (stream->in) {
        cl = stream->in;
        stream->in = cl->next;
        ngx_free_chain(stream->request->pool, cl);
    }

    ngx_http_proxy_v2_queue_stream(stream);
    ngx_http_proxy_v2_remove_opening(stream);

    if (!stream->session->closing && !stream->session->writing) {
        ngx_http_proxy_v2_post_write(stream->session);
    }
}


static ngx_int_t
ngx_http_proxy_v2_writer(ngx_http_proxy_v2_session_t *sess)
{
    int                tcp_nodelay;
    ngx_int_t          rc;
    ngx_connection_t  *c;

    if (sess->writing) {
        return NGX_AGAIN;
    }

    c = sess->connection;

    if (c->error || c->close || c->read->error || c->write->error) {
        c->error = 1;
        return NGX_ERROR;
    }

    if (sess->tcp_nodelay && c->tcp_nopush != NGX_TCP_NOPUSH_SET
        && ngx_tcp_nodelay(c) != NGX_OK)
    {
        c->error = 1;
        return NGX_ERROR;
    }

    if (ngx_http_proxy_v2_check_deadlines(sess) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_http_proxy_v2_defer_feedback(sess)) {
        return NGX_AGAIN;
    }

    sess->writing = 1;
    rc = ngx_http_proxy_v2_send(sess);
    sess->writing = 0;

    c = sess->connection;

    if (sess->closing || c == NULL) {
        return NGX_ERROR;
    }

    if (rc == NGX_ERROR
        || ngx_handle_write_event(c->write, sess->conf->send_lowat) != NGX_OK)
    {
        c->error = 1;
        return NGX_ERROR;
    }

    /* Include work queued by callbacks while the writer owned the transport. */

    if (ngx_http_proxy_v2_output_pending(sess)
        || (!sess->finishing && ngx_http_proxy_v2_select_stream(sess)))
    {
        ngx_http_proxy_v2_post_write(sess);
    }

    if (!c->write->ready) {
        return rc;
    }

    if (c->tcp_nopush == NGX_TCP_NOPUSH_SET) {
        if (ngx_tcp_push(c->fd) == -1) {
            ngx_log_error(NGX_LOG_CRIT, &sess->log, ngx_socket_errno,
                          ngx_tcp_push_n " failed");
            c->error = 1;
            return NGX_ERROR;
        }

        c->tcp_nopush = NGX_TCP_NOPUSH_UNSET;
        tcp_nodelay = ngx_tcp_nodelay_and_tcp_nopush ? 1 : 0;

    } else {
        tcp_nodelay = 1;
    }

    if (tcp_nodelay && sess->tcp_nodelay && ngx_tcp_nodelay(c) != NGX_OK) {
        c->error = 1;
        return NGX_ERROR;
    }

    return rc;
}


static void
ngx_http_proxy_v2_notify_output(ngx_http_proxy_v2_stream_t *stream)
{
    if (!stream->output_stopped) {
        stream->write.ready = 1;
        ngx_post_event(&stream->write, &ngx_posted_events);
    }
}


static ngx_uint_t
ngx_http_proxy_v2_send_expired(ngx_http_proxy_v2_stream_t *stream)
{
    if (!stream->failure && stream->send_waiting
        && (ngx_msec_int_t) (stream->send_deadline - ngx_current_msec) <= 0)
    {
        ngx_http_proxy_v2_set_failure(stream, NGX_HTTP_UPSTREAM_FT_TIMEOUT, 0);
    }

    if (stream->send_expired) {
        stream->write.timedout = 1;
        ngx_http_proxy_v2_notify_output(stream);
        return 1;
    }

    return 0;
}


static void
ngx_http_proxy_v2_write_timer(ngx_http_request_t *r)
{
    ngx_event_t                 *ev;
    ngx_http_proxy_v2_peer_t    *peer;
    ngx_http_proxy_v2_stream_t  *stream;

    peer = r->upstream->peer.data;
    stream = peer->stream;
    ev = &stream->write;

    if (stream->output_stopped || !stream->send_waiting) {
        if (ev->timer_set) {
            ngx_del_timer(ev);
        }

        return;
    }

    if (ngx_http_proxy_v2_send_expired(stream) || stream->failure) {
        return;
    }

    ev->timedout = 0;
    ngx_add_timer(ev, stream->send_deadline - ngx_current_msec);
}


static ngx_int_t
ngx_http_proxy_v2_check_deadlines(ngx_http_proxy_v2_session_t *sess)
{
    if (sess->output_timer.timer_set
        && (ngx_msec_int_t) (sess->output_deadline - ngx_current_msec) <= 0)
    {
        ngx_log_error(NGX_LOG_ERR, &sess->log, NGX_ETIMEDOUT,
                      "upstream http2 output timed out");
        sess->connection->timedout = 1;
        return NGX_ERROR;
    }

    if (sess->control_timer.timer_set
        && (ngx_msec_int_t) (sess->control_deadline - ngx_current_msec) <= 0)
    {
        ngx_log_error(NGX_LOG_ERR, &sess->log, NGX_ETIMEDOUT,
                      "upstream http2 control output timed out");
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_http_proxy_v2_stop_output(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_http_request_t   *r;
    ngx_http_upstream_t  *u;

    if (stream->output_stopped) {
        return;
    }

    r = stream->request;
    u = r->upstream;

    (void) ngx_http_proxy_v2_send_expired(stream);

    if (stream->output_closed && !stream->send_expired) {
        u->request_body_sent = 1;
    }

    stream->output_stopped = 1;
    stream->send_waiting = 0;
    ngx_http_proxy_v2_cancel_output(stream);

    if (stream->write.timer_set) {
        ngx_del_timer(&stream->write);
    }

    if (stream->write.posted) {
        ngx_delete_posted_event(&stream->write);
    }

    u->request_body_blocked = 0;

    if (r->request_body_no_buffering) {
        r->read_event_handler = ngx_http_proxy_v2_block_reading;
        ngx_http_proxy_v2_block_reading(r);
    }
}


static void
ngx_http_proxy_v2_block_reading(ngx_http_request_t *r)
{
    ngx_event_t       *rev;
    ngx_connection_t  *c;

    c = r->connection;
    rev = c->read;

    /*
     * HTTP/2 input can rearm the body timer after output has stopped.
     * Leave posted reads for transport work and client-close handling.
     */

    if (rev->timer_set) {
        ngx_del_timer(rev);
    }

    rev->timedout = 0;

#if (NGX_HTTP_V2)
    if (r->stream) {
        return;
    }
#endif

#if (NGX_HTTP_V3)
    if (c->quic) {
        return;
    }
#endif

#if (NGX_HTTP_SSL)
    if (c->ssl && c->ssl->saved_read_handler) {
        return;
    }
#endif

    if ((ngx_event_flags & NGX_USE_LEVEL_EVENT)
        && rev->active
        && ngx_del_event(rev, NGX_READ_EVENT, 0) != NGX_OK)
    {
        /* Defer forced request termination to a client event handler. */

        c->error = 1;
        c->close = 1;
        ngx_post_event(rev, &ngx_posted_events);
    }
}


static void
ngx_http_proxy_v2_finish_session(ngx_http_proxy_v2_session_t *sess)
{
    ngx_connection_t  *c;

    if (sess->closing || sess->finishing) {
        return;
    }

    c = sess->connection;

    if (!ngx_http_proxy_v2_output_started(sess) || c->error || c->close
        || c->read->error || c->write->error)
    {
        ngx_http_proxy_v2_close_session(sess);
        return;
    }

    ngx_http_proxy_v2_remove_idle(sess);
    sess->finishing = 1;
    sess->finish_deadline = ngx_current_msec + sess->conf->send_timeout;
    ngx_http_proxy_v2_drain_output(sess, NULL);
}


static void
ngx_http_proxy_v2_drain_output(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_output_t *out)
{
    if (sess->closing) {
        return;
    }

    if (out && !out->detached) {
        out->detached = 1;
        out->deadline = ngx_current_msec + sess->conf->send_timeout;
    }

    ngx_http_proxy_v2_update_output_timer(sess);
    ngx_http_proxy_v2_post_read(sess);
    ngx_http_proxy_v2_post_write(sess);
}


static void
ngx_http_proxy_v2_update_output_timer(ngx_http_proxy_v2_session_t *sess)
{
    ngx_uint_t                   i, set;
    ngx_msec_t                   deadline;
    ngx_msec_int_t               timeout;
    ngx_http_proxy_v2_output_t  *out;

    if (sess->closing) {
        return;
    }

    set = !sess->preface_sent;
    deadline = sess->startup_deadline;

    if (sess->finishing
        && (!set || (ngx_msec_int_t) (sess->finish_deadline - deadline) < 0))
    {
        set = 1;
        deadline = sess->finish_deadline;
    }

    for (i = 0; i <= (sess->batch ? sess->batch->n : 0); i++) {
        out = i == 0 ? &sess->output : &sess->batch->output[i - 1];

        if (out->detached
            && (!set || (ngx_msec_int_t) (out->deadline - deadline) < 0))
        {
            set = 1;
            deadline = out->deadline;
        }
    }

    if (!set) {
        if (sess->output_timer.timer_set) {
            ngx_del_timer(&sess->output_timer);
        }

        return;
    }

    sess->output_deadline = deadline;
    timeout = deadline - ngx_current_msec;
    ngx_add_timer(&sess->output_timer, ngx_max(0, timeout));
}


static void
ngx_http_proxy_v2_post_write(ngx_http_proxy_v2_session_t *sess)
{
    if (sess->closing || sess->writing
        || !ngx_http_proxy_v2_write_ready(sess->connection))
    {
        return;
    }

    if (sess->output_yield
        || sess->output_frames >= NGX_HTTP_PROXY_V2_FRAME_LIMIT
        || sess->output_bytes >= sess->send_limit)
    {
        sess->output_yield = 1;
        ngx_post_event(&sess->next_write, &ngx_posted_next_events);

    } else {
        ngx_post_event(&sess->write, &ngx_posted_events);
    }
}


static void
ngx_http_proxy_v2_post_feedback(ngx_http_proxy_v2_session_t *sess)
{
    if (sess->feedback == ngx_http_proxy_v2_feedback_rx
        || sess->feedback == ngx_http_proxy_v2_feedback_delivery)
    {
        sess->feedback = ngx_http_proxy_v2_feedback_due;
        ngx_http_proxy_v2_post_write(sess);
    }
}


static ngx_uint_t
ngx_http_proxy_v2_defer_feedback(ngx_http_proxy_v2_session_t *sess)
{
    ngx_uint_t                    n;
    ngx_chain_t                  *cl;
    ngx_connection_t             *c;
    ngx_http_proxy_v2_control_t  *control;

    if (sess->feedback == ngx_http_proxy_v2_feedback_due) {
        return 0;
    }

    c = sess->connection;

    /* Only unselected stream credit may wait; all other output drains normally. */

    if (!sess->control || !sess->preface_sent || sess->finishing || sess->goaway
        || sess->input_error || c->error || c->close || c->read->eof
        || c->read->error || c->write->error
        || sess->output.kind != ngx_http_proxy_v2_output_none
        || (sess->batch && sess->batch->n) || c->buffered
        || !ngx_queue_empty(&sess->opening) || !ngx_queue_empty(&sess->ready)
        || sess->output_yield || !ngx_http_proxy_v2_write_ready(c)
        || sess->output_frames >= NGX_HTTP_PROXY_V2_FRAME_LIMIT
        || sess->output_bytes >= sess->send_limit
        || sess->input_yield || sess->input_blocked || sess->input_stream_id
        || sess->input_bytes >= NGX_HTTP_PROXY_V2_READ_LIMIT
        || sess->input_frames >= NGX_HTTP_PROXY_V2_FRAME_LIMIT
        || sess->parse_count >= 64)
    {
        goto due;
    }

#if (NGX_HTTP_SSL)
    if (c->ssl && (c->ssl->saved_read_handler || c->ssl->saved_write_handler)) {
        goto due;
    }
#endif

    for (n = 0, cl = sess->control; cl; cl = cl->next) {
        control = (ngx_http_proxy_v2_control_t *) cl;

        if (++n > NGX_HTTP_PROXY_V2_FRAME_LIMIT
            || control->type != NGX_HTTP_V2_WINDOW_UPDATE_FRAME
            || control->stream_id == 0)
        {
            goto due;
        }
    }

    if (sess->feedback == ngx_http_proxy_v2_feedback_delivery) {
        /* Draining the socket does not cancel the accepted batch's delivery. */

        if (sess->reading || sess->delivering || sess->deliver.posted) {
            return 1;
        }

        goto due;
    }

    if (sess->reading || !c->read->ready) {
        goto due;
    }

    /* One RX activation plus its bounded delivery, never a renewable wait. */

    if (sess->feedback == ngx_http_proxy_v2_feedback_none) {
        sess->feedback = ngx_http_proxy_v2_feedback_rx;
        ngx_http_proxy_v2_post_read(sess);
    }

    return 1;

due:

    /* This writer already owns service and its normal progress continuation. */

    if (sess->feedback != ngx_http_proxy_v2_feedback_none) {
        sess->feedback = ngx_http_proxy_v2_feedback_due;
    }

    return 0;
}


static void
ngx_http_proxy_v2_next_write_handler(ngx_event_t *ev)
{
    ngx_http_proxy_v2_session_t  *sess = ev->data;

    if (sess->closing) {
        return;
    }

    /* Physical readiness and logical callbacks share one output quantum. */

    sess->output_yield = 0;
    sess->output_frames = 0;
    sess->output_bytes = 0;

    ngx_http_proxy_v2_post_write(sess);
}


static void
ngx_http_proxy_v2_write_handler(ngx_event_t *ev)
{
    ngx_http_proxy_v2_session_t  *sess = ev->data;

    ngx_int_t  rc;

    if (sess->closing || sess->writing) {
        return;
    }

    sess->ref_count++;

    rc = ngx_http_proxy_v2_writer(sess);

    if (rc != NGX_ERROR
        && (sess->feedback == ngx_http_proxy_v2_feedback_rx
            || sess->feedback == ngx_http_proxy_v2_feedback_delivery))
    {
        goto done;
    }

    /* Selection may requeue untouched output: settle debt only after writing. */

    if (sess->feedback == ngx_http_proxy_v2_feedback_due && sess->control == NULL) {
        sess->feedback = ngx_http_proxy_v2_feedback_none;
    }

    if (rc == NGX_ERROR) {
        ngx_http_proxy_v2_fail_transport(sess);

    } else if (sess->finishing
               && sess->output.kind == ngx_http_proxy_v2_output_none
               && !ngx_http_proxy_v2_batch_pending(sess))
    {
        ngx_http_proxy_v2_close_session(sess);

    } else {
        rc = ngx_http_proxy_v2_read_ready(sess);

        if (rc == NGX_ERROR) {
            ngx_http_proxy_v2_fail_transport(sess);

        } else if (rc == NGX_OK) {
            ngx_http_proxy_v2_post_read(sess);
        }
    }

done:

    ngx_http_proxy_v2_idle_session(sess);
    ngx_http_proxy_v2_release_session(sess);
}


static void
ngx_http_proxy_v2_output_timeout(ngx_event_t *ev)
{
    ngx_http_proxy_v2_session_t  *sess = ev->data;

    if ((ngx_msec_int_t) (sess->output_deadline - ngx_current_msec) > 0) {
        ev->timedout = 0;
        ngx_add_timer(ev, sess->output_deadline - ngx_current_msec);
        return;
    }

    ngx_log_error(NGX_LOG_ERR, &sess->log, NGX_ETIMEDOUT,
                  "upstream http2 output timed out");

    sess->connection->timedout = 1;
    ngx_http_proxy_v2_close_session(sess);
}


static void
ngx_http_proxy_v2_update_control_timer(ngx_http_proxy_v2_session_t *sess)
{
    ngx_uint_t                    set;
    ngx_msec_t                    deadline;
    ngx_msec_int_t                timeout;
    ngx_queue_t                  *q;
    ngx_http_proxy_v2_control_t  *control;

    if (!sess->pending_controls || sess->closing) {
        if (sess->control_timer.timer_set) {
            ngx_del_timer(&sess->control_timer);
        }

        return;
    }

    set = 0;
    deadline = 0;

    /* Bounded storage includes selected controls; inherited waits break FIFO. */

    for (q = ngx_queue_head(&sess->controls);
         q != ngx_queue_sentinel(&sess->controls);
         q = ngx_queue_next(q))
    {
        control = ngx_queue_data(q, ngx_http_proxy_v2_control_t, queue);
        /* Initial grants wait for END_HEADERS under their output's deadline. */

        if (!control->deferred
            && (!set || (ngx_msec_int_t) (control->deadline - deadline) < 0))
        {
            set = 1;
            deadline = control->deadline;
        }
    }

    if (!set) {
        if (sess->control_timer.timer_set) {
            ngx_del_timer(&sess->control_timer);
        }

        return;
    }

    sess->control_deadline = deadline;
    timeout = deadline - ngx_current_msec;
    ngx_add_timer(&sess->control_timer, ngx_max(0, timeout));
}


static void
ngx_http_proxy_v2_control_timeout(ngx_event_t *ev)
{
    ngx_http_proxy_v2_session_t  *sess = ev->data;

    if ((ngx_msec_int_t) (sess->control_deadline - ngx_current_msec) > 0) {
        ev->timedout = 0;
        ngx_add_timer(ev, sess->control_deadline - ngx_current_msec);
        return;
    }

    ngx_log_error(NGX_LOG_ERR, &sess->log, NGX_ETIMEDOUT,
                  "upstream http2 control output timed out");

    ngx_http_proxy_v2_close_session(sess);
}


static void
ngx_http_proxy_v2_post_read(ngx_http_proxy_v2_session_t *sess)
{
    if (!sess->closing && !sess->input_blocked) {
        if (sess->input_yield) {
            ngx_post_event(&sess->next_read, &ngx_posted_next_events);

        } else {
            ngx_post_event(&sess->read, &ngx_posted_events);
        }
    }
}


static ngx_int_t
ngx_http_proxy_v2_check_input_budget(ngx_http_proxy_v2_session_t *sess)
{
    if (sess->input_yield || sess->parse_count == 64) {
        sess->input_yield = 1;
        ngx_http_proxy_v2_post_read(sess);
        return NGX_AGAIN;
    }

    /*
     * Charge parser steps and owner redispatches, including no-progress work.
     * The transport byte limit stops refills, not parsing and publication of
     * the batch just received.  Otherwise a full read costs an extra turn.
     */

    sess->parse_count++;
    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_read_session(ngx_http_proxy_v2_session_t *sess,
    ngx_http_proxy_v2_stream_t **stream)
{
    ngx_int_t                   rc;
    ngx_buf_t                  *b;
    ngx_http_proxy_v2_state_e   state;

    *stream = NULL;

    if (sess->closing) {
        return NGX_ERROR;
    }

    if (sess->reading || sess->delivering) {
        return NGX_AGAIN;
    }

    if (sess->input_yield || sess->input_blocked) {
        ngx_http_proxy_v2_post_feedback(sess);
        return NGX_AGAIN;
    }

    if (sess->input_stream_id) {
        ngx_http_proxy_v2_post_feedback(sess);

        if (ngx_http_proxy_v2_check_input_budget(sess) != NGX_OK) {
            return NGX_AGAIN;
        }

        *stream = ngx_http_proxy_v2_find_stream(sess, sess->input_stream_id);
        return NGX_DECLINED;
    }

    if (sess->feedback == ngx_http_proxy_v2_feedback_rx) {
        sess->feedback = ngx_http_proxy_v2_feedback_delivery;

    } else {
        /* A second activation cannot borrow another batch before delivery. */

        ngx_http_proxy_v2_post_feedback(sess);
    }

    if (sess->buffer == NULL) {
        sess->buffer = ngx_create_temp_buf(sess->pool,
                                          NGX_HTTP_PROXY_V2_READ_BUFFER);
        if (sess->buffer == NULL) {
            ngx_http_proxy_v2_post_feedback(sess);
            return NGX_ERROR;
        }
    }

    b = sess->buffer;
    sess->reading = 1;

    for ( ;; ) {
        if (sess->input_frames == NGX_HTTP_PROXY_V2_FRAME_LIMIT
            && sess->state < ngx_http_proxy_v2_st_payload)
        {
            sess->input_yield = 1;
        }

        rc = ngx_http_proxy_v2_check_input_budget(sess);
        if (rc != NGX_OK) {
            break;
        }

        state = sess->state;
        rc = ngx_http_proxy_v2_process_frame(sess, b, stream);

        if (rc != NGX_ERROR) {
            ngx_http_proxy_v2_update_read_timers(sess);
        }

        if (state < ngx_http_proxy_v2_st_payload
            && (rc != NGX_AGAIN || sess->state >= ngx_http_proxy_v2_st_payload))
        {
            sess->input_frames++;
        }

        if (rc == NGX_DECLINED) {
            sess->input_stream_id = (*stream)->id;
            break;
        }

        if (rc == NGX_BUSY) {
            /* Reply admission stopped at the payload, not for more bytes. */

            rc = ngx_http_proxy_v2_read_ready(sess);
            break;
        }

        if (rc == NGX_ERROR) {
            /* A bad preread frame still fails input on a draining transport. */
            sess->input_error = 1;
            break;
        }

        if (sess->input_yield) {
            break;
        }

        if (rc == NGX_OK) {
            continue;
        }

        rc = ngx_http_proxy_v2_read_input(sess);
        if (rc != NGX_OK) {
            break;
        }
    }

    sess->reading = 0;

    if (rc == NGX_ERROR && !sess->closing && !sess->connection->error) {
        sess->input_error = 1;
    }

    ngx_http_proxy_v2_publish_input(sess);

    if (rc == NGX_ERROR || sess->input_yield || sess->input_blocked
        || sess->input_stream_id || sess->input_bytes >= NGX_HTTP_PROXY_V2_READ_LIMIT
        || sess->input_frames >= NGX_HTTP_PROXY_V2_FRAME_LIMIT
        || sess->parse_count >= 64 || ngx_queue_empty(&sess->delivery))
    {
        ngx_http_proxy_v2_post_feedback(sess);
    }

    return rc;
}


static void
ngx_http_proxy_v2_release_input(ngx_http_proxy_v2_session_t *sess)
{
    sess->input_stream_id = 0;
    ngx_http_proxy_v2_update_read_timers(sess);
    ngx_http_proxy_v2_post_read(sess);
}


static void
ngx_http_proxy_v2_finish_input(ngx_http_proxy_v2_session_t *sess)
{
    ngx_int_t                    rc;
    ngx_http_proxy_v2_stream_t  *target;

    /* Dispatch available controls once; leave live payload with its owner. */
    if (!sess->closing) {
        rc = ngx_http_proxy_v2_read_session(sess, &target);

        if (rc == NGX_DECLINED) {
            target->read.ready = 1;
            ngx_post_event(&target->read, &ngx_posted_events);

        } else if (rc == NGX_ERROR) {
            ngx_http_proxy_v2_close_session(sess);
        }
    }
}


static ngx_int_t
ngx_http_proxy_v2_read_stream(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_int_t                     rc;
    ngx_http_proxy_v2_stream_t   *target;
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;

    if (ngx_http_proxy_v2_read_expired(stream)) {
        return NGX_AGAIN;
    }

    rc = ngx_http_proxy_v2_read_session(sess, &target);

    if (rc == NGX_DECLINED) {
        if (target == stream) {
            return NGX_OK;
        }

        target->read.ready = 1;
        ngx_post_event(&target->read, &ngx_posted_events);
        rc = NGX_AGAIN;
    }

    if (rc == NGX_AGAIN) {
        stream->read.ready = 0;
    }

    if (rc == NGX_ERROR) {
        if (sess->closing || sess->connection->error) {
            rc = NGX_HTTP_UPSTREAM_CONNECTION_ERROR;
        }

        ngx_http_proxy_v2_close_session(sess);
    }

    return rc;
}


static void
ngx_http_proxy_v2_publish_input(ngx_http_proxy_v2_session_t *sess)
{
    ngx_http_proxy_v2_stream_t  *stream;

    if (sess->ending_stream_id == 0) {
        return;
    }

    stream = ngx_http_proxy_v2_find_stream(sess, sess->ending_stream_id);
    sess->ending_stream_id = 0;

    if (stream == NULL || stream->failure) {
        return;
    }

    if (sess->input_error) {
        ngx_http_proxy_v2_fail_stream(stream, NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
                                      NGX_HTTP_PROXY_V2_PROTOCOL_ERROR);
        return;
    }

    /* Settle successful lengths before EOF is visible to downstream callbacks. */

    if (stream->body_started
        && ngx_http_proxy_v2_process_body(stream->request, stream) == NGX_ERROR)
    {
        ngx_http_proxy_v2_fail_stream(stream, NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
                                      NGX_HTTP_PROXY_V2_PROTOCOL_ERROR);
        return;
    }

    if (ngx_http_proxy_v2_pipe_finish(stream->request->upstream->pipe,
                                      NGX_DONE)
        != NGX_OK)
    {
        ngx_http_proxy_v2_fail_stream(stream, NGX_HTTP_UPSTREAM_FT_ERROR,
                                      NGX_HTTP_PROXY_V2_INTERNAL_ERROR);
        return;
    }

    ngx_http_proxy_v2_queue_delivery(stream);
}


static void
ngx_http_proxy_v2_close_input(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;

    (void) ngx_http_proxy_v2_send_expired(stream);
    (void) ngx_http_proxy_v2_read_expired(stream);
    stream->input_closed = 1;
    ngx_http_proxy_v2_release_stream(stream);

    /* Final headers alone can precede a full-duplex request body exchange. */

    ngx_http_proxy_v2_stop_output(stream);

    if (stream->failure) {
        ngx_http_proxy_v2_fail_stream(stream, stream->failure, stream->error);

    } else if (!stream->output_closed) {
        ngx_http_proxy_v2_cancel_stream(stream, NGX_HTTP_PROXY_V2_CANCEL);
    }

    ngx_http_proxy_v2_cancel_window_updates(stream->session, stream->id);
    ngx_http_proxy_v2_read_timer(stream->request);

    if (stream->failure) {
        return;
    }

    /* The outer reader settles available controls before publishing END. */

    sess->ending_stream_id = stream->id;

    if (!sess->reading) {
        ngx_http_proxy_v2_finish_input(sess);
        ngx_http_proxy_v2_publish_input(sess);
    }
}


static ngx_uint_t
ngx_http_proxy_v2_read_expired(ngx_http_proxy_v2_stream_t *stream)
{
    if (stream->read_expired
        || (!stream->failure && stream->read_waiting
            && (ngx_msec_int_t) (stream->read_deadline - ngx_current_msec) <= 0))
    {
        ngx_http_proxy_v2_set_failure(stream, NGX_HTTP_UPSTREAM_FT_TIMEOUT, 0);
        stream->read.timedout = 1;
        ngx_post_event(&stream->read, &ngx_posted_events);
        return 1;
    }

    return 0;
}


static void
ngx_http_proxy_v2_read_timer(ngx_http_request_t *r)
{
    ngx_uint_t                    blocked;
    ngx_http_proxy_v2_peer_t     *peer;
    ngx_http_proxy_v2_stream_t   *stream;
    ngx_http_proxy_v2_session_t  *sess;

    peer = r->upstream->peer.data;
    stream = peer->stream;

    if (stream == NULL || ngx_http_proxy_v2_read_expired(stream)
        || stream->failure)
    {
        return;
    }

    if (stream->input_closed || stream->connection.error) {
        stream->read_waiting = 0;

        if (stream->read.timer_set) {
            ngx_del_timer(&stream->read);
        }

        return;
    }

    sess = stream->session;

    /* Only this stream's framing or END_STREAM overrides its local wait. */

    blocked = stream->body_started && stream->recv_window == 0
              && (stream->recv_queued
                  || ngx_http_proxy_v2_pipe_capacity(r->upstream->pipe, NULL)
                     == 0)
              && !(sess->state >= ngx_http_proxy_v2_st_payload
                   && sess->stream_id == stream->id)
              && sess->header_stream_id != stream->id
              && stream->length != 0;

    if (blocked) {
        if (stream->read_waiting) {
            stream->read_remaining = stream->read_deadline - ngx_current_msec;
            stream->read_waiting = 0;
        }

        if (stream->read.timer_set) {
            ngx_del_timer(&stream->read);
        }

        return;
    }

    if (!r->upstream->request_body_sent && !stream->response_received) {
        return;
    }

    if (!stream->read_waiting) {
        stream->read_waiting = 1;
        stream->read_deadline = ngx_current_msec + stream->read_remaining;
    }

    ngx_add_timer(&stream->read, stream->read_deadline - ngx_current_msec);
}


static void
ngx_http_proxy_v2_update_read_timers(ngx_http_proxy_v2_session_t *sess)
{
    ngx_uint_t                   i, j, id[4];
    ngx_http_proxy_v2_stream_t  *stream;

    if (sess->closing) {
        return;
    }

    id[0] = sess->read_frame_id;
    id[1] = sess->read_header_id;
    id[2] = sess->state >= ngx_http_proxy_v2_st_payload ? sess->stream_id : 0;
    id[3] = sess->header_stream_id;

    if (id[0] == id[2] && id[1] == id[3]) {
        return;
    }

    sess->read_frame_id = id[2];
    sess->read_header_id = id[3];

    /* Only old/new framing owners can change another stream's local wait. */

    for (i = 0; i < 4; i++) {
        if (id[i] == 0) {
            continue;
        }

        for (j = 0; j < i; j++) {
            if (id[j] == id[i]) {
                break;
            }
        }

        if (j != i) {
            continue;
        }

        /* Ownership can outlive detachment; retain IDs, not request storage. */

        stream = ngx_http_proxy_v2_find_stream(sess, id[i]);
        if (stream) {
            ngx_http_proxy_v2_read_timer(stream->request);
        }
    }
}


static void
ngx_http_proxy_v2_read_progress(ngx_http_proxy_v2_stream_t *stream)
{
    if (ngx_http_proxy_v2_read_expired(stream) || stream->failure) {
        return;
    }

    stream->read_waiting = 1;
    stream->read_remaining = stream->request->upstream->conf->read_timeout;
    stream->read_deadline = ngx_current_msec + stream->read_remaining;
    ngx_http_proxy_v2_read_timer(stream->request);
}


static ngx_int_t
ngx_http_proxy_v2_read_input(ngx_http_proxy_v2_session_t *sess)
{
    size_t                       size;
    ssize_t                      n;
    ngx_int_t                    rc;
    ngx_buf_t                   *b;
    ngx_http_proxy_v2_stream_t  *stream;

    b = sess->buffer;

    /* Parsers retain partial-frame state; refill only after draining RX. */

    if (b->pos != b->last) {
        return NGX_ERROR;
    }

    /*
     * Deliver this batch before refilling, unless a completed stream is
     * checking already-readable controls. The next live payload settles it.
     */

    if (sess->delivering
        || (!sess->ending_stream_id && !ngx_queue_empty(&sess->delivery)))
    {
        return NGX_AGAIN;
    }

    rc = ngx_http_proxy_v2_read_ready(sess);
    if (rc != NGX_OK) {
        return rc;
    }

    if (sess->state == ngx_http_proxy_v2_st_payload
        && sess->type == NGX_HTTP_V2_DATA_FRAME && sess->frame_state
        && !(sess->flags & NGX_HTTP_V2_PADDED_FLAG)
        && sess->rest - sess->padding >= NGX_HTTP_PROXY_V2_READ_DIRECT)
    {
        stream = ngx_http_proxy_v2_find_stream(sess, sess->stream_id);

        if (stream && stream->body_started && !stream->input_closed
            && !stream->exited && !stream->failure)
        {
            return ngx_http_proxy_v2_read_data(stream);
        }
    }

    /* Refill across frame boundaries instead of issuing small tail reads. */

    b->pos = b->last = b->start;
    size = b->end - b->last;
    size = ngx_min(size, NGX_HTTP_PROXY_V2_READ_LIMIT - sess->input_bytes);

    n = sess->connection->recv(sess->connection, b->last, size);

    if (n > 0) {
        b->last += n;
    }

    return ngx_http_proxy_v2_handle_session_read(sess, n);
}


static ngx_int_t
ngx_http_proxy_v2_read_data(ngx_http_proxy_v2_stream_t *stream)
{
    size_t                        size, tail, rest, limit, preread;
    ssize_t                       n;
    ngx_int_t                     rc;
    ngx_uint_t                    nbufs;
    ngx_buf_t                    *b, preread_buf;
    ngx_chain_t                  *chain, *cl, *next;
    ngx_chain_t                   preread_chain;
    ngx_connection_t             *c;
    ngx_event_pipe_t             *p;
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;
    c = sess->connection;
    p = stream->request->upstream->pipe;
    b = sess->buffer;

    rest = sess->rest - sess->padding;
    limit = NGX_HTTP_PROXY_V2_READ_LIMIT - sess->input_bytes;
    size = ngx_min(rest, limit);
    chain = ngx_http_proxy_v2_pipe_alloc_bufs(p, size);

    if (chain == NULL) {
        ngx_log_error(NGX_LOG_ALERT, &sess->log, 0,
                      "no storage for admitted http2 data");
        return NGX_ERROR;
    }

    b->pos = b->last = b->start;
    preread = ngx_min(limit - size, (size_t) (b->end - b->start));

    tail = chain->buf->end - chain->buf->last;

    if (size <= tail && preread == 0) {
        n = c->recv(c, chain->buf->last, size);

    } else {
        size = 0;

        for (nbufs = 1, cl = chain; /* void */; cl = cl->next, nbufs++) {
            size += cl->buf->end - cl->buf->last;

            if (cl->next == NULL || nbufs == NGX_HTTP_PROXY_V2_READ_BUFS) {
                next = cl->next;
                cl->next = NULL;
                break;
            }
        }

        /* Framing may follow only a complete view of this frame's body. */

        if (size != rest) {
            preread = 0;
        }

        if (preread) {
            cl->next = &preread_chain;
            preread_chain.buf = &preread_buf;
            preread_chain.next = NULL;
            preread_buf = *b;
            preread_buf.end = b->start + preread;
        }

        n = c->recv_chain(c, chain, size + preread);

        /* Restore the input's receive chain before settling its reservation. */

        cl->next = next;
    }

    if (n <= 0) {
        if (ngx_http_proxy_v2_pipe_commit(p, 0) != NGX_OK) {
            return NGX_ERROR;
        }

        return ngx_http_proxy_v2_handle_session_read(sess, n);
    }

    /* Publish both destinations before rearming or other fallible work. */

    size = ngx_min((size_t) n, size);
    b->last += n - size;

    rc = ngx_http_proxy_v2_commit_data(stream, size);
    (void) ngx_http_proxy_v2_handle_session_read(sess, n);

    if (rc != NGX_OK) {
        return rc == NGX_DECLINED ? NGX_OK : rc;
    }

    /* Settle this frame, including preread padding, before yielding. */

    rc = ngx_http_proxy_v2_process_data_frame(sess, b, stream);

    if (rc != NGX_ERROR) {
        ngx_http_proxy_v2_update_read_timers(sess);
    }

    return rc == NGX_ERROR ? NGX_ERROR : NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_read_ready(ngx_http_proxy_v2_session_t *sess)
{
    ngx_connection_t  *c;

    c = sess->connection;

    if (sess->closing || c == NULL || c->error || c->close
        || c->read->error || c->write->error)
    {
        if (c) {
            c->error = 1;
        }

        return NGX_ERROR;
    }

#if (NGX_HTTP_SSL)
    if (c->ssl && c->ssl->saved_read_handler) {
        if (c->read->ready) {
            ngx_http_proxy_v2_post_write(sess);
        }

        if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
            c->error = 1;
            return NGX_ERROR;
        }

        return NGX_AGAIN;
    }
#endif

    if (sess->input_blocked) {
        goto blocked;
    }

    if (sess->input_yield
        || sess->input_bytes == NGX_HTTP_PROXY_V2_READ_LIMIT)
    {
        sess->input_yield = 1;
        ngx_http_proxy_v2_post_read(sess);
        return NGX_AGAIN;
    }

#if (NGX_HTTP_SSL)
    if (c->ssl && c->ssl->saved_write_handler) {
        if (c->write->ready) {
            return NGX_OK;
        }

        goto blocked;
    }

    if (c->ssl && c->read->posted && !c->read->ready) {
        /* Service the SSL buffer check posted by the previous bounded read. */
        ngx_delete_posted_event(c->read);
        c->read->ready = 1;
        c->read->available = -1;
    }
#endif

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        c->error = 1;
        return NGX_ERROR;
    }

    return c->read->ready ? NGX_OK : NGX_AGAIN;

blocked:

    /* Stop socket input while ACK output or a TLS write is blocked. */

    if (c->read->active && ngx_del_event(c->read, NGX_READ_EVENT, 0) != NGX_OK) {
        c->error = 1;
        return NGX_ERROR;
    }

    return NGX_AGAIN;
}


static ngx_int_t
ngx_http_proxy_v2_handle_session_read(ngx_http_proxy_v2_session_t *sess,
    ssize_t n)
{
    ngx_int_t                    rc;
    ngx_connection_t            *c;
    ngx_rbtree_node_t           *node;
    ngx_http_proxy_v2_stream_t  *stream;

    c = sess->connection;
    rc = NGX_OK;

    if (n > 0) {
        sess->input_bytes += n;
        rc = ngx_handle_read_event(c->read,
                                  c->read->eof ? NGX_CLOSE_EVENT : 0);

    } else if (n == NGX_AGAIN) {
        rc = ngx_http_proxy_v2_read_ready(sess);
    }

    if (n <= 0 || rc == NGX_ERROR) {
        ngx_http_proxy_v2_post_feedback(sess);
    }

    if (n == 0 && sess->nstreams) {
        for (node = ngx_rbtree_min(sess->streams.root, sess->streams.sentinel);
             node; node = ngx_rbtree_next(&sess->streams, node))
        {
            stream = ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);

            if (!stream->input_closed) {
                ngx_log_error(NGX_LOG_ERR, &sess->log, 0,
                              "upstream prematurely closed connection");
                break;
            }
        }
    }

    if (n == 0 || n == NGX_ERROR || rc == NGX_ERROR) {
        c->error = 1;
        ngx_http_proxy_v2_post_read(sess);
        return n > 0 ? NGX_OK : NGX_ERROR;
    }

    if (ngx_http_proxy_v2_output_pending(sess)) {
        ngx_http_proxy_v2_post_write(sess);
    }

    return n == NGX_AGAIN ? NGX_AGAIN : NGX_OK;
}


static void
ngx_http_proxy_v2_next_read_handler(ngx_event_t *ev)
{
    ngx_http_proxy_v2_session_t  *sess = ev->data;

    if (sess->closing) {
        return;
    }

    /* Only this next-turn event replenishes the shared input budget. */

    ngx_http_proxy_v2_post_feedback(sess);

    sess->input_yield = 0;
    sess->input_frames = 0;
    sess->parse_count = 0;
    sess->input_bytes = 0;

    ngx_http_proxy_v2_post_read(sess);
}


static void
ngx_http_proxy_v2_read_handler(ngx_event_t *ev)
{
    ngx_http_proxy_v2_session_t  *sess = ev->data;

    ngx_int_t                    rc;
    ngx_http_proxy_v2_stream_t  *stream;

    if (sess->closing || sess->reading) {
        return;
    }

    if (sess->idle && ngx_http_proxy_v2_retain_session(sess) != NGX_OK) {
        ngx_http_proxy_v2_close_session(sess);
        return;
    }

    sess->ref_count++;

    rc = ngx_http_proxy_v2_read_session(sess, &stream);

    if (rc == NGX_DECLINED) {
        stream->read.ready = 1;
        ngx_post_event(&stream->read, &ngx_posted_events);
    }

    if (rc != NGX_ERROR
        && ngx_handle_write_event(sess->connection->write, 0) != NGX_OK)
    {
        ngx_http_proxy_v2_fail_transport(sess);
    }

    if (rc == NGX_ERROR || (sess->idle && sess->goaway)) {
        ngx_http_proxy_v2_close_session(sess);
    }

    ngx_http_proxy_v2_idle_session(sess);
    ngx_http_proxy_v2_release_session(sess);
}


static ngx_int_t
ngx_http_proxy_v2_init_peer(ngx_http_request_t *r,
    ngx_http_upstream_srv_conf_t *us)
{
    ngx_peer_connection_t     *pc;
    ngx_http_proxy_v2_peer_t  *peer;

    peer = ngx_pcalloc(r->pool, sizeof(ngx_http_proxy_v2_peer_t));
    if (peer == NULL) {
        return NGX_ERROR;
    }

    pc = &r->upstream->peer;

    peer->request = r;
    peer->ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);
    peer->data = pc->data;
    peer->get = pc->get;
    peer->free = pc->free;
    peer->notify = pc->notify;

    if (us && us->srv_conf) {
        peer->conf = ngx_http_conf_upstream_srv_conf(us,
                                                    ngx_http_proxy_v2_module);
    }

    pc->data = peer;
    pc->get = ngx_http_proxy_v2_get_peer;
    pc->free = ngx_http_proxy_v2_free_peer;

    if (pc->notify) {
        pc->notify = ngx_http_proxy_v2_notify_peer;
    }

#if (NGX_HTTP_SSL)
    peer->set_session = pc->set_session;
    peer->save_session = pc->save_session;

    if (pc->set_session) {
        pc->set_session = ngx_http_proxy_v2_set_session;
    }

    if (pc->save_session) {
        pc->save_session = ngx_http_proxy_v2_save_session;
    }
#endif

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_init_stream(ngx_http_request_t *r)
{
    ngx_int_t                      rc;
    ngx_connection_t              *c;
    ngx_http_upstream_t            *u;
    ngx_http_proxy_v2_peer_t       *peer;
    ngx_http_proxy_v2_session_t    *session;
    ngx_http_proxy_v2_srv_conf_t   *conf;

    u = r->upstream;
    peer = u->peer.data;
    session = peer->session;

    if (session == NULL) {
        /* Another connection may have become reusable while connecting. */

        c = u->peer.connection;
        session = ngx_http_proxy_v2_find_session(u, c);

        if (session) {
            rc = ngx_http_proxy_v2_create_stream(r, peer, session, 1);
            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }

            if (rc == NGX_OK) {
                ngx_http_proxy_v2_clear_peer_connection(u, c);

                /* Keep the retiring transport charged until actual close. */

                conf = NULL;
                if (peer->reserved) {
                    ngx_queue_remove(&peer->queue);
                    peer->reserved = 0;
                    conf = peer->conf;
                }

                ngx_log_debug2(NGX_LOG_DEBUG_HTTP, u->peer.log, 0,
                               "http2 pool consolidating connection %p into %p",
                               c, session->connection);

                ngx_http_proxy_v2_discard_connection(c, conf);

            } else {
                session = NULL;
            }
        }
    }

    if (session == NULL) {
        session = ngx_http_proxy_v2_create_session(r);
        if (session == NULL) {
            return NGX_ERROR;
        }
    }

    if (peer->stream == NULL) {
        if (ngx_http_proxy_v2_create_stream(r, peer, session, 0) != NGX_OK) {
            if (peer->session == NULL) {
                /* No stream owns the newly adopted transport on failure. */

                ngx_http_proxy_v2_clear_peer_connection(u, session->connection);
                ngx_http_proxy_v2_close_session(session);
            }

            return NGX_ERROR;
        }
    }

    peer->ctx->stream = peer->stream;
    ngx_http_proxy_v2_restore_request(peer->ctx);

    r->upstream->peer.connection = &peer->stream->connection;
    r->upstream->write_timer = ngx_http_proxy_v2_write_timer;
    r->upstream->read_timer = ngx_http_proxy_v2_read_timer;

    return NGX_OK;
}


static void
ngx_http_proxy_v2_connection_handler(ngx_event_t *ev)
{
    ngx_connection_t             *c;
    ngx_http_proxy_v2_session_t  *session;

    c = ev->data;
    session = c->data;

    if (session->closing) {
        return;
    }

    if (c->error || c->close || c->read->error || c->write->error
        || c->write->timedout)
    {
        ngx_http_proxy_v2_fail_transport(session);
        return;
    }

    if (ev->write) {
        ngx_http_proxy_v2_post_write(session);
        return;
    }

    /* TLS can redirect readiness from the opposite socket event. */

    if (ngx_http_proxy_v2_read_ready(session) == NGX_ERROR
        || ngx_handle_write_event(c->write, 0) != NGX_OK)
    {
        ngx_http_proxy_v2_fail_transport(session);
        return;
    }

    ngx_http_proxy_v2_post_read(session);
}


static void
ngx_http_proxy_v2_queue_delivery(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_http_proxy_v2_session_t  *sess;

    sess = stream->session;

    if (sess->closing) {
        ngx_post_event(&stream->read, &ngx_posted_events);
        return;
    }

    if (!stream->delivery_queued) {
        ngx_queue_insert_tail(&sess->delivery, &stream->delivery_queue);
        stream->delivery_queued = 1;
    }

    if (!sess->delivering) {
        ngx_post_event(&sess->deliver, &ngx_posted_events);
    }
}


static void
ngx_http_proxy_v2_deliver_handler(ngx_event_t *ev)
{
    ngx_http_proxy_v2_session_t  *sess = ev->data;

    ngx_int_t                    rc;
    ngx_uint_t                   n;
    ngx_queue_t                 *q;
    ngx_http_proxy_v2_stream_t  *stream;

    if (sess->closing || sess->delivering) {
        return;
    }

    sess->ref_count++;
    sess->delivering = 1;

    for (n = 0; n < NGX_HTTP_PROXY_V2_FRAME_LIMIT
                && !sess->closing && !ngx_queue_empty(&sess->delivery); n++)
    {
        q = ngx_queue_head(&sess->delivery);
        stream = ngx_queue_data(q, ngx_http_proxy_v2_stream_t, delivery_queue);

        if (stream->read.posted) {
            ngx_delete_posted_event(&stream->read);
        }

        /* The callback removes its notification, or detaches the whole stream. */

        ngx_http_proxy_v2_stream_handler(&stream->read);
    }

    if (sess->feedback == ngx_http_proxy_v2_feedback_delivery) {
        ngx_http_proxy_v2_post_feedback(sess);
    }

    /* Common admission may coalesce credit with one more runnable RX batch. */

    if (!sess->closing && ngx_http_proxy_v2_output_pending(sess)
        && !sess->output_yield
        && ngx_http_proxy_v2_write_ready(sess->connection))
    {
        if (sess->write.posted) {
            ngx_delete_posted_event(&sess->write);
        }

        ngx_http_proxy_v2_write_handler(&sess->write);
    }

    sess->delivering = 0;

    if (!sess->closing) {
        if (!ngx_queue_empty(&sess->delivery)) {
            ngx_post_event(&sess->deliver, &ngx_posted_events);

        } else {
            rc = ngx_http_proxy_v2_read_ready(sess);

            if (rc == NGX_ERROR) {
                ngx_http_proxy_v2_fail_transport(sess);

            } else if (rc == NGX_OK || sess->input_stream_id
                       || (sess->buffer
                           && sess->buffer->pos != sess->buffer->last))
            {
                ngx_http_proxy_v2_post_read(sess);
            }
        }
    }

    ngx_http_proxy_v2_release_session(sess);
}


static void
ngx_http_proxy_v2_stream_handler(ngx_event_t *ev)
{
    ngx_int_t                     rc;
    ngx_uint_t                    id;
    ngx_connection_t             *c;
    ngx_http_request_t           *r;
    ngx_http_proxy_v2_stream_t   *stream;
    ngx_http_proxy_v2_session_t  *sess;

    c = ev->data;
    stream = (ngx_http_proxy_v2_stream_t *) c;

    if (stream->failure) {
        goto done;
    }

    if (ev->write) {
        if (stream->output_stopped) {
            return;
        }

        if (!ngx_http_proxy_v2_send_expired(stream) && ev->timedout) {
            ngx_http_proxy_v2_write_timer(stream->request);
            return;
        }

        goto done;
    }

    if (ngx_http_proxy_v2_read_expired(stream)) {
        goto done;
    }

    if (ev->timedout) {
        ev->timedout = 0;
        ngx_http_proxy_v2_read_timer(stream->request);
        return;
    }

    r = stream->request;

    if (stream->body_started) {
        rc = ngx_http_proxy_v2_read_response(stream);

        if (rc == NGX_ERROR
            || ngx_http_proxy_v2_process_body(r, stream) == NGX_ERROR)
        {
            ngx_http_proxy_v2_fail_stream(
                stream, NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
                NGX_HTTP_PROXY_V2_PROTOCOL_ERROR);
        }
    }

done:

    if (stream->failure) {
        rc = ngx_http_proxy_v2_fail_stream(stream, stream->failure, stream->error);
        if (rc != NGX_OK) {
            r = stream->request;
            c = r->connection;
            ngx_log_error(NGX_LOG_ALERT, c->log, 0,
                          "could not finish http2 response input: %i", rc);

            /* Quiesce the endpoint before post_action can redirect. */

            if (r->upstream->cleanup) {
                r->main->count++;
                (*r->upstream->cleanup)(r);
            }

            ngx_http_finalize_request(r, NGX_ERROR);
            ngx_http_run_posted_requests(c);
            return;
        }

        ev = &stream->read;
        ev->timedout = stream->failure == NGX_HTTP_UPSTREAM_FT_TIMEOUT;
        ev->ready = 1;

        if (ev->posted) {
            ngx_delete_posted_event(ev);
        }
    }

    if (ev->write || !stream->body_started) {
        ngx_http_upstream_handler(ev);
        return;
    }

    sess = stream->session;
    id = stream->id;
    sess->ref_count++;

    ngx_http_upstream_handler(ev);

    /* Downstream filters and posted requests can destroy the request pool. */

    stream = ngx_http_proxy_v2_find_stream(sess, id);

    if (stream) {
        if (stream->delivery_queued) {
            ngx_queue_remove(&stream->delivery_queue);
            stream->delivery_queued = 0;
        }

        if (ngx_http_proxy_v2_send_window_update(sess, stream) != NGX_OK) {
            ngx_http_proxy_v2_fail_stream(stream,
                                          NGX_HTTP_UPSTREAM_FT_INVALID_HEADER,
                                          NGX_HTTP_PROXY_V2_PROTOCOL_ERROR);
        }

        ngx_http_proxy_v2_read_timer(stream->request);
    }

    ngx_http_proxy_v2_release_session(sess);
}


static ngx_int_t
ngx_http_proxy_v2_read_response(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_int_t                     rc;
    ngx_http_request_t           *r;
    ngx_http_proxy_v2_session_t  *sess;

    r = stream->request;
    sess = stream->session;

    if (!stream->input_closed
        && (stream->connection.error || sess->input_error || stream->rst
            || ngx_http_proxy_v2_check_goaway(stream) != NGX_OK))
    {
        return NGX_ERROR;
    }

    rc = stream->input_closed ? NGX_DONE : NGX_AGAIN;

    /* Body delivery and capacity return do not request more transport input. */

    if (!sess->delivering && sess->input_stream_id == stream->id) {
        rc = ngx_http_proxy_v2_read_body(r, stream);
    }

    stream->read.ready = (rc == NGX_DONE);
    ngx_http_proxy_v2_read_timer(r);

    return rc;
}


static void
ngx_http_proxy_v2_set_read_handler(ngx_connection_t *c,
    ngx_event_handler_pt handler)
{
#if (NGX_HTTP_SSL)
    if (c->ssl && c->ssl->saved_read_handler) {
        c->ssl->saved_read_handler = handler;
        return;
    }
#endif

    c->read->handler = handler;
}


static void
ngx_http_proxy_v2_set_write_handler(ngx_connection_t *c,
    ngx_event_handler_pt handler)
{
#if (NGX_HTTP_SSL)
    if (c->ssl && c->ssl->saved_write_handler) {
        c->ssl->saved_write_handler = handler;
        return;
    }
#endif

    c->write->handler = handler;
}


static ssize_t
ngx_http_proxy_v2_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    /* Protocol input is buffered and demultiplexed by the session. */

    c->read->ready = 0;
    return c->error ? NGX_ERROR : NGX_AGAIN;
}


static ngx_int_t
ngx_http_proxy_v2_create_stream(ngx_http_request_t *r,
    ngx_http_proxy_v2_peer_t *peer, ngx_http_proxy_v2_session_t *session,
    ngx_uint_t reuse)
{
    size_t                       budget;
    ngx_int_t                    rc;
    ngx_event_pipe_t            *p;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_stream_t  *stream;

    if ((reuse ? ngx_http_proxy_v2_reusable_session(session, 0)
               : ngx_http_proxy_v2_stream_capacity(session, 0))
        != NGX_OK)
    {
        return NGX_BUSY;
    }

    if (ngx_http_proxy_v2_init_header_budget(r, &budget) != NGX_OK) {
        return NGX_ERROR;
    }

    stream = ngx_pcalloc(r->pool, sizeof(ngx_http_proxy_v2_stream_t));
    if (stream == NULL) {
        return NGX_ERROR;
    }

    u = r->upstream;
    p = u->pipe;
    session->ref_count++;

    stream->request = r;
    stream->header_budget = budget;

    rc = ngx_http_proxy_v2_reserve_reset(session, &stream->reset);
    if (rc != NGX_OK) {
        goto failed;
    }

    rc = ngx_http_proxy_v2_init_input(r, stream);
    p = u->pipe;

    if (rc != NGX_OK) {
        ngx_http_proxy_v2_pipe_cancel(p);
        goto failed;
    }

    if ((reuse ? ngx_http_proxy_v2_reusable_session(session, 1)
               : ngx_http_proxy_v2_stream_capacity(session, 1))
        != NGX_OK)
    {
        ngx_http_proxy_v2_pipe_cancel(p);
        rc = NGX_BUSY;
        goto failed;
    }

    /* All remaining work is infallible; transfer the preparation reference. */

    stream->session = session;
    stream->id = session->last_stream_id ? session->last_stream_id + 2 : 1;
    stream->send_window = session->init_window;
    stream->read_remaining = u->conf->read_timeout;

    stream->node.key = stream->id;
    ngx_rbtree_insert(&session->streams, &stream->node);
    session->nstreams++;

    ngx_queue_insert_tail(&session->opening, &stream->opening_queue);
    stream->opening = 1;
    session->nopening++;

    session->last_stream_id = stream->id;
    ngx_http_proxy_v2_remove_idle(session);

    peer->session = session;
    peer->stream = stream;

    if (reuse) {
        session->connection->requests++;
    }

    ngx_http_proxy_v2_init_stream_connection(stream);

    return NGX_OK;

failed:

    if (stream->reset) {
        stream->reset->reserved = 0;
        ngx_http_proxy_v2_release_reset(session, stream->reset);
        stream->reset = NULL;
    }

    ngx_http_proxy_v2_release_session(session);

    return rc;
}


static void
ngx_http_proxy_v2_init_stream_connection(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_connection_t    *c, *sc;
    ngx_http_request_t  *r;

    r = stream->request;
    c = stream->session->connection;
    sc = &stream->connection;

    sc->fd = (ngx_socket_t) -1;
    sc->shared = 1;
    sc->data = r;
    sc->pool = r->pool;
    sc->log = r->connection->log;
    sc->read = &stream->read;
    sc->write = &stream->write;
    sc->recv = ngx_http_proxy_v2_recv;
    sc->sendfile = c->sendfile && r->connection->sendfile;
    sc->number = c->number;
    sc->start_time = c->start_time;
    sc->type = SOCK_STREAM;
    sc->tcp_nopush = NGX_TCP_NOPUSH_DISABLED;
    sc->tcp_nodelay = NGX_TCP_NODELAY_DISABLED;

    sc->read->data = sc;
    sc->read->log = sc->log;
    sc->read->index = NGX_INVALID_INDEX;
    sc->read->available = -1;
    sc->read->ready = 0;
    sc->read->handler = ngx_http_proxy_v2_stream_handler;

    sc->write->data = sc;
    sc->write->log = sc->log;
    sc->write->index = NGX_INVALID_INDEX;
    sc->write->write = 1;
    sc->write->ready = 1;
    sc->write->handler = ngx_http_proxy_v2_stream_handler;
}


static ngx_int_t
ngx_http_proxy_v2_init_input(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *stream)
{
    size_t                     size;
    ngx_uint_t                 n;
    ngx_event_pipe_t          *p;
    ngx_http_proxy_v2_pipe_t  *q;

    p = r->upstream->pipe;
    q = (ngx_http_proxy_v2_pipe_t *) p;
    n = 1;

    /*
     * Retries detach the old stream before preparing this attempt.  They occur
     * before response output, so no downstream or file task owns the old pipe.
     * Cancelled input cannot be reused.
     */

    if (q->initialized) {
        (void) ngx_http_proxy_v2_pipe_capacity(p, &size);
        if (size) {
            n = 1 + (size - 1) / r->upstream->conf->bufs.size;
            n = ngx_min(n, (ngx_uint_t) r->upstream->conf->bufs.num);
        }

        p = ngx_http_proxy_v2_pipe_create(r->pool);
        if (p == NULL) {
            return NGX_ERROR;
        }

        p->input_ctx = r;
        r->upstream->pipe = p;
        q = (ngx_http_proxy_v2_pipe_t *) p;
    }

    p->pool = r->pool;
    p->log = r->connection->log;
    p->bufs = r->upstream->conf->bufs;
    p->upstream = NULL;
    p->length = -1;

    if (q->cancelled || q->terminal || p->preread_bufs) {
        return NGX_ERROR;
    }

    q->stream = stream;
    q->initialized = 1;

    return ngx_http_proxy_v2_pipe_reserve(p, n);
}


static void
ngx_http_proxy_v2_detach_stream(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_event_pipe_t             *p;
    ngx_http_upstream_t          *u;
    ngx_http_proxy_v2_session_t  *session;

    session = stream->session;
    u = stream->request->upstream;
    p = u->pipe;

    u->read_timer = NULL;
    u->write_timer = NULL;

    ngx_http_proxy_v2_cancel_stream(stream, NGX_HTTP_PROXY_V2_CANCEL);

    if (stream->read.timer_set) {
        ngx_del_timer(&stream->read);
    }

    if (stream->write.timer_set) {
        ngx_del_timer(&stream->write);
    }

    if (stream->read.posted) {
        ngx_delete_posted_event(&stream->read);
    }

    if (stream->write.posted) {
        ngx_delete_posted_event(&stream->write);
    }

    if (stream->delivery_queued) {
        ngx_queue_remove(&stream->delivery_queue);
        stream->delivery_queued = 0;
    }

    /* Receives are synchronous; protocol and scheduled ownership is now gone. */

    ngx_http_proxy_v2_pipe_cancel(p);

    /* Detach the endpoint before releasing its request. */

    if (stream->connection.data) {
        stream->read.closed = 1;
        stream->write.closed = 1;
        stream->connection.data = NULL;
    }

    ngx_rbtree_delete(&session->streams, &stream->node);
    session->nstreams--;

    stream->reset->reserved = 0;
    ngx_http_proxy_v2_release_reset(session, stream->reset);
    stream->reset = NULL;

    stream->in = NULL;
    stream->request = NULL;
    stream->session = NULL;

    ngx_http_proxy_v2_release_session(session);
}


static ngx_http_proxy_v2_stream_t *
ngx_http_proxy_v2_find_stream(ngx_http_proxy_v2_session_t *session, ngx_uint_t id)
{
    ngx_rbtree_node_t  *node, *sentinel;

    node = session->streams.root;
    sentinel = session->streams.sentinel;

    while (node != sentinel) {
        if (id < node->key) {
            node = node->left;

        } else if (id > node->key) {
            node = node->right;

        } else {
            return ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);
        }
    }

    return NULL;
}


static ngx_rbtree_key_t
ngx_http_proxy_v2_session_key(ngx_http_upstream_t *u)
{
    uint32_t  hash;

    ngx_crc32_init(hash);
    ngx_crc32_update(&hash, (u_char *) &u->upstream, sizeof(u->upstream));
    ngx_crc32_update(&hash, (u_char *) &u->conf, sizeof(u->conf));
    ngx_crc32_update(&hash, (u_char *) u->peer.sockaddr, u->peer.socklen);
    ngx_crc32_final(hash);

    return hash;
}


static ngx_http_proxy_v2_session_t *
ngx_http_proxy_v2_find_session(ngx_http_upstream_t *u, ngx_connection_t *completed)
{
    ngx_rbtree_key_t              key;
    ngx_rbtree_node_t            *node, *next, *first, *sentinel;
    ngx_http_proxy_v2_session_t  *session, *idle;

    key = ngx_http_proxy_v2_session_key(u);
    node = ngx_http_proxy_v2_sessions.root;
    sentinel = ngx_http_proxy_v2_sessions.sentinel;
    first = NULL;
    idle = NULL;

    /* Equal keys can be on either side after tree rotations. */

    while (node != sentinel) {
        if (key > node->key) {
            node = node->right;

        } else {
            if (key == node->key) {
                first = node;
            }

            node = node->left;
        }
    }

    for (node = first; node && node->key == key; node = next) {
        next = ngx_rbtree_next(&ngx_http_proxy_v2_sessions, node);
        session = ngx_rbtree_data(node, ngx_http_proxy_v2_session_t, node);

        if (session->closing || (!session->idle && session->nstreams == 0)
            || ngx_http_proxy_v2_match_session(session, u) != NGX_OK
            || (completed
                && ngx_http_proxy_v2_match_completed(session, u, completed)
                   != NGX_OK))
        {
            continue;
        }

        if (session->idle
            && (ngx_http_proxy_v2_retain_session(session) != NGX_OK
                || (ngx_msec_int_t) (ngx_current_msec
                                     - session->idle_timer.timer.key) >= 0))
        {
            ngx_http_proxy_v2_close_session(session);
            continue;
        }

        if (ngx_http_proxy_v2_reusable_session(session, 0) != NGX_OK) {
            continue;
        }

        if (session->nstreams) {
            return session;
        }

        if (idle == NULL) {
            idle = session;
        }
    }

    return idle;
}


static ngx_int_t
ngx_http_proxy_v2_match_session(ngx_http_proxy_v2_session_t *session,
    ngx_http_upstream_t *u)
{
    ngx_peer_connection_t  *pc;

    pc = &u->peer;

    if (session->upstream != u->upstream
        || session->conf != u->conf
        || ngx_memn2cmp((u_char *) &session->sockaddr,
                       (u_char *) pc->sockaddr, session->socklen, pc->socklen)
           != 0
        || session->socket_type != (pc->type ? pc->type : SOCK_STREAM)
        || session->rcvbuf != pc->rcvbuf
        || session->sndbuf != pc->sndbuf
        || session->transparent != pc->transparent
        || session->so_keepalive != pc->so_keepalive)
    {
        return NGX_DECLINED;
    }

    if (pc->local) {
        if (ngx_memn2cmp((u_char *) &session->local_sockaddr,
                        (u_char *) pc->local->sockaddr,
                        session->local_socklen, pc->local->socklen)
            != 0)
        {
            return NGX_DECLINED;
        }

    } else if (session->local_socklen) {
        return NGX_DECLINED;
    }

#if (NGX_HTTP_SSL)
    if (u->ssl != (session->connection->ssl != NULL)) {
        return NGX_DECLINED;
    }
#endif

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_match_completed(ngx_http_proxy_v2_session_t *session,
    ngx_http_upstream_t *u, ngx_connection_t *completed)
{
#if (NGX_HTTP_SSL)
    ngx_str_t  name;

    if (!u->ssl) {
        return NGX_OK;
    }

    /*
     * Only consolidate handshakes whose identity is known without reevaluating
     * request selectors.  Dynamic credentials and unscoped TLS resumptions do
     * not provide that guarantee.  Static credentials share the same conf.
     */

    if ((u->conf->ssl_certificate && u->conf->ssl_certificate->lengths)
        || (u->conf->ssl_certificate_key
            && u->conf->ssl_certificate_key->lengths)
        || SSL_session_reused(completed->ssl->connection)
        || SSL_session_reused(session->connection->ssl->connection))
    {
        return NGX_DECLINED;
    }

    ngx_str_null(&name);

    if (u->conf->ssl_server_name || u->conf->ssl_verify) {
        name = u->ssl_name;
    }

    if (session->ssl_name.len != name.len
        || (name.len
            && ngx_memcmp(session->ssl_name.data, name.data, name.len) != 0))
    {
        return NGX_DECLINED;
    }
#endif

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_reusable_session(ngx_http_proxy_v2_session_t *session,
    ngx_uint_t reserved)
{
    ngx_connection_t  *c;

    if (ngx_http_proxy_v2_check_session(session) != NGX_OK
        || ngx_http_proxy_v2_stream_capacity(session, reserved) != NGX_OK)
    {
        return NGX_DECLINED;
    }

    if (session->idle
        && (ngx_msec_int_t) (session->idle_timer.timer.key - ngx_current_msec)
           <= 0)
    {
        return NGX_DECLINED;
    }

    /* Socket callbacks can precede already elapsed output timers. */

    if ((session->output_timer.timer_set
         && (ngx_msec_int_t) (session->output_deadline - ngx_current_msec) <= 0)
        || (session->control_timer.timer_set
            && (ngx_msec_int_t) (session->control_deadline - ngx_current_msec)
               <= 0))
    {
        return NGX_DECLINED;
    }

    /* Active checkout does not require a quiescent transport. */

    if (session->nstreams) {
        return NGX_OK;
    }

    c = session->connection;

    if (!session->preface_sent) {
        return NGX_DECLINED;
    }

#if (NGX_HTTP_SSL)
    if (c->ssl && c->ssl->saved_read_handler) {
        ngx_http_proxy_v2_post_write(session);
        return NGX_DECLINED;
    }

    if (c->ssl
        && (c->ssl->saved_write_handler || SSL_pending(c->ssl->connection)))
    {
        ngx_http_proxy_v2_post_read(session);
        return NGX_DECLINED;
    }
#endif

    if (c->read->ready || c->read->posted) {
        ngx_http_proxy_v2_post_read(session);
        return NGX_DECLINED;
    }

    if (session->state != ngx_http_proxy_v2_st_start
        || session->header_stream_id || session->input_stream_id
        || ngx_http_proxy_v2_output_pending(session)
        || (session->buffer && session->buffer->pos != session->buffer->last))
    {
        return NGX_DECLINED;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_stream_capacity(ngx_http_proxy_v2_session_t *session,
    ngx_uint_t reserved)
{
    if (session->closing || session->connection == NULL || session->finishing
        || session->goaway
        || session->nstreams >= NGX_HTTP_PROXY_V2_MAX_STREAMS
        || reserved > session->nreserved
        || session->nreserved - reserved >= NGX_HTTP_PROXY_V2_MAX_STREAMS
        || session->nactive >= session->max_streams
        || session->nopening >= session->max_streams - session->nactive
        || session->last_stream_id >= 0x7fffffff)
    {
        return NGX_DECLINED;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_check_session(ngx_http_proxy_v2_session_t *session)
{
    ngx_connection_t                          *c;
    const ngx_http_upstream_keepalive_conf_t  *kcf;

    if (session->closing || session->connection == NULL
        || session->finishing || session->srv_conf == NULL
        || session->keepalive == NULL)
    {
        return NGX_DECLINED;
    }

    c = session->connection;
    kcf = session->keepalive;

    if (c->requests >= kcf->requests
        || ngx_current_msec - c->start_time > kcf->time
        || c->error
        || c->close
        || c->read->eof
        || c->read->error
        || c->read->timedout
        || c->write->error
        || c->write->timedout
        || session->goaway
        || session->last_stream_id >= 0x7fffffff
        || ngx_terminate
        || ngx_exiting)
    {
        return NGX_DECLINED;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_retain_session(ngx_http_proxy_v2_session_t *session)
{
    if (ngx_http_proxy_v2_check_session(session) != NGX_OK) {
        return NGX_DECLINED;
    }

    return session->keepalive->max_cached ? NGX_OK : NGX_DECLINED;
}


static ngx_http_proxy_v2_session_t *
ngx_http_proxy_v2_create_session(ngx_http_request_t *r)
{
    ngx_connection_t             *c;
    ngx_pool_cleanup_t           *cln;
    ngx_peer_connection_t        *pc;
    ngx_http_upstream_t          *u;
    ngx_http_core_loc_conf_t     *clcf;
    ngx_http_proxy_v2_peer_t     *peer;
    ngx_http_proxy_v2_session_t  *session;

    u = r->upstream;
    pc = &u->peer;
    c = pc->connection;
    peer = pc->data;

    cln = ngx_pool_cleanup_add(c->pool, sizeof(ngx_http_proxy_v2_session_t));
    if (cln == NULL) {
        return NULL;
    }

    session = cln->data;

    ngx_memzero(session, sizeof(ngx_http_proxy_v2_session_t));

#if (NGX_HTTP_SSL)
    if (u->ssl && (u->conf->ssl_server_name || u->conf->ssl_verify)
        && u->ssl_name.len)
    {
        session->ssl_name.data = ngx_pnalloc(c->pool, u->ssl_name.len);
        if (session->ssl_name.data == NULL) {
            return NULL;
        }

        session->ssl_name.len = u->ssl_name.len;
        ngx_memcpy(session->ssl_name.data, u->ssl_name.data, u->ssl_name.len);
    }
#endif

    if (u->upstream && u->upstream->srv_conf) {
        session->srv_conf = ngx_http_conf_upstream_srv_conf(u->upstream,
                                                     ngx_http_proxy_v2_module);
    }

#if (NGX_HTTP_UPSTREAM_KEEPALIVE)
    session->keepalive = ngx_http_upstream_get_keepalive_conf(u->upstream);
#endif

    session->upstream = u->upstream;
    session->conf = u->conf;
    session->socklen = pc->socklen;
    ngx_memcpy(&session->sockaddr, pc->sockaddr, pc->socklen);

    if (pc->local) {
        session->local_socklen = pc->local->socklen;
        ngx_memcpy(&session->local_sockaddr, pc->local->sockaddr,
                   pc->local->socklen);
    }

    session->socket_type = pc->type ? pc->type : SOCK_STREAM;
    session->rcvbuf = pc->rcvbuf;
    session->sndbuf = pc->sndbuf;
    session->transparent = pc->transparent;
    session->so_keepalive = pc->so_keepalive;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
    session->send_limit = NGX_HTTP_PROXY_V2_SEND_LIMIT;
    if (clcf->sendfile_max_chunk
        && clcf->sendfile_max_chunk < NGX_HTTP_PROXY_V2_SEND_LIMIT)
    {
        session->send_limit = clcf->sendfile_max_chunk;
    }

    session->tcp_nodelay = clcf->tcp_nodelay;

    if (!clcf->tcp_nopush) {
        c->tcp_nopush = NGX_TCP_NOPUSH_DISABLED;
    }

    session->log = *clcf->error_log;
    session->log.connection = c->number;
    session->log.handler = ngx_http_proxy_v2_log_error;
    session->log.data = session;
    session->log.action = "proxying HTTP/2 upstream";

    session->connection = c;
    session->pool = c->pool;
    session->ref_count = 1;
    ngx_queue_insert_tail(&ngx_http_proxy_v2_sessions_queue,
                          &session->sessions_queue);

    session->preface.start = ngx_http_proxy_v2_connection_start;
    session->preface.pos = session->preface.start;
    session->preface.last = session->preface.start
                           + sizeof(ngx_http_proxy_v2_connection_start) - 1;
    session->preface.end = session->preface.last;
    session->preface.memory = 1;
    session->preface.flush = 1;

    session->control_last = &session->control;

    ngx_queue_init(&session->controls);
    ngx_queue_init(&session->opening);
    ngx_queue_init(&session->ready);
    ngx_queue_init(&session->delivery);

    session->write.handler = ngx_http_proxy_v2_write_handler;
    session->write.data = session;
    session->write.log = &session->log;

    session->next_write.handler = ngx_http_proxy_v2_next_write_handler;
    session->next_write.data = session;
    session->next_write.log = &session->log;

    session->read.handler = ngx_http_proxy_v2_read_handler;
    session->read.data = session;
    session->read.log = &session->log;

    session->next_read.handler = ngx_http_proxy_v2_next_read_handler;
    session->next_read.data = session;
    session->next_read.log = &session->log;

    session->deliver.handler = ngx_http_proxy_v2_deliver_handler;
    session->deliver.data = session;
    session->deliver.log = &session->log;

    session->output_timer.handler = ngx_http_proxy_v2_output_timeout;
    session->output_timer.data = session;
    session->output_timer.log = &session->log;

    session->control_timer.handler = ngx_http_proxy_v2_control_timeout;
    session->control_timer.data = session;
    session->control_timer.log = &session->log;

    session->idle_timer.handler = ngx_http_proxy_v2_idle_timeout;
    session->idle_timer.data = session;
    session->idle_timer.log = &session->log;

    session->max_streams = (ngx_uint_t) -1;
    ngx_rbtree_init(&session->streams, &session->sentinel,
                    ngx_rbtree_insert_value);
    session->init_window = NGX_HTTP_V2_DEFAULT_WINDOW;
    session->send_window = NGX_HTTP_V2_DEFAULT_WINDOW;
    session->recv_window = NGX_HTTP_V2_DEFAULT_WINDOW;
    session->recv_queued = NGX_HTTP_V2_MAX_WINDOW - NGX_HTTP_V2_DEFAULT_WINDOW;

    cln->handler = ngx_http_proxy_v2_session_cleanup;

    session->node.key = ngx_http_proxy_v2_session_key(u);
    ngx_rbtree_insert(&ngx_http_proxy_v2_sessions, &session->node);
    session->registered = 1;

    ngx_http_proxy_v2_init_session(session);

    if (peer->reserved) {
        ngx_queue_remove(&peer->queue);
        peer->reserved = 0;
        session->charged = 1;
    }

    return session;
}


static void
ngx_http_proxy_v2_init_session(ngx_http_proxy_v2_session_t *session)
{
    ngx_connection_t  *c;

    c = session->connection;

    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    c->data = session;
    c->log = &session->log;
    c->pool->log = c->log;
    c->read->log = c->log;
    c->write->log = c->log;

    ngx_http_proxy_v2_set_read_handler(c,
                                          ngx_http_proxy_v2_connection_handler);
    ngx_http_proxy_v2_set_write_handler(c,
                                          ngx_http_proxy_v2_connection_handler);

#if (NGX_HTTP_SSL)
    if (c->ssl) {
        c->ssl->handler = NULL;
        c->ssl->save_session = session->conf->ssl_session_reuse
                              ? ngx_http_proxy_v2_ssl_save_session : NULL;
    }
#endif

    session->startup_deadline = ngx_current_msec + session->conf->send_timeout;
    session->output_deadline = session->startup_deadline;
    ngx_add_timer(&session->output_timer, session->conf->send_timeout);
    ngx_http_proxy_v2_post_write(session);
}


static u_char *
ngx_http_proxy_v2_log_error(ngx_log_t *log, u_char *buf, size_t len)
{
    ngx_http_proxy_v2_session_t  *session = log->data;

    ngx_str_t  address;
    u_char     text[NGX_SOCKADDR_STRLEN];

    address.data = text;
    address.len = ngx_sock_ntop((struct sockaddr *) &session->sockaddr,
                               session->socklen, text, sizeof(text), 1);

    return ngx_snprintf(buf, len, ", upstream: \"%V\"", &address);
}


static ngx_int_t
ngx_http_proxy_v2_get_peer(ngx_peer_connection_t *pc, void *data)
{
    ngx_http_proxy_v2_peer_t  *peer = data;

    ngx_int_t                     rc;
    ngx_connection_t             *c;
    ngx_http_upstream_t          *u;
    ngx_http_proxy_v2_session_t  *session;

    peer->session = NULL;

    rc = peer->get(pc, peer->data);
    if (rc != NGX_OK && rc != NGX_DONE) {
        return rc;
    }

    u = peer->request->upstream;

    if (rc == NGX_DONE) {
        c = pc->connection;
        pc->connection = NULL;
        pc->cached = 0;

        if (c) {
            ngx_http_proxy_v2_discard_connection(c, NULL);
        }
    }

    session = ngx_http_proxy_v2_find_session(u, NULL);
    if (session) {
        rc = ngx_http_proxy_v2_create_stream(peer->request, peer, session, 1);
        if (rc == NGX_OK) {
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                           "http2 pool using connection %p", session->connection);

            pc->connection = &peer->stream->connection;
            return NGX_DONE;
        }

        if (rc != NGX_BUSY) {
            return NGX_ERROR;
        }
    }

    return ngx_http_proxy_v2_reserve_connection(u);
}


static ngx_int_t
ngx_http_proxy_v2_reserve_connection(ngx_http_upstream_t *u)
{
    ngx_queue_t                   *q;
    ngx_http_proxy_v2_peer_t      *peer;
    ngx_http_proxy_v2_session_t   *session;
    ngx_http_proxy_v2_srv_conf_t  *conf;

    peer = u->peer.data;
    conf = peer->conf;

    if (conf == NULL) {
        return NGX_OK;
    }

    while (conf->max_conns != NGX_CONF_UNSET_UINT && conf->max_conns
           && conf->nconns >= conf->max_conns)
    {
        if (ngx_queue_empty(&conf->idle)) {
            ngx_log_error(NGX_LOG_ERR, u->peer.log, 0,
                          "http2 upstream connection pool is full");
            return NGX_ERROR;
        }

        q = ngx_queue_last(&conf->idle);
        session = ngx_queue_data(q, ngx_http_proxy_v2_session_t, queue);
        ngx_http_proxy_v2_close_session(session);
    }

    conf->nconns++;
    peer->reserved = 1;
    ngx_queue_insert_tail(&ngx_http_proxy_v2_connecting, &peer->queue);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, u->peer.log, 0,
                   "http2 pool reserve connection: %ui", conf->nconns);

    return NGX_OK;
}


static void
ngx_http_proxy_v2_release_connection(ngx_http_proxy_v2_srv_conf_t *conf)
{
    conf->nconns--;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, ngx_cycle->log, 0,
                   "http2 pool release connection: %ui", conf->nconns);
}


static void
ngx_http_proxy_v2_remove_idle(ngx_http_proxy_v2_session_t *session)
{
    if (session->idle) {
        if (session->idle_timer.timer_set) {
            ngx_del_timer(&session->idle_timer);
        }

        ngx_queue_remove(&session->queue);
#if (NGX_HTTP_UPSTREAM_KEEPALIVE)
        ngx_http_upstream_keepalive_release(session->idle_slot);
        session->idle_slot = NULL;
#endif
        session->idle = 0;
        session->connection->idle = 0;
    }
}


static void
ngx_http_proxy_v2_clear_peer_connection(ngx_http_upstream_t *u,
    ngx_connection_t *c)
{
    if (u->peer.connection == c) {
        u->peer.connection = NULL;
    }

    if (u->writer.connection == c) {
        u->writer.connection = NULL;
    }

    if (u->pipe && u->pipe->upstream == c) {
        u->pipe->upstream = NULL;
    }
}


static void
ngx_http_proxy_v2_fail_transport(ngx_http_proxy_v2_session_t *sess)
{
    if (sess->closing) {
        return;
    }

    sess->connection->error = 1;
    sess->input_blocked = 0;

    /* Preserve input already received, including an empty terminal payload. */

    if (sess->input_stream_id
        || sess->state >= ngx_http_proxy_v2_st_payload
        || (sess->buffer && sess->buffer->pos != sess->buffer->last))
    {
        ngx_http_proxy_v2_post_read(sess);
        return;
    }

    ngx_http_proxy_v2_close_session(sess);
}


static void
ngx_http_proxy_v2_close_session(ngx_http_proxy_v2_session_t *session)
{
    ngx_uint_t                   failure;
    ngx_connection_t            *c, *sc;
    ngx_rbtree_node_t           *node;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_stream_t  *stream;

    if (session->closing) {
        return;
    }

    session->ref_count++;
    ngx_http_proxy_v2_remove_idle(session);
    session->closing = 1;
    c = session->connection;
    failure = session->input_error ? NGX_HTTP_UPSTREAM_FT_INVALID_HEADER
                                  : NGX_HTTP_UPSTREAM_FT_ERROR;

    if (session->nstreams) {
        for (node = ngx_rbtree_min(session->streams.root,
                                  session->streams.sentinel);
             node; node = ngx_rbtree_next(&session->streams, node))
        {
            stream = ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);
            u = stream->request->upstream;
            u->keepalive = 0;

            sc = &stream->connection;

            if (sc->data == NULL) {
                continue;
            }

            sc->buffered = 0;

            if (!stream->input_closed) {
                ngx_http_proxy_v2_fail_stream(stream, failure, 0);
            }

            if (sc->read->timer_set) {
                ngx_del_timer(sc->read);
            }

            sc->read->delayed = 0;

            if (sc->write->timer_set) {
                ngx_del_timer(sc->write);
            }

            if (sc->write->posted) {
                ngx_delete_posted_event(sc->write);
            }

            sc->read->ready = 1;
            ngx_post_event(sc->read, &ngx_posted_events);
        }
    }

    ngx_http_proxy_v2_close_connection(c);
    ngx_http_proxy_v2_release_session(session);
}


static void
ngx_http_proxy_v2_close_connection(ngx_connection_t *c)
{
    ngx_uint_t                    i;
    ngx_chain_t                  *cl;
    ngx_http_proxy_v2_session_t  *session;

    session = c->data;

    ngx_http_proxy_v2_remove_idle(session);

    session->input_blocked = 0;

    if (session->input_reply) {
        ngx_http_proxy_v2_free_control(session, session->input_reply, 0);
        session->input_reply = NULL;
    }

    if (session->read.posted) {
        ngx_delete_posted_event(&session->read);
    }

    if (session->next_read.posted) {
        ngx_delete_posted_event(&session->next_read);
    }

    if (session->deliver.posted) {
        ngx_delete_posted_event(&session->deliver);
    }

    if (session->write.posted) {
        ngx_delete_posted_event(&session->write);
    }

    if (session->next_write.posted) {
        ngx_delete_posted_event(&session->next_write);
    }

    if (session->control_timer.timer_set) {
        ngx_del_timer(&session->control_timer);
    }

    if (session->output_timer.timer_set) {
        ngx_del_timer(&session->output_timer);
    }

    if (ngx_http_proxy_v2_shutdown(c, ngx_http_proxy_v2_close_connection)
        == NGX_AGAIN)
    {
        return;
    }

    ngx_http_proxy_v2_free_output(session, &session->output);

    if (session->batch) {
        for (i = 0; i < session->batch->n; i++) {
            ngx_http_proxy_v2_free_output(session, &session->batch->output[i]);
        }
        session->batch->n = 0;
    }

    while (session->control) {
        cl = session->control;
        session->control = cl->next;
        ngx_http_proxy_v2_free_control(session,
                                      (ngx_http_proxy_v2_control_t *) cl, 0);
    }

    session->control_last = &session->control;

    if (!session->preface_sent) {
        session->recv_queued -= NGX_HTTP_V2_MAX_WINDOW
                                - NGX_HTTP_V2_DEFAULT_WINDOW;
    }

    ngx_close_connection(c);

    session->connection = NULL;

    if (session->charged) {
        session->charged = 0;
        ngx_http_proxy_v2_release_connection(session->srv_conf);
    }

    ngx_http_proxy_v2_session_cleanup(session);
    ngx_http_proxy_v2_release_session(session);
}


static ngx_int_t
ngx_http_proxy_v2_shutdown(ngx_connection_t *c, ngx_connection_handler_pt handler)
{
    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    if (c->read->posted) {
        ngx_delete_posted_event(c->read);
    }

    if (c->write->posted) {
        ngx_delete_posted_event(c->write);
    }

#if (NGX_HTTP_SSL)
    if (c->ssl) {
        c->ssl->save_session = NULL;
        c->ssl->no_wait_shutdown = 1;
        c->ssl->no_send_shutdown = 1;

        if (ngx_ssl_shutdown(c) == NGX_AGAIN) {
            c->ssl->handler = handler;
            return NGX_AGAIN;
        }
    }
#endif

    return NGX_OK;
}


static void
ngx_http_proxy_v2_discard_connection(ngx_connection_t *c,
    ngx_http_proxy_v2_srv_conf_t *conf)
{
    ngx_reusable_connection(c, 0);
    ngx_queue_insert_tail(&ngx_http_proxy_v2_closing, &c->queue);

    /* Only the transport and configuration survive the request. */

    c->data = conf;
    c->log = ngx_cycle->log;
    c->read->log = c->log;
    c->write->log = c->log;

    if (c->pool) {
        c->pool->log = c->log;
    }

    ngx_http_proxy_v2_close_peer_connection(c);
}


static void
ngx_http_proxy_v2_close_peer_connection(ngx_connection_t *c)
{
    ngx_pool_t                    *pool;
    ngx_http_proxy_v2_srv_conf_t  *conf;

    if (ngx_http_proxy_v2_shutdown(c, ngx_http_proxy_v2_close_peer_connection)
        == NGX_AGAIN)
    {
        return;
    }

    conf = c->data;
    pool = c->pool;
    ngx_queue_remove(&c->queue);
    ngx_close_connection(c);

    if (conf) {
        ngx_http_proxy_v2_release_connection(conf);
    }

    if (pool) {
        ngx_destroy_pool(pool);
    }
}


static void
ngx_http_proxy_v2_release_session(ngx_http_proxy_v2_session_t *session)
{
    if (--session->ref_count == 0) {
        ngx_http_proxy_v2_free_output(session, &session->output);
        ngx_queue_remove(&session->sessions_queue);
        ngx_destroy_pool(session->pool);
    }
}


static void
ngx_http_proxy_v2_free_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t state)
{
    ngx_http_proxy_v2_peer_t  *peer = data;

    ngx_connection_t                          *c;
    ngx_http_upstream_t                       *u;
    ngx_http_proxy_v2_stream_t                *stream;
    ngx_http_proxy_v2_session_t               *session;
    const ngx_http_upstream_keepalive_conf_t  *kcf;

    u = peer->request->upstream;
    session = peer->session;
    stream = peer->stream;

    if (session) {
        session->ref_count++;
    }

    if (stream && stream->output_closed && stream->in == NULL
        && !stream->send_expired)
    {
        u->request_body_sent = 1;
    }

    /* module contexts may have been cleared by an internal redirect */

    if (stream) {
        if ((state & NGX_PEER_FAILED) && stream->goaway_excluded) {
            state = (state & ~NGX_PEER_FAILED) | NGX_PEER_NEXT;
        }

        ngx_http_proxy_v2_detach_stream(stream);

        if (peer->ctx->stream == stream) {
            peer->ctx->stream = NULL;
        }

        peer->stream = NULL;
    }

    peer->session = NULL;

    if (session == NULL) {
        if (peer->reserved) {
            ngx_queue_remove(&peer->queue);
            peer->reserved = 0;
            c = pc->connection;
            ngx_http_proxy_v2_clear_peer_connection(u, c);

            if (c) {
                ngx_http_proxy_v2_discard_connection(c, peer->conf);

            } else {
                ngx_http_proxy_v2_release_connection(peer->conf);
            }
        }

        peer->free(pc, peer->data, state);
        return;
    }

    pc->connection = NULL;
    peer->free(pc, peer->data, state);

    if (session->nstreams == 0) {
        kcf = session->keepalive;
        if (kcf) {
            session->idle_deadline = ngx_current_msec + kcf->timeout;
        }

        ngx_http_proxy_v2_idle_session(session);

        if (session->idle) {
            ngx_http_proxy_v2_post_read(session);
        }
    }

    ngx_http_proxy_v2_release_session(session);
}


#if (NGX_HTTP_UPSTREAM_KEEPALIVE)

static void
ngx_http_proxy_v2_evict(ngx_connection_t *c)
{
    ngx_http_proxy_v2_close_session(c->data);
}

#endif


static void
ngx_http_proxy_v2_idle_session(ngx_http_proxy_v2_session_t *session)
{
    ngx_msec_t                                 timeout;
    ngx_connection_t                          *c;
    ngx_http_proxy_v2_srv_conf_t              *conf;
    const ngx_http_upstream_keepalive_conf_t  *kcf;

    if (session->nstreams || session->idle || session->closing
        || session->finishing)
    {
        return;
    }

    c = session->connection;

    if (ngx_http_proxy_v2_retain_session(session) != NGX_OK
        || (ngx_msec_int_t) (session->idle_deadline - ngx_current_msec) <= 0
        || ngx_handle_read_event(c->read, 0) != NGX_OK)
    {
        ngx_http_proxy_v2_finish_session(session);
        return;
    }

    /* Output owners keep the writer and their existing deadlines active. */

    if (ngx_http_proxy_v2_output_pending(session)) {
        return;
    }

    conf = session->srv_conf;
    kcf = session->keepalive;

#if (NGX_HTTP_UPSTREAM_KEEPALIVE)
    session->idle_slot = ngx_http_upstream_keepalive_cache(session->upstream, c,
                                                       ngx_http_proxy_v2_evict);
#endif

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, &session->log, 0,
                   "http2 pool saving connection %p", c);

    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    c->idle = 1;
    c->read->delayed = 0;

    ngx_queue_insert_head(&conf->idle, &session->queue);
    session->idle = 1;

    timeout = ngx_min(session->idle_deadline - ngx_current_msec,
                      kcf->time - (ngx_current_msec - c->start_time));
    ngx_add_timer(&session->idle_timer, timeout);
}


static void
ngx_http_proxy_v2_idle_timeout(ngx_event_t *ev)
{
    ngx_http_proxy_v2_session_t  *session = ev->data;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, &session->log, 0,
                   "http2 pool idle timeout");

    ngx_http_proxy_v2_close_session(session);
}


static void
ngx_http_proxy_v2_notify_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t type)
{
    ngx_http_proxy_v2_peer_t  *peer = data;

    peer->notify(pc, peer->data, type);
}


#if (NGX_HTTP_SSL)

static ngx_int_t
ngx_http_proxy_v2_set_session(ngx_peer_connection_t *pc, void *data)
{
    ngx_http_proxy_v2_peer_t  *peer = data;

    return peer->set_session(pc, peer->data);
}


static void
ngx_http_proxy_v2_save_session(ngx_peer_connection_t *pc, void *data)
{
    ngx_http_proxy_v2_peer_t  *peer = data;

    peer->save_session(pc, peer->data);
}


static void
ngx_http_proxy_v2_ssl_save_session(ngx_connection_t *c)
{
    ngx_peer_connection_t         pc;
    ngx_rbtree_node_t            *node;
    ngx_http_request_t           *r;
    ngx_http_upstream_t          *u;
    ngx_http_proxy_v2_stream_t   *stream;
    ngx_http_proxy_v2_session_t  *session;

    session = c->data;

    if (session->closing || session->idle || session->nstreams == 0) {
        return;
    }

    node = ngx_rbtree_min(session->streams.root, session->streams.sentinel);
    stream = ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);

    if (stream->connection.data == NULL) {
        return;
    }

    r = stream->connection.data;
    u = r->upstream;

    if (u->peer.connection != &stream->connection
        || u->peer.sockaddr == NULL || u->peer.save_session == NULL
        || !u->conf->ssl_session_reuse)
    {
        return;
    }

    ngx_http_set_log_request(r->connection->log, r);

    /* The balancer saves TLS state from the socket, not the request stream. */

    pc = u->peer;
    pc.connection = c;
    pc.save_session(&pc, pc.data);
}

#endif


static void
ngx_http_proxy_v2_session_cleanup(void *data)
{
    ngx_http_proxy_v2_session_t  *session = data;

    ngx_http_proxy_v2_remove_idle(session);

    if (session->registered) {
        ngx_rbtree_delete(&ngx_http_proxy_v2_sessions, &session->node);
        session->registered = 0;
    }
}


static void
ngx_http_proxy_v2_abort_request(ngx_http_request_t *r)
{
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "abort proxy http2 request");
    return;
}


static void
ngx_http_proxy_v2_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "finalize proxy http2 request");
    return;
}


static void *
ngx_http_proxy_v2_create_srv_conf(ngx_conf_t *cf)
{
    ngx_http_proxy_v2_srv_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_proxy_v2_srv_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    ngx_queue_init(&conf->idle);
    conf->max_conns = NGX_CONF_UNSET_UINT;

    return conf;
}


static ngx_int_t
ngx_http_proxy_v2_init_process(ngx_cycle_t *cycle)
{
    /* Preserve registrations across single-process configuration reloads. */

    ngx_rbtree_init(&ngx_http_proxy_v2_sessions,
                    &ngx_http_proxy_v2_sessions_sentinel,
                    ngx_rbtree_insert_value);

    ngx_queue_init(&ngx_http_proxy_v2_sessions_queue);
    ngx_queue_init(&ngx_http_proxy_v2_connecting);
    ngx_queue_init(&ngx_http_proxy_v2_closing);

    return NGX_OK;
}


static void
ngx_http_proxy_v2_exit_process(ngx_cycle_t *cycle)
{
    ngx_queue_t                  *q;
    ngx_connection_t             *c;
    ngx_rbtree_node_t            *node;
    ngx_http_upstream_t          *u;
    ngx_http_proxy_v2_peer_t     *peer;
    ngx_http_proxy_v2_stream_t   *stream;
    ngx_http_proxy_v2_session_t  *session;

    while (!ngx_queue_empty(&ngx_http_proxy_v2_connecting)) {
        q = ngx_queue_head(&ngx_http_proxy_v2_connecting);
        peer = ngx_queue_data(q, ngx_http_proxy_v2_peer_t, queue);
        u = peer->request->upstream;

        if (u->state && u->state->response_time == (ngx_msec_t) -1) {
            u->state->response_time = ngx_current_msec - u->start_time;
        }

        ngx_http_proxy_v2_free_peer(&u->peer, peer, 0);
        u->peer.sockaddr = NULL;
    }

    while (!ngx_queue_empty(&ngx_http_proxy_v2_sessions_queue)) {
        q = ngx_queue_head(&ngx_http_proxy_v2_sessions_queue);
        session = ngx_queue_data(q, ngx_http_proxy_v2_session_t, sessions_queue);
        session->ref_count++;

        ngx_http_proxy_v2_remove_idle(session);

        /* Stop asynchronous work before detaching the remaining borrowers. */

        session->closing = 1;

        while (session->nstreams) {
            node = ngx_rbtree_min(session->streams.root,
                                 session->streams.sentinel);
            stream = ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);
            u = stream->request->upstream;
            u->keepalive = 0;

            if (u->state && u->state->response_time == (ngx_msec_t) -1) {
                u->state->response_time = ngx_current_msec - u->start_time;
            }

            ngx_http_proxy_v2_free_peer(&u->peer, u->peer.data, 0);
            u->peer.sockaddr = NULL;
            u->writer.connection = NULL;

            if (u->pipe) {
                u->pipe->upstream = NULL;
            }
        }

        c = session->connection;

        if (c) {
#if (NGX_HTTP_SSL)
            if (c->ssl) {
                c->ssl->save_session = NULL;
                ngx_ssl_ocsp_cleanup(c);
                SSL_free(c->ssl->connection);
                c->ssl = NULL;
            }
#endif

            ngx_http_proxy_v2_close_connection(c);
        }

        ngx_http_proxy_v2_release_session(session);
    }

    while (!ngx_queue_empty(&ngx_http_proxy_v2_closing)) {
        q = ngx_queue_head(&ngx_http_proxy_v2_closing);
        c = ngx_queue_data(q, ngx_connection_t, queue);

#if (NGX_HTTP_SSL)
        if (c->ssl) {
            c->ssl->save_session = NULL;
            ngx_ssl_ocsp_cleanup(c);
            SSL_free(c->ssl->connection);
            c->ssl = NULL;
        }
#endif

        ngx_http_proxy_v2_close_peer_connection(c);
    }
}
