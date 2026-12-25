/*
 * Copyright (C) Maxim Dounin
 * Copyright (C) Nginx, Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_http_proxy_module.h>


#define NGX_HTTP_PROXY_V2_READ_BUFFER_SIZE      65536
#define NGX_HTTP_PROXY_V2_READ_FRAMES           256
#define NGX_HTTP_PROXY_V2_WRITE_TURNS           8
#define NGX_HTTP_PROXY_V2_CONTROL_PAYLOAD_SIZE  8  /* PING */


typedef enum {
    ngx_http_proxy_v2_st_start = 0,  /* waiting for a frame header */
    ngx_http_proxy_v2_st_header,     /* frame header decoded */
    ngx_http_proxy_v2_st_payload,    /* processing the payload */
    ngx_http_proxy_v2_st_fragment    /* processing a header block fragment */
} ngx_http_proxy_v2_state_e;


typedef struct {
    ngx_uint_t                     stream_id;
    size_t                         rest;        /* includes padding */

    ngx_http_proxy_v2_state_e      state;
    u_char                         type;
    u_char                         flags;
    u_char                         padding;
    unsigned                       continuation:1;
    unsigned                       end_stream:1;
} ngx_http_proxy_v2_parser_t;


typedef struct ngx_http_proxy_v2_stream_s  ngx_http_proxy_v2_stream_t;


typedef struct {
    ngx_connection_t              *connection;
    ngx_log_t                      log;

    ngx_queue_t                   *active;
    ngx_queue_t                    queue;
    ngx_http_upstream_conf_t      *conf;
    socklen_t                      socklen;
    ngx_sockaddr_t                 sockaddr;

    ngx_rbtree_t                   streams;
    ngx_rbtree_node_t              sentinel;
    ngx_uint_t                     processing;
    ngx_uint_t                     max_streams;

    ngx_chain_t                   *control;
    ngx_chain_t                  **last_control;
    ngx_chain_t                   *free;
    ngx_chain_t                   *busy;        /* unsent part of the batch */
    ngx_http_proxy_v2_stream_t    *writing;     /* current request batch */
    ngx_queue_t                    waiting;
    ngx_buf_t                     *pending;     /* detached writer output */

    size_t                         init_send_window;
    size_t                         init_recv_window;
    size_t                         send_window;
    size_t                         recv_window;
    ngx_uint_t                     next_stream_id;
    ngx_uint_t                     last_stream_id;

    ngx_uint_t                     pings;
    ngx_uint_t                     settings;

    ngx_buf_t                      buffer;
    ngx_http_proxy_v2_parser_t     parser;

    unsigned                       ssl:1;
    unsigned                       goaway:1;
    unsigned                       failed:1;
} ngx_http_proxy_v2_conn_t;


typedef struct {
    ngx_http_proxy_ctx_t           ctx;
    ngx_queue_t                   *active;
    ngx_http_proxy_v2_parser_t     parser;

    ngx_uint_t                     fragment_state;
    ngx_uint_t                     index;
    ngx_str_t                      name;
    ngx_str_t                      value;

    u_char                        *field_end;
    size_t                         header_limit;
    size_t                         field_length;
    size_t                         field_rest;
    u_char                         field_state;

    unsigned                       literal:1;
    unsigned                       field_name:1;
    unsigned                       field_huffman:1;
    unsigned                       status:1;
} ngx_http_proxy_v2_ctx_t;


/* Cache replay can reinitialize the request before this stream is closed. */

struct ngx_http_proxy_v2_stream_s {
    ngx_connection_t               connection;
    ngx_event_t                    read;
    ngx_event_t                    write;

    ngx_rbtree_node_t              node;  /* key is the stream id */
    ngx_queue_t                    queue;
    ngx_http_proxy_v2_conn_t      *h2c;
    ngx_event_free_peer_pt         original_free_peer;

    ssize_t                        send_window;
    size_t                         recv_window;
    size_t                         recv_threshold;

    ngx_chain_t                   *in;
    ngx_chain_t                   *body;
    ngx_chain_t                  **last_body;
    size_t                         header_avail;
    off_t                          body_bytes;
    off_t                          length;

    unsigned                       header_received:1;
    unsigned                       header_done:1;
    unsigned                       body_received:1;
    unsigned                       headers_queued:1;
    unsigned                       output_closed:1;
    unsigned                       rst_received:1;
};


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


static void *ngx_http_proxy_v2_create_srv_conf(ngx_conf_t *cf);
static ngx_int_t ngx_http_proxy_v2_create_request(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_reinit_request(ngx_http_request_t *r);
static ngx_uint_t ngx_http_proxy_v2_fixed_identity(
    ngx_http_proxy_loc_conf_t *plcf, ngx_uint_t ssl);
static ngx_int_t ngx_http_proxy_v2_get_active(ngx_http_request_t *r,
    ngx_http_upstream_valid_pt valid, void *data);
static ngx_inline ngx_uint_t ngx_http_proxy_v2_can_open_stream(
    ngx_http_proxy_v2_conn_t *h2c);
static void ngx_http_proxy_v2_update_active(ngx_http_proxy_v2_conn_t *h2c);
static ngx_http_proxy_v2_conn_t *ngx_http_proxy_v2_init_connection(
    ngx_http_request_t *r);
static void ngx_http_proxy_v2_set_connection_log(ngx_connection_t *c,
    ngx_log_t *log);
static u_char *ngx_http_proxy_v2_log_error(ngx_log_t *log, u_char *buf,
    size_t len);
static ngx_connection_t *ngx_http_proxy_v2_open_stream(ngx_http_request_t *r,
    ngx_http_proxy_v2_conn_t *h2c);
static void ngx_http_proxy_v2_free_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t state);
static void ngx_http_proxy_v2_close_stream(ngx_connection_t *c);
static void ngx_http_proxy_v2_release_connection(ngx_http_proxy_v2_stream_t *s);
static void ngx_http_proxy_v2_detach_writer(ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_save_output(ngx_http_proxy_v2_conn_t *h2c);
static ngx_int_t ngx_http_proxy_v2_cancel(ngx_http_proxy_v2_conn_t *h2c,
    ngx_uint_t sid);
#if (NGX_HTTP_SSL)
static void ngx_http_proxy_v2_ssl_save_session(ngx_connection_t *c);
#endif
static void ngx_http_proxy_v2_fail_stream(ngx_http_proxy_v2_stream_t *stream,
    ngx_int_t rc);
static void ngx_http_proxy_v2_fail_connection(ngx_http_proxy_v2_conn_t *h2c,
    ngx_int_t rc);
static ssize_t ngx_http_proxy_v2_recv(ngx_connection_t *c, u_char *buf,
    size_t size);
static void ngx_http_proxy_v2_set_stream_log(ngx_http_proxy_v2_stream_t *s);
static void ngx_http_proxy_v2_read_handler(ngx_event_t *rev);
static void ngx_http_proxy_v2_write_handler(ngx_event_t *wev);
static ngx_int_t ngx_http_proxy_v2_write(ngx_http_proxy_v2_conn_t *h2c);
static ngx_inline ngx_uint_t ngx_http_proxy_v2_write_pending(
    ngx_http_proxy_v2_conn_t *h2c);
static ngx_http_proxy_v2_stream_t *ngx_http_proxy_v2_next_writer(
    ngx_http_proxy_v2_conn_t *h2c);
static ngx_int_t ngx_http_proxy_v2_send_settings(ngx_http_proxy_v2_conn_t *h2c,
    size_t window);
static ngx_int_t ngx_http_proxy_v2_body_output_filter(void *data,
    ngx_chain_t *in);
static ngx_chain_t **ngx_http_proxy_v2_queue_headers(
    ngx_http_proxy_v2_stream_t *s, ngx_chain_t **ll);
static ngx_int_t ngx_http_proxy_v2_queue_data(ngx_http_proxy_v2_stream_t *s,
    ngx_chain_t **ll);
static ngx_chain_t *ngx_http_proxy_v2_create_data_frame(
    ngx_http_proxy_v2_stream_t *s, ngx_chain_t *in, size_t len);
static ngx_int_t ngx_http_proxy_v2_send_output_queue(
    ngx_http_proxy_v2_conn_t *h2c, off_t limit);
static void ngx_http_proxy_v2_recycle_output(ngx_http_proxy_v2_conn_t *h2c,
    ngx_chain_t *rest);
static ngx_http_proxy_v2_stream_t *ngx_http_proxy_v2_lookup_stream(
    ngx_http_proxy_v2_conn_t *h2c, ngx_uint_t sid);
static ngx_int_t ngx_http_proxy_v2_dispatch(ngx_http_proxy_v2_conn_t *h2c);
static ssize_t ngx_http_proxy_v2_recv_connection(ngx_http_proxy_v2_conn_t *h2c);
static ngx_int_t ngx_http_proxy_v2_start_frame(ngx_http_proxy_v2_conn_t *h2c);
static ngx_int_t ngx_http_proxy_v2_charge_connection(
    ngx_http_proxy_v2_conn_t *h2c, size_t size);
static ngx_int_t ngx_http_proxy_v2_process_frame(ngx_http_proxy_v2_conn_t *h2c);
static ngx_int_t ngx_http_proxy_v2_process_stream_frame(
    ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_read_headers(ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_init_header_buffer(ngx_http_request_t *r,
    ngx_http_upstream_t *u);
static ngx_int_t ngx_http_proxy_v2_process_header(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_read_body(ngx_http_proxy_v2_stream_t *s,
    ngx_uint_t *notify);
static ngx_int_t ngx_http_proxy_v2_read_data(ngx_http_proxy_v2_stream_t *s,
    ngx_event_pipe_t *p);
static ngx_int_t ngx_http_proxy_v2_read_payload(ngx_http_proxy_v2_stream_t *s,
    ngx_event_pipe_t *p);
static ngx_chain_t *ngx_http_proxy_v2_get_body_buf(ngx_event_pipe_t *p);
static ngx_int_t ngx_http_proxy_v2_read_input(ngx_event_pipe_t *p);
static ngx_int_t ngx_http_proxy_v2_update_window(ngx_event_pipe_t *p);
static size_t ngx_http_proxy_v2_window_capacity(ngx_event_pipe_t *p,
    size_t max);
static ngx_int_t ngx_http_proxy_v2_process_header_block(ngx_http_request_t *r,
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_process_trailers(ngx_http_request_t *r,
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_process_control_frame(
    ngx_http_proxy_v2_conn_t *h2c, ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_skip_frame(
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b);

static ngx_int_t ngx_http_proxy_v2_parse_frame(
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b, ngx_log_t *log);
static ngx_int_t ngx_http_proxy_v2_parse_header(ngx_http_request_t *r,
    ngx_http_proxy_v2_ctx_t *ctx, ngx_http_proxy_v2_parser_t *parser,
    ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_parse_fragment(ngx_http_request_t *r,
    ngx_http_proxy_v2_ctx_t *ctx, ngx_http_proxy_v2_parser_t *parser,
    ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_validate_header_name(ngx_http_request_t *r,
    ngx_str_t *s);
static ngx_int_t ngx_http_proxy_v2_validate_header_value(ngx_http_request_t *r,
    ngx_str_t *s);
static ngx_int_t ngx_http_proxy_v2_parse_rst_stream(
    ngx_http_proxy_v2_conn_t *h2c, ngx_http_proxy_v2_stream_t *s,
    u_char *p);
static ngx_int_t ngx_http_proxy_v2_parse_goaway(ngx_http_proxy_v2_conn_t *h2c,
    u_char *p);
static ngx_int_t ngx_http_proxy_v2_parse_window_update(
    ngx_http_proxy_v2_conn_t *h2c, ngx_http_proxy_v2_stream_t *s,
    u_char *p);
static ngx_int_t ngx_http_proxy_v2_parse_settings(ngx_http_proxy_v2_conn_t *h2c,
    u_char *p);
static ngx_int_t ngx_http_proxy_v2_adjust_windows(
    ngx_http_proxy_v2_conn_t *h2c, ngx_uint_t window);
static ngx_int_t ngx_http_proxy_v2_parse_ping(ngx_http_proxy_v2_conn_t *h2c,
    u_char *p);

static ngx_int_t ngx_http_proxy_v2_send_settings_ack(
    ngx_http_proxy_v2_conn_t *h2c);
static ngx_int_t ngx_http_proxy_v2_send_ping_ack(ngx_http_proxy_v2_conn_t *h2c,
    u_char *data);
static ngx_int_t ngx_http_proxy_v2_send_window_update(
    ngx_http_proxy_v2_conn_t *h2c, ngx_uint_t sid, size_t window);

static u_char *ngx_http_proxy_v2_queue_control_frame(
    ngx_http_proxy_v2_conn_t *h2c, ngx_uint_t type, u_char flags,
    ngx_uint_t sid, size_t len);
static ngx_chain_t *ngx_http_proxy_v2_get_buf(ngx_http_proxy_v2_conn_t *h2c);
static ngx_http_proxy_v2_conn_t *
    ngx_http_proxy_v2_get_connection(ngx_peer_connection_t *pc);
static void ngx_http_proxy_v2_cleanup(void *data);

static void ngx_http_proxy_v2_abort_request(ngx_http_request_t *r);
static void ngx_http_proxy_v2_finalize_request(ngx_http_request_t *r,
    ngx_int_t rc);


static ngx_http_module_t  ngx_http_proxy_v2_module_ctx = {
    NULL,                                  /* preconfiguration */
    NULL,                                  /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    ngx_http_proxy_v2_create_srv_conf,      /* create server configuration */
    NULL,                                  /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


ngx_module_t  ngx_http_proxy_v2_module = {
    NGX_MODULE_V1,
    &ngx_http_proxy_v2_module_ctx,         /* module context */
    NULL,                                  /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static void *
ngx_http_proxy_v2_create_srv_conf(ngx_conf_t *cf)
{
    ngx_queue_t  *active;

    active = ngx_palloc(cf->pool, sizeof(ngx_queue_t));
    if (active == NULL) {
        return NULL;
    }

    ngx_queue_init(active);

    return active;
}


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
    u->process_header = ngx_http_proxy_v2_process_header;
    u->abort_request = ngx_http_proxy_v2_abort_request;
    u->finalize_request = ngx_http_proxy_v2_finalize_request;

    if (ngx_http_proxy_v2_fixed_identity(plcf, u->ssl)) {
        u->get_active = ngx_http_proxy_v2_get_active;
    }

    if (plcf->redirects) {
        u->rewrite_redirect = ngx_http_proxy_rewrite_redirect;
    }

    if (plcf->cookie_domains || plcf->cookie_paths || plcf->cookie_flags) {
        u->rewrite_cookie = ngx_http_proxy_rewrite_cookie;
    }

    u->buffering = 1;

    u->pipe = ngx_pcalloc(r->pool, sizeof(ngx_event_pipe_t));
    if (u->pipe == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* DATA may arrive before the request processes the response headers. */

    u->pipe->pool = r->pool;
    u->pipe->bufs = u->conf->bufs;
    u->pipe->read_input = ngx_http_proxy_v2_read_input;
    u->pipe->update_window = ngx_http_proxy_v2_update_window;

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
    u_char                       *p, *tmp, *key_tmp, *val_tmp, *headers_end;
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

    len = sizeof(ngx_http_proxy_v2_frame_t);  /* headers frame */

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
    f->stream_id_3 = 0;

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

    len = b->last - b->start - sizeof(ngx_http_proxy_v2_frame_t);

    if (len > NGX_HTTP_V2_DEFAULT_FRAME_SIZE) {
        len = NGX_HTTP_V2_DEFAULT_FRAME_SIZE;
        next = 1;

    } else {
        next = 0;
    }

    f->length_0 = (u_char) ((len >> 16) & 0xff);
    f->length_1 = (u_char) ((len >> 8) & 0xff);
    f->length_2 = (u_char) (len & 0xff);

    /* create additional continuation frames */

    p = b->start;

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
        f->stream_id_3 = 0;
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
            f = (ngx_http_proxy_v2_frame_t *) b->start;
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

        f = (ngx_http_proxy_v2_frame_t *) b->start;
        f->flags |= NGX_HTTP_V2_END_STREAM_FLAG;

        b->last_buf = 1;
    }

    u->output.output_filter = ngx_http_proxy_v2_body_output_filter;
    u->output.filter_ctx = r;

    b->flush = 1;
    cl->next = NULL;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_reinit_request(ngx_http_request_t *r)
{
    ngx_http_proxy_v2_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    if (ctx) {
        ngx_memzero(&ctx->parser, sizeof(ngx_http_proxy_v2_parser_t));
        ctx->status = 0;
    }

    return NGX_OK;
}


/* Sharing a configuration must imply the same bind address and TLS identity. */

static ngx_uint_t
ngx_http_proxy_v2_fixed_identity(ngx_http_proxy_loc_conf_t *plcf,
    ngx_uint_t ssl)
{
    ngx_http_upstream_conf_t  *conf;

    conf = &plcf->upstream;

    if (conf->local && conf->local->value) {
        return 0;
    }

#if (NGX_HTTP_SSL)
    if (ssl && (plcf->proxy_lengths
                || (conf->ssl_name && conf->ssl_name->lengths)
                || (conf->ssl_certificate && conf->ssl_certificate->lengths)
                || (conf->ssl_certificate_key
                    && conf->ssl_certificate_key->lengths)))
    {
        return 0;
    }
#endif

    return 1;
}


static ngx_int_t
ngx_http_proxy_v2_get_active(ngx_http_request_t *r,
    ngx_http_upstream_valid_pt valid, void *data)
{
    ngx_queue_t               *q, *active;
    ngx_connection_t          *c;
    ngx_http_upstream_t       *u;
    ngx_peer_connection_t     *pc;
    ngx_http_proxy_v2_ctx_t   *ctx;
    ngx_http_proxy_v2_conn_t  *h2c;

    u = r->upstream;
    pc = &u->peer;
    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    /* Remember the queue for a new or idle socket on a miss. */

    active = ngx_http_conf_upstream_srv_conf(u->upstream,
                                             ngx_http_proxy_v2_module);
    ctx->active = active;

    for (q = ngx_queue_head(active); q != ngx_queue_sentinel(active);
         q = ngx_queue_next(q))
    {
        h2c = ngx_queue_data(q, ngx_http_proxy_v2_conn_t, queue);
        c = h2c->connection;

        if (h2c->conf != u->conf || h2c->ssl != u->ssl
            || h2c->writing || c->error || !valid(c, data))
        {
            continue;
        }

        if (ngx_memn2cmp((u_char *) &h2c->sockaddr, (u_char *) pc->sockaddr,
                         h2c->socklen, pc->socklen) != 0)
        {
            continue;
        }

        if (ngx_http_proxy_v2_open_stream(r, h2c) == NULL) {
            return NGX_ERROR;
        }

        c->requests++;

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                       "http proxy sharing http2 connection %p", c);

        return NGX_DONE;
    }

    return NGX_DECLINED;
}


static ngx_inline ngx_uint_t
ngx_http_proxy_v2_can_open_stream(ngx_http_proxy_v2_conn_t *h2c)
{
    return !h2c->failed && !h2c->goaway
           && h2c->processing < h2c->max_streams
           && h2c->next_stream_id <= h2c->last_stream_id;
}


/* A stream closing or a SETTINGS change can make room on a full socket. */

static void
ngx_http_proxy_v2_update_active(ngx_http_proxy_v2_conn_t *h2c)
{
    if (h2c->active && ngx_http_proxy_v2_can_open_stream(h2c)) {
        if (h2c->queue.prev == NULL) {
            ngx_queue_insert_head(h2c->active, &h2c->queue);
        }

    } else if (h2c->queue.prev) {
        ngx_queue_remove(&h2c->queue);
        h2c->queue.prev = NULL;
    }
}


static ngx_http_proxy_v2_conn_t *
ngx_http_proxy_v2_init_connection(ngx_http_request_t *r)
{
    size_t                     window;
    ngx_buf_t                 *b;
    ngx_connection_t          *pc;
    ngx_http_upstream_t       *u;
    ngx_http_core_loc_conf_t  *clcf;
    ngx_http_proxy_v2_conn_t  *h2c;

    u = r->upstream;
    pc = u->peer.connection;

    /* A delayed WINDOW_UPDATE can stall every stream on the connection. */

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    if (clcf->tcp_nodelay && ngx_tcp_nodelay(pc) != NGX_OK) {
        return NULL;
    }

    h2c = ngx_http_proxy_v2_get_connection(&u->peer);
    if (h2c == NULL) {
        return NULL;
    }

    /* Leave room to pass on a short read even before any buffers return. */

    window = u->pipe->bufs.num - 1;

    if (u->pipe->bufs.size > NGX_HTTP_V2_MAX_WINDOW / window) {
        window = NGX_HTTP_V2_MAX_WINDOW;
    } else {
        window *= u->pipe->bufs.size;
    }

    /* An idle connection can be reused with a different buffer budget. */

    if (window != h2c->init_recv_window
        && ngx_http_proxy_v2_send_settings(h2c, window) != NGX_OK)
    {
        return NULL;
    }

    /* Read ahead across streams independently of the header buffer size. */

    b = &h2c->buffer;

    if (b->start == NULL) {
        b->start = ngx_palloc(pc->pool, NGX_HTTP_PROXY_V2_READ_BUFFER_SIZE);
        if (b->start == NULL) {
            return NULL;
        }

        b->pos = b->start;
        b->last = b->start;
        b->end = b->start + NGX_HTTP_PROXY_V2_READ_BUFFER_SIZE;
        b->temporary = 1;
    }

    /* The socket may outlive the request that opened it. */

    h2c->log = *pc->log;
    h2c->log.connection = pc->number;
    h2c->log.handler = ngx_http_proxy_v2_log_error;
    h2c->log.data = &pc->addr_text;
    h2c->log.action = NULL;

    ngx_http_proxy_v2_set_connection_log(pc, &h2c->log);

    if (pc->read->timer_set) {
        ngx_del_timer(pc->read);
    }

    if (pc->write->timer_set) {
        ngx_del_timer(pc->write);
    }

    pc->data = h2c;
    pc->read->handler = ngx_http_proxy_v2_read_handler;
    pc->write->handler = ngx_http_proxy_v2_write_handler;

#if (NGX_HTTP_SSL)
    if (pc->ssl && u->conf->ssl_session_reuse) {
        pc->ssl->save_session = ngx_http_proxy_v2_ssl_save_session;
    }
#endif

    if (pc->read->ready) {
        ngx_post_event(pc->read, &ngx_posted_events);
    }

    return h2c;
}


static void
ngx_http_proxy_v2_set_connection_log(ngx_connection_t *c, ngx_log_t *log)
{
    c->log = log;
    c->pool->log = log;
    c->read->log = log;
    c->write->log = log;
}


static u_char *
ngx_http_proxy_v2_log_error(ngx_log_t *log, u_char *buf, size_t len)
{
    return ngx_snprintf(buf, len, ", upstream: \"%V\"", log->data);
}


static ngx_connection_t *
ngx_http_proxy_v2_open_stream(ngx_http_request_t *r,
    ngx_http_proxy_v2_conn_t *h2c)
{
    ngx_connection_t            *c, *pc;
    ngx_event_handler_pt         read_handler, write_handler;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_ctx_t     *ctx;
    ngx_http_proxy_v2_stream_t  *stream;

    stream = ngx_pcalloc(r->pool, sizeof(ngx_http_proxy_v2_stream_t));
    if (stream == NULL) {
        return NULL;
    }

    u = r->upstream;
    read_handler = NULL;
    write_handler = NULL;

    if (h2c == NULL) {
        pc = u->peer.connection;
        read_handler = pc->read->handler;
        write_handler = pc->write->handler;

        h2c = ngx_http_proxy_v2_init_connection(r);
        if (h2c == NULL) {
            return NULL;
        }
    }

    stream->h2c = h2c;
    stream->send_window = h2c->init_send_window;
    stream->recv_window = h2c->init_recv_window;
    stream->recv_threshold = h2c->init_recv_window / 2;
    stream->last_body = &stream->body;
    u->pipe->input_ctx = stream;

    stream->node.key = h2c->next_stream_id;
    h2c->next_stream_id += 2;

    ngx_rbtree_insert(&h2c->streams, &stream->node);
    h2c->processing++;

    pc = h2c->connection;
    c = &stream->connection;
    c->data = r;
    c->fd = pc->fd;
    c->shared = 1;
    c->type = SOCK_STREAM;
    c->recv = ngx_http_proxy_v2_recv;
    c->sendfile = pc->sendfile;
    c->tcp_nodelay = NGX_TCP_NODELAY_DISABLED;
    c->tcp_nopush = NGX_TCP_NOPUSH_DISABLED;
    c->pool = r->pool;
    c->log = r->connection->log;
    c->log_error = pc->log_error;

#if (NGX_HTTP_SSL)
    c->ssl = pc->ssl;
#endif

    c->read = &stream->read;
    c->read->data = c;
    c->read->log = c->log;
    c->read->active = 1;
    c->read->handler = read_handler;

    c->write = &stream->write;
    *c->write = *c->read;
    c->write->ready = pc->write->ready;
    c->write->write = 1;
    c->write->handler = write_handler;

    stream->original_free_peer = u->peer.free;
    u->peer.free = ngx_http_proxy_v2_free_peer;
    u->peer.connection = c;
    u->writer.connection = c;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    if (h2c->processing == 1 && ctx->active) {
        h2c->active = ctx->active;
        h2c->conf = u->conf;
        h2c->ssl = u->ssl;
        h2c->socklen = u->peer.socklen;
        ngx_memcpy(&h2c->sockaddr, u->peer.sockaddr, u->peer.socklen);
    }

    ngx_http_proxy_v2_update_active(h2c);

    return c;
}


static void
ngx_http_proxy_v2_free_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t state)
{
    ngx_event_free_peer_pt       original_free_peer;
    ngx_http_proxy_v2_stream_t  *s;

    s = (ngx_http_proxy_v2_stream_t *) pc->connection;
    original_free_peer = s->original_free_peer;
    pc->free = original_free_peer;

    ngx_http_proxy_v2_close_stream(pc->connection);

    if (original_free_peer) {
        original_free_peer(pc, data, state);
    }
}


static void
ngx_http_proxy_v2_close_stream(ngx_connection_t *c)
{
    ngx_uint_t                   sid;
    ngx_chain_t                 *cl;
    ngx_event_pipe_t            *p;
    ngx_http_request_t          *r;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_upstream_state_t   *state;
    ngx_http_proxy_v2_stream_t  *s;

    s = (ngx_http_proxy_v2_stream_t *) c;
    h2c = s->h2c;
    sid = s->node.key;
    r = c->data;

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

    /* DATA may already be queued when upstream decides to retry. */

    p = r->upstream->pipe;
    p->input_ctx = NULL;

    if (!r->upstream->header_sent && p->read_length) {
        /* Upstream counts pipe input only when finalizing the request. */

        state = r->upstream->state;

        if (state->response_length == 0) {
            state->bytes_received += p->read_length;
            state->response_length = p->read_length;
        }

        *s->last_body = p->free_raw_bufs;
        p->free_raw_bufs = s->body;
        p->read_length = 0;

        for (cl = p->free_raw_bufs; cl; cl = cl->next) {
            cl->buf->last = cl->buf->pos;
        }
    }

    ngx_rbtree_delete(&h2c->streams, &s->node);
    h2c->processing--;

    ngx_http_proxy_v2_detach_writer(s);

    if (h2c->processing == 0) {
        ngx_http_proxy_v2_release_connection(s);
        return;
    }

    /* Release the balancer's peer without releasing the shared socket. */
    r->upstream->peer.connection = NULL;
    ngx_http_proxy_v2_update_active(h2c);

    if (!h2c->failed && s->headers_queued && !s->rst_received
        && (!s->read.eof || !s->output_closed)
        && sid <= h2c->last_stream_id)
    {
        if (ngx_http_proxy_v2_cancel(h2c, sid) != NGX_OK) {
            ngx_http_proxy_v2_fail_connection(h2c, NGX_ERROR);
        }
    }
}


/* Only the last stream hands the socket back to upstream. */

static void
ngx_http_proxy_v2_release_connection(ngx_http_proxy_v2_stream_t *s)
{
    ngx_connection_t          *pc;
    ngx_http_request_t        *r;
    ngx_http_proxy_v2_conn_t  *h2c;

    h2c = s->h2c;
    pc = h2c->connection;
    r = s->connection.data;

    h2c->active = NULL;
    ngx_http_proxy_v2_update_active(h2c);

    r->upstream->peer.connection = pc;

    /* Upstream destroys the connection pool before closing the socket. */

    ngx_http_proxy_v2_set_connection_log(pc, s->connection.log);

#if (NGX_HTTP_SSL)
    if (pc->ssl) {
        pc->ssl->save_session = NULL;
    }
#endif

    if (!s->read.eof || !s->output_closed || s->connection.error
        || !ngx_http_proxy_v2_can_open_stream(h2c))
    {
        return;
    }

    /* Cache only at a frame boundary with both directions idle. */

    if (h2c->parser.state != ngx_http_proxy_v2_st_start
        || h2c->parser.continuation || h2c->buffer.pos != h2c->buffer.last
        || h2c->control || ngx_http_proxy_v2_write_pending(h2c))
    {
        return;
    }

    if (ngx_pfree(pc->pool, h2c->buffer.start) == NGX_OK) {
        ngx_memzero(&h2c->buffer, sizeof(ngx_buf_t));
    }

    r->upstream->keepalive = 1;
}


static void
ngx_http_proxy_v2_detach_writer(ngx_http_proxy_v2_stream_t *s)
{
    ngx_chain_t               *cl;
    ngx_http_proxy_v2_conn_t  *h2c;

    h2c = s->h2c;

    if (s->queue.prev) {
        ngx_queue_remove(&s->queue);
    }

    while (s->in) {
        cl = s->in;
        s->in = cl->next;
        ngx_free_chain(h2c->connection->pool, cl);
    }

    if (h2c->writing != s) {
        return;
    }

    h2c->writing = NULL;

    if (h2c->processing == 0 || h2c->failed) {
        return;
    }

    if (ngx_http_proxy_v2_save_output(h2c) != NGX_OK) {
        ngx_http_proxy_v2_fail_connection(h2c, NGX_ERROR);
        return;
    }

    ngx_post_event(h2c->connection->write, &ngx_posted_events);
}


static ngx_int_t
ngx_http_proxy_v2_save_output(ngx_http_proxy_v2_conn_t *h2c)
{
    size_t        size, n;
    ngx_buf_t    *b, *buf;
    ngx_pool_t   *pool;
    ngx_chain_t  *cl;

    /*
     * Finish the current batch before sending any other frames.  Its
     * buffers may refer to the closing request's pool or body file.
     */

    if (h2c->busy == NULL) {
        /* Only the SSL buffer remains. */
        return NGX_OK;
    }

    pool = h2c->connection->pool;
    size = 0;

    for (cl = h2c->busy; cl; cl = cl->next) {
        size += ngx_buf_size(cl->buf);
    }

    buf = h2c->pending;

    if (buf == NULL) {
        buf = ngx_create_temp_buf(pool, size);
        if (buf == NULL) {
            return NGX_ERROR;
        }

        h2c->pending = buf;

    } else if (size > (size_t) (buf->end - buf->start)) {
        ngx_pfree(pool, buf->start);

        buf->start = ngx_palloc(pool, size);
        if (buf->start == NULL) {
            return NGX_ERROR;
        }

        buf->end = buf->start + size;
    }

    buf->pos = buf->start;
    buf->last = buf->start;
    buf->flush = 1;

    for (cl = h2c->busy; cl; cl = cl->next) {
        b = cl->buf;
        n = ngx_buf_size(b);

        if (ngx_buf_in_memory(b)) {
            buf->last = ngx_cpymem(buf->last, b->pos, n);

        } else {
            if (ngx_read_file(b->file, buf->last, n, b->file_pos)
                != (ssize_t) n)
            {
                return NGX_ERROR;
            }

            buf->last += n;
        }
    }

    ngx_http_proxy_v2_recycle_output(h2c, NULL);

    cl = ngx_alloc_chain_link(pool);
    if (cl == NULL) {
        return NGX_ERROR;
    }

    cl->buf = buf;
    cl->next = NULL;
    h2c->busy = cl;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_cancel(ngx_http_proxy_v2_conn_t *h2c, ngx_uint_t sid)
{
    u_char  *p;

    p = ngx_http_proxy_v2_queue_control_frame(h2c,
                                              NGX_HTTP_V2_RST_STREAM_FRAME,
                                              NGX_HTTP_V2_NO_FLAG, sid, 4);
    if (p == NULL) {
        return NGX_ERROR;
    }

    (void) ngx_http_v2_write_uint32(p, 8);  /* CANCEL */

    return NGX_OK;
}


#if (NGX_HTTP_SSL)

static void
ngx_http_proxy_v2_ssl_save_session(ngx_connection_t *c)
{
    ngx_http_request_t          *r;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_stream_t  *s;

    /* A post-handshake ticket can use any live stream's peer. */

    h2c = c->data;
    s = ngx_rbtree_data(h2c->streams.root, ngx_http_proxy_v2_stream_t, node);
    r = s->connection.data;
    u = r->upstream;

    ngx_http_set_log_request(r->connection->log, r);

    u->peer.save_session(&u->peer, u->peer.data);
}

#endif


static void
ngx_http_proxy_v2_fail_stream(ngx_http_proxy_v2_stream_t *stream, ngx_int_t rc)
{
    ngx_connection_t     *c;
    ngx_http_request_t   *r;
    ngx_http_upstream_t  *u;

    c = &stream->connection;
    r = c->data;
    u = r->upstream;

    if (!u->header_sent) {
        u->header_error = (rc == NGX_DECLINED)
                          ? NGX_HTTP_UPSTREAM_INVALID_HEADER : rc;
    }

    u->keepalive = 0;
    c->error = 1;
    c->read->error = 1;

    if (c->write->posted) {
        ngx_delete_posted_event(c->write);
    }

    ngx_post_event(c->read, &ngx_posted_events);
}


static void
ngx_http_proxy_v2_fail_connection(ngx_http_proxy_v2_conn_t *h2c, ngx_int_t rc)
{
    ngx_rbtree_node_t           *node;
    ngx_http_proxy_v2_stream_t  *s;

    h2c->failed = 1;
    h2c->connection->read->error = 1;
    ngx_http_proxy_v2_update_active(h2c);

    for (node = ngx_rbtree_min(h2c->streams.root, &h2c->sentinel);
         node;
         node = ngx_rbtree_next(&h2c->streams, node))
    {
        s = ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);

        /* A complete response may still be waiting for its read event. */

        if (s->read.eof || s->connection.error) {
            continue;
        }

        ngx_http_proxy_v2_set_stream_log(s);

        ngx_log_error(NGX_LOG_ERR, s->connection.log, 0,
                      h2c->connection->read->eof
                      ? "upstream prematurely closed connection"
                      : "upstream http2 connection failed");

        ngx_http_proxy_v2_fail_stream(s, rc);
    }
}


/* Response headers are copied directly into u->buffer by the reader. */

static ssize_t
ngx_http_proxy_v2_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    size_t                       n;
    ngx_http_proxy_v2_stream_t  *s;

    s = (ngx_http_proxy_v2_stream_t *) c;

    /* A complete 103 may precede a stream error in the same socket read. */

    if (s->header_avail) {
        n = ngx_min(s->header_avail, size);
        s->header_avail -= n;
        c->read->ready = (s->header_avail != 0);
        return n;
    }

    c->read->ready = 0;

    return c->error ? NGX_ERROR : NGX_AGAIN;
}


static void
ngx_http_proxy_v2_set_stream_log(ngx_http_proxy_v2_stream_t *s)
{
    ngx_log_t           *log;
    ngx_http_request_t  *r;

    r = s->connection.data;
    log = s->connection.log;

    ngx_http_set_log_request(log, r);

    log->action = r->upstream->header_sent
                  ? "reading upstream"
                  : "reading response header from upstream";
}


static void
ngx_http_proxy_v2_read_handler(ngx_event_t *rev)
{
    ngx_int_t                  rc;
    ngx_connection_t          *pc;
    ngx_http_proxy_v2_conn_t  *h2c;

    pc = rev->data;
    h2c = pc->data;

    if (h2c->failed) {
        return;
    }

    rc = ngx_http_proxy_v2_dispatch(h2c);

    if (rc == NGX_OK && h2c->control) {
        /* Give control replies a chance to drain before the last request. */
        rc = ngx_http_proxy_v2_write(h2c);
    }

    if (rc == NGX_OK) {
        rc = ngx_handle_read_event(rev, 0);
    }

    if (rc != NGX_OK) {
        ngx_http_proxy_v2_fail_connection(h2c, rc);
    }
}


static void
ngx_http_proxy_v2_write_handler(ngx_event_t *wev)
{
    ngx_int_t                  rc;
    ngx_connection_t          *pc;
    ngx_http_proxy_v2_conn_t  *h2c;

    pc = wev->data;
    h2c = pc->data;

    if (h2c->failed) {
        return;
    }

    rc = ngx_http_proxy_v2_write(h2c);
    if (rc != NGX_OK) {
        ngx_http_proxy_v2_fail_connection(h2c, rc);
    }
}


/*
 * Only the connection writer submits output.  Finish the current batch,
 * then send pending control frames or serve waiting streams in turn.
 * Only the current batch may borrow buffers from a request pool.
 */

static ngx_int_t
ngx_http_proxy_v2_write(ngx_http_proxy_v2_conn_t *h2c)
{
    off_t                        sent, limit;
    size_t                       lowat;
    ngx_int_t                    rc;
    ngx_uint_t                   pending, turns;
    ngx_chain_t                **ll;
#if (NGX_DEBUG)
    ngx_chain_t                 *cl;
#endif
    ngx_connection_t            *pc;
    ngx_http_request_t          *r;
    ngx_http_proxy_v2_stream_t  *s;

    pc = h2c->connection;
    lowat = 0;
    turns = 0;

    while (pc->write->ready) {
        s = h2c->writing;
        pending = ngx_http_proxy_v2_write_pending(h2c);

        if (!pending && h2c->control) {
            h2c->busy = h2c->control;
            h2c->control = NULL;
            h2c->last_control = &h2c->control;

        } else if (!pending) {
            s = ngx_http_proxy_v2_next_writer(h2c);
            if (s == NULL) {
                break;
            }

            if (turns == NGX_HTTP_PROXY_V2_WRITE_TURNS) {
                ngx_post_event(pc->write, &ngx_posted_next_events);
                break;
            }

            ngx_queue_remove(&s->queue);
            s->queue.prev = NULL;

            turns++;
            h2c->writing = s;

            ll = &h2c->busy;

            if (!s->headers_queued) {
                ll = ngx_http_proxy_v2_queue_headers(s, ll);
            }

            if (s->in && ngx_http_proxy_v2_queue_data(s, ll) != NGX_OK) {
                return NGX_ERROR;
            }
        }

        if (s) {
            r = s->connection.data;
            limit = r->upstream->writer.limit;
            lowat = r->upstream->conf->send_lowat;

        } else {
            limit = 0;
            lowat = 0;
        }

        sent = pc->sent;

        if (!pending) {
            if (h2c->busy == NULL) {
                rc = NGX_OK;
                goto done;
            }

#if (NGX_DEBUG)

            for (cl = h2c->busy; cl; cl = cl->next) {
                ngx_log_debug7(NGX_LOG_DEBUG_EVENT, pc->log, 0,
                               "http proxy output out l:%d f:%d %p, pos %p, "
                               "size: %z file: %O, size: %O",
                               cl->buf->last_buf, cl->buf->in_file,
                               cl->buf->start, cl->buf->pos,
                               cl->buf->last - cl->buf->pos,
                               cl->buf->file_pos,
                               cl->buf->file_last - cl->buf->file_pos);
            }

#endif
        }

        rc = ngx_http_proxy_v2_send_output_queue(h2c, limit);
        if (rc == NGX_ERROR) {
            return NGX_ABORT;
        }

    done:

        if (s && !s->connection.error) {
            s->connection.sent += pc->sent - sent;

            if (rc == NGX_OK && s->in) {
                ngx_queue_insert_tail(&h2c->waiting, &s->queue);
            }

            /* Let upstream recycle buffers and refresh the send timer. */

            if (rc == NGX_OK || pc->sent != sent) {
                s->write.ready = (rc == NGX_OK && s->in == NULL);
                ngx_post_event(s->connection.write, &ngx_posted_events);
            }
        }

        if (rc == NGX_AGAIN) {
            if (h2c->busy && pc->write->ready && pc->sent != sent) {
                ngx_post_event(pc->write, &ngx_posted_next_events);
            }

            break;
        }

        h2c->writing = NULL;
    }

    if (pc->write->ready && pc->tcp_nopush == NGX_TCP_NOPUSH_SET) {
        if (ngx_tcp_push(pc->fd) == -1) {
            ngx_log_error(NGX_LOG_CRIT, pc->log, ngx_socket_errno,
                          ngx_tcp_push_n " failed");
            return NGX_ABORT;
        }

        pc->tcp_nopush = NGX_TCP_NOPUSH_UNSET;
    }

    return ngx_handle_write_event(pc->write, lowat);
}


static ngx_inline ngx_uint_t
ngx_http_proxy_v2_write_pending(ngx_http_proxy_v2_conn_t *h2c)
{
    return h2c->busy || h2c->connection->buffered;
}


static ngx_http_proxy_v2_stream_t *
ngx_http_proxy_v2_next_writer(ngx_http_proxy_v2_conn_t *h2c)
{
    ngx_queue_t                 *q;
    ngx_http_proxy_v2_stream_t  *s;

    /* Only a nonempty DATA payload needs window credit. */

    for (q = ngx_queue_head(&h2c->waiting);
         q != ngx_queue_sentinel(&h2c->waiting);
         q = ngx_queue_next(q))
    {
        s = ngx_queue_data(q, ngx_http_proxy_v2_stream_t, queue);

        if (s->connection.error) {
            continue;
        }

        if (!s->headers_queued || ngx_buf_special(s->in->buf)
            || (s->send_window > 0 && h2c->send_window))
        {
            return s;
        }
    }

    return NULL;
}


static ngx_int_t
ngx_http_proxy_v2_send_settings(ngx_http_proxy_v2_conn_t *h2c, size_t window)
{
    u_char       *p;
    ngx_pool_t   *pool;
    ngx_uint_t    first;
    ngx_chain_t  *cl;

    static const u_char  preface[] =
        NGX_HTTP_V2_PREFACE
        "\x00\x00\x12\x04\x00\x00\x00\x00\x00"  /* SETTINGS */
        "\x00\x01\x00\x00\x00\x00"              /* header table size */
        "\x00\x02\x00\x00\x00\x00";             /* disable push */

    first = (h2c->next_stream_id == 1);

    if (first) {
        pool = h2c->connection->pool;

        cl = ngx_alloc_chain_link(pool);
        if (cl == NULL) {
            return NGX_ERROR;
        }

        cl->buf = ngx_create_temp_buf(pool, sizeof(preface) - 1 + 6);
        if (cl->buf == NULL) {
            return NGX_ERROR;
        }

        cl->next = NULL;
        p = ngx_cpymem(cl->buf->last, preface, sizeof(preface) - 1);
        cl->buf->last = cl->buf->end;

        *h2c->last_control = cl;
        h2c->last_control = &cl->next;

    } else {
        p = ngx_http_proxy_v2_queue_control_frame(h2c,
                                                  NGX_HTTP_V2_SETTINGS_FRAME,
                                                  NGX_HTTP_V2_NO_FLAG, 0, 6);
        if (p == NULL) {
            return NGX_ERROR;
        }
    }

    p = ngx_http_v2_write_uint16(p, 0x04);  /* SETTINGS_INITIAL_WINDOW_SIZE */
    (void) ngx_http_v2_write_uint32(p, window);

    h2c->init_recv_window = window;

    if (first) {
        /* SETTINGS only affects stream windows. */
        return ngx_http_proxy_v2_send_window_update(h2c, 0,
                          NGX_HTTP_V2_MAX_WINDOW - NGX_HTTP_V2_DEFAULT_WINDOW);
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_body_output_filter(void *data, ngx_chain_t *in)
{
    ngx_http_request_t  *r = data;

    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_stream_t  *s;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy output filter");

    u = r->upstream;

    if (!u->peer.connection->shared) {
        if (ngx_http_proxy_v2_open_stream(r, NULL) == NULL) {
            return NGX_ERROR;
        }
    }

    s = (ngx_http_proxy_v2_stream_t *) u->peer.connection;

    h2c = s->h2c;

    if (h2c->failed || s->connection.error) {
        /* Leave the stream result to the posted read event. */
        return NGX_AGAIN;
    }

    if (in && ngx_chain_add_copy(h2c->connection->pool, &s->in, in) != NGX_OK) {
        ngx_http_proxy_v2_fail_stream(s, NGX_ERROR);
        return NGX_AGAIN;
    }

    if (h2c->writing == s || s->queue.prev) {
        return NGX_AGAIN;
    }

    if (s->in == NULL) {
        return NGX_OK;
    }

    s->write.ready = 0;
    ngx_queue_insert_tail(&h2c->waiting, &s->queue);
    ngx_post_event(h2c->connection->write, &ngx_posted_events);

    return NGX_AGAIN;
}


static ngx_chain_t **
ngx_http_proxy_v2_queue_headers(ngx_http_proxy_v2_stream_t *s,
    ngx_chain_t **ll)
{
    u_char       *p;
    size_t        len;
    ngx_buf_t    *b;
    ngx_chain_t  *cl;

    cl = s->in;
    b = cl->buf;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, s->h2c->connection->log, 0,
                   "http proxy output header");

    /*
     * A retry can reuse the header buffer on a different stream.
     * Set the stream id in HEADERS and CONTINUATION on each attempt.
     */

    for (p = b->pos; p < b->last; /* void */) {
        len = ngx_http_v2_parse_length(ngx_http_v2_parse_uint32(p));
        p = ngx_http_v2_write_sid(p + 5, s->node.key);
        p += len;
    }

    s->in = cl->next;
    cl->next = NULL;

    *ll = cl;

    s->headers_queued = 1;
    s->output_closed = b->last_buf;

    return &cl->next;
}


static ngx_int_t
ngx_http_proxy_v2_queue_data(ngx_http_proxy_v2_stream_t *s, ngx_chain_t **ll)
{
    size_t                      limit, len;
    ngx_buf_t                  *b;
    ngx_chain_t                *in, *frame, *cl;
    ngx_http_proxy_v2_conn_t   *h2c;
    ngx_http_proxy_v2_frame_t  *f;

    h2c = s->h2c;

    /* Limit each turn to one frame's worth of DATA across all buffers. */

    limit = ngx_max(0, s->send_window);
    limit = ngx_min(limit, h2c->send_window);
    limit = ngx_min(limit, NGX_HTTP_V2_DEFAULT_FRAME_SIZE);

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, h2c->connection->log, 0,
                   "http proxy output limit: %uz w:%z:%uz",
                   limit, s->send_window, h2c->send_window);

    frame = NULL;

    /* An empty END_STREAM does not need flow control credit. */

    while (s->in && (limit || ngx_buf_special(s->in->buf))) {
        in = s->in;
        b = in->buf;

        ngx_log_debug7(NGX_LOG_DEBUG_EVENT, h2c->connection->log, 0,
                       "http proxy output in  l:%d f:%d %p, pos %p, size: %z "
                       "file: %O, size: %O",
                       b->last_buf, b->in_file, b->start, b->pos,
                       b->last - b->pos, b->file_pos,
                       b->file_last - b->file_pos);

        if (!ngx_buf_special(b)) {
            len = (size_t) ngx_min(ngx_buf_size(b), (off_t) limit);

            frame = ngx_http_proxy_v2_create_data_frame(s, in, len);
            if (frame == NULL) {
                return NGX_ERROR;
            }

            cl = frame->next;
            cl->buf->flush = 1;
            *ll = frame;
            ll = &cl->next;

            limit -= len;
            s->send_window -= len;
            h2c->send_window -= len;

            /* A split buffer still has data left on the input chain. */

            if (cl != in) {
                break;
            }

            s->in = in->next;
            in->next = NULL;

        } else {
            s->in = in->next;
            ngx_free_chain(h2c->connection->pool, in);
        }

        if (!b->last_buf) {
            continue;
        }

        /* Use an empty DATA frame only if there is no payload to send. */

        if (frame == NULL) {
            frame = ngx_http_proxy_v2_create_data_frame(s, NULL, 0);
            if (frame == NULL) {
                return NGX_ERROR;
            }

            *ll = frame;
            frame->buf->last_buf = 1;
        }

        f = (ngx_http_proxy_v2_frame_t *) frame->buf->pos;
        f->flags = NGX_HTTP_V2_END_STREAM_FLAG;
        s->output_closed = 1;
        break;
    }

    return NGX_OK;
}


static ngx_chain_t *
ngx_http_proxy_v2_create_data_frame(ngx_http_proxy_v2_stream_t *s,
    ngx_chain_t *in, size_t len)
{
    u_char                    *p, *start;
    ngx_buf_t                 *b, *src;
    ngx_chain_t               *frame, *cl;
    ngx_http_proxy_v2_conn_t  *h2c;

    h2c = s->h2c;

    frame = ngx_http_proxy_v2_get_buf(h2c);
    if (frame == NULL) {
        return NULL;
    }

    p = ngx_http_v2_write_len_and_type(frame->buf->last, len,
                                        NGX_HTTP_V2_DATA_FRAME);
    *p++ = NGX_HTTP_V2_NO_FLAG;
    frame->buf->last = ngx_http_v2_write_sid(p, s->node.key);

    if (in == NULL) {
        return frame;
    }

    src = in->buf;

    if ((off_t) len == ngx_buf_size(src)) {
        frame->next = in;
        return frame;
    }

    cl = ngx_chain_get_free_buf(h2c->connection->pool, &h2c->free);
    if (cl == NULL) {
        return NULL;
    }

    /* Describe the prefix separately and leave the remainder in src. */

    b = cl->buf;
    start = b->start;
    *b = *src;
    b->start = start;
    b->tag = (ngx_buf_tag_t) &ngx_http_proxy_v2_body_output_filter;
    b->shadow = NULL;
    b->last_shadow = 0;
    b->last_buf = 0;
    b->last_in_chain = 0;

    if (ngx_buf_in_memory(b)) {
        b->last = b->pos + len;
        src->pos = b->last;
    }

    if (b->in_file) {
        b->file_last = b->file_pos + len;
        src->file_pos = b->file_last;
    }

    frame->next = cl;

    return frame;
}


static ngx_int_t
ngx_http_proxy_v2_send_output_queue(ngx_http_proxy_v2_conn_t *h2c, off_t limit)
{
    ngx_chain_t       *cl;
    ngx_connection_t  *pc;

    pc = h2c->connection;

    cl = pc->send_chain(pc, h2c->busy, limit);
    if (cl == NGX_CHAIN_ERROR) {
        return NGX_ERROR;
    }

    ngx_http_proxy_v2_recycle_output(h2c, cl);

    return ngx_http_proxy_v2_write_pending(h2c) ? NGX_AGAIN : NGX_OK;
}


static void
ngx_http_proxy_v2_recycle_output(ngx_http_proxy_v2_conn_t *h2c,
    ngx_chain_t *rest)
{
    ngx_buf_t    *b;
    ngx_chain_t  *cl;

    while (h2c->busy != rest) {
        cl = h2c->busy;
        h2c->busy = cl->next;
        b = cl->buf;

        if (b->tag != (ngx_buf_tag_t) &ngx_http_proxy_v2_body_output_filter) {
            ngx_free_chain(h2c->connection->pool, cl);
            continue;
        }

        cl->next = h2c->free;
        h2c->free = cl;
    }
}


static ngx_http_proxy_v2_stream_t *
ngx_http_proxy_v2_lookup_stream(ngx_http_proxy_v2_conn_t *h2c, ngx_uint_t sid)
{
    ngx_rbtree_node_t  *node;

    node = h2c->streams.root;

    while (node != &h2c->sentinel) {
        if (sid == node->key) {
            return ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);
        }

        node = (sid < node->key) ? node->left : node->right;
    }

    return NULL;
}


/*
 * Frame handlers return NGX_DECLINED for invalid input and NGX_ERROR for
 * a local failure.  The dispatcher returns NGX_ABORT for a socket error.
 */

static ngx_int_t
ngx_http_proxy_v2_dispatch(ngx_http_proxy_v2_conn_t *h2c)
{
    ssize_t            n;
    ngx_buf_t         *b;
    ngx_int_t          rc;
    ngx_uint_t         frames;
    ngx_connection_t  *pc;

    pc = h2c->connection;
    b = &h2c->buffer;
    frames = 0;

    for ( ;; ) {
        if (h2c->parser.state == ngx_http_proxy_v2_st_start) {
            if (frames == NGX_HTTP_PROXY_V2_READ_FRAMES) {
                /* Let posted stream events drain their input first. */
                if (pc->read->ready || b->pos != b->last) {
                    ngx_post_event(pc->read, &ngx_posted_next_events);
                }

                return NGX_OK;
            }

            rc = ngx_http_proxy_v2_start_frame(h2c);
            if (rc == NGX_AGAIN) {
                goto read;
            }

            if (rc != NGX_OK) {
                return rc;
            }

            frames++;
        }

        rc = ngx_http_proxy_v2_process_frame(h2c);
        if (rc == NGX_OK) {
            continue;
        }

        if (rc == NGX_BUSY) {
            /* Wait for the stream to process its pending response headers. */
            ngx_post_event(pc->read, &ngx_posted_next_events);
            return NGX_OK;
        }

        if (rc != NGX_AGAIN) {
            return rc;
        }

    read:

        if (!pc->read->ready) {
            break;
        }

        n = ngx_http_proxy_v2_recv_connection(h2c);
        if (n == NGX_AGAIN) {
            break;
        }

        if (n <= 0) {
            return NGX_ABORT;
        }
    }

    return NGX_OK;
}


static ssize_t
ngx_http_proxy_v2_recv_connection(ngx_http_proxy_v2_conn_t *h2c)
{
    size_t             len;
    ssize_t            n;
    ngx_buf_t         *b;
    ngx_connection_t  *pc;

    pc = h2c->connection;
    b = &h2c->buffer;
    len = b->last - b->pos;

    if (len) {
        /* retain incomplete frame headers, control frames or prefixes */
        ngx_memmove(b->start, b->pos, len);
    }

    b->pos = b->start;
    b->last = b->start + len;

    n = pc->recv(pc, b->last, b->end - b->last);
    if (n > 0) {
        b->last += n;
    }

    return n;
}


static ngx_int_t
ngx_http_proxy_v2_start_frame(ngx_http_proxy_v2_conn_t *h2c)
{
    ngx_int_t                    rc;
    ngx_uint_t                   sid;
    ngx_http_proxy_v2_parser_t  *parser;

    parser = &h2c->parser;

    rc = ngx_http_proxy_v2_parse_frame(parser, &h2c->buffer,
                                      h2c->connection->log);
    if (rc != NGX_OK) {
        return rc;
    }

    sid = parser->stream_id;

    if (sid && (!(sid & 1) || sid >= h2c->next_stream_id)) {
        ngx_log_error(NGX_LOG_ERR, h2c->connection->log, 0,
                      "upstream sent invalid stream id %ui", sid);
        return NGX_DECLINED;
    }

    /* Charge DATA once, even if the stream has already been cancelled. */

    if (parser->type == NGX_HTTP_V2_DATA_FRAME) {
        return ngx_http_proxy_v2_charge_connection(h2c, parser->rest);
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_charge_connection(ngx_http_proxy_v2_conn_t *h2c, size_t size)
{
    size_t  window, update;

    if (size > h2c->recv_window) {
        ngx_log_error(NGX_LOG_ERR, h2c->connection->log, 0,
                      "upstream violated connection flow control, "
                      "received %uz data frame with window %uz",
                      size, h2c->recv_window);
        return NGX_DECLINED;
    }

    window = h2c->recv_window - size;

    if (window < NGX_HTTP_V2_MAX_WINDOW / 4) {
        update = NGX_HTTP_V2_MAX_WINDOW - window;

        if (ngx_http_proxy_v2_send_window_update(h2c, 0, update) != NGX_OK) {
            return NGX_ERROR;
        }

        window = NGX_HTTP_V2_MAX_WINDOW;
    }

    h2c->recv_window = window;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_process_frame(ngx_http_proxy_v2_conn_t *h2c)
{
    ngx_int_t                    rc;
    ngx_uint_t                   sid;
    ngx_http_proxy_v2_parser_t  *parser;
    ngx_http_proxy_v2_stream_t  *s;

    parser = &h2c->parser;
    sid = parser->stream_id;

    /* A stream can disappear between reads of the same frame. */

    s = sid ? ngx_http_proxy_v2_lookup_stream(h2c, sid) : NULL;

    switch (parser->type) {

    case NGX_HTTP_V2_HEADERS_FRAME:
    case NGX_HTTP_V2_CONTINUATION_FRAME:
    case NGX_HTTP_V2_DATA_FRAME:

        if (sid == 0) {
            return NGX_DECLINED;
        }

        if (s && !s->connection.error) {
            rc = ngx_http_proxy_v2_process_stream_frame(s);

            if (rc != NGX_DECLINED && rc != NGX_ERROR) {
                return rc;
            }

            ngx_http_proxy_v2_fail_stream(s, rc);
        }

        return ngx_http_proxy_v2_skip_frame(parser, &h2c->buffer);

    default:
        return ngx_http_proxy_v2_process_control_frame(h2c, s);
    }
}


static ngx_int_t
ngx_http_proxy_v2_process_stream_frame(ngx_http_proxy_v2_stream_t *s)
{
    ngx_int_t                    rc;
    ngx_uint_t                   notify;
    ngx_http_proxy_v2_parser_t  *parser;

    parser = &s->h2c->parser;

    if (s->read.eof) {
        ngx_log_error(NGX_LOG_ERR, s->connection.log, 0,
                      "upstream sent frame for closed stream %ui",
                      parser->stream_id);
        return NGX_DECLINED;
    }

    ngx_http_proxy_v2_set_stream_log(s);

    if (!s->header_done) {
        if (parser->type == NGX_HTTP_V2_DATA_FRAME) {
            if (!s->header_received) {
                ngx_log_error(NGX_LOG_ERR, s->connection.log, 0,
                              "upstream sent DATA before response headers");
                return NGX_DECLINED;
            }

            rc = ngx_http_proxy_v2_read_body(s, &notify);

        } else if (s->header_received) {
            /*
             * Distinguish a follow-up header block after 103 Early Hints
             * from trailers once upstream has parsed the queued headers.
             */
            return NGX_BUSY;

        } else {
            notify = 1;
            rc = ngx_http_proxy_v2_read_headers(s);
        }

    } else {
        rc = ngx_http_proxy_v2_read_body(s, &notify);
    }

    if (rc == NGX_DONE) {
        /* Dispatch the next CONTINUATION before reporting END_STREAM. */
        return NGX_OK;
    }

    if (rc != NGX_OK && rc != NGX_AGAIN) {
        return rc;
    }

    if (rc == NGX_OK && parser->end_stream) {
        if (s->header_done && s->length > 0) {
            ngx_log_error(NGX_LOG_ERR, s->connection.log, 0,
                          "upstream prematurely closed stream");
            return NGX_DECLINED;
        }

        s->read.eof = 1;
    }

    if (notify || s->read.eof) {
        ngx_post_event(s->connection.read, &ngx_posted_events);
    }

    return rc;
}


static ngx_int_t
ngx_http_proxy_v2_read_headers(ngx_http_proxy_v2_stream_t *s)
{
    u_char                      *pos;
    size_t                       size, avail;
    ngx_int_t                    rc;
    ngx_buf_t                   *b;
    ngx_http_request_t          *r;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_parser_t  *parser;

    r = s->connection.data;
    u = r->upstream;
    b = &s->h2c->buffer;
    parser = &s->h2c->parser;
    pos = b->pos;

    if (parser->state == ngx_http_proxy_v2_st_header) {
        if (u->buffer.start == NULL
            && ngx_http_proxy_v2_init_header_buffer(r, u) != NGX_OK)
        {
            return NGX_ERROR;
        }

        /* Even an empty CONTINUATION needs a frame header. */

        size = NGX_HTTP_V2_FRAME_HEADER_SIZE + parser->rest;

        if (parser->continuation) {
            size += NGX_HTTP_V2_FRAME_HEADER_SIZE;
        }

        avail = u->buffer.end - (u->buffer.last + s->header_avail);

        if (size > avail) {
            ngx_log_error(NGX_LOG_ERR, s->connection.log, 0,
                          "upstream sent too big header");
            return NGX_DECLINED;
        }

        pos -= NGX_HTTP_V2_FRAME_HEADER_SIZE;
        parser->state = ngx_http_proxy_v2_st_payload;
    }

    rc = ngx_http_proxy_v2_skip_frame(parser, b);

    /* Retain the raw input, including frame headers, for upstream and cache. */

    size = b->pos - pos;
    ngx_memcpy(u->buffer.last + s->header_avail, pos, size);
    s->header_avail += size;
    s->read.ready = 1;

    if (rc == NGX_AGAIN) {
        return NGX_AGAIN;
    }

    if (parser->continuation) {
        ngx_post_event(s->connection.read, &ngx_posted_events);
        return NGX_DONE;
    }

    s->header_received = 1;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_init_header_buffer(ngx_http_request_t *r,
    ngx_http_upstream_t *u)
{
    u_char  *p;

    p = ngx_palloc(r->pool, u->conf->buffer_size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    if (ngx_list_init(&u->headers_in.headers, r->pool, 8,
                      sizeof(ngx_table_elt_t))
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (ngx_list_init(&u->headers_in.trailers, r->pool, 2,
                      sizeof(ngx_table_elt_t))
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    u->buffer.start = p;
    u->buffer.pos = p;
    u->buffer.last = p;
    u->buffer.end = p + u->conf->buffer_size;
    u->buffer.temporary = 1;
    u->buffer.tag = u->output.tag;

#if (NGX_HTTP_CACHE)

    if (r->cache) {
        u->buffer.pos += r->cache->header_start;
        u->buffer.last = u->buffer.pos;
    }
#endif

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_process_header(ngx_http_request_t *r)
{
    ngx_int_t                    rc;
    ngx_buf_t                   *b;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_ctx_t     *ctx;
    ngx_http_proxy_v2_stream_t  *s;

    u = r->upstream;
    b = &u->buffer;
    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    for ( ;; ) {
        if (ctx->parser.state == ngx_http_proxy_v2_st_start) {
            rc = ngx_http_proxy_v2_parse_frame(&ctx->parser, b,
                                               r->connection->log);
            if (rc == NGX_AGAIN) {
                return NGX_AGAIN;
            }

            if (rc != NGX_OK) {
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }
        }

        if (ctx->parser.type != NGX_HTTP_V2_HEADERS_FRAME
            && ctx->parser.type != NGX_HTTP_V2_CONTINUATION_FRAME)
        {
            if (ctx->parser.type == NGX_HTTP_V2_DATA_FRAME
                || ngx_http_proxy_v2_skip_frame(&ctx->parser, b) != NGX_OK)
            {
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }

            continue;
        }

        rc = ngx_http_proxy_v2_process_header_block(r, &ctx->parser, b);

        if (rc == NGX_DONE) {
            continue;
        }

        if (rc == NGX_HTTP_UPSTREAM_EARLY_HINTS) {
#if (NGX_HTTP_CACHE)
            if (r->cached) {
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }
#endif

            s = (ngx_http_proxy_v2_stream_t *) u->peer.connection;

            if (ctx->parser.end_stream) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream prematurely closed stream");
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }

            if (s->body_received && !s->connection.error) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent DATA before response headers");
                ngx_http_proxy_v2_fail_stream(s, NGX_DECLINED);
            }

            s->header_received = 0;

            return NGX_HTTP_UPSTREAM_EARLY_HINTS;
        }

        if (rc != NGX_OK) {
            return rc;
        }

#if (NGX_HTTP_CACHE)
        if (r->cached) {
            return NGX_OK;
        }
#endif

        /* A later reset must still prevent accepting the final response. */

        if (u->header_error) {
            return u->header_error;
        }

        s = (ngx_http_proxy_v2_stream_t *) u->peer.connection;

        if (u->headers_in.status_n == NGX_HTTP_NO_CONTENT
            || u->headers_in.status_n == NGX_HTTP_NOT_MODIFIED
            || ctx->ctx.head)
        {
            s->length = 0;

        } else {
            s->length = u->headers_in.content_length_n;
        }

        if (s->length != -1) {
            if (s->body_bytes > s->length) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent response body larger "
                              "than indicated content length");
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }

            s->length -= s->body_bytes;

            if (s->read.eof && s->length > 0) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream prematurely closed stream");
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }
        }

        s->header_done = 1;

        return NGX_OK;
    }
}


static ngx_int_t
ngx_http_proxy_v2_process_header_block(ngx_http_request_t *r,
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b)
{
    ngx_str_t                      *status_line;
    ngx_int_t                       rc, status;
    ngx_table_elt_t                *h;
    ngx_http_upstream_t            *u;
    ngx_http_proxy_v2_ctx_t        *ctx;
    ngx_http_upstream_header_t     *hh;
    ngx_http_upstream_main_conf_t  *umcf;

    u = r->upstream;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);
    umcf = ngx_http_get_module_main_conf(r, ngx_http_upstream_module);

    for ( ;; ) {

        rc = ngx_http_proxy_v2_parse_header(r, ctx, parser, b);

        if (rc == NGX_AGAIN || rc == NGX_DONE || rc == NGX_ERROR) {
            return rc;
        }

        if (rc == NGX_OK) {

            /* a header line has been parsed successfully */

            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy header: \"%V: %V\"",
                           &ctx->name, &ctx->value);

            if (ctx->name.len && ctx->name.data[0] == ':') {

                if (ctx->name.len != sizeof(":status") - 1
                    || ngx_strncmp(ctx->name.data, ":status",
                                   sizeof(":status") - 1)
                       != 0)
                {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent invalid header \"%V: %V\"",
                                  &ctx->name, &ctx->value);
                    return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                }

                if (ctx->status) {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent duplicate :status header");
                    return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                }

                status_line = &ctx->value;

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

                if (status < NGX_HTTP_OK && status != NGX_HTTP_EARLY_HINTS) {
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

            h = ngx_list_push(&u->headers_in.headers);
            if (h == NULL) {
                return NGX_ERROR;
            }

            h->key = ctx->name;
            h->value = ctx->value;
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

            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy header done");

            if (u->headers_in.status_n == NGX_HTTP_EARLY_HINTS) {
                ctx->status = 0;
                return NGX_HTTP_UPSTREAM_EARLY_HINTS;
            }

            return NGX_OK;
        }

        /* there was error while a header line parsing */

        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "upstream sent invalid header");

        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
    }
}


static ngx_int_t
ngx_http_proxy_v2_process_trailers(ngx_http_request_t *r,
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b)
{
    ngx_int_t                 rc;
    ngx_table_elt_t          *h;
    ngx_http_proxy_v2_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    for ( ;; ) {
        rc = ngx_http_proxy_v2_parse_header(r, ctx, parser, b);

        if (rc == NGX_AGAIN || rc == NGX_DONE || rc == NGX_ERROR) {
            return rc;
        }

        if (rc == NGX_HTTP_PARSE_HEADER_DONE) {
            if (!parser->end_stream) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent trailer without end stream flag");
                return NGX_DECLINED;
            }

            return NGX_OK;
        }

        if (rc != NGX_OK || (ctx->name.len && ctx->name.data[0] == ':')) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent invalid trailer");
            return NGX_DECLINED;
        }

        h = ngx_list_push(&r->upstream->headers_in.trailers);
        if (h == NULL) {
            return NGX_ERROR;
        }

        h->key = ctx->name;
        h->value = ctx->value;
        h->lowcase_key = h->key.data;
        h->hash = ngx_hash_key(h->key.data, h->key.len);
    }
}


static ngx_int_t
ngx_http_proxy_v2_read_body(ngx_http_proxy_v2_stream_t *s, ngx_uint_t *notify)
{
    size_t                       rest, n;
    ngx_int_t                    rc;
    ngx_uint_t                   data;
    ngx_event_pipe_t            *p;
    ngx_http_request_t          *r;
    ngx_http_proxy_v2_parser_t  *parser;

    r = s->connection.data;
    p = r->upstream->pipe;
    parser = &s->h2c->parser;
    rest = parser->rest;
    data = (parser->type == NGX_HTTP_V2_DATA_FRAME);

    if (data && rest > s->recv_window) {
        ngx_log_error(NGX_LOG_ERR, s->connection.log, 0,
                      "upstream violated stream flow control");
        return NGX_DECLINED;
    }

    if (parser->state == ngx_http_proxy_v2_st_header) {
        p->read_length += NGX_HTTP_V2_FRAME_HEADER_SIZE;
    }

    if (data) {
        s->body_received = 1;
        rc = ngx_http_proxy_v2_read_data(s, p);

    } else {
        rc = ngx_http_proxy_v2_process_trailers(r, parser, &s->h2c->buffer);
    }

    /* Count partial reads, including padding, even on NGX_AGAIN. */

    n = rest - parser->rest;
    p->read_length += n;

    if (data) {
        s->recv_window -= n;
    }

    *notify = (data && n);

    return rc;
}


static ngx_int_t
ngx_http_proxy_v2_read_data(ngx_http_proxy_v2_stream_t *s, ngx_event_pipe_t *p)
{
    size_t                       size;
    ngx_int_t                    rc;
    ngx_buf_t                   *b;
    ngx_http_proxy_v2_parser_t  *parser;

    b = &s->h2c->buffer;
    parser = &s->h2c->parser;

    parser->state = ngx_http_proxy_v2_st_payload;

    if (parser->flags & NGX_HTTP_V2_PADDED_FLAG) {
        if (parser->rest == 0) {
            ngx_log_error(NGX_LOG_ERR, s->connection.log, 0,
                          "upstream sent too short http2 frame");
            return NGX_DECLINED;
        }

        if (b->pos == b->last) {
            return NGX_AGAIN;
        }

        parser->flags &= ~NGX_HTTP_V2_PADDED_FLAG;
        parser->padding = *b->pos++;
        parser->rest--;

        if (parser->padding > parser->rest) {
            ngx_log_error(NGX_LOG_ERR, s->connection.log, 0,
                          "upstream sent DATA with invalid padding");
            return NGX_DECLINED;
        }
    }

    /* Padding counts against the window but takes no space in the pipe. */

    if (parser->rest <= parser->padding) {
        return ngx_http_proxy_v2_skip_frame(parser, b);
    }

    size = parser->rest - parser->padding;

    if (s->header_done && s->length != -1 && (off_t) size > s->length) {
        ngx_log_error(NGX_LOG_ERR, s->connection.log, 0,
                      "upstream sent response body larger "
                      "than indicated content length");
        return NGX_DECLINED;
    }

    rc = ngx_http_proxy_v2_read_payload(s, p);
    if (rc != NGX_OK) {
        return rc;
    }

    return ngx_http_proxy_v2_skip_frame(parser, b);
}


static ngx_int_t
ngx_http_proxy_v2_read_payload(ngx_http_proxy_v2_stream_t *s,
    ngx_event_pipe_t *p)
{
    size_t                       n;
    ngx_buf_t                   *b, *dst;
    ngx_chain_t                 *cl;
    ngx_http_proxy_v2_parser_t  *parser;

    b = &s->h2c->buffer;
    parser = &s->h2c->parser;

    while (parser->rest > parser->padding) {
        if (b->pos == b->last) {
            return NGX_AGAIN;
        }

        /* The advertised window already accounts for this space. */

        cl = ngx_http_proxy_v2_get_body_buf(p);
        if (cl == NULL) {
            return NGX_ERROR;
        }

        dst = cl->buf;
        n = ngx_min(b->last - b->pos, dst->end - dst->last);
        n = ngx_min(n, parser->rest - parser->padding);

        dst->last = ngx_cpymem(dst->last, b->pos, n);
        b->pos += n;
        parser->rest -= n;

        if (s->header_done) {
            if (s->length != -1) {
                s->length -= n;
            }

        } else {
            s->body_bytes += n;
        }

        /* Queue full buffers and leave a short read writable. */

        if (dst->last == dst->end) {
            p->free_raw_bufs = cl->next;
            cl->next = NULL;
            *s->last_body = cl;
            s->last_body = &cl->next;
        }
    }

    return NGX_OK;
}


/* The connection reader must not run filters or write temporary files. */

static ngx_chain_t *
ngx_http_proxy_v2_get_body_buf(ngx_event_pipe_t *p)
{
    ngx_buf_t  *b;

    if (p->free_raw_bufs == NULL) {
        if (p->allocated == p->bufs.num) {
            return NULL;
        }

        b = ngx_create_temp_buf(p->pool, p->bufs.size);
        if (b == NULL || ngx_event_pipe_add_free_buf(p, b) != NGX_OK) {
            return NULL;
        }

        p->allocated++;
    }

    return p->free_raw_bufs;
}


/*
 * The stream must be able to accept its entire advertised window without
 * blocking other streams.  Keep a partial buffer writable until the whole
 * buffers alone can cover the outstanding credit.  Use the same measure
 * of available space when returning credit after downstream writes.
 */

static ngx_int_t
ngx_http_proxy_v2_read_input(ngx_event_pipe_t *p)
{
    ngx_chain_t                 *cl;
    ngx_http_proxy_v2_stream_t  *s;

    s = p->input_ctx;

    for ( ;; ) {
        if (s->body) {
            cl = s->body;
            s->body = cl->next;
            if (s->body == NULL) {
                s->last_body = &s->body;
            }

        } else {
            cl = p->free_raw_bufs;
            if (cl == NULL || cl->buf->pos == cl->buf->last) {
                break;
            }

            if (!s->read.eof
                && ngx_http_proxy_v2_window_capacity(p, s->recv_window)
                   < s->recv_window)
            {
                return NGX_BUSY;
            }

            p->free_raw_bufs = cl->next;
        }

        cl->buf->num = p->num++;

        if (ngx_event_pipe_copy_input_filter(p, cl->buf) == NGX_ERROR) {
            return NGX_ERROR;
        }

        ngx_free_chain(p->pool, cl);
        p->read = 1;
    }

    if (s->read.eof) {
        p->upstream_done = 1;
        p->read = 1;

    } else if (cl == NULL && p->allocated == p->bufs.num) {
        return NGX_BUSY;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_update_window(ngx_event_pipe_t *p)
{
    size_t                       window;
    ngx_http_proxy_v2_stream_t  *s;

    s = p->input_ctx;

    if (s->read.eof) {
        s->read.active = 0;
        return NGX_OK;
    }

    /* Consider extending the window only after half of it is spent. */

    if (s->recv_window > s->recv_threshold) {
        return NGX_OK;
    }

    window = ngx_http_proxy_v2_window_capacity(p, s->h2c->init_recv_window);

    /* Time out reads into a partial buffer even if no whole buffers remain. */

    s->read.active = (window || s->recv_window);

    /* Avoid small increments when most buffers are still busy. */

    if (window == 0 || s->recv_window > window / 2) {
        return NGX_OK;
    }

    if (ngx_http_proxy_v2_send_window_update(s->h2c, s->node.key,
                                             window - s->recv_window)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    s->recv_window = window;
    s->recv_threshold = window / 2;

    return NGX_OK;
}


/* Count both unallocated buffers and empty raw buffers, up to max bytes. */

static size_t
ngx_http_proxy_v2_window_capacity(ngx_event_pipe_t *p, size_t max)
{
    size_t        n, limit;
    ngx_chain_t  *cl;

    n = p->bufs.num - p->allocated;
    limit = max / p->bufs.size;

    for (cl = p->free_raw_bufs; cl && n <= limit; cl = cl->next) {
        if (cl->buf->pos == cl->buf->last) {
            n++;
        }
    }

    return (n > limit) ? max : n * p->bufs.size;
}


static ngx_int_t
ngx_http_proxy_v2_process_control_frame(ngx_http_proxy_v2_conn_t *h2c,
    ngx_http_proxy_v2_stream_t *s)
{
    size_t                       size;
    ngx_int_t                    rc;
    ngx_buf_t                   *b;
    ngx_http_proxy_v2_parser_t  *parser;

    b = &h2c->buffer;
    parser = &h2c->parser;

    /*
     * The read-ahead buffer fits any frame we allow.  Apply the GOAWAY
     * limit as soon as possible, before skipping optional debug data.
     */

    size = parser->rest;

    if (parser->type == NGX_HTTP_V2_GOAWAY_FRAME) {
        h2c->goaway = 1;
        ngx_http_proxy_v2_update_active(h2c);

        if (parser->state == ngx_http_proxy_v2_st_payload) {
            return ngx_http_proxy_v2_skip_frame(parser, b);
        }

        size = ngx_min(size, 8);
    }

    if (b->last - b->pos < (ssize_t) size) {
        return NGX_AGAIN;
    }

    switch (parser->type) {

    case NGX_HTTP_V2_RST_STREAM_FRAME:
        rc = ngx_http_proxy_v2_parse_rst_stream(h2c, s, b->pos);
        break;

    case NGX_HTTP_V2_GOAWAY_FRAME:
        rc = ngx_http_proxy_v2_parse_goaway(h2c, b->pos);
        break;

    case NGX_HTTP_V2_WINDOW_UPDATE_FRAME:

        if (parser->stream_id && s == NULL) {
            return ngx_http_proxy_v2_skip_frame(parser, b);
        }

        rc = ngx_http_proxy_v2_parse_window_update(h2c, s, b->pos);
        break;

    case NGX_HTTP_V2_SETTINGS_FRAME:
        rc = ngx_http_proxy_v2_parse_settings(h2c, b->pos);
        break;

    case NGX_HTTP_V2_PING_FRAME:
        rc = ngx_http_proxy_v2_parse_ping(h2c, b->pos);
        break;

    case NGX_HTTP_V2_PUSH_PROMISE_FRAME:
        ngx_log_error(NGX_LOG_ERR, h2c->connection->log, 0,
                      "upstream sent unexpected push promise frame");
        return NGX_DECLINED;

    default:
        return ngx_http_proxy_v2_skip_frame(parser, b);
    }

    if (rc != NGX_OK) {
        return rc;
    }

    parser->state = ngx_http_proxy_v2_st_payload;
    return ngx_http_proxy_v2_skip_frame(parser, b);
}


static ngx_int_t
ngx_http_proxy_v2_skip_frame(ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b)
{
    if (b->last - b->pos < (ssize_t) parser->rest) {
        parser->rest -= b->last - b->pos;
        b->pos = b->last;
        return NGX_AGAIN;
    }

    b->pos += parser->rest;
    parser->rest = 0;
    parser->state = ngx_http_proxy_v2_st_start;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_frame(ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b,
    ngx_log_t *log)
{
    uint32_t    head;
    ngx_uint_t  sid;

    if (b->last - b->pos < NGX_HTTP_V2_FRAME_HEADER_SIZE) {
        return NGX_AGAIN;
    }

    head = ngx_http_v2_parse_uint32(b->pos);
    parser->rest = ngx_http_v2_parse_length(head);
    parser->type = ngx_http_v2_parse_type(head);
    parser->flags = b->pos[4];
    sid = ngx_http_v2_parse_sid(b->pos + 5);

    ngx_log_debug4(NGX_LOG_DEBUG_HTTP, log, 0,
                   "http proxy frame: %d, len: %uz, f:%d, i:%ui",
                   parser->type, parser->rest, parser->flags, sid);

    if (parser->rest > NGX_HTTP_V2_DEFAULT_FRAME_SIZE) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "upstream sent too large http2 frame: %uz", parser->rest);
        return NGX_DECLINED;
    }

    /* A header block cannot be interleaved with other frames. */

    if ((parser->type == NGX_HTTP_V2_CONTINUATION_FRAME) != parser->continuation
        || (parser->continuation && sid != parser->stream_id))
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "upstream sent unexpected http2 frame: %d", parser->type);
        return NGX_DECLINED;
    }

    /* END_STREAM is on HEADERS, even if CONTINUATION frames follow. */

    if (parser->type != NGX_HTTP_V2_CONTINUATION_FRAME) {
        parser->end_stream = (parser->type == NGX_HTTP_V2_HEADERS_FRAME
                              || parser->type == NGX_HTTP_V2_DATA_FRAME)
                             && (parser->flags & NGX_HTTP_V2_END_STREAM_FLAG);
    }

    /* Track the next frame even when the current stream is discarded. */

    if (parser->type == NGX_HTTP_V2_HEADERS_FRAME
        || parser->type == NGX_HTTP_V2_CONTINUATION_FRAME)
    {
        parser->continuation = !(parser->flags & NGX_HTTP_V2_END_HEADERS_FLAG);
    }

    b->pos += NGX_HTTP_V2_FRAME_HEADER_SIZE;
    parser->stream_id = sid;
    parser->state = ngx_http_proxy_v2_st_header;
    parser->padding = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_header(ngx_http_request_t *r,
    ngx_http_proxy_v2_ctx_t *ctx, ngx_http_proxy_v2_parser_t *parser,
    ngx_buf_t *b)
{
    size_t     size;
    ngx_int_t  rc;

    if (parser->state == ngx_http_proxy_v2_st_header) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy parse header: start");

        if (parser->type == NGX_HTTP_V2_HEADERS_FRAME) {
            ctx->fragment_state = 0;
            ctx->header_limit = r->upstream->conf->buffer_size;
            parser->state = ngx_http_proxy_v2_st_payload;

        } else {
            /* CONTINUATION starts with the next header block fragment. */
            parser->state = ngx_http_proxy_v2_st_fragment;
        }
    }

    if (parser->state == ngx_http_proxy_v2_st_payload) {
        /* Retain incomplete Pad Length and Priority fields in the buffer. */

        size = (parser->flags & NGX_HTTP_V2_PADDED_FLAG ? 1 : 0)
               + (parser->flags & NGX_HTTP_V2_PRIORITY_FLAG ? 5 : 0);

        if (parser->rest < size) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent headers frame "
                          "with invalid length: %uz", parser->rest);
            return NGX_DECLINED;
        }

        if (b->last - b->pos < (ssize_t) size) {
            return NGX_AGAIN;
        }

        if (parser->flags & NGX_HTTP_V2_PADDED_FLAG) {
            parser->padding = *b->pos;
        }

        b->pos += size;
        parser->rest -= size;

        if (parser->padding > parser->rest) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent http2 frame with too long "
                          "padding: %d in frame %uz",
                          parser->padding, parser->rest);
            return NGX_DECLINED;
        }

        parser->state = ngx_http_proxy_v2_st_fragment;
    }

    if (parser->rest > parser->padding) {
        rc = ngx_http_proxy_v2_parse_fragment(r, ctx, parser, b);
        if (rc != NGX_DONE) {
            return rc;
        }
    }

    if (ngx_http_proxy_v2_skip_frame(parser, b) == NGX_AGAIN) {
        return NGX_AGAIN;
    }

    if (parser->continuation) {
        /* This frame is complete.  Let the caller parse the next one. */
        return NGX_DONE;
    }

    if (ctx->fragment_state) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "upstream sent truncated http2 header");
        return NGX_DECLINED;
    }

    return NGX_HTTP_PARSE_HEADER_DONE;
}


static ngx_int_t
ngx_http_proxy_v2_parse_fragment(ngx_http_request_t *r,
    ngx_http_proxy_v2_ctx_t *ctx, ngx_http_proxy_v2_parser_t *parser,
    ngx_buf_t *b)
{
    u_char      ch, *p, *last;
    size_t      len, size;
    ngx_str_t  *field;
    ngx_uint_t  index, size_update;
    enum {
        sw_start = 0,
        sw_index,
        sw_name_length,
        sw_value_length,
        sw_length_2,
        sw_length_3,
        sw_length_4,
        sw_field,
        sw_field_bytes
    } state;

    /* header block fragment */

#if 0
    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy header fragment %p:%p rest:%uz",
                   b->pos, b->last, parser->rest);
#endif

    if (b->last - b->pos < (ssize_t) parser->rest - parser->padding) {
        last = b->last;

    } else {
        last = b->pos + parser->rest - parser->padding;
    }

    state = ctx->fragment_state;

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy header byte: %02Xd s:%d", ch, state);
#endif

        switch (state) {

        case sw_start:
            ctx->index = 0;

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
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent invalid http2 "
                                  "table index: %ui", index);
                    return NGX_DECLINED;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                               "http proxy indexed header: %ui", index);

                ctx->index = index;
                ctx->literal = 0;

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
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent invalid http2 "
                                  "table index: %ui", index);
                    return NGX_DECLINED;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                               "http proxy literal header: %ui", index);

                if (index == 0) {
                    state = sw_name_length;
                    break;
                }

                ctx->index = index;
                ctx->literal = 1;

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
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent invalid http2 "
                                  "dynamic table size update: %ui",
                                  size_update);
                    return NGX_DECLINED;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                               "http proxy table size update: %ui",
                               size_update);

                break;

            } else {
                /*
                 * literal header field without indexing (N = 0)
                 * or never indexed (N = 1):
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 0 | 0 | N |  Index (4+)   |
                 * +---+---+-----------------------+
                 * | H |     Value Length (7+)     |
                 * +---+---------------------------+
                 * | Value String (Length octets)  |
                 * +-------------------------------+
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 0 | 0 | N |       0       |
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
                    ctx->index = index;
                    ctx->literal = 1;
                    state = sw_index;
                    break;
                }

                if (index == 0) {
                    state = sw_name_length;
                    break;
                }

                ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                               "http proxy literal header %s: %ui",
                               (ch & 0x10) ? "never indexed"
                                           : "without indexing",
                               index);

                ctx->index = index;
                ctx->literal = 1;

                state = sw_value_length;
                break;
            }

        case sw_index:
            ctx->index = ctx->index + (ch & ~0x80);

            if (ch & 0x80) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent http2 table index "
                              "with continuation flag");
                return NGX_DECLINED;
            }

            if (ctx->index > 61) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent invalid http2 "
                              "table index: %ui", ctx->index);
                return NGX_DECLINED;
            }

            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy header index: %ui", ctx->index);

            state = sw_value_length;
            break;

        case sw_name_length:
        case sw_value_length:
            ctx->field_name = (state == sw_name_length);
            ctx->field_huffman = ch & 0x80 ? 1 : 0;
            ctx->field_length = ch & ~0x80;

            if (ctx->field_length == 0x7f) {
                state = sw_length_2;
                break;
            }

            if (ctx->field_length == 0) {
                if (!ctx->field_name) {
                    ngx_str_set(&ctx->value, "");
                    goto done;
                }

                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent zero http2 "
                              "header name length");
                return NGX_DECLINED;
            }

            state = sw_field;
            break;

        case sw_length_2:
            ctx->field_length += ch & ~0x80;

            if (ch & 0x80) {
                state = sw_length_3;
                break;
            }

            state = sw_field;
            break;

        case sw_length_3:
            ctx->field_length += (ch & ~0x80) << 7;

            if (ch & 0x80) {
                state = sw_length_4;
                break;
            }

            state = sw_field;
            break;

        case sw_length_4:
            ctx->field_length += (ch & ~0x80) << 14;

            if (ch & 0x80) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent too large http2 header %s length",
                              ctx->field_name ? "name" : "value");
                return NGX_DECLINED;
            }

            state = sw_field;
            break;

        case sw_field:
            field = ctx->field_name ? &ctx->name : &ctx->value;
            len = ctx->field_huffman ? ctx->field_length * 8 / 5
                                     : ctx->field_length;

            if (len > ctx->header_limit) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent too large http2 "
                              "header %s length: %uz",
                              ctx->field_name ? "name" : "value", len);
                return NGX_DECLINED;
            }

            field->data = ngx_pnalloc(r->pool, len + 1);
            if (field->data == NULL) {
                return NGX_ERROR;
            }

            ctx->field_end = field->data;
            ctx->field_rest = ctx->field_length;
            ctx->field_state = 0;

            state = sw_field_bytes;

            /* fall through */

        case sw_field_bytes:

            ngx_log_debug5(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy %s: len:%uz h:%d last:%uz, rest:%uz",
                           ctx->field_name ? "name" : "value",
                           ctx->field_length,
                           ctx->field_huffman,
                           last - p,
                           parser->rest - (p - b->pos));

            size = ngx_min(last - p, (ssize_t) ctx->field_rest);
            ctx->field_rest -= size;

            if (ctx->field_huffman) {
                if (ngx_http_huff_decode(&ctx->field_state, p, size,
                                         &ctx->field_end,
                                         ctx->field_rest == 0,
                                         r->connection->log)
                    != NGX_OK)
                {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent invalid encoded header");
                    return NGX_DECLINED;
                }

            } else {
                ctx->field_end = ngx_cpymem(ctx->field_end, p, size);
            }

            p += size - 1;

            if (ctx->field_rest) {
                break;
            }

            field = ctx->field_name ? &ctx->name : &ctx->value;
            field->len = ctx->field_end - field->data;
            *ctx->field_end = '\0';

            if (ctx->field_name) {
                state = sw_value_length;
                break;
            }

            goto done;
        }

        continue;

    done:

        p++;
        parser->rest -= p - b->pos;
        ctx->fragment_state = sw_start;
        b->pos = p;

        if (ctx->index) {
            ctx->name = *ngx_http_v2_get_static_name(ctx->index);
        }

        if (ctx->index && !ctx->literal) {
            ctx->value = *ngx_http_v2_get_static_value(ctx->index);
        }

        if (!ctx->index) {
            if (ngx_http_proxy_v2_validate_header_name(r, &ctx->name)
                != NGX_OK)
            {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent invalid header: \"%V: %V\"",
                              &ctx->name, &ctx->value);
                return NGX_DECLINED;
            }
        }

        if (!ctx->index || ctx->literal) {
            if (ngx_http_proxy_v2_validate_header_value(r, &ctx->value)
                != NGX_OK)
            {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent invalid header: \"%V: %V\"",
                              &ctx->name, &ctx->value);
                return NGX_DECLINED;
            }
        }

        len = ctx->name.len + ctx->value.len;

        if (len > ctx->header_limit) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent too large http2 header");
            return NGX_DECLINED;
        }

        ctx->header_limit -= len;

        return NGX_OK;
    }

    parser->rest -= p - b->pos;
    ctx->fragment_state = state;
    b->pos = p;

    if (parser->rest > parser->padding) {
        return NGX_AGAIN;
    }

    return NGX_DONE;
}


static ngx_int_t
ngx_http_proxy_v2_validate_header_name(ngx_http_request_t *r, ngx_str_t *s)
{
    u_char      ch;
    ngx_uint_t  i;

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
ngx_http_proxy_v2_validate_header_value(ngx_http_request_t *r, ngx_str_t *s)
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
ngx_http_proxy_v2_parse_rst_stream(ngx_http_proxy_v2_conn_t *h2c,
    ngx_http_proxy_v2_stream_t *s, u_char *p)
{
    ngx_uint_t                   error;
    ngx_http_proxy_v2_parser_t  *parser;

    parser = &h2c->parser;

    if (parser->stream_id == 0) {
        return NGX_DECLINED;
    }

    if (parser->rest != 4) {
        ngx_log_error(NGX_LOG_ERR, h2c->connection->log, 0,
                      "upstream sent rst stream frame "
                      "with invalid length: %uz", parser->rest);
        return NGX_DECLINED;
    }

    error = ngx_http_v2_parse_uint32(p);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, h2c->connection->log, 0,
                   "http proxy error: %ui", error);

    if (s) {
        if (!s->connection.error
            && (s->rst_received || error || !s->read.eof))
        {
            ngx_http_proxy_v2_set_stream_log(s);
            ngx_log_error(NGX_LOG_ERR, s->connection.log, 0,
                          "upstream rejected request with error %ui", error);

            ngx_http_proxy_v2_fail_stream(s, NGX_DECLINED);
        }

        s->rst_received = 1;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_goaway(ngx_http_proxy_v2_conn_t *h2c, u_char *p)
{
    ngx_log_t                   *log;
    ngx_uint_t                   last, error;
    ngx_rbtree_node_t           *node;
    ngx_http_proxy_v2_parser_t  *parser;
    ngx_http_proxy_v2_stream_t  *s;

    log = h2c->connection->log;
    parser = &h2c->parser;

    if (parser->stream_id || parser->rest < 8) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "upstream sent invalid goaway frame");
        return NGX_DECLINED;
    }

    last = ngx_http_v2_parse_sid(p);
    error = ngx_http_v2_parse_uint32(p + 4);

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                   "http proxy goaway: %ui, stream %ui", error, last);

    if (last >= h2c->last_stream_id) {
        return NGX_OK;
    }

    h2c->last_stream_id = last;

    /* the peer will not process streams above the last stream id */

    for (node = ngx_rbtree_min(h2c->streams.root, &h2c->sentinel);
         node;
         node = ngx_rbtree_next(&h2c->streams, node))
    {
        if (node->key <= last) {
            continue;
        }

        s = ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);
        if (s->connection.error || s->read.eof) {
            continue;
        }

        ngx_http_proxy_v2_set_stream_log(s);
        ngx_log_error((error ? NGX_LOG_ERR : NGX_LOG_INFO),
                      s->connection.log, 0,
                      "upstream sent goaway with error %ui, "
                      "last stream id: %ui", error, last);

        ngx_http_proxy_v2_fail_stream(s, NGX_DECLINED);
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_window_update(ngx_http_proxy_v2_conn_t *h2c,
    ngx_http_proxy_v2_stream_t *s, u_char *p)
{
    size_t                       window;
    ngx_log_t                   *log;
    ngx_http_proxy_v2_parser_t  *parser;

    log = h2c->connection->log;
    parser = &h2c->parser;

    if (parser->rest != 4) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "upstream sent window update frame "
                      "with invalid length: %uz", parser->rest);
        return NGX_DECLINED;
    }

    window = ngx_http_v2_parse_window(p);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                   "http proxy window update: %uz", window);

    if (window == 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "upstream sent zero window update");
        return NGX_DECLINED;
    }

    if (parser->stream_id) {

        if (window > (size_t) NGX_HTTP_V2_MAX_WINDOW - s->send_window) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent too large window update");
            return NGX_DECLINED;
        }

        s->send_window += window;

    } else {

        if (window > NGX_HTTP_V2_MAX_WINDOW - h2c->send_window) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent too large window update");
            return NGX_DECLINED;
        }

        h2c->send_window += window;
    }

    /* WINDOW_UPDATE can unblock DATA without queuing a reply. */

    ngx_post_event(h2c->connection->write, &ngx_posted_events);

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_settings(ngx_http_proxy_v2_conn_t *h2c, u_char *p)
{
    u_char                      *end;
    ngx_log_t                   *log;
    ngx_uint_t                   id, value;
    ngx_http_proxy_v2_parser_t  *parser;

    log = h2c->connection->log;
    parser = &h2c->parser;

    if (parser->stream_id) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "upstream sent settings frame "
                      "with non-zero stream id: %ui", parser->stream_id);
        return NGX_DECLINED;
    }

    if (parser->flags & NGX_HTTP_V2_ACK_FLAG) {
        if (parser->rest != 0) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent settings frame "
                          "with ack flag and non-zero length: %uz",
                          parser->rest);
            return NGX_DECLINED;
        }

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, log, 0, "http proxy settings ack");
        return NGX_OK;
    }

    if (parser->rest % 6 != 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "upstream sent settings frame "
                      "with invalid length: %uz", parser->rest);
        return NGX_DECLINED;
    }

    for (end = p + parser->rest; p < end; p += 6) {
        id = ngx_http_v2_parse_uint16(p);
        value = ngx_http_v2_parse_uint32(p + 2);

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                       "http proxy setting: %ui %ui", id, value);

        switch (id) {

        case 0x03:  /* SETTINGS_MAX_CONCURRENT_STREAMS */
            h2c->max_streams = value;
            ngx_http_proxy_v2_update_active(h2c);
            break;

        case 0x04:  /* SETTINGS_INITIAL_WINDOW_SIZE */
            if (ngx_http_proxy_v2_adjust_windows(h2c, value) != NGX_OK) {
                return NGX_DECLINED;
            }
            break;
        }
    }

    return ngx_http_proxy_v2_send_settings_ack(h2c);
}


static ngx_int_t
ngx_http_proxy_v2_adjust_windows(ngx_http_proxy_v2_conn_t *h2c,
    ngx_uint_t window)
{
    ssize_t                      delta;
    ngx_rbtree_node_t           *node;
    ngx_http_proxy_v2_stream_t  *s;

    if (window > NGX_HTTP_V2_MAX_WINDOW) {
        goto invalid;
    }

    delta = (ssize_t) window - (ssize_t) h2c->init_send_window;
    h2c->init_send_window = window;

    for (node = ngx_rbtree_min(h2c->streams.root, &h2c->sentinel);
         node;
         node = ngx_rbtree_next(&h2c->streams, node))
    {
        s = ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);

        if (s->send_window > 0
            && delta > (ssize_t) NGX_HTTP_V2_MAX_WINDOW - s->send_window)
        {
            goto invalid;
        }

        s->send_window += delta;
    }

    return NGX_OK;

invalid:

    ngx_log_error(NGX_LOG_ERR, h2c->connection->log, 0,
                  "upstream sent settings frame "
                  "with too large initial window size: %ui", window);
    return NGX_ERROR;
}


static ngx_int_t
ngx_http_proxy_v2_parse_ping(ngx_http_proxy_v2_conn_t *h2c, u_char *p)
{
    ngx_log_t                   *log;
    ngx_http_proxy_v2_parser_t  *parser;

    log = h2c->connection->log;
    parser = &h2c->parser;

    if (parser->stream_id || parser->rest != 8) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "upstream sent invalid ping frame");
        return NGX_DECLINED;
    }

    if (parser->flags & NGX_HTTP_V2_ACK_FLAG) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "upstream sent ping frame with ack flag");
        return NGX_DECLINED;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, log, 0, "http proxy ping");

    return ngx_http_proxy_v2_send_ping_ack(h2c, p);
}


static ngx_int_t
ngx_http_proxy_v2_send_settings_ack(ngx_http_proxy_v2_conn_t *h2c)
{
    u_char  *p;

    if (h2c->free == NULL && h2c->settings++ > 1000) {
        ngx_log_error(NGX_LOG_ERR, h2c->connection->log, 0,
                      "upstream sent too many settings frames");
        return NGX_DECLINED;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, h2c->connection->log, 0,
                   "http proxy send settings ack");

    p = ngx_http_proxy_v2_queue_control_frame(h2c, NGX_HTTP_V2_SETTINGS_FRAME,
                                              NGX_HTTP_V2_ACK_FLAG, 0, 0);

    return (p == NULL) ? NGX_ERROR : NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_send_ping_ack(ngx_http_proxy_v2_conn_t *h2c, u_char *data)
{
    u_char  *p;

    if (h2c->free == NULL && h2c->pings++ > 1000) {
        ngx_log_error(NGX_LOG_ERR, h2c->connection->log, 0,
                      "upstream sent too many ping frames");
        return NGX_DECLINED;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, h2c->connection->log, 0,
                   "http proxy send ping ack");

    p = ngx_http_proxy_v2_queue_control_frame(h2c, NGX_HTTP_V2_PING_FRAME,
                                              NGX_HTTP_V2_ACK_FLAG, 0, 8);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(p, data, 8);

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_send_window_update(ngx_http_proxy_v2_conn_t *h2c,
    ngx_uint_t sid, size_t window)
{
    u_char  *p;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, h2c->connection->log, 0,
                   "http proxy send window update: %ui %uz", sid, window);

    p = ngx_http_proxy_v2_queue_control_frame(h2c,
                                              NGX_HTTP_V2_WINDOW_UPDATE_FRAME,
                                              NGX_HTTP_V2_NO_FLAG, sid, 4);
    if (p == NULL) {
        return NGX_ERROR;
    }

    (void) ngx_http_v2_write_uint32(p, window);

    return NGX_OK;
}


/* The caller fills the payload before the posted write event can run. */

static u_char *
ngx_http_proxy_v2_queue_control_frame(ngx_http_proxy_v2_conn_t *h2c,
    ngx_uint_t type, u_char flags, ngx_uint_t sid, size_t len)
{
    u_char       *p;
    ngx_chain_t  *cl;

    if (len > NGX_HTTP_PROXY_V2_CONTROL_PAYLOAD_SIZE) {
        ngx_log_error(NGX_LOG_ALERT, h2c->connection->log, 0,
                      "http proxy control frame is too large: %uz", len);
        return NULL;
    }

    cl = ngx_http_proxy_v2_get_buf(h2c);
    if (cl == NULL) {
        return NULL;
    }

    p = ngx_http_v2_write_len_and_type(cl->buf->last, len, type);
    *p++ = flags;
    p = ngx_http_v2_write_sid(p, sid);
    cl->buf->last = p + len;

    *h2c->last_control = cl;
    h2c->last_control = &cl->next;

    ngx_post_event(h2c->connection->write, &ngx_posted_events);

    return p;
}


static ngx_chain_t *
ngx_http_proxy_v2_get_buf(ngx_http_proxy_v2_conn_t *h2c)
{
    u_char       *start;
    size_t        size;
    ngx_buf_t    *b;
    ngx_pool_t   *pool;
    ngx_chain_t  *cl;

    pool = h2c->connection->pool;

    cl = ngx_chain_get_free_buf(pool, &h2c->free);
    if (cl == NULL) {
        return NULL;
    }

    size = NGX_HTTP_V2_FRAME_HEADER_SIZE
           + NGX_HTTP_PROXY_V2_CONTROL_PAYLOAD_SIZE;

    b = cl->buf;
    start = b->start;

    if (start == NULL) {
        start = ngx_palloc(pool, size);
        if (start == NULL) {
            return NULL;
        }
    }

    ngx_memzero(b, sizeof(ngx_buf_t));

    b->start = start;
    b->pos = start;
    b->last = start;
    b->end = start + size;

    b->tag = (ngx_buf_tag_t) &ngx_http_proxy_v2_body_output_filter;
    b->temporary = 1;
    b->flush = 1;

    return cl;
}


static ngx_http_proxy_v2_conn_t *
ngx_http_proxy_v2_get_connection(ngx_peer_connection_t *pc)
{
    ngx_connection_t          *c;
    ngx_pool_cleanup_t        *cln;
    ngx_http_proxy_v2_conn_t  *h2c;

    c = pc->connection;

    if (pc->cached) {

        /*
         * for cached connections, connection data can be found
         * in the cleanup handler
         */

        for (cln = c->pool->cleanup; cln; cln = cln->next) {
            if (cln->handler == ngx_http_proxy_v2_cleanup) {
                return cln->data;
            }
        }

        ngx_log_error(NGX_LOG_ERR, c->log, 0,
                      "no connection data found for "
                      "keepalive http2 connection");
        return NULL;
    }

    /* The peer name may be allocated from the request pool. */

    c->addr_text.len = pc->name->len;
    c->addr_text.data = ngx_pstrdup(c->pool, pc->name);
    if (c->addr_text.data == NULL) {
        return NULL;
    }

    cln = ngx_pool_cleanup_add(c->pool, sizeof(ngx_http_proxy_v2_conn_t));
    if (cln == NULL) {
        return NULL;
    }

    cln->handler = ngx_http_proxy_v2_cleanup;
    h2c = cln->data;

    ngx_memzero(h2c, sizeof(ngx_http_proxy_v2_conn_t));

    ngx_rbtree_init(&h2c->streams, &h2c->sentinel, ngx_rbtree_insert_value);
    ngx_queue_init(&h2c->waiting);
    h2c->max_streams = NGX_MAX_UINT32_VALUE;

    h2c->connection = c;
    h2c->last_control = &h2c->control;

    h2c->init_send_window = NGX_HTTP_V2_DEFAULT_WINDOW;
    h2c->send_window = NGX_HTTP_V2_DEFAULT_WINDOW;
    h2c->recv_window = NGX_HTTP_V2_MAX_WINDOW;
    h2c->last_stream_id = 0x7fffffff;
    h2c->next_stream_id = 1;

    return h2c;
}


static void
ngx_http_proxy_v2_cleanup(void *data)
{
#if 0
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http proxy cleanup");
#endif
    return;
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
