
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

    size_t                         used;
    u_char                         header[NGX_HTTP_V2_FRAME_HEADER_SIZE];
    ngx_uint_t                     frame_state;
    ngx_uint_t                     error;
    ngx_uint_t                     last_stream_id;
    ngx_uint_t                     window_update;
    ngx_uint_t                     setting_id;
    ngx_uint_t                     setting_value;
    u_char                         ping_data[8];
} ngx_http_proxy_v2_parser_t;


typedef struct ngx_http_proxy_v2_stream_s  ngx_http_proxy_v2_stream_t;


typedef struct {
    ngx_connection_t              *connection;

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

    unsigned                       goaway:1;
    unsigned                       failed:1;
    unsigned                       blocked:1;
} ngx_http_proxy_v2_conn_t;


typedef struct {
    ngx_http_proxy_ctx_t           ctx;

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

    ssize_t                        send_window;
    size_t                         recv_window;

    ngx_chain_t                   *in;
    ngx_str_t                      input;
    ngx_http_proxy_v2_parser_t     parser;
    off_t                          length;

    unsigned                       headers_queued:1;
    unsigned                       output_closed:1;
    unsigned                       done:1;
    unsigned                       rst:1;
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


static ngx_int_t ngx_http_proxy_v2_create_request(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_reinit_request(ngx_http_request_t *r);
static ngx_connection_t *ngx_http_proxy_v2_create_stream(ngx_http_request_t *r);
static void ngx_http_proxy_v2_close_stream(ngx_connection_t *c);
#if (NGX_HTTP_SSL)
static void ngx_http_proxy_v2_ssl_save_session(ngx_connection_t *c);
#endif
static void ngx_http_proxy_v2_fail_stream(ngx_http_proxy_v2_stream_t *stream,
    ngx_int_t rc);
static void ngx_http_proxy_v2_fail_connection(ngx_http_proxy_v2_conn_t *h2c,
    ngx_int_t rc);
static void ngx_http_proxy_v2_set_stream_log(ngx_http_proxy_v2_stream_t *s);
static void ngx_http_proxy_v2_read_handler(ngx_event_t *rev);
static void ngx_http_proxy_v2_write_handler(ngx_event_t *wev);
static ngx_int_t ngx_http_proxy_v2_write(ngx_http_proxy_v2_conn_t *h2c);
static ngx_inline ngx_uint_t ngx_http_proxy_v2_write_pending(
    ngx_http_proxy_v2_conn_t *h2c);
static ngx_http_proxy_v2_stream_t *ngx_http_proxy_v2_next_writer(
    ngx_http_proxy_v2_conn_t *h2c);
static ssize_t ngx_http_proxy_v2_stream_recv(ngx_connection_t *c,
    u_char *buf, size_t size);
static ssize_t ngx_http_proxy_v2_stream_recv_chain(ngx_connection_t *c,
    ngx_chain_t *cl, off_t limit);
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
static ngx_int_t ngx_http_proxy_v2_pass_frame(ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_process_header(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_filter_init(void *data);
static ngx_int_t ngx_http_proxy_v2_non_buffered_filter(void *data,
    ssize_t bytes);
static ngx_int_t ngx_http_proxy_v2_body_filter(ngx_event_pipe_t *p,
    ngx_buf_t *buf);
static ngx_int_t ngx_http_proxy_v2_process_control_frame(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_skip_frame(
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_process_frames(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b);

static ngx_int_t ngx_http_proxy_v2_parse_frame(
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b, ngx_log_t *log);
static ngx_int_t ngx_http_proxy_v2_parse_input(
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
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b, ngx_log_t *log);
static ngx_int_t ngx_http_proxy_v2_parse_goaway(
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b, ngx_log_t *log);
static ngx_int_t ngx_http_proxy_v2_parse_window_update(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_parse_settings(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_parse_ping(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b);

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

    NULL,                                  /* create server configuration */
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
    u->create_stream = ngx_http_proxy_v2_create_stream;
    u->close_stream = ngx_http_proxy_v2_close_stream;
    u->process_header = ngx_http_proxy_v2_process_header;
    u->abort_request = ngx_http_proxy_v2_abort_request;
    u->finalize_request = ngx_http_proxy_v2_finalize_request;

    if (plcf->redirects) {
        u->rewrite_redirect = ngx_http_proxy_rewrite_redirect;
    }

    if (plcf->cookie_domains || plcf->cookie_paths || plcf->cookie_flags) {
        u->rewrite_cookie = ngx_http_proxy_rewrite_cookie;
    }

    u->buffering = plcf->upstream.buffering;

    u->pipe = ngx_pcalloc(r->pool, sizeof(ngx_event_pipe_t));
    if (u->pipe == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    u->pipe->input_filter = ngx_http_proxy_v2_body_filter;
    u->pipe->input_ctx = r;

    u->input_filter_init = ngx_http_proxy_v2_filter_init;
    u->input_filter = ngx_http_proxy_v2_non_buffered_filter;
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
        ctx->status = 0;
    }

    return NGX_OK;
}


static ngx_connection_t *
ngx_http_proxy_v2_create_stream(ngx_http_request_t *r)
{
    ngx_buf_t                   *b;
    ngx_connection_t            *c, *pc;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_stream_t  *stream;

    stream = ngx_pcalloc(r->pool, sizeof(ngx_http_proxy_v2_stream_t));
    if (stream == NULL) {
        return NULL;
    }

    pc = r->upstream->peer.connection;
    c = &stream->connection;

    h2c = ngx_http_proxy_v2_get_connection(&r->upstream->peer);
    if (h2c == NULL) {
        return NULL;
    }

    if (h2c->init_recv_window != NGX_HTTP_V2_MAX_WINDOW
        && ngx_http_proxy_v2_send_settings(h2c, NGX_HTTP_V2_MAX_WINDOW)
           != NGX_OK)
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

    stream->h2c = h2c;
    stream->send_window = h2c->init_send_window;
    stream->recv_window = h2c->init_recv_window;

    stream->node.key = h2c->next_stream_id;
    h2c->next_stream_id += 2;

    ngx_rbtree_insert(&h2c->streams, &stream->node);
    h2c->processing++;

    c->fd = pc->fd;
    c->shared = 1;
    c->pool = r->pool;
    c->log = r->connection->log;
    c->log_error = pc->log_error;
    c->recv = ngx_http_proxy_v2_stream_recv;
    c->recv_chain = ngx_http_proxy_v2_stream_recv_chain;

    c->read = &stream->read;
    c->read->data = c;
    c->read->log = c->log;
    c->read->virtual_event = 1;
    c->read->active = 1;

    c->write = &stream->write;
    *c->write = *c->read;
    c->write->ready = pc->write->ready;
    c->write->write = 1;

    pc->data = h2c;
    pc->read->handler = ngx_http_proxy_v2_read_handler;
    pc->write->handler = ngx_http_proxy_v2_write_handler;

#if (NGX_HTTP_SSL)
    if (pc->ssl && r->upstream->conf->ssl_session_reuse) {
        pc->ssl->save_session = ngx_http_proxy_v2_ssl_save_session;
    }
#endif

    if (pc->read->ready) {
        ngx_post_event(pc->read, &ngx_posted_events);
    }

    return c;
}


static void
ngx_http_proxy_v2_close_stream(ngx_connection_t *c)
{
    ngx_http_request_t          *r;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_stream_t  *stream;

    stream = (ngx_http_proxy_v2_stream_t *) c;
    h2c = stream->h2c;

    ngx_rbtree_delete(&h2c->streams, &stream->node);
    h2c->processing--;

    if (stream->queue.prev) {
        ngx_queue_remove(&stream->queue);
    }

    if (h2c->writing == stream) {
        h2c->writing = NULL;
    }

    if (h2c->processing == 0) {
        r = c->data;

#if (NGX_HTTP_SSL)
        if (h2c->connection->ssl) {
            h2c->connection->ssl->save_session = NULL;
        }
#endif

        if (stream->done && stream->length <= 0 && !stream->input.len
            && stream->output_closed && !stream->in && !c->close
            && !c->error && !h2c->goaway && !h2c->failed
            && h2c->parser.state == ngx_http_proxy_v2_st_start
            && !h2c->parser.continuation && h2c->buffer.pos == h2c->buffer.last
            && !h2c->control && !ngx_http_proxy_v2_write_pending(h2c))
        {
            if (ngx_pfree(h2c->connection->pool, h2c->buffer.start) == NGX_OK) {
                ngx_memzero(&h2c->buffer, sizeof(ngx_buf_t));
            }

            r->upstream->keepalive = 1;
        }
    }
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
        /* The reader may reach DATA before upstream handles the headers. */
        u->header_result = (rc == NGX_DECLINED)
                           ? NGX_HTTP_UPSTREAM_INVALID_HEADER : rc;
    }

    u->keepalive = 0;
    c->error = 1;
    c->read->ready = 1;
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

    for (node = ngx_rbtree_min(h2c->streams.root, &h2c->sentinel);
         node;
         node = ngx_rbtree_next(&h2c->streams, node))
    {
        s = ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);

        /* A complete response may still be waiting for its read event. */

        if (s->done || s->connection.error) {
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

    if (h2c->failed || h2c->blocked) {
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


/* The stream consumes buffered input without reading the peer socket. */

static ssize_t
ngx_http_proxy_v2_stream_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    size_t                       n;
    ngx_event_t                 *rev;
    ngx_http_proxy_v2_stream_t  *s;

    s = (ngx_http_proxy_v2_stream_t *) c;

    if (c->error) {
        return NGX_ERROR;
    }

    if (s->input.len == 0) {
        return NGX_AGAIN;
    }

    n = ngx_min(size, s->input.len);
    ngx_memcpy(buf, s->input.data, n);
    s->input.data += n;
    s->input.len -= n;

    if (s->input.len == 0) {
        s->h2c->blocked = 0;
        s->read.ready = 0;
        rev = s->h2c->connection->read;

        if (rev->ready || s->h2c->buffer.pos != s->h2c->buffer.last) {
            ngx_post_event(rev, &ngx_posted_events);
        }
    }

    return n;
}


static ssize_t
ngx_http_proxy_v2_stream_recv_chain(ngx_connection_t *c, ngx_chain_t *cl,
    off_t limit)
{
    size_t   size;
    ssize_t  n, total;

    total = 0;

    for ( /* void */ ; cl; cl = cl->next) {
        size = cl->buf->end - cl->buf->last;

        if (limit && (off_t) size > limit - total) {
            size = (size_t) (limit - total);
        }

        n = ngx_http_proxy_v2_stream_recv(c, cl->buf->last, size);
        if (n < 0) {
            return n;
        }

        total += n;

        if (!c->read->ready || total == limit) {
            break;
        }
    }

    return total;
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

    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_stream_t  *s;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy output filter");

    s = (ngx_http_proxy_v2_stream_t *) r->upstream->connection;
    h2c = s->h2c;

    if (s->connection.error) {
        /* Leave the stream result to the posted read event. */
        return NGX_AGAIN;
    }

    if (in && ngx_chain_add_copy(h2c->connection->pool, &s->in, in) != NGX_OK) {
        /* Upstream treats NGX_ERROR from the output filter as a send error. */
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

        if (rc == NGX_DONE) {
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
    ngx_uint_t                   sid;
    ngx_http_proxy_v2_parser_t  *parser;
    ngx_http_proxy_v2_stream_t  *s;

    parser = &h2c->parser;
    sid = parser->stream_id;

    if (sid) {
        s = ngx_http_proxy_v2_lookup_stream(h2c, sid);
        if (s == NULL || s->connection.error) {
            return ngx_http_proxy_v2_skip_frame(parser, &h2c->buffer);
        }

    } else {
        if (parser->type == NGX_HTTP_V2_HEADERS_FRAME
            || parser->type == NGX_HTTP_V2_DATA_FRAME)
        {
            return NGX_DECLINED;
        }

        /* Control frames still go through the only stream's filters. */
        s = ngx_rbtree_data(h2c->streams.root, ngx_http_proxy_v2_stream_t, node);
    }

    return ngx_http_proxy_v2_pass_frame(s);
}


static ngx_int_t
ngx_http_proxy_v2_pass_frame(ngx_http_proxy_v2_stream_t *s)
{
    ngx_buf_t                   *b;
    ngx_http_proxy_v2_parser_t  *parser;

    b = &s->h2c->buffer;
    parser = &s->h2c->parser;

    if (parser->state == ngx_http_proxy_v2_st_header) {
        /* The response filters still expect the wire frame header. */
        b->pos -= NGX_HTTP_V2_FRAME_HEADER_SIZE;
        parser->rest += NGX_HTTP_V2_FRAME_HEADER_SIZE;
        parser->state = ngx_http_proxy_v2_st_payload;
    }

    if (b->pos == b->last) {
        return NGX_AGAIN;
    }

    s->input.data = b->pos;
    s->input.len = ngx_min((size_t) (b->last - b->pos), parser->rest);

    (void) ngx_http_proxy_v2_skip_frame(parser, b);

    s->h2c->blocked = 1;
    s->read.ready = 1;
    ngx_post_event(&s->read, &ngx_posted_events);

    return NGX_DONE;
}


static ngx_int_t
ngx_http_proxy_v2_process_header(ngx_http_request_t *r)
{
    u_char                         *pos;
    ngx_str_t                      *status_line;
    ngx_int_t                       rc, status;
    ngx_buf_t                      *b;
    ngx_table_elt_t                *h;
    ngx_http_upstream_t            *u;
    ngx_http_proxy_v2_ctx_t        *ctx;
    ngx_http_proxy_v2_parser_t     *parser;
    ngx_http_proxy_v2_stream_t     *s;
    ngx_http_upstream_header_t     *hh;
    ngx_http_upstream_main_conf_t  *umcf;
#if (NGX_HTTP_CACHE)
    ngx_http_proxy_v2_parser_t      cached;
#endif

    u = r->upstream;
    b = &u->buffer;
    pos = b->pos;

    ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy response: %*xs%s, len: %uz",
                   (size_t) ngx_min(b->last - b->pos, 256),
                   b->pos, b->last - b->pos > 256 ? "..." : "",
                   b->last - b->pos);

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

#if (NGX_HTTP_CACHE)
    if (r->cached) {
        /* The cache supplies the entire header block in one call. */
        s = NULL;
        ngx_memzero(&cached, sizeof(ngx_http_proxy_v2_parser_t));
        parser = &cached;

    } else
#endif
    {
        s = (ngx_http_proxy_v2_stream_t *) u->connection;
        parser = &s->parser;
    }

    umcf = ngx_http_get_module_main_conf(r, ngx_http_upstream_module);

    for ( ;; ) {

        if (parser->state < ngx_http_proxy_v2_st_payload) {

            rc = ngx_http_proxy_v2_parse_input(parser, b, r->connection->log);

            if (rc == NGX_AGAIN) {

                /*
                 * there can be a lot of window update frames,
                 * so we reset buffer if it is empty and we haven't
                 * started parsing headers yet
                 */

                if (!parser->continuation) {
                    b->pos = pos;
                    b->last = b->pos;
                }

                return NGX_AGAIN;
            }

            if (rc == NGX_ERROR) {
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }

            if (parser->type == NGX_HTTP_V2_DATA_FRAME) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent unexpected http2 frame: %d",
                              parser->type);
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }

            if (s && parser->stream_id && parser->stream_id != s->node.key) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent frame for unknown stream %ui",
                              parser->stream_id);
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }
        }

        /* frame payload */

        if (s) {

            if (parser->type == NGX_HTTP_V2_RST_STREAM_FRAME) {
                rc = ngx_http_proxy_v2_parse_rst_stream(parser, b,
                                                        r->connection->log);

                if (rc == NGX_AGAIN) {
                    return NGX_AGAIN;
                }

                if (rc == NGX_ERROR) {
                    return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                }

                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream rejected request with error %ui",
                              parser->error);

                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }

            rc = ngx_http_proxy_v2_process_control_frame(r, s, b);

            if (rc == NGX_AGAIN) {
                return NGX_AGAIN;
            }

            if (rc == NGX_ERROR) {
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }

            if (rc == NGX_OK) {
                continue;
            }
        }

        if (parser->type != NGX_HTTP_V2_HEADERS_FRAME
            && parser->type != NGX_HTTP_V2_CONTINUATION_FRAME)
        {
            /* priority, unknown frames */

            rc = ngx_http_proxy_v2_skip_frame(parser, b);

            if (rc == NGX_AGAIN) {
                return NGX_AGAIN;
            }

            continue;
        }

        /* headers */

        for ( ;; ) {

            rc = ngx_http_proxy_v2_parse_header(r, ctx, parser, b);

            if (rc == NGX_AGAIN) {
                return NGX_AGAIN;
            }

            if (rc == NGX_DONE) {
                break;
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
                    if (parser->end_stream) {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "upstream prematurely closed stream");
                        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                    }

                    ctx->status = 0;
                    return NGX_HTTP_UPSTREAM_EARLY_HINTS;
                }

                if (s && parser->end_stream) {
                    s->done = 1;

                    /* A header-only response may leave unread frames. */
                    s->connection.close = (b->pos != b->last);
                }

                return NGX_OK;
            }

            /* there was error while a header line parsing */

            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent invalid header");

            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }
    }
}


static ngx_int_t
ngx_http_proxy_v2_filter_init(void *data)
{
    ngx_http_request_t          *r = data;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_ctx_t     *ctx;
    ngx_http_proxy_v2_stream_t  *s;

    u = r->upstream;
    s = (ngx_http_proxy_v2_stream_t *) u->connection;
    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);

    if (ctx == NULL) {
        return NGX_ERROR;
    }

    if (u->headers_in.status_n == NGX_HTTP_NO_CONTENT
        || u->headers_in.status_n == NGX_HTTP_NOT_MODIFIED
        || ctx->ctx.head)
    {
        s->length = 0;

    } else {
        s->length = u->headers_in.content_length_n;
    }

    if (s->done) {

        if (s->length > 0) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream prematurely closed stream");
            return NGX_ERROR;
        }

        u->length = 0;
        u->pipe->length = 0;

    } else {
        u->length = 1;
        u->pipe->length = 1;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_non_buffered_filter(void *data, ssize_t bytes)
{
    ngx_http_request_t   *r = data;

    ngx_int_t                    rc;
    ngx_buf_t                   *b, *buf;
    ngx_chain_t                 *cl, **ll;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_parser_t  *parser;
    ngx_http_proxy_v2_stream_t  *s;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy filter bytes:%z", bytes);

    u = r->upstream;
    s = (ngx_http_proxy_v2_stream_t *) u->connection;
    parser = &s->parser;
    b = &u->buffer;

    b->pos = b->last;
    b->last += bytes;

    for (cl = u->out_bufs, ll = &u->out_bufs; cl; cl = cl->next) {
        ll = &cl->next;
    }

    for ( ;; ) {

        rc = ngx_http_proxy_v2_process_frames(r, s, b);

        if (rc == NGX_OK) {

            cl = ngx_chain_get_free_buf(r->pool, &u->free_bufs);
            if (cl == NULL) {
                return NGX_ERROR;
            }

            *ll = cl;
            ll = &cl->next;

            buf = cl->buf;

            buf->flush = 1;
            buf->memory = 1;

            buf->pos = b->pos;
            buf->tag = u->output.tag;

            if (b->last - b->pos >= (ssize_t) parser->rest - parser->padding) {
                b->pos += parser->rest - parser->padding;
                buf->last = b->pos;
                parser->rest = parser->padding;

            } else {
                parser->rest -= b->last - b->pos;
                b->pos = b->last;
                buf->last = b->pos;
            }

            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy output buf %p", buf->pos);

            if (s->length != -1) {

                if (buf->last - buf->pos > s->length) {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent response body larger "
                                  "than indicated content length");
                    return NGX_ERROR;
                }

                s->length -= buf->last - buf->pos;
            }

            continue;
        }

        if (rc == NGX_DONE) {
            u->length = 0;
            break;
        }

        if (rc == NGX_AGAIN) {
            return NGX_AGAIN;
        }

        /* invalid response */

        s->connection.error = 1;
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_body_filter(ngx_event_pipe_t *p, ngx_buf_t *b)
{
    ngx_int_t                    rc;
    ngx_buf_t                   *buf, **prev;
    ngx_chain_t                 *cl;
    ngx_http_request_t          *r;
    ngx_http_proxy_v2_parser_t  *parser;
    ngx_http_proxy_v2_stream_t  *s;

    if (b->pos == b->last) {
        return NGX_OK;
    }

    r = p->input_ctx;
    s = (ngx_http_proxy_v2_stream_t *) p->upstream;
    parser = &s->parser;
    buf = NULL;
    prev = &b->shadow;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy filter bytes:%z", b->last - b->pos);

    for ( ;; ) {

        rc = ngx_http_proxy_v2_process_frames(r, s, b);

        if (rc == NGX_OK) {

            /* copy data frame payload for buffering */

            cl = ngx_chain_get_free_buf(p->pool, &p->free);
            if (cl == NULL) {
                return NGX_ERROR;
            }

            buf = cl->buf;

            ngx_memzero(buf, sizeof(ngx_buf_t));

            buf->pos = b->pos;
            buf->start = b->start;
            buf->end = b->end;
            buf->tag = p->tag;
            buf->temporary = 1;
            buf->recycled = 1;

            *prev = buf;
            prev = &buf->shadow;

            if (p->in) {
                *p->last_in = cl;

            } else {
                p->in = cl;
            }

            p->last_in = &cl->next;

            /* STUB */ buf->num = b->num;

            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy copy buf %p", buf->pos);

            if (b->last - b->pos >= (ssize_t) parser->rest - parser->padding) {
                b->pos += parser->rest - parser->padding;
                buf->last = b->pos;
                parser->rest = parser->padding;

            } else {
                parser->rest -= b->last - b->pos;
                b->pos = b->last;
                buf->last = b->pos;
            }

            if (s->length != -1) {

                if (buf->last - buf->pos > s->length) {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent response body larger "
                                  "than indicated content length");
                    return NGX_ERROR;
                }

                s->length -= buf->last - buf->pos;
            }

            continue;
        }

        if (rc == NGX_DONE) {
            p->length = 0;
            break;
        }

        if (rc == NGX_AGAIN) {
            break;
        }

        /* invalid response */

        s->connection.error = 1;
        return NGX_ERROR;
    }

    if (buf) {
        buf->shadow = b;
        buf->last_shadow = 1;

        ngx_log_debug2(NGX_LOG_DEBUG_EVENT, p->log, 0,
                       "input buf %p %z", buf->pos, buf->last - buf->pos);

        return NGX_OK;
    }

    /* there is no data record in the buf, add it to free chain */

    if (ngx_event_pipe_add_free_buf(p, b) != NGX_OK) {
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_process_control_frame(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b)
{
    ngx_int_t                    rc;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_parser_t  *parser;

    u = r->upstream;
    h2c = s->h2c;
    parser = &s->parser;

    if (parser->type == NGX_HTTP_V2_GOAWAY_FRAME) {

        rc = ngx_http_proxy_v2_parse_goaway(parser, b, r->connection->log);
        if (rc != NGX_OK) {
            return rc;
        }

        h2c->goaway = 1;

        /* A subsequent GOAWAY can only lower the last stream id. */

        if (parser->last_stream_id < h2c->last_stream_id) {
            h2c->last_stream_id = parser->last_stream_id;
        }

        if (s->node.key > h2c->last_stream_id) {

            /* TODO: we can retry non-idempotent requests */

            ngx_log_error((parser->error ? NGX_LOG_ERR : NGX_LOG_INFO),
                          r->connection->log, 0,
                          "upstream sent goaway with error %ui, "
                          "last stream id: %ui", parser->error,
                          h2c->last_stream_id);

            return NGX_ERROR;
        }

        return NGX_OK;
    }

    if (parser->type == NGX_HTTP_V2_WINDOW_UPDATE_FRAME) {

        rc = ngx_http_proxy_v2_parse_window_update(r, s, b);

        if (rc == NGX_AGAIN) {
            return NGX_AGAIN;
        }

        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }

        if (s->in) {
            ngx_post_event(u->peer.connection->write, &ngx_posted_events);
        }

        return NGX_OK;
    }

    if (parser->type == NGX_HTTP_V2_SETTINGS_FRAME) {
        return ngx_http_proxy_v2_parse_settings(r, s, b);
    }

    if (parser->type == NGX_HTTP_V2_PING_FRAME) {
        return ngx_http_proxy_v2_parse_ping(r, s, b);
    }

    if (parser->type == NGX_HTTP_V2_PUSH_PROMISE_FRAME) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "upstream sent unexpected push promise frame");
        return NGX_ERROR;
    }

    return NGX_DECLINED;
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
ngx_http_proxy_v2_process_frames(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b)
{
    ngx_int_t                    rc;
    ngx_table_elt_t             *h;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_ctx_t     *ctx;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_parser_t  *parser;

    u = r->upstream;
    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);
    h2c = s->h2c;
    parser = &s->parser;

    for ( ;; ) {

        if (parser->state < ngx_http_proxy_v2_st_payload) {

            rc = ngx_http_proxy_v2_parse_input(parser, b, r->connection->log);

            if (rc == NGX_AGAIN) {

                if (s->done) {

                    if (s->length > 0) {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "upstream prematurely closed stream");
                        return NGX_ERROR;
                    }

                    /* Flush pending ACKs before returning to keepalive. */

                    if (h2c->control
                        && ngx_http_proxy_v2_write(h2c) != NGX_OK)
                    {
                        return NGX_ERROR;
                    }

                    return NGX_DONE;
                }

                return NGX_AGAIN;
            }

            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }

            if (parser->type == NGX_HTTP_V2_DATA_FRAME) {

                if (parser->stream_id != s->node.key) {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent data frame "
                                  "for unknown stream %ui",
                                  parser->stream_id);
                    return NGX_ERROR;
                }

                if (parser->rest > s->recv_window) {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream violated stream flow control, "
                                  "received %uz data frame with window %uz",
                                  parser->rest, s->recv_window);
                    return NGX_ERROR;
                }

                s->recv_window -= parser->rest;

                if (s->recv_window < NGX_HTTP_V2_MAX_WINDOW / 4) {
                    if (ngx_http_proxy_v2_send_window_update(h2c, s->node.key,
                                     NGX_HTTP_V2_MAX_WINDOW - s->recv_window)
                        != NGX_OK)
                    {
                        return NGX_ERROR;
                    }

                    s->recv_window = NGX_HTTP_V2_MAX_WINDOW;
                }
            }

            if (parser->stream_id && parser->stream_id != s->node.key) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent frame for unknown stream %ui",
                              parser->stream_id);
                return NGX_ERROR;
            }

            if (parser->stream_id && s->done
                && parser->type != NGX_HTTP_V2_RST_STREAM_FRAME
                && parser->type != NGX_HTTP_V2_WINDOW_UPDATE_FRAME)
            {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent frame for closed stream %ui",
                              parser->stream_id);
                return NGX_ERROR;
            }
        }

        /* frame payload */

        if (parser->type == NGX_HTTP_V2_RST_STREAM_FRAME) {

            rc = ngx_http_proxy_v2_parse_rst_stream(parser, b,
                                                    r->connection->log);

            if (rc == NGX_AGAIN) {
                return NGX_AGAIN;
            }

            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }

            if (parser->error || !s->done) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream rejected request with error %ui",
                              parser->error);
                return NGX_ERROR;
            }

            if (s->rst) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent frame for closed stream %ui",
                              parser->stream_id);
                return NGX_ERROR;
            }

            s->rst = 1;

            continue;
        }

        rc = ngx_http_proxy_v2_process_control_frame(r, s, b);

        if (rc == NGX_AGAIN) {
            return NGX_AGAIN;
        }

        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }

        if (rc == NGX_OK) {
            continue;
        }

        if (parser->type == NGX_HTTP_V2_HEADERS_FRAME
            || parser->type == NGX_HTTP_V2_CONTINUATION_FRAME)
        {
            for ( ;; ) {

                rc = ngx_http_proxy_v2_parse_header(r, ctx, parser, b);

                if (rc == NGX_AGAIN) {
                    return NGX_AGAIN;
                }

                if (rc == NGX_DONE) {
                    break;
                }

                if (rc == NGX_OK) {

                    /* a header line has been parsed successfully */

                    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                                   "http proxy trailer: \"%V: %V\"",
                                   &ctx->name, &ctx->value);

                    if (ctx->name.len && ctx->name.data[0] == ':') {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "upstream sent invalid "
                                      "trailer \"%V: %V\"",
                                      &ctx->name, &ctx->value);
                        return NGX_ERROR;
                    }

                    h = ngx_list_push(&u->headers_in.trailers);
                    if (h == NULL) {
                        return NGX_ERROR;
                    }

                    h->key = ctx->name;
                    h->value = ctx->value;
                    h->lowcase_key = h->key.data;
                    h->hash = ngx_hash_key(h->key.data, h->key.len);

                    continue;
                }

                if (rc == NGX_HTTP_PARSE_HEADER_DONE) {

                    /* a whole header has been parsed successfully */

                    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                                   "http proxy trailer done");

                    if (parser->end_stream) {
                        s->done = 1;
                        break;
                    }

                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent trailer without "
                                  "end stream flag");
                    return NGX_ERROR;
                }

                /* there was error while a header line parsing */

                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent invalid trailer");

                return NGX_ERROR;
            }

            continue;
        }

        if (parser->type != NGX_HTTP_V2_DATA_FRAME) {

            /* priority, unknown frames */

            rc = ngx_http_proxy_v2_skip_frame(parser, b);

            if (rc == NGX_AGAIN) {
                return NGX_AGAIN;
            }

            continue;
        }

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

        if (parser->flags & NGX_HTTP_V2_PADDED_FLAG) {

            if (parser->rest == 0) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent too short http2 frame");
                return NGX_ERROR;
            }

            if (b->pos == b->last) {
                return NGX_AGAIN;
            }

            parser->flags &= ~NGX_HTTP_V2_PADDED_FLAG;
            parser->padding = *b->pos++;
            parser->rest -= 1;

            if (parser->padding > parser->rest) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent http2 frame with too long "
                              "padding: %d in frame %uz",
                              parser->padding, parser->rest);
                return NGX_ERROR;
            }
        }

        if (parser->rest > parser->padding) {
            return (b->pos == b->last) ? NGX_AGAIN : NGX_OK;
        }

        if (ngx_http_proxy_v2_skip_frame(parser, b) == NGX_AGAIN) {
            return NGX_AGAIN;
        }

        if (parser->end_stream) {
            s->done = 1;
        }
    }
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


/* A stream buffer can split the wire header at any byte. */

static ngx_int_t
ngx_http_proxy_v2_parse_input(ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b,
    ngx_log_t *log)
{
    size_t     n;
    ngx_buf_t  header;

    if (parser->used == 0 && b->last - b->pos >= NGX_HTTP_V2_FRAME_HEADER_SIZE) {
        if (ngx_http_proxy_v2_parse_frame(parser, b, log) != NGX_OK) {
            return NGX_ERROR;
        }

    } else {
        n = ngx_min((size_t) (b->last - b->pos),
                    NGX_HTTP_V2_FRAME_HEADER_SIZE - parser->used);
        ngx_memcpy(parser->header + parser->used, b->pos, n);
        b->pos += n;
        parser->used += n;

        if (parser->used != NGX_HTTP_V2_FRAME_HEADER_SIZE) {
            return NGX_AGAIN;
        }

        header.pos = parser->header;
        header.last = header.pos + parser->used;
        parser->used = 0;

        if (ngx_http_proxy_v2_parse_frame(parser, &header, log) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    parser->state = ngx_http_proxy_v2_st_payload;
    parser->frame_state = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_header(ngx_http_request_t *r,
    ngx_http_proxy_v2_ctx_t *ctx, ngx_http_proxy_v2_parser_t *parser,
    ngx_buf_t *b)
{
    u_char     ch, *p, *last;
    size_t     min;
    ngx_int_t  rc;
    enum {
        sw_start = 0,
        sw_padding_length,
        sw_dependency,
        sw_dependency_2,
        sw_dependency_3,
        sw_dependency_4,
        sw_weight,
        sw_fragment
    } state;

    state = parser->frame_state;

    if (state == sw_start) {

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy parse header: start");

        if (parser->type == NGX_HTTP_V2_HEADERS_FRAME) {
            ctx->fragment_state = 0;
            ctx->header_limit = r->upstream->conf->buffer_size;

            min = (parser->flags & NGX_HTTP_V2_PADDED_FLAG ? 1 : 0)
                  + (parser->flags & NGX_HTTP_V2_PRIORITY_FLAG ? 5 : 0);

            if (parser->rest < min) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent headers frame "
                              "with invalid length: %uz",
                              parser->rest);
                return NGX_ERROR;
            }

            if (parser->flags & NGX_HTTP_V2_PADDED_FLAG) {
                state = sw_padding_length;

            } else if (parser->flags & NGX_HTTP_V2_PRIORITY_FLAG) {
                state = sw_dependency;

            } else {
                state = sw_fragment;
            }

        } else if (parser->type == NGX_HTTP_V2_CONTINUATION_FRAME) {
            state = sw_fragment;
        }

        parser->frame_state = state;
    }

    if (state < sw_fragment) {

        if (b->last - b->pos < (ssize_t) parser->rest) {
            last = b->last;

        } else {
            last = b->pos + parser->rest;
        }

        for (p = b->pos; p < last; p++) {
            ch = *p;

#if 0
            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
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

                parser->padding = ch;

                if (parser->flags & NGX_HTTP_V2_PRIORITY_FLAG) {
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
                break;
            }
        }

        parser->rest -= p - b->pos;
        b->pos = p;

        parser->frame_state = state;
        return NGX_AGAIN;

    fragment:

        p++;
        parser->rest -= p - b->pos;
        b->pos = p;

        if (parser->padding > parser->rest) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent http2 frame with too long "
                          "padding: %d in frame %uz",
                          parser->padding, parser->rest);
            return NGX_ERROR;
        }

        parser->frame_state = sw_fragment;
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
        return NGX_ERROR;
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
                    return NGX_ERROR;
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
                    return NGX_ERROR;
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
                    return NGX_ERROR;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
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
                    ctx->index = index;
                    ctx->literal = 1;
                    state = sw_index;
                    break;
                }

                if (index == 0) {
                    state = sw_name_length;
                    break;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                               "http proxy literal header never indexed: %ui",
                               index);

                ctx->index = index;
                ctx->literal = 1;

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
                    ctx->index = index;
                    ctx->literal = 1;
                    state = sw_index;
                    break;
                }

                if (index == 0) {
                    state = sw_name_length;
                    break;
                }

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                             "http proxy literal header without indexing: %ui",
                               index);

                ctx->index = index;
                ctx->literal = 1;

                state = sw_value_length;
                break;
            }

            /* not reached */

            return NGX_ERROR;

        case sw_index:
            ctx->index = ctx->index + (ch & ~0x80);

            if (ch & 0x80) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent http2 table index "
                              "with continuation flag");
                return NGX_ERROR;
            }

            if (ctx->index > 61) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent invalid http2 "
                              "table index: %ui", ctx->index);
                return NGX_ERROR;
            }

            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy header index: %ui", ctx->index);

            state = sw_value_length;
            break;

        case sw_name_length:
            ctx->field_huffman = ch & 0x80 ? 1 : 0;
            ctx->field_length = ch & ~0x80;

            if (ctx->field_length == 0x7f) {
                state = sw_name_length_2;
                break;
            }

            if (ctx->field_length == 0) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent zero http2 "
                              "header name length");
                return NGX_ERROR;
            }

            state = sw_name;
            break;

        case sw_name_length_2:
            ctx->field_length += ch & ~0x80;

            if (ch & 0x80) {
                state = sw_name_length_3;
                break;
            }

            state = sw_name;
            break;

        case sw_name_length_3:
            ctx->field_length += (ch & ~0x80) << 7;

            if (ch & 0x80) {
                state = sw_name_length_4;
                break;
            }

            state = sw_name;
            break;

        case sw_name_length_4:
            ctx->field_length += (ch & ~0x80) << 14;

            if (ch & 0x80) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent too large http2 "
                              "header name length");
                return NGX_ERROR;
            }

            state = sw_name;
            break;

        case sw_name:
            ctx->name.len = ctx->field_huffman ?
                            ctx->field_length * 8 / 5 : ctx->field_length;

            if (ctx->name.len > ctx->header_limit) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent too large http2 "
                              "header name length: %uz",
                              ctx->name.len);
                return NGX_ERROR;
            }

            ctx->name.data = ngx_pnalloc(r->pool, ctx->name.len + 1);
            if (ctx->name.data == NULL) {
                return NGX_ERROR;
            }

            ctx->field_end = ctx->name.data;
            ctx->field_rest = ctx->field_length;
            ctx->field_state = 0;

            state = sw_name_bytes;

            /* fall through */

        case sw_name_bytes:

            ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy name: len:%uz h:%d last:%uz, rest:%uz",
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
                    return NGX_ERROR;
                }

                ctx->name.len = ctx->field_end - ctx->name.data;
                ctx->name.data[ctx->name.len] = '\0';

            } else {
                ctx->field_end = ngx_cpymem(ctx->field_end, p, size);
                ctx->name.data[ctx->name.len] = '\0';
            }

            p += size - 1;

            if (ctx->field_rest == 0) {
                state = sw_value_length;
            }

            break;

        case sw_value_length:
            ctx->field_huffman = ch & 0x80 ? 1 : 0;
            ctx->field_length = ch & ~0x80;

            if (ctx->field_length == 0x7f) {
                state = sw_value_length_2;
                break;
            }

            if (ctx->field_length == 0) {
                ngx_str_set(&ctx->value, "");
                goto done;
            }

            state = sw_value;
            break;

        case sw_value_length_2:
            ctx->field_length += ch & ~0x80;

            if (ch & 0x80) {
                state = sw_value_length_3;
                break;
            }

            state = sw_value;
            break;

        case sw_value_length_3:
            ctx->field_length += (ch & ~0x80) << 7;

            if (ch & 0x80) {
                state = sw_value_length_4;
                break;
            }

            state = sw_value;
            break;

        case sw_value_length_4:
            ctx->field_length += (ch & ~0x80) << 14;

            if (ch & 0x80) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent too large http2 "
                              "header value length");
                return NGX_ERROR;
            }

            state = sw_value;
            break;

        case sw_value:
            ctx->value.len = ctx->field_huffman ?
                             ctx->field_length * 8 / 5 : ctx->field_length;

            if (ctx->value.len > ctx->header_limit) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent too large http2 "
                              "header value length: %uz",
                              ctx->value.len);
                return NGX_ERROR;
            }

            ctx->value.data = ngx_pnalloc(r->pool, ctx->value.len + 1);
            if (ctx->value.data == NULL) {
                return NGX_ERROR;
            }

            ctx->field_end = ctx->value.data;
            ctx->field_rest = ctx->field_length;
            ctx->field_state = 0;

            state = sw_value_bytes;

            /* fall through */

        case sw_value_bytes:

            ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy value: len:%uz h:%d last:%uz, rest:%uz",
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
                    return NGX_ERROR;
                }

                ctx->value.len = ctx->field_end - ctx->value.data;
                ctx->value.data[ctx->value.len] = '\0';

            } else {
                ctx->field_end = ngx_cpymem(ctx->field_end, p, size);
                ctx->value.data[ctx->value.len] = '\0';
            }

            p += size - 1;

            if (ctx->field_rest == 0) {
                goto done;
            }

            break;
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
                return NGX_ERROR;
            }
        }

        if (!ctx->index || ctx->literal) {
            if (ngx_http_proxy_v2_validate_header_value(r, &ctx->value)
                != NGX_OK)
            {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent invalid header: \"%V: %V\"",
                              &ctx->name, &ctx->value);
                return NGX_ERROR;
            }
        }

        len = ctx->name.len + ctx->value.len;

        if (len > ctx->header_limit) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent too large http2 header");
            return NGX_ERROR;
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
ngx_http_proxy_v2_parse_rst_stream(ngx_http_proxy_v2_parser_t *parser,
    ngx_buf_t *b, ngx_log_t *log)
{
    u_char  ch, *p, *last;
    enum {
        sw_start = 0,
        sw_error_2,
        sw_error_3,
        sw_error_4
    } state;

    if (b->last - b->pos < (ssize_t) parser->rest) {
        last = b->last;

    } else {
        last = b->pos + parser->rest;
    }

    state = parser->frame_state;

    if (state == sw_start) {
        if (parser->rest != 4) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent rst stream frame "
                          "with invalid length: %uz",
                          parser->rest);
            return NGX_ERROR;
        }
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                       "http proxy rst byte: %02Xd s:%d", ch, state);
#endif

        switch (state) {

        case sw_start:
            parser->error = (ngx_uint_t) ch << 24;
            state = sw_error_2;
            break;

        case sw_error_2:
            parser->error |= ch << 16;
            state = sw_error_3;
            break;

        case sw_error_3:
            parser->error |= ch << 8;
            state = sw_error_4;
            break;

        case sw_error_4:
            parser->error |= ch;
            state = sw_start;

            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                           "http proxy error: %ui", parser->error);

            break;
        }
    }

    parser->rest -= p - b->pos;
    parser->frame_state = state;
    b->pos = p;

    if (parser->rest > 0) {
        return NGX_AGAIN;
    }

    parser->state = ngx_http_proxy_v2_st_start;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_goaway(ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b,
    ngx_log_t *log)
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

    if (b->last - b->pos < (ssize_t) parser->rest) {
        last = b->last;

    } else {
        last = b->pos + parser->rest;
    }

    state = parser->frame_state;

    if (state == sw_start) {

        if (parser->stream_id) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent goaway frame "
                          "with non-zero stream id: %ui",
                          parser->stream_id);
            return NGX_ERROR;
        }

        if (parser->rest < 8) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent goaway frame "
                          "with invalid length: %uz",
                          parser->rest);
            return NGX_ERROR;
        }
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                       "http proxy goaway byte: %02Xd s:%d", ch, state);
#endif

        switch (state) {

        case sw_start:
            parser->last_stream_id = (ch & 0x7f) << 24;
            state = sw_last_stream_id_2;
            break;

        case sw_last_stream_id_2:
            parser->last_stream_id |= ch << 16;
            state = sw_last_stream_id_3;
            break;

        case sw_last_stream_id_3:
            parser->last_stream_id |= ch << 8;
            state = sw_last_stream_id_4;
            break;

        case sw_last_stream_id_4:
            parser->last_stream_id |= ch;
            state = sw_error;
            break;

        case sw_error:
            parser->error = (ngx_uint_t) ch << 24;
            state = sw_error_2;
            break;

        case sw_error_2:
            parser->error |= ch << 16;
            state = sw_error_3;
            break;

        case sw_error_3:
            parser->error |= ch << 8;
            state = sw_error_4;
            break;

        case sw_error_4:
            parser->error |= ch;
            state = sw_debug;
            break;

        case sw_debug:
            break;
        }
    }

    parser->rest -= p - b->pos;
    parser->frame_state = state;
    b->pos = p;

    if (parser->rest > 0) {
        return NGX_AGAIN;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                   "http proxy goaway: %ui, stream %ui",
                   parser->error, parser->last_stream_id);

    parser->state = ngx_http_proxy_v2_st_start;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_window_update(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b)
{
    u_char                       ch, *p, *last;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_parser_t  *parser;
    enum {
        sw_start = 0,
        sw_size_2,
        sw_size_3,
        sw_size_4
    } state;

    h2c = s->h2c;
    parser = &s->parser;

    if (b->last - b->pos < (ssize_t) parser->rest) {
        last = b->last;

    } else {
        last = b->pos + parser->rest;
    }

    state = parser->frame_state;

    if (state == sw_start) {
        if (parser->rest != 4) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent window update frame "
                          "with invalid length: %uz",
                          parser->rest);
            return NGX_ERROR;
        }
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy window update byte: %02Xd s:%d", ch, state);
#endif

        switch (state) {

        case sw_start:
            parser->window_update = (ch & 0x7f) << 24;
            state = sw_size_2;
            break;

        case sw_size_2:
            parser->window_update |= ch << 16;
            state = sw_size_3;
            break;

        case sw_size_3:
            parser->window_update |= ch << 8;
            state = sw_size_4;
            break;

        case sw_size_4:
            parser->window_update |= ch;
            state = sw_start;
            break;
        }
    }

    parser->rest -= p - b->pos;
    parser->frame_state = state;
    b->pos = p;

    if (parser->rest > 0) {
        return NGX_AGAIN;
    }

    parser->state = ngx_http_proxy_v2_st_start;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy window update: %ui", parser->window_update);

    if (parser->window_update == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "upstream sent zero window update");
        return NGX_ERROR;
    }

    if (parser->stream_id) {

        if (parser->window_update > (size_t) NGX_HTTP_V2_MAX_WINDOW
                                    - s->send_window)
        {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent too large window update");
            return NGX_ERROR;
        }

        s->send_window += parser->window_update;

    } else {

        if (parser->window_update > NGX_HTTP_V2_MAX_WINDOW - h2c->send_window) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent too large window update");
            return NGX_ERROR;
        }

        h2c->send_window += parser->window_update;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_settings(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b)
{
    u_char                       ch, *p, *last;
    ssize_t                      window_update;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_parser_t  *parser;
    enum {
        sw_start = 0,
        sw_id,
        sw_id_2,
        sw_value,
        sw_value_2,
        sw_value_3,
        sw_value_4
    } state;

    h2c = s->h2c;
    parser = &s->parser;

    if (b->last - b->pos < (ssize_t) parser->rest) {
        last = b->last;

    } else {
        last = b->pos + parser->rest;
    }

    state = parser->frame_state;

    if (state == sw_start) {

        if (parser->stream_id) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent settings frame "
                          "with non-zero stream id: %ui",
                          parser->stream_id);
            return NGX_ERROR;
        }

        if (parser->flags & NGX_HTTP_V2_ACK_FLAG) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy settings ack");

            if (parser->rest != 0) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent settings frame "
                              "with ack flag and non-zero length: %uz",
                              parser->rest);
                return NGX_ERROR;
            }

            parser->state = ngx_http_proxy_v2_st_start;

            return NGX_OK;
        }

        if (parser->rest % 6 != 0) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent settings frame "
                          "with invalid length: %uz",
                          parser->rest);
            return NGX_ERROR;
        }
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy settings byte: %02Xd s:%d", ch, state);
#endif

        switch (state) {

        case sw_start:
        case sw_id:
            parser->setting_id = ch << 8;
            state = sw_id_2;
            break;

        case sw_id_2:
            parser->setting_id |= ch;
            state = sw_value;
            break;

        case sw_value:
            parser->setting_value = (ngx_uint_t) ch << 24;
            state = sw_value_2;
            break;

        case sw_value_2:
            parser->setting_value |= ch << 16;
            state = sw_value_3;
            break;

        case sw_value_3:
            parser->setting_value |= ch << 8;
            state = sw_value_4;
            break;

        case sw_value_4:
            parser->setting_value |= ch;
            state = sw_id;

            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy setting: %ui %ui",
                           parser->setting_id, parser->setting_value);

            /*
             * The following settings are defined by the protocol:
             *
             * SETTINGS_HEADER_TABLE_SIZE, SETTINGS_ENABLE_PUSH,
             * SETTINGS_MAX_CONCURRENT_STREAMS, SETTINGS_INITIAL_WINDOW_SIZE,
             * SETTINGS_MAX_FRAME_SIZE, SETTINGS_MAX_HEADER_LIST_SIZE
             *
             * Only SETTINGS_INITIAL_WINDOW_SIZE seems to be needed in
             * a simple client.
             */

            if (parser->setting_id == 0x04) {
                /* SETTINGS_INITIAL_WINDOW_SIZE */

                if (parser->setting_value > NGX_HTTP_V2_MAX_WINDOW) {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent settings frame "
                                  "with too large initial window size: %ui",
                                  parser->setting_value);
                    return NGX_ERROR;
                }

                window_update = parser->setting_value - h2c->init_send_window;
                h2c->init_send_window = parser->setting_value;

                if (s->send_window > 0
                    && window_update > (ssize_t) NGX_HTTP_V2_MAX_WINDOW
                                       - s->send_window)
                {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "upstream sent settings frame "
                                  "with too large initial window size: %ui",
                                  parser->setting_value);
                    return NGX_ERROR;
                }

                s->send_window += window_update;
            }

            break;
        }
    }

    parser->rest -= p - b->pos;
    parser->frame_state = state;
    b->pos = p;

    if (parser->rest > 0) {
        return NGX_AGAIN;
    }

    parser->state = ngx_http_proxy_v2_st_start;

    return ngx_http_proxy_v2_send_settings_ack(h2c);
}


static ngx_int_t
ngx_http_proxy_v2_parse_ping(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b)
{
    u_char                       ch, *p, *last;
    ngx_http_proxy_v2_parser_t  *parser;
    enum {
        sw_start = 0,
        sw_data_2,
        sw_data_3,
        sw_data_4,
        sw_data_5,
        sw_data_6,
        sw_data_7,
        sw_data_8
    } state;

    parser = &s->parser;

    if (b->last - b->pos < (ssize_t) parser->rest) {
        last = b->last;

    } else {
        last = b->pos + parser->rest;
    }

    state = parser->frame_state;

    if (state == sw_start) {

        if (parser->stream_id) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent ping frame "
                          "with non-zero stream id: %ui",
                          parser->stream_id);
            return NGX_ERROR;
        }

        if (parser->rest != 8) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent ping frame "
                          "with invalid length: %uz",
                          parser->rest);
            return NGX_ERROR;
        }

        if (parser->flags & NGX_HTTP_V2_ACK_FLAG) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent ping frame with ack flag");
            return NGX_ERROR;
        }
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http proxy ping byte: %02Xd s:%d", ch, state);
#endif

        if (state < sw_data_8) {
            parser->ping_data[state] = ch;
            state++;

        } else {
            parser->ping_data[7] = ch;
            state = sw_start;

            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http proxy ping");
        }
    }

    parser->rest -= p - b->pos;
    parser->frame_state = state;
    b->pos = p;

    if (parser->rest > 0) {
        return NGX_AGAIN;
    }

    parser->state = ngx_http_proxy_v2_st_start;

    return ngx_http_proxy_v2_send_ping_ack(s->h2c, parser->ping_data);
}


static ngx_int_t
ngx_http_proxy_v2_send_settings_ack(ngx_http_proxy_v2_conn_t *h2c)
{
    u_char  *p;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, h2c->connection->log, 0,
                   "http proxy send settings ack");

    if (h2c->free == NULL && h2c->settings++ > 1000) {
        ngx_log_error(NGX_LOG_ERR, h2c->connection->log, 0,
                      "upstream sent too many settings frames");
        return NGX_ERROR;
    }

    p = ngx_http_proxy_v2_queue_control_frame(h2c, NGX_HTTP_V2_SETTINGS_FRAME,
                                              NGX_HTTP_V2_ACK_FLAG, 0, 0);

    return (p == NULL) ? NGX_ERROR : NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_send_ping_ack(ngx_http_proxy_v2_conn_t *h2c, u_char *data)
{
    u_char  *p;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, h2c->connection->log, 0,
                   "http proxy send ping ack");

    if (h2c->free == NULL && h2c->pings++ > 1000) {
        ngx_log_error(NGX_LOG_ERR, h2c->connection->log, 0,
                      "upstream sent too many ping frames");
        return NGX_ERROR;
    }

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
