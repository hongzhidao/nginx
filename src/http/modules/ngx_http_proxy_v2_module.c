
/*
 * Copyright (C) Maxim Dounin
 * Copyright (C) Nginx, Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_http_proxy_module.h>


#define NGX_HTTP_PROXY_V2_READ_BUFFER_SIZE      65536
#define NGX_HTTP_PROXY_V2_CONTROL_PAYLOAD_SIZE  8  /* PING */


typedef enum {
    ngx_http_proxy_v2_st_start = 0,  /* waiting for a frame header */
    ngx_http_proxy_v2_st_header,     /* frame header decoded */
    ngx_http_proxy_v2_st_payload     /* processing the payload */
} ngx_http_proxy_v2_state_e;


typedef struct {
    ngx_uint_t                     stream_id;
    size_t                         rest;        /* payload left to parse */

    ngx_http_proxy_v2_state_e      state;
    u_char                         type;
    u_char                         flags;
    u_char                         padding;
    unsigned                       continuation:1;

    ngx_uint_t                     frame_state;
    ngx_uint_t                     error;
    ngx_uint_t                     window_update;
    ngx_uint_t                     setting_id;
    ngx_uint_t                     setting_value;
    u_char                         ping_data[8];
} ngx_http_proxy_v2_parser_t;


typedef struct {
    ngx_connection_t              *connection;

    ngx_rbtree_t                   streams;
    ngx_rbtree_node_t              sentinel;
    ngx_uint_t                     processing;
    ngx_uint_t                     max_streams;

    ngx_chain_t                   *out;
    ngx_chain_t                  **last_out;
    ngx_chain_t                   *free;
    ngx_chain_t                   *busy;
    ngx_chain_writer_ctx_t         writer;
    ngx_connection_t              *writing;     /* owner of a partial write */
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
    size_t                         frame_left;  /* bytes to deliver to stream */

    unsigned                       goaway:1;
    unsigned                       failed:1;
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

typedef struct {
    ngx_connection_t               connection;
    ngx_event_t                    read;
    ngx_event_t                    write;

    ngx_rbtree_node_t              node;  /* key is the stream id */
    ngx_queue_t                    queue;
    ngx_http_proxy_v2_conn_t      *h2c;

    ssize_t                        send_window;
    size_t                         recv_window;
    size_t                         recv_threshold;

    ngx_chain_t                   *in;
    off_t                          length;

    unsigned                       header_sent:1;
    unsigned                       output_closed:1;
    unsigned                       end_stream:1;
    unsigned                       done:1;
    unsigned                       rst:1;
} ngx_http_proxy_v2_stream_t;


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
static void ngx_http_proxy_v2_fail_stream(ngx_http_proxy_v2_stream_t *stream);
static void ngx_http_proxy_v2_fail_connection(ngx_http_proxy_v2_conn_t *h2c);
static void ngx_http_proxy_v2_read_handler(ngx_event_t *rev);
static ngx_http_proxy_v2_stream_t *ngx_http_proxy_v2_lookup_stream(
    ngx_http_proxy_v2_conn_t *h2c, ngx_uint_t sid);
static ngx_int_t ngx_http_proxy_v2_dispatch(ngx_http_proxy_v2_conn_t *h2c);
static ngx_int_t ngx_http_proxy_v2_charge_connection(
    ngx_http_proxy_v2_conn_t *h2c, size_t size);
static ngx_int_t ngx_http_proxy_v2_process_frame(ngx_http_proxy_v2_conn_t *h2c,
    ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_process_data(ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_process_trailers(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_read_stream(ngx_http_proxy_v2_stream_t *s);
static void ngx_http_proxy_v2_write_handler(ngx_event_t *wev);
static ngx_inline ngx_uint_t ngx_http_proxy_v2_write_pending(
    ngx_http_proxy_v2_conn_t *h2c);
static ngx_connection_t *ngx_http_proxy_v2_next_writer(
    ngx_http_proxy_v2_conn_t *h2c);
static ngx_int_t ngx_http_proxy_v2_start_write(ngx_http_proxy_v2_stream_t *s);
static ssize_t ngx_http_proxy_v2_recv_frame(ngx_connection_t *c,
    ngx_chain_t *cl, off_t limit);
static ssize_t ngx_http_proxy_v2_recv_connection(ngx_http_proxy_v2_conn_t *h2c,
    ngx_chain_t *cl);
static ngx_inline ngx_uint_t ngx_http_proxy_v2_read_ready(
    ngx_http_proxy_v2_conn_t *h2c);
static ngx_inline void ngx_http_proxy_v2_resume_read(
    ngx_http_proxy_v2_stream_t *s);
static ssize_t ngx_http_proxy_v2_stream_recv(ngx_connection_t *c,
    u_char *buf, size_t size);
static ssize_t ngx_http_proxy_v2_stream_recv_chain(ngx_connection_t *c,
    ngx_chain_t *cl, off_t limit);
static ngx_int_t ngx_http_proxy_v2_send_settings(ngx_http_proxy_v2_conn_t *h2c,
    size_t window);
static ngx_int_t ngx_http_proxy_v2_body_output_filter(void *data,
    ngx_chain_t *in);
static void ngx_http_proxy_v2_queue_headers(ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_queue_data(ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_send_output_queue(
    ngx_http_proxy_v2_conn_t *h2c);
static ngx_int_t ngx_http_proxy_v2_process_header(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_v2_filter_init(void *data);
static ngx_int_t ngx_http_proxy_v2_body_filter(ngx_event_pipe_t *p,
    ngx_buf_t *buf);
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
    ngx_http_proxy_v2_parser_t *parser, ngx_buf_t *b, ngx_log_t *log);
static ngx_int_t ngx_http_proxy_v2_parse_goaway(ngx_http_proxy_v2_conn_t *h2c,
    ngx_buf_t *b, ngx_log_t *log);
static ngx_int_t ngx_http_proxy_v2_parse_window_update(
    ngx_http_proxy_v2_conn_t *h2c, ngx_http_proxy_v2_stream_t *s,
    ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_parse_settings(ngx_http_proxy_v2_conn_t *h2c,
    ngx_buf_t *b);
static ngx_int_t ngx_http_proxy_v2_adjust_windows(
    ngx_http_proxy_v2_conn_t *h2c, ngx_uint_t window);
static ngx_int_t ngx_http_proxy_v2_parse_ping(ngx_http_proxy_v2_conn_t *h2c,
    ngx_buf_t *b);

static ngx_int_t ngx_http_proxy_v2_send_settings_ack(
    ngx_http_proxy_v2_conn_t *h2c);
static ngx_int_t ngx_http_proxy_v2_send_ping_ack(ngx_http_proxy_v2_conn_t *h2c,
    u_char *data);
static ngx_inline ngx_uint_t ngx_http_proxy_v2_need_window(
    ngx_http_proxy_v2_stream_t *s);
static ngx_int_t ngx_http_proxy_v2_update_window(ngx_http_proxy_v2_stream_t *s,
    ngx_chain_t *cl);
static ngx_int_t ngx_http_proxy_v2_send_window_update(
    ngx_http_proxy_v2_conn_t *h2c, ngx_uint_t sid, size_t window);

static u_char *ngx_http_proxy_v2_queue_control_frame(
    ngx_http_proxy_v2_conn_t *h2c, ngx_uint_t type, u_char flags,
    ngx_uint_t sid, size_t len);
static ngx_chain_t *ngx_http_proxy_v2_get_buf(ngx_http_proxy_v2_conn_t *h2c);
static ngx_http_proxy_v2_conn_t *
    ngx_http_proxy_v2_get_connection(ngx_http_request_t *r);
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

    u->buffering = 1;

    u->pipe = ngx_pcalloc(r->pool, sizeof(ngx_event_pipe_t));
    if (u->pipe == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* The stream needs the response buffer budget before sending HEADERS. */
    u->pipe->bufs = u->conf->bufs;
    u->pipe->input_filter = ngx_http_proxy_v2_body_filter;
    u->pipe->input_ctx = r;

    u->input_filter_init = ngx_http_proxy_v2_filter_init;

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

    len = sizeof(ngx_http_proxy_v2_frame_t);             /* headers frame */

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

    f = (ngx_http_proxy_v2_frame_t *) b->start;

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
    size_t                       window;
    ngx_buf_t                   *b;
    ngx_connection_t            *c, *pc;
    ngx_http_core_loc_conf_t    *clcf;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_stream_t  *stream;

    stream = ngx_pcalloc(r->pool, sizeof(ngx_http_proxy_v2_stream_t));
    if (stream == NULL) {
        return NULL;
    }

    pc = r->upstream->peer.connection;
    c = &stream->connection;

    /* A delayed WINDOW_UPDATE can stall every stream on the connection. */

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    if (clcf->tcp_nodelay && ngx_tcp_nodelay(pc) != NGX_OK) {
        return NULL;
    }

    h2c = ngx_http_proxy_v2_get_connection(r);
    if (h2c == NULL) {
        return NULL;
    }

    /*
     * Active streams share the same proxy configuration.  An idle
     * connection can be reused with a different response buffer budget.
     * Queue any change before the next HEADERS, with no streams open.
     */

    if (h2c->processing == 0) {
        window = ngx_event_pipe_read_capacity(r->upstream->pipe, NULL,
                                              NGX_HTTP_V2_MAX_WINDOW);

        if (window != h2c->init_recv_window
            && ngx_http_proxy_v2_send_settings(h2c, window) != NGX_OK)
        {
            return NULL;
        }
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
    stream->recv_threshold = stream->recv_window / 2;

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

    pc->read->handler = ngx_http_proxy_v2_read_handler;
    pc->write->handler = ngx_http_proxy_v2_write_handler;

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

    if (h2c->writing == c) {
        h2c->writing = NULL;
    }

    if (h2c->processing == 0) {
        r = c->data;

        if (stream->done && stream->output_closed
            && !c->error && !h2c->goaway && !h2c->failed
            && h2c->parser.state == ngx_http_proxy_v2_st_start
            && !h2c->parser.continuation && h2c->buffer.pos == h2c->buffer.last
            && !h2c->out && !ngx_http_proxy_v2_write_pending(h2c))
        {
            if (ngx_pfree(h2c->connection->pool, h2c->buffer.start) == NGX_OK) {
                ngx_memzero(&h2c->buffer, sizeof(ngx_buf_t));
            }

            r->upstream->keepalive = 1;
        }
    }
}


static void
ngx_http_proxy_v2_fail_stream(ngx_http_proxy_v2_stream_t *stream)
{
    ngx_connection_t     *c;
    ngx_http_request_t   *r;
    ngx_http_upstream_t  *u;

    c = &stream->connection;
    r = c->data;
    u = r->upstream;

    u->keepalive = 0;
    u->header_result = NGX_ABORT;
    c->error = 1;
    c->read->ready = 0;

    if (c->write->posted) {
        ngx_delete_posted_event(c->write);
    }

    ngx_post_event(c->read, &ngx_posted_events);
}


static void
ngx_http_proxy_v2_fail_connection(ngx_http_proxy_v2_conn_t *h2c)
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

        if (!s->done) {
            ngx_http_proxy_v2_fail_stream(s);
        }
    }
}


static void
ngx_http_proxy_v2_read_handler(ngx_event_t *rev)
{
    ngx_int_t                    rc;
    ngx_connection_t            *pc;
    ngx_http_request_t          *r;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_stream_t  *stream;

    pc = rev->data;
    r = pc->data;
    stream = (ngx_http_proxy_v2_stream_t *) r->upstream->connection;
    h2c = stream->h2c;

    if (h2c->failed) {
        return;
    }

    rc = ngx_http_proxy_v2_dispatch(h2c);

    if (rc == NGX_OK && h2c->out && !h2c->writing) {
        /* Flush control frames before the last stream can finish. */

        if (ngx_http_proxy_v2_send_output_queue(h2c) == NGX_ERROR
            || ngx_handle_write_event(pc->write, 0) != NGX_OK)
        {
            rc = NGX_ERROR;
        }
    }

    if (rc == NGX_ERROR || ngx_handle_read_event(rev, 0) != NGX_OK) {
        ngx_http_proxy_v2_fail_connection(h2c);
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


static ngx_int_t
ngx_http_proxy_v2_dispatch(ngx_http_proxy_v2_conn_t *h2c)
{
    ssize_t                      n;
    ngx_buf_t                   *b;
    ngx_int_t                    rc;
    ngx_uint_t                   sid;
    ngx_connection_t            *pc;
    ngx_http_proxy_v2_parser_t  *parser;
    ngx_http_proxy_v2_stream_t  *s;

    pc = h2c->connection;
    b = &h2c->buffer;
    parser = &h2c->parser;

    for ( ;; ) {
        if (parser->state == ngx_http_proxy_v2_st_start) {
            rc = ngx_http_proxy_v2_parse_frame(parser, b, pc->log);

            if (rc == NGX_AGAIN) {
                goto read;
            }

            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }

            sid = parser->stream_id;

            if (sid && (!(sid & 1) || sid >= h2c->next_stream_id)) {
                ngx_log_error(NGX_LOG_ERR, pc->log, 0,
                              "upstream sent invalid stream id %ui", sid);
                return NGX_ERROR;
            }

            /* Charge even DATA in flight on a cancelled stream. */

            if (parser->type == NGX_HTTP_V2_DATA_FRAME
                && ngx_http_proxy_v2_charge_connection(h2c, parser->rest)
                   != NGX_OK)
            {
                return NGX_ERROR;
            }
        }

        s = ngx_http_proxy_v2_lookup_stream(h2c, parser->stream_id);

        rc = ngx_http_proxy_v2_process_frame(h2c, s);

        if (rc == NGX_OK) {
            continue;
        }

        if (rc == NGX_DONE) {
            /* A socket or stream event will resume the current frame. */
            return NGX_OK;
        }

        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }

    read:

        /* NGX_AGAIN: the parser needs more input in the connection buffer. */

        if (!pc->read->ready) {
            return NGX_OK;
        }

        n = ngx_http_proxy_v2_recv_connection(h2c, NULL);
        if (n == NGX_AGAIN) {
            return NGX_OK;
        }

        if (n <= 0) {
            return NGX_ERROR;
        }
    }
}


/*
 * Charge the full DATA payload, including padding, once per frame.
 * The connection is charged on receipt of the frame header.  A live
 * stream is charged when its pipe is ready to accept the frame.
 */

static ngx_int_t
ngx_http_proxy_v2_charge_connection(ngx_http_proxy_v2_conn_t *h2c, size_t size)
{
    size_t  window, update;

    if (size > h2c->recv_window) {
        ngx_log_error(NGX_LOG_ERR, h2c->connection->log, 0,
                      "upstream violated connection flow control");
        return NGX_ERROR;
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
ngx_http_proxy_v2_process_frame(ngx_http_proxy_v2_conn_t *h2c,
    ngx_http_proxy_v2_stream_t *s)
{
    u_char                      *pos;
    ngx_int_t                    rc;
    ngx_buf_t                   *b;
    ngx_http_request_t          *r;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_parser_t  *parser;

    parser = &h2c->parser;

    if (parser->type != NGX_HTTP_V2_HEADERS_FRAME
        && parser->type != NGX_HTTP_V2_CONTINUATION_FRAME
        && parser->type != NGX_HTTP_V2_DATA_FRAME)
    {
        return ngx_http_proxy_v2_process_control_frame(h2c, s);
    }

    if (parser->stream_id == 0) {
        return NGX_ERROR;
    }

    b = &h2c->buffer;

    if (s == NULL || s->connection.error || s->done) {
        if (h2c->frame_left && parser->type != NGX_HTTP_V2_DATA_FRAME) {
            /* Part of the header may already be in the request buffer. */
            parser->rest = h2c->frame_left;
        }

        h2c->frame_left = 0;
        return ngx_http_proxy_v2_skip_frame(parser, b);
    }

    r = s->connection.data;
    u = r->upstream;

    if (!u->header_sent && u->header_result != NGX_AGAIN) {
        /* The request will resume the reader when it initializes the pipe. */
        return NGX_DONE;
    }

    /* END_STREAM is on HEADERS, even if CONTINUATION frames follow. */

    if (parser->type == NGX_HTTP_V2_HEADERS_FRAME
        && (parser->flags & NGX_HTTP_V2_END_STREAM_FLAG))
    {
        s->end_stream = 1;
    }

    if (!u->header_sent) {
        if (parser->type == NGX_HTTP_V2_DATA_FRAME) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent DATA before response headers");
            ngx_http_proxy_v2_fail_stream(s);
            return NGX_OK;
        }

        if (h2c->frame_left == 0) {
            /* The cache stores the response headers in wire format. */
            b->pos -= NGX_HTTP_V2_FRAME_HEADER_SIZE;
            h2c->frame_left = parser->rest + NGX_HTTP_V2_FRAME_HEADER_SIZE;
        }

        return ngx_http_proxy_v2_read_stream(s);
    }

    if (parser->type == NGX_HTTP_V2_DATA_FRAME) {
        rc = ngx_http_proxy_v2_process_data(s);

    } else {
        if (parser->state == ngx_http_proxy_v2_st_header) {
            u->pipe->read_length += NGX_HTTP_V2_FRAME_HEADER_SIZE;
        }

        pos = b->pos;
        rc = ngx_http_proxy_v2_process_trailers(r, s);
        u->pipe->read_length += b->pos - pos;
    }

    if (rc == NGX_ABORT) {
        ngx_http_proxy_v2_fail_stream(s);
        return NGX_OK;
    }

    if (rc == NGX_OK && s->end_stream && !parser->continuation) {
        if (s->length > 0) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream prematurely closed stream");
            ngx_http_proxy_v2_fail_stream(s);
            return NGX_OK;
        }

        s->done = 1;
        u->pipe->length = 0;
        ngx_post_event(s->connection.read, &ngx_posted_events);
    }

    return rc;
}


static ngx_int_t
ngx_http_proxy_v2_process_data(ngx_http_proxy_v2_stream_t *s)
{
    u_char                      *pos;
    ngx_int_t                    rc;
    ngx_buf_t                   *b;
    ngx_event_pipe_t            *p;
    ngx_http_request_t          *r;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_parser_t  *parser;

    r = s->connection.data;
    p = r->upstream->pipe;
    h2c = s->h2c;
    b = &h2c->buffer;
    parser = &h2c->parser;

    if (parser->state == ngx_http_proxy_v2_st_header) {
        if (parser->rest > s->recv_window) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream violated stream flow control");
            return NGX_ABORT;
        }

        s->recv_window -= parser->rest;
        p->read_length += NGX_HTTP_V2_FRAME_HEADER_SIZE;
        parser->state = ngx_http_proxy_v2_st_payload;
    }

    if (parser->flags & NGX_HTTP_V2_PADDED_FLAG) {
        if (parser->rest == 0) {
            return NGX_ABORT;
        }

        if (b->pos == b->last) {
            return NGX_AGAIN;
        }

        parser->flags &= ~NGX_HTTP_V2_PADDED_FLAG;
        parser->padding = *b->pos++;
        parser->rest--;
        p->read_length++;

        if (parser->padding > parser->rest) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent DATA with invalid padding");
            return NGX_ABORT;
        }
    }

    /* Only DATA bytes use the space advertised by the event pipe. */

    if (parser->rest > parser->padding) {
        h2c->frame_left = parser->rest - parser->padding;
        rc = ngx_http_proxy_v2_read_stream(s);
        parser->rest = h2c->frame_left + parser->padding;

        if (rc != NGX_OK || s->connection.error) {
            return rc;
        }
    }

    pos = b->pos;
    rc = ngx_http_proxy_v2_skip_frame(parser, b);
    p->read_length += b->pos - pos;

    if (rc != NGX_OK) {
        return rc;
    }

    if (parser->flags & NGX_HTTP_V2_END_STREAM_FLAG) {
        s->end_stream = 1;

    } else if (ngx_http_proxy_v2_need_window(s)) {
        /* Padding consumes credit even if the pipe received no data. */
        s->connection.read->ready = 1;
        ngx_post_event(s->connection.read, &ngx_posted_events);
    }

    return NGX_OK;
}


/*
 * The connection reader supplies frame bytes to the header parser or
 * event pipe.  The request handles the result in its own read event.
 */

static ngx_int_t
ngx_http_proxy_v2_read_stream(ngx_http_proxy_v2_stream_t *s)
{
    ngx_int_t             rc;
    ngx_connection_t     *c, *pc;
    ngx_http_request_t   *r;
    ngx_http_upstream_t  *u;

    c = &s->connection;
    pc = s->h2c->connection;
    r = c->data;
    u = r->upstream;

    ngx_http_set_log_request(c->log, r);
    c->read->ready = ngx_http_proxy_v2_read_ready(s->h2c);

    if (!u->header_sent) {
        c->log->action = "reading response header from upstream";

        rc = ngx_http_upstream_read_header(r, u,
                                           ngx_http_proxy_v2_recv_frame);
        u->header_result = rc;

    } else {
        c->log->action = "reading upstream";

        rc = ngx_event_pipe_read_upstream(u->pipe,
                                          ngx_http_proxy_v2_recv_frame);
    }

    if (rc != NGX_OK && rc != NGX_AGAIN) {
        /* Discard the rest of this frame before reading the next one. */
        if (!u->header_sent) {
            s->h2c->parser.rest = s->h2c->frame_left;
        }

        c->error = 1;
        c->read->ready = 0;
        u->keepalive = 0;

    } else if (u->header_sent && s->h2c->frame_left
               && ngx_http_proxy_v2_need_window(s))
    {
        /* Ask the pipe for writable space after it recycles this batch. */
        c->read->ready = 1;
    }

    if (rc != NGX_AGAIN || u->pipe->read) {
        ngx_post_event(c->read, &ngx_posted_events);
    }

    if (pc->read->eof || pc->read->error) {
        return NGX_ERROR;
    }

    return (s->h2c->frame_left && !c->error) ? NGX_DONE : NGX_OK;
}


static void
ngx_http_proxy_v2_write_handler(ngx_event_t *wev)
{
    ngx_connection_t            *c, *pc;
    ngx_http_request_t          *r;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_stream_t  *stream;

    pc = wev->data;
    r = pc->data;
    stream = (ngx_http_proxy_v2_stream_t *) r->upstream->connection;
    h2c = stream->h2c;

    if (h2c->failed) {
        return;
    }

    if (!h2c->writing && (h2c->out || ngx_http_proxy_v2_write_pending(h2c))) {
        if (ngx_http_proxy_v2_send_output_queue(h2c) == NGX_ERROR) {
            ngx_http_proxy_v2_fail_connection(h2c);
            return;
        }
    }

    if (ngx_handle_write_event(wev, 0) != NGX_OK) {
        ngx_http_proxy_v2_fail_connection(h2c);
        return;
    }

    c = ngx_http_proxy_v2_next_writer(h2c);

    if (c && !c->error) {
        c->write->ready = wev->ready;
        c->write->error = wev->error;
        ngx_post_event(c->write, &ngx_posted_events);
    }
}


static ngx_inline ngx_uint_t
ngx_http_proxy_v2_write_pending(ngx_http_proxy_v2_conn_t *h2c)
{
    /* Output already submitted to the chain writer or buffered by SSL. */

    return h2c->writer.out || h2c->connection->buffered;
}


static ngx_connection_t *
ngx_http_proxy_v2_next_writer(ngx_http_proxy_v2_conn_t *h2c)
{
    ngx_queue_t                 *q;
    ngx_http_proxy_v2_stream_t  *s;

    /* A partial write must finish before another stream can write. */

    if (h2c->writing) {
        return h2c->writing;
    }

    if (ngx_http_proxy_v2_write_pending(h2c)) {
        return NULL;
    }

    /* Resume the first eligible stream.  Only DATA needs window credit. */

    for (q = ngx_queue_head(&h2c->waiting);
         q != ngx_queue_sentinel(&h2c->waiting);
         q = ngx_queue_next(q))
    {
        s = ngx_queue_data(q, ngx_http_proxy_v2_stream_t, queue);

        if (s->connection.error) {
            continue;
        }

        if (!s->header_sent || (s->send_window > 0 && h2c->send_window)) {
            return &s->connection;
        }
    }

    return NULL;
}


static ngx_int_t
ngx_http_proxy_v2_start_write(ngx_http_proxy_v2_stream_t *s)
{
    ngx_http_proxy_v2_conn_t  *h2c;

    h2c = s->h2c;

    if (s->queue.prev) {
        ngx_queue_remove(&s->queue);
        s->queue.prev = NULL;

    } else if (s->header_sent && s->in && !ngx_queue_empty(&h2c->waiting)) {
        /* Yield if ngx_output_chain() supplies another batch this turn. */
        ngx_post_event(h2c->connection->write, &ngx_posted_next_events);
        goto wait;
    }

    if (h2c->writing == &s->connection
        || (!h2c->writing && !ngx_http_proxy_v2_write_pending(h2c)))
    {
        return NGX_OK;
    }

    s->connection.write->ready = 0;

wait:

    ngx_queue_insert_tail(&h2c->waiting, &s->queue);
    return NGX_AGAIN;
}


static ssize_t
ngx_http_proxy_v2_recv_frame(ngx_connection_t *c, ngx_chain_t *cl, off_t limit)
{
    ssize_t                      n, size, len;
    ngx_buf_t                   *b;
    ngx_chain_t                 *ln;
    ngx_connection_t            *pc;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_stream_t  *s;

    s = (ngx_http_proxy_v2_stream_t *) c;
    h2c = s->h2c;
    pc = h2c->connection;
    b = &h2c->buffer;

    if (h2c->frame_left == 0) {
        c->read->ready = 0;
        return NGX_AGAIN;
    }

    if (b->pos != b->last) {
        size = ngx_min(b->last - b->pos, (ssize_t) h2c->frame_left);

        n = 0;

        for (ln = cl; ln && n < size; ln = ln->next) {
            len = ngx_min(ln->buf->end - ln->buf->last, size - n);
            ngx_memcpy(ln->buf->last, b->pos, len);
            b->pos += len;
            n += len;
        }

    } else {
        n = ngx_http_proxy_v2_recv_connection(h2c, cl);
    }

    if (n > 0) {
        h2c->frame_left -= n;
    }

    /* Leave the next frame in the connection buffer for the dispatcher. */

    c->read->ready = h2c->frame_left && ngx_http_proxy_v2_read_ready(h2c);
    c->read->eof = pc->read->eof && b->pos == b->last;
    c->read->error = pc->read->error && b->pos == b->last;

    return n;
}


/*
 * Read into the connection buffer.  If the stream supplied a chain,
 * fill it up to the frame boundary first and return only its byte count.
 */

static ssize_t
ngx_http_proxy_v2_recv_connection(ngx_http_proxy_v2_conn_t *h2c,
    ngx_chain_t *cl)
{
    size_t             left;
    ssize_t            n, size, len;
    ngx_buf_t         *b, last;
    ngx_chain_t        tail, cut, **ll, *saved;
    ngx_connection_t  *pc;

    pc = h2c->connection;
    b = &h2c->buffer;
    len = b->last - b->pos;

    if (len) {
        /* retain an incomplete frame header or control frame field */
        ngx_memmove(b->start, b->pos, len);
    }

    b->pos = b->start;
    b->last = b->start + len;
    tail.buf = b;
    tail.next = NULL;

    /* Never place bytes from the next frame in this stream's buffers. */

    left = h2c->frame_left;
    size = 0;

    for (ll = &cl; *ll; ll = &(*ll)->next) {
        size += (*ll)->buf->end - (*ll)->buf->last;
        if (left && size >= (ssize_t) left) {
            break;
        }
    }

    saved = *ll;

    if (saved) {
        last = *saved->buf;
        last.end -= size - left;
        cut.buf = &last;
        cut.next = &tail;
        *ll = &cut;
        size = left;

    } else {
        *ll = &tail;
    }

    n = pc->recv_chain(pc, cl, 0);
    *ll = saved;

    if (n > size) {
        b->last += n - size;
        if (size) {
            return size;
        }
    }

    return n;
}


static ngx_inline ngx_uint_t
ngx_http_proxy_v2_read_ready(ngx_http_proxy_v2_conn_t *h2c)
{
    return h2c->connection->read->ready || h2c->buffer.pos != h2c->buffer.last;
}


/*
 * The stream's recv methods signal that the request can accept more
 * input.  Only the connection reader consumes bytes from the socket
 * and the read-ahead buffer.
 */

static ngx_inline void
ngx_http_proxy_v2_resume_read(ngx_http_proxy_v2_stream_t *s)
{
    s->connection.read->ready = 0;

    if (ngx_http_proxy_v2_read_ready(s->h2c)) {
        ngx_post_event(s->h2c->connection->read, &ngx_posted_events);
    }
}


static ssize_t
ngx_http_proxy_v2_stream_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    ngx_http_proxy_v2_resume_read((ngx_http_proxy_v2_stream_t *) c);

    return NGX_AGAIN;
}


static ssize_t
ngx_http_proxy_v2_stream_recv_chain(ngx_connection_t *c, ngx_chain_t *cl,
    off_t limit)
{
    ngx_http_request_t          *r;
    ngx_http_proxy_v2_stream_t  *s;

    r = c->data;
    s = (ngx_http_proxy_v2_stream_t *) c;

    if (r->upstream->pipe->read) {
        /* let the pipe send and recycle the current batch first */
        return NGX_AGAIN;
    }

    ngx_http_proxy_v2_resume_read(s);

    if (ngx_http_proxy_v2_update_window(s, cl) != NGX_OK) {
        c->read->error = 1;
        return NGX_ERROR;
    }

    return NGX_AGAIN;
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

        *h2c->last_out = cl;
        h2c->last_out = &cl->next;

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

    off_t                        sent;
    ngx_int_t                    rc;
    ngx_http_upstream_t         *u;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_stream_t  *stream;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy output filter");

    u = r->upstream;
    stream = (ngx_http_proxy_v2_stream_t *) u->connection;
    h2c = stream->h2c;

    if (h2c->failed || u->connection->error) {
        return NGX_ERROR;
    }

    if (in) {
        if (ngx_chain_add_copy(h2c->connection->pool, &stream->in, in)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    rc = ngx_http_proxy_v2_start_write(stream);
    if (rc != NGX_OK) {
        return rc;
    }

    if (!stream->header_sent) {
        ngx_http_proxy_v2_queue_headers(stream);
    }

    /* Drain a partial write before scheduling another batch of DATA. */

    if (!h2c->writing && stream->in
        && ngx_http_proxy_v2_queue_data(stream) != NGX_OK)
    {
        goto failed;
    }

    h2c->writer.limit = u->writer.limit;
    sent = h2c->connection->sent;

    rc = ngx_http_proxy_v2_send_output_queue(h2c);

    u->connection->sent += h2c->connection->sent - sent;

    if (rc == NGX_ERROR) {
        goto failed;
    }

    /* Only a partial write reserves the writer for this stream. */

    h2c->writing = (rc == NGX_AGAIN) ? u->connection : NULL;

    if (stream->in) {
        rc = NGX_AGAIN;
    }

    u->connection->write->ready = h2c->connection->write->ready;

    if (ngx_handle_write_event(h2c->connection->write,
                               rc == NGX_AGAIN ? u->conf->send_lowat : 0)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (rc == NGX_AGAIN) {
        ngx_queue_insert_tail(&h2c->waiting, &stream->queue);
    }

    if (!h2c->writing && !ngx_queue_empty(&h2c->waiting)) {
        ngx_post_event(h2c->connection->write, &ngx_posted_next_events);
    }

    return rc;

failed:

    /* The output queue may contain an incomplete frame. */

    ngx_http_proxy_v2_fail_connection(h2c);
    return NGX_ERROR;
}


static void
ngx_http_proxy_v2_queue_headers(ngx_http_proxy_v2_stream_t *s)
{
    u_char                    *p;
    size_t                     len;
    ngx_buf_t                 *b;
    ngx_chain_t               *cl;
    ngx_http_proxy_v2_conn_t  *h2c;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, s->connection.log, 0,
                   "http proxy output header");

    h2c = s->h2c;
    cl = s->in;
    b = cl->buf;

    /*
     * Set the stream id in HEADERS and all CONTINUATION frames on each
     * attempt, since a retry can reuse this buffer on a different stream.
     */

    for (p = b->pos; p < b->last; /* void */) {
        len = ngx_http_v2_parse_length(ngx_http_v2_parse_uint32(p));
        p = ngx_http_v2_write_sid(p + 5, s->node.key);
        p += len;
    }

    s->in = cl->next;
    cl->next = NULL;

    *h2c->last_out = cl;
    h2c->last_out = &cl->next;

    s->header_sent = 1;
    s->output_closed = b->last_buf;
}


static ngx_int_t
ngx_http_proxy_v2_queue_data(ngx_http_proxy_v2_stream_t *s)
{
    off_t                       file_pos;
    u_char                     *pos, *start;
    size_t                      len, limit;
    ngx_buf_t                  *b;
    ngx_pool_t                 *pool;
    ngx_uint_t                  sid, next, last;
    ngx_chain_t                *in, *cl, *ln, **ll;
    ngx_http_proxy_v2_conn_t   *h2c;
    ngx_http_proxy_v2_frame_t  *f;

    sid = s->node.key;
    h2c = s->h2c;
    pool = h2c->connection->pool;
    ll = h2c->last_out;

    f = NULL;
    last = 0;

    limit = ngx_max(0, s->send_window);

    if (limit > h2c->send_window) {
        limit = h2c->send_window;
    }

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, s->connection.log, 0,
                   "http proxy output limit: %uz w:%z:%uz",
                   limit, s->send_window, h2c->send_window);

#if (NGX_SUPPRESS_WARN)
    file_pos = 0;
    pos = NULL;
    cl = NULL;
#endif

    in = s->in;

    while (in && limit > 0) {

        ngx_log_debug7(NGX_LOG_DEBUG_EVENT, s->connection.log, 0,
                       "http proxy output in  l:%d f:%d %p, pos %p, size: %z "
                       "file: %O, size: %O",
                       in->buf->last_buf,
                       in->buf->in_file,
                       in->buf->start, in->buf->pos,
                       in->buf->last - in->buf->pos,
                       in->buf->file_pos,
                       in->buf->file_last - in->buf->file_pos);

        if (ngx_buf_special(in->buf)) {
            goto next;
        }

        if (in->buf->in_file) {
            file_pos = in->buf->file_pos;

        } else {
            pos = in->buf->pos;
        }

        next = 0;

        do {

            cl = ngx_http_proxy_v2_get_buf(h2c);
            if (cl == NULL) {
                return NGX_ERROR;
            }

            b = cl->buf;

            f = (ngx_http_proxy_v2_frame_t *) b->last;
            b->last += sizeof(ngx_http_proxy_v2_frame_t);

            *ll = cl;
            ll = &cl->next;

            cl = ngx_chain_get_free_buf(pool, &h2c->free);
            if (cl == NULL) {
                return NGX_ERROR;
            }

            b = cl->buf;
            start = b->start;

            ngx_memcpy(b, in->buf, sizeof(ngx_buf_t));

            /*
             * restore b->start to preserve memory allocated in the buffer,
             * to reuse it later for headers and control frames
             */

            b->start = start;

            if (in->buf->in_file) {
                b->file_pos = file_pos;
                file_pos += ngx_min(NGX_HTTP_V2_DEFAULT_FRAME_SIZE, limit);

                if (file_pos >= in->buf->file_last) {
                    file_pos = in->buf->file_last;
                    next = 1;
                }

                b->file_last = file_pos;
                len = (ngx_uint_t) (file_pos - b->file_pos);

            } else {
                b->pos = pos;
                pos += ngx_min(NGX_HTTP_V2_DEFAULT_FRAME_SIZE, limit);

                if (pos >= in->buf->last) {
                    pos = in->buf->last;
                    next = 1;
                }

                b->last = pos;
                len = (ngx_uint_t) (pos - b->pos);
            }

            b->tag = (ngx_buf_tag_t) &ngx_http_proxy_v2_body_output_filter;
            b->shadow = in->buf;
            b->last_shadow = next;

            b->last_buf = 0;
            b->last_in_chain = 0;

            *ll = cl;
            ll = &cl->next;

            f->length_0 = (u_char) ((len >> 16) & 0xff);
            f->length_1 = (u_char) ((len >> 8) & 0xff);
            f->length_2 = (u_char) (len & 0xff);
            f->type = NGX_HTTP_V2_DATA_FRAME;
            f->flags = 0;
            f->stream_id_0 = (u_char) ((sid >> 24) & 0xff);
            f->stream_id_1 = (u_char) ((sid >> 16) & 0xff);
            f->stream_id_2 = (u_char) ((sid >> 8) & 0xff);
            f->stream_id_3 = (u_char) (sid & 0xff);

            limit -= len;
            s->send_window -= len;
            h2c->send_window -= len;

        } while (!next && limit > 0);

        if (!next) {
            /*
             * if the buffer wasn't fully sent due to flow control limits,
             * preserve position for future use
             */

            if (in->buf->in_file) {
                in->buf->file_pos = file_pos;

            } else {
                in->buf->pos = pos;
            }

            break;
        }

    next:

        if (in->buf->last_buf) {
            last = 1;
        }

        ln = in;
        in = in->next;

        ngx_free_chain(pool, ln);
    }

    s->in = in;

    if (last) {

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, s->connection.log, 0,
                       "http proxy output last");

        s->output_closed = 1;

        if (f) {
            f->flags |= NGX_HTTP_V2_END_STREAM_FLAG;

        } else {
            cl = ngx_http_proxy_v2_get_buf(h2c);
            if (cl == NULL) {
                return NGX_ERROR;
            }

            b = cl->buf;

            f = (ngx_http_proxy_v2_frame_t *) b->last;
            b->last += sizeof(ngx_http_proxy_v2_frame_t);

            f->length_0 = 0;
            f->length_1 = 0;
            f->length_2 = 0;
            f->type = NGX_HTTP_V2_DATA_FRAME;
            f->flags = NGX_HTTP_V2_END_STREAM_FLAG;
            f->stream_id_0 = (u_char) ((sid >> 24) & 0xff);
            f->stream_id_1 = (u_char) ((sid >> 16) & 0xff);
            f->stream_id_2 = (u_char) ((sid >> 8) & 0xff);
            f->stream_id_3 = (u_char) (sid & 0xff);

            *ll = cl;
            ll = &cl->next;
        }

        cl->buf->last_buf = 1;
    }

    *ll = NULL;
    h2c->last_out = ll;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_send_output_queue(ngx_http_proxy_v2_conn_t *h2c)
{
    ngx_int_t      rc;
    ngx_buf_t     *b;
    ngx_chain_t   *cl, *free;
    ngx_buf_tag_t  tag;

#if (NGX_DEBUG)

    for (cl = h2c->out; cl; cl = cl->next) {
        ngx_log_debug7(NGX_LOG_DEBUG_EVENT, h2c->connection->log, 0,
                       "http proxy output out l:%d f:%d %p, pos %p, size: %z "
                       "file: %O, size: %O",
                       cl->buf->last_buf,
                       cl->buf->in_file,
                       cl->buf->start, cl->buf->pos,
                       cl->buf->last - cl->buf->pos,
                       cl->buf->file_pos,
                       cl->buf->file_last - cl->buf->file_pos);
    }

#endif

    rc = ngx_chain_writer(&h2c->writer, h2c->out);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    free = h2c->free;
    tag = (ngx_buf_tag_t) &ngx_http_proxy_v2_body_output_filter;

    ngx_chain_update_chains(h2c->connection->pool, &h2c->free, &h2c->busy,
                            &h2c->out, tag);

    h2c->last_out = &h2c->out;

    /* mark original buffers as sent when the last shadow is recycled */

    for (cl = h2c->free; cl != free; cl = cl->next) {
        b = cl->buf;

        if (b->shadow) {
            if (b->last_shadow) {
                b->shadow->pos = b->shadow->last;
            }

            b->shadow = NULL;
        }
    }

    return rc;
}


static ngx_int_t
ngx_http_proxy_v2_process_header(ngx_http_request_t *r)
{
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

    ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http proxy response: %*xs%s, len: %uz",
                   (size_t) ngx_min(b->last - b->pos, 256),
                   b->pos, b->last - b->pos > 256 ? "..." : "",
                   b->last - b->pos);

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);
    umcf = ngx_http_get_module_main_conf(r, ngx_http_upstream_module);

#if (NGX_HTTP_CACHE)
    if (r->cached) {
        /* The cache supplies the entire header block in one call. */
        ngx_memzero(&cached, sizeof(ngx_http_proxy_v2_parser_t));
        parser = &cached;
        s = NULL;

    } else
#endif
    {
        if (u->connection == u->peer.connection) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream prematurely sent response");
            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        s = (ngx_http_proxy_v2_stream_t *) u->connection;
        parser = &s->h2c->parser;

        if (parser->state == ngx_http_proxy_v2_st_start) {
            /* After a 103 response, wait for the next dispatched frame. */
            return NGX_AGAIN;
        }

        if (parser->state == ngx_http_proxy_v2_st_header) {
            /* The dispatcher has decoded the header retained for caching. */
            if (b->last - b->pos < NGX_HTTP_V2_FRAME_HEADER_SIZE) {
                return NGX_AGAIN;
            }

            b->pos += NGX_HTTP_V2_FRAME_HEADER_SIZE;
        }
    }

    for ( ;; ) {

#if (NGX_HTTP_CACHE)
        if (s == NULL) {
            rc = ngx_http_proxy_v2_parse_frame(parser, b, r->connection->log);
            if (rc != NGX_OK) {
                return (rc == NGX_AGAIN) ? NGX_AGAIN
                                         : NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }

            if (parser->type == NGX_HTTP_V2_DATA_FRAME) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "upstream sent unexpected http2 frame: %d",
                              parser->type);
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }

            if (parser->type != NGX_HTTP_V2_HEADERS_FRAME
                && parser->type != NGX_HTTP_V2_CONTINUATION_FRAME)
            {
                if (ngx_http_proxy_v2_skip_frame(parser, b) == NGX_AGAIN) {
                    return NGX_AGAIN;
                }

                continue;
            }
        }
#endif

        /* headers */

        for ( ;; ) {

            rc = ngx_http_proxy_v2_parse_header(r, ctx, parser, b);

            if (rc == NGX_AGAIN) {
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
                    if (s && s->end_stream) {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "upstream prematurely closed stream");
                        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                    }

                    ctx->status = 0;
                    return NGX_HTTP_UPSTREAM_EARLY_HINTS;
                }

                if (s) {
                    s->done = s->end_stream;
                }

                return NGX_OK;
            }

            /* there was error while a header line parsing */

            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent invalid header");

            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        /* rc == NGX_AGAIN */

        if (s || parser->state != ngx_http_proxy_v2_st_start) {
            return NGX_AGAIN;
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

    if (s->end_stream) {

        if (s->length > 0) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream prematurely closed stream");
            return NGX_ERROR;
        }

        u->pipe->length = 0;

    } else {
        u->pipe->length = 1;

        if (s->h2c->parser.stream_id == s->node.key
            && s->h2c->parser.state == ngx_http_proxy_v2_st_header)
        {
            ngx_post_event(u->peer.connection->read, &ngx_posted_events);
        }
    }

    if (u->buffer.last == u->buffer.end) {
        /* No space for DATA in the response header buffer. */
        ngx_free_chain(u->pipe->pool, u->pipe->preread_bufs);
        u->pipe->preread_bufs = NULL;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_body_filter(ngx_event_pipe_t *p, ngx_buf_t *b)
{
    ngx_buf_t                   *buf;
    ngx_chain_t                 *cl;
    ngx_http_proxy_v2_stream_t  *s;

    if (b->pos == b->last) {
        return NGX_OK;
    }

    s = (ngx_http_proxy_v2_stream_t *) p->upstream;

    if (s->length != -1) {
        if (b->last - b->pos > s->length) {
            ngx_log_error(NGX_LOG_ERR, p->log, 0,
                          "upstream sent response body larger "
                          "than indicated content length");
            return NGX_ERROR;
        }

        s->length -= b->last - b->pos;
    }

    cl = ngx_chain_get_free_buf(p->pool, &p->free);
    if (cl == NULL) {
        return NGX_ERROR;
    }

    buf = cl->buf;
    *buf = *b;
    buf->shadow = b;
    buf->tag = p->tag;
    buf->last_shadow = 1;
    buf->recycled = 1;
    b->shadow = buf;

    if (p->in) {
        *p->last_in = cl;

    } else {
        p->in = cl;
    }

    p->last_in = &cl->next;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_process_trailers(ngx_http_request_t *r,
    ngx_http_proxy_v2_stream_t *s)
{
    ngx_int_t                  rc;
    ngx_table_elt_t           *h;
    ngx_http_proxy_v2_ctx_t   *ctx;
    ngx_http_proxy_v2_conn_t  *h2c;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_v2_module);
    h2c = s->h2c;

    for ( ;; ) {
        rc = ngx_http_proxy_v2_parse_header(r, ctx, &h2c->parser, &h2c->buffer);

        if (rc == NGX_AGAIN) {
            return (h2c->parser.state == ngx_http_proxy_v2_st_start)
                   ? NGX_OK : NGX_AGAIN;
        }

        if (rc == NGX_HTTP_PARSE_HEADER_DONE) {
            if (s->end_stream) {
                return NGX_OK;
            }

            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent trailer without end stream flag");
            return NGX_ABORT;
        }

        if (rc != NGX_OK || (ctx->name.len && ctx->name.data[0] == ':')) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "upstream sent invalid trailer");
            return NGX_ABORT;
        }

        h = ngx_list_push(&r->upstream->headers_in.trailers);
        if (h == NULL) {
            return NGX_ABORT;
        }

        h->key = ctx->name;
        h->value = ctx->value;
        h->lowcase_key = h->key.data;
        h->hash = ngx_hash_key(h->key.data, h->key.len);
    }
}


static ngx_int_t
ngx_http_proxy_v2_process_control_frame(ngx_http_proxy_v2_conn_t *h2c,
    ngx_http_proxy_v2_stream_t *s)
{
    ngx_int_t           rc;
    ngx_buf_t          *b;
    ngx_connection_t   *c;
    ngx_rbtree_node_t  *node;

    c = h2c->connection;
    b = &h2c->buffer;

    switch (h2c->parser.type) {

    case NGX_HTTP_V2_RST_STREAM_FRAME:

        if (h2c->parser.stream_id == 0) {
            return NGX_ERROR;
        }

        rc = ngx_http_proxy_v2_parse_rst_stream(&h2c->parser, b, c->log);

        if (rc == NGX_OK && s) {
            if (s->rst || h2c->parser.error || !s->done) {
                ngx_http_proxy_v2_fail_stream(s);
            }

            s->rst = 1;
        }

        return rc;

    case NGX_HTTP_V2_GOAWAY_FRAME:

        rc = ngx_http_proxy_v2_parse_goaway(h2c, b, c->log);
        if (rc != NGX_OK) {
            return rc;
        }

        h2c->goaway = 1;

        /* the peer will not process streams above the last stream id */

        for (node = ngx_rbtree_min(h2c->streams.root, &h2c->sentinel);
             node;
             node = ngx_rbtree_next(&h2c->streams, node))
        {
            if (node->key > h2c->last_stream_id) {
                s = ngx_rbtree_data(node, ngx_http_proxy_v2_stream_t, node);
                ngx_http_proxy_v2_fail_stream(s);
            }
        }

        return NGX_OK;

    case NGX_HTTP_V2_WINDOW_UPDATE_FRAME:

        if (h2c->parser.stream_id && s == NULL) {
            return ngx_http_proxy_v2_skip_frame(&h2c->parser, b);
        }

        rc = ngx_http_proxy_v2_parse_window_update(h2c, s, b);
        break;

    case NGX_HTTP_V2_SETTINGS_FRAME:
        rc = ngx_http_proxy_v2_parse_settings(h2c, b);
        break;

    case NGX_HTTP_V2_PING_FRAME:
        return ngx_http_proxy_v2_parse_ping(h2c, b);

    case NGX_HTTP_V2_PUSH_PROMISE_FRAME:
        ngx_log_error(NGX_LOG_ERR, c->log, 0,
                      "upstream sent unexpected push promise frame");
        return NGX_ERROR;

    default:
        return ngx_http_proxy_v2_skip_frame(&h2c->parser, b);
    }

    if (rc == NGX_OK) {
        ngx_post_event(c->write, &ngx_posted_events);
    }

    return rc;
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
        return NGX_ERROR;
    }

    /* A header block cannot be interleaved with other frames. */

    if ((parser->type == NGX_HTTP_V2_CONTINUATION_FRAME) != parser->continuation
        || (parser->continuation && sid != parser->stream_id))
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "upstream sent unexpected http2 frame: %d", parser->type);
        return NGX_ERROR;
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
    parser->frame_state = 0;
    parser->padding = 0;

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
        parser->state = ngx_http_proxy_v2_st_payload;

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

        state = sw_fragment;
        parser->frame_state = state;
    }

    if (parser->rest > parser->padding) {
        rc = ngx_http_proxy_v2_parse_fragment(r, ctx, parser, b);
        if (rc != NGX_DONE) {
            return rc;
        }
    }

    if (ngx_http_proxy_v2_skip_frame(parser, b) == NGX_AGAIN
        || parser->continuation)
    {
        return NGX_AGAIN;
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
ngx_http_proxy_v2_parse_goaway(ngx_http_proxy_v2_conn_t *h2c, ngx_buf_t *b,
    ngx_log_t *log)
{
    u_char                       ch, *p, *last;
    ngx_http_proxy_v2_parser_t  *parser;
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

    parser = &h2c->parser;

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
            h2c->last_stream_id = (ch & 0x7f) << 24;
            state = sw_last_stream_id_2;
            break;

        case sw_last_stream_id_2:
            h2c->last_stream_id |= ch << 16;
            state = sw_last_stream_id_3;
            break;

        case sw_last_stream_id_3:
            h2c->last_stream_id |= ch << 8;
            state = sw_last_stream_id_4;
            break;

        case sw_last_stream_id_4:
            h2c->last_stream_id |= ch;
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
                   parser->error, h2c->last_stream_id);

    parser->state = ngx_http_proxy_v2_st_start;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_window_update(ngx_http_proxy_v2_conn_t *h2c,
    ngx_http_proxy_v2_stream_t *s, ngx_buf_t *b)
{
    u_char                       ch, *p, *last;
    ngx_log_t                   *log;
    ngx_http_proxy_v2_parser_t  *parser;
    enum {
        sw_start = 0,
        sw_size_2,
        sw_size_3,
        sw_size_4
    } state;

    log = h2c->connection->log;
    parser = &h2c->parser;

    if (b->last - b->pos < (ssize_t) parser->rest) {
        last = b->last;

    } else {
        last = b->pos + parser->rest;
    }

    state = parser->frame_state;

    if (state == sw_start) {
        if (parser->rest != 4) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent window update frame "
                          "with invalid length: %uz",
                          parser->rest);
            return NGX_ERROR;
        }
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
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

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                   "http proxy window update: %ui", parser->window_update);

    if (parser->window_update == 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "upstream sent zero window update");
        return NGX_ERROR;
    }

    if (parser->stream_id) {

        if (parser->window_update > (size_t) NGX_HTTP_V2_MAX_WINDOW
                                    - s->send_window)
        {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent too large window update");
            return NGX_ERROR;
        }

        s->send_window += parser->window_update;

    } else {

        if (parser->window_update > NGX_HTTP_V2_MAX_WINDOW - h2c->send_window) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent too large window update");
            return NGX_ERROR;
        }

        h2c->send_window += parser->window_update;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_v2_parse_settings(ngx_http_proxy_v2_conn_t *h2c, ngx_buf_t *b)
{
    u_char                       ch, *p, *last;
    ngx_log_t                   *log;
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

    log = h2c->connection->log;
    parser = &h2c->parser;

    if (b->last - b->pos < (ssize_t) parser->rest) {
        last = b->last;

    } else {
        last = b->pos + parser->rest;
    }

    state = parser->frame_state;

    if (state == sw_start) {

        if (parser->stream_id) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent settings frame "
                          "with non-zero stream id: %ui",
                          parser->stream_id);
            return NGX_ERROR;
        }

        if (parser->flags & NGX_HTTP_V2_ACK_FLAG) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, log, 0,
                           "http proxy settings ack");

            if (parser->rest != 0) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                              "upstream sent settings frame "
                              "with ack flag and non-zero length: %uz",
                              parser->rest);
                return NGX_ERROR;
            }

            parser->state = ngx_http_proxy_v2_st_start;

            return NGX_OK;
        }

        if (parser->rest % 6 != 0) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent settings frame "
                          "with invalid length: %uz",
                          parser->rest);
            return NGX_ERROR;
        }

        if (h2c->free == NULL && h2c->settings++ > 1000) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent too many settings frames");
            return NGX_ERROR;
        }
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

            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                           "http proxy setting: %ui %ui",
                           parser->setting_id, parser->setting_value);

            switch (parser->setting_id) {

            case 0x03:  /* SETTINGS_MAX_CONCURRENT_STREAMS */
                h2c->max_streams = parser->setting_value;
                break;

            case 0x04:  /* SETTINGS_INITIAL_WINDOW_SIZE */
                if (ngx_http_proxy_v2_adjust_windows(h2c, parser->setting_value)
                    != NGX_OK)
                {
                    return NGX_ERROR;
                }
                break;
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
ngx_http_proxy_v2_parse_ping(ngx_http_proxy_v2_conn_t *h2c, ngx_buf_t *b)
{
    u_char                       ch, *p, *last;
    ngx_log_t                   *log;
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

    log = h2c->connection->log;
    parser = &h2c->parser;

    if (b->last - b->pos < (ssize_t) parser->rest) {
        last = b->last;

    } else {
        last = b->pos + parser->rest;
    }

    state = parser->frame_state;

    if (state == sw_start) {

        if (parser->stream_id) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent ping frame "
                          "with non-zero stream id: %ui",
                          parser->stream_id);
            return NGX_ERROR;
        }

        if (parser->rest != 8) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent ping frame "
                          "with invalid length: %uz",
                          parser->rest);
            return NGX_ERROR;
        }

        if (parser->flags & NGX_HTTP_V2_ACK_FLAG) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent ping frame with ack flag");
            return NGX_ERROR;
        }

        if (h2c->free == NULL && h2c->pings++ > 1000) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "upstream sent too many ping frames");
            return NGX_ERROR;
        }
    }

    for (p = b->pos; p < last; p++) {
        ch = *p;

#if 0
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                       "http proxy ping byte: %02Xd s:%d", ch, state);
#endif

        if (state < sw_data_8) {
            parser->ping_data[state] = ch;
            state++;

        } else {
            parser->ping_data[7] = ch;
            state = sw_start;

            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, log, 0,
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

    return ngx_http_proxy_v2_send_ping_ack(h2c, parser->ping_data);
}


static ngx_int_t
ngx_http_proxy_v2_send_settings_ack(ngx_http_proxy_v2_conn_t *h2c)
{
    u_char  *p;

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


static ngx_inline ngx_uint_t
ngx_http_proxy_v2_need_window(ngx_http_proxy_v2_stream_t *s)
{
    return !s->done && !s->end_stream && s->recv_window <= s->recv_threshold;
}


static ngx_int_t
ngx_http_proxy_v2_update_window(ngx_http_proxy_v2_stream_t *s, ngx_chain_t *cl)
{
    size_t                       window;
    ngx_http_request_t          *r;
    ngx_http_proxy_v2_conn_t    *h2c;
    ngx_http_proxy_v2_parser_t  *parser;

    if (!ngx_http_proxy_v2_need_window(s)) {
        return NGX_OK;
    }

    r = s->connection.data;
    h2c = s->h2c;
    parser = &h2c->parser;

    window = ngx_event_pipe_read_capacity(r->upstream->pipe, cl,
                                          NGX_HTTP_V2_MAX_WINDOW);

    /* the entire DATA payload was charged when its frame header arrived */

    if (parser->state == ngx_http_proxy_v2_st_payload
        && parser->stream_id == s->node.key
        && parser->type == NGX_HTTP_V2_DATA_FRAME)
    {
        if ((parser->flags & NGX_HTTP_V2_END_STREAM_FLAG)
            || window <= parser->rest)
        {
            return NGX_OK;
        }

        window -= parser->rest;
    }

    /* avoid small increments when most buffers are still busy */

    if (window == 0 || s->recv_window > window / 2) {
        return NGX_OK;
    }

    if (ngx_http_proxy_v2_send_window_update(h2c, s->node.key,
                                             window - s->recv_window)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    s->recv_window = window;
    s->recv_threshold = window / 2;
    ngx_post_event(h2c->connection->write, &ngx_posted_events);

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


/* Reserve the payload for the caller to fill before scheduling a write. */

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

    *h2c->last_out = cl;
    h2c->last_out = &cl->next;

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
ngx_http_proxy_v2_get_connection(ngx_http_request_t *r)
{
    ngx_connection_t          *c;
    ngx_pool_cleanup_t        *cln;
    ngx_http_proxy_v2_conn_t  *h2c;

    c = r->upstream->peer.connection;

    if (r->upstream->peer.cached) {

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
    h2c->writer.connection = c;
    h2c->writer.pool = c->pool;
    h2c->writer.last = &h2c->writer.out;

    h2c->last_out = &h2c->out;

    h2c->init_send_window = NGX_HTTP_V2_DEFAULT_WINDOW;
    h2c->send_window = NGX_HTTP_V2_DEFAULT_WINDOW;
    h2c->recv_window = NGX_HTTP_V2_MAX_WINDOW;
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
