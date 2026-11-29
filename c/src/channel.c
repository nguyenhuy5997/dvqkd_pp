#include "channel.h"

#include <stdlib.h>
#include <string.h>

#include "crypto.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef int socklen_t;
#define SK(x) ((SOCKET)(x))
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#define SK(x) ((int)(x))
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0   /* Windows has no SIGPIPE */
#endif

const char *DIR_NAME[2] = {"A2B", "B2A"};

/* ---------------- authentication key store ---------------- */

void auth_init(AuthState *a, const uint8_t *seed, size_t n) {
    memset(a, 0, sizeof *a);
    if (n < 16 + 2 * TAG_BYTES) die("auth seed too short (%zu bytes)", n);
    a->r = mod_p(u128_from_le(seed, 16));
    if (!a->r) a->r = 1;
    size_t half = (n - 16) / 2;
    buf_put(&a->pool[A2B], seed + 16, half);
    buf_put(&a->pool[B2A], seed + 16 + half, half);
}

u128 auth_take(AuthState *a, int dir) {
    size_t p = a->ptr[dir];
    Buf *b = &a->pool[dir];
    if (p + TAG_BYTES > b->len) die("out of authentication key in direction %s: reload the initial key", DIR_NAME[dir]);
    u128 s = u128_from_le(b->d + p, TAG_BYTES);
    memset(b->d + p, 0, TAG_BYTES);   /* wipe used key material */
    a->ptr[dir] = p + TAG_BYTES;
    a->used_total[dir] += TAG_BYTES;
    return mod_p(s);
}

size_t auth_remaining(const AuthState *a, int dir) { return a->pool[dir].len - a->ptr[dir]; }

void auth_refill(AuthState *a, int dir, const uint8_t *data, size_t n) { buf_put(&a->pool[dir], data, n); }

/* ---------------- sockets ---------------- */

void net_init(void) {
#ifdef _WIN32
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w)) die("WSAStartup failed");
#endif
}

void net_close(intptr_t s) {
#ifdef _WIN32
    closesocket((SOCKET)s);
#else
    close(SK(s));
#endif
}

static void set_nodelay(intptr_t s) {
    int one = 1;
    setsockopt(SK(s), IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
}

static void sleep_s(double t) {
#ifdef _WIN32
    Sleep((DWORD)(t * 1000));
#else
    struct timespec ts = {(time_t)t, (long)((t - (double)(time_t)t) * 1e9)};
    nanosleep(&ts, NULL);
#endif
}

intptr_t net_listen_accept(const char *bind_host, int port) {
    intptr_t srv = (intptr_t)socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) die("socket() failed");
    int one = 1;
    setsockopt(SK(srv), SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, bind_host, &a.sin_addr) != 1) die("invalid bind address %s", bind_host);
    if (bind(SK(srv), (struct sockaddr *)&a, sizeof a)) die("cannot bind %s:%d", bind_host, port);
    if (listen(SK(srv), 1)) die("listen() failed");
    intptr_t s = (intptr_t)accept(SK(srv), NULL, NULL);
    if (s < 0) die("accept() failed");
    net_close(srv);
    set_nodelay(s);
    return s;
}

intptr_t net_connect_retry(const char *host, int port, int tries, double delay_s) {
    char ps[16];
    snprintf(ps, sizeof ps, "%d", port);
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, ps, &hints, &res)) die("cannot resolve %s", host);
    for (int i = 0; i < tries; i++) {
        intptr_t s = (intptr_t)socket(AF_INET, SOCK_STREAM, 0);
        if (s >= 0 && connect(SK(s), res->ai_addr, (socklen_t)res->ai_addrlen) == 0) {
            freeaddrinfo(res);
            set_nodelay(s);
            return s;
        }
        if (s >= 0) net_close(s);
        sleep_s(delay_s);
    }
    die("cannot connect to %s:%d", host, port);
    return -1;
}

static void send_all(intptr_t s, const uint8_t *d, size_t n) {
    while (n) {
        int chunk = n > (1u << 20) ? (1 << 20) : (int)n;
        int r = send(SK(s), (const char *)d, chunk, MSG_NOSIGNAL);
        if (r <= 0) die("send() failed: peer closed the connection");
        d += r;
        n -= (size_t)r;
    }
}

static void recv_all(intptr_t s, uint8_t *d, size_t n) {
    while (n) {
        int chunk = n > (1u << 20) ? (1 << 20) : (int)n;
        int r = recv(SK(s), (char *)d, chunk, 0);
        if (r <= 0) die("peer closed the connection");
        d += r;
        n -= (size_t)r;
    }
}

/* ---------------- framing ---------------- */

void ch_init(Channel *c, intptr_t sock, char me, AuthState *auth) {
    memset(c, 0, sizeof *c);
    if (me != 'A' && me != 'B') die("channel side must be A or B");
    c->sock = sock;
    c->me = me;
    c->auth = auth;
    c->tx_dir = me == 'A' ? A2B : B2A;
    c->rx_dir = me == 'A' ? B2A : A2B;
}

static void stat_add(Channel *c, const char *type, size_t bytes) {
    for (int i = 0; i < c->nstats; i++)
        if (!strcmp(c->stats[i].type, type)) {
            c->stats[i].msgs++;
            c->stats[i].bytes += (int64_t)bytes;
            return;
        }
    if (c->nstats == (int)(sizeof c->stats / sizeof c->stats[0])) return;
    MsgStat *m = &c->stats[c->nstats++];
    snprintf(m->type, sizeof m->type, "%s", type);
    m->msgs = 1;
    m->bytes = (int64_t)bytes;
}

static void put_u32(Buf *b, uint32_t v) {
    uint8_t t[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    buf_put(b, t, 4);
}

static uint32_t get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

void ch_send(Channel *c, const char *type, int64_t block, const char *meta_json, const Blob *blobs, int nblobs) {
    Buf h = {0};
    sb_printf(&h, "{\"type\":");
    sb_str(&h, type);
    sb_printf(&h, ",\"from\":\"%c\",\"seq\":%lld,\"block\":%lld,\"meta\":%s,\"blobs\":[", c->me, (long long)c->seq_tx,
              (long long)block, meta_json ? meta_json : "{}");
    for (int i = 0; i < nblobs; i++) {
        sb_printf(&h, "%s[", i ? "," : "");
        sb_str(&h, blobs[i].name);
        sb_printf(&h, ",%zu]", blobs[i].len);
    }
    sb_printf(&h, "]}");

    Buf pl = {0};
    put_u32(&pl, (uint32_t)h.len);
    buf_put(&pl, h.d, h.len);
    for (int i = 0; i < nblobs; i++) buf_put(&pl, blobs[i].data, blobs[i].len);
    if (pl.len > 0xFFFFFFFFu) die("message too large");

    u128 tag = add_p(polyhash(c->auth->r, pl.d, pl.len), auth_take(c->auth, c->tx_dir));
    uint8_t tb[16], lb[4];
    u128_to_le(tag, tb);
    uint32_t plen = (uint32_t)pl.len;
    lb[0] = (uint8_t)plen; lb[1] = (uint8_t)(plen >> 8); lb[2] = (uint8_t)(plen >> 16); lb[3] = (uint8_t)(plen >> 24);
    send_all(c->sock, lb, 4);
    send_all(c->sock, pl.d, pl.len);
    send_all(c->sock, tb, 16);
    c->seq_tx++;
    stat_add(c, type, 4 + pl.len + TAG_BYTES);
    buf_free(&h);
    buf_free(&pl);
}

void ch_recv(Channel *c, const char *expect, Msg *m) {
    memset(m, 0, sizeof *m);
    double t0 = now_s();
    uint8_t lb[4], tb[16];
    recv_all(c->sock, lb, 4);
    uint32_t plen = get_u32(lb);
    if (plen < 4) die("malformed frame");
    m->payload = xmalloc(plen);
    recv_all(c->sock, m->payload, plen);
    recv_all(c->sock, tb, 16);
    c->wait_s += now_s() - t0;

    u128 want = add_p(polyhash(c->auth->r, m->payload, plen), auth_take(c->auth, c->rx_dir));
    uint8_t wb[16];
    u128_to_le(want, wb);
    unsigned diff = 0;
    for (int i = 0; i < 16; i++) diff |= (unsigned)(wb[i] ^ tb[i]);   /* constant time */
    if (diff) die("authentication tag mismatch: message modified or forged");

    uint32_t hlen = get_u32(m->payload);
    if ((size_t)hlen + 4 > plen) die("malformed header length");
    m->header = json_parse((const char *)m->payload + 4, hlen);
    const char *from = jstr(jreq(m->header, "from"));
    if (jint(jreq(m->header, "seq")) != c->seq_rx || from[0] == c->me)
        die("bad message sequence number (replayed or lost message)");
    c->seq_rx++;
    const char *type = jstr(jreq(m->header, "type"));
    m->meta = jreq(m->header, "meta");
    JVal *bl = jreq(m->header, "blobs");
    size_t off = 4 + hlen;
    for (size_t i = 0; i < bl->n; i++) {
        if (m->nblobs == (int)(sizeof m->blobs / sizeof m->blobs[0])) die("too many blobs");
        JVal *e = bl->v[i];
        if (e->t != J_ARR || e->n != 2) die("malformed blob entry");
        size_t ln = (size_t)jint(e->v[1]);
        if (off + ln > plen) die("blob exceeds payload");
        m->blobs[m->nblobs++] = (Blob){jstr(e->v[0]), m->payload + off, ln};
        off += ln;
    }
    if (expect && strcmp(type, expect)) die("expected message %s but received %s", expect, type);
    stat_add(c, type, 4 + (size_t)plen + TAG_BYTES);
}

const Blob *msg_blob(const Msg *m, const char *name) {
    for (int i = 0; i < m->nblobs; i++)
        if (!strcmp(m->blobs[i].name, name)) return &m->blobs[i];
    die("message has no blob \"%s\"", name);
    return NULL;
}

void msg_free(Msg *m) {
    json_free(m->header);
    free(m->payload);
    memset(m, 0, sizeof *m);
}
