/* Authenticated classical channel over TCP (port of qkdpp/channel.py). Wire-compatible with the Python side.
 *
 * Frame   : [u32 LE payload length][payload][16-byte tag]
 * Payload : [u32 LE header length][header JSON][binary blobs, concatenated]
 * Header  : {"type","from","seq","block","meta","blobs":[[name,len],...]}
 * Wegman-Carter: tag = (polyhash_r(payload) + s) mod p, r reusable secret, s = 16 fresh OTP bytes per message,
 * taken from a separate pool per direction (A2B / B2A). The tag is checked BEFORE the JSON is parsed.
 */
#ifndef QKD_CHANNEL_H
#define QKD_CHANNEL_H

#include <stddef.h>
#include <stdint.h>

#include "json.h"
#include "util.h"

enum { A2B = 0, B2A = 1 };
extern const char *DIR_NAME[2];

typedef struct {
    u128 r;
    Buf pool[2];
    size_t ptr[2];
    int64_t used_total[2];
} AuthState;

void auth_init(AuthState *a, const uint8_t *seed, size_t n);
u128 auth_take(AuthState *a, int dir);
size_t auth_remaining(const AuthState *a, int dir);
void auth_refill(AuthState *a, int dir, const uint8_t *data, size_t n);

typedef struct {
    const char *name;
    const uint8_t *data;
    size_t len;
} Blob;

typedef struct {
    char type[24];
    int64_t msgs, bytes;
} MsgStat;

typedef struct {
    intptr_t sock;
    char me;   /* 'A' or 'B' */
    AuthState *auth;
    int tx_dir, rx_dir;
    int64_t seq_tx, seq_rx;
    MsgStat stats[32];
    int nstats;
    double wait_s;
} Channel;

/* received message: owns its payload; blobs point into it */
typedef struct {
    uint8_t *payload;
    JVal *header;
    JVal *meta;
    Blob blobs[8];
    int nblobs;
} Msg;

void net_init(void);
intptr_t net_listen_accept(const char *bind_host, int port);
intptr_t net_connect_retry(const char *host, int port, int tries, double delay_s);
void net_close(intptr_t s);

void ch_init(Channel *c, intptr_t sock, char me, AuthState *auth);
/* meta_json: JSON object text, e.g. "{\"n\":5}" (NULL = {}) */
void ch_send(Channel *c, const char *type, int64_t block, const char *meta_json, const Blob *blobs, int nblobs);
void ch_recv(Channel *c, const char *expect, Msg *m);   /* die() on auth/sequence/type errors */
const Blob *msg_blob(const Msg *m, const char *name);
void msg_free(Msg *m);

#endif
