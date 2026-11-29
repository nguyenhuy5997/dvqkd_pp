#include "json.h"

#include <math.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *p, *end;
} P;

static void ws(P *s) {
    while (s->p < s->end && (*s->p == ' ' || *s->p == '\n' || *s->p == '\r' || *s->p == '\t')) s->p++;
}

static int lit(P *s, const char *w) {
    size_t n = strlen(w);
    if ((size_t)(s->end - s->p) >= n && !memcmp(s->p, w, n)) {
        s->p += n;
        return 1;
    }
    return 0;
}

static JVal *newv(JType t) {
    JVal *v = xcalloc(1, sizeof *v);
    v->t = t;
    return v;
}

static void put_utf8(Buf *b, unsigned cp) {
    uint8_t c[4];
    size_t n;
    if (cp < 0x80) { c[0] = (uint8_t)cp; n = 1; }
    else if (cp < 0x800) { c[0] = (uint8_t)(0xC0 | cp >> 6); c[1] = (uint8_t)(0x80 | (cp & 63)); n = 2; }
    else { c[0] = (uint8_t)(0xE0 | cp >> 12); c[1] = (uint8_t)(0x80 | ((cp >> 6) & 63)); c[2] = (uint8_t)(0x80 | (cp & 63)); n = 3; }
    buf_put(b, c, n);
}

static char *pstr(P *s) {
    if (s->p >= s->end || *s->p != '"') die("JSON: expected string");
    s->p++;
    Buf b = {0};
    while (s->p < s->end && *s->p != '"') {
        char c = *s->p++;
        if (c != '\\') {
            buf_put(&b, &c, 1);
            continue;
        }
        if (s->p >= s->end) break;
        c = *s->p++;
        switch (c) {
        case 'n': c = '\n'; buf_put(&b, &c, 1); break;
        case 't': c = '\t'; buf_put(&b, &c, 1); break;
        case 'r': c = '\r'; buf_put(&b, &c, 1); break;
        case 'b': c = '\b'; buf_put(&b, &c, 1); break;
        case 'f': c = '\f'; buf_put(&b, &c, 1); break;
        case 'u': {
            if (s->end - s->p < 4) die("JSON: truncated \\u escape");
            char h[5] = {s->p[0], s->p[1], s->p[2], s->p[3], 0};
            s->p += 4;
            put_utf8(&b, (unsigned)strtoul(h, NULL, 16));
            break;
        }
        default: buf_put(&b, &c, 1);
        }
    }
    if (s->p >= s->end) die("JSON: unterminated string");
    s->p++;
    buf_put(&b, "", 1);
    return (char *)b.d;
}

static JVal *pval(P *s, int depth);

static void push(JVal *v, char *key, JVal *x) {
    v->v = xrealloc(v->v, (v->n + 1) * sizeof *v->v);
    if (v->t == J_OBJ) {
        v->keys = xrealloc(v->keys, (v->n + 1) * sizeof *v->keys);
        v->keys[v->n] = key;
    }
    v->v[v->n++] = x;
}

static JVal *pval(P *s, int depth) {
    if (depth > 64) die("JSON: nesting too deep");
    ws(s);
    if (s->p >= s->end) die("JSON: unexpected end of input");
    char c = *s->p;
    if (c == '{') {
        JVal *v = newv(J_OBJ);
        s->p++;
        ws(s);
        if (s->p < s->end && *s->p == '}') { s->p++; return v; }
        for (;;) {
            ws(s);
            char *k = pstr(s);
            ws(s);
            if (s->p >= s->end || *s->p != ':') die("JSON: expected ':'");
            s->p++;
            push(v, k, pval(s, depth + 1));
            ws(s);
            if (s->p < s->end && *s->p == ',') { s->p++; continue; }
            if (s->p < s->end && *s->p == '}') { s->p++; return v; }
            die("JSON: expected ',' or '}'");
        }
    }
    if (c == '[') {
        JVal *v = newv(J_ARR);
        s->p++;
        ws(s);
        if (s->p < s->end && *s->p == ']') { s->p++; return v; }
        for (;;) {
            push(v, NULL, pval(s, depth + 1));
            ws(s);
            if (s->p < s->end && *s->p == ',') { s->p++; continue; }
            if (s->p < s->end && *s->p == ']') { s->p++; return v; }
            die("JSON: expected ',' or ']'");
        }
    }
    if (c == '"') {
        JVal *v = newv(J_STR);
        v->s = pstr(s);
        return v;
    }
    if (lit(s, "true")) { JVal *v = newv(J_BOOL); v->b = 1; return v; }
    if (lit(s, "false")) return newv(J_BOOL);
    if (lit(s, "null")) return newv(J_NULL);
    if (lit(s, "NaN")) { JVal *v = newv(J_NUM); v->num = NAN; return v; }
    if (lit(s, "Infinity")) { JVal *v = newv(J_NUM); v->num = INFINITY; return v; }
    if (lit(s, "-Infinity")) { JVal *v = newv(J_NUM); v->num = -INFINITY; return v; }
    /* number */
    const char *st = s->p;
    int isf = 0;
    while (s->p < s->end && *s->p && strchr("+-0123456789.eE", *s->p)) {
        if (strchr(".eE", *s->p)) isf = 1;
        s->p++;
    }
    if (s->p == st) die("JSON: unexpected character '%c'", c);
    char tmp[64];
    size_t n = (size_t)(s->p - st);
    if (n >= sizeof tmp) die("JSON: number too long");
    memcpy(tmp, st, n);
    tmp[n] = 0;
    JVal *v = newv(J_NUM);
    v->num = strtod(tmp, NULL);
    if (!isf) {
        v->is_int = 1;
        v->i = strtoll(tmp, NULL, 10);
    }
    return v;
}

JVal *json_parse(const char *txt, size_t len) {
    P s = {txt, txt + len};
    JVal *v = pval(&s, 0);
    ws(&s);
    if (s.p != s.end) die("JSON: trailing data after value");
    return v;
}

void json_free(JVal *v) {
    if (!v) return;
    for (size_t i = 0; i < v->n; i++) {
        json_free(v->v[i]);
        if (v->keys) free(v->keys[i]);
    }
    free(v->v);
    free(v->keys);
    free(v->s);
    free(v);
}

JVal *jget(const JVal *o, const char *key) {
    if (!o || o->t != J_OBJ) return NULL;
    for (size_t i = 0; i < o->n; i++)
        if (!strcmp(o->keys[i], key)) return o->v[i];
    return NULL;
}

JVal *jreq(const JVal *o, const char *key) {
    JVal *v = jget(o, key);
    if (!v) die("JSON: missing field \"%s\"", key);
    return v;
}

int64_t jint(const JVal *v) {
    if (!v || v->t != J_NUM) die("JSON: expected integer");
    return v->is_int ? v->i : (int64_t)v->num;
}

double jnum(const JVal *v) {
    if (!v || v->t != J_NUM) die("JSON: expected number");
    return v->num;
}

int jbool(const JVal *v) {
    if (!v || v->t != J_BOOL) die("JSON: expected true/false");
    return v->b;
}

const char *jstr(const JVal *v) {
    if (!v || v->t != J_STR) die("JSON: expected string");
    return v->s;
}

void sb_printf(Buf *b, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    buf_reserve(b, (size_t)n + 1);
    vsnprintf((char *)b->d + b->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)n;
}

void sb_str(Buf *b, const char *s) {
    buf_put(b, "\"", 1);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') sb_printf(b, "\\%c", c);
        else if (c < 0x20) sb_printf(b, "\\u%04x", c);
        else buf_put(b, &c, 1);
    }
    buf_put(b, "\"", 1);
}

void sb_double(Buf *b, double x) {
    if (isnan(x)) sb_printf(b, "NaN");
    else if (isinf(x)) sb_printf(b, x > 0 ? "Infinity" : "-Infinity");
    else sb_printf(b, "%.17g", x);
}

const char *sb_cstr(Buf *b) {
    buf_reserve(b, 1);
    b->d[b->len] = 0;
    return (const char *)b->d;
}
