/* Minimal JSON: parses message headers / config.json, plus a simple JSON string builder. */
#ifndef QKD_JSON_H
#define QKD_JSON_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } JType;

typedef struct JVal {
    JType t;
    int b;            /* J_BOOL */
    double num;       /* J_NUM */
    int64_t i;        /* J_NUM: integer value when is_int */
    int is_int;
    char *s;          /* J_STR */
    size_t n;         /* number of items in J_ARR / J_OBJ */
    char **keys;      /* J_OBJ */
    struct JVal **v;  /* J_ARR / J_OBJ */
} JVal;

JVal *json_parse(const char *txt, size_t len);   /* die() on syntax error */
void json_free(JVal *v);
JVal *jget(const JVal *obj, const char *key);    /* NULL if missing */
JVal *jreq(const JVal *obj, const char *key);    /* die() if missing */
int64_t jint(const JVal *v);
double jnum(const JVal *v);
int jbool(const JVal *v);
const char *jstr(const JVal *v);

/* JSON builder: NUL-terminated string inside a Buf */
void sb_printf(Buf *b, const char *fmt, ...);
void sb_str(Buf *b, const char *s);              /* quoted, escaped string */
void sb_double(Buf *b, double x);                /* NaN / Infinity like Python's json */
const char *sb_cstr(Buf *b);

#endif
