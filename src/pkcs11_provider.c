// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>
#include <dlfcn.h>
#define CRYPTOKI_COMPAT 1
#include "pkcs11.h"
#include "pkcs11_provider.h"
#include "util.h"

#define P11_MAX_OBJECT_BYTES (256u * 1024u)
#define P11_MAX_LABEL 255u

typedef struct {
    void *dl;
    CK_FUNCTION_LIST_PTR f;
    CK_SESSION_HANDLE session;
    int session_open;
    int logged_in;
    int did_init;
} p11_t;

static void p11_msg(const char *fmt, ...) {
    va_list ap;
    fputs("pkcs11: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static const char *rv_name(CK_RV rv) {
    switch (rv) {
    case CKR_OK: return "CKR_OK";
    case CKR_HOST_MEMORY: return "CKR_HOST_MEMORY";
    case CKR_SLOT_ID_INVALID: return "CKR_SLOT_ID_INVALID";
    case CKR_TOKEN_NOT_PRESENT: return "CKR_TOKEN_NOT_PRESENT";
    case CKR_TOKEN_NOT_RECOGNIZED: return "CKR_TOKEN_NOT_RECOGNIZED";
    case CKR_SESSION_READ_ONLY: return "CKR_SESSION_READ_ONLY";
    case CKR_USER_NOT_LOGGED_IN: return "CKR_USER_NOT_LOGGED_IN";
    case CKR_PIN_INCORRECT: return "CKR_PIN_INCORRECT";
    case CKR_PIN_INVALID: return "CKR_PIN_INVALID";
    case CKR_PIN_LOCKED: return "CKR_PIN_LOCKED";
    case CKR_OBJECT_HANDLE_INVALID: return "CKR_OBJECT_HANDLE_INVALID";
    case CKR_ATTRIBUTE_READ_ONLY: return "CKR_ATTRIBUTE_READ_ONLY";
    case CKR_ATTRIBUTE_TYPE_INVALID: return "CKR_ATTRIBUTE_TYPE_INVALID";
    case CKR_ATTRIBUTE_VALUE_INVALID: return "CKR_ATTRIBUTE_VALUE_INVALID";
    case CKR_CRYPTOKI_ALREADY_INITIALIZED: return "CKR_CRYPTOKI_ALREADY_INITIALIZED";
    case CKR_CRYPTOKI_NOT_INITIALIZED: return "CKR_CRYPTOKI_NOT_INITIALIZED";
    case CKR_DEVICE_ERROR: return "CKR_DEVICE_ERROR";
    case CKR_FUNCTION_FAILED: return "CKR_FUNCTION_FAILED";
    case CKR_GENERAL_ERROR: return "CKR_GENERAL_ERROR";
    case CKR_ARGUMENTS_BAD: return "CKR_ARGUMENTS_BAD";
    case CKR_BUFFER_TOO_SMALL: return "CKR_BUFFER_TOO_SMALL";
    case CKR_USER_ALREADY_LOGGED_IN: return "CKR_USER_ALREADY_LOGGED_IN";
    case CKR_USER_PIN_NOT_INITIALIZED: return "CKR_USER_PIN_NOT_INITIALIZED";
    case CKR_FUNCTION_NOT_SUPPORTED: return "CKR_FUNCTION_NOT_SUPPORTED";
    case CKR_SESSION_HANDLE_INVALID: return "CKR_SESSION_HANDLE_INVALID";
    case CKR_TOKEN_WRITE_PROTECTED: return "CKR_TOKEN_WRITE_PROTECTED";
    default: return NULL;
    }
}

static int p11_rv_fail(const char *what, CK_RV rv) {
    const char *n = rv_name(rv);
    if (n) p11_msg("%s failed (%s)", what, n);
    else p11_msg("%s failed (CKR 0x%lx)", what, (unsigned long)rv);
    return -1;
}

int cra_pkcs11_is_path(const char *path) {
    return path && strncmp(path, CRA_PKCS11_PREFIX,
                           sizeof(CRA_PKCS11_PREFIX) - 1) == 0;
}

const char *cra_pkcs11_label(const char *path) {
    if (!cra_pkcs11_is_path(path)) return NULL;
    return path + sizeof(CRA_PKCS11_PREFIX) - 1;
}

static int path_label(const char *path, const char **label, size_t *label_len) {
    const char *l;
    size_t n;
    if (!cra_pkcs11_is_path(path)) {
        p11_msg("invalid key path (expected pkcs11:LABEL)");
        return -1;
    }
    l = cra_pkcs11_label(path);
    n = strlen(l);
    if (n == 0 || n > P11_MAX_LABEL) {
        p11_msg("invalid object label length (1..%u)", P11_MAX_LABEL);
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)l[i];
        if (c < 0x20 || c == 0x7f) {
            p11_msg("invalid control character in object label");
            return -1;
        }
    }
    *label = l;
    *label_len = n;
    return 0;
}

static int get_pin(char *out, size_t out_sz) {
    const char *pin = getenv("CRA_KIT_PKCS11_PIN");
    if (pin && *pin) {
        size_t n = strlen(pin);
        if (n + 1 > out_sz) {
            p11_msg("CRA_KIT_PKCS11_PIN too long");
            return -1;
        }
        memcpy(out, pin, n + 1);
        return 0;
    }
    const char *file = getenv("CRA_KIT_PKCS11_PIN_FILE");
    if (file && *file) {
        size_t len = 0;
        char *t = cra_read_file(file, 4096, &len);
        if (!t) {
            p11_msg("cannot read CRA_KIT_PKCS11_PIN_FILE %s", file);
            return -1;
        }
        while (len && (t[len - 1] == '\n' || t[len - 1] == '\r'))
            t[--len] = '\0';
        int rc = -1;
        if (len && len + 1 <= out_sz) {
            memcpy(out, t, len + 1);
            rc = 0;
        } else {
            p11_msg("CRA_KIT_PKCS11_PIN_FILE is empty or too long");
        }
        memset(t, 0, len);
        free(t);
        return rc;
    }
    p11_msg("CRA_KIT_PKCS11_PIN or CRA_KIT_PKCS11_PIN_FILE is required");
    return -1;
}

static void p11_close(p11_t *c) {
    if (c->f) {
        if (c->logged_in && c->session_open)
            (void)c->f->C_Logout(c->session);
        if (c->session_open)
            (void)c->f->C_CloseSession(c->session);
        if (c->did_init)
            (void)c->f->C_Finalize(NULL);
    }
    if (c->dl) dlclose(c->dl);
    memset(c, 0, sizeof(*c));
}

static int token_label_match(const CK_TOKEN_INFO *ti, const char *want) {
    char buf[33];
    size_t n = 32;
    memcpy(buf, ti->label, 32);
    while (n && buf[n - 1] == ' ') n--;
    buf[n] = '\0';
    return strlen(want) == n && memcmp(buf, want, n) == 0;
}

static int p11_open(p11_t *c) {
    const char *module = getenv("CRA_KIT_PKCS11_MODULE");
    const char *want_token = getenv("CRA_KIT_PKCS11_TOKEN");
    CK_C_GetFunctionList getfl;
    CK_RV rv;

    memset(c, 0, sizeof(*c));
    if (!module || !*module) {
        p11_msg("CRA_KIT_PKCS11_MODULE is not set");
        return -1;
    }
    c->dl = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    if (!c->dl) {
        p11_msg("cannot load PKCS#11 module %s: %s", module, dlerror());
        return -1;
    }
    *(void **)(&getfl) = dlsym(c->dl, "C_GetFunctionList");
    if (!getfl) {
        p11_msg("module %s has no C_GetFunctionList", module);
        p11_close(c);
        return -1;
    }
    rv = getfl(&c->f);
    if (rv != CKR_OK || !c->f) {
        p11_rv_fail("C_GetFunctionList", rv);
        p11_close(c);
        return -1;
    }
    rv = c->f->C_Initialize(NULL);
    if (rv == CKR_OK) c->did_init = 1;
    else if (rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
        p11_rv_fail("C_Initialize", rv);
        p11_close(c);
        return -1;
    }

    CK_ULONG nslots = 0;
    rv = c->f->C_GetSlotList(CK_TRUE, NULL, &nslots);
    if (rv != CKR_OK) {
        p11_rv_fail("C_GetSlotList", rv);
        p11_close(c);
        return -1;
    }
    if (nslots == 0) {
        p11_msg("no token present in PKCS#11 module");
        p11_close(c);
        return -1;
    }
    if (nslots > 64) nslots = 64;
    CK_SLOT_ID *slots = calloc((size_t)nslots, sizeof(*slots));
    if (!slots) {
        p11_msg("out of memory");
        p11_close(c);
        return -1;
    }
    CK_ULONG got = nslots;
    rv = c->f->C_GetSlotList(CK_TRUE, slots, &got);
    if (rv != CKR_OK) {
        p11_rv_fail("C_GetSlotList", rv);
        free(slots);
        p11_close(c);
        return -1;
    }
    if (got < nslots) nslots = got;
    int chosen = -1, matches = 0;
    CK_SLOT_ID chosen_slot = 0;
    for (CK_ULONG i = 0; i < nslots; i++) {
        CK_TOKEN_INFO ti;
        rv = c->f->C_GetTokenInfo(slots[i], &ti);
        if (rv != CKR_OK) continue;
        if (!(ti.flags & CKF_TOKEN_INITIALIZED)) continue;
        if (want_token && *want_token) {
            if (token_label_match(&ti, want_token)) {
                matches++;
                if (chosen < 0) { chosen = (int)i; chosen_slot = slots[i]; }
            }
        } else if (chosen < 0) {
            chosen = (int)i;
            chosen_slot = slots[i];
        }
    }
    free(slots);
    if (chosen < 0) {
        if (want_token && *want_token)
            p11_msg("token '%s' not found or not initialized", want_token);
        else
            p11_msg("no initialized token found");
        p11_close(c);
        return -1;
    }
    if (want_token && *want_token && matches > 1) {
        p11_msg("multiple tokens match label '%s'; refine CRA_KIT_PKCS11_TOKEN",
                want_token);
        p11_close(c);
        return -1;
    }
    rv = c->f->C_OpenSession(chosen_slot,
                             CKF_SERIAL_SESSION | CKF_RW_SESSION,
                             NULL, NULL, &c->session);
    if (rv != CKR_OK) {
        p11_rv_fail("C_OpenSession", rv);
        p11_close(c);
        return -1;
    }
    c->session_open = 1;

    char pin[256];
    if (get_pin(pin, sizeof pin) != 0) {
        p11_close(c);
        return -1;
    }
    rv = c->f->C_Login(c->session, CKU_USER, (CK_UTF8CHAR_PTR)pin,
                       (CK_ULONG)strlen(pin));
    memset(pin, 0, sizeof pin);
    if (rv != CKR_OK && rv != CKR_USER_ALREADY_LOGGED_IN) {
        p11_rv_fail("C_Login", rv);
        p11_close(c);
        return -1;
    }
    if (rv == CKR_OK) c->logged_in = 1;
    return 0;
}

static int p11_find(p11_t *c, const char *label, size_t label_len,
                    CK_OBJECT_HANDLE *obj, int *found) {
    CK_OBJECT_CLASS cls = CKO_DATA;
    CK_ATTRIBUTE tmpl[2];
    CK_OBJECT_HANDLE objs[2];
    CK_ULONG n = 0;
    CK_RV rv;

    *found = 0;
    *obj = 0;
    tmpl[0].type = CKA_CLASS;
    tmpl[0].pValue = &cls;
    tmpl[0].ulValueLen = sizeof(cls);
    tmpl[1].type = CKA_LABEL;
    tmpl[1].pValue = (void *)label;
    tmpl[1].ulValueLen = (CK_ULONG)label_len;
    rv = c->f->C_FindObjectsInit(c->session, tmpl, 2);
    if (rv != CKR_OK) return p11_rv_fail("C_FindObjectsInit", rv);
    rv = c->f->C_FindObjects(c->session, objs, 2, &n);
    if (rv != CKR_OK) {
        (void)c->f->C_FindObjectsFinal(c->session);
        return p11_rv_fail("C_FindObjects", rv);
    }
    CK_RV rv2 = c->f->C_FindObjectsFinal(c->session);
    if (rv2 != CKR_OK) return p11_rv_fail("C_FindObjectsFinal", rv2);
    if (n == 0) return 0;
    if (n > 1) {
        p11_msg("multiple objects share label '%.*s'", (int)label_len, label);
        return -1;
    }
    *obj = objs[0];
    *found = 1;
    return 0;
}

static int p11_get_value(p11_t *c, CK_OBJECT_HANDLE obj,
                         char **out, size_t *out_len) {
    CK_ATTRIBUTE a;
    CK_RV rv;
    char *buf;

    *out = NULL;
    *out_len = 0;
    a.type = CKA_VALUE;
    a.pValue = NULL;
    a.ulValueLen = 0;
    rv = c->f->C_GetAttributeValue(c->session, obj, &a, 1);
    if (rv != CKR_OK && rv != CKR_BUFFER_TOO_SMALL)
        return p11_rv_fail("C_GetAttributeValue(size)", rv);
    if (a.ulValueLen > P11_MAX_OBJECT_BYTES) {
        p11_msg("token object too large (%lu bytes, max %u)",
                (unsigned long)a.ulValueLen, P11_MAX_OBJECT_BYTES);
        return -1;
    }
    size_t len = (size_t)a.ulValueLen;
    buf = malloc(len + 1);
    if (!buf) {
        p11_msg("out of memory");
        return -1;
    }
    a.pValue = buf;
    a.ulValueLen = (CK_ULONG)len;
    rv = c->f->C_GetAttributeValue(c->session, obj, &a, 1);
    if (rv != CKR_OK) {
        p11_rv_fail("C_GetAttributeValue", rv);
        free(buf);
        return -1;
    }
    if ((size_t)a.ulValueLen != len) {
        p11_msg("token object size changed while reading");
        free(buf);
        return -1;
    }
    buf[len] = '\0';
    *out = buf;
    *out_len = len;
    return 0;
}

int cra_pkcs11_exists(const char *path) {
    const char *label;
    size_t label_len;
    p11_t c;
    CK_OBJECT_HANDLE obj;
    int found = 0, rc;

    if (path_label(path, &label, &label_len) != 0) return -1;
    if (p11_open(&c) != 0) return -1;
    rc = p11_find(&c, label, label_len, &obj, &found);
    p11_close(&c);
    if (rc != 0) return -1;
    return found ? 1 : 0;
}

int cra_pkcs11_load(const char *path, char **out, size_t *out_len) {
    const char *label;
    size_t label_len;
    p11_t c;
    CK_OBJECT_HANDLE obj = 0;
    int found = 0, rc;

    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!out || !out_len) {
        p11_msg("invalid load arguments");
        return -1;
    }
    if (path_label(path, &label, &label_len) != 0) return -1;
    if (p11_open(&c) != 0) return -1;
    rc = p11_find(&c, label, label_len, &obj, &found);
    if (rc == 0 && !found) {
        p11_msg("object not found: %s", path);
        rc = -1;
    }
    if (rc == 0)
        rc = p11_get_value(&c, obj, out, out_len);
    p11_close(&c);
    return rc;
}

int cra_pkcs11_store(const char *path, const char *data, size_t len) {
    const char *label;
    size_t label_len;
    p11_t c;
    CK_OBJECT_HANDLE obj = 0, newobj = 0;
    int found = 0, rc = -1;
    CK_RV rv;
    static const char app[] = "cra-kit";

    if (!data && len) {
        p11_msg("invalid store arguments");
        return -1;
    }
    if (len > P11_MAX_OBJECT_BYTES) {
        p11_msg("key material too large (%zu bytes, max %u)", len,
                P11_MAX_OBJECT_BYTES);
        return -1;
    }
    if (path_label(path, &label, &label_len) != 0) return -1;
    if (p11_open(&c) != 0) return -1;

    if (p11_find(&c, label, label_len, &obj, &found) != 0)
        goto out;
    if (found) {
        rv = c.f->C_DestroyObject(c.session, obj);
        if (rv != CKR_OK) {
            p11_rv_fail("C_DestroyObject", rv);
            goto out;
        }
    }
    CK_OBJECT_CLASS cls = CKO_DATA;
    CK_BBOOL t = CK_TRUE, p = CK_TRUE, m = CK_TRUE;
    CK_ATTRIBUTE tmpl[6];
    tmpl[0].type = CKA_CLASS; tmpl[0].pValue = &cls; tmpl[0].ulValueLen = sizeof(cls);
    tmpl[1].type = CKA_TOKEN; tmpl[1].pValue = &t; tmpl[1].ulValueLen = sizeof(t);
    tmpl[2].type = CKA_PRIVATE; tmpl[2].pValue = &p; tmpl[2].ulValueLen = sizeof(p);
    tmpl[3].type = CKA_MODIFIABLE; tmpl[3].pValue = &m; tmpl[3].ulValueLen = sizeof(m);
    tmpl[4].type = CKA_LABEL; tmpl[4].pValue = (void *)label; tmpl[4].ulValueLen = (CK_ULONG)label_len;
    tmpl[5].type = CKA_VALUE; tmpl[5].pValue = (void *)data; tmpl[5].ulValueLen = (CK_ULONG)len;
    CK_ATTRIBUTE appattr;
    appattr.type = CKA_APPLICATION;
    appattr.pValue = (void *)app;
    appattr.ulValueLen = sizeof(app) - 1;
    (void)appattr; /* keep template compact: class/token/private/modifiable/label/value */
    rv = c.f->C_CreateObject(c.session, tmpl, 6, &newobj);
    if (rv != CKR_OK) {
        p11_rv_fail("C_CreateObject", rv);
        goto out;
    }
    /* Read back to ensure the persisted state matches what was written. */
    char *back = NULL;
    size_t back_len = 0;
    if (p11_get_value(&c, newobj, &back, &back_len) != 0) {
        (void)c.f->C_DestroyObject(c.session, newobj);
        goto out;
    }
    int same = (back_len == len && (len == 0 || memcmp(back, data, len) == 0));
    if (back) {
        memset(back, 0, back_len);
        free(back);
    }
    if (!same) {
        p11_msg("token object read-back mismatch for label '%.*s'",
                (int)label_len, label);
        (void)c.f->C_DestroyObject(c.session, newobj);
        goto out;
    }
    rc = 0;
out:
    p11_close(&c);
    return rc;
}
