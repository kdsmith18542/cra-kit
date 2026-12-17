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
#include "mldsa.h"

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

int cra_pkcs11_is_key_path(const char *path) {
    return path && strncmp(path, CRA_PKCS11_KEY_PREFIX,
                           sizeof(CRA_PKCS11_KEY_PREFIX) - 1) == 0;
}

static int validate_label(const char *l, const char **label, size_t *label_len) {
    size_t n = strlen(l);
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

static int path_label(const char *path, const char **label, size_t *label_len) {
    if (!cra_pkcs11_is_path(path)) {
        p11_msg("invalid key path (expected pkcs11:LABEL)");
        return -1;
    }
    return validate_label(cra_pkcs11_label(path), label, label_len);
}

static int key_path_label(const char *path, const char **label,
                          size_t *label_len) {
    if (!cra_pkcs11_is_key_path(path)) {
        p11_msg("invalid token key path (expected pkcs11key:LABEL)");
        return -1;
    }
    return validate_label(path + sizeof(CRA_PKCS11_KEY_PREFIX) - 1,
                          label, label_len);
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

static int p11_find_class(p11_t *c, CK_OBJECT_CLASS cls,
                          const char *label, size_t label_len,
                          CK_OBJECT_HANDLE *obj, int *found) {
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

static int p11_find(p11_t *c, const char *label, size_t label_len,
                    CK_OBJECT_HANDLE *obj, int *found) {
    return p11_find_class(c, CKO_DATA, label, label_len, obj, found);
}

static int p11_get_attr(p11_t *c, CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_TYPE type,
                        unsigned char *buf, size_t cap, size_t *out_len) {
    CK_ATTRIBUTE a;
    CK_RV rv;
    *out_len = 0;
    a.type = type;
    a.pValue = NULL;
    a.ulValueLen = 0;
    rv = c->f->C_GetAttributeValue(c->session, obj, &a, 1);
    if (rv != CKR_OK && rv != CKR_BUFFER_TOO_SMALL)
        return p11_rv_fail("C_GetAttributeValue(size)", rv);
    if (a.ulValueLen > cap) {
        p11_msg("token attribute too large (%lu bytes, max %zu)",
                (unsigned long)a.ulValueLen, cap);
        return -1;
    }
    size_t len = (size_t)a.ulValueLen;
    a.pValue = buf;
    a.ulValueLen = (CK_ULONG)cap;
    rv = c->f->C_GetAttributeValue(c->session, obj, &a, 1);
    if (rv != CKR_OK) return p11_rv_fail("C_GetAttributeValue", rv);
    if ((size_t)a.ulValueLen != len) {
        p11_msg("token attribute size changed while reading");
        return -1;
    }
    *out_len = len;
    return 0;
}

static int p11_get_value(p11_t *c, CK_OBJECT_HANDLE obj,
                         char **out, size_t *out_len) {
    unsigned char *buf;
    size_t len = 0;
    *out = NULL;
    *out_len = 0;
    buf = malloc(P11_MAX_OBJECT_BYTES + 1);
    if (!buf) {
        p11_msg("out of memory");
        return -1;
    }
    if (p11_get_attr(c, obj, CKA_VALUE, buf, P11_MAX_OBJECT_BYTES, &len) != 0) {
        free(buf);
        return -1;
    }
    buf[len] = '\0';
    *out = (char *)buf;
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
    (void)app;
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

/* ---- token-resident Ed25519 key objects (pkcs11key:LABEL) ---- */

static int p11_find_any_class(p11_t *c, const char *label, size_t label_len,
                              CK_OBJECT_HANDLE *obj, int *found) {
    int f = 0;
    CK_OBJECT_HANDLE h = 0;
    if (p11_find_class(c, CKO_PRIVATE_KEY, label, label_len, &h, &f) != 0)
        return -1;
    if (f) { *obj = h; *found = 1; return 0; }
    if (p11_find_class(c, CKO_PUBLIC_KEY, label, label_len, &h, &f) != 0)
        return -1;
    *found = f;
    *obj = h;
    return 0;
}

static int p11_destroy_class(p11_t *c, CK_OBJECT_CLASS cls,
                             const char *label, size_t label_len) {
    for (int tries = 0; tries < 8; tries++) {
        CK_OBJECT_HANDLE obj = 0;
        int found = 0;
        if (p11_find_class(c, cls, label, label_len, &obj, &found) != 0)
            return -1;
        if (!found) return 0;
        CK_RV rv = c->f->C_DestroyObject(c->session, obj);
        if (rv != CKR_OK) return p11_rv_fail("C_DestroyObject", rv);
    }
    p11_msg("too many existing key objects for label");
    return -1;
}

static int p11_check_key_type(p11_t *c, CK_OBJECT_HANDLE obj,
                              CK_KEY_TYPE want, const char *path,
                              const char *what) {
    unsigned char buf[sizeof(CK_KEY_TYPE)];
    size_t len = 0;
    CK_KEY_TYPE kt;
    if (p11_get_attr(c, obj, CKA_KEY_TYPE, buf, sizeof buf, &len) != 0)
        return -1;
    if (len != sizeof kt) {
        p11_msg("unexpected CKA_KEY_TYPE size for %s", path);
        return -1;
    }
    memcpy(&kt, buf, sizeof kt);
    if (kt != want) {
        p11_msg("%s is not %s token key", path, what);
        return -1;
    }
    return 0;
}

static int parse_ed_point(const unsigned char *buf, size_t len,
                          uint8_t pk[32]) {
    if (len == 34 && buf[0] == 0x04 && buf[1] == 0x20) {
        memcpy(pk, buf + 2, 32);
        return 0;
    }
    if (len == 32) {
        memcpy(pk, buf, 32);
        return 0;
    }
    p11_msg("unsupported EC point encoding for Ed25519 public key");
    return -1;
}

static int p11_key_public_handle(p11_t *c, CK_OBJECT_HANDLE pub, uint8_t pk[32]) {
    unsigned char buf[128];
    size_t len = 0;
    if (p11_get_attr(c, pub, CKA_EC_POINT, buf, sizeof buf, &len) != 0)
        return -1;
    return parse_ed_point(buf, len, pk);
}

int cra_pkcs11_key_exists(const char *path) {
    const char *label;
    size_t label_len;
    p11_t c;
    CK_OBJECT_HANDLE obj = 0;
    int found = 0, rc;
    if (key_path_label(path, &label, &label_len) != 0) return -1;
    if (p11_open(&c) != 0) return -1;
    rc = p11_find_any_class(&c, label, label_len, &obj, &found);
    p11_close(&c);
    if (rc != 0) return -1;
    return found ? 1 : 0;
}

int cra_pkcs11_key_public(const char *path, uint8_t pk[32]) {
    const char *label;
    size_t label_len;
    p11_t c;
    CK_OBJECT_HANDLE pub = 0;
    int found = 0, rc;
    if (!pk) return -1;
    if (key_path_label(path, &label, &label_len) != 0) return -1;
    if (p11_open(&c) != 0) return -1;
    rc = p11_find_class(&c, CKO_PUBLIC_KEY, label, label_len, &pub, &found);
    if (rc == 0 && !found) {
        p11_msg("public key object not found: %s", path);
        rc = -1;
    }
    if (rc == 0)
        rc = p11_check_key_type(&c, pub, CKK_EC_EDWARDS, path, "an Ed25519");
    if (rc == 0) rc = p11_key_public_handle(&c, pub, pk);
    p11_close(&c);
    return rc;
}

int cra_pkcs11_key_generate(const char *path, uint8_t pk[32]) {
    const char *label;
    size_t label_len;
    p11_t c;
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    CK_RV rv;
    int rc = -1;
    static const unsigned char ed25519_oid[] = {0x06, 0x03, 0x2b, 0x65, 0x70};

    if (!pk) return -1;
    if (key_path_label(path, &label, &label_len) != 0) return -1;
    if (p11_open(&c) != 0) return -1;
    if (p11_destroy_class(&c, CKO_PRIVATE_KEY, label, label_len) != 0)
        goto out;
    if (p11_destroy_class(&c, CKO_PUBLIC_KEY, label, label_len) != 0)
        goto out;

    CK_MECHANISM mech;
    mech.mechanism = CKM_EC_EDWARDS_KEY_PAIR_GEN;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;
    CK_BBOOL t = CK_TRUE, fa = CK_FALSE, tr = CK_TRUE;
    CK_ATTRIBUTE pubt[5];
    pubt[0].type = CKA_TOKEN; pubt[0].pValue = &t; pubt[0].ulValueLen = sizeof(t);
    pubt[1].type = CKA_PRIVATE; pubt[1].pValue = &fa; pubt[1].ulValueLen = sizeof(fa);
    pubt[2].type = CKA_VERIFY; pubt[2].pValue = &tr; pubt[2].ulValueLen = sizeof(tr);
    pubt[3].type = CKA_LABEL; pubt[3].pValue = (void *)label; pubt[3].ulValueLen = (CK_ULONG)label_len;
    pubt[4].type = CKA_EC_PARAMS; pubt[4].pValue = (void *)ed25519_oid; pubt[4].ulValueLen = sizeof(ed25519_oid);
    CK_ATTRIBUTE privt[6];
    privt[0].type = CKA_TOKEN; privt[0].pValue = &t; privt[0].ulValueLen = sizeof(t);
    privt[1].type = CKA_PRIVATE; privt[1].pValue = &t; privt[1].ulValueLen = sizeof(t);
    privt[2].type = CKA_SIGN; privt[2].pValue = &tr; privt[2].ulValueLen = sizeof(tr);
    privt[3].type = CKA_SENSITIVE; privt[3].pValue = &t; privt[3].ulValueLen = sizeof(t);
    privt[4].type = CKA_EXTRACTABLE; privt[4].pValue = &fa; privt[4].ulValueLen = sizeof(fa);
    privt[5].type = CKA_LABEL; privt[5].pValue = (void *)label; privt[5].ulValueLen = (CK_ULONG)label_len;
    rv = c.f->C_GenerateKeyPair(c.session, &mech, pubt, 5, privt, 6,
                                &pub, &priv);
    if (rv != CKR_OK) {
        p11_rv_fail("C_GenerateKeyPair", rv);
        goto out;
    }
    if (p11_key_public_handle(&c, pub, pk) != 0) {
        (void)c.f->C_DestroyObject(c.session, priv);
        (void)c.f->C_DestroyObject(c.session, pub);
        goto out;
    }
    rc = 0;
out:
    p11_close(&c);
    return rc;
}

int cra_pkcs11_key_sign(const char *path, const uint8_t *msg, size_t len,
                        uint8_t sig[64]) {
    const char *label;
    size_t label_len;
    p11_t c;
    CK_OBJECT_HANDLE priv = 0;
    int found = 0, rc = -1;
    CK_RV rv;
    static const uint8_t empty = 0;

    if (!sig || (len && !msg)) return -1;
    if (key_path_label(path, &label, &label_len) != 0) return -1;
    if (p11_open(&c) != 0) return -1;
    rc = p11_find_class(&c, CKO_PRIVATE_KEY, label, label_len, &priv, &found);
    if (rc == 0 && !found) {
        p11_msg("private key object not found: %s", path);
        rc = -1;
    }
    if (rc == 0)
        rc = p11_check_key_type(&c, priv, CKK_EC_EDWARDS, path, "an Ed25519");
    if (rc != 0) goto out;
    CK_EDDSA_PARAMS params;
    memset(&params, 0, sizeof params);
    params.phFlag = CK_FALSE;
    params.ulContextDataLen = 0;
    params.pContextData = NULL;
    CK_MECHANISM mech;
    mech.mechanism = CKM_EDDSA;
    mech.pParameter = &params;
    mech.ulParameterLen = sizeof(params);
    rv = c.f->C_SignInit(c.session, &mech, priv);
    if (rv != CKR_OK) {
        p11_rv_fail("C_SignInit", rv);
        rc = -1;
        goto out;
    }
    unsigned char out[80];
    CK_ULONG outlen = sizeof out;
    rv = c.f->C_Sign(c.session, (CK_BYTE_PTR)(msg ? msg : &empty),
                     (CK_ULONG)len, out, &outlen);
    if (rv != CKR_OK) {
        p11_rv_fail("C_Sign", rv);
        rc = -1;
        goto out;
    }
    if (outlen != 64) {
        p11_msg("unexpected Ed25519 signature length %lu from token",
                (unsigned long)outlen);
        rc = -1;
        goto out;
    }
    memcpy(sig, out, 64);
    rc = 0;
out:
    p11_close(&c);
    return rc;
}

/* ---- token-resident ML-DSA-65 key objects (pkcs11key:LABEL) ---- */

static int p11_mldsa_public_handle(p11_t *c, CK_OBJECT_HANDLE pub,
                                   const char *path, uint8_t *pk) {
    unsigned char buf[CRA_MLDSA_PK_BYTES + 64];
    size_t len = 0;
    CK_ML_DSA_PARAMETER_SET_TYPE ps;
    if (p11_check_key_type(c, pub, CKK_ML_DSA, path, "an ML-DSA") != 0)
        return -1;
    if (p11_get_attr(c, pub, CKA_PARAMETER_SET, buf, sizeof buf, &len) != 0)
        return -1;
    if (len != sizeof ps) {
        p11_msg("unexpected CKA_PARAMETER_SET size for %s", path);
        return -1;
    }
    memcpy(&ps, buf, sizeof ps);
    if (ps != CKP_ML_DSA_65) {
        p11_msg("%s is not an ML-DSA-65 key (parameter set %lu)", path,
                (unsigned long)ps);
        return -1;
    }
    if (p11_get_attr(c, pub, CKA_VALUE, buf, sizeof buf, &len) != 0)
        return -1;
    if (len != CRA_MLDSA_PK_BYTES) {
        p11_msg("unexpected ML-DSA-65 public key length %zu from token", len);
        return -1;
    }
    memcpy(pk, buf, CRA_MLDSA_PK_BYTES);
    return 0;
}

int cra_pkcs11_mldsa_public(const char *path, uint8_t *pk) {
    const char *label;
    size_t label_len;
    p11_t c;
    CK_OBJECT_HANDLE pub = 0;
    int found = 0, rc;
    if (!pk) return -1;
    if (key_path_label(path, &label, &label_len) != 0) return -1;
    if (p11_open(&c) != 0) return -1;
    rc = p11_find_class(&c, CKO_PUBLIC_KEY, label, label_len, &pub, &found);
    if (rc == 0 && !found) {
        p11_msg("public key object not found: %s", path);
        rc = -1;
    }
    if (rc == 0) rc = p11_mldsa_public_handle(&c, pub, path, pk);
    p11_close(&c);
    return rc;
}

int cra_pkcs11_mldsa_generate(const char *path, uint8_t *pk) {
    const char *label;
    size_t label_len;
    p11_t c;
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    CK_RV rv;
    int rc = -1;

    if (!pk) return -1;
    if (key_path_label(path, &label, &label_len) != 0) return -1;
    if (p11_open(&c) != 0) return -1;
    if (p11_destroy_class(&c, CKO_PRIVATE_KEY, label, label_len) != 0)
        goto out;
    if (p11_destroy_class(&c, CKO_PUBLIC_KEY, label, label_len) != 0)
        goto out;

    CK_MECHANISM mech;
    mech.mechanism = CKM_ML_DSA_KEY_PAIR_GEN;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;
    CK_BBOOL t = CK_TRUE, fa = CK_FALSE, tr = CK_TRUE;
    CK_ML_DSA_PARAMETER_SET_TYPE ps = CKP_ML_DSA_65;
    CK_ATTRIBUTE pubt[5];
    pubt[0].type = CKA_TOKEN; pubt[0].pValue = &t; pubt[0].ulValueLen = sizeof(t);
    pubt[1].type = CKA_PRIVATE; pubt[1].pValue = &fa; pubt[1].ulValueLen = sizeof(fa);
    pubt[2].type = CKA_VERIFY; pubt[2].pValue = &tr; pubt[2].ulValueLen = sizeof(tr);
    pubt[3].type = CKA_LABEL; pubt[3].pValue = (void *)label; pubt[3].ulValueLen = (CK_ULONG)label_len;
    pubt[4].type = CKA_PARAMETER_SET; pubt[4].pValue = &ps; pubt[4].ulValueLen = sizeof(ps);
    CK_ATTRIBUTE privt[6];
    privt[0].type = CKA_TOKEN; privt[0].pValue = &t; privt[0].ulValueLen = sizeof(t);
    privt[1].type = CKA_PRIVATE; privt[1].pValue = &t; privt[1].ulValueLen = sizeof(t);
    privt[2].type = CKA_SIGN; privt[2].pValue = &tr; privt[2].ulValueLen = sizeof(tr);
    privt[3].type = CKA_SENSITIVE; privt[3].pValue = &t; privt[3].ulValueLen = sizeof(t);
    privt[4].type = CKA_EXTRACTABLE; privt[4].pValue = &fa; privt[4].ulValueLen = sizeof(fa);
    privt[5].type = CKA_LABEL; privt[5].pValue = (void *)label; privt[5].ulValueLen = (CK_ULONG)label_len;
    rv = c.f->C_GenerateKeyPair(c.session, &mech, pubt, 5, privt, 6,
                                &pub, &priv);
    if (rv != CKR_OK) {
        p11_rv_fail("C_GenerateKeyPair(CKM_ML_DSA_KEY_PAIR_GEN)", rv);
        goto out;
    }
    if (p11_mldsa_public_handle(&c, pub, path, pk) != 0) {
        (void)c.f->C_DestroyObject(c.session, priv);
        (void)c.f->C_DestroyObject(c.session, pub);
        goto out;
    }
    rc = 0;
out:
    p11_close(&c);
    return rc;
}

int cra_pkcs11_mldsa_sign(const char *path, const uint8_t *msg, size_t len,
                          uint8_t *sig) {
    const char *label;
    size_t label_len;
    p11_t c;
    CK_OBJECT_HANDLE priv = 0;
    int found = 0, rc = -1;
    CK_RV rv;
    static const uint8_t empty = 0;
    unsigned char *out = NULL;

    if (!sig || (len && !msg)) return -1;
    if (key_path_label(path, &label, &label_len) != 0) return -1;
    if (p11_open(&c) != 0) return -1;
    rc = p11_find_class(&c, CKO_PRIVATE_KEY, label, label_len, &priv, &found);
    if (rc == 0 && !found) {
        p11_msg("private key object not found: %s", path);
        rc = -1;
    }
    if (rc == 0)
        rc = p11_check_key_type(&c, priv, CKK_ML_DSA, path, "an ML-DSA");
    if (rc != 0) goto out;
    rc = -1;
    /* No parameter: pure ML-DSA with an empty context string and hedged
     * signing, which is what cra-kit's own ML-DSA-65 signer produces. */
    CK_MECHANISM mech;
    mech.mechanism = CKM_ML_DSA;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;
    rv = c.f->C_SignInit(c.session, &mech, priv);
    if (rv != CKR_OK) {
        p11_rv_fail("C_SignInit(CKM_ML_DSA)", rv);
        goto out;
    }
    size_t cap = CRA_MLDSA_SIG_BYTES + 64;
    out = malloc(cap);
    if (!out) {
        p11_msg("out of memory");
        goto out;
    }
    CK_ULONG outlen = (CK_ULONG)cap;
    rv = c.f->C_Sign(c.session, (CK_BYTE_PTR)(msg ? msg : &empty),
                     (CK_ULONG)len, out, &outlen);
    if (rv != CKR_OK) {
        p11_rv_fail("C_Sign(CKM_ML_DSA)", rv);
        goto out;
    }
    if (outlen != CRA_MLDSA_SIG_BYTES) {
        p11_msg("unexpected ML-DSA-65 signature length %lu from token",
                (unsigned long)outlen);
        goto out;
    }
    memcpy(sig, out, CRA_MLDSA_SIG_BYTES);
    rc = 0;
out:
    free(out);
    p11_close(&c);
    return rc;
}
