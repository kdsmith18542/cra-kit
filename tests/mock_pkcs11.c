// SPDX-License-Identifier: Apache-2.0
/*
 * Minimal PKCS#11 3.2 test provider with ML-DSA-65 key generation and
 * signing (CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA), for cra-kit's integration
 * tests. Not for production use: keys are stored unencrypted in the file
 * named by MOCK_PKCS11_STORE so that separate cra-kit processes share one
 * token. One slot, one token labelled "mock", user PIN "1234".
 *
 * It implements only the calls cra-kit makes and follows the PKCS#11
 * semantics cra-kit depends on: C_GetAttributeValue size queries,
 * CKR_BUFFER_TOO_SMALL, CKR_ATTRIBUTE_SENSITIVE for private key values,
 * template matching in C_FindObjects, and CKR_MECHANISM_INVALID for any
 * other mechanism.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CRYPTOKI_COMPAT 1
#include "pkcs11.h"
#include "sign.h"

#define PK_BYTES 1952
#define SK_BYTES 4032
#define SIG_BYTES 3309
#define MAX_OBJ 32
#define MAX_LABEL 256

typedef struct {
    int used;
    CK_OBJECT_CLASS cls;
    CK_KEY_TYPE kt;
    CK_ULONG ps;
    unsigned long label_len;
    char label[MAX_LABEL];
    unsigned char pub[PK_BYTES];
    unsigned char sk[SK_BYTES];
} obj_t;

static obj_t objs[MAX_OBJ];
static int initialized, logged_in, session_open;
static CK_OBJECT_HANDLE find_res[MAX_OBJ];
static CK_ULONG find_n, find_pos;
static int find_active;
static CK_OBJECT_HANDLE sign_key;
static int sign_active;

static const char *store_path(void) {
    const char *p = getenv("MOCK_PKCS11_STORE");
    return (p && *p) ? p : NULL;
}

static void load(void) {
    memset(objs, 0, sizeof objs);
    const char *p = store_path();
    if (!p) return;
    FILE *f = fopen(p, "rb");
    if (!f) return;
    if (fread(objs, sizeof objs, 1, f) != 1) memset(objs, 0, sizeof objs);
    fclose(f);
}

static CK_RV save(void) {
    const char *p = store_path();
    if (!p) return CKR_OK;
    FILE *f = fopen(p, "wb");
    if (!f) return CKR_DEVICE_ERROR;
    int ok = fwrite(objs, sizeof objs, 1, f) == 1;
    if (fclose(f) != 0) ok = 0;
    return ok ? CKR_OK : CKR_DEVICE_ERROR;
}

static obj_t *get(CK_OBJECT_HANDLE h) {
    if (h == 0 || h > MAX_OBJ || !objs[h - 1].used) return NULL;
    return &objs[h - 1];
}

CK_RV C_Initialize(void *args) {
    (void)args;
    if (initialized) return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    load();
    initialized = 1;
    return CKR_OK;
}

CK_RV C_Finalize(void *reserved) {
    (void)reserved;
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    initialized = 0;
    logged_in = 0;
    session_open = 0;
    return CKR_OK;
}

CK_RV C_GetSlotList(unsigned char present, CK_SLOT_ID *list, CK_ULONG *count) {
    (void)present;
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (!count) return CKR_ARGUMENTS_BAD;
    if (!list) { *count = 1; return CKR_OK; }
    if (*count < 1) { *count = 1; return CKR_BUFFER_TOO_SMALL; }
    list[0] = 1;
    *count = 1;
    return CKR_OK;
}

CK_RV C_GetTokenInfo(CK_SLOT_ID slot, CK_TOKEN_INFO *ti) {
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (slot != 1) return CKR_SLOT_ID_INVALID;
    memset(ti, 0, sizeof *ti);
    memset(ti->label, ' ', sizeof ti->label);
    memcpy(ti->label, "mock", 4);
    memset(ti->manufacturerID, ' ', sizeof ti->manufacturerID);
    memset(ti->model, ' ', sizeof ti->model);
    memset(ti->serialNumber, ' ', sizeof ti->serialNumber);
    ti->flags = CKF_TOKEN_INITIALIZED | CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED;
    return CKR_OK;
}

CK_RV C_OpenSession(CK_SLOT_ID slot, CK_FLAGS flags, void *app,
                    CK_NOTIFY notify, CK_SESSION_HANDLE *session) {
    (void)flags; (void)app; (void)notify;
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (slot != 1) return CKR_SLOT_ID_INVALID;
    session_open = 1;
    *session = 1;
    return CKR_OK;
}

CK_RV C_CloseSession(CK_SESSION_HANDLE s) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    session_open = 0;
    return CKR_OK;
}

CK_RV C_Login(CK_SESSION_HANDLE s, CK_USER_TYPE ut, unsigned char *pin,
              CK_ULONG len) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    if (ut != CKU_USER) return CKR_USER_TYPE_INVALID;
    if (logged_in) return CKR_USER_ALREADY_LOGGED_IN;
    if (len != 4 || memcmp(pin, "1234", 4) != 0) return CKR_PIN_INCORRECT;
    logged_in = 1;
    return CKR_OK;
}

CK_RV C_Logout(CK_SESSION_HANDLE s) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    if (!logged_in) return CKR_USER_NOT_LOGGED_IN;
    logged_in = 0;
    return CKR_OK;
}

static int match(const obj_t *o, const CK_ATTRIBUTE *t, CK_ULONG n) {
    for (CK_ULONG i = 0; i < n; i++) {
        const CK_ATTRIBUTE *a = &t[i];
        if (a->type == CKA_CLASS) {
            if (a->ulValueLen != sizeof(CK_OBJECT_CLASS) ||
                memcmp(a->pValue, &o->cls, sizeof o->cls) != 0) return 0;
        } else if (a->type == CKA_KEY_TYPE) {
            if (a->ulValueLen != sizeof(CK_KEY_TYPE) ||
                memcmp(a->pValue, &o->kt, sizeof o->kt) != 0) return 0;
        } else if (a->type == CKA_LABEL) {
            if (a->ulValueLen != o->label_len ||
                memcmp(a->pValue, o->label, o->label_len) != 0) return 0;
        } else {
            return 0;
        }
    }
    return 1;
}

CK_RV C_FindObjectsInit(CK_SESSION_HANDLE s, CK_ATTRIBUTE *t, CK_ULONG n) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    if (find_active) return CKR_OPERATION_ACTIVE;
    find_n = find_pos = 0;
    for (int i = 0; i < MAX_OBJ; i++) {
        obj_t *o = &objs[i];
        if (!o->used) continue;
        if (o->cls == CKO_PRIVATE_KEY && !logged_in) continue;
        if (match(o, t, n)) find_res[find_n++] = (CK_OBJECT_HANDLE)(i + 1);
    }
    find_active = 1;
    return CKR_OK;
}

CK_RV C_FindObjects(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE *out, CK_ULONG max,
                    CK_ULONG *count) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    if (!find_active) return CKR_OPERATION_NOT_INITIALIZED;
    CK_ULONG k = 0;
    while (k < max && find_pos < find_n) out[k++] = find_res[find_pos++];
    *count = k;
    return CKR_OK;
}

CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE s) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    if (!find_active) return CKR_OPERATION_NOT_INITIALIZED;
    find_active = 0;
    return CKR_OK;
}

static CK_RV put_attr(CK_ATTRIBUTE *a, const void *v, CK_ULONG len) {
    if (!a->pValue) { a->ulValueLen = len; return CKR_OK; }
    if (a->ulValueLen < len) {
        a->ulValueLen = (CK_ULONG)-1;
        return CKR_BUFFER_TOO_SMALL;
    }
    memcpy(a->pValue, v, len);
    a->ulValueLen = len;
    return CKR_OK;
}

CK_RV C_GetAttributeValue(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h,
                          CK_ATTRIBUTE *t, CK_ULONG n) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    obj_t *o = get(h);
    if (!o) return CKR_OBJECT_HANDLE_INVALID;
    CK_RV ret = CKR_OK;
    for (CK_ULONG i = 0; i < n; i++) {
        CK_ATTRIBUTE *a = &t[i];
        CK_RV rv;
        switch (a->type) {
        case CKA_CLASS: rv = put_attr(a, &o->cls, sizeof o->cls); break;
        case CKA_KEY_TYPE: rv = put_attr(a, &o->kt, sizeof o->kt); break;
        case CKA_LABEL: rv = put_attr(a, o->label, o->label_len); break;
        case CKA_PARAMETER_SET: rv = put_attr(a, &o->ps, sizeof o->ps); break;
        case CKA_VALUE:
            if (o->cls == CKO_PRIVATE_KEY) {
                a->ulValueLen = (CK_ULONG)-1;
                rv = CKR_ATTRIBUTE_SENSITIVE;
            } else {
                rv = put_attr(a, o->pub, PK_BYTES);
            }
            break;
        default:
            a->ulValueLen = (CK_ULONG)-1;
            rv = CKR_ATTRIBUTE_TYPE_INVALID;
        }
        if (rv != CKR_OK) ret = rv;
    }
    return ret;
}

CK_RV C_DestroyObject(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    obj_t *o = get(h);
    if (!o) return CKR_OBJECT_HANDLE_INVALID;
    memset(o, 0, sizeof *o);
    return save();
}

static int find_attr(const CK_ATTRIBUTE *t, CK_ULONG n, CK_ATTRIBUTE_TYPE type,
                     const CK_ATTRIBUTE **out) {
    for (CK_ULONG i = 0; i < n; i++)
        if (t[i].type == type) { *out = &t[i]; return 1; }
    return 0;
}

CK_RV C_GenerateKeyPair(CK_SESSION_HANDLE s, CK_MECHANISM *mech,
                        CK_ATTRIBUTE *pubt, CK_ULONG npub,
                        CK_ATTRIBUTE *privt, CK_ULONG npriv,
                        CK_OBJECT_HANDLE *hpub, CK_OBJECT_HANDLE *hpriv) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    if (!logged_in) return CKR_USER_NOT_LOGGED_IN;
    if (!mech || mech->mechanism != CKM_ML_DSA_KEY_PAIR_GEN)
        return CKR_MECHANISM_INVALID;
    const CK_ATTRIBUTE *ps = NULL, *pl = NULL, *vl = NULL;
    if (!find_attr(pubt, npub, CKA_PARAMETER_SET, &ps))
        return CKR_TEMPLATE_INCOMPLETE;
    CK_ULONG psv;
    if (ps->ulValueLen != sizeof psv) return CKR_ATTRIBUTE_VALUE_INVALID;
    memcpy(&psv, ps->pValue, sizeof psv);
    if (psv != CKP_ML_DSA_65) return CKR_ATTRIBUTE_VALUE_INVALID;
    if (!find_attr(pubt, npub, CKA_LABEL, &pl) ||
        !find_attr(privt, npriv, CKA_LABEL, &vl) ||
        pl->ulValueLen >= MAX_LABEL || vl->ulValueLen >= MAX_LABEL)
        return CKR_TEMPLATE_INCOMPLETE;
    int a = -1, b = -1;
    for (int i = 0; i < MAX_OBJ; i++) {
        if (objs[i].used) continue;
        if (a < 0) a = i;
        else if (b < 0) { b = i; break; }
    }
    if (b < 0) return CKR_DEVICE_MEMORY;
    obj_t *pub = &objs[a], *priv = &objs[b];
    memset(pub, 0, sizeof *pub);
    memset(priv, 0, sizeof *priv);
    if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pub->pub, priv->sk) != 0)
        return CKR_FUNCTION_FAILED;
    memcpy(priv->pub, pub->pub, PK_BYTES);
    pub->used = priv->used = 1;
    pub->cls = CKO_PUBLIC_KEY;
    priv->cls = CKO_PRIVATE_KEY;
    pub->kt = priv->kt = CKK_ML_DSA;
    pub->ps = priv->ps = CKP_ML_DSA_65;
    pub->label_len = pl->ulValueLen;
    memcpy(pub->label, pl->pValue, pl->ulValueLen);
    priv->label_len = vl->ulValueLen;
    memcpy(priv->label, vl->pValue, vl->ulValueLen);
    *hpub = (CK_OBJECT_HANDLE)(a + 1);
    *hpriv = (CK_OBJECT_HANDLE)(b + 1);
    return save();
}

CK_RV C_SignInit(CK_SESSION_HANDLE s, CK_MECHANISM *mech, CK_OBJECT_HANDLE h) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    if (!logged_in) return CKR_USER_NOT_LOGGED_IN;
    if (sign_active) return CKR_OPERATION_ACTIVE;
    obj_t *o = get(h);
    if (!o) return CKR_KEY_HANDLE_INVALID;
    if (!mech || mech->mechanism != CKM_ML_DSA) return CKR_MECHANISM_INVALID;
    if (mech->pParameter || mech->ulParameterLen) return CKR_MECHANISM_PARAM_INVALID;
    if (o->cls != CKO_PRIVATE_KEY || o->kt != CKK_ML_DSA)
        return CKR_KEY_TYPE_INCONSISTENT;
    sign_key = h;
    sign_active = 1;
    return CKR_OK;
}

CK_RV C_Sign(CK_SESSION_HANDLE s, unsigned char *data, CK_ULONG len,
             unsigned char *sig, CK_ULONG *siglen) {
    if (s != 1 || !session_open) return CKR_SESSION_HANDLE_INVALID;
    if (!sign_active) return CKR_OPERATION_NOT_INITIALIZED;
    if (!sig) { *siglen = SIG_BYTES; return CKR_OK; }
    if (*siglen < SIG_BYTES) { *siglen = SIG_BYTES; return CKR_BUFFER_TOO_SMALL; }
    obj_t *o = get(sign_key);
    sign_active = 0;
    if (!o) return CKR_KEY_HANDLE_INVALID;
    size_t out = 0;
    if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(sig, &out, data, len,
                                                    o->sk) != 0)
        return CKR_FUNCTION_FAILED;
    *siglen = (CK_ULONG)out;
    return CKR_OK;
}

static CK_FUNCTION_LIST fl;

__attribute__((visibility("default")))
CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR *out) {
    if (!out) return CKR_ARGUMENTS_BAD;
    memset(&fl, 0, sizeof fl);
    fl.version.major = 2;
    fl.version.minor = 40;
    fl.C_Initialize = C_Initialize;
    fl.C_Finalize = C_Finalize;
    fl.C_GetFunctionList = C_GetFunctionList;
    fl.C_GetSlotList = C_GetSlotList;
    fl.C_GetTokenInfo = C_GetTokenInfo;
    fl.C_OpenSession = C_OpenSession;
    fl.C_CloseSession = C_CloseSession;
    fl.C_Login = C_Login;
    fl.C_Logout = C_Logout;
    fl.C_FindObjectsInit = C_FindObjectsInit;
    fl.C_FindObjects = C_FindObjects;
    fl.C_FindObjectsFinal = C_FindObjectsFinal;
    fl.C_GetAttributeValue = C_GetAttributeValue;
    fl.C_DestroyObject = C_DestroyObject;
    fl.C_GenerateKeyPair = C_GenerateKeyPair;
    fl.C_SignInit = C_SignInit;
    fl.C_Sign = C_Sign;
    *out = &fl;
    return CKR_OK;
}
