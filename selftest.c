/*
 * softhsm2pqc-selftest: checks that a SoftHSM module works, the post-quantum
 * algorithms above all, through the PKCS#11 interface an application uses.
 *
 *   softhsm2pqc-selftest [MODULE]
 *
 * MODULE defaults to /usr/local/lib/softhsm/libsofthsm2.so. The test makes a
 * token of its own in a temporary directory, so it needs no configuration, no
 * softhsm2-util and no shell, and leaves nothing behind. Each check prints a
 * line; the exit status is 0 only when all of them pass.
 *
 * It is built in the Dockerfile against the pkcs11.h of the SoftHSM source.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pkcs11.h"

#define LEN(a) (sizeof(a) / sizeof((a)[0]))

static void *module_handle;
static CK_FUNCTION_LIST_3_2_PTR p11;
static CK_SESSION_HANDLE session;
static char workdir[4096];
static int failures;

static CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
static CK_UTF8CHAR so_pin[] = "so-12345678", user_pin[] = "user-1234";
/*
 * What every check signs. CKM_ECDSA signs a digest and not a message, so this
 * has the length of a SHA-256 digest and serves as one.
 */
static CK_BYTE message[] = "softhsm2pqc self-test: 32 bytes!";
#define MESSAGE_LEN (sizeof(message) - 1)
_Static_assert(MESSAGE_LEN == 32, "the message is also the digest that CKM_ECDSA signs");

static int rm_entry(const char *path, const struct stat *sb, int flag, struct FTW *ftw)
{
    (void)sb, (void)flag, (void)ftw;
    return remove(path);
}

static void cleanup(void)
{
    if (workdir[0] != '\0')
        nftw(workdir, rm_entry, 16, FTW_DEPTH | FTW_PHYS);
}

/* For a step the rest depends on. */
static void must(CK_RV rv, const char *what)
{
    if (rv == CKR_OK)
        return;
    printf("FAIL %s: CKR 0x%lx\n", what, (unsigned long)rv);
    exit(1);
}

static void result(int ok, const char *name, const char *detail)
{
    printf("%s %s%s%s\n", ok ? "ok  " : "FAIL", name, detail[0] ? ": " : "", detail);
    if (!ok)
        failures++;
}

/* A configuration and an empty token directory that nothing else uses. */
static void make_workdir(void)
{
    const char *tmp = getenv("TMPDIR");
    char path[sizeof(workdir) + 32];
    FILE *conf;

    snprintf(workdir, sizeof(workdir), "%s/softhsm2pqc-selftest-XXXXXX", tmp && tmp[0] ? tmp : "/tmp");
    if (mkdtemp(workdir) == NULL) {
        perror(workdir);
        workdir[0] = '\0';
        exit(1);
    }
    atexit(cleanup);

    snprintf(path, sizeof(path), "%s/tokens", workdir);
    if (mkdir(path, 0700) != 0) {
        perror(path);
        exit(1);
    }
    snprintf(path, sizeof(path), "%s/softhsm2.conf", workdir);
    conf = fopen(path, "w");
    if (conf == NULL) {
        perror(path);
        exit(1);
    }
    fprintf(conf, "directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n", workdir);
    fclose(conf);
    setenv("SOFTHSM2_CONF", path, 1);
}

/*
 * An application that uses OpenSSL has the host's libcrypto in its global
 * scope before it loads the module. The module carries an OpenSSL of its own
 * and must use that one: a host OpenSSL older than 3.5 has no PQC, so if the
 * module bound to it the checks below would fail.
 */
static void load_host_openssl(void)
{
    void *lib = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_GLOBAL);
    const char *(*version)(int);

    if (lib == NULL) {
        printf("note the host has no libcrypto.so.3\n");
        return;
    }
    version = (const char *(*)(int))dlsym(lib, "OpenSSL_version");
    printf("note %s of the host is loaded first\n", version ? version(0) : "the OpenSSL");
}

static void load(const char *module)
{
    CK_C_GetInterface get_interface;
    CK_INTERFACE_PTR interface = NULL;
    CK_VERSION *version;

    module_handle = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    if (module_handle == NULL) {
        printf("FAIL load %s: %s\n", module, dlerror());
        exit(1);
    }
    /* C_EncapsulateKey is in the 3.2 function list only. */
    get_interface = (CK_C_GetInterface)dlsym(module_handle, "C_GetInterface");
    if (get_interface == NULL) {
        printf("FAIL %s has no C_GetInterface: not a PKCS#11 3.x module\n", module);
        exit(1);
    }
    must(get_interface((CK_UTF8CHAR_PTR) "PKCS 11", NULL, &interface, 0), "C_GetInterface");
    version = (CK_VERSION *)interface->pFunctionList;
    if (version->major != 3 || version->minor < 2) {
        printf("FAIL the module offers PKCS#11 %d.%d, 3.2 is needed\n", version->major, version->minor);
        exit(1);
    }
    p11 = (CK_FUNCTION_LIST_3_2_PTR)interface->pFunctionList;
}

/* The slot of the token with this label; an initialized token gets a new slot. */
static CK_SLOT_ID find_token(const char *label)
{
    CK_SLOT_ID slots[64];
    CK_ULONG count = LEN(slots), i;
    CK_TOKEN_INFO info;
    char padded[33];

    snprintf(padded, sizeof(padded), "%-32s", label);
    must(p11->C_GetSlotList(CK_TRUE, slots, &count), "C_GetSlotList");
    for (i = 0; i < count; i++) {
        must(p11->C_GetTokenInfo(slots[i], &info), "C_GetTokenInfo");
        if ((info.flags & CKF_TOKEN_INITIALIZED) && memcmp(info.label, padded, 32) == 0)
            return slots[i];
    }
    printf("FAIL token %s not found\n", label);
    exit(1);
}

static void open_token(const char *label)
{
    must(p11->C_OpenSession(find_token(label), CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session),
         "C_OpenSession");
    must(p11->C_Login(session, CKU_USER, user_pin, sizeof(user_pin) - 1), "C_Login");
}

static void init_token(const char *label)
{
    CK_SLOT_ID slots[64];
    CK_ULONG count = LEN(slots);
    CK_UTF8CHAR padded[33];
    CK_INFO info;
    char detail[128];

    must(p11->C_Initialize(NULL), "C_Initialize");
    must(p11->C_GetInfo(&info), "C_GetInfo");
    snprintf(detail, sizeof(detail), "library %d.%d, Cryptoki %d.%d", info.libraryVersion.major,
             info.libraryVersion.minor, info.cryptokiVersion.major, info.cryptokiVersion.minor);
    result(1, "load", detail);

    must(p11->C_GetSlotList(CK_FALSE, slots, &count), "C_GetSlotList");
    if (count == 0) {
        printf("FAIL no slot\n");
        exit(1);
    }
    snprintf((char *)padded, sizeof(padded), "%-32s", label);
    must(p11->C_InitToken(slots[0], so_pin, sizeof(so_pin) - 1, padded), "C_InitToken");

    must(p11->C_OpenSession(find_token(label), CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session),
         "C_OpenSession");
    must(p11->C_Login(session, CKU_SO, so_pin, sizeof(so_pin) - 1), "C_Login SO");
    must(p11->C_InitPIN(session, user_pin, sizeof(user_pin) - 1), "C_InitPIN");
    must(p11->C_Logout(session), "C_Logout");
    must(p11->C_Login(session, CKU_USER, user_pin, sizeof(user_pin) - 1), "C_Login");
}

static void check_mechanisms(void)
{
    static const struct {
        CK_MECHANISM_TYPE type;
        const char *name;
    } wanted[] = {
        {CKM_ML_DSA_KEY_PAIR_GEN, "CKM_ML_DSA_KEY_PAIR_GEN"},   {CKM_ML_DSA, "CKM_ML_DSA"},
        {CKM_ML_KEM_KEY_PAIR_GEN, "CKM_ML_KEM_KEY_PAIR_GEN"},   {CKM_ML_KEM, "CKM_ML_KEM"},
        {CKM_SLH_DSA_KEY_PAIR_GEN, "CKM_SLH_DSA_KEY_PAIR_GEN"}, {CKM_SLH_DSA, "CKM_SLH_DSA"},
    };
    CK_SESSION_INFO info;
    CK_MECHANISM_TYPE list[512];
    CK_ULONG count = LEN(list), i, j;

    must(p11->C_GetSessionInfo(session, &info), "C_GetSessionInfo");
    must(p11->C_GetMechanismList(info.slotID, list, &count), "C_GetMechanismList");
    for (i = 0; i < LEN(wanted); i++) {
        for (j = 0; j < count && list[j] != wanted[i].type; j++)
            ;
        result(j < count, wanted[i].name, j < count ? "" : "not in the mechanism list");
    }
}

/*
 * Signs the message, verifies the signature, and makes sure a changed message
 * is rejected. sig_len is the exact length the algorithm must give, or 0.
 */
static void sign_verify(const char *name, CK_MECHANISM_TYPE type, CK_OBJECT_HANDLE pub, CK_OBJECT_HANDLE priv,
                        CK_ULONG sig_len)
{
    static CK_BYTE sig[65536];
    CK_MECHANISM mech = {type, NULL, 0};
    CK_ULONG len = sizeof(sig);
    CK_BYTE changed[MESSAGE_LEN];
    CK_RV rv;
    char detail[128];

    rv = p11->C_SignInit(session, &mech, priv);
    if (rv == CKR_OK)
        rv = p11->C_Sign(session, message, MESSAGE_LEN, sig, &len);
    if (rv != CKR_OK) {
        snprintf(detail, sizeof(detail), "sign CKR 0x%lx", (unsigned long)rv);
        result(0, name, detail);
        return;
    }
    if (sig_len != 0 && len != sig_len) {
        snprintf(detail, sizeof(detail), "signature of %lu bytes, expected %lu", (unsigned long)len,
                 (unsigned long)sig_len);
        result(0, name, detail);
        return;
    }
    rv = p11->C_VerifyInit(session, &mech, pub);
    if (rv == CKR_OK)
        rv = p11->C_Verify(session, message, MESSAGE_LEN, sig, len);
    if (rv != CKR_OK) {
        snprintf(detail, sizeof(detail), "verify CKR 0x%lx", (unsigned long)rv);
        result(0, name, detail);
        return;
    }
    memcpy(changed, message, MESSAGE_LEN);
    changed[0] ^= 1;
    rv = p11->C_VerifyInit(session, &mech, pub);
    if (rv == CKR_OK)
        rv = p11->C_Verify(session, changed, MESSAGE_LEN, sig, len);
    if (rv != CKR_SIGNATURE_INVALID) {
        snprintf(detail, sizeof(detail), "a changed message gave CKR 0x%lx, not CKR_SIGNATURE_INVALID",
                 (unsigned long)rv);
        result(0, name, detail);
        return;
    }
    snprintf(detail, sizeof(detail), "signature of %lu bytes", (unsigned long)len);
    result(1, name, detail);
}

/* A signature key pair of a PQC algorithm, kept on the token under the label. */
static CK_RV generate_pqc(CK_MECHANISM_TYPE gen, CK_KEY_TYPE type, CK_ULONG parameter_set, const char *label,
                          CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *priv)
{
    CK_MECHANISM mech = {gen, NULL, 0};
    CK_ATTRIBUTE pub_tmpl[] = {
        {CKA_PARAMETER_SET, &parameter_set, sizeof(parameter_set)},
        {CKA_KEY_TYPE, &type, sizeof(type)},
        {CKA_LABEL, (void *)label, strlen(label)},
        {CKA_TOKEN, &yes, sizeof(yes)},
        {CKA_VERIFY, &yes, sizeof(yes)},
    };
    CK_ATTRIBUTE priv_tmpl[] = {
        {CKA_KEY_TYPE, &type, sizeof(type)},      {CKA_LABEL, (void *)label, strlen(label)},
        {CKA_TOKEN, &yes, sizeof(yes)},           {CKA_PRIVATE, &yes, sizeof(yes)},
        {CKA_SENSITIVE, &yes, sizeof(yes)},       {CKA_EXTRACTABLE, &no, sizeof(no)},
        {CKA_SIGN, &yes, sizeof(yes)},
    };

    return p11->C_GenerateKeyPair(session, &mech, pub_tmpl, LEN(pub_tmpl), priv_tmpl, LEN(priv_tmpl), pub, priv);
}

struct pqc_sig {
    const char *name;
    CK_ULONG parameter_set;
    CK_ULONG sig_len; /* FIPS 204 table 2, FIPS 205 table 2 */
};

static void check_pqc_signatures(CK_MECHANISM_TYPE gen, CK_MECHANISM_TYPE sign, CK_KEY_TYPE type,
                                 const struct pqc_sig *sets, size_t count)
{
    CK_OBJECT_HANDLE pub, priv;
    char detail[64];
    size_t i;
    CK_RV rv;

    for (i = 0; i < count; i++) {
        rv = generate_pqc(gen, type, sets[i].parameter_set, sets[i].name, &pub, &priv);
        if (rv != CKR_OK) {
            snprintf(detail, sizeof(detail), "generate CKR 0x%lx", (unsigned long)rv);
            result(0, sets[i].name, detail);
            continue;
        }
        sign_verify(sets[i].name, sign, pub, priv, sets[i].sig_len);
    }
}

static void check_ml_dsa(void)
{
    static const struct pqc_sig sets[] = {
        {"ML-DSA-44", CKP_ML_DSA_44, 2420},
        {"ML-DSA-65", CKP_ML_DSA_65, 3309},
        {"ML-DSA-87", CKP_ML_DSA_87, 4627},
    };
    check_pqc_signatures(CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA, CKK_ML_DSA, sets, LEN(sets));
}

static void check_slh_dsa(void)
{
    static const struct pqc_sig sets[] = {
        {"SLH-DSA-SHA2-128s", CKP_SLH_DSA_SHA2_128S, 7856},    {"SLH-DSA-SHAKE-128s", CKP_SLH_DSA_SHAKE_128S, 7856},
        {"SLH-DSA-SHA2-128f", CKP_SLH_DSA_SHA2_128F, 17088},   {"SLH-DSA-SHAKE-128f", CKP_SLH_DSA_SHAKE_128F, 17088},
        {"SLH-DSA-SHA2-192s", CKP_SLH_DSA_SHA2_192S, 16224},   {"SLH-DSA-SHAKE-192s", CKP_SLH_DSA_SHAKE_192S, 16224},
        {"SLH-DSA-SHA2-192f", CKP_SLH_DSA_SHA2_192F, 35664},   {"SLH-DSA-SHAKE-192f", CKP_SLH_DSA_SHAKE_192F, 35664},
        {"SLH-DSA-SHA2-256s", CKP_SLH_DSA_SHA2_256S, 29792},   {"SLH-DSA-SHAKE-256s", CKP_SLH_DSA_SHAKE_256S, 29792},
        {"SLH-DSA-SHA2-256f", CKP_SLH_DSA_SHA2_256F, 49856},   {"SLH-DSA-SHAKE-256f", CKP_SLH_DSA_SHAKE_256F, 49856},
    };
    check_pqc_signatures(CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKK_SLH_DSA, sets, LEN(sets));
}

/* One side encapsulates, the other decapsulates: both must hold the same AES key. */
static void check_ml_kem(void)
{
    static const struct {
        const char *name;
        CK_ULONG parameter_set;
        CK_ULONG ciphertext_len; /* FIPS 203 table 3 */
    } sets[] = {
        {"ML-KEM-512", CKP_ML_KEM_512, 768},
        {"ML-KEM-768", CKP_ML_KEM_768, 1088},
        {"ML-KEM-1024", CKP_ML_KEM_1024, 1568},
    };
    CK_KEY_TYPE kem = CKK_ML_KEM, aes = CKK_AES;
    CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
    CK_MECHANISM gen = {CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0}, mech = {CKM_ML_KEM, NULL, 0};
    CK_MECHANISM ecb = {CKM_AES_ECB, NULL, 0};
    CK_ATTRIBUTE key_tmpl[] = {
        {CKA_CLASS, &secret, sizeof(secret)},
        {CKA_KEY_TYPE, &aes, sizeof(aes)},
        {CKA_ENCRYPT, &yes, sizeof(yes)},
        {CKA_DECRYPT, &yes, sizeof(yes)},
    };
    size_t i;

    for (i = 0; i < LEN(sets); i++) {
        CK_ULONG parameter_set = sets[i].parameter_set;
        CK_ATTRIBUTE pub_tmpl[] = {
            {CKA_PARAMETER_SET, &parameter_set, sizeof(parameter_set)},
            {CKA_KEY_TYPE, &kem, sizeof(kem)},
            {CKA_ENCAPSULATE, &yes, sizeof(yes)},
        };
        CK_ATTRIBUTE priv_tmpl[] = {
            {CKA_KEY_TYPE, &kem, sizeof(kem)},
            {CKA_DECAPSULATE, &yes, sizeof(yes)},
            {CKA_SENSITIVE, &yes, sizeof(yes)},
            {CKA_EXTRACTABLE, &no, sizeof(no)},
        };
        CK_OBJECT_HANDLE pub, priv, sent = CK_INVALID_HANDLE, received = CK_INVALID_HANDLE;
        CK_BYTE ciphertext[2048], block[16] = "0123456789abcde", sealed[16], opened[16];
        CK_ULONG ciphertext_len = sizeof(ciphertext), sealed_len = sizeof(sealed), opened_len = sizeof(opened);
        const char *step = "generate";
        char detail[96];
        CK_RV rv;

        rv = p11->C_GenerateKeyPair(session, &gen, pub_tmpl, LEN(pub_tmpl), priv_tmpl, LEN(priv_tmpl), &pub, &priv);
        if (rv == CKR_OK) {
            step = "encapsulate";
            rv = p11->C_EncapsulateKey(session, &mech, pub, key_tmpl, LEN(key_tmpl), ciphertext, &ciphertext_len,
                                       &sent);
        }
        if (rv == CKR_OK) {
            step = "decapsulate";
            rv = p11->C_DecapsulateKey(session, &mech, priv, key_tmpl, LEN(key_tmpl), ciphertext, ciphertext_len,
                                       &received);
        }
        if (rv == CKR_OK) {
            step = "encrypt with the encapsulated key";
            rv = p11->C_EncryptInit(session, &ecb, sent);
            if (rv == CKR_OK)
                rv = p11->C_Encrypt(session, block, sizeof(block), sealed, &sealed_len);
        }
        if (rv == CKR_OK) {
            step = "decrypt with the decapsulated key";
            rv = p11->C_DecryptInit(session, &ecb, received);
            if (rv == CKR_OK)
                rv = p11->C_Decrypt(session, sealed, sealed_len, opened, &opened_len);
        }
        if (rv != CKR_OK) {
            snprintf(detail, sizeof(detail), "%s CKR 0x%lx", step, (unsigned long)rv);
            result(0, sets[i].name, detail);
        } else if (ciphertext_len != sets[i].ciphertext_len) {
            snprintf(detail, sizeof(detail), "ciphertext of %lu bytes, expected %lu", (unsigned long)ciphertext_len,
                     (unsigned long)sets[i].ciphertext_len);
            result(0, sets[i].name, detail);
        } else if (opened_len != sizeof(block) || memcmp(opened, block, sizeof(block)) != 0) {
            result(0, sets[i].name, "the two sides hold different keys");
        } else {
            snprintf(detail, sizeof(detail), "ciphertext of %lu bytes, shared key agrees",
                     (unsigned long)ciphertext_len);
            result(1, sets[i].name, detail);
        }
    }
}

/* The algorithms applications already use must not be lost with the bundled OpenSSL. */
static void check_classic(void)
{
    static CK_BYTE exponent[] = {0x01, 0x00, 0x01};
    static CK_BYTE p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
    static CK_BYTE ed25519[] = {0x06, 0x03, 0x2b, 0x65, 0x70};
    CK_ULONG bits = 2048;
    CK_ATTRIBUTE priv_tmpl[] = {
        {CKA_SIGN, &yes, sizeof(yes)},
        {CKA_SENSITIVE, &yes, sizeof(yes)},
        {CKA_EXTRACTABLE, &no, sizeof(no)},
    };
    CK_ATTRIBUTE rsa_tmpl[] = {
        {CKA_MODULUS_BITS, &bits, sizeof(bits)},
        {CKA_PUBLIC_EXPONENT, exponent, sizeof(exponent)},
        {CKA_VERIFY, &yes, sizeof(yes)},
    };
    CK_ATTRIBUTE p256_tmpl[] = {{CKA_EC_PARAMS, p256, sizeof(p256)}, {CKA_VERIFY, &yes, sizeof(yes)}};
    CK_ATTRIBUTE ed_tmpl[] = {{CKA_EC_PARAMS, ed25519, sizeof(ed25519)}, {CKA_VERIFY, &yes, sizeof(yes)}};
    struct {
        const char *name;
        CK_MECHANISM gen;
        CK_ATTRIBUTE *pub_tmpl;
        CK_ULONG pub_count;
        CK_MECHANISM_TYPE sign;
        CK_ULONG sig_len;
    } keys[] = {
        {"RSA-2048 SHA256-PKCS", {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0}, rsa_tmpl, LEN(rsa_tmpl),
         CKM_SHA256_RSA_PKCS, 256},
        {"ECDSA P-256", {CKM_EC_KEY_PAIR_GEN, NULL, 0}, p256_tmpl, LEN(p256_tmpl), CKM_ECDSA, 64},
        {"Ed25519", {CKM_EC_EDWARDS_KEY_PAIR_GEN, NULL, 0}, ed_tmpl, LEN(ed_tmpl), CKM_EDDSA, 64},
    };
    CK_OBJECT_HANDLE pub, priv;
    char detail[64];
    size_t i;
    CK_RV rv;

    for (i = 0; i < LEN(keys); i++) {
        rv = p11->C_GenerateKeyPair(session, &keys[i].gen, keys[i].pub_tmpl, keys[i].pub_count, priv_tmpl,
                                    LEN(priv_tmpl), &pub, &priv);
        if (rv != CKR_OK) {
            snprintf(detail, sizeof(detail), "generate CKR 0x%lx", (unsigned long)rv);
            result(0, keys[i].name, detail);
            continue;
        }
        sign_verify(keys[i].name, keys[i].sign, pub, priv, keys[i].sig_len);
    }
}

/* A key written by one library instance must be usable by the next. */
static void check_stored_key(const char *token, const char *label, CK_MECHANISM_TYPE sign, CK_ULONG sig_len)
{
    CK_OBJECT_CLASS classes[] = {CKO_PUBLIC_KEY, CKO_PRIVATE_KEY};
    CK_OBJECT_HANDLE found[2] = {CK_INVALID_HANDLE, CK_INVALID_HANDLE};
    char name[96];
    size_t i;

    must(p11->C_Finalize(NULL), "C_Finalize");
    must(p11->C_Initialize(NULL), "C_Initialize");
    open_token(token);

    snprintf(name, sizeof(name), "%s, key read back from the token", label);
    for (i = 0; i < LEN(classes); i++) {
        CK_ATTRIBUTE tmpl[] = {
            {CKA_CLASS, &classes[i], sizeof(classes[i])},
            {CKA_LABEL, (void *)label, strlen(label)},
        };
        CK_ULONG count = 0;

        must(p11->C_FindObjectsInit(session, tmpl, LEN(tmpl)), "C_FindObjectsInit");
        must(p11->C_FindObjects(session, &found[i], 1, &count), "C_FindObjects");
        must(p11->C_FindObjectsFinal(session), "C_FindObjectsFinal");
        if (count != 1) {
            result(0, name, "the key is not on the token");
            return;
        }
    }
    sign_verify(name, sign, found[0], found[1], sig_len);
}

int main(int argc, char **argv)
{
    const char *module = argc > 1 ? argv[1] : "/usr/local/lib/softhsm/libsofthsm2.so";
    const char *token = "selftest";

    setvbuf(stdout, NULL, _IOLBF, 0);
    make_workdir();
    load_host_openssl();
    load(module);
    init_token(token);

    check_mechanisms();
    check_ml_dsa();
    check_ml_kem();
    check_slh_dsa();
    check_classic();
    check_stored_key(token, "ML-DSA-65", CKM_ML_DSA, 3309);
    check_stored_key(token, "SLH-DSA-SHA2-128f", CKM_SLH_DSA, 17088);

    must(p11->C_Finalize(NULL), "C_Finalize");
    /*
     * An application unloads the module when it is done with it. The OpenSSL
     * inside has an exit handler by then, so the process must still end
     * cleanly: a crash here shows in the exit status.
     */
    dlclose(module_handle);
    if (failures != 0) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}
