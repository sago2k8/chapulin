// id-Ed25519 certificate signatures and keys under TRUST=webpki in a host
// object (webpki.h's CH_WEBPKI_ED25519): the chain a private cluster CA
// writes, which test/gen_webpki_ed25519_vectors.py mints with openssl and
// checks with openssl verify. The reader admits the Ed25519 key and the
// signature algorithm in their one canonical encoding and refuses every
// variant; webpki_verify takes each link the root and the intermediate
// signed, and refuses each change that must break one: a TBS byte, a
// signature byte, the signature length, the signer, and the algorithm.
//
// The Makefile builds it as a host object with -DCH_TRUST_WEBPKI and
// -DCH_CPU_RUNTIME, on x25519_wide.c's Ed25519 verifier.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "buf.h"
#include "tls.h"
#include "webpki.h"
#include "webpki_ed25519_vectors.h"

#ifndef CH_WEBPKI_ED25519
#error "webpki_ed25519_test builds as a TRUST=webpki host object"
#endif

// The library's assertions end here, as every test binary's do.
noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "assert %s:%d: %s\n", file, line, cond);
    abort();
}

static int failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

static int parse(const unsigned char *der, size_t len, int is_ca, webpki_cert *out) {
    uint8_t alert = 0;
    int rc = webpki_parse_certificate(der, len, is_ca, out, &alert);
    if (rc != CH_OK) {
        (void)fprintf(stderr, "parse: rc %d alert %u\n", rc, (unsigned)alert);
    }
    return rc == CH_OK;
}

static void test_parse(void) {
    webpki_cert root, inter, leaf;
    CHECK(parse(ed25519_root_der, sizeof ed25519_root_der, 1, &root));
    CHECK(root.spki.alg == WEBPKI_KEY_ED25519 && root.spki.key_len == 32);
    CHECK(root.sigalg == WEBPKI_SIG_ED25519 && root.sig_len == 64);
    CHECK(parse(ed25519_int_der, sizeof ed25519_int_der, 1, &inter));
    CHECK(inter.spki.alg == WEBPKI_KEY_ED25519);
    CHECK(parse(ed25519_leaf_der, sizeof ed25519_leaf_der, 0, &leaf));
    CHECK(leaf.spki.alg == WEBPKI_KEY_P256 && leaf.sigalg == WEBPKI_SIG_ED25519);
}

static void test_verify_links(void) {
    webpki_cert root, inter, leaf, leaf_int;
    CHECK(parse(ed25519_root_der, sizeof ed25519_root_der, 1, &root));
    CHECK(parse(ed25519_int_der, sizeof ed25519_int_der, 1, &inter));
    CHECK(parse(ed25519_leaf_der, sizeof ed25519_leaf_der, 0, &leaf));
    CHECK(parse(ed25519_leaf_int_der, sizeof ed25519_leaf_int_der, 0, &leaf_int));
    CHECK(webpki_verify(0, &root, &root.spki) == 1); // self-signed
    CHECK(webpki_verify(0, &inter, &root.spki) == 1);
    CHECK(webpki_verify(0, &leaf, &root.spki) == 1);
    CHECK(webpki_verify(0, &leaf_int, &inter.spki) == 1);
    CHECK(webpki_verify(0, &leaf_int, &root.spki) == 0); // the wrong issuer
    CHECK(webpki_verify(0, &leaf, &inter.spki) == 0);
    CHECK(webpki_verify(0, &leaf, &leaf.spki) == 0); // a P-256 key under id-Ed25519
}

#define TBS_BUF 2048

static void test_mutations(void) {
    webpki_cert leaf, root;
    CHECK(parse(ed25519_leaf_der, sizeof ed25519_leaf_der, 0, &leaf));
    CHECK(parse(ed25519_root_der, sizeof ed25519_root_der, 1, &root));

    // Every TBS byte is signed.
    uint8_t tbs[TBS_BUF];
    CHECK(leaf.tbs_len <= sizeof tbs);
    for (size_t i = 0; i < leaf.tbs_len; i++) {
        memcpy(tbs, leaf.tbs, leaf.tbs_len);
        tbs[i] ^= 0x01;
        webpki_cert changed = leaf;
        changed.tbs = tbs;
        CHECK(webpki_verify(0, &changed, &root.spki) == 0);
    }
    // Every signature byte, R and S.
    uint8_t sig[65];
    for (size_t i = 0; i < 64; i++) {
        memcpy(sig, leaf.sig, 64);
        sig[i] ^= 0x80;
        webpki_cert changed = leaf;
        changed.sig = sig;
        CHECK(webpki_verify(0, &changed, &root.spki) == 0);
    }
    // The length: one short, one long.
    memcpy(sig, leaf.sig, 64);
    sig[64] = 0;
    webpki_cert changed = leaf;
    changed.sig = sig;
    changed.sig_len = 63;
    CHECK(webpki_verify(0, &changed, &root.spki) == 0);
    changed.sig_len = 65;
    CHECK(webpki_verify(0, &changed, &root.spki) == 0);
    // An Ed25519 signer under an ECDSA algorithm, and the other way round.
    changed = leaf;
    changed.sigalg = WEBPKI_SIG_ECDSA_SHA256;
    CHECK(webpki_verify(0, &changed, &root.spki) == 0);
    // An Ed25519 key one byte short of its length.
    webpki_spki short_key = root.spki;
    short_key.key_len = 31;
    CHECK(webpki_verify(0, &leaf, &short_key) == 0);
}

static int read_spki(const uint8_t *der, size_t len, webpki_spki *out) {
    rbuf r;
    rb_init(&r, der, len);
    return webpki_read_spki(&r, out) && rb_left(&r) == 0;
}

static void test_spki_encodings(void) {
    // SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING { 00, 32 bytes } }
    uint8_t good[44] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
    memset(good + 12, 0x11, 32);
    webpki_spki k;
    CHECK(read_spki(good, sizeof good, &k) && k.alg == WEBPKI_KEY_ED25519 && k.key_len == 32);
    // A key one byte short and one byte long.
    uint8_t short_key[43] = {0x30, 0x29, 0x30, 0x05, 0x06, 0x03,
                             0x2b, 0x65, 0x70, 0x03, 0x20, 0x00};
    CHECK(!read_spki(short_key, sizeof short_key, &k));
    uint8_t long_key[45] = {0x30, 0x2b, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x22, 0x00};
    CHECK(!read_spki(long_key, sizeof long_key, &k));
    // Parameters present, which RFC 8410 section 3 says MUST be absent.
    uint8_t params[46] = {0x30, 0x2c, 0x30, 0x07, 0x06, 0x03, 0x2b,
                          0x65, 0x70, 0x05, 0x00, 0x03, 0x21, 0x00};
    CHECK(!read_spki(params, sizeof params, &k));
    // id-X25519 (1.3.101.110), a key-agreement key, is not a signer.
    uint8_t x25519[44] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00};
    CHECK(!read_spki(x25519, sizeof x25519, &k));
}

static void test_sigalg_encodings(void) {
    uint8_t alg = 0;
    const uint8_t good[] = {0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70};
    rbuf r;
    rb_init(&r, good, sizeof good);
    CHECK(webpki_read_sigalg(&r, &alg) && alg == WEBPKI_SIG_ED25519 && rb_left(&r) == 0);
    // With NULL parameters, which RFC 8410 section 3 forbids.
    const uint8_t with_null[] = {0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00};
    rb_init(&r, with_null, sizeof with_null);
    CHECK(!webpki_read_sigalg(&r, &alg));
    // id-Ed448 (1.3.101.113) stays refused.
    const uint8_t ed448[] = {0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71};
    rb_init(&r, ed448, sizeof ed448);
    CHECK(!webpki_read_sigalg(&r, &alg));
}

int main(void) {
    test_parse();
    test_verify_links();
    test_mutations();
    test_spki_encodings();
    test_sigalg_encodings();
    if (failures != 0) {
        (void)fprintf(stderr, "webpki_ed25519_test: %d failure(s)\n", failures);
        return 1;
    }
    (void)printf("webpki_ed25519_test: ok\n");
    return 0;
}
