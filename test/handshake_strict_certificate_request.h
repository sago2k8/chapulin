// The CertificateRequest parser of a TRUST=webpki build
// (hsp_parse_certificate_request, RFC 9846 §4.3.2), split out of
// test/handshake_strict_test.c to keep that file inside the 500-line
// limit. The client answers a request with an empty Certificate
// (docs/decisions.md 254), so the parser reads the message's framing and
// its one mandatory extension, and nothing it names changes the answer.
// Each rule gets its boundary pair, and each refusal its alert: the
// caller's seed for framing, illegal_parameter for a non-empty context or
// an extension of the ClientHello's, missing_extension for a block with
// no signature_algorithms. Included by that file alone.
#ifndef CH_TEST_HANDSHAKE_STRICT_CERTIFICATE_REQUEST_H
#define CH_TEST_HANDSHAKE_STRICT_CERTIFICATE_REQUEST_H

#ifdef CH_TRUST_WEBPKI
// A seed no refusal writes, so a row that reads it back knows the parser
// kept the caller's alert.
#define CERTIFICATE_REQUEST_SEED 0

// signature_algorithms naming ecdsa_secp256r1_sha256 alone, the shortest
// list §4.3.3 admits.
static const uint8_t request_schemes[] = {0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03};

// A CertificateRequest body: a certificate_request_context of context_len
// bytes, then an extensions vector holding exts whose u16 length is
// exts_len plus slack, so a row moves the vector's length alone.
static size_t make_certificate_request(uint8_t *out, size_t cap, uint8_t context_len,
                                       const uint8_t *exts, size_t exts_len, int slack) {
    wbuf w;
    wb_init(&w, out, cap);
    wb_u8(&w, context_len);
    for (uint8_t i = 0; i < context_len; i++) {
        wb_u8(&w, 0x5a);
    }
    wb_u16(&w, (uint16_t)((int)exts_len + slack));
    wb_bytes(&w, exts, exts_len);
    CHECK(!w.err);
    return w.len;
}

// Parses a request holding exts with an empty context and an exact
// vector, and hands back the alert, seeded with CERTIFICATE_REQUEST_SEED.
static int certificate_request_row(const uint8_t *exts, size_t n, uint8_t *alert) {
    uint8_t body[128];
    size_t len = make_certificate_request(body, sizeof body, 0, exts, n, 0);
    *alert = CERTIFICATE_REQUEST_SEED;
    return hsp_parse_certificate_request(body, len, alert);
}

// exts with request_schemes ahead of one more extension of type ext and
// a two-byte body.
static size_t schemes_and(uint8_t *out, uint16_t ext) {
    wbuf w;
    wb_init(&w, out, 32);
    wb_bytes(&w, request_schemes, sizeof request_schemes);
    wb_u16(&w, ext);
    wb_u16(&w, 2);
    wb_u16(&w, 0);
    CHECK(!w.err);
    return w.len;
}

// What §4.3.2 asks of the message: the empty context, and a block that
// holds signature_algorithms and fills the body. Each pair keeps the
// bytes and moves one length.
static void test_certificate_request_framing(void) {
    uint8_t body[64];
    uint8_t alert = CERTIFICATE_REQUEST_SEED;
    size_t len =
        make_certificate_request(body, sizeof body, 0, request_schemes, sizeof request_schemes, 0);
    CHECK(hsp_parse_certificate_request(body, len, &alert) == CH_OK);
    CHECK(alert == CERTIFICATE_REQUEST_SEED);
    // The vector one byte past the body, and one byte short of it.
    len =
        make_certificate_request(body, sizeof body, 0, request_schemes, sizeof request_schemes, 1);
    CHECK(hsp_parse_certificate_request(body, len, &alert) == CH_EPROTO);
    CHECK(alert == CERTIFICATE_REQUEST_SEED);
    len =
        make_certificate_request(body, sizeof body, 0, request_schemes, sizeof request_schemes, -1);
    CHECK(hsp_parse_certificate_request(body, len, &alert) == CH_EPROTO);
    CHECK(alert == CERTIFICATE_REQUEST_SEED);
    // A body that ends inside the context length, and one that ends
    // inside the vector length.
    CHECK(hsp_parse_certificate_request(body, 0, &alert) == CH_EPROTO);
    CHECK(hsp_parse_certificate_request(body, 2, &alert) == CH_EPROTO);
    CHECK(alert == CERTIFICATE_REQUEST_SEED);
    // A one-byte context: only post-handshake authentication fills it.
    len =
        make_certificate_request(body, sizeof body, 1, request_schemes, sizeof request_schemes, 0);
    CHECK(hsp_parse_certificate_request(body, len, &alert) == CH_EPROTO);
    CHECK(alert == ALERT_ILLEGAL_PARAMETER);
    // An empty block is well-formed and lacks the mandatory extension.
    CHECK(certificate_request_row(NULL, 0, &alert) == CH_EPROTO);
    CHECK(alert == ALERT_MISSING_EXTENSION);
    // So is a block holding certificate_authorities alone.
    static const uint8_t authorities_alone[] = {0x00, 0x2f, 0x00, 0x02, 0x00, 0x00};
    CHECK(certificate_request_row(authorities_alone, sizeof authorities_alone, &alert) ==
          CH_EPROTO);
    CHECK(alert == ALERT_MISSING_EXTENSION);
    // An extension whose length runs past the block.
    static const uint8_t overrun[] = {0x00, 0x0d, 0x00, 0x05, 0x00, 0x02, 0x04, 0x03};
    CHECK(certificate_request_row(overrun, sizeof overrun, &alert) == CH_EPROTO);
    CHECK(alert == CERTIFICATE_REQUEST_SEED);
}

// supported_signature_algorithms<2..2^16-2> (§4.3.3): whole two-byte
// schemes that fill the extension, at least one of them. The schemes
// themselves are not judged, so one this client never offered passes.
static void test_certificate_request_schemes(void) {
    uint8_t alert = CERTIFICATE_REQUEST_SEED;
    static const uint8_t unknown_scheme[] = {0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0xfe, 0xfe};
    CHECK(certificate_request_row(unknown_scheme, sizeof unknown_scheme, &alert) == CH_OK);
    static const uint8_t empty_list[] = {0x00, 0x0d, 0x00, 0x02, 0x00, 0x00};
    CHECK(certificate_request_row(empty_list, sizeof empty_list, &alert) == CH_EPROTO);
    static const uint8_t half_scheme[] = {0x00, 0x0d, 0x00, 0x03, 0x00, 0x01, 0x04};
    CHECK(certificate_request_row(half_scheme, sizeof half_scheme, &alert) == CH_EPROTO);
    static const uint8_t three_halves[] = {0x00, 0x0d, 0x00, 0x05, 0x00, 0x03, 0x04, 0x03, 0x08};
    CHECK(certificate_request_row(three_halves, sizeof three_halves, &alert) == CH_EPROTO);
    // The list one byte short of the extension body, and one past it.
    static const uint8_t list_short[] = {0x00, 0x0d, 0x00, 0x05, 0x00, 0x02, 0x04, 0x03, 0x00};
    CHECK(certificate_request_row(list_short, sizeof list_short, &alert) == CH_EPROTO);
    static const uint8_t list_long[] = {0x00, 0x0d, 0x00, 0x04, 0x00, 0x03, 0x04, 0x03};
    CHECK(certificate_request_row(list_long, sizeof list_long, &alert) == CH_EPROTO);
    CHECK(alert == CERTIFICATE_REQUEST_SEED);
    // Two of them, byte-identical (§4.3: one extension of each type).
    uint8_t twice[2 * sizeof request_schemes];
    memcpy(twice, request_schemes, sizeof request_schemes);
    memcpy(twice + sizeof request_schemes, request_schemes, sizeof request_schemes);
    CHECK(certificate_request_row(twice, sizeof twice, &alert) == CH_EPROTO);
    CHECK(alert == CERTIFICATE_REQUEST_SEED);
}

// The other extensions: the ones §4.3 specifies for a CertificateRequest
// and any this client does not recognize are skipped unread, whatever
// their bodies hold (§4.3.2), and each one this client sends in its
// ClientHello is illegal_parameter (§4.3), which status_request, the
// first in the table below it, is not.
static void test_certificate_request_other_extensions(void) {
    static const uint16_t specified[] = {5, 18, 47, 48, 50, 0xfafa};
    static const uint16_t misplaced[] = {EXT_SERVER_NAME,
                                         EXT_SUPPORTED_GROUPS,
                                         EXT_ALPN,
                                         EXT_SERVER_CERTIFICATE_TYPE,
                                         EXT_RECORD_SIZE_LIMIT,
                                         EXT_PRE_SHARED_KEY,
                                         EXT_SUPPORTED_VERSIONS,
                                         EXT_COOKIE,
                                         EXT_PSK_MODES,
                                         EXT_KEY_SHARE,
                                         EXT_QUIC_TRANSPORT_PARAMS};
    uint8_t exts[32];
    uint8_t alert = CERTIFICATE_REQUEST_SEED;
    for (size_t i = 0; i < sizeof specified / sizeof specified[0]; i++) {
        size_t len = schemes_and(exts, specified[i]);
        CHECK(certificate_request_row(exts, len, &alert) == CH_OK);
    }
    for (size_t i = 0; i < sizeof misplaced / sizeof misplaced[0]; i++) {
        size_t len = schemes_and(exts, misplaced[i]);
        alert = CERTIFICATE_REQUEST_SEED;
        CHECK(certificate_request_row(exts, len, &alert) == CH_EPROTO);
        CHECK(alert == ALERT_ILLEGAL_PARAMETER);
    }
    // An unrecognized extension ahead of signature_algorithms, holding
    // bytes no reader would take.
    static const uint8_t unknown_first[] = {0xfa, 0xfa, 0x00, 0x01, 0xff, 0x00, 0x0d,
                                            0x00, 0x04, 0x00, 0x02, 0x04, 0x03};
    CHECK(certificate_request_row(unknown_first, sizeof unknown_first, &alert) == CH_OK);
}

static void test_certificate_request(void) {
    test_certificate_request_framing();
    test_certificate_request_schemes();
    test_certificate_request_other_extensions();
}
#endif

#endif
