// The rows of test/webpki_resume_test.c where the server asks for a client
// certificate (RFC 9846 §4.3.2), which a TRUST=webpki client answers with
// an empty Certificate ahead of its Finished (§4.4.2, docs/decisions.md
// 254): a server that declined the ticket and only asks, as Go's
// VerifyClientCertIfGiven does, completes the handshake, and the mock
// checks the empty Certificate and a Finished over the transcript that
// holds it. A request the client must refuse ends the handshake with its
// alert: a second one, one after the server's Certificate, one whose body
// hsp_parse_certificate_request refuses, and one from a server that
// resumed, which §4.3.2 forbids. The parser's boundaries are
// bin/handshake_strict_webpki's (test/handshake_strict_certificate_request.h);
// these rows hold the drivers to them, over TRANSPORT=tcp-blocking and
// TRANSPORT=tcp-nonblocking. Included after test/webpki_decline_cases.h,
// whose chain_cfg they read.
#ifndef CH_TEST_WEBPKI_CERTIFICATE_REQUEST_CASES_H
#define CH_TEST_WEBPKI_CERTIFICATE_REQUEST_CASES_H

// The request Go's crypto/tls sends for VerifyClientCertIfGiven, in shape:
// the empty context, signature_algorithms, then certificate_authorities,
// which this client skips unread.
static const uint8_t request_go[] = {HS_CERTIFICATE_REQUEST,
                                     0,
                                     0,
                                     21,
                                     0,
                                     0,
                                     18,
                                     0,
                                     EXT_SIGNATURE_ALGORITHMS,
                                     0,
                                     6,
                                     0,
                                     4,
                                     0x04,
                                     0x03,
                                     0x08,
                                     0x04,
                                     0,
                                     47,
                                     0,
                                     4,
                                     0,
                                     2,
                                     0,
                                     0};

// The ticket declined, so the server authenticates with the r2 chain, and
// asks for a certificate after EncryptedExtensions. The handshake
// completes with no resumption, the client's flight holds the empty
// Certificate and a Finished that verifies over it, and the session reads
// application data after it. The same row with no request checks the
// checker: the flight is a Finished alone.
static void test_certificate_request_answered(void) {
    uint8_t binding[SHA256_LEN];
    ch_cfg cfg = chain_cfg(webpki_corpus_anchors_root_p384, "s3.example.test", binding);
    mock.decline = 1;
    CHECK(connect_session(&cfg) == CH_OK);
    CHECK(mock.flight_ok == 1);

    cfg = chain_cfg(webpki_corpus_anchors_root_p384, "s3.example.test", binding);
    mock.decline = 1;
    mock.request = request_go;
    mock.request_len = sizeof request_go;
    mock.requests = 1;
    CHECK(connect_session(&cfg) == CH_OK);
    CHECK(session_tls()->state == CH_ST_CONNECTED && session_tls()->psk_selected == 0);
    CHECK(mock.certificates == 1 && mock.flight_ok == 1);
    push_ticket(&mock);
    uint8_t got[8];
    CHECK(test_read(tls_public(session_tls()), got, sizeof got) == 2 && memcmp(got, "ok", 2) == 0);
}

// One request the client refuses, and the alert it sends for it.
typedef struct {
    const char *name;
    const uint8_t *request;
    size_t request_len;
    int requests;
    int late;
    uint8_t alert;
} request_refusal;

// A request with no signature_algorithms, one with a one-byte context,
// one carrying a key_share, and one whose block runs a byte short of the
// message, each the otherwise well-formed shape of request_go.
static const uint8_t request_no_schemes[] = {
    HS_CERTIFICATE_REQUEST, 0, 0, 9, 0, 0, 6, 0, 47, 0, 2, 0, 0};
static const uint8_t request_context[] = {HS_CERTIFICATE_REQUEST,   0, 0, 12, 1, 0x5a, 0,   8, 0,
                                          EXT_SIGNATURE_ALGORITHMS, 0, 4, 0,  2, 0x04, 0x03};
static const uint8_t request_key_share[] = {HS_CERTIFICATE_REQUEST,
                                            0,
                                            0,
                                            15,
                                            0,
                                            0,
                                            12,
                                            0,
                                            EXT_SIGNATURE_ALGORITHMS,
                                            0,
                                            4,
                                            0,
                                            2,
                                            0x04,
                                            0x03,
                                            0,
                                            EXT_KEY_SHARE,
                                            0,
                                            0};
static const uint8_t request_trailing[] = {HS_CERTIFICATE_REQUEST,   0, 0, 12, 0, 0,    8,    0,
                                           EXT_SIGNATURE_ALGORITHMS, 0, 4, 0,  2, 0x04, 0x03, 0};

static const request_refusal request_refusals[] = {
    {"second request",          request_go,         sizeof request_go,         2, 0, ALERT_UNEXPECTED_MESSAGE},
    {"after the Certificate",   request_go,         sizeof request_go,         1, 1, ALERT_UNEXPECTED_MESSAGE},
    {"no signature_algorithms", request_no_schemes, sizeof request_no_schemes, 1, 0,
     ALERT_MISSING_EXTENSION                                                                                 },
    {"non-empty context",       request_context,    sizeof request_context,    1, 0, ALERT_ILLEGAL_PARAMETER },
    {"a ClientHello extension", request_key_share,  sizeof request_key_share,  1, 0,
     ALERT_ILLEGAL_PARAMETER                                                                                 },
    {"a trailing byte",         request_trailing,   sizeof request_trailing,   1, 0, ALERT_DECODE_ERROR      },
};

static void test_certificate_request_refusals(void) {
    for (size_t i = 0; i < sizeof request_refusals / sizeof request_refusals[0]; i++) {
        const request_refusal *row = &request_refusals[i];
        uint8_t binding[SHA256_LEN];
        ch_cfg cfg = chain_cfg(webpki_corpus_anchors_root_p384, "s3.example.test", binding);
        mock.decline = 1;
        mock.request = row->request;
        mock.request_len = row->request_len;
        mock.requests = row->requests;
        mock.request_late = row->late;
        int rc = connect_session(&cfg);
        uint8_t alert = session_alert(&mock);
        if (rc != CH_EPROTO || alert != row->alert || session_tls()->state != CH_ST_FAILED) {
            failures++;
            (void)fprintf(stderr, "FAIL certificate request, %s: rc %d alert %u\n", row->name, rc,
                          alert);
        }
        CHECK(mock.flight_ok == 0);
    }
}

// A server that resumed authenticates with the PSK and must not ask for a
// certificate in the handshake (§4.3.2). The client takes no request
// there: hsf_read_finished answers it as it answers a Certificate under a
// PSK, CH_EAUTH with handshake_failure (INV-14), and no empty Certificate
// goes out.
static void test_certificate_request_under_resumption(void) {
    uint8_t binding[SHA256_LEN];
    ch_cfg cfg = chain_cfg(webpki_corpus_anchors_root_p384, "s3.example.test", binding);
    mock.request = request_go;
    mock.request_len = sizeof request_go;
    mock.requests = 1;
    CHECK(connect_session(&cfg) == CH_EAUTH);
    CHECK(session_tls()->state == CH_ST_FAILED && session_alert(&mock) == ALERT_HANDSHAKE_FAILURE);
    CHECK(mock.certificates == 0 && mock.flight_ok == 0);
}

#endif
