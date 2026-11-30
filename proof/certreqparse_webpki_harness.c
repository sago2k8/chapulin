// Proves: the CertificateRequest body parser (hsp_parse_certificate_request)
// of a TRUST=webpki client, a message parser that faces attacker bytes
// under the handshake keys, is memory-safe and UB-free on any input up to
// 256 bytes, and keeps the alert contract handshake_parser.h states: the
// caller's seed, or illegal_parameter, or missing_extension, each only on
// a refusal. The parser returns no slice, so the alert is the whole of
// what it writes. Built with handshake_parser.c and buf.c on the CBMC
// command line, the full dependency closure; a missing body would havoc
// the callee and void the proof (see run.sh). -DCH_TRUST_WEBPKI comes
// from the launch line, because handshake_parser.c is its own translation
// unit there and a define in this file would not reach it.
#ifndef CH_TRUST_WEBPKI
#error "certreqparse_webpki proves a TRUST=webpki arm; its launch line must pass -DCH_TRUST_WEBPKI"
#endif
#include "harness.h"

#include "cfg.h"
#include "handshake_message.h"
#include "handshake_parser.h"

int main(void) {
    uint8_t msg[256];
    fill_nondet(msg, sizeof msg);
    size_t n = nondet_size_t();
    __CPROVER_assume(n <= sizeof msg);

    uint8_t seed = nondet_u8();
    uint8_t alert = seed;
    int rc = hsp_parse_certificate_request(msg, n, &alert);
    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO, "the parser accepts or refuses");
    __CPROVER_assert(rc != CH_OK || alert == seed, "an accepted request writes no alert");
    __CPROVER_assert(alert == seed || alert == ALERT_ILLEGAL_PARAMETER ||
                         alert == ALERT_MISSING_EXTENSION,
                     "the parser keeps the seed or writes illegal_parameter or missing_extension");
    return 0;
}
