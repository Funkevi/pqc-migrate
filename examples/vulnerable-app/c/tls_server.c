/* Example C server using OpenSSL with classical-only key exchange. */
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

/* RSA_generate_key_ex() in a comment must not match. */

EVP_PKEY *make_key(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL); /* EXPECT: c-openssl-evp-keygen */
    EVP_PKEY *rsa = EVP_RSA_gen(3072); /* EXPECT: c-openssl-rsa */
    EVP_PKEY_free(rsa);
    EVP_PKEY_CTX_free(ctx);
    return NULL;
}

void configure(SSL_CTX *ctx) {
    SSL_CTX_set1_groups_list(ctx, "X25519:P-256"); /* EXPECT: c-openssl-groups-classical */
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION); /* EXPECT: c-openssl-max-tls12 */
}

void configure_pq(SSL_CTX *ctx) {
    /* OpenSSL 3.5+: hybrid first, no finding */
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
}
