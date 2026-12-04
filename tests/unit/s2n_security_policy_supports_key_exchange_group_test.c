/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may not use this file except in compliance with the License.
 * A copy of the License is located at
 *
 *  http://aws.amazon.com/apache2.0
 *
 * or in the "license" file accompanying this file. This file is distributed
 * on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
 * express or implied. See the License for the specific language governing
 * permissions and limitations under the License.
 */

#include "api/s2n.h"
#include "crypto/s2n_pq.h"
#include "s2n_test.h"
#include "testlib/s2n_testlib.h"
#include "tls/s2n_security_policies.h"

/* Completes a handshake with both peers using `policy` and reports the group
 * name exactly as s2n_connection_get_key_exchange_group() returns it. The name
 * points to static storage, so it outlives the connections.
 */
static S2N_RESULT s2n_test_negotiate_group(const char *policy, struct s2n_cert_chain_and_key *chain_and_key,
        const char **group_name)
{
    DEFER_CLEANUP(struct s2n_config *server_config = s2n_config_new(), s2n_config_ptr_free);
    RESULT_ENSURE_REF(server_config);
    RESULT_GUARD_POSIX(s2n_config_add_cert_chain_and_key_to_store(server_config, chain_and_key));

    DEFER_CLEANUP(struct s2n_config *client_config = s2n_config_new(), s2n_config_ptr_free);
    RESULT_ENSURE_REF(client_config);
    RESULT_GUARD_POSIX(s2n_config_disable_x509_verification(client_config));

    DEFER_CLEANUP(struct s2n_connection *server_conn = s2n_connection_new(S2N_SERVER), s2n_connection_ptr_free);
    RESULT_ENSURE_REF(server_conn);
    RESULT_GUARD_POSIX(s2n_connection_set_config(server_conn, server_config));
    RESULT_GUARD_POSIX(s2n_connection_set_cipher_preferences(server_conn, policy));

    DEFER_CLEANUP(struct s2n_connection *client_conn = s2n_connection_new(S2N_CLIENT), s2n_connection_ptr_free);
    RESULT_ENSURE_REF(client_conn);
    RESULT_GUARD_POSIX(s2n_connection_set_config(client_conn, client_config));
    RESULT_GUARD_POSIX(s2n_connection_set_cipher_preferences(client_conn, policy));

    DEFER_CLEANUP(struct s2n_test_io_pair io_pair = { 0 }, s2n_io_pair_close);
    RESULT_GUARD_POSIX(s2n_io_pair_init_non_blocking(&io_pair));
    RESULT_GUARD_POSIX(s2n_connections_set_io_pair(client_conn, server_conn, &io_pair));
    RESULT_GUARD_POSIX(s2n_negotiate_test_server_and_client(server_conn, client_conn));

    RESULT_GUARD_POSIX(s2n_connection_get_key_exchange_group(server_conn, group_name));
    return S2N_RESULT_OK;
}

int main(int argc, char **argv)
{
    BEGIN_TEST();

    DEFER_CLEANUP(struct s2n_cert_chain_and_key *ecdsa_chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
    EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&ecdsa_chain_and_key,
            S2N_DEFAULT_ECDSA_TEST_CERT_CHAIN, S2N_DEFAULT_ECDSA_TEST_PRIVATE_KEY));

    /* Every group in a policy's KEM group and curve lists is supported by that policy */
    for (size_t i = 0; security_policy_selection[i].version != NULL; i++) {
        const char *version = security_policy_selection[i].version;
        const struct s2n_security_policy *policy = security_policy_selection[i].security_policy;

        for (size_t j = 0; j < policy->kem_preferences->tls13_kem_group_count; j++) {
            bool supported = false;
            EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group(version,
                    policy->kem_preferences->tls13_kem_groups[j]->name, &supported));
            EXPECT_TRUE(supported);
        }

        for (size_t j = 0; j < policy->ecc_preferences->count; j++) {
            bool supported = false;
            EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group(version,
                    policy->ecc_preferences->ecc_curves[j]->name, &supported));
            EXPECT_TRUE(supported);
        }
    }

    /* A classical group negotiated under one policy is rejected by policies that omit it */
    {
        const char *group_name = NULL;
        EXPECT_OK(s2n_test_negotiate_group("CloudFront-TLS-1-3-2025-no-pq", ecdsa_chain_and_key, &group_name));
        EXPECT_STRING_EQUAL(group_name, "x25519");

        bool supported = false;
        EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group("CloudFront-TLS-1-3-2025-no-pq", group_name, &supported));
        EXPECT_TRUE(supported);

        /* PQ-only policies */
        supported = true;
        EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group("test_pq_only", group_name, &supported));
        EXPECT_FALSE(supported);
        supported = true;
        EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group("cnsa_2", group_name, &supported));
        EXPECT_FALSE(supported);

        /* Its curve list omits x25519, although its KEM group list contains X25519MLKEM768 */
        supported = true;
        EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group("CloudFront-TLS-1-2-2025", group_name, &supported));
        EXPECT_FALSE(supported);
    }

    /* A hybrid PQ group negotiated under one policy is rejected by its no-pq variant */
    if (s2n_pq_is_enabled()) {
        const char *group_name = NULL;
        EXPECT_OK(s2n_test_negotiate_group("CloudFront-TLS-1-3-2025", ecdsa_chain_and_key, &group_name));
        EXPECT_STRING_EQUAL(group_name, "X25519MLKEM768");

        bool supported = false;
        EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group("CloudFront-TLS-1-3-2025", group_name, &supported));
        EXPECT_TRUE(supported);

        supported = true;
        EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group("CloudFront-TLS-1-3-2025-no-pq", group_name, &supported));
        EXPECT_FALSE(supported);

        /* A PQ-only policy allows only its own PQ groups, not every PQ group */
        supported = true;
        EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group("cnsa_2", group_name, &supported));
        EXPECT_FALSE(supported);
    }

    /* Group names are matched exactly */
    {
        bool supported = true;
        EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group("CloudFront-TLS-1-3-2025-no-pq", "X25519", &supported));
        EXPECT_FALSE(supported);
    }

    /* A name that is not a group is unsupported, not an error */
    {
        bool supported = true;
        EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group("test_all", "not_a_group", &supported));
        EXPECT_FALSE(supported);

        supported = true;
        EXPECT_SUCCESS(s2n_security_policy_supports_key_exchange_group("test_all", "NONE", &supported));
        EXPECT_FALSE(supported);
    }

    /* An unknown policy is an error */
    {
        bool supported = false;
        EXPECT_FAILURE_WITH_ERRNO(s2n_security_policy_supports_key_exchange_group("not_a_policy", "x25519", &supported),
                S2N_ERR_INVALID_SECURITY_POLICY);
    }

    /* NULL arguments are an error */
    {
        bool supported = false;
        EXPECT_FAILURE_WITH_ERRNO(s2n_security_policy_supports_key_exchange_group(NULL, "x25519", &supported), S2N_ERR_NULL);
        EXPECT_FAILURE_WITH_ERRNO(s2n_security_policy_supports_key_exchange_group("default", NULL, &supported), S2N_ERR_NULL);
        EXPECT_FAILURE_WITH_ERRNO(s2n_security_policy_supports_key_exchange_group("default", "x25519", NULL), S2N_ERR_NULL);
    }

    END_TEST();
}
