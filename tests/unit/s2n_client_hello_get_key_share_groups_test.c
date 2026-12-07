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

#include "crypto/s2n_pq.h"
#include "s2n_test.h"
#include "testlib/s2n_testlib.h"
#include "tls/extensions/s2n_client_key_share.h"
#include "tls/s2n_client_hello.h"
#include "tls/s2n_tls.h"
#include "tls/s2n_tls13.h"

#define S2N_TEST_KEY_SHARE_GROUPS_MAX 8

/* Any non-zero value, to check that failures reset the count. */
#define S2N_TEST_UNSET_COUNT 99

struct s2n_malformed_key_share_test {
    const char *name;
    uint8_t extension[8];
    uint8_t extension_size;
    s2n_error expected_error;
};

static int s2n_set_key_share_extension(struct s2n_client_hello *client_hello, s2n_extension_type_id key_share_id,
        uint8_t *data, uint32_t size)
{
    s2n_parsed_extension *key_share_extension = &client_hello->extensions.parsed_extensions[key_share_id];
    key_share_extension->extension_type = TLS_EXTENSION_KEY_SHARE;
    POSIX_GUARD(s2n_blob_init(&key_share_extension->extension, data, size));
    return S2N_SUCCESS;
}

int main(int argc, char **argv)
{
    BEGIN_TEST();

    DEFER_CLEANUP(struct s2n_cert_chain_and_key *chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
    EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&chain_and_key,
            S2N_DEFAULT_TEST_CERT_CHAIN, S2N_DEFAULT_TEST_PRIVATE_KEY));

    s2n_extension_type_id key_share_id = 0;
    EXPECT_SUCCESS(s2n_extension_supported_iana_value_to_id(TLS_EXTENSION_KEY_SHARE, &key_share_id));

    /* Safety */
    {
        struct s2n_client_hello client_hello = { 0 };
        uint16_t groups[S2N_TEST_KEY_SHARE_GROUPS_MAX] = { 0 };
        uint16_t groups_count = S2N_TEST_UNSET_COUNT;

        EXPECT_FAILURE_WITH_ERRNO(s2n_client_hello_get_key_share_groups(NULL, groups,
                                          s2n_array_len(groups), &groups_count),
                S2N_ERR_NULL);
        EXPECT_EQUAL(groups_count, 0);

        groups_count = S2N_TEST_UNSET_COUNT;
        EXPECT_FAILURE_WITH_ERRNO(s2n_client_hello_get_key_share_groups(&client_hello, NULL,
                                          s2n_array_len(groups), &groups_count),
                S2N_ERR_NULL);
        EXPECT_EQUAL(groups_count, 0);

        EXPECT_FAILURE_WITH_ERRNO(s2n_client_hello_get_key_share_groups(&client_hello, groups,
                                          s2n_array_len(groups), NULL),
                S2N_ERR_NULL);
    }

    /* Error if the client hello isn't parsed yet. */
    {
        struct s2n_client_hello client_hello = { 0 };
        uint16_t groups[S2N_TEST_KEY_SHARE_GROUPS_MAX] = { 0 };
        uint16_t groups_count = S2N_TEST_UNSET_COUNT;

        EXPECT_FAILURE_WITH_ERRNO(s2n_client_hello_get_key_share_groups(&client_hello, groups,
                                          s2n_array_len(groups), &groups_count),
                S2N_ERR_EXTENSION_NOT_RECEIVED);
        EXPECT_EQUAL(groups_count, 0);
    }

    /* An empty key share list is valid. */
    {
        struct s2n_client_hello client_hello = { 0 };
        uint8_t extension[] = { 0x00, 0x00 };
        EXPECT_SUCCESS(s2n_set_key_share_extension(&client_hello, key_share_id, extension, sizeof(extension)));

        uint16_t groups[S2N_TEST_KEY_SHARE_GROUPS_MAX] = { 0 };
        uint16_t groups_count = S2N_TEST_UNSET_COUNT;
        EXPECT_SUCCESS(s2n_client_hello_get_key_share_groups(&client_hello, groups,
                s2n_array_len(groups), &groups_count));
        EXPECT_EQUAL(groups_count, 0);
    }

    /* Groups are returned exactly as sent: unknown and GREASE groups, and a repeated
     * group, are all reported in the client's order, whatever their share sizes.
     */
    {
        struct s2n_client_hello client_hello = { 0 };
        uint8_t extension[] = {
            /* List length */
            0x00, 0x13,
            /* GREASE group, 1-byte share */
            0x0A, 0x0A, 0x00, 0x01, 0x00,
            /* Unassigned group, empty share */
            0xFF, 0xFF, 0x00, 0x00,
            /* x25519, 2-byte share (too short for x25519) */
            0x00, 0x1D, 0x00, 0x02, 0xAA, 0xBB,
            /* x25519 again, empty share */
            0x00, 0x1D, 0x00, 0x00
        };
        EXPECT_SUCCESS(s2n_set_key_share_extension(&client_hello, key_share_id, extension, sizeof(extension)));

        const uint16_t expected_groups[] = { 0x0A0A, 0xFFFF, 0x001D, 0x001D };

        /* Fail if the provided array is too small. */
        {
            uint16_t groups[S2N_TEST_KEY_SHARE_GROUPS_MAX] = { 0 };
            uint16_t groups_count = S2N_TEST_UNSET_COUNT;
            EXPECT_FAILURE_WITH_ERRNO(s2n_client_hello_get_key_share_groups(&client_hello, groups,
                                              s2n_array_len(expected_groups) - 1, &groups_count),
                    S2N_ERR_INSUFFICIENT_MEM_SIZE);
            EXPECT_EQUAL(groups_count, 0);
        }

        /* Succeed with an array of exactly the right size. */
        {
            uint16_t groups[s2n_array_len(expected_groups)] = { 0 };
            uint16_t groups_count = S2N_TEST_UNSET_COUNT;
            EXPECT_SUCCESS(s2n_client_hello_get_key_share_groups(&client_hello, groups,
                    s2n_array_len(groups), &groups_count));
            EXPECT_EQUAL(groups_count, s2n_array_len(expected_groups));
            EXPECT_BYTEARRAY_EQUAL(groups, expected_groups, sizeof(expected_groups));
        }
    }

    /* A malformed key share extension is an error, and the handshake rejects it the same way. */
    {
        const struct s2n_malformed_key_share_test malformed_tests[] = {
            {
                    .name = "extension too short for the list length",
                    .extension = { 0x00 },
                    .extension_size = 1,
                    .expected_error = S2N_ERR_STUFFER_OUT_OF_DATA,
            },
            {
                    .name = "list length larger than the bytes present",
                    .extension = { 0x00, 0x05, 0x00, 0x17, 0x00, 0x00 },
                    .extension_size = 6,
                    .expected_error = S2N_ERR_BAD_MESSAGE,
            },
            {
                    .name = "list length smaller than the bytes present",
                    .extension = { 0x00, 0x03, 0x00, 0x17, 0x00, 0x00 },
                    .extension_size = 6,
                    .expected_error = S2N_ERR_BAD_MESSAGE,
            },
            {
                    .name = "share runs past the end of the list",
                    .extension = { 0x00, 0x06, 0x00, 0x17, 0x00, 0x05, 0xAA, 0xBB },
                    .extension_size = 8,
                    .expected_error = S2N_ERR_BAD_MESSAGE,
            },
            {
                    .name = "entry header cut short",
                    .extension = { 0x00, 0x06, 0x00, 0x17, 0x00, 0x00, 0x00, 0x1D },
                    .extension_size = 8,
                    .expected_error = S2N_ERR_STUFFER_OUT_OF_DATA,
            },
        };

        for (size_t i = 0; i < s2n_array_len(malformed_tests); i++) {
            const struct s2n_malformed_key_share_test *test = &malformed_tests[i];
            TEST_DEBUG_PRINT("%s\n", test->name);

            uint8_t extension[sizeof(test->extension)] = { 0 };
            EXPECT_MEMCPY_SUCCESS(extension, test->extension, sizeof(extension));

            struct s2n_client_hello client_hello = { 0 };
            EXPECT_SUCCESS(s2n_set_key_share_extension(&client_hello, key_share_id, extension, test->extension_size));

            uint16_t groups[S2N_TEST_KEY_SHARE_GROUPS_MAX] = { 0 };
            uint16_t groups_count = S2N_TEST_UNSET_COUNT;
            EXPECT_FAILURE_WITH_ERRNO(s2n_client_hello_get_key_share_groups(&client_hello, groups,
                                              s2n_array_len(groups), &groups_count),
                    test->expected_error);
            EXPECT_EQUAL(groups_count, 0);

            DEFER_CLEANUP(struct s2n_connection *server = s2n_connection_new(S2N_SERVER), s2n_connection_ptr_free);
            EXPECT_NOT_NULL(server);
            struct s2n_blob extension_blob = { 0 };
            EXPECT_SUCCESS(s2n_blob_init(&extension_blob, extension, test->extension_size));
            struct s2n_stuffer extension_stuffer = { 0 };
            EXPECT_SUCCESS(s2n_stuffer_init_written(&extension_stuffer, &extension_blob));
            EXPECT_FAILURE_WITH_ERRNO(s2n_client_key_share_extension.recv(server, &extension_stuffer),
                    test->expected_error);
        }
    }

    /* The groups an s2n client sends key shares for are returned, and no key share
     * extension is an error.
     */
    {
        struct s2n_client_key_share_test {
            const char *policy;
            bool requires_tls13;
            const struct s2n_kem_group *required_kem_group;
            uint16_t expected_groups[2];
            uint16_t expected_groups_count;
        };
        const struct s2n_client_key_share_test tests[] = {
            /* TLS1.2 only: no key share extension */
            { .policy = "20170210", .expected_groups_count = 0 },
            /* secp256r1 is the most preferred curve */
            { .policy = "default_tls13", .requires_tls13 = true, .expected_groups = { 0x0017 }, .expected_groups_count = 1 },
            /* X25519MLKEM768 is the most preferred KEM group, and is sent before the ECC share */
            {
                    .policy = "default_pq",
                    .requires_tls13 = true,
                    .required_kem_group = &s2n_x25519_mlkem_768,
                    .expected_groups = { 0x11EC, 0x0017 },
                    .expected_groups_count = 2,
            },
        };

        for (size_t i = 0; i < s2n_array_len(tests); i++) {
            const struct s2n_client_key_share_test *test = &tests[i];
            if (test->requires_tls13 && !s2n_is_tls13_fully_supported()) {
                continue;
            }
            if (test->required_kem_group && !s2n_kem_group_is_available(test->required_kem_group)) {
                continue;
            }

            DEFER_CLEANUP(struct s2n_config *config = s2n_config_new(), s2n_config_ptr_free);
            EXPECT_NOT_NULL(config);
            EXPECT_SUCCESS(s2n_config_add_cert_chain_and_key_to_store(config, chain_and_key));
            EXPECT_SUCCESS(s2n_config_set_cipher_preferences(config, test->policy));

            DEFER_CLEANUP(struct s2n_connection *client = s2n_connection_new(S2N_CLIENT), s2n_connection_ptr_free);
            EXPECT_NOT_NULL(client);
            EXPECT_SUCCESS(s2n_connection_set_config(client, config));

            DEFER_CLEANUP(struct s2n_connection *server = s2n_connection_new(S2N_SERVER), s2n_connection_ptr_free);
            EXPECT_NOT_NULL(server);
            EXPECT_SUCCESS(s2n_connection_set_config(server, config));

            EXPECT_SUCCESS(s2n_client_hello_send(client));
            EXPECT_SUCCESS(s2n_stuffer_copy(&client->handshake.io, &server->handshake.io,
                    s2n_stuffer_data_available(&client->handshake.io)));
            EXPECT_SUCCESS(s2n_client_hello_recv(server));

            struct s2n_client_hello *client_hello = s2n_connection_get_client_hello(server);
            EXPECT_NOT_NULL(client_hello);

            uint16_t groups[S2N_TEST_KEY_SHARE_GROUPS_MAX] = { 0 };
            uint16_t groups_count = S2N_TEST_UNSET_COUNT;
            int ret = s2n_client_hello_get_key_share_groups(client_hello, groups, s2n_array_len(groups), &groups_count);

            if (test->expected_groups_count == 0) {
                EXPECT_FAILURE_WITH_ERRNO(ret, S2N_ERR_EXTENSION_NOT_RECEIVED);
                EXPECT_EQUAL(groups_count, 0);
                continue;
            }

            EXPECT_SUCCESS(ret);
            EXPECT_EQUAL(groups_count, test->expected_groups_count);
            EXPECT_BYTEARRAY_EQUAL(groups, test->expected_groups, groups_count * sizeof(uint16_t));

            /* The documented sizing bound holds. */
            EXPECT_TRUE(groups_count <= s2n_client_hello_get_extensions_length(client_hello) / 4);
        }
    }

    END_TEST();
}
