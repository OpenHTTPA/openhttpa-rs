#ifndef OPENHTTPA_H
#define OPENHTTPA_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct OpenHttpaCtx OpenHttpaCtx;

struct OpenHttpaCtx *openhttpa_ctx_new(void);

/**
 * Free an `OpenHttpaCtx`.
 *
 * # Safety
 *
 * The `ctx` must have been returned by `openhttpa_ctx_new` and not yet freed.
 */
void openhttpa_ctx_free(struct OpenHttpaCtx *ctx);

char *openhttpa_version(void);

/**
 * Parse a string into a canonical ATB-ID.
 *
 * # Safety
 *
 * The `atb_id` pointer must be a valid, null-terminated C string.
 */
char *openhttpa_parse_atb_id(const char *atb_id);

/**
 * Perform a full `OpenHTTPA` attestation handshake.
 *
 * # Safety
 *
 * The `server_uri` pointer must be a valid, null-terminated C string.
 */
char *openhttpa_attest_handshake(struct OpenHttpaCtx *ctx, const char *server_uri);

/**
 * Send a confidential chat message to an LLM via `OpenHTTPA`.
 *
 * # Safety
 *
 * All input pointers must be valid, null-terminated C strings.
 */
char *openhttpa_confidential_chat(struct OpenHttpaCtx *ctx,
                                  const char *server_uri,
                                  const char *model,
                                  const char *messages_json);

/**
 * Handle a server-side `OpenHTTPA` handshake request.
 *
 * Takes and returns the JSON of `openhttpa_server::json_handshake`, evidence
 * included. Returns null if the handshake fails.
 *
 * # Safety
 *
 * The `request_json` pointer must be a valid, null-terminated C string.
 */
char *openhttpa_server_handshake(struct OpenHttpaCtx *ctx, const char *request_json);

/**
 * Check and decrypt a server-side `OpenHTTPA` trusted request.
 *
 * `method`, `target` (path and query), `authority` (the `Host` header) and
 * `headers_json` (an object of header names and values) are those of the request
 * as it was received. Together with the `Attest-Ticket` header they prove that
 * the client sent this body to this resource, once.
 *
 * Returns the hex plaintext and stores the request number, which
 * [`openhttpa_server_encrypt`] needs, in `request_out`. Returns null if the
 * request is not authentic or was seen before.
 *
 * # Safety
 *
 * `ctx` must come from [`openhttpa_ctx_new`], `request_out` must be valid for
 * writes, and all strings must be valid and null-terminated.
 */
char *openhttpa_server_decrypt(struct OpenHttpaCtx *ctx,
                               const char *atb_id_str,
                               const char *method,
                               const char *target,
                               const char *authority,
                               const char *headers_json,
                               const char *ciphertext_hex,
                               uint64_t *request_out);

/**
 * Encrypt the response to a trusted request.
 *
 * `request` is the number [`openhttpa_server_decrypt`] stored for that request.
 * Returns the JSON body to send, or null on error.
 *
 * # Safety
 *
 * `ctx` must come from [`openhttpa_ctx_new`], and both strings must be valid and
 * null-terminated.
 */
char *openhttpa_server_encrypt(struct OpenHttpaCtx *ctx,
                               const char *atb_id_str,
                               uint64_t request,
                               const char *plaintext_hex);

/**
 * Free a string returned by any of the `openhttpa_*` functions.
 *
 * # Safety
 *
 * The `ptr` must have been returned by an `openhttpa_*` function and not yet freed.
 */
void openhttpa_free_string(char *ptr);

#endif  /* OPENHTTPA_H */
