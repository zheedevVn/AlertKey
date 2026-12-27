#ifndef AlertKeySecurity_h
#define AlertKeySecurity_h

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AK_HIDDEN __attribute__((visibility("hidden")))

/// Giải mã chuỗi đã XOR trên stack và tự xóa sau khi dùng
AK_HIDDEN void ak_xor_decode(const uint8_t *enc, size_t len, uint8_t key, char *out);
AK_HIDDEN void ak_secure_zero(void *ptr, size_t len);

/// Chạy kiểm tra Anti-Debug (P_TRACED + PT_DENY_ATTACH), Anti-Frida/Dylib lạ, và kiểm tra Hook IMP
AK_HIDDEN bool ak_run_integrity_checks(bool check_dyld, void *expected_anchor_sym, void *imp_to_verify);

/// Tính HMAC-SHA256 dạng hex lowercase
AK_HIDDEN void ak_hmac_sha256_hex(const char *secret, size_t secret_len,
                                  const char *msg, size_t msg_len,
                                  char out_hex[65]);

/// So sánh chuỗi constant-time chống timing attack
AK_HIDDEN bool ak_const_time_eq(const char *a, const char *b, size_t len);

/// Giải mã payload AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC)
/// Định dạng raw: [16B IV][32B HMAC-SHA256(IV||Ciphertext)][Ciphertext]
/// key_hex: 64 ký tự hex (32 bytes) nhận từ server
AK_HIDDEN bool ak_aes256_decrypt_raw(const uint8_t *raw, size_t raw_len,
                                     const char *key_hex,
                                     uint8_t **out_plain, size_t *out_len);

#endif /* AlertKeySecurity_h */
