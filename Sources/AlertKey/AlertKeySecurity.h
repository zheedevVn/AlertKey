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
/// Trả về true nếu môi trường an toàn, false nếu phát hiện debug/hook/tamper
AK_HIDDEN bool ak_run_integrity_checks(bool check_dyld, void *expected_anchor_sym, void *imp_to_verify);

/// Tính HMAC-SHA256 dạng hex lowercase
AK_HIDDEN void ak_hmac_sha256_hex(const char *secret, size_t secret_len,
                                  const char *msg, size_t msg_len,
                                  char out_hex[65]);

/// So sánh chuỗi constant-time chống timing attack
AK_HIDDEN bool ak_const_time_eq(const char *a, const char *b, size_t len);

#endif /* AlertKeySecurity_h */
