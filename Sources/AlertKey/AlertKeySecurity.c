#include "AlertKeySecurity.h"
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include <TargetConditionals.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <unistd.h>

void ak_xor_decode(const uint8_t *enc, size_t len, uint8_t key, char *out) {
    for (size_t i = 0; i < len; i++) {
        out[i] = (char)(enc[i] ^ (uint8_t)(key + (i * 7)));
    }
    out[len] = '\0';
}

void ak_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static bool ak_is_debugger_attached(void) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
    struct kinfo_proc info;
    size_t size = sizeof(info);
    memset(&info, 0, size);
    if (sysctl(mib, 4, &info, &size, NULL, 0) == 0) {
        if ((info.kp_proc.p_flag & P_TRACED) != 0) {
            return true;
        }
    }
    return false;
}

static void ak_deny_attach(void) {
    typedef int (*ptrace_fn)(int, pid_t, caddr_t, int);
    const uint8_t enc[] = { 0x2a, 0x15, 0x1a, 0x0e, 0x15, 0x18 };
    char name[8];
    ak_xor_decode(enc, sizeof(enc), 0x5A, name);
    ptrace_fn fn = (ptrace_fn)dlsym(RTLD_DEFAULT, name);
    ak_secure_zero(name, sizeof(name));
    if (fn) {
        fn(31 /* PT_DENY_ATTACH */, 0, 0, 0);
    }
}

static bool ak_has_suspicious_dyld(void) {
    const uint8_t s1[] = { 0x75, 0x48, 0x28, 0x2c, 0x2e, 0x11, 0x3c, 0x00, 0x0c, 0x17, 0x0d };
    const uint8_t s2[] = { 0x27, 0x3a, 0x26, 0x32, 0x3c, 0x49, 0x0a, 0x15, 0x1c, 0xee, 0xf3 };
    const uint8_t s3[] = { 0x7a, 0x63, 0x7b, 0x75, 0x2c, 0x20, 0x3f, 0x09, 0x16, 0x01, 0x1b, 0x15, 0x15 };

    char buf1[16], buf2[16], buf3[16];
    ak_xor_decode(s1, sizeof(s1), 0x33, buf1);
    ak_xor_decode(s2, sizeof(s2), 0x41, buf2);
    ak_xor_decode(s3, sizeof(s3), 0x29, buf3);

    uint32_t count = _dyld_image_count();
    bool found = false;
    for (uint32_t i = 0; i < count; i++) {
        const char *img = _dyld_get_image_name(i);
        if (!img) continue;
        if (strstr(img, buf1) || strstr(img, buf2) || strstr(img, buf3)) {
            found = true;
            break;
        }
    }

    ak_secure_zero(buf1, sizeof(buf1));
    ak_secure_zero(buf2, sizeof(buf2));
    ak_secure_zero(buf3, sizeof(buf3));
    return found;
}

static bool ak_is_imp_in_same_image(void *expected_anchor_sym, void *imp_to_verify) {
    if (!expected_anchor_sym || !imp_to_verify) return true;
    Dl_info anchor_info, imp_info;
    if (dladdr(expected_anchor_sym, &anchor_info) == 0) return true;
    if (dladdr(imp_to_verify, &imp_info) == 0) return false;
    return anchor_info.dli_fbase == imp_info.dli_fbase;
}

bool ak_run_integrity_checks(bool check_dyld, void *expected_anchor_sym, void *imp_to_verify) {
#if !TARGET_OS_SIMULATOR
    ak_deny_attach();
    if (ak_is_debugger_attached()) {
        return false;
    }
#endif
    if (check_dyld && ak_has_suspicious_dyld()) {
        return false;
    }
    if (!ak_is_imp_in_same_image(expected_anchor_sym, imp_to_verify)) {
        return false;
    }
    return true;
}

void ak_hmac_sha256_hex(const char *secret, size_t secret_len,
                        const char *msg, size_t msg_len,
                        char out_hex[65]) {
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, secret, secret_len, msg, msg_len, digest);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        out_hex[i * 2]     = hex[(digest[i] >> 4) & 0x0F];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0F];
    }
    out_hex[64] = '\0';
    ak_secure_zero(digest, sizeof(digest));
}

bool ak_const_time_eq(const char *a, const char *b, size_t len) {
    if (!a || !b) return false;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)a[i] ^ (uint8_t)b[i];
    }
    return diff == 0;
}

static int ak_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool ak_hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    if (!hex || strlen(hex) != out_len * 2) return false;
    for (size_t i = 0; i < out_len; i++) {
        int hi = ak_hex_nibble(hex[i * 2]);
        int lo = ak_hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

bool ak_aes256_decrypt_raw(const uint8_t *raw, size_t raw_len,
                           const char *key_hex,
                           uint8_t **out_plain, size_t *out_len) {
    // [16B IV][32B HMAC-SHA256][Ciphertext >= 16B]
    if (!raw || raw_len < 64 || !key_hex || !out_plain || !out_len) return false;

    uint8_t key[32];
    if (!ak_hex_to_bytes(key_hex, key, 32)) return false;

    const uint8_t *iv = raw;
    const uint8_t *mac = raw + 16;
    const uint8_t *ct = raw + 48;
    size_t ct_len = raw_len - 48;

    // Verify HMAC-SHA256(key, IV || Ciphertext) before decrypting
    uint8_t expected_mac[CC_SHA256_DIGEST_LENGTH];
    CCHmacContext ctx;
    CCHmacInit(&ctx, kCCHmacAlgSHA256, key, 32);
    CCHmacUpdate(&ctx, iv, 16);
    CCHmacUpdate(&ctx, ct, ct_len);
    CCHmacFinal(&ctx, expected_mac);

    bool mac_ok = ak_const_time_eq((const char *)mac, (const char *)expected_mac, 32);
    ak_secure_zero(expected_mac, sizeof(expected_mac));
    if (!mac_ok) {
        ak_secure_zero(key, sizeof(key));
        return false;
    }

    size_t buf_size = ct_len + kCCBlockSizeAES128;
    uint8_t *plain = (uint8_t *)malloc(buf_size + 1);
    if (!plain) {
        ak_secure_zero(key, sizeof(key));
        return false;
    }

    size_t num_bytes = 0;
    CCCryptorStatus status = CCCrypt(kCCDecrypt,
                                     kCCAlgorithmAES,
                                     kCCOptionPKCS7Padding,
                                     key,
                                     32,
                                     iv,
                                     ct,
                                     ct_len,
                                     plain,
                                     buf_size,
                                     &num_bytes);
    ak_secure_zero(key, sizeof(key));

    if (status != kCCSuccess) {
        ak_secure_zero(plain, buf_size);
        free(plain);
        return false;
    }

    plain[num_bytes] = '\0';
    *out_plain = plain;
    *out_len = num_bytes;
    return true;
}
