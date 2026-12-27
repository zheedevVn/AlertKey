<?php
/**
 * ServerExample/verify.php
 * API xác thực Key + UDID + IP có ký HMAC-SHA256 chống giả mạo và trả về dynamic payload.
 */
header('Content-Type: application/json; charset=utf-8');

$HMAC_SECRET = 'THAY_BANG_SECRET_KEY_CUA_BAN_64_KY_TU';

$input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
$key   = trim($input['key'] ?? '');
$udid  = trim($input['udid'] ?? '');
$ip    = trim($input['ip'] ?? ($_SERVER['REMOTE_ADDR'] ?? ''));
$ts    = (int)($input['ts'] ?? 0);
$nonce = trim($input['nonce'] ?? '');
$sig   = trim($input['sig'] ?? '');

if ($key === '' || $udid === '' || $ip === '' || $ts === 0 || $nonce === '') {
    http_response_code(400);
    echo json_encode(['ok' => false, 'message' => 'Thiếu tham số xác thực']);
    exit;
}

// 1. Chống Replay Attack (quá 60 giây từ lúc gửi là từ chối)
if (abs(time() - $ts) > 60) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'message' => 'Yêu cầu đã hết hạn']);
    exit;
}

// 2. Kiểm tra chữ ký HMAC-SHA256 của client
$expectedSig = hash_hmac('sha256', "{$key}|{$udid}|{$ip}|{$ts}|{$nonce}", $HMAC_SECRET);
if (!hash_equals($expectedSig, $sig)) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'message' => 'Chữ ký không hợp lệ']);
    exit;
}

// 3. Kiểm tra key & khóa UDID chống gian lận (thực tế truy vấn MySQL/Redis)
$validKeys = [
    'VIP-2026-0001' => ['bound_udid' => '', 'expired' => '2027-12-31'],
];

if (!isset($validKeys[$key])) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'message' => 'Key không tồn tại hoặc hết hạn']);
    exit;
}

$bound = $validKeys[$key]['bound_udid'];
if ($bound !== '' && $bound !== $udid) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'message' => 'Key đã gắn với thiết bị khác']);
    exit;
}

// 4. Ký phản hồi & trả về dynamic payload (offsets/config) để app chỉ chạy khi qua cổng server
$respTs  = time();
$respSig = hash_hmac('sha256', "1|{$udid}|{$nonce}|{$respTs}", $HMAC_SECRET);

$DECRYPT_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'; // 64 hex chars từ Tools/encrypt_payload.py

echo json_encode([
    'ok'          => true,
    'message'     => 'Chúc bạn chơi game vui vẻ',
    'ts'          => $respTs,
    'sig'         => $respSig,
    'decrypt_key' => $DECRYPT_KEY,
    'payload'     => [
        'session_token' => bin2hex(random_bytes(16)),
        'offsets' => [
            'feature_a' => '0x104A2B0',
            'feature_b' => '0x108C410'
        ]
    ]
]);
