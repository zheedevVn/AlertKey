<?php
/**
 * ServerExample/verify.php
 * API kiểm tra Server Key + UDID + IP gửi lên từ AlertKey framework.
 */
header('Content-Type: application/json; charset=utf-8');

$input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
$key  = trim($input['key'] ?? '');
$udid = trim($input['udid'] ?? '');
$ip   = trim($input['ip'] ?? ($_SERVER['REMOTE_ADDR'] ?? ''));

if ($key === '' || $udid === '' || $ip === '') {
    http_response_code(400);
    echo json_encode(['ok' => false, 'message' => 'Thiếu key, udid hoặc ip']);
    exit;
}

// Ví dụ danh sách key hợp lệ (thực tế bạn truy vấn DB MySQL/SQLite tại đây)
$validKeys = [
    'VIP-2026-0001' => ['bound_udid' => '', 'expired' => '2027-12-31'],
];

if (!isset($validKeys[$key])) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'message' => 'Key không tồn tại hoặc đã hết hạn']);
    exit;
}

// Chống chia sẻ key / gian lận: khóa key theo UDID đầu tiên kích hoạt
$bound = $validKeys[$key]['bound_udid'];
if ($bound !== '' && $bound !== $udid) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'message' => 'Key đã gắn với thiết bị khác']);
    exit;
}

echo json_encode([
    'ok' => true,
    'message' => 'Chúc bạn chơi game vui vẻ',
    'udid' => $udid,
    'ip' => $ip
]);
