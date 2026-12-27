<?php
/**
 * ServerExample/udid.php
 * 1) Khi người dùng bấm "Get UDID" -> mở URL: https://domain-cua-ban.com/udid.php?action=download
 *    Server trả về file .mobileconfig để iOS tải cấu hình xác thực.
 * 2) Khi người dùng bấm "Cài đặt" trong Cài đặt iOS -> Apple gửi POST XML chứa UDID về ?action=receive
 *    Server đọc UDID và trả về HTTP 301 Redirect sang URL Scheme của app game: mygame://udid?udid=...
 */

$scheme = 'mygame'; // ĐỔI thành URL Scheme đã khai báo trong Info.plist của app game
$hostUrl = 'https://' . $_SERVER['HTTP_HOST'] . strtok($_SERVER['REQUEST_URI'], '?');
$action = $_GET['action'] ?? 'download';

if ($action === 'receive') {
    $raw = file_get_contents('php://input');
    $udid = '';
    if (preg_match('/<key>UDID<\/key>\s*<string>([^<]+)<\/string>/i', $raw, $m)) {
        $udid = trim($m[1]);
    }
    if ($udid !== '') {
        header('HTTP/1.1 301 Moved Permanently');
        header('Location: ' . $scheme . '://udid?udid=' . urlencode($udid));
        exit;
    }
    http_response_code(400);
    echo 'Không đọc được UDID từ thiết bị.';
    exit;
}

// Trả về file .mobileconfig
header('Content-Type: application/x-apple-aspen-config; charset=utf-8');
header('Content-Disposition: attachment; filename="udid_auth.mobileconfig"');

$receiveUrl = htmlspecialchars($hostUrl . '?action=receive', ENT_XML1, 'UTF-8');
$uuid1 = strtoupper(bin2hex(random_bytes(4)) . '-' . bin2hex(random_bytes(2)) . '-4' . substr(bin2hex(random_bytes(2)), 1) . '-' . bin2hex(random_bytes(2)) . '-' . bin2hex(random_bytes(6)));

echo <<<XML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <dict>
        <key>URL</key>
        <string>{$receiveUrl}</string>
        <key>DeviceAttributes</key>
        <array>
            <string>UDID</string>
            <string>PRODUCT</string>
            <string>VERSION</string>
        </array>
    </dict>
    <key>PayloadOrganization</key>
    <string>AlertKey Auth</string>
    <key>PayloadDisplayName</key>
    <string>Xác thực UDID thiết bị</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
    <key>PayloadUUID</key>
    <string>{$uuid1}</string>
    <key>PayloadIdentifier</key>
    <string>com.alertkey.profile.udid</string>
    <key>PayloadDescription</key>
    <string>Lấy UDID thiết bị và tự quay lại ứng dụng game.</string>
    <key>PayloadType</key>
    <string>Profile Service</string>
</dict>
</plist>
XML;
