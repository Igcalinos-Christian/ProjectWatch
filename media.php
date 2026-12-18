<?php
// media.php
require_once 'db.php';

class MediaController {
    private PDO $pdo;

    private const SUPER_ADMIN_SESSION_NAME = 'PWDB_SADMIN_SESSID';
    private const MANAGER_SESSION_NAME     = 'PWDB_MGR_SESSID';
    private const USER_SESSION_NAME        = 'PHPSESSID';
    private const USER_IDLE_TIMEOUT        = 1800; // 30 minutes
    private const SESSION_LIFETIME         = 2592000;

    private const ALLOWED_INLINE_MIMES = [
        'image/jpeg',
        'image/png',
        'image/gif',
        'image/webp',
        'video/mp4',
        'video/webm',
        'video/quicktime',
        'application/pdf'
    ];

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
        $this->authenticate();
    }

    private function contains(string $haystack, string $needle): bool {
        return $needle !== '' && strpos($haystack, $needle) !== false;
    }

    private function authenticate(): void {
        $scope   = trim((string)($_GET['scope'] ?? ''));
        $referer = (string)($_SERVER['HTTP_REFERER'] ?? '');

        if ($scope === 'super_admin' || $this->contains($referer, 'super_admin_page.php')) {
            $checks = ['trySuperAdminSession', 'tryManagerSession', 'tryUserSession'];
        } elseif ($scope === 'manager' || ($scope !== 'user' && $this->contains($referer, 'manager_page.php'))) {
            $checks = ['tryManagerSession', 'trySuperAdminSession', 'tryUserSession'];
        } else {
            $checks = ['tryUserSession', 'tryManagerSession', 'trySuperAdminSession'];
        }

        $valid = false;
        foreach ($checks as $method) {
            if ($this->$method()) {
                $valid = true;
                break;
            }
        }

        if (!$valid) {
            http_response_code(401);
            header('Content-Type: text/plain; charset=UTF-8');
            echo 'Unauthorized media access.';
            exit;
        }
    }

    private function trySuperAdminSession(): bool {
        $sessData = $this->readSessionByName(self::SUPER_ADMIN_SESSION_NAME);

        if (
            !empty($sessData)
            && ($sessData['role'] ?? '') === 'super_admin'
            && isset($sessData['super_admin_id'], $sessData['session_token'])
            && (string)$sessData['session_token'] !== ''
        ) {
            $stmt = $this->pdo->prepare("SELECT session_token, is_logged_in FROM super_admin_sessions_tbl WHERE super_admin_id = ? LIMIT 1");
            $stmt->execute([(int)$sessData['super_admin_id']]);
            $sess = $stmt->fetch();

            if ($sess && (int)$sess['is_logged_in'] === 1 && hash_equals((string)$sess['session_token'], (string)$sessData['session_token'])) {
                return true;
            }
        }

        $saToken = trim((string)($_COOKIE['pwdb_sadmin_token'] ?? ''));
        if ($saToken !== '') {
            $stmt = $this->pdo->prepare("
                SELECT super_admin_id
                FROM super_admin_sessions_tbl
                WHERE session_token = ?
                  AND is_logged_in = 1
                  AND TIMESTAMPDIFF(SECOND, last_active, NOW()) < 2592000
                LIMIT 1
            ");
            $stmt->execute([$saToken]);
            if ($stmt->fetch()) {
                return true;
            }
        }

        return false;
    }

    private function tryManagerSession(): bool {
        $sessData = $this->readSessionByName(self::MANAGER_SESSION_NAME);

        if (
            !empty($sessData)
            && ($sessData['role'] ?? '') === 'manager'
            && isset($sessData['manager_id'], $sessData['session_token'])
            && (string)$sessData['session_token'] !== ''
        ) {
            $stmt = $this->pdo->prepare("SELECT session_token, is_logged_in FROM manager_sessions_tbl WHERE manager_id = ? LIMIT 1");
            $stmt->execute([(int)$sessData['manager_id']]);
            $sess = $stmt->fetch();

            if ($sess && (int)$sess['is_logged_in'] === 1 && hash_equals((string)$sess['session_token'], (string)$sessData['session_token'])) {
                return true;
            }
        }

        $mgrToken = trim((string)($_COOKIE['pwdb_mgr_token'] ?? ''));
        if ($mgrToken !== '') {
            $stmt = $this->pdo->prepare("
                SELECT manager_id
                FROM manager_sessions_tbl
                WHERE session_token = ?
                  AND is_logged_in = 1
                  AND TIMESTAMPDIFF(SECOND, last_active, NOW()) < 2592000
                LIMIT 1
            ");
            $stmt->execute([$mgrToken]);
            if ($stmt->fetch()) {
                return true;
            }
        }

        return false;
    }

    private function tryUserSession(): bool {
        $sessData = $this->readSessionByName(self::USER_SESSION_NAME);

        if (
            !empty($sessData)
            && ($sessData['role'] ?? '') === 'user'
            && isset($sessData['user_id'], $sessData['session_token'])
            && (string)$sessData['session_token'] !== ''
        ) {
            $stmt = $this->pdo->prepare("
                SELECT session_token, is_logged_in,
                       COALESCE(TIMESTAMPDIFF(SECOND, last_active, NOW()), 0) AS idle_seconds
                FROM user_sessions_tbl
                WHERE user_id = ?
                LIMIT 1
            ");
            $stmt->execute([(int)$sessData['user_id']]);
            $sess = $stmt->fetch();

            if (
                $sess
                && (int)$sess['is_logged_in'] === 1
                && (int)$sess['idle_seconds'] < self::USER_IDLE_TIMEOUT
                && hash_equals((string)$sess['session_token'], (string)$sessData['session_token'])
            ) {
                return true;
            }
        }

        $userToken = trim((string)($_COOKIE['pwdb_user_token'] ?? ''));
        if ($userToken !== '') {
            $stmt = $this->pdo->prepare("
                SELECT user_id
                FROM user_sessions_tbl
                WHERE session_token = ?
                  AND is_logged_in = 1
                  AND TIMESTAMPDIFF(SECOND, last_active, NOW()) < ?
                LIMIT 1
            ");
            $stmt->execute([$userToken, self::USER_IDLE_TIMEOUT]);
            if ($stmt->fetch()) {
                return true;
            }
        }

        return false;
    }

    private function readSessionByName(string $name): array {
        $sid = trim((string)($_COOKIE[$name] ?? ''));
        if ($sid === '' || !preg_match('/^[a-zA-Z0-9,-]{1,128}$/', $sid)) {
            return [];
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }

        $_SESSION = [];
        session_name($name);
        session_id($sid);
        session_start([
            'cookie_lifetime' => self::SESSION_LIFETIME,
            'cookie_httponly' => true,
            'cookie_samesite' => 'Lax',
            'read_and_close'  => true
        ]);

        $data = $_SESSION ?? [];
        $_SESSION = [];
        return $data;
    }

    public function serve(): void {
        $mediaId  = (int)($_GET['id'] ?? 0);
        $download = !empty($_GET['download']) && $_GET['download'] === '1';

        if ($mediaId <= 0) {
            $this->notFound();
        }

        try {
            $stmt = $this->pdo->prepare("SELECT file_name, mime_type, file_size, file_data FROM post_media_tbl WHERE media_id = ? LIMIT 1");
            $stmt->execute([$mediaId]);
            $media = $stmt->fetch();

            if (!$media || $media['file_data'] === null) {
                $this->notFound();
            }

            $rawData  = $media['file_data'];
            $data     = is_resource($rawData) ? (string)stream_get_contents($rawData) : (string)$rawData;
            $size     = strlen($data);
            $mime     = (string)$media['mime_type'];
            $safeName = preg_replace('/[^a-zA-Z0-9._-]/', '_', (string)$media['file_name']) ?: ('media_' . $mediaId);

            $isSafeInline = in_array($mime, self::ALLOWED_INLINE_MIMES, true);
            $disposition  = ($download || !$isSafeInline) ? 'attachment' : 'inline';
            $outMime      = $isSafeInline ? $mime : 'application/octet-stream';

            header('X-Content-Type-Options: nosniff');
            header('Content-Type: ' . $outMime);
            header('Content-Disposition: ' . $disposition . '; filename="' . $safeName . '"');
            header('Cache-Control: private, max-age=86400');
            header('Accept-Ranges: bytes');

            if (isset($_SERVER['HTTP_RANGE']) && preg_match('/bytes=(\d*)-(\d*)/i', $_SERVER['HTTP_RANGE'], $matches)) {
                $start = $matches[1] !== '' ? (int)$matches[1] : 0;
                $end   = $matches[2] !== '' ? (int)$matches[2] : ($size - 1);

                if ($matches[1] === '' && $matches[2] !== '') {
                    $suffixLen = (int)$matches[2];
                    $start = max(0, $size - $suffixLen);
                    $end   = $size - 1;
                }

                if ($start > $end || $start >= $size || $end < 0) {
                    http_response_code(416);
                    header("Content-Range: bytes */{$size}");
                    exit;
                }

                $end    = min($end, $size - 1);
                $length = ($end - $start) + 1;

                http_response_code(206);
                header("Content-Range: bytes {$start}-{$end}/{$size}");
                header("Content-Length: {$length}");
                echo substr($data, $start, $length);
                exit;
            }

            header("Content-Length: {$size}");
            echo $data;
            exit;
        } catch (Throwable $e) {
            error_log('Media stream error: ' . $e->getMessage());
            http_response_code(500);
            header('Content-Type: text/plain; charset=UTF-8');
            echo 'Failed to load media.';
            exit;
        }
    }

    private function notFound(): void {
        http_response_code(404);
        header('Content-Type: text/plain; charset=UTF-8');
        echo 'Media not found.';
        exit;
    }
}

(new MediaController($pdo))->serve();