<?php
// user_handler.php
ini_set('session.gc_maxlifetime', '2592000');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';
require_once 'SanMiguelBoundary.php';

class UserHandler {
    private PDO $pdo;
    private int $userId = 0;
    private int $idleSeconds = 0;

    private const IDLE_TIMEOUT_SECONDS = 1800; // 30 minutes
    private const MAX_UPLOAD_BYTES     = 15728640; // 15 MB
    private const ALLOWED_UPLOAD_MIMES = [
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

    private function authenticate(): void {
        $action      = (string)($_REQUEST['action'] ?? '');
        $sessionUid  = isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : 0;
        $sessionUser = trim((string)($_SESSION['username'] ?? ''));

        if (!isset($_SESSION['role'], $_SESSION['user_id'], $_SESSION['session_token']) || $_SESSION['role'] !== 'user') {
            $deviceToken = trim((string)($_COOKIE['pwdb_user_token'] ?? ''));
            if ($deviceToken === '') {
                $this->checkDeactivatedTermination($sessionUid, $sessionUser);
                $this->closeSessionLock();
                $this->sendJson(['status' => 'error', 'message' => 'Unauthorized session.'], 401);
            }

            $tokenStmt = $this->pdo->prepare("
                SELECT s.user_id, s.session_token, u.username,
                       COALESCE(TIMESTAMPDIFF(SECOND, s.last_active, NOW()), 0) AS idle_seconds
                FROM user_sessions_tbl s
                JOIN user_accounts_tbl u ON s.user_id = u.user_id
                WHERE s.session_token = ?
                  AND s.is_logged_in = 1
                LIMIT 1
            ");
            $tokenStmt->execute([$deviceToken]);
            $recovered = $tokenStmt->fetch();

            if (!$recovered) {
                $this->checkDeactivatedTermination($sessionUid, $sessionUser);
                $this->expireDeviceCookie();
                $this->closeSessionLock();
                $this->sendJson(['status' => 'error', 'message' => 'Unauthorized session.'], 401);
            }

            if ((int)$recovered['idle_seconds'] >= self::IDLE_TIMEOUT_SECONDS) {
                $this->terminateExpiredSession((int)$recovered['user_id'], (string)$recovered['session_token']);
            }

            session_regenerate_id(true);
            $_SESSION['role']          = 'user';
            $_SESSION['user_id']       = (int)$recovered['user_id'];
            $_SESSION['username']      = $recovered['username'];
            $_SESSION['session_token'] = $recovered['session_token'];
        }

        $userId      = (int)$_SESSION['user_id'];
        $sessionUser = trim((string)($_SESSION['username'] ?? $sessionUser));
        $token       = (string)$_SESSION['session_token'];

        $stmt = $this->pdo->prepare("
            SELECT session_token, is_logged_in,
                   COALESCE(TIMESTAMPDIFF(SECOND, last_active, NOW()), 0) AS idle_seconds
            FROM user_sessions_tbl
            WHERE user_id = ?
            LIMIT 1
        ");
        $stmt->execute([$userId]);
        $sess = $stmt->fetch();

        if (!$sess || (int)$sess['is_logged_in'] !== 1 || !hash_equals((string)$sess['session_token'], $token)) {
            $this->checkDeactivatedTermination($userId, $sessionUser);
            $this->expireDeviceCookie();
            $this->purgePhpSession();
            $this->sendJson(['status' => 'error', 'message' => 'Session has been superseded or invalidated.'], 401);
        }

        $idleSeconds = (int)$sess['idle_seconds'];
        if ($idleSeconds >= self::IDLE_TIMEOUT_SECONDS) {
            $this->terminateExpiredSession($userId, $token);
        }

        $this->userId      = $userId;
        $this->idleSeconds = $idleSeconds;

        $shouldTouch = true;
        if ($action === 'ping_session') {
            $isActiveHeartbeat = (($_GET['active'] ?? $_POST['active'] ?? '') === '1');
            $shouldTouch = $isActiveHeartbeat;
        }

        if ($shouldTouch) {
            $this->pdo->prepare("UPDATE user_sessions_tbl SET last_active = NOW() WHERE user_id = ?")->execute([$userId]);
            $this->idleSeconds = 0;
        }

        // Release PHPSESSID lock immediately so concurrent dashboard requests run in parallel
        $this->closeSessionLock();
    }

    private function closeSessionLock(): void {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
    }

    private function checkDeactivatedTermination(int $uid, string $username): void {
        if ($uid <= 0 && $username === '') {
            return;
        }
        try {
            $dStmt = $this->pdo->prepare("
                SELECT username, reason
                FROM deactivated_accounts_tbl
                WHERE (? > 0 AND original_user_id = ?) OR (? <> '' AND username = ?)
                ORDER BY deactivated_at DESC
                LIMIT 1
            ");
            $dStmt->execute([$uid, $uid, $username, $username]);
            if ($deact = $dStmt->fetch()) {
                $this->expireDeviceCookie();
                $this->purgePhpSession();
                $this->sendJson([
                    'status'              => 'error',
                    'reason'              => 'deactivated',
                    'username'            => $deact['username'],
                    'deactivation_reason' => $deact['reason'] ?: 'Account deactivated by moderation.',
                    'message'             => 'Your account has been deactivated.'
                ], 401);
            }
        } catch (Throwable $e) {
            error_log("Deactivated session check error: " . $e->getMessage());
        }
    }

    private function terminateExpiredSession(int $userId, string $token): void {
        try {
            $this->pdo->prepare("
                UPDATE user_sessions_tbl
                SET is_logged_in = 0, session_token = NULL
                WHERE user_id = ? AND session_token = ?
            ")->execute([$userId, $token]);
        } catch (Throwable $e) {
            error_log("User idle termination error: " . $e->getMessage());
        }

        $this->expireDeviceCookie();
        $this->purgePhpSession();
        $this->sendJson([
            'status'  => 'error',
            'reason'  => 'idle_timeout',
            'message' => 'Your session expired due to inactivity. Please sign in again.'
        ], 401);
    }

    private function expireDeviceCookie(): void {
        $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        setcookie('pwdb_user_token', '', [
            'expires'  => time() - 86400,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isSecure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
    }

    private function purgePhpSession(): void {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_unset();
            session_destroy();
        }
    }

    public function handle(string $action): void {
        if (
            $_SERVER['REQUEST_METHOD'] === 'POST'
            && empty($_POST)
            && empty($_FILES)
            && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0
        ) {
            $this->sendJson([
                'status'  => 'error',
                'message' => 'Uploaded file exceeds server upload limits. For files larger than 15 MB, please use a Google Drive link.'
            ]);
        }

        try {
            switch ($action) {
                case 'ping_session':
                    $this->pingSession();
                    break;
                case 'get_analytics':
                    $this->getAnalytics();
                    break;
                case 'get_pins':
                    $this->getPins();
                    break;
                case 'get_feed_counts':
                    $this->getFeedCounts();
                    break;
                case 'get_feed':
                    $this->getFeed();
                    break;
                case 'get_single_post':
                    $this->getSinglePost();
                    break;
                case 'create_post':
                    $this->createPost();
                    break;
                case 'edit_post':
                    $this->editPost();
                    break;
                case 'vote_testimony':
                    $this->voteTestimony();
                    break;
                case 'get_testimonies':
                    $this->getTestimonies();
                    break;
                case 'add_testimony':
                    $this->addTestimony();
                    break;
                case 'report_post':
                    $this->reportPost();
                    break;
                case 'report_testimony':
                    $this->reportTestimony();
                    break;
                case 'report_user':
                    $this->reportUser();
                    break;
                case 'get_my_posts':
                    $this->getMyPosts();
                    break;
                case 'get_my_votes':
                    $this->getMyVotes();
                    break;
                case 'get_my_testimonies':
                    $this->getMyTestimonies();
                    break;
                case 'get_my_reports':
                    $this->getMyReports();
                    break;
                case 'get_inbox':
                    $this->getInbox();
                    break;
                case 'request_account_update':
                    $this->requestAccountUpdate();
                    break;
                case 'request_deactivation':
                    $this->requestDeactivation();
                    break;
                case 'get_my_warnings':
                    $this->getMyWarnings();
                    break;
                case 'submit_warning_appeal':
                    $this->submitWarningAppeal();
                    break;
                case 'get_my_appeals':
                    $this->getMyAppeals();
                    break;
                case 'request_account_deletion':
                    $this->requestAccountDeletion();
                    break;
                case 'get_my_deletion_request':
                    $this->getMyDeletionRequest();
                    break;
                case 'cancel_account_deletion':
                    $this->cancelAccountDeletion();
                    break;
                default:
                    $this->sendJson(['status' => 'error', 'message' => 'Unknown action.']);
            }
        } catch (Throwable $e) {
            error_log('UserHandler error: ' . $e->getMessage());
            $this->sendJson(['status' => 'error', 'message' => 'Server error processing request.']);
        }
    }

    private function pingSession(): void {
        $this->sendJson([
            'status'          => 'success',
            'is_logged_in'    => 1,
            'server_time'     => date('Y-m-d H:i:s'),
            'idle_seconds'    => $this->idleSeconds,
            'timeout_seconds' => self::IDLE_TIMEOUT_SECONDS
        ]);
    }

    private function buildLikePattern(string $search): string {
        $escaped = str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $search);
        return '%' . $escaped . '%';
    }

    private function buildFilterConditions(string $alias, array &$params): string {
        $search       = trim((string)($_GET['search'] ?? ''));
        $typeId       = (int)($_GET['type_id'] ?? 0);
        $status       = trim((string)($_GET['status'] ?? ''));
        $timeframe    = trim((string)($_GET['timeframe'] ?? ''));
        $verification = trim((string)($_GET['verification'] ?? ''));

        $whereClauses = [];

        if ($search !== '') {
            $whereClauses[] = "{$alias}.title LIKE ?";
            $params[] = $this->buildLikePattern($search);
        }

        if ($typeId > 0) {
            $whereClauses[] = "{$alias}.type_id = ?";
            $params[] = $typeId;
        }

        if ($status !== '' && $status !== 'all') {
            $whereClauses[] = "{$alias}.status = ?";
            $params[] = $status;
        }

        if ($verification === 'verified') {
            $whereClauses[] = "{$alias}.verification_state = 'verified'";
        } elseif ($verification === 'unverified') {
            $whereClauses[] = "{$alias}.verification_state = 'unverified'";
        } elseif ($verification === 'resolved') {
            $whereClauses[] = "{$alias}.verification_state = 'resolved'";
        }

        if ($timeframe === 'today') {
            $whereClauses[] = "{$alias}.created_at >= DATE_SUB(NOW(), INTERVAL 1 DAY)";
        } elseif ($timeframe === 'week') {
            $whereClauses[] = "{$alias}.created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)";
        } elseif ($timeframe === 'month') {
            $whereClauses[] = "{$alias}.created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)";
        } elseif ($timeframe === 'year') {
            $whereClauses[] = "YEAR({$alias}.created_at) = YEAR(NOW())";
        }

        return !empty($whereClauses) ? implode(' AND ', $whereClauses) : '';
    }

    private function storeUploadedMedia(array $file): int {
        $err = (int)($file['error'] ?? UPLOAD_ERR_NO_FILE);
        if ($err === UPLOAD_ERR_INI_SIZE || $err === UPLOAD_ERR_FORM_SIZE) {
            throw new RuntimeException('File exceeds the 15 MB direct database upload limit. Please use a Google Drive link instead.');
        }
        if ($err !== UPLOAD_ERR_OK || empty($file['tmp_name']) || !is_uploaded_file($file['tmp_name'])) {
            throw new RuntimeException('Failed to receive uploaded file.');
        }

        $size = (int)@filesize($file['tmp_name']);
        if ($size <= 0 || $size > self::MAX_UPLOAD_BYTES) {
            throw new RuntimeException('File size must be between 1 byte and 15 MB for direct database upload.');
        }

        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mime  = (string)$finfo->file($file['tmp_name']);
        if (!in_array($mime, self::ALLOWED_UPLOAD_MIMES, true)) {
            throw new RuntimeException('Unsupported file type. Allowed: JPG, PNG, GIF, WEBP, MP4, WEBM, MOV, or PDF.');
        }

        $blob = file_get_contents($file['tmp_name']);
        if ($blob === false) {
            throw new RuntimeException('Could not read uploaded file.');
        }

        $origName = mb_substr(basename((string)($file['name'] ?? 'upload')), 0, 250);

        $stmt = $this->pdo->prepare("
            INSERT INTO post_media_tbl (uploaded_by_role, uploaded_by_id, file_name, mime_type, file_size, file_data, created_at)
            VALUES ('user', ?, ?, ?, ?, ?, NOW())
        ");
        $stmt->bindValue(1, $this->userId, PDO::PARAM_INT);
        $stmt->bindValue(2, $origName, PDO::PARAM_STR);
        $stmt->bindValue(3, $mime, PDO::PARAM_STR);
        $stmt->bindValue(4, $size, PDO::PARAM_INT);
        $stmt->bindValue(5, $blob, PDO::PARAM_LOB);
        $stmt->execute();

        return (int)$this->pdo->lastInsertId();
    }

    private function resolveMediaInput(bool $isEdit = false, ?int $existingMediaId = null): array {
        $option = trim((string)($_POST['media_option'] ?? ''));
        $hasFile = isset($_FILES['media_file']) && (int)($_FILES['media_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE;

        if ($option === '') {
            $option = $hasFile ? 'upload' : 'gdrive';
        }

        if ($option === 'upload') {
            if ($hasFile) {
                $newMediaId = $this->storeUploadedMedia($_FILES['media_file']);
                return ['media_id' => $newMediaId, 'gdrive_link' => null];
            }
            if ($isEdit && $existingMediaId !== null && $existingMediaId > 0) {
                return ['media_id' => $existingMediaId, 'gdrive_link' => null];
            }
            throw new RuntimeException('Please choose a media file (<= 15 MB) to upload.');
        }

        $link = trim((string)($_POST['gdrive_link'] ?? ''));
        if ($link === '' || !filter_var($link, FILTER_VALIDATE_URL)) {
            throw new RuntimeException('Please provide a valid Google Drive link.');
        }

        return ['media_id' => null, 'gdrive_link' => $link];
    }

    private function deleteMediaIfOrphaned(?int $mediaId): void {
        if ($mediaId === null || $mediaId <= 0) {
            return;
        }
        try {
            $this->pdo->prepare("DELETE FROM post_media_tbl WHERE media_id = ?")->execute([$mediaId]);
        } catch (Throwable $e) {
            error_log("Media cleanup error: " . $e->getMessage());
        }
    }

    // =========================================================
    // MULTI-DIMENSIONAL PUBLIC COMMUNITY STATS
    // =========================================================

    private function parseAnalyticsFilter(): array {
        $dimension    = trim((string)($_GET['dimension'] ?? 'all'));
        $typeId       = (int)($_GET['type_id'] ?? 0);
        $statusFilter = trim((string)($_GET['status_filter'] ?? 'all'));

        $where  = [];
        $params = [];
        $label  = 'All Time';

        $validDate = static function (string $d): ?string {
            $dt = DateTimeImmutable::createFromFormat('Y-m-d', $d);
            return ($dt && $dt->format('Y-m-d') === $d) ? $d : null;
        };

        $parseWeekBounds = static function (string $w): ?array {
            if (!preg_match('/^(\d{4})-W(\d{2})$/', $w, $m)) return null;
            $yr = (int)$m[1]; $wk = (int)$m[2];
            if ($wk < 1 || $wk > 53) return null;
            $start = (new DateTimeImmutable())->setISODate($yr, $wk, 1);
            $end   = (new DateTimeImmutable())->setISODate($yr, $wk, 7);
            return [$start->format('Y-m-d'), $end->format('Y-m-d')];
        };

        $parseMonthBounds = static function (string $ym): ?array {
            if (!preg_match('/^(\d{4})-(\d{2})$/', $ym, $m)) return null;
            $dt = DateTimeImmutable::createFromFormat('Y-m-d', "{$m[1]}-{$m[2]}-01");
            return $dt ? [$dt->format('Y-m-01'), $dt->format('Y-m-t')] : null;
        };

        switch ($dimension) {
            case 'day':
                $where[] = "p.event_at >= DATE_SUB(NOW(), INTERVAL 1 DAY)";
                $label   = 'Last 24 Hours';
                break;
            case 'week':
                $where[] = "p.event_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)";
                $label   = 'Last 7 Days';
                break;
            case 'month':
                $where[] = "p.event_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)";
                $label   = 'Last 30 Days';
                break;
            case 'year':
                $where[] = "YEAR(p.event_at) = YEAR(NOW())";
                $label   = 'Year ' . date('Y');
                break;
            case 'specific_date':
                $d = $validDate(trim((string)($_GET['specific_date'] ?? '')));
                if ($d !== null) { $where[] = "DATE(p.event_at) = ?"; $params[] = $d; $label = "Date: {$d}"; }
                break;
            case 'date_range':
                $s = $validDate(trim((string)($_GET['start_date'] ?? '')));
                $e = $validDate(trim((string)($_GET['end_date'] ?? '')));
                if ($s !== null && $e !== null) {
                    if ($s > $e) [$s, $e] = [$e, $s];
                    $where[] = "DATE(p.event_at) BETWEEN ? AND ?";
                    $params[] = $s; $params[] = $e;
                    $label = "Dates: {$s} to {$e}";
                }
                break;
            case 'specific_week':
                $rawW = trim((string)($_GET['specific_week'] ?? ''));
                $bounds = $parseWeekBounds($rawW);
                if ($bounds !== null) {
                    $where[] = "DATE(p.event_at) BETWEEN ? AND ?";
                    $params[] = $bounds[0]; $params[] = $bounds[1];
                    $label = "Week {$rawW} ({$bounds[0]} to {$bounds[1]})";
                }
                break;
            case 'week_range':
                $rawS = trim((string)($_GET['start_week'] ?? ''));
                $rawE = trim((string)($_GET['end_week'] ?? ''));
                $bS   = $parseWeekBounds($rawS);
                $bE   = $parseWeekBounds($rawE);
                if ($bS !== null && $bE !== null) {
                    $startDay = min($bS[0], $bE[0]); $endDay = max($bS[1], $bE[1]);
                    $where[] = "DATE(p.event_at) BETWEEN ? AND ?";
                    $params[] = $startDay; $params[] = $endDay;
                    $label = "Weeks: {$rawS} to {$rawE}";
                }
                break;
            case 'specific_month':
                $rawM = trim((string)($_GET['specific_month'] ?? ''));
                $bounds = $parseMonthBounds($rawM);
                if ($bounds !== null) {
                    $where[] = "DATE(p.event_at) BETWEEN ? AND ?";
                    $params[] = $bounds[0]; $params[] = $bounds[1];
                    $label = "Month: {$rawM}";
                }
                break;
            case 'month_range':
                $rawS = trim((string)($_GET['start_month'] ?? ''));
                $rawE = trim((string)($_GET['end_month'] ?? ''));
                $bS   = $parseMonthBounds($rawS);
                $bE   = $parseMonthBounds($rawE);
                if ($bS !== null && $bE !== null) {
                    $startDay = min($bS[0], $bE[0]); $endDay = max($bS[1], $bE[1]);
                    $where[] = "DATE(p.event_at) BETWEEN ? AND ?";
                    $params[] = $startDay; $params[] = $endDay;
                    $label = "Months: {$rawS} to {$rawE}";
                }
                break;
            case 'specific_year':
                $yr = (int)($_GET['specific_year'] ?? 0);
                if ($yr >= 2000 && $yr <= 2100) { $where[] = "YEAR(p.event_at) = ?"; $params[] = $yr; $label = "Year: {$yr}"; }
                break;
            case 'year_range':
                $sy = (int)($_GET['start_year'] ?? 0);
                $ey = (int)($_GET['end_year'] ?? 0);
                if ($sy >= 2000 && $sy <= 2100 && $ey >= 2000 && $ey <= 2100) {
                    if ($sy > $ey) [$sy, $ey] = [$ey, $sy];
                    $where[] = "YEAR(p.event_at) BETWEEN ? AND ?";
                    $params[] = $sy; $params[] = $ey;
                    $label = "Years: {$sy} to {$ey}";
                }
                break;
            default:
                $dimension = 'all';
                $label     = 'All Time';
                break;
        }

        if ($typeId > 0) {
            $where[]  = "p.type_id = ?";
            $params[] = $typeId;
        }

        $validStatuses = ['unaddressed', 'acknowledged', 'on-going', 'halted', 'resolved', 'dismissed'];
        if (in_array($statusFilter, $validStatuses, true)) {
            $where[]  = "p.status = ?";
            $params[] = $statusFilter;
        }

        return [
            'dimension'     => $dimension,
            'label'         => $label,
            'type_id'       => $typeId,
            'status_filter' => $statusFilter,
            'where_sql'     => !empty($where) ? ('WHERE ' . implode(' AND ', $where)) : '',
            'params'        => $params
        ];
    }

    private function getAnalytics(): void {
        try {
            $filter = $this->parseAnalyticsFilter();
            $base = "
                SELECT
                    all_posts.*,
                    COALESCE(t.testimonies_count, 0) AS testimonies_count,
                    COALESCE(t.for_count, 0) AS for_count,
                    COALESCE(t.against_count, 0) AS against_count,
                    COALESCE(tv.testimony_upvotes, 0) AS testimony_upvotes,
                    COALESCE(tv.testimony_downvotes, 0) AS testimony_downvotes
                FROM (
                    SELECT p.post_id, p.type_id, COALESCE(pt.type_name, 'Issue') AS type_name, COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                           p.title, p.status, 'unverified' AS origin_table, p.created_at AS event_at
                    FROM unverified_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    UNION ALL
                    SELECT p.post_id, p.type_id, COALESCE(pt.type_name, 'Issue') AS type_name, COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                           p.title, p.status, 'verified' AS origin_table, p.created_at AS event_at
                    FROM verified_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    UNION ALL
                    SELECT p.post_id, p.type_id, COALESCE(pt.type_name, 'Issue') AS type_name, COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                           p.title, 'resolved' AS status, 'completed' AS origin_table, p.completed_at AS event_at
                    FROM completed_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    UNION ALL
                    SELECT COALESCE(p.original_post_id, p.dismissed_id) AS post_id, p.type_id, COALESCE(pt.type_name, 'Issue') AS type_name, COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                           p.title, 'dismissed' AS status, 'dismissed' AS origin_table, p.dismissed_at AS event_at
                    FROM dismissed_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                ) all_posts
                LEFT JOIN (
                    SELECT post_id, CAST(post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                           COUNT(*) AS testimonies_count,
                           SUM(CASE WHEN stance = 'for' THEN 1 ELSE 0 END) AS for_count,
                           SUM(CASE WHEN stance = 'against' THEN 1 ELSE 0 END) AS against_count
                    FROM post_testimonies_tbl GROUP BY post_id, post_origin_table
                ) t ON all_posts.post_id = t.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = t.origin_key
                LEFT JOIN (
                    SELECT pt.post_id, CAST(pt.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                           COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS testimony_upvotes,
                           COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS testimony_downvotes
                    FROM post_testimonies_tbl pt
                    LEFT JOIN testimony_votes_tbl tv ON pt.testimony_id = tv.testimony_id
                    GROUP BY pt.post_id, pt.post_origin_table
                ) tv ON all_posts.post_id = tv.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = tv.origin_key
            ";

            $stmt = $this->pdo->prepare("SELECT p.* FROM ({$base}) p {$filter['where_sql']} ORDER BY p.event_at DESC, p.post_id DESC");
            $stmt->execute($filter['params']);
            $posts = $stmt->fetchAll();

            $totalPosts = count($posts);
            $hazards    = 0;
            $resolved   = 0;
            $dismissed  = 0;

            $statusCounts = [
                'unaddressed'  => 0,
                'acknowledged' => 0,
                'ongoing'      => 0,
                'halted'       => 0,
                'resolved'     => 0,
                'dismissed'    => 0
            ];

            $catTotals = [];
            $trendMap  = [];
            $useMonthlyBucket = in_array($filter['dimension'], ['all', 'year', 'specific_year', 'year_range'], true);

            foreach ($posts as $p) {
                $st = (string)$p['status'];
                if ($st === 'on-going') $statusCounts['ongoing']++;
                elseif (isset($statusCounts[$st])) $statusCounts[$st]++;

                if ($st === 'resolved') $resolved++;
                elseif ($st === 'dismissed') $dismissed++;

                if (in_array($p['origin_table'], ['unverified', 'verified'], true) && strtoupper((string)$p['type_name']) === 'HAZARD') {
                    $hazards++;
                }

                $tid = (int)$p['type_id'];
                $catTotals[$tid] = ($catTotals[$tid] ?? 0) + 1;

                $ts = strtotime((string)$p['event_at']);
                $bucket = $ts ? date($useMonthlyBucket ? 'Y-m' : 'Y-m-d', $ts) : 'Unknown';
                if (!isset($trendMap[$bucket])) {
                    $trendMap[$bucket] = ['period_bucket' => $bucket, 'total_created' => 0, 'resolved_cnt' => 0];
                }
                $trendMap[$bucket]['total_created']++;
                if ($st === 'resolved') $trendMap[$bucket]['resolved_cnt']++;
            }

            ksort($trendMap);

            $allCategories = $this->pdo->query("SELECT type_id, type_name, pin_color FROM post_types_tbl WHERE is_active = 1 ORDER BY type_name ASC")->fetchAll();
            $categoryData = [];
            foreach ($allCategories as $cat) {
                $cid = (int)$cat['type_id'];
                $categoryData[] = [
                    'type_name' => $cat['type_name'],
                    'pin_color' => $cat['pin_color'],
                    'count'     => $catTotals[$cid] ?? 0
                ];
            }

            $rankParams = [];
            $rankFilterSql = '';
            if ($filter['where_sql'] !== '') {
                $rawWhere = str_replace('p.event_at', 't.created_at', $filter['where_sql']);
                $rawWhere = str_replace('p.type_id', 'p_src.type_id', $rawWhere);
                $rawWhere = str_replace('p.status', 'p_src.status', $rawWhere);
                $rankFilterSql = $rawWhere;
                $rankParams = $filter['params'];
            }

            $testimonyRankingsSql = "
                SELECT
                    t.testimony_id,
                    t.post_id,
                    t.post_origin_table,
                    t.stance,
                    t.statement,
                    t.created_at,
                    COALESCE(u.username, 'Deactivated User') AS author_username,
                    p_src.title AS parent_post_title,
                    p_src.status AS parent_post_status,
                    COALESCE(pt.type_name, 'Issue') AS parent_post_category,
                    COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                    COALESCE(tv.upvotes, 0) AS upvotes,
                    COALESCE(tv.downvotes, 0) AS downvotes,
                    (COALESCE(tv.upvotes, 0) - COALESCE(tv.downvotes, 0)) AS net_votes,
                    COALESCE(my_v.vote_type, 0) AS user_vote
                FROM post_testimonies_tbl t
                JOIN (
                    SELECT post_id, 'unverified' AS origin, type_id, title, status FROM unverified_posts_tbl
                    UNION ALL
                    SELECT post_id, 'verified' AS origin, type_id, title, status FROM verified_posts_tbl
                    UNION ALL
                    SELECT post_id, 'completed' AS origin, type_id, title, 'resolved' AS status FROM completed_posts_tbl
                ) p_src ON t.post_id = p_src.post_id AND (t.post_origin_table COLLATE utf8mb4_general_ci) = (p_src.origin COLLATE utf8mb4_general_ci)
                LEFT JOIN post_types_tbl pt ON p_src.type_id = pt.type_id
                LEFT JOIN user_accounts_tbl u ON t.user_id = u.user_id
                LEFT JOIN (
                    SELECT testimony_id,
                           SUM(CASE WHEN vote_type = 1 THEN 1 ELSE 0 END) AS upvotes,
                           SUM(CASE WHEN vote_type = -1 THEN 1 ELSE 0 END) AS downvotes
                    FROM testimony_votes_tbl GROUP BY testimony_id
                ) tv ON t.testimony_id = tv.testimony_id
                LEFT JOIN testimony_votes_tbl my_v ON t.testimony_id = my_v.testimony_id AND my_v.user_id = {$this->userId}
                {$rankFilterSql}
                ORDER BY net_votes DESC, upvotes DESC, t.created_at DESC
                LIMIT 10
            ";
            $trStmt = $this->pdo->prepare($testimonyRankingsSql);
            $trStmt->execute($rankParams);
            $testimonyRankings = $trStmt->fetchAll();

            $this->sendJson([
                'status' => 'success',
                'filter' => [
                    'dimension' => $filter['dimension'],
                    'label'     => $filter['label']
                ],
                'kpis' => [
                    'total_posts' => $totalPosts,
                    'hazards'     => $hazards,
                    'resolved'    => $resolved,
                    'dismissed'   => $dismissed
                ],
                'category_data'      => $categoryData,
                'status_data'        => $statusCounts,
                'trend_data'         => array_values($trendMap),
                'testimony_rankings' => $testimonyRankings
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getPins(): void {
        try {
            $params = [];
            $filterSql = $this->buildFilterConditions('all_pins', $params);

            $whereClauses = ["all_pins.latitude IS NOT NULL", "all_pins.longitude IS NOT NULL"];
            if ($filterSql !== '') {
                $whereClauses[] = $filterSql;
            }
            $whereSql = "WHERE " . implode(" AND ", $whereClauses);

            $sql = "
                SELECT all_pins.post_id, all_pins.latitude, all_pins.longitude, all_pins.pin_color,
                       all_pins.type_name, all_pins.status, all_pins.origin_table, all_pins.title
                FROM (
                    SELECT p.post_id, p.type_id, p.latitude, p.longitude, pt.pin_color, pt.type_name,
                           p.status, 'unverified' AS verification_state, 'unverified' AS origin_table,
                           p.title, p.created_at
                    FROM unverified_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id

                    UNION ALL

                    SELECT p.post_id, p.type_id, p.latitude, p.longitude, pt.pin_color, pt.type_name,
                           p.status, 'verified' AS verification_state, 'verified' AS origin_table,
                           p.title, p.created_at
                    FROM verified_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id

                    UNION ALL

                    SELECT p.post_id, p.type_id, p.latitude, p.longitude, pt.pin_color, pt.type_name,
                           'resolved' AS status, 'resolved' AS verification_state, 'completed' AS origin_table,
                           p.title, p.completed_at AS created_at
                    FROM completed_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                ) all_pins
                $whereSql
            ";
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $this->sendJson(['status' => 'success', 'pins' => $stmt->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getFeedCounts(): void {
        try {
            $unverified = $this->pdo->query("
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'unaddressed' THEN 1 ELSE 0 END) AS unaddressed,
                    SUM(CASE WHEN status = 'acknowledged' THEN 1 ELSE 0 END) AS acknowledged,
                    SUM(CASE WHEN status = 'on-going' THEN 1 ELSE 0 END) AS ongoing,
                    SUM(CASE WHEN status = 'halted' THEN 1 ELSE 0 END) AS halted,
                    SUM(CASE WHEN created_at >= DATE_SUB(NOW(), INTERVAL 1 DAY) THEN 1 ELSE 0 END) AS today,
                    SUM(CASE WHEN created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) THEN 1 ELSE 0 END) AS week,
                    SUM(CASE WHEN created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY) THEN 1 ELSE 0 END) AS month,
                    SUM(CASE WHEN YEAR(created_at) = YEAR(NOW()) THEN 1 ELSE 0 END) AS year_cnt
                FROM unverified_posts_tbl
            ")->fetch();

            $verified = $this->pdo->query("
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'unaddressed' THEN 1 ELSE 0 END) AS unaddressed,
                    SUM(CASE WHEN status = 'acknowledged' THEN 1 ELSE 0 END) AS acknowledged,
                    SUM(CASE WHEN status = 'on-going' THEN 1 ELSE 0 END) AS ongoing,
                    SUM(CASE WHEN status = 'halted' THEN 1 ELSE 0 END) AS halted,
                    SUM(CASE WHEN created_at >= DATE_SUB(NOW(), INTERVAL 1 DAY) THEN 1 ELSE 0 END) AS today,
                    SUM(CASE WHEN created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) THEN 1 ELSE 0 END) AS week,
                    SUM(CASE WHEN created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY) THEN 1 ELSE 0 END) AS month,
                    SUM(CASE WHEN YEAR(created_at) = YEAR(NOW()) THEN 1 ELSE 0 END) AS year_cnt
                FROM verified_posts_tbl
            ")->fetch();

            $completed = $this->pdo->query("
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN completed_at >= DATE_SUB(NOW(), INTERVAL 1 DAY) THEN 1 ELSE 0 END) AS today,
                    SUM(CASE WHEN completed_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) THEN 1 ELSE 0 END) AS week,
                    SUM(CASE WHEN completed_at >= DATE_SUB(NOW(), INTERVAL 30 DAY) THEN 1 ELSE 0 END) AS month,
                    SUM(CASE WHEN YEAR(completed_at) = YEAR(NOW()) THEN 1 ELSE 0 END) AS year_cnt
                FROM completed_posts_tbl
            ")->fetch();

            $types = $this->pdo->query("
                SELECT t.type_id, t.type_name, t.pin_color,
                       (SELECT COUNT(*) FROM unverified_posts_tbl WHERE type_id = t.type_id) +
                       (SELECT COUNT(*) FROM verified_posts_tbl WHERE type_id = t.type_id) +
                       (SELECT COUNT(*) FROM completed_posts_tbl WHERE type_id = t.type_id) AS count
                FROM post_types_tbl t
                WHERE t.is_active = 1
                ORDER BY t.type_name ASC
            ")->fetchAll();

            $unvTotal  = (int)($unverified['total'] ?? 0);
            $verTotal  = (int)($verified['total'] ?? 0);
            $compTotal = (int)($completed['total'] ?? 0);
            $allTotal  = $unvTotal + $verTotal + $compTotal;

            $this->sendJson([
                'status' => 'success',
                'counts' => [
                    'all'          => $allTotal,
                    'verification' => [
                        'all'        => $allTotal,
                        'verified'   => $verTotal,
                        'unverified' => $unvTotal
                    ],
                    'status' => [
                        'all'          => $allTotal,
                        'unaddressed'  => (int)($unverified['unaddressed'] ?? 0) + (int)($verified['unaddressed'] ?? 0),
                        'acknowledged' => (int)($unverified['acknowledged'] ?? 0) + (int)($verified['acknowledged'] ?? 0),
                        'ongoing'      => (int)($unverified['ongoing'] ?? 0) + (int)($verified['ongoing'] ?? 0),
                        'halted'       => (int)($unverified['halted'] ?? 0) + (int)($verified['halted'] ?? 0),
                        'resolved'     => $compTotal
                    ],
                    'timeframe' => [
                        'all'   => $allTotal,
                        'today' => (int)($unverified['today'] ?? 0) + (int)($verified['today'] ?? 0) + (int)($completed['today'] ?? 0),
                        'week'  => (int)($unverified['week'] ?? 0) + (int)($verified['week'] ?? 0) + (int)($completed['week'] ?? 0),
                        'month' => (int)($unverified['month'] ?? 0) + (int)($verified['month'] ?? 0) + (int)($completed['month'] ?? 0),
                        'year'  => (int)($unverified['year_cnt'] ?? 0) + (int)($verified['year_cnt'] ?? 0) + (int)($completed['year_cnt'] ?? 0)
                    ],
                    'types' => $types
                ]
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function attachTestimonyPreviews(array &$posts): void {
        if (empty($posts)) return;

        $targetPosts = array_filter($posts, static fn(array $p): bool => in_array($p['origin_table'], ['unverified', 'verified', 'completed'], true));
        if (empty($targetPosts)) return;

        $conditions = [];
        $params     = [];
        foreach ($targetPosts as $p) {
            $conditions[] = "(t.post_id = ? AND (t.post_origin_table COLLATE utf8mb4_general_ci) = ?)";
            $params[]     = (int)$p['post_id'];
            $params[]     = (string)$p['origin_table'];
        }
        $orSql = implode(' OR ', $conditions);

        $sql = "
            SELECT
                t.testimony_id,
                t.post_id,
                CAST(t.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS post_origin_table,
                t.user_id,
                t.stance,
                t.statement,
                t.created_at,
                COALESCE(u.username, 'Deactivated User') AS author_username,
                COALESCE(tv.upvotes, 0) AS upvotes,
                COALESCE(tv.downvotes, 0) AS downvotes,
                (COALESCE(tv.upvotes, 0) - COALESCE(tv.downvotes, 0)) AS net_votes,
                COALESCE(my_v.vote_type, 0) AS user_vote
            FROM post_testimonies_tbl t
            LEFT JOIN user_accounts_tbl u ON t.user_id = u.user_id
            LEFT JOIN (
                SELECT testimony_id,
                       SUM(CASE WHEN vote_type = 1 THEN 1 ELSE 0 END) AS upvotes,
                       SUM(CASE WHEN vote_type = -1 THEN 1 ELSE 0 END) AS downvotes
                FROM testimony_votes_tbl GROUP BY testimony_id
            ) tv ON t.testimony_id = tv.testimony_id
            LEFT JOIN testimony_votes_tbl my_v ON t.testimony_id = my_v.testimony_id AND my_v.user_id = {$this->userId}
            WHERE ({$orSql})
            ORDER BY net_votes DESC, upvotes DESC, t.created_at DESC
        ";
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        $allTestimonies = $stmt->fetchAll();

        $previewMap = [];
        foreach ($allTestimonies as $t) {
            $key = "{$t['post_origin_table']}_{$t['post_id']}";
            if (!isset($previewMap[$key])) {
                $previewMap[$key] = ['for' => [], 'against' => []];
            }
            $st = $t['stance'] === 'for' ? 'for' : 'against';
            if (count($previewMap[$key][$st]) < 5) {
                $previewMap[$key][$st][] = [
                    'testimony_id'    => (int)$t['testimony_id'],
                    'author_username' => $t['author_username'],
                    'statement'       => $t['statement'],
                    'stance'          => $t['stance'],
                    'upvotes'         => (int)$t['upvotes'],
                    'downvotes'       => (int)$t['downvotes'],
                    'net_votes'       => (int)$t['net_votes'],
                    'user_vote'       => (int)$t['user_vote'],
                    'created_at'      => $t['created_at']
                ];
            }
        }

        foreach ($posts as &$post) {
            $k = "{$post['origin_table']}_{$post['post_id']}";
            $post['top_testimonies'] = $previewMap[$k] ?? ['for' => [], 'against' => []];
        }
        unset($post);
    }

    private function getFeed(): void {
        try {
            $limit           = 20;
            $cursorCreatedAt = trim((string)($_GET['cursor_created_at'] ?? ''));
            $cursorPostId    = (int)($_GET['cursor_post_id'] ?? 0);
            $cursorOrigin    = trim((string)($_GET['cursor_origin'] ?? ''));

            $whereClauses = [];
            $params = [];

            if ($cursorCreatedAt !== '' && $cursorPostId > 0) {
                if ($cursorOrigin !== '') {
                    $whereClauses[] = "(all_posts.created_at < ? OR (all_posts.created_at = ? AND (all_posts.post_id < ? OR (all_posts.post_id = ? AND all_posts.origin_table < ?))))";
                    $params[] = $cursorCreatedAt;
                    $params[] = $cursorCreatedAt;
                    $params[] = $cursorPostId;
                    $params[] = $cursorPostId;
                    $params[] = $cursorOrigin;
                } else {
                    $whereClauses[] = "(all_posts.created_at < ? OR (all_posts.created_at = ? AND all_posts.post_id < ?))";
                    $params[] = $cursorCreatedAt;
                    $params[] = $cursorCreatedAt;
                    $params[] = $cursorPostId;
                }
            }

            $filterSql = $this->buildFilterConditions('all_posts', $params);
            if ($filterSql !== '') {
                $whereClauses[] = $filterSql;
            }

            $whereSql = !empty($whereClauses) ? "WHERE " . implode(" AND ", $whereClauses) : "";

            $sql = "
                SELECT 
                    all_posts.*,
                    m.file_name AS media_name,
                    m.mime_type AS media_mime,
                    m.file_size AS media_size,
                    pm.file_name AS proof_media_name,
                    pm.mime_type AS proof_media_mime,
                    pm.file_size AS proof_media_size,
                    COALESCE(t.testimonies_count, 0) AS testimonies_count,
                    COALESCE(t.for_count, 0) AS for_count,
                    COALESCE(t.against_count, 0) AS against_count,
                    COALESCE(tv.testimony_upvotes, 0) AS testimony_upvotes,
                    COALESCE(tv.testimony_downvotes, 0) AS testimony_downvotes
                FROM (
                    SELECT p.post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders,
                           p.latitude, p.longitude, p.status, p.explanation, 'unverified' AS verification_state, 'unverified' AS origin_table,
                           'user' AS author_role, p.created_at, p.updated_at,
                           COALESCE(u.username, 'Citizen') AS author_username,
                           CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')) AS author_fullname
                    FROM unverified_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                    UNION ALL

                    SELECT p.post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders,
                           p.latitude, p.longitude, p.status, p.explanation, 'verified' AS verification_state, 'verified' AS origin_table,
                           IF(p.verified_by_manager_id IS NOT NULL AND p.user_id = 0, 'manager', 'user') AS author_role, p.created_at, p.updated_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname
                    FROM verified_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                    UNION ALL

                    SELECT p.post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.gdrive_link, p.media_id, p.completion_proof_media_id, p.stakeholders,
                           p.latitude, p.longitude, 'resolved' AS status, p.explanation, 'resolved' AS verification_state, 'completed' AS origin_table,
                           IF(p.user_id = 0, 'manager', 'user') AS author_role, p.completed_at AS created_at, p.completed_at AS updated_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname
                    FROM completed_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                ) all_posts
                LEFT JOIN post_media_tbl m ON all_posts.media_id = m.media_id
                LEFT JOIN post_media_tbl pm ON all_posts.completion_proof_media_id = pm.media_id
                LEFT JOIN (
                    SELECT post_id, CAST(post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                           COUNT(*) AS testimonies_count,
                           SUM(CASE WHEN stance = 'for' THEN 1 ELSE 0 END) AS for_count,
                           SUM(CASE WHEN stance = 'against' THEN 1 ELSE 0 END) AS against_count
                    FROM post_testimonies_tbl
                    GROUP BY post_id, post_origin_table
                ) t ON all_posts.post_id = t.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = t.origin_key
                LEFT JOIN (
                    SELECT pt.post_id, CAST(pt.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                           COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS testimony_upvotes,
                           COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS testimony_downvotes
                    FROM post_testimonies_tbl pt
                    LEFT JOIN testimony_votes_tbl tv ON pt.testimony_id = tv.testimony_id
                    GROUP BY pt.post_id, pt.post_origin_table
                ) tv ON all_posts.post_id = tv.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = tv.origin_key
                $whereSql
                ORDER BY all_posts.created_at DESC, all_posts.post_id DESC, all_posts.origin_table DESC
                LIMIT 21
            ";

            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $posts = $stmt->fetchAll();

            $hasMore = false;
            if (count($posts) > $limit) {
                $hasMore = true;
                array_pop($posts);
            }

            $this->attachTestimonyPreviews($posts);

            $lastPost = end($posts);
            $nextCursor = $lastPost ? [
                'created_at'   => $lastPost['created_at'],
                'post_id'      => (int)$lastPost['post_id'],
                'origin_table' => $lastPost['origin_table']
            ] : null;

            $this->sendJson([
                'status'      => 'success',
                'posts'       => $posts,
                'has_more'    => $hasMore,
                'next_cursor' => $nextCursor
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getSinglePost(): void {
        $id     = (int)($_GET['post_id'] ?? 0);
        $origin = trim((string)($_GET['origin_table'] ?? ''));

        $validOrigins = ['unverified', 'verified', 'completed'];
        if ($id <= 0 || !in_array($origin, $validOrigins, true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid post ID and origin required.']);
        }

        try {
            if ($origin === 'unverified') {
                $sql = "
                    SELECT p.post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color,
                           p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                           m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                           NULL AS proof_media_name, NULL AS proof_media_mime, NULL AS proof_media_size,
                           p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                           'unverified' AS verification_state, 'unverified' AS origin_table,
                           'user' AS author_role, p.created_at, p.updated_at,
                           COALESCE(u.username, 'Citizen') AS author_username,
                           CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')) AS author_fullname
                    FROM unverified_posts_tbl p
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.post_id = ? LIMIT 1
                ";
            } elseif ($origin === 'verified') {
                $sql = "
                    SELECT p.post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color,
                           p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                           m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                           NULL AS proof_media_name, NULL AS proof_media_mime, NULL AS proof_media_size,
                           p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                           'verified' AS verification_state, 'verified' AS origin_table,
                           IF(p.verified_by_manager_id IS NOT NULL AND p.user_id = 0, 'manager', 'user') AS author_role,
                           p.created_at, p.updated_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname
                    FROM verified_posts_tbl p
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.post_id = ? LIMIT 1
                ";
            } else {
                $sql = "
                    SELECT p.post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color,
                           p.title, p.description, p.gdrive_link, p.media_id, p.completion_proof_media_id,
                           m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                           pm.file_name AS proof_media_name, pm.mime_type AS proof_media_mime, pm.file_size AS proof_media_size,
                           p.stakeholders, p.latitude, p.longitude, 'resolved' AS status, p.explanation,
                           'resolved' AS verification_state, 'completed' AS origin_table,
                           IF(p.user_id = 0, 'manager', 'user') AS author_role,
                           p.completed_at AS created_at, p.completed_at AS updated_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname
                    FROM completed_posts_tbl p
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                    LEFT JOIN post_media_tbl pm ON p.completion_proof_media_id = pm.media_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.post_id = ? LIMIT 1
                ";
            }

            $stmt = $this->pdo->prepare($sql);
            $stmt->execute([$id]);
            $post = $stmt->fetch();

            if (!$post) {
                $this->sendJson(['status' => 'error', 'message' => 'Parent post was not found or is no longer available.']);
            }

            $tStmt = $this->pdo->prepare("
                SELECT
                    COUNT(*) AS testimonies_count,
                    SUM(CASE WHEN stance = 'for' THEN 1 ELSE 0 END) AS for_count,
                    SUM(CASE WHEN stance = 'against' THEN 1 ELSE 0 END) AS against_count
                FROM post_testimonies_tbl
                WHERE post_id = ? AND post_origin_table = ?
            ");
            $tStmt->execute([$id, $origin]);
            $t = $tStmt->fetch();

            $tvStmt = $this->pdo->prepare("
                SELECT
                    COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS testimony_upvotes,
                    COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS testimony_downvotes
                FROM post_testimonies_tbl pt
                LEFT JOIN testimony_votes_tbl tv ON pt.testimony_id = tv.testimony_id
                WHERE pt.post_id = ? AND pt.post_origin_table = ?
            ");
            $tvStmt->execute([$id, $origin]);
            $tv = $tvStmt->fetch();

            $post['testimonies_count']   = (int)($t['testimonies_count'] ?? 0);
            $post['for_count']           = (int)($t['for_count'] ?? 0);
            $post['against_count']       = (int)($t['against_count'] ?? 0);
            $post['testimony_upvotes']   = (int)($tv['testimony_upvotes'] ?? 0);
            $post['testimony_downvotes'] = (int)($tv['testimony_downvotes'] ?? 0);

            $wrap = [$post];
            $this->attachTestimonyPreviews($wrap);
            $post = $wrap[0];

            $this->sendJson(['status' => 'success', 'post' => $post]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function createPost(): void {
        $title  = trim((string)($_POST['title'] ?? ''));
        $typeId = (int)($_POST['type_id'] ?? 0);
        $desc   = trim((string)($_POST['description'] ?? ''));
        $stake  = trim((string)($_POST['stakeholders'] ?? ''));
        $lat    = trim((string)($_POST['latitude'] ?? ''));
        $lng    = trim((string)($_POST['longitude'] ?? ''));

        if ($title === '' || !$typeId || $desc === '' || !is_numeric($lat) || !is_numeric($lng)) {
            $this->sendJson(['status' => 'error', 'message' => 'Please fill in all required fields with valid coordinates.']);
        }

        $fLat = (float)$lat;
        $fLng = (float)$lng;
        if ($fLat < -90.0 || $fLat > 90.0 || $fLng < -180.0 || $fLng > 180.0) {
            $this->sendJson(['status' => 'error', 'message' => 'Coordinates out of bounds. Latitude must be between -90 and 90, and longitude between -180 and 180.']);
        }

        if (!SanMiguelBoundary::isInside($fLat, $fLng)) {
            $this->sendJson(['status' => 'error', 'message' => SanMiguelBoundary::getOutOfBoundsMessage()]);
        }

        $this->pdo->beginTransaction();
        try {
            $media = $this->resolveMediaInput(false, null);

            $this->pdo->prepare("
                INSERT INTO pending_submissions_tbl 
                (user_id, type_id, title, description, gdrive_link, media_id, stakeholders, latitude, longitude, status, submitted_at) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'unaddressed', NOW())
            ")->execute([$this->userId, $typeId, $title, $desc, $media['gdrive_link'], $media['media_id'], $stake, $fLat, $fLng]);

            $this->pdo->commit();
            $this->sendJson(['status' => 'success', 'message' => 'Your report has been submitted for manager review.']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function editPost(): void {
        $id     = (int)($_POST['post_id'] ?? 0);
        $origin = trim((string)($_POST['post_origin_table'] ?? ''));
        $title  = trim((string)($_POST['title'] ?? ''));
        $typeId = (int)($_POST['type_id'] ?? 0);
        $desc   = trim((string)($_POST['description'] ?? ''));
        $stake  = trim((string)($_POST['stakeholders'] ?? ''));
        $lat    = trim((string)($_POST['latitude'] ?? ''));
        $lng    = trim((string)($_POST['longitude'] ?? ''));

        if (!$id || $origin === '' || $title === '' || !$typeId || $desc === '' || !is_numeric($lat) || !is_numeric($lng)) {
            $this->sendJson(['status' => 'error', 'message' => 'Please fill in all fields with valid coordinates.']);
        }

        $fLat = (float)$lat;
        $fLng = (float)$lng;
        if ($fLat < -90.0 || $fLat > 90.0 || $fLng < -180.0 || $fLng > 180.0) {
            $this->sendJson(['status' => 'error', 'message' => 'Coordinates out of bounds. Latitude must be between -90 and 90, and longitude between -180 and 180.']);
        }

        if (!SanMiguelBoundary::isInside($fLat, $fLng)) {
            $this->sendJson(['status' => 'error', 'message' => SanMiguelBoundary::getOutOfBoundsMessage()]);
        }

        $validTables = [
            'unverified' => 'unverified_posts_tbl',
            'verified'   => 'verified_posts_tbl',
            'pending'    => 'pending_submissions_tbl'
        ];

        if (!isset($validTables[$origin])) {
            $this->sendJson(['status' => 'error', 'message' => 'This post cannot be edited or origin is invalid.']);
        }

        $table = $validTables[$origin];
        $idCol = ($origin === 'pending') ? 'submission_id' : 'post_id';

        $chk = $this->pdo->prepare("SELECT {$idCol}, media_id FROM {$table} WHERE {$idCol} = ? AND user_id = ? LIMIT 1");
        $chk->execute([$id, $this->userId]);
        $existing = $chk->fetch();
        if (!$existing) {
            $this->sendJson(['status' => 'error', 'message' => 'Post not found or unauthorized to edit.']);
        }

        $oldMediaId = !empty($existing['media_id']) ? (int)$existing['media_id'] : null;

        $this->pdo->beginTransaction();
        try {
            $media = $this->resolveMediaInput(true, $oldMediaId);

            if ($origin === 'pending') {
                $upd = $this->pdo->prepare("
                    UPDATE pending_submissions_tbl 
                    SET title = ?, type_id = ?, description = ?, gdrive_link = ?, media_id = ?, stakeholders = ?, latitude = ?, longitude = ? 
                    WHERE submission_id = ? AND user_id = ?
                ");
                $upd->execute([$title, $typeId, $desc, $media['gdrive_link'], $media['media_id'], $stake, $fLat, $fLng, $id, $this->userId]);
            } else {
                $upd = $this->pdo->prepare("
                    UPDATE {$table} 
                    SET title = ?, type_id = ?, description = ?, gdrive_link = ?, media_id = ?, stakeholders = ?, latitude = ?, longitude = ?, updated_at = NOW() 
                    WHERE post_id = ? AND user_id = ?
                ");
                $upd->execute([$title, $typeId, $desc, $media['gdrive_link'], $media['media_id'], $stake, $fLat, $fLng, $id, $this->userId]);
            }

            if ($oldMediaId !== null && $oldMediaId !== $media['media_id']) {
                $this->deleteMediaIfOrphaned($oldMediaId);
            }

            $fetchStmt = $this->pdo->prepare("
                SELECT p.*, pt.type_name, pt.pin_color,
                       m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size
                FROM {$table} p 
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id 
                LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                WHERE p.{$idCol} = ? LIMIT 1
            ");
            $fetchStmt->execute([$id]);
            $updatedPost = $fetchStmt->fetch();

            $this->pdo->commit();

            $this->sendJson([
                'status'  => 'success',
                'message' => 'Post updated successfully.',
                'post'    => $updatedPost
            ]);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function voteTestimony(): void {
        $testimonyId = (int)($_POST['testimony_id'] ?? 0);
        $vote        = (int)($_POST['vote_type'] ?? 0);

        if ($testimonyId <= 0 || !in_array($vote, [1, -1], true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Invalid testimony vote data.']);
        }

        $chkStmt = $this->pdo->prepare("SELECT testimony_id, post_id, post_origin_table FROM post_testimonies_tbl WHERE testimony_id = ? LIMIT 1");
        $chkStmt->execute([$testimonyId]);
        $testimony = $chkStmt->fetch();

        if (!$testimony) {
            $this->sendJson(['status' => 'error', 'message' => 'Testimony not found or is no longer available.']);
        }

        $this->pdo->beginTransaction();
        try {
            $check = $this->pdo->prepare("SELECT vote_type FROM testimony_votes_tbl WHERE testimony_id = ? AND user_id = ? LIMIT 1 FOR UPDATE");
            $check->execute([$testimonyId, $this->userId]);
            $cur = $check->fetch();

            $newUserVote = 0;
            if ($cur) {
                if ((int)$cur['vote_type'] === $vote) {
                    $this->pdo->prepare("DELETE FROM testimony_votes_tbl WHERE testimony_id = ? AND user_id = ?")
                              ->execute([$testimonyId, $this->userId]);
                    $newUserVote = 0;
                } else {
                    $this->pdo->prepare("UPDATE testimony_votes_tbl SET vote_type = ?, voted_at = NOW() WHERE testimony_id = ? AND user_id = ?")
                              ->execute([$vote, $testimonyId, $this->userId]);
                    $newUserVote = $vote;
                }
            } else {
                $this->pdo->prepare("INSERT INTO testimony_votes_tbl (testimony_id, user_id, vote_type, voted_at) VALUES (?, ?, ?, NOW())")
                          ->execute([$testimonyId, $this->userId, $vote]);
                $newUserVote = $vote;
            }

            $tallyStmt = $this->pdo->prepare("
                SELECT
                    COALESCE(SUM(CASE WHEN vote_type = 1 THEN 1 ELSE 0 END), 0) AS upvotes,
                    COALESCE(SUM(CASE WHEN vote_type = -1 THEN 1 ELSE 0 END), 0) AS downvotes
                FROM testimony_votes_tbl
                WHERE testimony_id = ?
            ");
            $tallyStmt->execute([$testimonyId]);
            $tally = $tallyStmt->fetch();

            $postTallyStmt = $this->pdo->prepare("
                SELECT
                    COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS post_testimony_upvotes,
                    COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS post_testimony_downvotes
                FROM post_testimonies_tbl pt
                LEFT JOIN testimony_votes_tbl tv ON pt.testimony_id = tv.testimony_id
                WHERE pt.post_id = ? AND pt.post_origin_table = ?
            ");
            $postTallyStmt->execute([(int)$testimony['post_id'], (string)$testimony['post_origin_table']]);
            $postTally = $postTallyStmt->fetch();

            $this->pdo->commit();

            $up   = (int)($tally['upvotes'] ?? 0);
            $down = (int)($tally['downvotes'] ?? 0);

            $this->sendJson([
                'status'                   => 'success',
                'testimony_id'             => $testimonyId,
                'post_id'                  => (int)$testimony['post_id'],
                'post_origin_table'        => (string)$testimony['post_origin_table'],
                'upvotes'                  => $up,
                'downvotes'                => $down,
                'net_votes'                => $up - $down,
                'user_vote'                => $newUserVote,
                'post_testimony_upvotes'   => (int)($postTally['post_testimony_upvotes'] ?? 0),
                'post_testimony_downvotes' => (int)($postTally['post_testimony_downvotes'] ?? 0)
            ]);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getTestimonies(): void {
        $id     = (int)($_GET['post_id'] ?? 0);
        $origin = trim((string)($_GET['post_origin_table'] ?? ''));

        if (!$id || !in_array($origin, ['unverified', 'verified', 'completed'], true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid post identification required.']);
        }

        try {
            $stmt = $this->pdo->prepare("
                SELECT t.testimony_id, t.user_id, t.stance, t.statement, t.created_at,
                       COALESCE(u.username, 'Deactivated User') AS username,
                       COALESCE(tv.upvotes, 0) AS upvotes,
                       COALESCE(tv.downvotes, 0) AS downvotes,
                       (COALESCE(tv.upvotes, 0) - COALESCE(tv.downvotes, 0)) AS net_votes,
                       COALESCE(my_v.vote_type, 0) AS user_vote
                FROM post_testimonies_tbl t
                LEFT JOIN user_accounts_tbl u ON t.user_id = u.user_id
                LEFT JOIN (
                    SELECT testimony_id,
                           SUM(CASE WHEN vote_type = 1 THEN 1 ELSE 0 END) AS upvotes,
                           SUM(CASE WHEN vote_type = -1 THEN 1 ELSE 0 END) AS downvotes
                    FROM testimony_votes_tbl GROUP BY testimony_id
                ) tv ON t.testimony_id = tv.testimony_id
                LEFT JOIN testimony_votes_tbl my_v ON t.testimony_id = my_v.testimony_id AND my_v.user_id = ?
                WHERE t.post_id = ? AND t.post_origin_table = ?
                ORDER BY net_votes DESC, upvotes DESC, t.created_at DESC
            ");
            $stmt->execute([$this->userId, $id, $origin]);
            $rows = $stmt->fetchAll();

            $forCount     = 0;
            $againstCount = 0;
            foreach ($rows as $r) {
                if ($r['stance'] === 'for') $forCount++;
                elseif ($r['stance'] === 'against') $againstCount++;
            }
            $total = count($rows);

            $this->sendJson([
                'status'       => 'success',
                'testimonies'  => $rows,
                'stats'        => [
                    'total'        => $total,
                    'for'          => $forCount,
                    'against'      => $againstCount,
                    'for_pct'      => $total > 0 ? round(($forCount / $total) * 100) : 0,
                    'against_pct'  => $total > 0 ? round(($againstCount / $total) * 100) : 0
                ]
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function addTestimony(): void {
        $id       = (int)($_POST['post_id'] ?? 0);
        $origin   = trim((string)($_POST['post_origin_table'] ?? 'unverified'));
        $stance   = trim((string)($_POST['stance'] ?? ''));
        $stmtText = trim((string)($_POST['statement'] ?? ''));

        if (!$id || !in_array($origin, ['unverified', 'verified', 'completed'], true) || !in_array($stance, ['for', 'against'], true) || $stmtText === '') {
            $this->sendJson(['status' => 'error', 'message' => 'All testimony fields are required.']);
        }

        try {
            $this->pdo->prepare("INSERT INTO post_testimonies_tbl (post_id, post_origin_table, user_id, stance, statement, created_at) VALUES (?, ?, ?, ?, ?, NOW())")
                      ->execute([$id, $origin, $this->userId, $stance, $stmtText]);
            $this->sendJson(['status' => 'success', 'message' => 'Testimony recorded.']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function reportPost(): void {
        $id     = (int)($_POST['post_id'] ?? 0);
        $origin = trim((string)($_POST['post_origin_table'] ?? 'unverified'));
        $reason = trim((string)($_POST['reason'] ?? ''));

        if (!$id || !in_array($origin, ['unverified', 'verified', 'completed'], true) || $reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'A valid reason is required.']);
        }

        switch ($origin) {
            case 'verified':
                $tbl = 'verified_posts_tbl';
                break;
            case 'completed':
                $tbl = 'completed_posts_tbl';
                break;
            default:
                $tbl = 'unverified_posts_tbl';
                break;
        }

        $postStmt = $this->pdo->prepare("SELECT user_id FROM {$tbl} WHERE post_id = ? LIMIT 1");
        $postStmt->execute([$id]);
        $post = $postStmt->fetch();

        if (!$post) {
            $this->sendJson(['status' => 'error', 'message' => 'Post not found.']);
        }

        if ((int)$post['user_id'] === $this->userId) {
            $this->sendJson(['status' => 'error', 'message' => 'You cannot report your own post.']);
        }

        $chkDup = $this->pdo->prepare("SELECT report_id FROM reported_posts_tbl WHERE post_id = ? AND post_origin_table = ? AND reporter_user_id = ? AND status = 'pending' LIMIT 1");
        $chkDup->execute([$id, $origin, $this->userId]);
        if ($chkDup->fetch()) {
            $this->sendJson(['status' => 'error', 'message' => 'You already have a pending report for this post.']);
        }

        try {
            $this->pdo->prepare("INSERT INTO reported_posts_tbl (post_id, post_origin_table, reporter_user_id, reason, status, reported_at) VALUES (?, ?, ?, ?, 'pending', NOW())")
                      ->execute([$id, $origin, $this->userId, $reason]);
            $this->sendJson(['status' => 'success', 'message' => 'Post report submitted for manager review.']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function reportTestimony(): void {
        $id     = (int)($_POST['testimony_id'] ?? 0);
        $reason = trim((string)($_POST['reason'] ?? ''));

        if (!$id || $reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'A valid reason is required.']);
        }

        $check = $this->pdo->prepare("SELECT testimony_id, user_id FROM post_testimonies_tbl WHERE testimony_id = ? LIMIT 1");
        $check->execute([$id]);
        $testimony = $check->fetch();
        if (!$testimony) {
            $this->sendJson(['status' => 'error', 'message' => 'Testimony record not found.']);
        }

        if ((int)$testimony['user_id'] === $this->userId) {
            $this->sendJson(['status' => 'error', 'message' => 'You cannot report your own testimony.']);
        }

        $chkDup = $this->pdo->prepare("SELECT report_id FROM reported_testimonies_tbl WHERE testimony_id = ? AND reporter_user_id = ? AND status = 'pending' LIMIT 1");
        $chkDup->execute([$id, $this->userId]);
        if ($chkDup->fetch()) {
            $this->sendJson(['status' => 'error', 'message' => 'You already have a pending report for this testimony.']);
        }

        try {
            $this->pdo->prepare("INSERT INTO reported_testimonies_tbl (testimony_id, reporter_user_id, reason, status, reported_at) VALUES (?, ?, ?, 'pending', NOW())")
                      ->execute([$id, $this->userId, $reason]);
            $this->sendJson(['status' => 'success', 'message' => 'Testimony report submitted for manager review.']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function reportUser(): void {
        $reportedUserId = (int)($_POST['reported_user_id'] ?? 0);
        $reason         = trim((string)($_POST['reason'] ?? ''));

        if (!$reportedUserId || $reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Valid user identification and reason required.']);
        }

        if ($reportedUserId === $this->userId) {
            $this->sendJson(['status' => 'error', 'message' => 'You cannot report your own account.']);
        }

        $check = $this->pdo->prepare("SELECT user_id, username FROM user_accounts_tbl WHERE user_id = ? LIMIT 1");
        $check->execute([$reportedUserId]);
        if (!$check->fetch()) {
            $this->sendJson(['status' => 'error', 'message' => 'Target user account not found.']);
        }

        $chkDup = $this->pdo->prepare("SELECT report_id FROM reported_accounts_tbl WHERE reported_user_id = ? AND reporter_user_id = ? AND status = 'pending' LIMIT 1");
        $chkDup->execute([$reportedUserId, $this->userId]);
        if ($chkDup->fetch()) {
            $this->sendJson(['status' => 'error', 'message' => 'You already have a pending report for this user account.']);
        }

        try {
            $this->pdo->prepare("
                INSERT INTO reported_accounts_tbl (reported_user_id, reporter_user_id, reason, status, reported_at) 
                VALUES (?, ?, ?, 'pending', NOW())
            ")->execute([$reportedUserId, $this->userId, $reason]);
            $this->sendJson(['status' => 'success', 'message' => 'User account report submitted for manager review.']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getMyPosts(): void {
        try {
            $sql = "
                SELECT 
                    my_posts.*,
                    m.file_name AS media_name,
                    m.mime_type AS media_mime,
                    m.file_size AS media_size,
                    pm.file_name AS proof_media_name,
                    pm.mime_type AS proof_media_mime,
                    pm.file_size AS proof_media_size,
                    COALESCE(t.testimonies_count, 0) AS testimonies_count,
                    COALESCE(t.for_count, 0) AS for_count,
                    COALESCE(t.against_count, 0) AS against_count,
                    COALESCE(tv.testimony_upvotes, 0) AS testimony_upvotes,
                    COALESCE(tv.testimony_downvotes, 0) AS testimony_downvotes
                FROM (
                    SELECT 
                        s.submission_id AS post_id, s.user_id, s.type_id, pt.type_name, pt.pin_color, s.title, s.description, s.gdrive_link, s.media_id, NULL AS completion_proof_media_id, s.stakeholders,
                        s.latitude, s.longitude, s.status, s.explanation, 'pending' AS verification_state, 'pending' AS origin_table,
                        'Pending Review' AS stage, s.submitted_at AS created_at, s.submitted_at AS updated_at,
                        u.username AS author_username, CONCAT(u.fname, ' ', u.lname) AS author_fullname, 'user' AS author_role
                    FROM pending_submissions_tbl s
                    LEFT JOIN post_types_tbl pt ON s.type_id = pt.type_id
                    JOIN user_accounts_tbl u ON s.user_id = u.user_id
                    WHERE s.user_id = ?

                    UNION ALL

                    SELECT 
                        p.post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders,
                        p.latitude, p.longitude, p.status, p.explanation, 'unverified' AS verification_state, 'unverified' AS origin_table,
                        'Unverified Feed' AS stage, p.created_at, p.updated_at,
                        u.username AS author_username, CONCAT(u.fname, ' ', u.lname) AS author_fullname, 'user' AS author_role
                    FROM unverified_posts_tbl p
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.user_id = ?

                    UNION ALL

                    SELECT 
                        p.post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders,
                        p.latitude, p.longitude, p.status, p.explanation, 'verified' AS verification_state, 'verified' AS origin_table,
                        'Verified Active' AS stage, p.created_at, p.updated_at,
                        u.username AS author_username, CONCAT(u.fname, ' ', u.lname) AS author_fullname, 'user' AS author_role
                    FROM verified_posts_tbl p
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.user_id = ?

                    UNION ALL

                    SELECT 
                        p.post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.gdrive_link, p.media_id, p.completion_proof_media_id, p.stakeholders,
                        p.latitude, p.longitude, 'resolved' AS status, p.explanation, 'resolved' AS verification_state, 'completed' AS origin_table,
                        'Resolved' AS stage, p.completed_at AS created_at, p.completed_at AS updated_at,
                        u.username AS author_username, CONCAT(u.fname, ' ', u.lname) AS author_fullname, 'user' AS author_role
                    FROM completed_posts_tbl p
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.user_id = ?

                    UNION ALL

                    SELECT 
                        p.original_post_id AS post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders,
                        p.latitude, p.longitude, p.status, p.explanation, 'dismissed' AS verification_state, 'dismissed' AS origin_table,
                        'Dismissed' AS stage, p.dismissed_at AS created_at, p.dismissed_at AS updated_at,
                        u.username AS author_username, CONCAT(u.fname, ' ', u.lname) AS author_fullname, 'user' AS author_role
                    FROM dismissed_posts_tbl p
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.user_id = ?

                    UNION ALL

                    SELECT 
                        p.original_submission_id AS post_id, p.user_id, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders,
                        p.latitude, p.longitude, 'rejected' AS status, p.rejection_reason AS explanation, 'rejected' AS verification_state, 'rejected' AS origin_table,
                        CONCAT('Rejected: ', p.rejection_reason) AS stage, p.rejected_at AS created_at, p.rejected_at AS updated_at,
                        u.username AS author_username, CONCAT(u.fname, ' ', u.lname) AS author_fullname, 'user' AS author_role
                    FROM rejected_submissions_tbl p
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.user_id = ?
                ) my_posts
                LEFT JOIN post_media_tbl m ON my_posts.media_id = m.media_id
                LEFT JOIN post_media_tbl pm ON my_posts.completion_proof_media_id = pm.media_id
                LEFT JOIN (
                    SELECT post_id, CAST(post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                           COUNT(*) AS testimonies_count,
                           SUM(CASE WHEN stance = 'for' THEN 1 ELSE 0 END) AS for_count,
                           SUM(CASE WHEN stance = 'against' THEN 1 ELSE 0 END) AS against_count
                    FROM post_testimonies_tbl
                    GROUP BY post_id, post_origin_table
                ) t ON my_posts.post_id = t.post_id AND (my_posts.origin_table COLLATE utf8mb4_general_ci) = t.origin_key
                LEFT JOIN (
                    SELECT pt.post_id, CAST(pt.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                           COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS testimony_upvotes,
                           COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS testimony_downvotes
                    FROM post_testimonies_tbl pt
                    LEFT JOIN testimony_votes_tbl tv ON pt.testimony_id = tv.testimony_id
                    GROUP BY pt.post_id, pt.post_origin_table
                ) tv ON my_posts.post_id = tv.post_id AND (my_posts.origin_table COLLATE utf8mb4_general_ci) = tv.origin_key
                ORDER BY my_posts.created_at DESC
            ";
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute(array_fill(0, 6, $this->userId));
            $posts = $stmt->fetchAll();

            $this->attachTestimonyPreviews($posts);
            $this->sendJson(['status' => 'success', 'posts' => $posts]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getMyVotes(): void {
        try {
            $sql = "
                SELECT 
                    tv.vote_id,
                    tv.vote_type AS user_vote,
                    tv.voted_at,
                    t.testimony_id,
                    t.stance AS testimony_stance,
                    t.statement AS testimony_statement,
                    t.created_at AS testimony_created_at,
                    COALESCE(u_auth.username, 'Deactivated User') AS testimony_author_username,
                    t_agg.upvotes,
                    t_agg.downvotes,
                    (COALESCE(t_agg.upvotes, 0) - COALESCE(t_agg.downvotes, 0)) AS net_votes,
                    all_posts.post_id,
                    all_posts.title AS post_title,
                    all_posts.status AS post_status,
                    all_posts.verification_state,
                    all_posts.origin_table AS post_origin_table,
                    all_posts.type_name,
                    all_posts.pin_color,
                    all_posts.latitude,
                    all_posts.longitude
                FROM testimony_votes_tbl tv
                JOIN post_testimonies_tbl t ON tv.testimony_id = t.testimony_id
                LEFT JOIN user_accounts_tbl u_auth ON t.user_id = u_auth.user_id
                LEFT JOIN (
                    SELECT testimony_id,
                           SUM(CASE WHEN vote_type = 1 THEN 1 ELSE 0 END) AS upvotes,
                           SUM(CASE WHEN vote_type = -1 THEN 1 ELSE 0 END) AS downvotes
                    FROM testimony_votes_tbl GROUP BY testimony_id
                ) t_agg ON t.testimony_id = t_agg.testimony_id
                JOIN (
                    SELECT p.post_id, p.type_id, pt.type_name, pt.pin_color, p.title, p.status, 'unverified' AS verification_state, 'unverified' AS origin_table, p.latitude, p.longitude
                    FROM unverified_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    UNION ALL
                    SELECT p.post_id, p.type_id, pt.type_name, pt.pin_color, p.title, p.status, 'verified' AS verification_state, 'verified' AS origin_table, p.latitude, p.longitude
                    FROM verified_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    UNION ALL
                    SELECT p.post_id, p.type_id, pt.type_name, pt.pin_color, p.title, 'resolved' AS status, 'resolved' AS verification_state, 'completed' AS origin_table, p.latitude, p.longitude
                    FROM completed_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                ) all_posts ON t.post_id = all_posts.post_id
                           AND (CAST(t.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci) = (all_posts.origin_table COLLATE utf8mb4_general_ci)
                WHERE tv.user_id = ?
                ORDER BY tv.voted_at DESC
            ";
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute([$this->userId]);
            $this->sendJson(['status' => 'success', 'voted_testimonies' => $stmt->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getMyTestimonies(): void {
        try {
            $sql = "
                SELECT 
                    t.testimony_id,
                    t.post_id,
                    t.post_origin_table,
                    t.user_id,
                    t.stance,
                    t.statement,
                    t.created_at,
                    COALESCE(p.title, 'Archived / Unavailable Post') AS post_title,
                    COALESCE(p.status, 'unknown') AS post_status,
                    p.latitude,
                    p.longitude,
                    COALESCE(tv.upvotes, 0) AS upvotes,
                    COALESCE(tv.downvotes, 0) AS downvotes,
                    (COALESCE(tv.upvotes, 0) - COALESCE(tv.downvotes, 0)) AS net_votes
                FROM post_testimonies_tbl t
                LEFT JOIN (
                    SELECT post_id, 'unverified' AS origin, title, status, latitude, longitude FROM unverified_posts_tbl
                    UNION ALL
                    SELECT post_id, 'verified' AS origin, title, status, latitude, longitude FROM verified_posts_tbl
                    UNION ALL
                    SELECT post_id, 'completed' AS origin, title, 'resolved' AS status, latitude, longitude FROM completed_posts_tbl
                ) p ON t.post_id = p.post_id
                   AND (CAST(t.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci) = (p.origin COLLATE utf8mb4_general_ci)
                LEFT JOIN (
                    SELECT testimony_id,
                           SUM(CASE WHEN vote_type = 1 THEN 1 ELSE 0 END) AS upvotes,
                           SUM(CASE WHEN vote_type = -1 THEN 1 ELSE 0 END) AS downvotes
                    FROM testimony_votes_tbl GROUP BY testimony_id
                ) tv ON t.testimony_id = tv.testimony_id
                WHERE t.user_id = ?
                ORDER BY t.created_at DESC
            ";
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute([$this->userId]);
            $this->sendJson(['status' => 'success', 'testimonies' => $stmt->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getMyReports(): void {
        try {
            $sql = "
                SELECT 
                    r.report_id,
                    'post' AS report_kind,
                    'Post Report' AS target_type,
                    r.reason,
                    r.status,
                    r.reported_at,
                    r.post_id AS target_id,
                    r.post_origin_table,
                    COALESCE(p_info.title, 'Post Content Unavailable') AS target_title,
                    COALESCE(p_info.description, '') AS target_description,
                    COALESCE(p_info.status, 'unknown') AS target_status,
                    COALESCE(p_info.type_name, 'Issue') AS target_category,
                    COALESCE(p_info.pin_color, '#2563eb') AS target_pin_color,
                    p_info.latitude,
                    p_info.longitude,
                    p_info.media_id,
                    m.file_name AS media_name,
                    m.mime_type AS media_mime,
                    m.file_size AS media_size,
                    p_info.gdrive_link,
                    COALESCE(p_info.author_username, 'Citizen') AS target_author_username,
                    NULL AS testimony_statement,
                    NULL AS testimony_stance,
                    NULL AS parent_post_title,
                    NULL AS parent_post_id,
                    NULL AS parent_post_origin,
                    NULL AS target_user_fullname
                FROM reported_posts_tbl r
                LEFT JOIN (
                    SELECT p.post_id, 'unverified' AS origin, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.status, p.latitude, p.longitude, p.media_id, p.gdrive_link,
                           COALESCE(u.username, 'Citizen') AS author_username
                    FROM unverified_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    UNION ALL
                    SELECT p.post_id, 'verified' AS origin, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.status, p.latitude, p.longitude, p.media_id, p.gdrive_link,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username
                    FROM verified_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    UNION ALL
                    SELECT p.post_id, 'completed' AS origin, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, 'resolved' AS status, p.latitude, p.longitude, p.media_id, p.gdrive_link,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username
                    FROM completed_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    UNION ALL
                    SELECT p.dismissed_id AS post_id, 'dismissed' AS origin, p.type_id, pt.type_name, pt.pin_color, p.title, p.description, 'dismissed' AS status, p.latitude, p.longitude, p.media_id, p.gdrive_link,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username
                    FROM dismissed_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    UNION ALL
                    SELECT p.post_id, 'removed' AS origin, p.type_id, pt.type_name, pt.pin_color, p.title, '[Content Removed by Moderation]' AS description, 'removed' AS status, NULL AS latitude, NULL AS longitude, NULL AS media_id, '' AS gdrive_link,
                           IF(p.author_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username
                    FROM removed_posts_tbl p LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id LEFT JOIN user_accounts_tbl u ON p.author_id = u.user_id
                ) p_info ON r.post_id = p_info.post_id AND (r.post_origin_table COLLATE utf8mb4_general_ci) = (p_info.origin COLLATE utf8mb4_general_ci)
                LEFT JOIN post_media_tbl m ON p_info.media_id = m.media_id
                WHERE r.reporter_user_id = ?

                UNION ALL

                SELECT 
                    rt.report_id,
                    'testimony' AS report_kind,
                    'Testimony Report' AS target_type,
                    rt.reason,
                    rt.status,
                    rt.reported_at,
                    rt.testimony_id AS target_id,
                    COALESCE(t.post_origin_table, '') AS post_origin_table,
                    CONCAT('Testimony on ', COALESCE(p_par.title, CONCAT('Post #', COALESCE(t.post_id, rem_t.post_id, 0)))) AS target_title,
                    '' AS target_description,
                    'testimony' AS target_status,
                    COALESCE(pt.type_name, 'Testimony') AS target_category,
                    COALESCE(pt.pin_color, '#6c5ce7') AS target_pin_color,
                    p_par.latitude,
                    p_par.longitude,
                    NULL AS media_id,
                    NULL AS media_name,
                    NULL AS media_mime,
                    NULL AS media_size,
                    '' AS gdrive_link,
                    COALESCE(u_test.username, rem_u.username, 'Citizen') AS target_author_username,
                    COALESCE(t.statement, rem_t.removal_reason, '[Testimony removed or unavailable]') AS testimony_statement,
                    t.stance AS testimony_stance,
                    p_par.title AS parent_post_title,
                    COALESCE(t.post_id, rem_t.post_id) AS parent_post_id,
                    COALESCE(t.post_origin_table, '') AS parent_post_origin,
                    NULL AS target_user_fullname
                FROM reported_testimonies_tbl rt
                LEFT JOIN post_testimonies_tbl t ON rt.testimony_id = t.testimony_id
                LEFT JOIN user_accounts_tbl u_test ON t.user_id = u_test.user_id
                LEFT JOIN removed_testimonies_tbl rem_t ON rt.testimony_id = rem_t.testimony_id
                LEFT JOIN user_accounts_tbl rem_u ON rem_t.user_id = rem_u.user_id
                LEFT JOIN (
                    SELECT post_id, 'unverified' AS origin, type_id, title, latitude, longitude FROM unverified_posts_tbl
                    UNION ALL
                    SELECT post_id, 'verified' AS origin, type_id, title, latitude, longitude FROM verified_posts_tbl
                    UNION ALL
                    SELECT post_id, 'completed' AS origin, type_id, title, latitude, longitude FROM completed_posts_tbl
                    UNION ALL
                    SELECT dismissed_id AS post_id, 'dismissed' AS origin, type_id, title, latitude, longitude FROM dismissed_posts_tbl
                ) p_par ON COALESCE(t.post_id, rem_t.post_id) = p_par.post_id
                       AND (COALESCE(CAST(t.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci, '') = '' OR (CAST(t.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci) = (p_par.origin COLLATE utf8mb4_general_ci))
                LEFT JOIN post_types_tbl pt ON p_par.type_id = pt.type_id
                WHERE rt.reporter_user_id = ?

                UNION ALL

                SELECT 
                    ra.report_id,
                    'user' AS report_kind,
                    'User Report' AS target_type,
                    ra.reason,
                    ra.status,
                    ra.reported_at,
                    ra.reported_user_id AS target_id,
                    '' AS post_origin_table,
                    CONCAT('Citizen Account: @', COALESCE(u_rep.username, d_rep.username, 'Unknown')) AS target_title,
                    COALESCE(u_rep.address, d_rep.address, 'Address N/A') AS target_description,
                    'account' AS target_status,
                    'User Account' AS target_category,
                    '#e17055' AS target_pin_color,
                    NULL AS latitude,
                    NULL AS longitude,
                    NULL AS media_id,
                    NULL AS media_name,
                    NULL AS media_mime,
                    NULL AS media_size,
                    '' AS gdrive_link,
                    COALESCE(u_rep.username, d_rep.username, 'Unknown') AS target_author_username,
                    NULL AS testimony_statement,
                    NULL AS testimony_stance,
                    NULL AS parent_post_title,
                    NULL AS parent_post_id,
                    NULL AS parent_post_origin,
                    TRIM(CONCAT(COALESCE(u_rep.fname, d_rep.fname, ''), ' ', COALESCE(u_rep.lname, d_rep.lname, ''))) AS target_user_fullname
                FROM reported_accounts_tbl ra
                LEFT JOIN user_accounts_tbl u_rep ON ra.reported_user_id = u_rep.user_id
                LEFT JOIN (
                    SELECT original_user_id, MAX(username) AS username, MAX(fname) AS fname, MAX(lname) AS lname, MAX(address) AS address
                    FROM deactivated_accounts_tbl
                    GROUP BY original_user_id
                ) d_rep ON ra.reported_user_id = d_rep.original_user_id
                WHERE ra.reporter_user_id = ?

                ORDER BY reported_at DESC
            ";
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute([$this->userId, $this->userId, $this->userId]);
            $this->sendJson(['status' => 'success', 'reports' => $stmt->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getInbox(): void {
        try {
            $stmt = $this->pdo->prepare("SELECT * FROM user_notifications_tbl WHERE user_id = ? ORDER BY created_at DESC");
            $stmt->execute([$this->userId]);
            $this->sendJson(['status' => 'success', 'notifications' => $stmt->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function requestAccountUpdate(): void {
        $reqUser = trim((string)($_POST['requested_username'] ?? ''));
        $newPass = trim((string)($_POST['new_password'] ?? ''));
        $reason  = trim((string)($_POST['update_reason'] ?? ''));
        if ($reason === '' || ($reqUser === '' && $newPass === '')) {
            $this->sendJson(['status' => 'error', 'message' => 'Please provide a reason and updated credentials.']);
        }

        $hash = $newPass !== '' ? password_hash($newPass, PASSWORD_BCRYPT) : null;
        try {
            $this->pdo->prepare("INSERT INTO account_update_requests_tbl (user_id, requested_username, new_password, reason, status, created_at) VALUES (?, ?, ?, ?, 'pending', NOW())")
                      ->execute([$this->userId, $reqUser !== '' ? $reqUser : null, $hash, $reason]);
            $this->sendJson(['status' => 'success', 'message' => 'Update request submitted.']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function requestDeactivation(): void {
        $reason = trim((string)($_POST['deactivation_reason'] ?? ''));
        if ($reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'A reason is required.']);
        }

        try {
            $this->pdo->prepare("INSERT INTO account_deactivation_requests_tbl (user_id, reason, status, created_at) VALUES (?, ?, 'pending', NOW())")
                      ->execute([$this->userId, $reason]);
            $this->sendJson(['status' => 'success', 'message' => 'Deactivation request submitted.']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getMyWarnings(): void {
        try {
            $stmt = $this->pdo->prepare("
                SELECT w.warning_id, w.reason, w.status, w.nullified_reason, w.created_at, w.updated_at,
                       COALESCE(a.status, 'none') AS appeal_status,
                       a.appeal_id,
                       a.appeal_reason,
                       a.manager_note AS appeal_manager_note,
                       a.reviewed_at AS appeal_reviewed_at
                FROM user_warnings_tbl w
                LEFT JOIN warning_appeals_tbl a ON w.warning_id = a.warning_id AND a.user_id = w.user_id
                WHERE w.user_id = ?
                ORDER BY w.created_at DESC
            ");
            $stmt->execute([$this->userId]);
            $warnings = $stmt->fetchAll();

            $activeCount = 0;
            foreach ($warnings as $w) {
                if ($w['status'] === 'active') {
                    $activeCount++;
                }
            }

            $this->sendJson([
                'status'        => 'success',
                'warnings'      => $warnings,
                'active_count'  => $activeCount,
                'max_threshold' => 5,
                'warnings_left' => max(0, 5 - $activeCount),
                'is_near_limit' => ($activeCount >= 4)
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function submitWarningAppeal(): void {
        $warningId = (int)($_POST['warning_id'] ?? 0);
        $reason    = trim((string)($_POST['appeal_reason'] ?? ''));

        if ($warningId <= 0 || $reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Please provide a valid warning ID and state your explanation for this appeal.']);
        }

        try {
            $stmt = $this->pdo->prepare("SELECT warning_id, status FROM user_warnings_tbl WHERE warning_id = ? AND user_id = ? LIMIT 1");
            $stmt->execute([$warningId, $this->userId]);
            $warn = $stmt->fetch();

            if (!$warn) {
                $this->sendJson(['status' => 'error', 'message' => 'Warning record not found on your account.']);
            }

            if ($warn['status'] !== 'active') {
                $this->sendJson(['status' => 'error', 'message' => 'This warning is no longer active (already nullified or pardoned).']);
            }

            $dup = $this->pdo->prepare("SELECT appeal_id FROM warning_appeals_tbl WHERE warning_id = ? AND user_id = ? AND status = 'pending' LIMIT 1");
            $dup->execute([$warningId, $this->userId]);
            if ($dup->fetch()) {
                $this->sendJson(['status' => 'error', 'message' => 'You already have an appeal under review for this warning.']);
            }

            $this->pdo->prepare("
                INSERT INTO warning_appeals_tbl (warning_id, user_id, appeal_reason, status, created_at)
                VALUES (?, ?, ?, 'pending', NOW())
            ")->execute([$warningId, $this->userId, $reason]);

            $this->sendJson([
                'status'  => 'success',
                'message' => 'Your appeal has been submitted for manager review. If approved, this warning will be nullified.'
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getMyAppeals(): void {
        try {
            $stmt = $this->pdo->prepare("
                SELECT a.appeal_id, a.warning_id, a.appeal_reason, a.status, a.manager_note,
                       a.created_at, a.reviewed_at,
                       w.reason AS original_warning_reason
                FROM warning_appeals_tbl a
                JOIN user_warnings_tbl w ON a.warning_id = w.warning_id
                WHERE a.user_id = ?
                ORDER BY a.created_at DESC
            ");
            $stmt->execute([$this->userId]);
            $this->sendJson(['status' => 'success', 'appeals' => $stmt->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function requestAccountDeletion(): void {
        $reason = trim((string)($_POST['reason'] ?? ''));

        if ($reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Please provide a reason for requesting permanent account deletion.']);
        }

        try {
            $dup = $this->pdo->prepare("
                SELECT deletion_id FROM account_deletion_requests_tbl
                WHERE target_role = 'user' AND target_account_id = ? AND status = 'pending'
                LIMIT 1
            ");
            $dup->execute([$this->userId]);
            if ($dup->fetch()) {
                $this->sendJson(['status' => 'error', 'message' => 'You already have a pending permanent account deletion request.']);
            }

            $uStmt = $this->pdo->prepare("SELECT username FROM user_accounts_tbl WHERE user_id = ? LIMIT 1");
            $uStmt->execute([$this->userId]);
            $user = $uStmt->fetch();
            $username = $user ? $user['username'] : ('user_' . $this->userId);

            $this->pdo->prepare("
                INSERT INTO account_deletion_requests_tbl
                (target_role, target_account_id, target_username, initiated_by_role, initiated_by_id, reason, status, created_at)
                VALUES ('user', ?, ?, 'user', ?, ?, 'pending', NOW())
            ")->execute([$this->userId, $username, $this->userId, $reason]);

            $this->sendJson([
                'status'  => 'success',
                'message' => 'Permanent account deletion request registered. In accordance with safety policies, account deletion cannot be executed one-sidedly; a manager will review and confirm this request.'
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getMyDeletionRequest(): void {
        try {
            $stmt = $this->pdo->prepare("
                SELECT deletion_id, reason, status, resolution_note, created_at, resolved_at
                FROM account_deletion_requests_tbl
                WHERE target_role = 'user' AND target_account_id = ?
                ORDER BY created_at DESC
                LIMIT 1
            ");
            $stmt->execute([$this->userId]);
            $req = $stmt->fetch();
            $this->sendJson(['status' => 'success', 'deletion_request' => $req ?: null]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function cancelAccountDeletion(): void {
        try {
            $upd = $this->pdo->prepare("
                UPDATE account_deletion_requests_tbl
                SET status = 'cancelled', resolution_note = 'Cancelled by account owner.', resolved_at = NOW()
                WHERE target_role = 'user' AND target_account_id = ? AND initiated_by_role = 'user' AND status = 'pending'
            ");
            $upd->execute([$this->userId]);

            if ($upd->rowCount() < 1) {
                $this->sendJson(['status' => 'error', 'message' => 'No active pending deletion request found to cancel.']);
            }

            $this->sendJson(['status' => 'success', 'message' => 'Your account deletion request has been cancelled.']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function sendJson(array $data, int $code = 200): void {
        header('Content-Type: application/json; charset=UTF-8');
        http_response_code($code);
        echo json_encode($data);
        exit;
    }
}

(new UserHandler($pdo))->handle((string)($_REQUEST['action'] ?? ''));