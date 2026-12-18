<?php
// manager_handler.php
ini_set('session.gc_maxlifetime', '2592000');
session_name('PWDB_MGR_SESSID');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';
require_once 'SanMiguelBoundary.php';

class ManagerHandler {
    private PDO $pdo;
    private int $managerId;
    private string $managerUsername = '';

    private const MAX_UPLOAD_BYTES = 15728640; // 15 MB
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
    private const ALLOWED_PROOF_IMAGE_MIMES = [
        'image/jpeg',
        'image/png',
        'image/gif',
        'image/webp'
    ];

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
        $this->authenticate();
        $this->managerId       = (int)$_SESSION['manager_id'];
        $this->managerUsername = (string)($_SESSION['username'] ?? 'Manager');
    }

    private function authenticate(): void {
        $action = (string)($_REQUEST['action'] ?? '');

        if (!isset($_SESSION['role'], $_SESSION['manager_id'], $_SESSION['session_token']) || $_SESSION['role'] !== 'manager') {
            $deviceToken = trim((string)($_COOKIE['pwdb_mgr_token'] ?? ''));
            if ($deviceToken === '') {
                $this->closeSessionLock();
                $this->sendJson(['status' => 'error', 'message' => 'Unauthorized manager session.'], 401);
            }

            $tokenStmt = $this->pdo->prepare("
                SELECT s.manager_id, s.session_token, m.username
                FROM manager_sessions_tbl s
                LEFT JOIN manager_accounts_tbl m ON s.manager_id = m.manager_id
                WHERE s.session_token = ?
                  AND s.is_logged_in = 1
                  AND TIMESTAMPDIFF(SECOND, s.last_active, NOW()) < 2592000
                LIMIT 1
            ");
            $tokenStmt->execute([$deviceToken]);
            $recovered = $tokenStmt->fetch();

            if (!$recovered) {
                $this->expireDeviceCookie();
                $this->closeSessionLock();
                $this->sendJson(['status' => 'error', 'message' => 'Unauthorized manager session.'], 401);
            }

            $mgrId    = (int)$recovered['manager_id'];
            $username = $mgrId === 0 ? 'admin_setup' : (string)($recovered['username'] ?? '');
            if ($username === '') {
                $this->expireDeviceCookie();
                $this->closeSessionLock();
                $this->sendJson(['status' => 'error', 'message' => 'Unauthorized manager session.'], 401);
            }

            session_regenerate_id(true);
            $_SESSION['role']          = 'manager';
            $_SESSION['manager_id']    = $mgrId;
            $_SESSION['username']      = $username;
            $_SESSION['session_token'] = $recovered['session_token'];
        }

        $managerId = (int)$_SESSION['manager_id'];
        $token     = (string)$_SESSION['session_token'];

        $stmt = $this->pdo->prepare("SELECT session_token, is_logged_in FROM manager_sessions_tbl WHERE manager_id = ? LIMIT 1");
        $stmt->execute([$managerId]);
        $sess = $stmt->fetch();

        if (!$sess || (int)$sess['is_logged_in'] !== 1 || !hash_equals((string)$sess['session_token'], $token)) {
            $this->expireDeviceCookie();
            $this->purgePhpSession();
            $this->sendJson(['status' => 'error', 'message' => 'Manager session has been superseded or invalidated.'], 401);
        }

        $this->pdo->prepare("UPDATE manager_sessions_tbl SET last_active = NOW() WHERE manager_id = ?")->execute([$managerId]);

        if ($action !== 'respond_deletion_request') {
            $this->closeSessionLock();
        }
    }

    private function closeSessionLock(): void {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
    }

    private function expireDeviceCookie(): void {
        $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        setcookie('pwdb_mgr_token', '', [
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
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(
                session_name(),
                '',
                [
                    'expires'  => time() - 42000,
                    'path'     => $params['path'] ?: '/',
                    'domain'   => $params['domain'] ?: '',
                    'secure'   => (bool)$params['secure'],
                    'httponly' => (bool)$params['httponly'],
                    'samesite' => $params['samesite'] ?: 'Lax'
                ]
            );
        }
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
                case 'respond_deletion_request':
                    $this->respondDeletionRequest();
                    break;
                case 'get_analytics':
                    $this->getAnalytics();
                    break;
                case 'export_excel':
                    $this->exportExcel();
                    break;
                case 'get_individual_report':
                    $this->getIndividualReport();
                    break;
                case 'export_individual_csv':
                    $this->exportIndividualCsv();
                    break;
                case 'get_submissions':
                    $this->getSubmissions();
                    break;
                case 'get_submission_history':
                    $this->getSubmissionHistory();
                    break;
                case 'approve_submission':
                    $this->approveSubmission();
                    break;
                case 'reject_submission':
                    $this->rejectSubmission();
                    break;
                case 'get_moderation_queue':
                    $this->getModerationQueue();
                    break;
                case 'resolve_report':
                    $this->resolveReport();
                    break;
                case 'get_deactivation_appeals':
                    $this->getDeactivationAppeals();
                    break;
                case 'resolve_deactivation_appeal':
                    $this->resolveDeactivationAppeal();
                    break;
                case 'get_registrations':
                    $this->getRegistrations();
                    break;
                case 'get_registration_history':
                    $this->getRegistrationHistory();
                    break;
                case 'approve_registration':
                    $this->approveRegistration();
                    break;
                case 'reject_registration':
                    $this->rejectRegistration();
                    break;
                case 'get_pins':
                    $this->getPins();
                    break;
                case 'get_feed':
                    $this->getActiveFeed();
                    break;
                case 'get_feed_counts':
                    $this->getFeedCounts();
                    break;
                case 'get_single_post':
                    $this->getSinglePost();
                    break;
                case 'get_tasks':
                    $this->getTasks();
                    break;
                case 'get_post_testimonies':
                    $this->getPostTestimonies();
                    break;
                case 'remove_testimony':
                    $this->removeTestimony();
                    break;
                case 'get_post_reports':
                    $this->getPostReports();
                    break;
                case 'verify_post':
                    $this->verifyPost();
                    break;
                case 'update_post_status':
                    $this->updatePostStatus();
                    break;
                case 'mark_completed':
                    $this->markCompleted();
                    break;
                case 'dismiss_post':
                    $this->dismissPost();
                    break;
                case 'create_manager_post':
                    $this->createManagerPost();
                    break;
                case 'get_sessions':
                    $this->getSessions();
                    break;
                case 'kill_session':
                    $this->killSession();
                    break;
                case 'get_users':
                    $this->getUsers();
                    break;
                case 'issue_warning':
                    $this->issueWarning();
                    break;
                case 'get_warning_appeals':
                    $this->getWarningAppeals();
                    break;
                case 'resolve_warning_appeal':
                    $this->resolveWarningAppeal();
                    break;
                case 'get_deactivated_accounts':
                    $this->getDeactivatedAccounts();
                    break;
                case 'deactivate_account':
                    $this->deactivateAccount();
                    break;
                case 'recover_user_account':
                    $this->recoverUserAccount();
                    break;
                case 'get_deletion_requests':
                    $this->getDeletionRequests();
                    break;
                case 'resolve_deletion_request':
                    $this->resolveDeletionRequest();
                    break;
                case 'allow_password_reset':
                    $this->allowPasswordReset();
                    break;
                case 'revoke_password_reset':
                    $this->revokePasswordReset();
                    break;
                case 'get_account_requests':
                    $this->getAccountRequests();
                    break;
                case 'resolve_account_update':
                    $this->resolveAccountUpdate();
                    break;
                case 'resolve_deactivation_request':
                    $this->resolveDeactivationRequest();
                    break;
                case 'get_logs':
                    $this->getLogs();
                    break;
                case 'get_categories':
                    $this->getCategories();
                    break;
                case 'add_category':
                    $this->addCategory();
                    break;
                case 'toggle_category':
                    $this->toggleCategory();
                    break;
                case 'get_badge_counts':
                    $this->getBadgeCounts();
                    break;
                default:
                    $this->sendJson(['status' => 'error', 'message' => 'Invalid action.']);
            }
        } catch (Throwable $e) {
            error_log('ManagerHandler error: ' . $e->getMessage());
            $this->sendJson(['status' => 'error', 'message' => 'Server error processing request.']);
        }
    }

    private function pingSession(): void {
        $pendingDeletion = null;
        if ($this->managerId > 0) {
            try {
                $stmt = $this->pdo->prepare("
                    SELECT deletion_id, reason, created_at
                    FROM account_deletion_requests_tbl
                    WHERE target_role = 'manager'
                      AND target_account_id = ?
                      AND initiated_by_role = 'super_admin'
                      AND status = 'pending'
                    ORDER BY created_at DESC
                    LIMIT 1
                ");
                $stmt->execute([$this->managerId]);
                $pendingDeletion = $stmt->fetch() ?: null;
            } catch (Throwable $e) {
                error_log("Manager ping deletion check failed: " . $e->getMessage());
            }
        }

        $this->sendJson([
            'status'                   => 'success',
            'is_logged_in'             => 1,
            'server_time'              => date('Y-m-d H:i:s'),
            'pending_deletion_request' => $pendingDeletion
        ]);
    }

    private function respondDeletionRequest(): void {
        if ($this->managerId <= 0) {
            $this->sendJson(['status' => 'error', 'message' => 'Bootstrap account cannot process deletion requests.']);
        }

        $deletionId   = (int)($_POST['deletion_id'] ?? 0);
        $decision     = strtolower(trim((string)($_POST['decision'] ?? '')));
        $appealReason = trim((string)($_POST['appeal_reason'] ?? ''));

        if ($deletionId <= 0 || !in_array($decision, ['yes', 'no'], true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid deletion ticket ID and decision (Yes or No) are required.']);
        }

        if ($decision === 'no' && $appealReason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Please provide a reason or appeal when declining account deletion.']);
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare("
                SELECT *
                FROM account_deletion_requests_tbl
                WHERE deletion_id = ?
                  AND target_role = 'manager'
                  AND target_account_id = ?
                  AND initiated_by_role = 'super_admin'
                  AND status = 'pending'
                LIMIT 1
                FOR UPDATE
            ");
            $stmt->execute([$deletionId, $this->managerId]);
            $req = $stmt->fetch();

            if (!$req) {
                throw new RuntimeException('Pending deletion request not found.');
            }

            if ($decision === 'yes') {
                $this->pdo->prepare("
                    UPDATE account_deletion_requests_tbl
                    SET status = 'approved',
                        approved_by_role = 'manager',
                        approved_by_id = ?,
                        resolution_note = 'Manager answered Yes (confirmed permanent account deletion upon login).',
                        resolved_at = NOW()
                    WHERE deletion_id = ?
                ")->execute([$this->managerId, $deletionId]);

                $this->pdo->prepare("UPDATE manager_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE manager_id = ?")
                          ->execute([$this->managerId]);
                $this->pdo->prepare("DELETE FROM manager_accounts_tbl WHERE manager_id = ?")
                          ->execute([$this->managerId]);
                $this->pdo->prepare("DELETE FROM deactivated_managers_tbl WHERE original_manager_id = ?")
                          ->execute([$this->managerId]);

                $this->pdo->commit();

                $this->recordLog($this->managerId, 'MANAGER', 'RESPOND_DELETION_YES', 'SUCCESS', "Manager confirmed deletion ticket #{$deletionId}");
                $this->expireDeviceCookie();
                $this->purgePhpSession();

                $this->sendJson([
                    'status'  => 'success',
                    'message' => 'Your manager account has been permanently deleted.'
                ]);
            }

            $this->pdo->prepare("
                UPDATE account_deletion_requests_tbl
                SET status = 'rejected',
                    approved_by_role = 'manager',
                    approved_by_id = ?,
                    resolution_note = ?,
                    resolved_at = NOW()
                WHERE deletion_id = ?
            ")->execute([$this->managerId, $appealReason, $deletionId]);

            $this->pdo->commit();

            $this->recordLog($this->managerId, 'MANAGER', 'RESPOND_DELETION_NO', 'SUCCESS', "Manager declined deletion ticket #{$deletionId}: {$appealReason}");
            $this->sendJson([
                'status'  => 'success',
                'message' => 'Your response (No) and appeal reason have been submitted to the Super Admin.'
            ]);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function recordLog(?int $accId, ?string $accType, string $action, string $status, ?string $details = null): void {
        try {
            $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
            $ua = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';
            $stmt = $this->pdo->prepare("
                INSERT INTO user_logs_tbl (account_id, account_type, action, status, ip_address, user_agent, details, logged_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, NOW())
            ");
            $stmt->execute([$accId, $accType, $action, $status, $ip, $ua, $details]);
        } catch (Throwable $e) {
            error_log("Manager handler logging error: " . $e->getMessage());
        }
    }

    private function buildLikePattern(string $search): string {
        $escaped = str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $search);
        return '%' . $escaped . '%';
    }

    private function storeUploadedMedia(array $file, array $allowedMimes = self::ALLOWED_UPLOAD_MIMES): int {
        $err = (int)($file['error'] ?? UPLOAD_ERR_NO_FILE);
        if ($err === UPLOAD_ERR_INI_SIZE || $err === UPLOAD_ERR_FORM_SIZE) {
            throw new RuntimeException('File exceeds the 15 MB direct database upload limit.');
        }
        if ($err !== UPLOAD_ERR_OK || empty($file['tmp_name']) || !is_uploaded_file($file['tmp_name'])) {
            throw new RuntimeException('Failed to receive uploaded file.');
        }

        $size = (int)@filesize($file['tmp_name']);
        if ($size <= 0 || $size > self::MAX_UPLOAD_BYTES) {
            throw new RuntimeException('File size must be between 1 byte and 15 MB.');
        }

        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mime  = (string)$finfo->file($file['tmp_name']);
        if (!in_array($mime, $allowedMimes, true)) {
            if ($allowedMimes === self::ALLOWED_PROOF_IMAGE_MIMES) {
                throw new RuntimeException('Completion proof must be a valid image file (JPG, PNG, GIF, or WEBP).');
            }
            throw new RuntimeException('Unsupported file type. Allowed: JPG, PNG, GIF, WEBP, MP4, WEBM, MOV, or PDF.');
        }

        $blob = file_get_contents($file['tmp_name']);
        if ($blob === false) {
            throw new RuntimeException('Could not read uploaded file.');
        }

        $origName = mb_substr(basename((string)($file['name'] ?? 'upload')), 0, 250);

        $stmt = $this->pdo->prepare("
            INSERT INTO post_media_tbl (uploaded_by_role, uploaded_by_id, file_name, mime_type, file_size, file_data, created_at)
            VALUES ('manager', ?, ?, ?, ?, ?, NOW())
        ");
        $stmt->bindValue(1, $this->managerId, PDO::PARAM_INT);
        $stmt->bindValue(2, $origName, PDO::PARAM_STR);
        $stmt->bindValue(3, $mime, PDO::PARAM_STR);
        $stmt->bindValue(4, $size, PDO::PARAM_INT);
        $stmt->bindValue(5, $blob, PDO::PARAM_LOB);
        $stmt->execute();

        return (int)$this->pdo->lastInsertId();
    }

    private function resolveMediaInput(): array {
        $option  = trim((string)($_POST['media_option'] ?? ''));
        $hasFile = isset($_FILES['media_file']) && (int)($_FILES['media_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE;

        if ($option === '') {
            $option = $hasFile ? 'upload' : 'gdrive';
        }

        if ($option === 'upload') {
            if (!$hasFile) {
                throw new RuntimeException('Please choose a media file (<= 15 MB) to upload.');
            }
            $newMediaId = $this->storeUploadedMedia($_FILES['media_file'], self::ALLOWED_UPLOAD_MIMES);
            return ['media_id' => $newMediaId, 'gdrive_link' => null];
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
            error_log("Manager media cleanup error: " . $e->getMessage());
        }
    }

    private function migratePostInteractions(int $oldPostId, string $oldOrigin, int $newPostId, string $newOrigin): void {
        $this->pdo->prepare("UPDATE post_testimonies_tbl SET post_id = ?, post_origin_table = ? WHERE post_id = ? AND post_origin_table = ?")
                  ->execute([$newPostId, $newOrigin, $oldPostId, $oldOrigin]);

        $this->pdo->prepare("UPDATE reported_posts_tbl SET post_id = ?, post_origin_table = ? WHERE post_id = ? AND post_origin_table = ?")
                  ->execute([$newPostId, $newOrigin, $oldPostId, $oldOrigin]);
    }

    private function notify(int $userId, string $title, string $msg): void {
        if ($userId <= 0) {
            return;
        }
        try {
            $this->pdo->prepare("INSERT INTO user_notifications_tbl (user_id, title, message, is_read, created_at) VALUES (?, ?, ?, 0, NOW())")
                      ->execute([$userId, $title, $msg]);
        } catch (Throwable $e) {
            error_log("Notify error: " . $e->getMessage());
        }
    }

    // =========================================================
    // INDIVIDUAL POST DOSSIER (PDF / CSV DOWNLOADS)
    // =========================================================

    private function fetchIndividualPostDossier(int $postId, string $originTable): ?array {
        $validOrigins = ['pending', 'unverified', 'verified', 'completed', 'dismissed', 'rejected'];
        if ($postId <= 0 || !in_array($originTable, $validOrigins, true)) {
            return null;
        }

        $deactSub = "
            LEFT JOIN (
                SELECT original_user_id, MAX(username) AS username, MAX(fname) AS fname, MAX(lname) AS lname, MAX(address) AS address
                FROM deactivated_accounts_tbl
                GROUP BY original_user_id
            ) du ON p.user_id = du.original_user_id
        ";

        $authorCols = "
            IF(p.user_id = 0, 'Manager', COALESCE(u.username, du.username, 'Citizen')) AS author_username,
            IF(p.user_id = 0, 'Official', COALESCE(u.fname, du.fname, '')) AS author_fname,
            IF(p.user_id = 0, 'Notice', COALESCE(u.lname, du.lname, '')) AS author_lname,
            IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, du.address, '')) AS author_address
        ";

        $params = [$postId];

        if ($originTable === 'pending') {
            $sql = "
                SELECT p.submission_id AS post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                       m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                       NULL AS proof_media_name, NULL AS proof_media_mime, NULL AS proof_media_size,
                       p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                       'pending' AS verification_state, 'pending' AS origin_table,
                       p.submitted_at AS posted_at,
                       {$authorCols}
                FROM pending_submissions_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                {$deactSub}
                WHERE p.submission_id = ?
                LIMIT 1
            ";
        } elseif ($originTable === 'unverified') {
            $sql = "
                SELECT p.post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                       m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                       NULL AS proof_media_name, NULL AS proof_media_mime, NULL AS proof_media_size,
                       p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                       'unverified' AS verification_state, 'unverified' AS origin_table,
                       p.created_at AS posted_at,
                       {$authorCols}
                FROM unverified_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                {$deactSub}
                WHERE p.post_id = ?
                LIMIT 1
            ";
        } elseif ($originTable === 'verified') {
            $sql = "
                SELECT p.post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                       m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                       NULL AS proof_media_name, NULL AS proof_media_mime, NULL AS proof_media_size,
                       p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                       'verified' AS verification_state, 'verified' AS origin_table,
                       p.created_at AS posted_at,
                       {$authorCols}
                FROM verified_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                {$deactSub}
                WHERE p.post_id = ?
                LIMIT 1
            ";
        } elseif ($originTable === 'completed') {
            $sql = "
                SELECT p.post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, p.completion_proof_media_id,
                       m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                       pm.file_name AS proof_media_name, pm.mime_type AS proof_media_mime, pm.file_size AS proof_media_size,
                       p.stakeholders, p.latitude, p.longitude, 'resolved' AS status, p.explanation,
                       'resolved' AS verification_state, 'completed' AS origin_table,
                       p.completed_at AS posted_at,
                       {$authorCols}
                FROM completed_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                LEFT JOIN post_media_tbl pm ON p.completion_proof_media_id = pm.media_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                {$deactSub}
                WHERE p.post_id = ?
                LIMIT 1
            ";
        } elseif ($originTable === 'dismissed') {
            $params = [$postId, $postId];
            $sql = "
                SELECT p.dismissed_id AS post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                       m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                       NULL AS proof_media_name, NULL AS proof_media_mime, NULL AS proof_media_size,
                       p.stakeholders, p.latitude, p.longitude, 'dismissed' AS status, p.explanation,
                       'dismissed' AS verification_state, 'dismissed' AS origin_table,
                       p.dismissed_at AS posted_at,
                       {$authorCols}
                FROM dismissed_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                {$deactSub}
                WHERE (p.dismissed_id = ? OR p.original_post_id = ?)
                LIMIT 1
            ";
        } else {
            $params = [$postId, $postId];
            $sql = "
                SELECT COALESCE(p.original_submission_id, p.id) AS post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                       m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                       NULL AS proof_media_name, NULL AS proof_media_mime, NULL AS proof_media_size,
                       p.stakeholders, p.latitude, p.longitude, 'rejected' AS status, p.rejection_reason AS explanation,
                       'rejected' AS verification_state, 'rejected' AS origin_table,
                       p.rejected_at AS posted_at,
                       {$authorCols}
                FROM rejected_submissions_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                {$deactSub}
                WHERE (p.original_submission_id = ? OR p.id = ?)
                LIMIT 1
            ";
        }

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        $post = $stmt->fetch();
        if (!$post) {
            return null;
        }

        $testimonies = [];
        $reports     = [];
        $upvotes     = 0;
        $downvotes   = 0;
        $forCount    = 0;
        $againstCnt  = 0;

        if (in_array($originTable, ['unverified', 'verified', 'completed'], true)) {
            $tStmt = $this->pdo->prepare("
                SELECT t.testimony_id, t.stance, t.statement, t.created_at,
                       COALESCE(u.username, 'Deactivated User') AS username,
                       COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS upvotes,
                       COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS downvotes
                FROM post_testimonies_tbl t
                LEFT JOIN user_accounts_tbl u ON t.user_id = u.user_id
                LEFT JOIN testimony_votes_tbl tv ON t.testimony_id = tv.testimony_id
                WHERE t.post_id = ? AND t.post_origin_table = ?
                GROUP BY t.testimony_id
                ORDER BY (upvotes - downvotes) DESC, t.created_at DESC
            ");
            $tStmt->execute([(int)$post['post_id'], $originTable]);
            $testimonies = $tStmt->fetchAll();

            foreach ($testimonies as $t) {
                $upvotes   += (int)$t['upvotes'];
                $downvotes += (int)$t['downvotes'];
                if ($t['stance'] === 'for') {
                    $forCount++;
                } elseif ($t['stance'] === 'against') {
                    $againstCnt++;
                }
            }

            $rStmt = $this->pdo->prepare("
                SELECT r.report_id, r.reason, r.status, r.reported_at,
                       COALESCE(u.username, 'Deactivated User') AS reporter_username
                FROM reported_posts_tbl r
                LEFT JOIN user_accounts_tbl u ON r.reporter_user_id = u.user_id
                WHERE r.post_id = ? AND r.post_origin_table = ?
                ORDER BY r.reported_at DESC
            ");
            $rStmt->execute([(int)$post['post_id'], $originTable]);
            $reports = $rStmt->fetchAll();
        }

        $post['author_fullname']   = trim((string)$post['author_fname'] . ' ' . (string)$post['author_lname']);
        $post['upvotes']           = $upvotes;
        $post['downvotes']         = $downvotes;
        $post['for_count']         = $forCount;
        $post['against_count']     = $againstCnt;
        $post['testimonies_count'] = count($testimonies);

        return [
            'post'        => $post,
            'testimonies' => $testimonies,
            'reports'     => $reports
        ];
    }

    private function getIndividualReport(): void {
        $postId = (int)($_GET['post_id'] ?? 0);
        $origin = trim((string)($_GET['origin_table'] ?? ''));

        $dossier = $this->fetchIndividualPostDossier($postId, $origin);
        if (!$dossier) {
            $this->sendJson(['status' => 'error', 'message' => 'Post record not found.']);
        }

        $this->recordLog($this->managerId, 'MANAGER', 'EXPORT_POST_PDF', 'SUCCESS', "Post #{$postId} ({$origin})");

        $this->sendJson([
            'status'       => 'success',
            'generated_at' => date('Y-m-d H:i:s'),
            'generated_by' => $this->managerUsername,
            'post'         => $dossier['post'],
            'testimonies'  => $dossier['testimonies'],
            'reports'      => $dossier['reports']
        ]);
    }

    private function exportIndividualCsv(): void {
        $postId = (int)($_GET['post_id'] ?? 0);
        $origin = trim((string)($_GET['origin_table'] ?? ''));

        $dossier = $this->fetchIndividualPostDossier($postId, $origin);
        if (!$dossier) {
            $this->sendJson(['status' => 'error', 'message' => 'Post record not found.'], 404);
        }

        $p = $dossier['post'];
        $this->recordLog($this->managerId, 'MANAGER', 'EXPORT_POST_CSV', 'SUCCESS', "Post #{$postId} ({$origin})");

        header('Content-Type: text/csv; charset=UTF-8');
        header('Content-Disposition: attachment; filename="PWDB_Post_' . $origin . '_' . $p['post_id'] . '.csv"');
        $out = fopen('php://output', 'w');
        fprintf($out, chr(0xEF) . chr(0xBB) . chr(0xBF));

        $mediaSummary = !empty($p['media_id'])
            ? ('DB Media #' . $p['media_id'] . ' (' . ($p['media_name'] ?: 'file') . ', ' . ($p['media_mime'] ?: 'unknown') . ', ' . (int)$p['media_size'] . ' bytes) | Link: media.php?id=' . $p['media_id'] . '&scope=manager')
            : ($p['gdrive_link'] ?: 'None');

        $proofSummary = !empty($p['completion_proof_media_id'])
            ? ('Proof Media #' . $p['completion_proof_media_id'] . ' (' . ($p['proof_media_name'] ?: 'image') . ') | Link: media.php?id=' . $p['completion_proof_media_id'] . '&scope=manager')
            : 'N/A';

        fputcsv($out, ['PWDB Portal - Individual Post Export (Manager)']);
        fputcsv($out, ['Generated At', date('Y-m-d H:i:s'), 'Generated By', $this->managerUsername]);
        fputcsv($out, []);
        fputcsv($out, ['Field', 'Value']);
        fputcsv($out, ['Post ID', '#' . $p['post_id'] . ' (' . $p['origin_table'] . ')']);
        fputcsv($out, ['Author Username', '@' . $p['author_username']]);
        fputcsv($out, ['Author First Name', $p['author_fname'] ?: 'N/A']);
        fputcsv($out, ['Author Last Name', $p['author_lname'] ?: 'N/A']);
        fputcsv($out, ['Author Address', $p['author_address'] ?: 'N/A']);
        fputcsv($out, ['Title', $p['title']]);
        fputcsv($out, ['Type / Category', $p['type_name']]);
        fputcsv($out, ['Verification State', $p['verification_state']]);
        fputcsv($out, ['Status', $p['status']]);
        fputcsv($out, ['Description', $p['description']]);
        fputcsv($out, ['Media', $mediaSummary]);
        fputcsv($out, ['Google Drive Link', $p['gdrive_link'] ?: 'N/A']);
        fputcsv($out, ['Completion Proof', $proofSummary]);
        fputcsv($out, ['Latitude', $p['latitude']]);
        fputcsv($out, ['Longitude', $p['longitude']]);
        fputcsv($out, ['Coordinates', $p['latitude'] . ', ' . $p['longitude']]);
        fputcsv($out, ['Stakeholders', $p['stakeholders'] ?: 'N/A']);
        fputcsv($out, ['Time Posted', $p['posted_at']]);
        fputcsv($out, ['Manager Note / Explanation', $p['explanation'] ?: 'None']);
        fputcsv($out, ['Testimonies Summary', $p['testimonies_count'] . ' Total (' . $p['for_count'] . ' For / ' . $p['against_count'] . ' Against)']);
        fputcsv($out, ['Testimony Votes', '+' . $p['upvotes'] . ' Upvotes | -' . $p['downvotes'] . ' Downvotes']);

        fputcsv($out, []);
        fputcsv($out, ['Community Testimonies']);
        fputcsv($out, ['Testimony ID', 'Username', 'Stance', 'Statement', 'Upvotes', 'Downvotes', 'Submitted At']);
        if (!empty($dossier['testimonies'])) {
            foreach ($dossier['testimonies'] as $t) {
                fputcsv($out, [$t['testimony_id'], '@' . $t['username'], strtoupper($t['stance']), $t['statement'], $t['upvotes'], $t['downvotes'], $t['created_at']]);
            }
        } else {
            fputcsv($out, ['-', 'No community testimonies recorded', '-', '-', '-', '-', '-']);
        }

        fputcsv($out, []);
        fputcsv($out, ['Moderation Reports']);
        fputcsv($out, ['Report ID', 'Reporter', 'Reason', 'Status', 'Reported At']);
        if (!empty($dossier['reports'])) {
            foreach ($dossier['reports'] as $r) {
                fputcsv($out, [$r['report_id'], '@' . $r['reporter_username'], $r['reason'], strtoupper($r['status']), $r['reported_at']]);
            }
        } else {
            fputcsv($out, ['-', 'No moderation reports lodged', '-', '-', '-']);
        }

        fclose($out);
        exit;
    }

    // =========================================================
    // MULTI-DIMENSIONAL ANALYTICS & FILTERED CSV EXPORT
    // =========================================================

    private function parseFilterSpec(): array {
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
            if (!preg_match('/^(\d{4})-W(\d{2})$/', $w, $m)) {
                return null;
            }
            $yr = (int)$m[1];
            $wk = (int)$m[2];
            if ($wk < 1 || $wk > 53) {
                return null;
            }
            $start = (new DateTimeImmutable())->setISODate($yr, $wk, 1);
            $end   = (new DateTimeImmutable())->setISODate($yr, $wk, 7);
            return [$start->format('Y-m-d'), $end->format('Y-m-d')];
        };

        $parseMonthBounds = static function (string $ym): ?array {
            if (!preg_match('/^(\d{4})-(\d{2})$/', $ym, $m)) {
                return null;
            }
            $dt = DateTimeImmutable::createFromFormat('Y-m-d', "{$m[1]}-{$m[2]}-01");
            if (!$dt) {
                return null;
            }
            return [$dt->format('Y-m-01'), $dt->format('Y-m-t')];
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
                if ($d !== null) {
                    $where[]  = "DATE(p.event_at) = ?";
                    $params[] = $d;
                    $label    = "Date: {$d}";
                }
                break;

            case 'date_range':
                $s = $validDate(trim((string)($_GET['start_date'] ?? '')));
                $e = $validDate(trim((string)($_GET['end_date'] ?? '')));
                if ($s !== null && $e !== null) {
                    if ($s > $e) {
                        [$s, $e] = [$e, $s];
                    }
                    $where[]  = "DATE(p.event_at) BETWEEN ? AND ?";
                    $params[] = $s;
                    $params[] = $e;
                    $label    = "Dates: {$s} to {$e}";
                }
                break;

            case 'specific_week':
                $rawW = trim((string)($_GET['specific_week'] ?? ''));
                $bounds = $parseWeekBounds($rawW);
                if ($bounds !== null) {
                    $where[]  = "DATE(p.event_at) BETWEEN ? AND ?";
                    $params[] = $bounds[0];
                    $params[] = $bounds[1];
                    $label    = "Week {$rawW} ({$bounds[0]} to {$bounds[1]})";
                }
                break;

            case 'week_range':
                $rawS = trim((string)($_GET['start_week'] ?? ''));
                $rawE = trim((string)($_GET['end_week'] ?? ''));
                $bS   = $parseWeekBounds($rawS);
                $bE   = $parseWeekBounds($rawE);
                if ($bS !== null && $bE !== null) {
                    $startDay = min($bS[0], $bE[0]);
                    $endDay   = max($bS[1], $bE[1]);
                    $where[]  = "DATE(p.event_at) BETWEEN ? AND ?";
                    $params[] = $startDay;
                    $params[] = $endDay;
                    $label    = "Weeks: {$rawS} to {$rawE}";
                }
                break;

            case 'specific_month':
                $rawM = trim((string)($_GET['specific_month'] ?? ''));
                $bounds = $parseMonthBounds($rawM);
                if ($bounds !== null) {
                    $where[]  = "DATE(p.event_at) BETWEEN ? AND ?";
                    $params[] = $bounds[0];
                    $params[] = $bounds[1];
                    $label    = "Month: {$rawM}";
                }
                break;

            case 'month_range':
                $rawS = trim((string)($_GET['start_month'] ?? ''));
                $rawE = trim((string)($_GET['end_month'] ?? ''));
                $bS   = $parseMonthBounds($rawS);
                $bE   = $parseMonthBounds($rawE);
                if ($bS !== null && $bE !== null) {
                    $startDay = min($bS[0], $bE[0]);
                    $endDay   = max($bS[1], $bE[1]);
                    $where[]  = "DATE(p.event_at) BETWEEN ? AND ?";
                    $params[] = $startDay;
                    $params[] = $endDay;
                    $label    = "Months: {$rawS} to {$rawE}";
                }
                break;

            case 'specific_year':
                $yr = (int)($_GET['specific_year'] ?? 0);
                if ($yr >= 2000 && $yr <= 2100) {
                    $where[]  = "YEAR(p.event_at) = ?";
                    $params[] = $yr;
                    $label    = "Year: {$yr}";
                }
                break;

            case 'year_range':
                $sy = (int)($_GET['start_year'] ?? 0);
                $ey = (int)($_GET['end_year'] ?? 0);
                if ($sy >= 2000 && $sy <= 2100 && $ey >= 2000 && $ey <= 2100) {
                    if ($sy > $ey) {
                        [$sy, $ey] = [$ey, $sy];
                    }
                    $where[]  = "YEAR(p.event_at) BETWEEN ? AND ?";
                    $params[] = $sy;
                    $params[] = $ey;
                    $label    = "Years: {$sy} to {$ey}";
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

    private function buildAnalyticsDataset(): array {
        $filter = $this->parseFilterSpec();
        $base = "
            SELECT
                all_posts.*,
                COALESCE(v.upvotes, 0) AS upvotes,
                COALESCE(v.downvotes, 0) AS downvotes,
                COALESCE(tm.testimonies_count, 0) AS testimonies_count
            FROM (
                SELECT p.post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                       p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                       'Unverified' AS verification_state, 'unverified' AS origin_table,
                       p.created_at AS event_at,
                       COALESCE(u.username, 'Citizen') AS author_username,
                       TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                       COALESCE(u.address, '') AS author_address
                FROM unverified_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                UNION ALL

                SELECT p.post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                       p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                       'Verified' AS verification_state, 'verified' AS origin_table,
                       p.created_at AS event_at,
                       IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                       IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                       IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                FROM verified_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                UNION ALL

                SELECT p.post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, p.completion_proof_media_id,
                       p.stakeholders, p.latitude, p.longitude, 'resolved' AS status, p.explanation,
                       'Resolved' AS verification_state, 'completed' AS origin_table,
                       p.completed_at AS event_at,
                       IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                       IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                       IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                FROM completed_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                UNION ALL

                SELECT COALESCE(p.original_post_id, p.dismissed_id) AS post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#2563eb') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                       p.stakeholders, p.latitude, p.longitude, 'dismissed' AS status, p.explanation,
                       'Dismissed' AS verification_state, 'dismissed' AS origin_table,
                       p.dismissed_at AS event_at,
                       IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                       IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                       IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                FROM dismissed_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
            ) all_posts
            LEFT JOIN (
                SELECT pt_v.post_id,
                       CAST(pt_v.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                       COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS upvotes,
                       COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS downvotes
                FROM post_testimonies_tbl pt_v
                LEFT JOIN testimony_votes_tbl tv ON pt_v.testimony_id = tv.testimony_id
                GROUP BY pt_v.post_id, pt_v.post_origin_table
            ) v ON all_posts.post_id = v.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = v.origin_key
            LEFT JOIN (
                SELECT post_id,
                       CAST(post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                       COUNT(*) AS testimonies_count
                FROM post_testimonies_tbl
                GROUP BY post_id, post_origin_table
            ) tm ON all_posts.post_id = tm.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = tm.origin_key
        ";

        $stmt = $this->pdo->prepare("SELECT p.* FROM ({$base}) p {$filter['where_sql']} ORDER BY p.event_at DESC, p.post_id DESC");
        $stmt->execute($filter['params']);
        $posts = $stmt->fetchAll();

        $totalPosts = count($posts);
        $hazards    = 0;
        $resolved   = 0;
        $dismissed  = 0;
        $upTotal    = 0;
        $downTotal  = 0;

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
            if ($st === 'on-going') {
                $statusCounts['ongoing']++;
            } elseif (isset($statusCounts[$st])) {
                $statusCounts[$st]++;
            }

            if ($st === 'resolved') {
                $resolved++;
            } elseif ($st === 'dismissed') {
                $dismissed++;
            }

            if (in_array($p['origin_table'], ['unverified', 'verified'], true) && strtoupper((string)$p['type_name']) === 'HAZARD') {
                $hazards++;
            }

            $upTotal   += (int)$p['upvotes'];
            $downTotal += (int)$p['downvotes'];

            $tid = (int)$p['type_id'];
            $catTotals[$tid] = ($catTotals[$tid] ?? 0) + 1;

            $ts = strtotime((string)$p['event_at']);
            $bucket = $ts ? date($useMonthlyBucket ? 'Y-m' : 'Y-m-d', $ts) : 'Unknown';
            if (!isset($trendMap[$bucket])) {
                $trendMap[$bucket] = ['period_bucket' => $bucket, 'total_created' => 0, 'resolved_cnt' => 0];
            }
            $trendMap[$bucket]['total_created']++;
            if ($st === 'resolved') {
                $trendMap[$bucket]['resolved_cnt']++;
            }
        }

        ksort($trendMap);
        $trendData = array_values($trendMap);

        $allCategories = $this->pdo->query("SELECT type_id, type_name, pin_color FROM post_types_tbl WHERE is_active = 1 ORDER BY type_name ASC")->fetchAll();
        $categoryData  = [];
        foreach ($allCategories as $cat) {
            $cid = (int)$cat['type_id'];
            $categoryData[] = [
                'type_name' => $cat['type_name'],
                'pin_color' => $cat['pin_color'],
                'count'     => $catTotals[$cid] ?? 0
            ];
        }

        $unattended = (int)$this->pdo->query("
            SELECT (SELECT COUNT(*) FROM pending_submissions_tbl) + 
                   (SELECT COUNT(*) FROM reported_posts_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM reported_testimonies_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM reported_accounts_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM pending_registrations_tbl) +
                   (SELECT COUNT(*) FROM warning_appeals_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM deactivation_appeals_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM account_update_requests_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM account_deactivation_requests_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM account_deletion_requests_tbl WHERE status = 'pending' AND target_role = 'user')
        ")->fetchColumn();

        $citizens = (int)$this->pdo->query("SELECT COUNT(*) FROM user_accounts_tbl")->fetchColumn();
        $ratio    = $downTotal > 0 ? round($upTotal / $downTotal, 2) : ($upTotal > 0 ? (float)$upTotal : 1.0);

        $rankable = array_values(array_filter($posts, static fn(array $r): bool => $r['origin_table'] !== 'dismissed'));
        usort($rankable, static function (array $a, array $b): int {
            $cmp = ((int)$b['upvotes']) <=> ((int)$a['upvotes']);
            if ($cmp !== 0) {
                return $cmp;
            }
            return ((int)$b['testimonies_count']) <=> ((int)$a['testimonies_count']);
        });
        $rankings = array_slice($rankable, 0, 10);

        return [
            'filter' => [
                'dimension' => $filter['dimension'],
                'label'     => $filter['label']
            ],
            'kpis' => [
                'total_posts'      => $totalPosts,
                'hazards'          => $hazards,
                'completed'        => $resolved,
                'resolved'         => $resolved,
                'dismissed'        => $dismissed,
                'unattended'       => $unattended,
                'citizens'         => $citizens,
                'engagement_ratio' => $ratio
            ],
            'category_data' => $categoryData,
            'status_data'   => $statusCounts,
            'trend_data'    => $trendData,
            'rankings'      => $rankings,
            'posts'         => $posts
        ];
    }

    private function getAnalytics(): void {
        try {
            $dataset = $this->buildAnalyticsDataset();
            unset($dataset['posts']);
            $this->sendJson(['status' => 'success'] + $dataset);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function exportExcel(): void {
        try {
            $dataset = $this->buildAnalyticsDataset();
            $posts   = $dataset['posts'];

            header('Content-Type: text/csv; charset=UTF-8');
            header('Content-Disposition: attachment; filename="PWDB_Report_' . date('Y-m-d_H-i') . '.csv"');
            $out = fopen('php://output', 'w');
            fprintf($out, chr(0xEF) . chr(0xBB) . chr(0xBF));

            fputcsv($out, ['PWDB Portal - Manager Filtered Report']);
            fputcsv($out, ['Generated At', date('Y-m-d H:i:s'), 'Filter Window', $dataset['filter']['label']]);
            fputcsv($out, []);
            fputcsv($out, ['Post ID', 'Origin', 'Title', 'Category', 'Verification', 'Status', 'Author Name', 'Username', 'Author Address', 'Latitude', 'Longitude', 'Stakeholders', 'Upvotes', 'Downvotes', 'Testimonies', 'Media / Drive Link', 'Completion Proof ID', 'Explanation', 'Date']);

            foreach ($posts as $r) {
                $mediaRef = !empty($r['media_id'])
                    ? 'Uploaded DB Media (ID #' . $r['media_id'] . ')'
                    : ($r['gdrive_link'] ?: 'N/A');
                $proofRef = !empty($r['completion_proof_media_id'])
                    ? 'Completion Image Proof (ID #' . $r['completion_proof_media_id'] . ')'
                    : 'N/A';

                fputcsv($out, [
                    $r['post_id'],
                    $r['origin_table'],
                    $r['title'],
                    $r['type_name'],
                    $r['verification_state'],
                    $r['status'],
                    $r['author_fullname'] ?: 'N/A',
                    $r['author_username'],
                    $r['author_address'] ?: 'N/A',
                    $r['latitude'],
                    $r['longitude'],
                    $r['stakeholders'] ?: 'N/A',
                    $r['upvotes'],
                    $r['downvotes'],
                    $r['testimonies_count'],
                    $mediaRef,
                    $proofRef,
                    $r['explanation'] ?: 'N/A',
                    $r['event_at']
                ]);
            }
            fclose($out);
            exit;
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()], 500);
        }
    }

    // =========================================================
    // SUBMISSIONS
    // =========================================================

    private function getSubmissions(): void {
        $sql = "
            SELECT s.*, t.type_name, t.pin_color,
                   m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                   COALESCE(u.username, 'Unknown User') AS author_username,
                   TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                   COALESCE(u.address, '') AS author_address
            FROM pending_submissions_tbl s 
            LEFT JOIN post_types_tbl t ON s.type_id = t.type_id 
            LEFT JOIN post_media_tbl m ON s.media_id = m.media_id
            LEFT JOIN user_accounts_tbl u ON s.user_id = u.user_id
            ORDER BY s.submitted_at DESC
        ";
        $this->sendJson(['status' => 'success', 'submissions' => $this->pdo->query($sql)->fetchAll()]);
    }

    private function getSubmissionHistory(): void {
        try {
            $sql = "
                SELECT sub_hist.*, m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size
                FROM (
                    SELECT 
                        COALESCE(r.original_submission_id, r.id) AS ref_id,
                        r.user_id, r.type_id, t.type_name, t.pin_color,
                        r.title, r.description, r.gdrive_link, r.media_id, r.stakeholders, r.latitude, r.longitude,
                        'rejected' AS decision_type,
                        'Rejected' AS decision_label,
                        'rejected' AS current_status,
                        'rejected' AS origin_table,
                        r.rejection_reason AS note,
                        r.rejected_at AS action_at,
                        COALESCE(u.username, 'Unknown User') AS author_username,
                        TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                        COALESCE(u.address, '') AS author_address
                    FROM rejected_submissions_tbl r
                    LEFT JOIN post_types_tbl t ON r.type_id = t.type_id
                    LEFT JOIN user_accounts_tbl u ON r.user_id = u.user_id

                    UNION ALL

                    SELECT 
                        p.post_id AS ref_id,
                        p.user_id, p.type_id, t.type_name, t.pin_color,
                        p.title, p.description, p.gdrive_link, p.media_id, p.stakeholders, p.latitude, p.longitude,
                        'approved' AS decision_type,
                        'Approved (Unverified)' AS decision_label,
                        p.status AS current_status,
                        'unverified' AS origin_table,
                        p.explanation AS note,
                        p.created_at AS action_at,
                        COALESCE(u.username, 'Citizen') AS author_username,
                        TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                        COALESCE(u.address, '') AS author_address
                    FROM unverified_posts_tbl p
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.user_id > 0

                    UNION ALL

                    SELECT 
                        p.post_id AS ref_id,
                        p.user_id, p.type_id, t.type_name, t.pin_color,
                        p.title, p.description, p.gdrive_link, p.media_id, p.stakeholders, p.latitude, p.longitude,
                        'approved' AS decision_type,
                        'Approved (Verified)' AS decision_label,
                        p.status AS current_status,
                        'verified' AS origin_table,
                        p.explanation AS note,
                        p.created_at AS action_at,
                        COALESCE(u.username, 'Citizen') AS author_username,
                        TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                        COALESCE(u.address, '') AS author_address
                    FROM verified_posts_tbl p
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.user_id > 0

                    UNION ALL

                    SELECT 
                        p.post_id AS ref_id,
                        p.user_id, p.type_id, t.type_name, t.pin_color,
                        p.title, p.description, p.gdrive_link, p.media_id, p.stakeholders, p.latitude, p.longitude,
                        'approved' AS decision_type,
                        'Approved (Resolved)' AS decision_label,
                        'resolved' AS current_status,
                        'completed' AS origin_table,
                        p.explanation AS note,
                        p.completed_at AS action_at,
                        COALESCE(u.username, 'Citizen') AS author_username,
                        TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                        COALESCE(u.address, '') AS author_address
                    FROM completed_posts_tbl p
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.user_id > 0

                    UNION ALL

                    SELECT 
                        COALESCE(p.original_post_id, p.dismissed_id) AS ref_id,
                        p.user_id, p.type_id, t.type_name, t.pin_color,
                        p.title, p.description, p.gdrive_link, p.media_id, p.stakeholders, p.latitude, p.longitude,
                        'approved' AS decision_type,
                        'Approved (Dismissed)' AS decision_label,
                        'dismissed' AS current_status,
                        'dismissed' AS origin_table,
                        p.explanation AS note,
                        p.dismissed_at AS action_at,
                        COALESCE(u.username, 'Citizen') AS author_username,
                        TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                        COALESCE(u.address, '') AS author_address
                    FROM dismissed_posts_tbl p
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.user_id > 0

                    UNION ALL

                    SELECT 
                        p.post_id AS ref_id,
                        p.author_id AS user_id, p.type_id, t.type_name, t.pin_color,
                        p.title, '[Content removed by moderation]' AS description, '' AS gdrive_link, NULL AS media_id, NULL AS stakeholders, NULL AS latitude, NULL AS longitude,
                        'approved' AS decision_type,
                        'Approved (Removed)' AS decision_label,
                        'removed' AS current_status,
                        'removed' AS origin_table,
                        p.removal_reason AS note,
                        p.removed_at AS action_at,
                        COALESCE(u.username, 'Citizen') AS author_username,
                        TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                        COALESCE(u.address, '') AS author_address
                    FROM removed_posts_tbl p
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN user_accounts_tbl u ON p.author_id = u.user_id
                    WHERE p.author_id > 0 AND p.author_role = 'user'
                ) sub_hist
                LEFT JOIN post_media_tbl m ON sub_hist.media_id = m.media_id
                ORDER BY sub_hist.action_at DESC
                LIMIT 200
            ";
            $this->sendJson(['status' => 'success', 'history' => $this->pdo->query($sql)->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function approveSubmission(): void {
        $id = (int)($_POST['submission_id'] ?? 0);
        $state = ($_POST['verify_state'] ?? '') === 'verified' ? 'verified' : 'unverified';

        $stmt = $this->pdo->prepare("SELECT * FROM pending_submissions_tbl WHERE submission_id = ?");
        $stmt->execute([$id]);
        if (!($s = $stmt->fetch())) {
            $this->sendJson(['status' => 'error', 'message' => 'Submission not found.']);
        }

        $validStatuses = ['unaddressed', 'acknowledged', 'on-going', 'resolved', 'halted', 'dismissed'];
        $status = in_array($s['status'], $validStatuses, true) ? $s['status'] : 'unaddressed';

        $this->pdo->beginTransaction();
        try {
            if ($state === 'verified') {
                $this->pdo->prepare("
                    INSERT INTO verified_posts_tbl (user_id, type_id, title, description, gdrive_link, media_id, stakeholders, latitude, longitude, status, explanation, verified_by_manager_id, created_at) 
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
                ")->execute([$s['user_id'], $s['type_id'], $s['title'], $s['description'], $s['gdrive_link'], $s['media_id'], $s['stakeholders'], $s['latitude'], $s['longitude'], $status, $s['explanation'], $this->managerId]);
            } else {
                $this->pdo->prepare("
                    INSERT INTO unverified_posts_tbl (user_id, type_id, title, description, gdrive_link, media_id, stakeholders, latitude, longitude, status, explanation, created_at) 
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
                ")->execute([$s['user_id'], $s['type_id'], $s['title'], $s['description'], $s['gdrive_link'], $s['media_id'], $s['stakeholders'], $s['latitude'], $s['longitude'], $status, $s['explanation']]);
            }
            $this->pdo->prepare("DELETE FROM pending_submissions_tbl WHERE submission_id = ?")->execute([$id]);
            $noteText = !empty($s['explanation']) ? "\n\nNote: {$s['explanation']}" : '';
            $this->notify((int)$s['user_id'], "Post Approved", "Your submission '{$s['title']}' was approved as {$state} (Status: {$status}).{$noteText}");
            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->pdo->rollBack();
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function rejectSubmission(): void {
        $id = (int)($_POST['item_id'] ?? 0);
        $reason = trim((string)($_POST['explanation'] ?? ''));
        if ($reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Rejection reason is required.']);
        }
        $stmt = $this->pdo->prepare("SELECT * FROM pending_submissions_tbl WHERE submission_id = ?");
        $stmt->execute([$id]);
        if (!($s = $stmt->fetch())) {
            $this->sendJson(['status' => 'error', 'message' => 'Submission not found.']);
        }

        $this->pdo->beginTransaction();
        try {
            $this->pdo->prepare("
                INSERT INTO rejected_submissions_tbl (original_submission_id, user_id, type_id, title, description, gdrive_link, media_id, stakeholders, latitude, longitude, rejection_reason, rejected_at) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
            ")->execute([$s['submission_id'], $s['user_id'], $s['type_id'], $s['title'], $s['description'], $s['gdrive_link'], $s['media_id'], $s['stakeholders'], $s['latitude'], $s['longitude'], $reason]);
            $this->pdo->prepare("DELETE FROM pending_submissions_tbl WHERE submission_id = ?")->execute([$id]);
            $this->notify((int)$s['user_id'], "Post Rejected", "Your post '{$s['title']}' was rejected.\n\nReason: {$reason}");
            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->pdo->rollBack();
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    // =========================================================
    // MODERATION QUEUE & DEACTIVATION / WARNING APPEALS
    // =========================================================

    private function getModerationQueue(): void {
        try {
            $limit  = 200;
            $search = trim((string)($_GET['search'] ?? ''));
            $params = [];
            $whereSql = '';

            if ($search !== '') {
                $like = $this->buildLikePattern($search);
                $whereSql = "WHERE (
                    mod_queue.subject_title LIKE ? OR
                    mod_queue.subject_content LIKE ? OR
                    mod_queue.author_username LIKE ? OR
                    mod_queue.reporter_username LIKE ? OR
                    mod_queue.reason LIKE ?
                )";
                $params = [$like, $like, $like, $like, $like];
            }

            $sql = "
                SELECT mod_queue.*
                FROM (
                    SELECT 
                        r.report_id, 
                        'post' AS target_type, 
                        r.post_id AS target_id,
                        CAST(r.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS post_origin_table,
                        r.reason, 
                        CAST(r.status AS CHAR) COLLATE utf8mb4_general_ci AS status, 
                        r.reported_at,
                        COALESCE(u.username, 'Unknown User') AS reporter_username,
                        COALESCE(post_data.title, 'Removed Content') AS subject_title,
                        COALESCE(post_data.description, '') AS subject_content,
                        COALESCE(post_data.author_username, 'Unknown Author') AS author_username,
                        COALESCE(post_data.author_fullname, '') AS author_fullname,
                        COALESCE(post_data.author_address, '') AS author_address,
                        COALESCE(post_data.type_name, 'Issue') AS type_name,
                        COALESCE(post_data.pin_color, '#0066cc') AS pin_color,
                        post_data.latitude,
                        post_data.longitude,
                        COALESCE(post_data.gdrive_link, '') AS gdrive_link,
                        post_data.media_id,
                        post_data.media_name,
                        post_data.media_mime,
                        post_data.media_size,
                        NULL AS parent_post_id,
                        NULL AS parent_post_title,
                        NULL AS parent_post_origin,
                        NULL AS testimony_stance,
                        post_data.post_status AS target_status
                    FROM reported_posts_tbl r
                    LEFT JOIN user_accounts_tbl u ON r.reporter_user_id = u.user_id
                    LEFT JOIN (
                        SELECT p.post_id, 'unverified' AS origin, p.title, p.description, p.status AS post_status, p.latitude, p.longitude, p.gdrive_link, p.media_id,
                               m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                               COALESCE(ua.username, 'Citizen') AS author_username,
                               TRIM(CONCAT(COALESCE(ua.fname, ''), ' ', COALESCE(ua.lname, ''))) AS author_fullname,
                               COALESCE(ua.address, '') AS author_address,
                               pt.type_name, pt.pin_color
                        FROM unverified_posts_tbl p 
                        LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                        LEFT JOIN user_accounts_tbl ua ON p.user_id = ua.user_id
                        LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                        UNION ALL
                        SELECT p.post_id, 'verified' AS origin, p.title, p.description, p.status AS post_status, p.latitude, p.longitude, p.gdrive_link, p.media_id,
                               m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                               IF(p.user_id = 0, 'Manager', COALESCE(ua.username, 'Citizen')) AS author_username,
                               IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(ua.fname, ''), ' ', COALESCE(ua.lname, '')))) AS author_fullname,
                               IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(ua.address, '')) AS author_address,
                               pt.type_name, pt.pin_color
                        FROM verified_posts_tbl p 
                        LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                        LEFT JOIN user_accounts_tbl ua ON p.user_id = ua.user_id
                        LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                        UNION ALL
                        SELECT p.post_id, 'completed' AS origin, p.title, p.description, 'resolved' AS post_status, p.latitude, p.longitude, p.gdrive_link, p.media_id,
                               m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                               COALESCE(ua.username, 'Citizen') AS author_username,
                               TRIM(CONCAT(COALESCE(ua.fname, ''), ' ', COALESCE(ua.lname, ''))) AS author_fullname,
                               COALESCE(ua.address, '') AS author_address,
                               pt.type_name, pt.pin_color
                        FROM completed_posts_tbl p 
                        LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                        LEFT JOIN user_accounts_tbl ua ON p.user_id = ua.user_id
                        LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                        UNION ALL
                        SELECT p.dismissed_id AS post_id, 'dismissed' AS origin, p.title, p.description, 'dismissed' AS post_status, p.latitude, p.longitude, p.gdrive_link, p.media_id,
                               m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                               IF(p.user_id = 0, 'Manager', COALESCE(ua.username, 'Citizen')) AS author_username,
                               IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(ua.fname, ''), ' ', COALESCE(ua.lname, '')))) AS author_fullname,
                               IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(ua.address, '')) AS author_address,
                               pt.type_name, pt.pin_color
                        FROM dismissed_posts_tbl p 
                        LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                        LEFT JOIN user_accounts_tbl ua ON p.user_id = ua.user_id
                        LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                        UNION ALL
                        SELECT p.post_id, 'removed' AS origin, p.title, '[Content removed by moderation]' AS description, 'removed' AS post_status, NULL AS latitude, NULL AS longitude, '' AS gdrive_link, NULL AS media_id,
                               NULL AS media_name, NULL AS media_mime, NULL AS media_size,
                               IF(p.author_id = 0, 'Manager', COALESCE(ua.username, 'Citizen')) AS author_username,
                               IF(p.author_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(ua.fname, ''), ' ', COALESCE(ua.lname, '')))) AS author_fullname,
                               COALESCE(ua.address, '') AS author_address,
                               pt.type_name, pt.pin_color
                        FROM removed_posts_tbl p 
                        LEFT JOIN user_accounts_tbl ua ON p.author_id = ua.user_id
                        LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    ) post_data ON r.post_id = post_data.post_id
                                AND (CAST(r.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci) = (post_data.origin COLLATE utf8mb4_general_ci)

                    UNION ALL

                    SELECT 
                        rt.report_id, 
                        'testimony' AS target_type, 
                        rt.testimony_id AS target_id,
                        COALESCE(CAST(t.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci, '') AS post_origin_table,
                        rt.reason, 
                        CAST(rt.status AS CHAR) COLLATE utf8mb4_general_ci AS status, 
                        rt.reported_at,
                        COALESCE(u.username, 'Unknown User') AS reporter_username,
                        CONCAT('Testimony by @', COALESCE(ua.username, rem_u.username, 'Citizen'), ' on \"', COALESCE(p_par.title, CONCAT('Post #', COALESCE(t.post_id, rem_t.post_id, 0))), '\"') AS subject_title,
                        COALESCE(t.statement, rem_t.removal_reason, 'Removed Testimony') AS subject_content,
                        COALESCE(ua.username, rem_u.username, 'Unknown Author') AS author_username,
                        TRIM(CONCAT(COALESCE(ua.fname, rem_u.fname, ''), ' ', COALESCE(ua.lname, rem_u.lname, ''))) AS author_fullname,
                        COALESCE(ua.address, rem_u.address, '') AS author_address,
                        COALESCE(pt_par.type_name, 'Testimony') AS type_name,
                        COALESCE(pt_par.pin_color, '#6c5ce7') AS pin_color,
                        p_par.latitude,
                        p_par.longitude,
                        '' AS gdrive_link,
                        NULL AS media_id,
                        NULL AS media_name,
                        NULL AS media_mime,
                        NULL AS media_size,
                        COALESCE(t.post_id, rem_t.post_id) AS parent_post_id,
                        p_par.title AS parent_post_title,
                        COALESCE(CAST(t.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci, '') AS parent_post_origin,
                        t.stance AS testimony_stance,
                        'testimony' AS target_status
                    FROM reported_testimonies_tbl rt
                    LEFT JOIN user_accounts_tbl u ON rt.reporter_user_id = u.user_id
                    LEFT JOIN post_testimonies_tbl t ON rt.testimony_id = t.testimony_id
                    LEFT JOIN user_accounts_tbl ua ON t.user_id = ua.user_id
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
                    LEFT JOIN post_types_tbl pt_par ON p_par.type_id = pt_par.type_id

                    UNION ALL

                    SELECT 
                        ra.report_id, 
                        'user' AS target_type, 
                        ra.reported_user_id AS target_id,
                        '' AS post_origin_table,
                        ra.reason, 
                        CAST(ra.status AS CHAR) COLLATE utf8mb4_general_ci AS status, 
                        ra.reported_at,
                        COALESCE(u.username, 'Unknown User') AS reporter_username,
                        CONCAT('User Account: @', COALESCE(ru.username, du.username, 'Unknown')) AS subject_title,
                        CONCAT('Name: ', COALESCE(ru.fname, du.fname, ''), ' ', COALESCE(ru.lname, du.lname, ''), ' | Address: ', COALESCE(ru.address, du.address, 'Deactivated / N/A')) AS subject_content,
                        COALESCE(ru.username, du.username, 'Unknown') AS author_username,
                        TRIM(CONCAT(COALESCE(ru.fname, du.fname, ''), ' ', COALESCE(ru.lname, du.lname, ''))) AS author_fullname,
                        COALESCE(ru.address, du.address, '') AS author_address,
                        'User Account' AS type_name,
                        '#e17055' AS pin_color,
                        NULL AS latitude,
                        NULL AS longitude,
                        '' AS gdrive_link,
                        NULL AS media_id,
                        NULL AS media_name,
                        NULL AS media_mime,
                        NULL AS media_size,
                        NULL AS parent_post_id,
                        NULL AS parent_post_title,
                        NULL AS parent_post_origin,
                        NULL AS testimony_stance,
                        'account' AS target_status
                    FROM reported_accounts_tbl ra
                    LEFT JOIN user_accounts_tbl u ON ra.reporter_user_id = u.user_id
                    LEFT JOIN user_accounts_tbl ru ON ra.reported_user_id = ru.user_id
                    LEFT JOIN (
                        SELECT original_user_id, MAX(username) AS username, MAX(fname) AS fname, MAX(lname) AS lname, MAX(address) AS address
                        FROM deactivated_accounts_tbl
                        GROUP BY original_user_id
                    ) du ON ra.reported_user_id = du.original_user_id
                ) mod_queue
                $whereSql
                ORDER BY mod_queue.reported_at DESC
                LIMIT 201
            ";

            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();

            $isTruncated = false;
            if (count($rows) > $limit) {
                $isTruncated = true;
                array_pop($rows);
            }

            $cntRow = $this->pdo->query("
                SELECT
                    (SELECT COUNT(*) FROM reported_posts_tbl WHERE status = 'pending')
                    + (SELECT COUNT(*) FROM reported_testimonies_tbl WHERE status = 'pending')
                    + (SELECT COUNT(*) FROM reported_accounts_tbl WHERE status = 'pending') AS pending_cnt,
                    (SELECT COUNT(*) FROM reported_posts_tbl WHERE status = 'reviewed')
                    + (SELECT COUNT(*) FROM reported_testimonies_tbl WHERE status = 'reviewed')
                    + (SELECT COUNT(*) FROM reported_accounts_tbl WHERE status IN ('reviewed', 'action_taken')) AS action_cnt,
                    (SELECT COUNT(*) FROM reported_posts_tbl WHERE status = 'dismissed')
                    + (SELECT COUNT(*) FROM reported_testimonies_tbl WHERE status = 'dismissed')
                    + (SELECT COUNT(*) FROM reported_accounts_tbl WHERE status = 'dismissed') AS dismissed_cnt,
                    (SELECT COUNT(*) FROM deactivation_appeals_tbl WHERE status = 'pending')
                    + (SELECT COUNT(*) FROM warning_appeals_tbl WHERE status = 'pending') AS appeals_pending_cnt
            ")->fetch();

            $pendingCnt   = (int)($cntRow['pending_cnt'] ?? 0);
            $actionCnt    = (int)($cntRow['action_cnt'] ?? 0);
            $dismissedCnt = (int)($cntRow['dismissed_cnt'] ?? 0);
            $appealsCnt   = (int)($cntRow['appeals_pending_cnt'] ?? 0);

            $this->sendJson([
                'status'       => 'success',
                'reports'      => $rows,
                'is_truncated' => $isTruncated,
                'counts'       => [
                    'pending'   => $pendingCnt,
                    'history'   => $actionCnt + $dismissedCnt,
                    'action'    => $actionCnt,
                    'dismissed' => $dismissedCnt,
                    'appeals'   => $appealsCnt
                ]
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function resolveReport(): void {
        $reportId    = (int)($_POST['report_id'] ?? 0);
        $targetType  = trim((string)($_POST['target_type'] ?? 'post'));
        $decision    = (string)($_POST['decision'] ?? '');
        $explanation = trim((string)($_POST['explanation'] ?? ''));

        if (!$reportId || $explanation === '' || !in_array($decision, ['take_down', 'dismiss'], true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid report decision and explanation required.']);
        }

        $this->pdo->beginTransaction();
        try {
            if ($targetType === 'user') {
                $stmt = $this->pdo->prepare("SELECT * FROM reported_accounts_tbl WHERE report_id = ?");
                $stmt->execute([$reportId]);
                $rep = $stmt->fetch();
                if (!$rep) throw new Exception("User report not found.");

                $targetUserId   = (int)$rep['reported_user_id'];
                $targetUsername = 'Unknown';
                $uStmt = $this->pdo->prepare("SELECT * FROM user_accounts_tbl WHERE user_id = ?");
                $uStmt->execute([$targetUserId]);
                $u = $uStmt->fetch();
                if ($u) {
                    $targetUsername = $u['username'];
                } else {
                    $dStmt = $this->pdo->prepare("SELECT username FROM deactivated_accounts_tbl WHERE original_user_id = ? LIMIT 1");
                    $dStmt->execute([$targetUserId]);
                    if ($dRow = $dStmt->fetch()) {
                        $targetUsername = $dRow['username'];
                    }
                }

                if ($decision === 'take_down') {
                    if ($u) {
                        $this->pdo->prepare("
                            INSERT INTO user_warnings_tbl (user_id, issued_by_manager_id, reason, status, created_at)
                            VALUES (?, ?, ?, 'active', NOW())
                        ")->execute([$targetUserId, $this->managerId, "Moderation Report #{$reportId}: {$explanation}"]);

                        $wCountStmt = $this->pdo->prepare("SELECT COUNT(*) FROM user_warnings_tbl WHERE user_id = ? AND status = 'active'");
                        $wCountStmt->execute([$targetUserId]);
                        $activeWarnings = (int)$wCountStmt->fetchColumn();

                        $extra = $activeWarnings >= 5
                            ? "\n\nCRITICAL: Your account has reached {$activeWarnings}/5 warnings and is now eligible for manager deactivation on further violations."
                            : "\n\nNote: Reaching 5 active warnings makes your account eligible for deactivation. You may appeal this warning in your profile.";

                        $this->notify(
                            $targetUserId,
                            "Warning Issued ({$activeWarnings}/5)",
                            "You received an official warning due to a reviewed report.\nReason: {$explanation}{$extra}"
                        );
                    }
                    $this->pdo->prepare("UPDATE reported_accounts_tbl SET status = 'action_taken' WHERE report_id = ?")->execute([$reportId]);
                    $this->notify(
                        (int)$rep['reporter_user_id'],
                        "User Report Action Taken",
                        "Your report on @{$targetUsername} has been reviewed and a warning was issued.\n\nReported Reason: {$rep['reason']}\nManager Resolution: {$explanation}"
                    );
                } else {
                    $this->pdo->prepare("UPDATE reported_accounts_tbl SET status = 'dismissed' WHERE report_id = ?")->execute([$reportId]);
                    $this->notify(
                        (int)$rep['reporter_user_id'],
                        "User Report Dismissed",
                        "Your report on @{$targetUsername} was reviewed and dismissed.\n\nReported Reason: {$rep['reason']}\nManager Explanation: {$explanation}"
                    );
                }
            } elseif ($targetType === 'testimony') {
                $stmt = $this->pdo->prepare("SELECT * FROM reported_testimonies_tbl WHERE report_id = ?");
                $stmt->execute([$reportId]);
                $rep = $stmt->fetch();
                if (!$rep) throw new Exception("Testimony report not found.");

                if ($decision === 'take_down') {
                    $tStmt = $this->pdo->prepare("SELECT * FROM post_testimonies_tbl WHERE testimony_id = ?");
                    $tStmt->execute([$rep['testimony_id']]);
                    if ($testimony = $tStmt->fetch()) {
                        $this->pdo->prepare("
                            INSERT INTO removed_testimonies_tbl (testimony_id, post_id, user_id, removal_reason, removed_by_manager_id, removed_at) 
                            VALUES (?, ?, ?, ?, ?, NOW())
                        ")->execute([$testimony['testimony_id'], $testimony['post_id'], $testimony['user_id'], $explanation, $this->managerId]);

                        $this->pdo->prepare("DELETE FROM post_testimonies_tbl WHERE testimony_id = ?")->execute([$rep['testimony_id']]);
                        $this->notify((int)$testimony['user_id'], "Testimony Removed", "Your testimony was taken down by moderation.\n\nReason: $explanation");
                    }
                    $this->pdo->prepare("UPDATE reported_testimonies_tbl SET status = 'reviewed' WHERE testimony_id = ? AND status = 'pending'")->execute([$rep['testimony_id']]);
                    $this->notify(
                        (int)$rep['reporter_user_id'],
                        "Testimony Report Reviewed",
                        "Your report on testimony #{$rep['testimony_id']} was reviewed and the content was removed.\n\nReported Reason: {$rep['reason']}\nManager Resolution: {$explanation}"
                    );
                } else {
                    $this->pdo->prepare("UPDATE reported_testimonies_tbl SET status = 'dismissed' WHERE report_id = ?")->execute([$reportId]);
                    $this->notify(
                        (int)$rep['reporter_user_id'],
                        "Testimony Report Dismissed",
                        "Your report on testimony #{$rep['testimony_id']} was reviewed and dismissed.\n\nReported Reason: {$rep['reason']}\nManager Explanation: {$explanation}"
                    );
                }
            } else {
                $stmt = $this->pdo->prepare("SELECT * FROM reported_posts_tbl WHERE report_id = ?");
                $stmt->execute([$reportId]);
                $rep = $stmt->fetch();
                if (!$rep) throw new Exception("Post report not found.");

                $tblMap = [
                    'unverified' => 'unverified_posts_tbl',
                    'verified'   => 'verified_posts_tbl',
                    'completed'  => 'completed_posts_tbl'
                ];

                $postTitle = 'Post #' . $rep['post_id'];
                $post = null;
                $tbl = $tblMap[$rep['post_origin_table']] ?? '';

                if ($tbl !== '') {
                    $chk = $this->pdo->prepare("SELECT * FROM {$tbl} WHERE post_id = ?");
                    $chk->execute([$rep['post_id']]);
                    if ($row = $chk->fetch()) {
                        $post = $row;
                        $postTitle = "'" . $row['title'] . "'";
                    }
                }

                if ($decision === 'take_down') {
                    if ($post) {
                        $authorRole = ($post['user_id'] == 0) ? 'manager' : 'user';
                        $this->pdo->prepare("
                            INSERT INTO removed_posts_tbl (post_id, author_id, author_role, type_id, title, removal_reason, removed_by_manager_id, removed_at) 
                            VALUES (?, ?, ?, ?, ?, ?, ?, NOW())
                        ")->execute([$post['post_id'], $post['user_id'], $authorRole, $post['type_id'], $post['title'], $explanation, $this->managerId]);
                        $this->pdo->prepare("DELETE FROM {$tbl} WHERE post_id = ?")->execute([$rep['post_id']]);
                        if (!empty($post['media_id'])) {
                            $this->deleteMediaIfOrphaned((int)$post['media_id']);
                        }
                        if (!empty($post['completion_proof_media_id'])) {
                            $this->deleteMediaIfOrphaned((int)$post['completion_proof_media_id']);
                        }
                        $this->notify((int)$post['user_id'], "Post Removed", "Your post {$postTitle} was taken down by moderation.\n\nReason: $explanation");
                    }
                    $this->pdo->prepare("UPDATE reported_posts_tbl SET status = 'reviewed' WHERE post_id = ? AND post_origin_table = ? AND status = 'pending'")
                              ->execute([$rep['post_id'], $rep['post_origin_table']]);
                    $this->notify(
                        (int)$rep['reporter_user_id'],
                        "Post Report Reviewed",
                        "Your report on {$postTitle} was reviewed and the post was removed.\n\nReported Reason: {$rep['reason']}\nManager Resolution: {$explanation}"
                    );
                } else {
                    $this->pdo->prepare("UPDATE reported_posts_tbl SET status = 'dismissed' WHERE report_id = ?")->execute([$reportId]);
                    $this->notify(
                        (int)$rep['reporter_user_id'],
                        "Post Report Dismissed",
                        "Your report on {$postTitle} was reviewed and dismissed.\n\nReported Reason: {$rep['reason']}\nManager Explanation: {$explanation}"
                    );
                }
            }

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getDeactivationAppeals(): void {
        try {
            $sql = "
                SELECT da.*,
                       d.id AS archive_exists_id,
                       d.fname, d.lname, d.address, d.reason AS deactivation_reason, d.deactivated_at
                FROM deactivation_appeals_tbl da
                LEFT JOIN deactivated_accounts_tbl d ON da.deactivated_record_id = d.id
                ORDER BY FIELD(da.status, 'pending', 'approved', 'rejected'), da.created_at DESC
                LIMIT 200
            ";
            $this->sendJson(['status' => 'success', 'deactivation_appeals' => $this->pdo->query($sql)->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function resolveDeactivationAppeal(): void {
        $appealId = (int)($_POST['appeal_id'] ?? 0);
        $decision = trim((string)($_POST['decision'] ?? ''));
        $note     = trim((string)($_POST['manager_note'] ?? ''));

        if ($appealId <= 0 || !in_array($decision, ['recover', 'dismiss'], true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid appeal ID and decision (recover or dismiss) are required.']);
        }

        if ($decision === 'dismiss' && $note === '') {
            $this->sendJson(['status' => 'error', 'message' => 'A dismissal reason is required when dismissing a deactivation appeal.']);
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare("SELECT * FROM deactivation_appeals_tbl WHERE appeal_id = ? AND status = 'pending' LIMIT 1 FOR UPDATE");
            $stmt->execute([$appealId]);
            $appeal = $stmt->fetch();

            if (!$appeal) {
                throw new RuntimeException('Pending deactivation appeal not found.');
            }

            if ($decision === 'recover') {
                $archStmt = $this->pdo->prepare("
                    SELECT * FROM deactivated_accounts_tbl
                    WHERE id = ? OR username = ?
                    ORDER BY deactivated_at DESC
                    LIMIT 1
                    FOR UPDATE
                ");
                $archStmt->execute([(int)$appeal['deactivated_record_id'], $appeal['username']]);
                $arch = $archStmt->fetch();

                if (!$arch) {
                    throw new RuntimeException('Deactivated archive record no longer exists (account may already be recovered or deleted).');
                }

                $origId   = (int)$arch['original_user_id'];
                $username = (string)$arch['username'];

                $chk = $this->pdo->prepare("SELECT user_id FROM user_accounts_tbl WHERE username = ? OR (? > 0 AND user_id = ?) LIMIT 1");
                $chk->execute([$username, $origId, $origId]);
                if ($chk->fetch()) {
                    throw new RuntimeException("Cannot recover: citizen '@{$username}' or ID #{$origId} is already active.");
                }

                $address = $arch['address'] ?? 'San Miguel';
                if ($origId > 0) {
                    $this->pdo->prepare("
                        INSERT INTO user_accounts_tbl (user_id, fname, lname, username, password, address, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, NOW())
                    ")->execute([$origId, $arch['fname'], $arch['lname'], $username, $arch['password'], $address]);
                } else {
                    $this->pdo->prepare("
                        INSERT INTO user_accounts_tbl (fname, lname, username, password, address, created_at)
                        VALUES (?, ?, ?, ?, ?, NOW())
                    ")->execute([$arch['fname'], $arch['lname'], $username, $arch['password'], $address]);
                    $origId = (int)$this->pdo->lastInsertId();
                }

                $this->pdo->prepare("
                    UPDATE user_warnings_tbl
                    SET status = 'pardoned', nullified_by_manager_id = ?, nullified_reason = 'Pardoned upon deactivation appeal recovery by Manager.', updated_at = NOW()
                    WHERE user_id = ? AND status = 'active'
                ")->execute([$this->managerId, $origId]);

                $this->pdo->prepare("DELETE FROM deactivated_accounts_tbl WHERE id = ?")->execute([(int)$arch['id']]);

                $finalNote = $note !== '' ? $note : 'Deactivation appeal approved — account recovered.';
                $this->pdo->prepare("
                    UPDATE deactivation_appeals_tbl
                    SET status = 'approved', reviewed_by_manager_id = ?, manager_note = ?, reviewed_at = NOW()
                    WHERE appeal_id = ?
                ")->execute([$this->managerId, $finalNote, $appealId]);

                $this->notify(
                    $origId,
                    'Account Recovered via Appeal',
                    "Your deactivation appeal was approved and your account has been reinstated. Prior active warnings were pardoned.\nManager Note: {$finalNote}"
                );

                $this->recordLog($this->managerId, 'MANAGER', 'RECOVER_DEACT_APPEAL', 'SUCCESS', "Recovered @{$username} via appeal #{$appealId}");
            } else {
                $this->pdo->prepare("
                    UPDATE deactivation_appeals_tbl
                    SET status = 'rejected', reviewed_by_manager_id = ?, manager_note = ?, reviewed_at = NOW()
                    WHERE appeal_id = ?
                ")->execute([$this->managerId, $note, $appealId]);

                $this->recordLog($this->managerId, 'MANAGER', 'DISMISS_DEACT_APPEAL', 'SUCCESS', "Dismissed deactivation appeal #{$appealId} for @{$appeal['username']}");
            }

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    // =========================================================
    // REGISTRATIONS
    // =========================================================

    private function getRegistrations(): void {
        try {
            $limit  = 200;
            $search = trim((string)($_GET['search'] ?? ''));
            $params = [];
            $whereSql = '';

            if ($search !== '') {
                $like = $this->buildLikePattern($search);
                $whereSql = "WHERE (username LIKE ? OR fname LIKE ? OR lname LIKE ? OR CONCAT(fname, ' ', lname) LIKE ? OR address LIKE ?)";
                $params = [$like, $like, $like, $like, $like];
            }

            $sql = "
                SELECT id, fname, lname, username, address, submitted_at
                FROM pending_registrations_tbl
                $whereSql
                ORDER BY submitted_at DESC
                LIMIT 201
            ";
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();

            $isTruncated = false;
            if (count($rows) > $limit) {
                $isTruncated = true;
                array_pop($rows);
            }

            $totalPending = (int)$this->pdo->query("SELECT COUNT(*) FROM pending_registrations_tbl")->fetchColumn();

            $this->sendJson([
                'status'        => 'success',
                'registrations' => $rows,
                'is_truncated'  => $isTruncated,
                'total_pending' => $totalPending
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getRegistrationHistory(): void {
        try {
            $limit  = 200;
            $search = trim((string)($_GET['search'] ?? ''));
            $params = [];
            $whereSql = '';

            if ($search !== '') {
                $like = $this->buildLikePattern($search);
                $whereSql = "WHERE (
                    reg_hist.username LIKE ? OR
                    reg_hist.fname LIKE ? OR
                    reg_hist.lname LIKE ? OR
                    CONCAT(reg_hist.fname, ' ', reg_hist.lname) LIKE ? OR
                    COALESCE(reg_hist.address, '') LIKE ? OR
                    COALESCE(reg_hist.reason, '') LIKE ?
                )";
                $params = [$like, $like, $like, $like, $like, $like];
            }

            $sql = "
                SELECT reg_hist.*
                FROM (
                    SELECT 
                        user_id AS ref_id,
                        fname,
                        lname,
                        username,
                        address,
                        'approved' AS decision_type,
                        'Approved' AS decision_label,
                        NULL AS reason,
                        created_at AS action_at
                    FROM user_accounts_tbl

                    UNION ALL

                    SELECT 
                        id AS ref_id,
                        fname,
                        lname,
                        username,
                        NULL AS address,
                        'rejected' AS decision_type,
                        'Rejected' AS decision_label,
                        reason,
                        rejected_at AS action_at
                    FROM rejected_registrations_tbl
                ) reg_hist
                $whereSql
                ORDER BY reg_hist.action_at DESC
                LIMIT 201
            ";

            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();

            $isTruncated = false;
            if (count($rows) > $limit) {
                $isTruncated = true;
                array_pop($rows);
            }

            $approvedCnt = (int)$this->pdo->query("SELECT COUNT(*) FROM user_accounts_tbl")->fetchColumn();
            $rejectedCnt = (int)$this->pdo->query("SELECT COUNT(*) FROM rejected_registrations_tbl")->fetchColumn();

            $this->sendJson([
                'status'       => 'success',
                'history'      => $rows,
                'is_truncated' => $isTruncated,
                'counts'       => [
                    'history'  => $approvedCnt + $rejectedCnt,
                    'approved' => $approvedCnt,
                    'rejected' => $rejectedCnt
                ]
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function approveRegistration(): void {
        $id = (int)($_POST['id'] ?? 0);
        $stmt = $this->pdo->prepare("SELECT * FROM pending_registrations_tbl WHERE id = ?");
        $stmt->execute([$id]);
        if (!($reg = $stmt->fetch())) {
            $this->sendJson(['status' => 'error', 'message' => 'Registration not found.']);
        }

        $this->pdo->beginTransaction();
        try {
            $this->pdo->prepare("INSERT INTO user_accounts_tbl (fname, lname, username, password, address, created_at) VALUES (?, ?, ?, ?, ?, NOW())")
                      ->execute([$reg['fname'], $reg['lname'], $reg['username'], $reg['password'], $reg['address']]);
            $this->pdo->prepare("DELETE FROM pending_registrations_tbl WHERE id = ?")->execute([$id]);
            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->pdo->rollBack();
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function rejectRegistration(): void {
        $id = (int)($_POST['item_id'] ?? 0);
        $reason = trim((string)($_POST['explanation'] ?? ''));
        if ($reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Rejection reason is required.']);
        }
        $stmt = $this->pdo->prepare("SELECT * FROM pending_registrations_tbl WHERE id = ?");
        $stmt->execute([$id]);
        if (!($reg = $stmt->fetch())) {
            $this->sendJson(['status' => 'error', 'message' => 'Record missing.']);
        }

        $this->pdo->beginTransaction();
        try {
            $this->pdo->prepare("INSERT INTO rejected_registrations_tbl (fname, lname, username, password, reason, rejected_at) VALUES (?, ?, ?, ?, ?, NOW())")
                      ->execute([$reg['fname'], $reg['lname'], $reg['username'], $reg['password'], $reason]);
            $this->pdo->prepare("DELETE FROM pending_registrations_tbl WHERE id = ?")->execute([$id]);
            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->pdo->rollBack();
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    // =========================================================
    // LIVE MAP, FEED & TASKS
    // =========================================================

    private function getPins(): void {
        try {
            $tab    = trim((string)($_GET['tab'] ?? 'all_active'));
            $search = trim((string)($_GET['search'] ?? ''));

            $whereClauses = ["all_pins.latitude IS NOT NULL", "all_pins.longitude IS NOT NULL"];
            $params = [];

            if ($search !== '') {
                $whereClauses[] = "all_pins.title LIKE ?";
                $params[] = $this->buildLikePattern($search);
            }

            if ($tab === 'all_active') {
                $whereClauses[] = "all_pins.origin_table IN ('unverified', 'verified')";
            } elseif ($tab === 'unverified') {
                $whereClauses[] = "all_pins.origin_table = 'unverified'";
            } elseif ($tab === 'verified') {
                $whereClauses[] = "all_pins.origin_table = 'verified'";
            } elseif ($tab === 'unaddressed') {
                $whereClauses[] = "all_pins.origin_table IN ('unverified', 'verified') AND all_pins.status = 'unaddressed'";
            } elseif ($tab === 'acknowledged') {
                $whereClauses[] = "all_pins.origin_table IN ('unverified', 'verified') AND all_pins.status = 'acknowledged'";
            } elseif ($tab === 'ongoing') {
                $whereClauses[] = "all_pins.origin_table IN ('unverified', 'verified') AND all_pins.status = 'on-going'";
            } elseif ($tab === 'halted') {
                $whereClauses[] = "all_pins.origin_table IN ('unverified', 'verified') AND all_pins.status = 'halted'";
            } elseif ($tab === 'resolved') {
                $whereClauses[] = "all_pins.origin_table = 'completed'";
            } elseif ($tab === 'dismissed') {
                $whereClauses[] = "all_pins.origin_table = 'dismissed'";
            } elseif ($tab === 'reported') {
                $whereClauses[] = "EXISTS (SELECT 1 FROM reported_posts_tbl rp WHERE rp.post_id = all_pins.post_id AND (CAST(rp.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci) = (all_pins.origin_table COLLATE utf8mb4_general_ci))";
            }

            $whereSql = "WHERE " . implode(" AND ", $whereClauses);

            $sql = "
                SELECT all_pins.*
                FROM (
                    SELECT p.post_id, p.latitude, p.longitude, pt.pin_color, pt.type_name, p.status, 'unverified' AS origin_table, p.title
                    FROM unverified_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    UNION ALL
                    SELECT p.post_id, p.latitude, p.longitude, pt.pin_color, pt.type_name, p.status, 'verified' AS origin_table, p.title
                    FROM verified_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    UNION ALL
                    SELECT p.post_id, p.latitude, p.longitude, pt.pin_color, pt.type_name, 'resolved' AS status, 'completed' AS origin_table, p.title
                    FROM completed_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    UNION ALL
                    SELECT p.dismissed_id AS post_id, p.latitude, p.longitude, pt.pin_color, pt.type_name, 'dismissed' AS status, 'dismissed' AS origin_table, p.title
                    FROM dismissed_posts_tbl p 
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
                    SUM(CASE WHEN status = 'halted' THEN 1 ELSE 0 END) AS halted
                FROM unverified_posts_tbl
            ")->fetch();

            $verified = $this->pdo->query("
                SELECT 
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'unaddressed' THEN 1 ELSE 0 END) AS unaddressed,
                    SUM(CASE WHEN status = 'acknowledged' THEN 1 ELSE 0 END) AS acknowledged,
                    SUM(CASE WHEN status = 'on-going' THEN 1 ELSE 0 END) AS ongoing,
                    SUM(CASE WHEN status = 'halted' THEN 1 ELSE 0 END) AS halted
                FROM verified_posts_tbl
            ")->fetch();

            $resolved  = (int)$this->pdo->query("SELECT COUNT(*) FROM completed_posts_tbl")->fetchColumn();
            $dismissed = (int)$this->pdo->query("SELECT COUNT(*) FROM dismissed_posts_tbl")->fetchColumn();

            $reported = (int)$this->pdo->query("
                SELECT 
                    (SELECT COUNT(*) FROM unverified_posts_tbl p WHERE EXISTS (SELECT 1 FROM reported_posts_tbl r WHERE r.post_id = p.post_id AND r.post_origin_table = 'unverified')) +
                    (SELECT COUNT(*) FROM verified_posts_tbl p WHERE EXISTS (SELECT 1 FROM reported_posts_tbl r WHERE r.post_id = p.post_id AND r.post_origin_table = 'verified')) +
                    (SELECT COUNT(*) FROM completed_posts_tbl p WHERE EXISTS (SELECT 1 FROM reported_posts_tbl r WHERE r.post_id = p.post_id AND r.post_origin_table = 'completed'))
            ")->fetchColumn();

            $unvTotal  = (int)($unverified['total'] ?? 0);
            $verTotal  = (int)($verified['total'] ?? 0);
            $allActive = $unvTotal + $verTotal;

            $this->sendJson([
                'status' => 'success',
                'counts' => [
                    'all_active'   => $allActive,
                    'all'          => $allActive + $resolved + $dismissed,
                    'unverified'   => $unvTotal,
                    'verified'     => $verTotal,
                    'unaddressed'  => (int)($unverified['unaddressed'] ?? 0) + (int)($verified['unaddressed'] ?? 0),
                    'acknowledged' => (int)($unverified['acknowledged'] ?? 0) + (int)($verified['acknowledged'] ?? 0),
                    'ongoing'      => (int)($unverified['ongoing'] ?? 0) + (int)($verified['ongoing'] ?? 0),
                    'halted'       => (int)($unverified['halted'] ?? 0) + (int)($verified['halted'] ?? 0),
                    'resolved'     => $resolved,
                    'dismissed'    => $dismissed,
                    'reported'     => $reported
                ]
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    public function getActiveFeed(): void {
        try {
            $limit           = 20;
            $cursorCreatedAt = trim((string)($_GET['cursor_created_at'] ?? ''));
            $cursorPostId    = (int)($_GET['cursor_post_id'] ?? 0);
            $cursorOrigin    = trim((string)($_GET['cursor_origin'] ?? ''));
            $tab             = trim((string)($_GET['tab'] ?? 'all_active'));
            $search          = trim((string)($_GET['search'] ?? ''));

            $whereClauses = [];
            $params = [];

            if ($cursorCreatedAt !== '' && $cursorPostId > 0 && $cursorOrigin !== '') {
                $whereClauses[] = "(all_posts.created_at < ? OR (all_posts.created_at = ? AND (all_posts.post_id < ? OR (all_posts.post_id = ? AND (all_posts.origin_table COLLATE utf8mb4_general_ci) < ?))))";
                $params[] = $cursorCreatedAt;
                $params[] = $cursorCreatedAt;
                $params[] = $cursorPostId;
                $params[] = $cursorPostId;
                $params[] = $cursorOrigin;
            }

            if ($search !== '') {
                $whereClauses[] = "all_posts.title LIKE ?";
                $params[] = $this->buildLikePattern($search);
            }

            if ($tab === 'all_active') {
                $whereClauses[] = "all_posts.origin_table IN ('unverified', 'verified')";
            } elseif ($tab === 'unverified') {
                $whereClauses[] = "all_posts.origin_table = 'unverified'";
            } elseif ($tab === 'verified') {
                $whereClauses[] = "all_posts.origin_table = 'verified'";
            } elseif ($tab === 'unaddressed') {
                $whereClauses[] = "all_posts.origin_table IN ('unverified', 'verified') AND all_posts.status = 'unaddressed'";
            } elseif ($tab === 'acknowledged') {
                $whereClauses[] = "all_posts.origin_table IN ('unverified', 'verified') AND all_posts.status = 'acknowledged'";
            } elseif ($tab === 'ongoing') {
                $whereClauses[] = "all_posts.origin_table IN ('unverified', 'verified') AND all_posts.status = 'on-going'";
            } elseif ($tab === 'halted') {
                $whereClauses[] = "all_posts.origin_table IN ('unverified', 'verified') AND all_posts.status = 'halted'";
            } elseif ($tab === 'resolved') {
                $whereClauses[] = "all_posts.origin_table = 'completed'";
            } elseif ($tab === 'dismissed') {
                $whereClauses[] = "all_posts.origin_table = 'dismissed'";
            } elseif ($tab === 'reported') {
                $whereClauses[] = "COALESCE(r.total_reports_count, 0) > 0";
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
                    COALESCE(v.upvotes, 0) AS upvotes,
                    COALESCE(v.downvotes, 0) AS downvotes,
                    COALESCE(t.testimonies_count, 0) AS testimonies_count,
                    COALESCE(r.pending_reports_count, 0) AS pending_reports_count,
                    COALESCE(r.total_reports_count, 0) AS total_reports_count
                FROM (
                    SELECT p.post_id, p.user_id, 'user' AS author_role, p.type_id, t.type_name, t.pin_color,
                           p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                           'unverified' AS verification_state, 'unverified' AS origin_table, p.created_at,
                           COALESCE(u.username, 'Citizen') AS author_username,
                           TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                           COALESCE(u.address, '') AS author_address
                    FROM unverified_posts_tbl p 
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                    UNION ALL

                    SELECT p.post_id, p.user_id, IF(p.verified_by_manager_id IS NOT NULL AND p.user_id = 0, 'manager', 'user') AS author_role,
                           p.type_id, t.type_name, t.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                           'verified' AS verification_state, 'verified' AS origin_table, p.created_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                           IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                    FROM verified_posts_tbl p 
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                    UNION ALL

                    SELECT p.post_id, p.user_id, IF(p.user_id = 0, 'manager', 'user') AS author_role,
                           p.type_id, t.type_name, t.pin_color, p.title, p.description, p.gdrive_link, p.media_id, p.completion_proof_media_id, p.stakeholders, p.latitude, p.longitude, 'resolved' AS status, p.explanation,
                           'resolved' AS verification_state, 'completed' AS origin_table, p.completed_at AS created_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                           IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                    FROM completed_posts_tbl p 
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                    UNION ALL

                    SELECT p.dismissed_id AS post_id, p.user_id, IF(p.user_id = 0, 'manager', 'user') AS author_role,
                           p.type_id, t.type_name, t.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders, p.latitude, p.longitude, 'dismissed' AS status, p.explanation,
                           'dismissed' AS verification_state, 'dismissed' AS origin_table, p.dismissed_at AS created_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                           IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                    FROM dismissed_posts_tbl p 
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                ) all_posts
                LEFT JOIN post_media_tbl m ON all_posts.media_id = m.media_id
                LEFT JOIN post_media_tbl pm ON all_posts.completion_proof_media_id = pm.media_id
                LEFT JOIN (
                    SELECT pt_v.post_id,
                           CAST(pt_v.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                           COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS upvotes,
                           COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS downvotes
                    FROM post_testimonies_tbl pt_v
                    LEFT JOIN testimony_votes_tbl tv ON pt_v.testimony_id = tv.testimony_id
                    GROUP BY pt_v.post_id, pt_v.post_origin_table
                ) v ON all_posts.post_id = v.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = v.origin_key
                LEFT JOIN (
                    SELECT post_id, CAST(post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key, COUNT(*) AS testimonies_count
                    FROM post_testimonies_tbl
                    GROUP BY post_id, post_origin_table
                ) t ON all_posts.post_id = t.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = t.origin_key
                LEFT JOIN (
                    SELECT post_id, CAST(post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                           SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_reports_count,
                           COUNT(*) AS total_reports_count
                    FROM reported_posts_tbl
                    GROUP BY post_id, post_origin_table
                ) r ON all_posts.post_id = r.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = r.origin_key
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

        $validOrigins = ['unverified', 'verified', 'completed', 'dismissed'];
        if (!$id || !in_array($origin, $validOrigins, true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid post ID and origin required.']);
        }

        try {
            if ($origin === 'unverified') {
                $sql = "
                    SELECT p.post_id, p.user_id, 'user' AS author_role, p.type_id, t.type_name, t.pin_color,
                           p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                           m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                           p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                           'unverified' AS verification_state, 'unverified' AS origin_table, p.created_at,
                           COALESCE(u.username, 'Citizen') AS author_username,
                           TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                           COALESCE(u.address, '') AS author_address
                    FROM unverified_posts_tbl p
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.post_id = ? LIMIT 1
                ";
            } elseif ($origin === 'verified') {
                $sql = "
                    SELECT p.post_id, p.user_id, IF(p.verified_by_manager_id IS NOT NULL AND p.user_id = 0, 'manager', 'user') AS author_role,
                           p.type_id, t.type_name, t.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                           m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                           p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                           'verified' AS verification_state, 'verified' AS origin_table, p.created_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                           IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                    FROM verified_posts_tbl p
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.post_id = ? LIMIT 1
                ";
            } elseif ($origin === 'completed') {
                $sql = "
                    SELECT p.post_id, p.user_id, IF(p.user_id = 0, 'manager', 'user') AS author_role,
                           p.type_id, t.type_name, t.pin_color, p.title, p.description, p.gdrive_link, p.media_id, p.completion_proof_media_id,
                           m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                           pm.file_name AS proof_media_name, pm.mime_type AS proof_media_mime, pm.file_size AS proof_media_size,
                           p.stakeholders, p.latitude, p.longitude, 'resolved' AS status, p.explanation,
                           'resolved' AS verification_state, 'completed' AS origin_table, p.completed_at AS created_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                           IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                    FROM completed_posts_tbl p
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                    LEFT JOIN post_media_tbl pm ON p.completion_proof_media_id = pm.media_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.post_id = ? LIMIT 1
                ";
            } else {
                $sql = "
                    SELECT p.dismissed_id AS post_id, p.user_id, IF(p.user_id = 0, 'manager', 'user') AS author_role,
                           p.type_id, t.type_name, t.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id,
                           m.file_name AS media_name, m.mime_type AS media_mime, m.file_size AS media_size,
                           p.stakeholders, p.latitude, p.longitude, 'dismissed' AS status, p.explanation,
                           'dismissed' AS verification_state, 'dismissed' AS origin_table, p.dismissed_at AS created_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                           IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                    FROM dismissed_posts_tbl p
                    LEFT JOIN post_types_tbl t ON p.type_id = t.type_id
                    LEFT JOIN post_media_tbl m ON p.media_id = m.media_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.dismissed_id = ? LIMIT 1
                ";
            }

            $stmt = $this->pdo->prepare($sql);
            $stmt->execute([$id]);
            $post = $stmt->fetch();

            if (!$post) {
                $this->sendJson(['status' => 'error', 'message' => 'Post not found.']);
            }

            if ($origin !== 'dismissed') {
                $vStmt = $this->pdo->prepare("
                    SELECT
                        COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS upvotes,
                        COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS downvotes
                    FROM post_testimonies_tbl pt
                    LEFT JOIN testimony_votes_tbl tv ON pt.testimony_id = tv.testimony_id
                    WHERE pt.post_id = ? AND pt.post_origin_table = ?
                ");
                $vStmt->execute([$id, $origin]);
                $v = $vStmt->fetch();

                $tStmt = $this->pdo->prepare("SELECT COUNT(*) FROM post_testimonies_tbl WHERE post_id = ? AND post_origin_table = ?");
                $tStmt->execute([$id, $origin]);
                $tCnt = (int)$tStmt->fetchColumn();

                $rStmt = $this->pdo->prepare("SELECT SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_reports_count, COUNT(*) AS total_reports_count FROM reported_posts_tbl WHERE post_id = ? AND post_origin_table = ?");
                $rStmt->execute([$id, $origin]);
                $r = $rStmt->fetch();

                $post['upvotes']               = (int)($v['upvotes'] ?? 0);
                $post['downvotes']             = (int)($v['downvotes'] ?? 0);
                $post['testimonies_count']     = $tCnt;
                $post['pending_reports_count'] = (int)($r['pending_reports_count'] ?? 0);
                $post['total_reports_count']   = (int)($r['total_reports_count'] ?? 0);
            } else {
                $post['upvotes']               = 0;
                $post['downvotes']             = 0;
                $post['testimonies_count']     = 0;
                $post['pending_reports_count'] = 0;
                $post['total_reports_count']   = 0;
            }

            $this->sendJson(['status' => 'success', 'post' => $post]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getTasks(): void {
        try {
            $sql = "
                SELECT 
                    all_posts.*,
                    m.file_name AS media_name,
                    m.mime_type AS media_mime,
                    m.file_size AS media_size,
                    pm.file_name AS proof_media_name,
                    pm.mime_type AS proof_media_mime,
                    pm.file_size AS proof_media_size,
                    COALESCE(v.upvotes, 0) AS upvotes,
                    COALESCE(v.downvotes, 0) AS downvotes,
                    COALESCE(t.testimonies_count, 0) AS testimonies_count,
                    COALESCE(r.pending_reports_count, 0) AS pending_reports_count,
                    COALESCE(r.total_reports_count, 0) AS total_reports_count
                FROM (
                    SELECT p.post_id, p.user_id, 'user' AS author_role, p.type_id, pt.type_name, pt.pin_color,
                           p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                           'unverified' AS verification_state, 'unverified' AS origin_table, p.created_at, p.updated_at,
                           COALESCE(u.username, 'Citizen') AS author_username,
                           TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname,
                           COALESCE(u.address, '') AS author_address
                    FROM unverified_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.status IN ('acknowledged', 'on-going', 'halted')

                    UNION ALL

                    SELECT p.post_id, p.user_id, IF(p.verified_by_manager_id IS NOT NULL AND p.user_id = 0, 'manager', 'user') AS author_role,
                           p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders, p.latitude, p.longitude, p.status, p.explanation,
                           'verified' AS verification_state, 'verified' AS origin_table, p.created_at, p.updated_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                           IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                    FROM verified_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                    WHERE p.status IN ('acknowledged', 'on-going', 'halted')

                    UNION ALL

                    SELECT p.post_id, p.user_id, IF(p.user_id = 0, 'manager', 'user') AS author_role,
                           p.type_id, pt.type_name, pt.pin_color, p.title, p.description, p.gdrive_link, p.media_id, p.completion_proof_media_id, p.stakeholders, p.latitude, p.longitude, 'resolved' AS status, p.explanation,
                           'resolved' AS verification_state, 'completed' AS origin_table, p.completed_at AS created_at, p.completed_at AS updated_at,
                           IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                           IF(p.user_id = 0, 'Official Notice', TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')))) AS author_fullname,
                           IF(p.user_id = 0, 'Barangay San Miguel Office', COALESCE(u.address, '')) AS author_address
                    FROM completed_posts_tbl p 
                    LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                    LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
                ) all_posts
                LEFT JOIN post_media_tbl m ON all_posts.media_id = m.media_id
                LEFT JOIN post_media_tbl pm ON all_posts.completion_proof_media_id = pm.media_id
                LEFT JOIN (
                    SELECT pt_v.post_id,
                           CAST(pt_v.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                           COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS upvotes,
                           COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS downvotes
                    FROM post_testimonies_tbl pt_v
                    LEFT JOIN testimony_votes_tbl tv ON pt_v.testimony_id = tv.testimony_id
                    GROUP BY pt_v.post_id, pt_v.post_origin_table
                ) v ON all_posts.post_id = v.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = v.origin_key
                LEFT JOIN (
                    SELECT post_id, CAST(post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key, COUNT(*) AS testimonies_count
                    FROM post_testimonies_tbl
                    GROUP BY post_id, post_origin_table
                ) t ON all_posts.post_id = t.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = t.origin_key
                LEFT JOIN (
                    SELECT post_id, CAST(post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                           SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_reports_count,
                           COUNT(*) AS total_reports_count
                    FROM reported_posts_tbl
                    GROUP BY post_id, post_origin_table
                ) r ON all_posts.post_id = r.post_id AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = r.origin_key
                ORDER BY FIELD(all_posts.status, 'acknowledged', 'on-going', 'halted', 'resolved'), all_posts.updated_at DESC
            ";
            $this->sendJson(['status' => 'success', 'tasks' => $this->pdo->query($sql)->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getPostTestimonies(): void {
        $id     = (int)($_GET['post_id'] ?? 0);
        $origin = trim((string)($_GET['post_origin_table'] ?? ''));

        if (!$id || !in_array($origin, ['unverified', 'verified', 'completed'], true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid post identification required.']);
        }

        try {
            $stmt = $this->pdo->prepare("
                SELECT t.testimony_id, t.post_id, t.post_origin_table, t.user_id, t.stance, t.statement, t.created_at,
                       COALESCE(u.username, 'Deactivated User') AS username,
                       COALESCE(rt.pending_reports, 0) AS pending_reports_count,
                       COALESCE(rt.total_reports, 0) AS total_reports_count,
                       rt.latest_reason
                FROM post_testimonies_tbl t
                LEFT JOIN user_accounts_tbl u ON t.user_id = u.user_id
                LEFT JOIN (
                    SELECT testimony_id,
                           SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_reports,
                           COUNT(*) AS total_reports,
                           MAX(CASE WHEN status = 'pending' THEN reason ELSE NULL END) AS latest_reason
                    FROM reported_testimonies_tbl
                    GROUP BY testimony_id
                ) rt ON t.testimony_id = rt.testimony_id
                WHERE t.post_id = ? AND t.post_origin_table = ?
                ORDER BY pending_reports_count DESC, t.created_at DESC
            ");
            $stmt->execute([$id, $origin]);
            $rows = $stmt->fetchAll();

            $forCount     = 0;
            $againstCount = 0;
            foreach ($rows as $r) {
                if ($r['stance'] === 'for') $forCount++;
                elseif ($r['stance'] === 'against') $againstCount++;
            }
            $total = count($rows);

            $this->sendJson([
                'status'      => 'success',
                'testimonies' => $rows,
                'stats'       => [
                    'total'       => $total,
                    'for'         => $forCount,
                    'against'     => $againstCount,
                    'for_pct'     => $total > 0 ? round(($forCount / $total) * 100) : 0,
                    'against_pct' => $total > 0 ? round(($againstCount / $total) * 100) : 0
                ]
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function removeTestimony(): void {
        $testimonyId = (int)($_POST['item_id'] ?? $_POST['testimony_id'] ?? 0);
        $reason      = trim((string)($_POST['explanation'] ?? $_POST['reason'] ?? ''));

        if (!$testimonyId || $reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Testimony ID and removal reason are required.']);
        }

        $this->pdo->beginTransaction();
        try {
            $tStmt = $this->pdo->prepare("SELECT * FROM post_testimonies_tbl WHERE testimony_id = ?");
            $tStmt->execute([$testimonyId]);
            $testimony = $tStmt->fetch();
            if (!$testimony) {
                throw new Exception("Testimony not found.");
            }

            $this->pdo->prepare("
                INSERT INTO removed_testimonies_tbl (testimony_id, post_id, user_id, removal_reason, removed_by_manager_id, removed_at) 
                VALUES (?, ?, ?, ?, ?, NOW())
            ")->execute([$testimony['testimony_id'], $testimony['post_id'], $testimony['user_id'], $reason, $this->managerId]);

            $this->pdo->prepare("DELETE FROM post_testimonies_tbl WHERE testimony_id = ?")->execute([$testimonyId]);

            $repStmt = $this->pdo->prepare("SELECT report_id, reporter_user_id, reason FROM reported_testimonies_tbl WHERE testimony_id = ? AND status = 'pending'");
            $repStmt->execute([$testimonyId]);
            $pendingReps = $repStmt->fetchAll();

            if (!empty($pendingReps)) {
                $this->pdo->prepare("UPDATE reported_testimonies_tbl SET status = 'reviewed' WHERE testimony_id = ? AND status = 'pending'")
                          ->execute([$testimonyId]);
                foreach ($pendingReps as $rep) {
                    $this->notify(
                        (int)$rep['reporter_user_id'],
                        "Testimony Report Reviewed",
                        "Your report on testimony #{$testimonyId} was reviewed and the content was removed.\n\nReported Reason: {$rep['reason']}\nManager Resolution: {$reason}"
                    );
                }
            }

            $this->notify(
                (int)$testimony['user_id'],
                "Testimony Removed",
                "Your testimony on Post #{$testimony['post_id']} was removed by moderation.\n\nReason: {$reason}"
            );

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getPostReports(): void {
        $id     = (int)($_GET['post_id'] ?? 0);
        $origin = trim((string)($_GET['post_origin_table'] ?? ''));

        if (!$id || !in_array($origin, ['unverified', 'verified', 'completed'], true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid post identification required.']);
        }

        try {
            $stmt = $this->pdo->prepare("
                SELECT r.report_id, r.post_id, r.post_origin_table, r.reporter_user_id, r.reason, r.status, r.reported_at,
                       COALESCE(u.username, 'Unknown User') AS reporter_username,
                       TRIM(CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS reporter_fullname
                FROM reported_posts_tbl r
                LEFT JOIN user_accounts_tbl u ON r.reporter_user_id = u.user_id
                WHERE r.post_id = ? AND r.post_origin_table = ?
                ORDER BY FIELD(r.status, 'pending', 'reviewed', 'dismissed'), r.reported_at DESC
            ");
            $stmt->execute([$id, $origin]);
            $this->sendJson(['status' => 'success', 'reports' => $stmt->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function verifyPost(): void {
        $id = (int)($_POST['post_id'] ?? 0);
        $stmt = $this->pdo->prepare("SELECT * FROM unverified_posts_tbl WHERE post_id = ?");
        $stmt->execute([$id]);
        if (!($p = $stmt->fetch())) {
            $this->sendJson(['status' => 'error', 'message' => 'Post not found.']);
        }

        $this->pdo->beginTransaction();
        try {
            $this->pdo->prepare("
                INSERT INTO verified_posts_tbl (user_id, type_id, title, description, gdrive_link, media_id, stakeholders, latitude, longitude, status, explanation, verified_by_manager_id, created_at) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ")->execute([$p['user_id'], $p['type_id'], $p['title'], $p['description'], $p['gdrive_link'], $p['media_id'], $p['stakeholders'], $p['latitude'], $p['longitude'], $p['status'], $p['explanation'], $this->managerId, $p['created_at']]);

            $newPostId = (int)$this->pdo->lastInsertId();
            $this->migratePostInteractions($id, 'unverified', $newPostId, 'verified');

            $this->pdo->prepare("DELETE FROM unverified_posts_tbl WHERE post_id = ?")->execute([$id]);
            $this->notify((int)$p['user_id'], "Post Verified", "Your post '{$p['title']}' has been verified by a manager.");
            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->pdo->rollBack();
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function updatePostStatus(): void {
        $id            = (int)($_POST['post_id'] ?? 0);
        $origin        = trim((string)($_POST['origin_table'] ?? ''));
        $newStatus     = trim((string)($_POST['status'] ?? ''));
        $explanation   = trim((string)($_POST['explanation'] ?? ''));
        $sourceContext = trim((string)($_POST['source_context'] ?? 'feed'));

        $validStatuses = ['unaddressed', 'acknowledged', 'on-going', 'resolved', 'halted', 'dismissed'];
        if (!$id || !in_array($origin, ['unverified', 'verified'], true) || !in_array($newStatus, $validStatuses, true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid post ID, table origin, and status required.']);
        }

        $tbl = ($origin === 'verified') ? 'verified_posts_tbl' : 'unverified_posts_tbl';
        $stmt = $this->pdo->prepare("SELECT user_id, title, status FROM {$tbl} WHERE post_id = ?");
        $stmt->execute([$id]);
        $post = $stmt->fetch();
        if (!$post) {
            $this->sendJson(['status' => 'error', 'message' => 'Active post not found.']);
        }

        if ($sourceContext === 'feed' || $post['status'] === 'unaddressed') {
            if (!in_array($newStatus, ['acknowledged', 'dismissed'], true)) {
                $this->sendJson([
                    'status'  => 'error',
                    'message' => 'Posts in the Live Map & Feed can only be updated to Acknowledged or Dismissed. Move the post to Tasks first for other status states.'
                ]);
            }
        }

        if ($newStatus === 'dismissed') {
            if ($explanation === '') {
                $this->sendJson(['status' => 'error', 'message' => 'A reason/explanation is required when dismissing a post.']);
            }
            $_POST['item_id']      = $id;
            $_POST['origin_table'] = $origin;
            $_POST['explanation']  = $explanation;
            $this->dismissPost();
            return;
        }

        if ($newStatus === 'resolved') {
            $_POST['item_id']      = $id;
            $_POST['origin_table'] = $origin;
            $_POST['explanation']  = $explanation;
            $this->markCompleted();
            return;
        }

        try {
            if ($explanation !== '') {
                $upd = $this->pdo->prepare("UPDATE {$tbl} SET status = ?, explanation = ? WHERE post_id = ?");
                $upd->execute([$newStatus, $explanation, $id]);
            } else {
                $upd = $this->pdo->prepare("UPDATE {$tbl} SET status = ? WHERE post_id = ?");
                $upd->execute([$newStatus, $id]);
            }

            $noteText = $explanation !== '' ? "\n\nReason / Note: {$explanation}" : '';
            $this->notify((int)$post['user_id'], "Post Status Updated", "Your post '{$post['title']}' status was updated to {$newStatus}.{$noteText}");
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function markCompleted(): void {
        $id          = (int)($_POST['item_id'] ?? $_POST['post_id'] ?? 0);
        $origin      = trim((string)($_POST['origin_table'] ?? ''));
        $explanation = trim((string)($_POST['explanation'] ?? ''));

        if ($explanation === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Resolution notes/explanation are required when marking a post completed.']);
        }

        $hasProofFile = isset($_FILES['proof_image']) && (int)($_FILES['proof_image']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE;
        if (!$hasProofFile) {
            $this->sendJson(['status' => 'error', 'message' => 'Completion image proof (JPG, PNG, GIF, or WEBP) is required before marking a post Resolved/Completed.']);
        }

        $candidates = ($origin === 'verified') ? ['verified' => 'verified_posts_tbl']
                    : (($origin === 'unverified') ? ['unverified' => 'unverified_posts_tbl']
                    : ['verified' => 'verified_posts_tbl', 'unverified' => 'unverified_posts_tbl']);

        $post      = null;
        $tbl       = '';
        $oldOrigin = '';
        foreach ($candidates as $originKey => $candidate) {
            $stmt = $this->pdo->prepare("SELECT * FROM {$candidate} WHERE post_id = ?");
            $stmt->execute([$id]);
            if ($row = $stmt->fetch()) {
                $post      = $row;
                $tbl       = $candidate;
                $oldOrigin = $originKey;
                break;
            }
        }
        if (!$post) {
            $this->sendJson(['status' => 'error', 'message' => 'Active post not found.']);
        }

        if ($post['status'] === 'unaddressed') {
            $this->sendJson(['status' => 'error', 'message' => 'Only posts in the Tasks queue (acknowledged/on-going/halted) can be resolved.']);
        }

        $this->pdo->beginTransaction();
        try {
            $proofMediaId = $this->storeUploadedMedia($_FILES['proof_image'], self::ALLOWED_PROOF_IMAGE_MIMES);

            $this->pdo->prepare("
                INSERT INTO completed_posts_tbl (user_id, type_id, title, description, gdrive_link, media_id, completion_proof_media_id, stakeholders, latitude, longitude, status, explanation, completed_at) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'resolved', ?, NOW())
            ")->execute([
                $post['user_id'],
                $post['type_id'],
                $post['title'],
                $post['description'],
                $post['gdrive_link'],
                $post['media_id'],
                $proofMediaId,
                $post['stakeholders'],
                $post['latitude'],
                $post['longitude'],
                $explanation
            ]);

            $newPostId = (int)$this->pdo->lastInsertId();
            $this->migratePostInteractions($id, $oldOrigin, $newPostId, 'completed');

            $this->pdo->prepare("DELETE FROM {$tbl} WHERE post_id = ?")->execute([$id]);

            $this->notify((int)$post['user_id'], "Issue Resolved", "Your post '{$post['title']}' was marked as resolved with image proof.\n\nResolution Note: {$explanation}");

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function dismissPost(): void {
        $id          = (int)($_POST['item_id'] ?? 0);
        $origin      = trim((string)($_POST['origin_table'] ?? ''));
        $explanation = trim((string)($_POST['explanation'] ?? ''));

        if ($explanation === '') {
            $this->sendJson(['status' => 'error', 'message' => 'A reason/explanation is required when dismissing a post.']);
        }

        $candidates = ($origin === 'verified') ? ['verified_posts_tbl']
                    : (($origin === 'unverified') ? ['unverified_posts_tbl']
                    : ['verified_posts_tbl', 'unverified_posts_tbl']);

        $post = null;
        $tbl = '';
        foreach ($candidates as $candidate) {
            $stmt = $this->pdo->prepare("SELECT * FROM {$candidate} WHERE post_id = ?");
            $stmt->execute([$id]);
            if ($row = $stmt->fetch()) {
                $post = $row;
                $tbl = $candidate;
                break;
            }
        }
        if (!$post) {
            $this->sendJson(['status' => 'error', 'message' => 'Active post not found.']);
        }

        $this->pdo->beginTransaction();
        try {
            $this->pdo->prepare("
                INSERT INTO dismissed_posts_tbl (original_post_id, origin_table, user_id, type_id, title, description, gdrive_link, media_id, stakeholders, latitude, longitude, status, explanation, dismissed_at) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'dismissed', ?, NOW())
            ")->execute([$post['post_id'], $tbl, $post['user_id'], $post['type_id'], $post['title'], $post['description'], $post['gdrive_link'], $post['media_id'], $post['stakeholders'], $post['latitude'], $post['longitude'], $explanation]);
            $this->pdo->prepare("DELETE FROM {$tbl} WHERE post_id = ?")->execute([$id]);

            $this->notify((int)$post['user_id'], "Post Dismissed", "Your post '{$post['title']}' was marked as dismissed.\n\nReason: {$explanation}");

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->pdo->rollBack();
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function createManagerPost(): void {
        $title  = trim((string)($_POST['title'] ?? ''));
        $typeId = (int)($_POST['type_id'] ?? 0);
        $desc   = trim((string)($_POST['description'] ?? ''));
        $stake  = trim((string)($_POST['stakeholders'] ?? ''));
        $lat    = trim((string)($_POST['latitude'] ?? ''));
        $lng    = trim((string)($_POST['longitude'] ?? ''));
        $status = trim((string)($_POST['status'] ?? 'unaddressed'));

        if (!in_array($status, ['unaddressed', 'acknowledged', 'on-going', 'halted'], true)) {
            $status = 'unaddressed';
        }

        if ($title === '' || !$typeId || $desc === '' || !is_numeric($lat) || !is_numeric($lng)) {
            $this->sendJson(['status' => 'error', 'message' => 'All required fields and coordinates are required.']);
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
            $media = $this->resolveMediaInput();

            $this->pdo->prepare("
                INSERT INTO verified_posts_tbl (user_id, type_id, title, description, gdrive_link, media_id, stakeholders, latitude, longitude, status, explanation, verified_by_manager_id, created_at) 
                VALUES (0, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Official Notice Published by Manager', ?, NOW())
            ")->execute([$typeId, $title, $desc, $media['gdrive_link'], $media['media_id'], $stake, $fLat, $fLng, $status, $this->managerId]);

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    // =========================================================
    // USERS, WARNINGS, SAFEGUARDS & RECOVERY
    // =========================================================

    private function getSessions(): void {
        try {
            $limit  = 200;
            $search = trim((string)($_GET['search'] ?? ''));
            $params = [];
            $whereSql = '';

            if ($search !== '') {
                $like = $this->buildLikePattern($search);
                $whereSql = "WHERE (u.username LIKE ? OR u.fname LIKE ? OR u.lname LIKE ?)";
                $params = [$like, $like, $like];
            }

            $sql = "
                SELECT s.user_id, u.username, s.last_active, (s.is_logged_in = 1 AND TIMESTAMPDIFF(SECOND, s.last_active, NOW()) < 1800) AS is_active 
                FROM user_sessions_tbl s
                JOIN user_accounts_tbl u ON s.user_id = u.user_id
                $whereSql
                ORDER BY s.last_active DESC
                LIMIT 201
            ";
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();

            $isTruncated = false;
            if (count($rows) > $limit) {
                $isTruncated = true;
                array_pop($rows);
            }

            $this->sendJson([
                'status'       => 'success',
                'sessions'     => $rows,
                'is_truncated' => $isTruncated
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function killSession(): void {
        $uid = (int)($_POST['user_id'] ?? 0);
        $this->pdo->prepare("UPDATE user_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE user_id = ?")->execute([$uid]);
        $this->sendJson(['status' => 'success']);
    }

    private function getUsers(): void {
        try {
            $limit  = 200;
            $search = trim((string)($_GET['search'] ?? ''));
            $params = [];
            $whereSql = '';

            if ($search !== '') {
                $like = $this->buildLikePattern($search);
                $whereSql = "WHERE (
                    u.username LIKE ? OR
                    u.fname LIKE ? OR
                    u.lname LIKE ? OR
                    CONCAT(u.fname, ' ', u.lname) LIKE ? OR
                    u.address LIKE ?
                )";
                $params = [$like, $like, $like, $like, $like];
            }

            $sql = "
                SELECT u.user_id, u.fname, u.lname, u.username, u.address, u.created_at,
                       u.password_reset_expires_at,
                       GREATEST(0, COALESCE(TIMESTAMPDIFF(SECOND, NOW(), u.password_reset_expires_at), 0)) AS reset_seconds_left,
                       s.last_active,
                       COALESCE((s.is_logged_in = 1 AND TIMESTAMPDIFF(SECOND, s.last_active, NOW()) < 1800), 0) AS is_active,
                       COALESCE(w.active_warnings, 0) AS active_warnings
                FROM user_accounts_tbl u
                LEFT JOIN user_sessions_tbl s ON u.user_id = s.user_id
                LEFT JOIN (
                    SELECT user_id, COUNT(*) AS active_warnings
                    FROM user_warnings_tbl
                    WHERE status = 'active'
                    GROUP BY user_id
                ) w ON u.user_id = w.user_id
                $whereSql
                ORDER BY is_active DESC, u.created_at DESC
                LIMIT 201
            ";
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();

            $isTruncated = false;
            if (count($rows) > $limit) {
                $isTruncated = true;
                array_pop($rows);
            }

            $totalUsers = (int)$this->pdo->query("SELECT COUNT(*) FROM user_accounts_tbl")->fetchColumn();
            $onlineUsers = (int)$this->pdo->query("
                SELECT COUNT(*) 
                FROM user_sessions_tbl s 
                JOIN user_accounts_tbl u ON s.user_id = u.user_id 
                WHERE s.is_logged_in = 1 AND TIMESTAMPDIFF(SECOND, s.last_active, NOW()) < 1800
            ")->fetchColumn();

            $this->sendJson([
                'status'       => 'success',
                'users'        => $rows,
                'is_truncated' => $isTruncated,
                'counts'       => [
                    'all'     => $totalUsers,
                    'online'  => $onlineUsers,
                    'offline' => max(0, $totalUsers - $onlineUsers)
                ]
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function issueWarning(): void {
        $uid    = (int)($_POST['user_id'] ?? 0);
        $reason = trim((string)($_POST['reason'] ?? ''));

        if ($uid <= 0 || $reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Valid user ID and warning reason are required.']);
        }

        $stmt = $this->pdo->prepare("SELECT user_id, username, fname, lname FROM user_accounts_tbl WHERE user_id = ? LIMIT 1");
        $stmt->execute([$uid]);
        $user = $stmt->fetch();
        if (!$user) {
            $this->sendJson(['status' => 'error', 'message' => 'Active user account not found.']);
        }

        $this->pdo->beginTransaction();
        try {
            $curStmt = $this->pdo->prepare("SELECT COUNT(*) FROM user_warnings_tbl WHERE user_id = ? AND status = 'active'");
            $curStmt->execute([$uid]);
            $curCount = (int)$curStmt->fetchColumn();

            if ($curCount >= 5) {
                $this->pdo->rollBack();
                $this->sendJson([
                    'status'  => 'error',
                    'message' => "@{$user['username']} has already reached 5/5 active warnings. Use the Deactivate button to deactivate their account."
                ]);
            }

            $ins = $this->pdo->prepare("
                INSERT INTO user_warnings_tbl (user_id, issued_by_manager_id, reason, status, created_at)
                VALUES (?, ?, ?, 'active', NOW())
            ");
            $ins->execute([$uid, $this->managerId, $reason]);

            $count = $curCount + 1;
            $extra = $count >= 5
                ? "\n\nCRITICAL: You have reached 5/5 active warnings. Any further violation may result in immediate account deactivation. You may appeal a warning in your profile."
                : "\n\nNote: Reaching 5 active warnings makes your account eligible for deactivation on further violations. You may appeal this warning in your profile.";

            $this->notify($uid, "Official Warning Issued ({$count}/5)", "A manager issued a warning on your account.\nReason: {$reason}{$extra}");

            $this->pdo->commit();
            $this->sendJson([
                'status'          => 'success',
                'message'         => $count >= 5
                    ? "5th warning issued to @{$user['username']}. The Warning button has now switched to Deactivate for any further violation."
                    : "Warning issued to @{$user['username']}. They now have {$count}/5 active warnings.",
                'active_warnings' => $count
            ]);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getWarningAppeals(): void {
        try {
            $sql = "
                SELECT a.appeal_id, a.warning_id, a.user_id, a.appeal_reason, a.status,
                       a.manager_note, a.created_at, a.reviewed_at,
                       u.username, TRIM(CONCAT(u.fname, ' ', u.lname)) AS fullname,
                       u.address,
                       w.reason AS original_warning_reason, w.created_at AS warning_created_at
                FROM warning_appeals_tbl a
                JOIN user_accounts_tbl u ON a.user_id = u.user_id
                JOIN user_warnings_tbl w ON a.warning_id = w.warning_id
                ORDER BY FIELD(a.status, 'pending', 'approved', 'rejected'), a.created_at DESC
                LIMIT 200
            ";
            $this->sendJson(['status' => 'success', 'appeals' => $this->pdo->query($sql)->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function resolveWarningAppeal(): void {
        $appealId = (int)($_POST['appeal_id'] ?? 0);
        $decision = trim((string)($_POST['decision'] ?? ''));
        $note     = trim((string)($_POST['manager_note'] ?? ''));

        if ($appealId <= 0 || !in_array($decision, ['approved', 'rejected'], true) || $note === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Valid appeal ID, decision, and manager note are required.']);
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare("SELECT * FROM warning_appeals_tbl WHERE appeal_id = ? AND status = 'pending' LIMIT 1 FOR UPDATE");
            $stmt->execute([$appealId]);
            $appeal = $stmt->fetch();

            if (!$appeal) {
                throw new RuntimeException('Pending appeal not found.');
            }

            $userId    = (int)$appeal['user_id'];
            $warningId = (int)$appeal['warning_id'];

            if ($decision === 'approved') {
                $this->pdo->prepare("
                    UPDATE user_warnings_tbl
                    SET status = 'nullified', nullified_by_manager_id = ?, nullified_reason = ?, updated_at = NOW()
                    WHERE warning_id = ?
                ")->execute([$this->managerId, "Appeal #{$appealId} approved: {$note}", $warningId]);

                $this->pdo->prepare("
                    UPDATE warning_appeals_tbl
                    SET status = 'approved', reviewed_by_manager_id = ?, manager_note = ?, reviewed_at = NOW()
                    WHERE appeal_id = ?
                ")->execute([$this->managerId, $note, $appealId]);

                $this->notify(
                    $userId,
                    'Warning Appeal Approved',
                    "Your appeal for Warning #{$warningId} has been approved and the warning has been nullified.\nManager Note: {$note}"
                );
            } else {
                $this->pdo->prepare("
                    UPDATE warning_appeals_tbl
                    SET status = 'rejected', reviewed_by_manager_id = ?, manager_note = ?, reviewed_at = NOW()
                    WHERE appeal_id = ?
                ")->execute([$this->managerId, $note, $appealId]);

                $this->notify(
                    $userId,
                    'Warning Appeal Rejected',
                    "Your appeal for Warning #{$warningId} was rejected. The warning remains active on your account.\nManager Note: {$note}"
                );
            }

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getDeactivatedAccounts(): void {
        try {
            $limit  = 200;
            $search = trim((string)($_GET['search'] ?? ''));
            $params = [];
            $whereSql = '';

            if ($search !== '') {
                $like = $this->buildLikePattern($search);
                $whereSql = "WHERE (
                    username LIKE ? OR
                    fname LIKE ? OR
                    lname LIKE ? OR
                    CONCAT(fname, ' ', lname) LIKE ? OR
                    COALESCE(reason, '') LIKE ?
                )";
                $params = [$like, $like, $like, $like, $like];
            }

            $sql = "
                SELECT id, original_user_id, fname, lname, username, address, reason, deactivated_by_manager_id, deactivated_at
                FROM deactivated_accounts_tbl
                $whereSql
                ORDER BY deactivated_at DESC
                LIMIT 201
            ";
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();

            $isTruncated = false;
            if (count($rows) > $limit) {
                $isTruncated = true;
                array_pop($rows);
            }

            $totalDeactivated = (int)$this->pdo->query("SELECT COUNT(*) FROM deactivated_accounts_tbl")->fetchColumn();

            $this->sendJson([
                'status'            => 'success',
                'deactivated'       => $rows,
                'is_truncated'      => $isTruncated,
                'total_deactivated' => $totalDeactivated
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function deactivateAccount(): void {
        $uid    = (int)($_POST['item_id'] ?? 0);
        $reason = trim((string)($_POST['explanation'] ?? ''));

        if ($reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Deactivation reason is required.']);
        }

        $stmt = $this->pdo->prepare("SELECT * FROM user_accounts_tbl WHERE user_id = ?");
        $stmt->execute([$uid]);
        if (!($u = $stmt->fetch())) {
            $this->sendJson(['status' => 'error', 'message' => 'User not found.']);
        }

        $wStmt = $this->pdo->prepare("SELECT COUNT(*) FROM user_warnings_tbl WHERE user_id = ? AND status = 'active'");
        $wStmt->execute([$uid]);
        $activeWarnings = (int)$wStmt->fetchColumn();

        $selfReq = $this->pdo->prepare("SELECT request_id FROM account_deactivation_requests_tbl WHERE user_id = ? AND status = 'pending' LIMIT 1");
        $selfReq->execute([$uid]);
        $hasSelfRequest = (bool)$selfReq->fetch();

        if ($activeWarnings < 5 && !$hasSelfRequest) {
            $this->sendJson([
                'status'  => 'error',
                'message' => "Deactivation Safeguard: User @{$u['username']} has only {$activeWarnings}/5 active warnings. Citizen accounts require 5 warnings before deactivation."
            ]);
        }

        $this->pdo->beginTransaction();
        try {
            $this->pdo->prepare("
                INSERT INTO deactivated_accounts_tbl (original_user_id, fname, lname, username, password, address, reason, deactivated_by_manager_id, deactivated_at) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW())
            ")->execute([$u['user_id'], $u['fname'], $u['lname'], $u['username'], $u['password'], $u['address'] ?? '', $reason, $this->managerId]);

            $this->pdo->prepare("DELETE FROM user_accounts_tbl WHERE user_id = ?")->execute([$uid]);
            $this->pdo->prepare("UPDATE user_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE user_id = ?")->execute([$uid]);

            $this->pdo->commit();
            $this->recordLog($this->managerId, 'MANAGER', 'DEACTIVATE_USER', 'SUCCESS', "Deactivated user @{$u['username']} (#{$uid}): {$reason}");
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->pdo->rollBack();
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function recoverUserAccount(): void {
        $archiveId = (int)($_POST['id'] ?? 0);
        if ($archiveId <= 0) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid archive ID required.']);
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare("SELECT * FROM deactivated_accounts_tbl WHERE id = ? LIMIT 1 FOR UPDATE");
            $stmt->execute([$archiveId]);
            $arch = $stmt->fetch();

            if (!$arch) {
                throw new RuntimeException('Deactivated user record not found.');
            }

            $origId   = (int)$arch['original_user_id'];
            $username = (string)$arch['username'];

            $chk = $this->pdo->prepare("SELECT user_id FROM user_accounts_tbl WHERE username = ? OR (? > 0 AND user_id = ?) LIMIT 1");
            $chk->execute([$username, $origId, $origId]);
            if ($chk->fetch()) {
                throw new RuntimeException("Cannot recover: citizen ID #{$origId} or username '@{$username}' is already active.");
            }

            $address = $arch['address'] ?? 'San Miguel';
            if ($origId > 0) {
                $this->pdo->prepare("
                    INSERT INTO user_accounts_tbl (user_id, fname, lname, username, password, address, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, NOW())
                ")->execute([$origId, $arch['fname'], $arch['lname'], $username, $arch['password'], $address]);
            } else {
                $this->pdo->prepare("
                    INSERT INTO user_accounts_tbl (fname, lname, username, password, address, created_at)
                    VALUES (?, ?, ?, ?, ?, NOW())
                ")->execute([$arch['fname'], $arch['lname'], $username, $arch['password'], $address]);
                $origId = (int)$this->pdo->lastInsertId();
            }

            $this->pdo->prepare("
                UPDATE user_warnings_tbl
                SET status = 'pardoned', nullified_by_manager_id = ?, nullified_reason = 'Pardoned upon account recovery by Manager.', updated_at = NOW()
                WHERE user_id = ? AND status = 'active'
            ")->execute([$this->managerId, $origId]);

            $this->pdo->prepare("
                UPDATE deactivation_appeals_tbl
                SET status = 'approved', reviewed_by_manager_id = ?, manager_note = 'Account recovered via 1-Click Recovery.', reviewed_at = NOW()
                WHERE username = ? AND status = 'pending'
            ")->execute([$this->managerId, $username]);

            $this->pdo->prepare("DELETE FROM deactivated_accounts_tbl WHERE id = ?")->execute([$archiveId]);

            $this->notify(
                $origId,
                'Account Recovered',
                'Your account has been reinstated by a manager. All prior active warnings have been pardoned.'
            );

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getDeletionRequests(): void {
        try {
            $stmt = $this->pdo->query("
                SELECT *
                FROM account_deletion_requests_tbl
                WHERE target_role = 'user'
                ORDER BY FIELD(status, 'pending', 'approved', 'rejected', 'cancelled'), created_at DESC
                LIMIT 150
            ");
            $this->sendJson(['status' => 'success', 'deletion_requests' => $stmt->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function resolveDeletionRequest(): void {
        $deletionId = (int)($_POST['deletion_id'] ?? 0);
        $decision   = trim((string)($_POST['decision'] ?? ''));
        $note       = trim((string)($_POST['resolution_note'] ?? ''));

        if ($deletionId <= 0 || !in_array($decision, ['approve', 'reject'], true) || $note === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Valid deletion ID, decision, and resolution note are required.']);
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare("SELECT * FROM account_deletion_requests_tbl WHERE deletion_id = ? AND target_role = 'user' AND status = 'pending' LIMIT 1 FOR UPDATE");
            $stmt->execute([$deletionId]);
            $req = $stmt->fetch();

            if (!$req) {
                throw new RuntimeException('Pending user deletion request not found.');
            }

            if ($decision === 'approve') {
                $targetUserId = (int)$req['target_account_id'];

                $this->pdo->prepare("DELETE FROM user_sessions_tbl WHERE user_id = ?")->execute([$targetUserId]);
                $this->pdo->prepare("DELETE FROM user_accounts_tbl WHERE user_id = ?")->execute([$targetUserId]);
                $this->pdo->prepare("DELETE FROM deactivated_accounts_tbl WHERE original_user_id = ?")->execute([$targetUserId]);

                $this->pdo->prepare("
                    UPDATE account_deletion_requests_tbl
                    SET status = 'approved', approved_by_role = 'manager', approved_by_id = ?, resolution_note = ?, resolved_at = NOW()
                    WHERE deletion_id = ?
                ")->execute([$this->managerId, $note, $deletionId]);
            } else {
                $this->pdo->prepare("
                    UPDATE account_deletion_requests_tbl
                    SET status = 'rejected', approved_by_role = 'manager', approved_by_id = ?, resolution_note = ?, resolved_at = NOW()
                    WHERE deletion_id = ?
                ")->execute([$this->managerId, $note, $deletionId]);

                $this->notify(
                    (int)$req['target_account_id'],
                    'Account Deletion Request Rejected',
                    "Your request for permanent account deletion was reviewed and rejected.\nManager Note: {$note}"
                );
            }

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function allowPasswordReset(): void {
        $uid = (int)($_POST['user_id'] ?? 0);
        if ($uid <= 0) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid user ID is required.']);
        }

        try {
            $stmt = $this->pdo->prepare("SELECT user_id, username FROM user_accounts_tbl WHERE user_id = ? LIMIT 1");
            $stmt->execute([$uid]);
            $user = $stmt->fetch();
            if (!$user) {
                $this->sendJson(['status' => 'error', 'message' => 'Active user account not found.']);
            }

            $this->pdo->prepare("
                UPDATE user_accounts_tbl
                SET password_reset_expires_at = DATE_ADD(NOW(), INTERVAL 10 MINUTE)
                WHERE user_id = ?
            ")->execute([$uid]);

            $this->notify(
                $uid,
                'Password Reset Enabled',
                'A manager has allowed you to reset your password on the login page for the next 10 minutes.'
            );

            $this->sendJson(['status' => 'success', 'username' => $user['username']]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function revokePasswordReset(): void {
        $uid = (int)($_POST['user_id'] ?? 0);
        if ($uid <= 0) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid user ID is required.']);
        }

        try {
            $this->pdo->prepare("
                UPDATE user_accounts_tbl
                SET password_reset_expires_at = NULL
                WHERE user_id = ?
            ")->execute([$uid]);

            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getAccountRequests(): void {
        try {
            $limit  = 200;
            $search = trim((string)($_GET['search'] ?? ''));
            $params = [];
            $whereSql = '';

            if ($search !== '') {
                $like = $this->buildLikePattern($search);
                $whereSql = "WHERE (
                    req_q.username LIKE ? OR
                    req_q.fullname LIKE ? OR
                    COALESCE(req_q.requested_username, '') LIKE ? OR
                    req_q.reason LIKE ?
                )";
                $params = [$like, $like, $like, $like];
            }

            $sql = "
                SELECT req_q.*
                FROM (
                    SELECT
                        r.request_id,
                        'update' AS request_type,
                        r.user_id,
                        r.requested_username,
                        (r.new_password IS NOT NULL AND r.new_password <> '') AS has_new_password,
                        r.reason,
                        CAST(r.status AS CHAR) COLLATE utf8mb4_general_ci AS status,
                        r.created_at,
                        COALESCE(u.username, du.username, 'Unknown') AS username,
                        TRIM(CONCAT(COALESCE(u.fname, du.fname, ''), ' ', COALESCE(u.lname, du.lname, ''))) AS fullname
                    FROM account_update_requests_tbl r
                    LEFT JOIN user_accounts_tbl u ON r.user_id = u.user_id
                    LEFT JOIN (
                        SELECT original_user_id, MAX(username) AS username, MAX(fname) AS fname, MAX(lname) AS lname
                        FROM deactivated_accounts_tbl
                        GROUP BY original_user_id
                    ) du ON r.user_id = du.original_user_id

                    UNION ALL

                    SELECT
                        r.request_id,
                        'deactivation' AS request_type,
                        r.user_id,
                        NULL AS requested_username,
                        0 AS has_new_password,
                        r.reason,
                        CAST(r.status AS CHAR) COLLATE utf8mb4_general_ci AS status,
                        r.created_at,
                        COALESCE(u.username, du.username, 'Unknown') AS username,
                        TRIM(CONCAT(COALESCE(u.fname, du.fname, ''), ' ', COALESCE(u.lname, du.lname, ''))) AS fullname
                    FROM account_deactivation_requests_tbl r
                    LEFT JOIN user_accounts_tbl u ON r.user_id = u.user_id
                    LEFT JOIN (
                        SELECT original_user_id, MAX(username) AS username, MAX(fname) AS fname, MAX(lname) AS lname
                        FROM deactivated_accounts_tbl
                        GROUP BY original_user_id
                    ) du ON r.user_id = du.original_user_id
                ) req_q
                $whereSql
                ORDER BY FIELD(req_q.status, 'pending', 'approved', 'rejected'), req_q.created_at DESC
                LIMIT 201
            ";

            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();

            $isTruncated = false;
            if (count($rows) > $limit) {
                $isTruncated = true;
                array_pop($rows);
            }

            $cntRow = $this->pdo->query("
                SELECT
                    (SELECT COUNT(*) FROM account_update_requests_tbl WHERE status = 'pending')
                    + (SELECT COUNT(*) FROM account_deactivation_requests_tbl WHERE status = 'pending') AS pending_cnt
            ")->fetch();

            $this->sendJson([
                'status'       => 'success',
                'requests'     => $rows,
                'is_truncated' => $isTruncated,
                'pending_cnt'  => (int)($cntRow['pending_cnt'] ?? 0)
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function resolveAccountUpdate(): void {
        $requestId   = (int)($_POST['request_id'] ?? $_POST['item_id'] ?? 0);
        $decision    = trim((string)($_POST['decision'] ?? ''));
        $explanation = trim((string)($_POST['explanation'] ?? ''));

        if (!$requestId || !in_array($decision, ['approve', 'reject'], true) || $explanation === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Valid request ID, decision, and explanation are required.']);
        }

        $stmt = $this->pdo->prepare("SELECT * FROM account_update_requests_tbl WHERE request_id = ? AND status = 'pending' LIMIT 1");
        $stmt->execute([$requestId]);
        $req = $stmt->fetch();
        if (!$req) {
            $this->sendJson(['status' => 'error', 'message' => 'Pending update request not found.']);
        }

        $this->pdo->beginTransaction();
        try {
            $userId = (int)$req['user_id'];
            $uStmt = $this->pdo->prepare("SELECT * FROM user_accounts_tbl WHERE user_id = ? LIMIT 1");
            $uStmt->execute([$userId]);
            $user = $uStmt->fetch();

            if ($decision === 'approve') {
                if (!$user) {
                    throw new Exception('Target user account no longer exists or is already deactivated.');
                }

                $newUsername = trim((string)($req['requested_username'] ?? ''));
                $newPassHash = (string)($req['new_password'] ?? '');

                if ($newUsername !== '' && $newUsername !== $user['username']) {
                    $chkUser = $this->pdo->prepare("SELECT user_id FROM user_accounts_tbl WHERE username = ? AND user_id != ? LIMIT 1");
                    $chkUser->execute([$newUsername, $userId]);
                    if ($chkUser->fetch()) {
                        throw new Exception("Requested username '@{$newUsername}' is already taken by an active citizen.");
                    }
                    foreach (['pending_registrations_tbl' => 'id', 'manager_accounts_tbl' => 'manager_id', 'super_admin_accounts_tbl' => 'super_admin_id', 'deactivated_accounts_tbl' => 'id', 'deactivated_managers_tbl' => 'id'] as $tbl => $col) {
                        $chkOther = $this->pdo->prepare("SELECT {$col} FROM {$tbl} WHERE username = ? LIMIT 1");
                        $chkOther->execute([$newUsername]);
                        if ($chkOther->fetch()) {
                            throw new Exception("Requested username '@{$newUsername}' is unavailable.");
                        }
                    }
                    $this->pdo->prepare("UPDATE user_accounts_tbl SET username = ? WHERE user_id = ?")->execute([$newUsername, $userId]);
                }

                if ($newPassHash !== '') {
                    $this->pdo->prepare("UPDATE user_accounts_tbl SET password = ? WHERE user_id = ?")->execute([$newPassHash, $userId]);
                }

                $this->pdo->prepare("UPDATE account_update_requests_tbl SET status = 'approved' WHERE request_id = ?")->execute([$requestId]);
                $this->notify(
                    $userId,
                    'Account Update Approved',
                    "Your credential update request has been approved.\n\nManager Note: {$explanation}"
                );
            } else {
                $this->pdo->prepare("UPDATE account_update_requests_tbl SET status = 'rejected' WHERE request_id = ?")->execute([$requestId]);
                if ($user) {
                    $this->notify(
                        $userId,
                        'Account Update Rejected',
                        "Your credential update request was rejected.\n\nReason: {$explanation}"
                    );
                }
            }

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->pdo->rollBack();
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function resolveDeactivationRequest(): void {
        $requestId   = (int)($_POST['request_id'] ?? $_POST['item_id'] ?? 0);
        $decision    = trim((string)($_POST['decision'] ?? ''));
        $explanation = trim((string)($_POST['explanation'] ?? ''));

        if (!$requestId || !in_array($decision, ['approve', 'reject'], true) || $explanation === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Valid request ID, decision, and explanation are required.']);
        }

        $stmt = $this->pdo->prepare("SELECT * FROM account_deactivation_requests_tbl WHERE request_id = ? AND status = 'pending' LIMIT 1");
        $stmt->execute([$requestId]);
        $req = $stmt->fetch();
        if (!$req) {
            $this->sendJson(['status' => 'error', 'message' => 'Pending deactivation request not found.']);
        }

        $this->pdo->beginTransaction();
        try {
            $userId = (int)$req['user_id'];
            $uStmt = $this->pdo->prepare("SELECT * FROM user_accounts_tbl WHERE user_id = ? LIMIT 1");
            $uStmt->execute([$userId]);
            $user = $uStmt->fetch();

            if ($decision === 'approve') {
                if ($user) {
                    $archiveReason = "Self-deactivation approved: {$req['reason']} | Manager note: {$explanation}";
                    $this->pdo->prepare("
                        INSERT INTO deactivated_accounts_tbl (original_user_id, fname, lname, username, password, address, reason, deactivated_by_manager_id, deactivated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW())
                    ")->execute([$user['user_id'], $user['fname'], $user['lname'], $user['username'], $user['password'], $user['address'] ?? '', $archiveReason, $this->managerId]);
                    $this->pdo->prepare("DELETE FROM user_accounts_tbl WHERE user_id = ?")->execute([$userId]);
                    $this->pdo->prepare("UPDATE user_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE user_id = ?")->execute([$userId]);
                }
                $this->pdo->prepare("UPDATE account_deactivation_requests_tbl SET status = 'approved' WHERE request_id = ?")->execute([$requestId]);
            } else {
                $this->pdo->prepare("UPDATE account_deactivation_requests_tbl SET status = 'rejected' WHERE request_id = ?")->execute([$requestId]);
                if ($user) {
                    $this->notify(
                        $userId,
                        'Account Deactivation Request Rejected',
                        "Your account deactivation request was rejected.\n\nReason: {$explanation}"
                    );
                }
            }

            $this->pdo->commit();
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->pdo->rollBack();
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getLogs(): void {
        $this->sendJson(['status' => 'success', 'logs' => $this->pdo->query("SELECT * FROM user_logs_tbl ORDER BY logged_at DESC LIMIT 100")->fetchAll()]);
    }

    private function getCategories(): void {
        $this->sendJson(['status' => 'success', 'categories' => $this->pdo->query("SELECT * FROM post_types_tbl ORDER BY type_id ASC")->fetchAll()]);
    }

    private function addCategory(): void {
        $name  = trim((string)($_POST['type_name'] ?? ''));
        $color = trim((string)($_POST['pin_color'] ?? '#0066cc'));
        if (!preg_match('/^#[0-9a-fA-F]{6}$/', $color)) {
            $color = '#0066cc';
        }
        if ($name === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Category name is required.']);
        }
        try {
            $this->pdo->prepare("INSERT INTO post_types_tbl (type_name, pin_color, is_active, created_at) VALUES (?, ?, 1, NOW())")->execute([$name, $color]);
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => 'Category already exists.']);
        }
    }

    private function toggleCategory(): void {
        $typeId = (int)($_POST['type_id'] ?? 0);
        $status = (int)($_POST['is_active'] ?? 1);
        $this->pdo->prepare("UPDATE post_types_tbl SET is_active = ? WHERE type_id = ?")->execute([$status, $typeId]);
        $this->sendJson(['status' => 'success']);
    }

    private function getBadgeCounts(): void {
        $sub = (int)$this->pdo->query("SELECT COUNT(*) FROM pending_submissions_tbl")->fetchColumn();
        $modReports = (int)$this->pdo->query("
            SELECT (SELECT COUNT(*) FROM reported_posts_tbl WHERE status = 'pending') + 
                   (SELECT COUNT(*) FROM reported_testimonies_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM reported_accounts_tbl WHERE status = 'pending')
        ")->fetchColumn();
        $modAppeals = (int)$this->pdo->query("
            SELECT (SELECT COUNT(*) FROM deactivation_appeals_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM warning_appeals_tbl WHERE status = 'pending')
        ")->fetchColumn();
        $reg = (int)$this->pdo->query("SELECT COUNT(*) FROM pending_registrations_tbl")->fetchColumn();
        $tasks = (int)$this->pdo->query("
            SELECT (SELECT COUNT(*) FROM unverified_posts_tbl WHERE status IN ('acknowledged', 'on-going', 'halted')) +
                   (SELECT COUNT(*) FROM verified_posts_tbl WHERE status IN ('acknowledged', 'on-going', 'halted'))
        ")->fetchColumn();
        $accReq = (int)$this->pdo->query("
            SELECT (SELECT COUNT(*) FROM account_update_requests_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM account_deactivation_requests_tbl WHERE status = 'pending') +
                   (SELECT COUNT(*) FROM account_deletion_requests_tbl WHERE target_role = 'user' AND status = 'pending')
        ")->fetchColumn();

        $this->sendJson([
            'status' => 'success',
            'counts' => [
                'submissions'        => $sub,
                'moderation'         => $modReports + $modAppeals,
                'moderation_reports' => $modReports,
                'moderation_appeals' => $modAppeals,
                'registrations'      => $reg,
                'tasks'              => $tasks,
                'account_requests'   => $accReq
            ]
        ]);
    }

    private function sendJson(array $data, int $code = 200): void {
        header('Content-Type: application/json; charset=UTF-8');
        http_response_code($code);
        echo json_encode($data);
        exit;
    }
}

(new ManagerHandler($pdo))->handle((string)($_REQUEST['action'] ?? ''));