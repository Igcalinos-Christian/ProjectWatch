<?php
// auth_handler.php
ini_set('session.gc_maxlifetime', '2592000');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class AuthHandler {
    private PDO $pdo;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function handle(): void {
        header('Content-Type: application/json; charset=UTF-8');
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
            $this->json(['status' => 'error', 'message' => 'Invalid request method.']);
        }

        $action = trim((string)($_POST['action'] ?? ''));

        try {
            switch ($action) {
                case 'register':
                    $this->register();
                    break;
                case 'login':
                    $this->login();
                    break;
                case 'forgot_password':
                    $this->forgotPassword();
                    break;
                case 'appeal_deactivation':
                    $this->appealDeactivation();
                    break;
                case 'log_click':
                    $this->logClick();
                    break;
                default:
                    $this->json(['status' => 'error', 'message' => 'Invalid action.']);
            }
        } catch (Throwable $e) {
            error_log("AuthHandler dispatch error: " . $e->getMessage());
            $this->json(['status' => 'error', 'message' => 'Authentication service error. Please try again.']);
        }
    }

    public function recordLog(?int $accId, ?string $accType, string $action, string $status, ?string $details = null): void {
        try {
            $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
            $ua = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';
            $stmt = $this->pdo->prepare("
                INSERT INTO user_logs_tbl (account_id, account_type, action, status, ip_address, user_agent, details, logged_at) 
                VALUES (?, ?, ?, ?, ?, ?, ?, NOW())
            ");
            $stmt->execute([$accId, $accType, $action, $status, $ip, $ua, $details]);
        } catch (Throwable $e) {
            error_log("Logging error: " . $e->getMessage());
        }
    }

    private function isStrongPassword(string $password): bool {
        if (strlen($password) < 8) return false;
        if (!preg_match('/[A-Z]/', $password)) return false;
        if (!preg_match('/[a-z]/', $password)) return false;
        if (!preg_match('/[0-9]/', $password)) return false;
        if (!preg_match('/[^A-Za-z0-9]/', $password)) return false;
        return true;
    }

    private function matchesName(string $input, string $stored): bool {
        $normInput  = mb_strtolower(trim((string)preg_replace('/\s+/', ' ', $input)));
        $normStored = mb_strtolower(trim((string)preg_replace('/\s+/', ' ', $stored)));

        if ($normInput === '' || $normStored === '') return false;
        if ($normInput === $normStored) return true;

        if (strpos($normStored, $normInput) !== false || strpos($normInput, $normStored) !== false) {
            return true;
        }

        return false;
    }

    private function register(): void {
        $fname = trim((string)($_POST['fname'] ?? ''));
        $lname = trim((string)($_POST['lname'] ?? ''));
        $user  = trim((string)($_POST['username'] ?? ''));
        $pass  = (string)($_POST['password'] ?? '');
        $addr  = trim((string)($_POST['address'] ?? ''));

        if ($fname === '' || $lname === '' || $user === '' || trim($pass) === '' || $addr === '') {
            $this->json(['status' => 'error', 'message' => 'All fields are required.']);
        }

        if (isset($_POST['confirm_password']) && $pass !== (string)$_POST['confirm_password']) {
            $this->json(['status' => 'error', 'message' => 'Passwords do not match.']);
        }

        if (!$this->isStrongPassword($pass)) {
            $this->json([
                'status'  => 'error',
                'message' => 'Password is not strong enough. It must be at least 8 characters and include uppercase, lowercase, a number, and a special symbol.'
            ]);
        }

        if (strtolower($user) === 'admin_setup') {
            $this->json(['status' => 'error', 'message' => 'That username is reserved. Please choose another.']);
        }

        $tables = [
            'pending_registrations_tbl' => 'id',
            'user_accounts_tbl'         => 'user_id',
            'manager_accounts_tbl'      => 'manager_id',
            'super_admin_accounts_tbl'  => 'super_admin_id',
            'deactivated_accounts_tbl'  => 'id',
            'deactivated_managers_tbl'  => 'id'
        ];

        foreach ($tables as $tbl => $col) {
            $stmt = $this->pdo->prepare("SELECT {$col} FROM {$tbl} WHERE LOWER(TRIM(username)) = LOWER(TRIM(?)) LIMIT 1");
            $stmt->execute([$user]);
            if ($stmt->fetch()) {
                $this->recordLog(null, null, 'REGISTER', 'FAILED', "Username taken: {$user}");
                $this->json(['status' => 'error', 'message' => 'That username is already taken. Please choose another.']);
            }
        }

        $hash = password_hash(trim($pass), PASSWORD_BCRYPT);
        $stmt = $this->pdo->prepare("
            INSERT INTO pending_registrations_tbl (fname, lname, username, password, address, submitted_at) 
            VALUES (?, ?, ?, ?, ?, NOW())
        ");
        $stmt->execute([$fname, $lname, $user, $hash, $addr]);

        $this->recordLog(null, null, 'REGISTER', 'SUCCESS', "Registration submitted for: {$user}");
        $this->json(['status' => 'success', 'message' => 'Registration submitted! Your account is pending manager approval.']);
    }

    private function login(): void {
        $user = trim((string)($_POST['username'] ?? ''));
        $pass = (string)($_POST['password'] ?? '');

        if ($user === '' || trim($pass) === '') {
            $this->json(['status' => 'error', 'message' => 'Username and password are required.']);
        }

        // 1. Active User Account
        $stmt = $this->pdo->prepare("SELECT * FROM user_accounts_tbl WHERE LOWER(TRIM(username)) = LOWER(TRIM(?)) LIMIT 1");
        $stmt->execute([$user]);
        if ($userRow = $stmt->fetch()) {
            if (password_verify($pass, (string)$userRow['password']) || password_verify(trim($pass), (string)$userRow['password'])) {
                $this->processUserSession($userRow);
            }
        }

        // 2. Deactivated Account Check (Return rich status + appeal info)
        $deactStmt = $this->pdo->prepare("
            SELECT id, original_user_id, username, reason, deactivated_at
            FROM deactivated_accounts_tbl
            WHERE LOWER(TRIM(username)) = LOWER(TRIM(?))
            ORDER BY deactivated_at DESC
            LIMIT 1
        ");
        $deactStmt->execute([$user]);
        if ($deactRow = $deactStmt->fetch()) {
            $appealStmt = $this->pdo->prepare("
                SELECT appeal_id, status, manager_note, created_at, reviewed_at
                FROM deactivation_appeals_tbl
                WHERE LOWER(TRIM(username)) = LOWER(TRIM(?))
                ORDER BY created_at DESC
                LIMIT 1
            ");
            $appealStmt->execute([$user]);
            $latestAppeal = $appealStmt->fetch() ?: null;

            $reason = trim((string)($deactRow['reason'] ?? 'Deactivated by moderation.'));
            $msg    = "Access Denied: Your account has been deactivated. Reason: {$reason}";

            $this->recordLog(null, null, 'LOGIN', 'FAILED', "Deactivated account login attempt: {$user}");
            $this->json([
                'status'         => 'deactivated',
                'username'       => $deactRow['username'],
                'reason'         => $reason,
                'deactivated_at' => $deactRow['deactivated_at'],
                'latest_appeal'  => $latestAppeal,
                'message'        => $msg
            ]);
        }

        // 3. Pending Account Check
        $this->checkAccountState(
            "SELECT id FROM pending_registrations_tbl WHERE LOWER(TRIM(username)) = LOWER(TRIM(?)) LIMIT 1",
            [$user],
            "Registration Pending: Your account is awaiting review and approval by a manager.",
            false
        );

        // 4. Rejected Account Check
        $this->checkAccountState(
            "SELECT reason FROM rejected_registrations_tbl WHERE LOWER(TRIM(username)) = LOWER(TRIM(?)) ORDER BY rejected_at DESC LIMIT 1",
            [$user],
            "Registration Rejected: Your application was rejected. Reason: "
        );

        // 5. Fallthrough
        $this->recordLog(null, null, 'LOGIN', 'FAILED', "Invalid credentials for: {$user}");
        $this->json(['status' => 'error', 'message' => 'Invalid username or password.']);
    }

    private function appealDeactivation(): void {
        $username     = trim((string)($_POST['username'] ?? ''));
        $password     = (string)($_POST['password'] ?? '');
        $appealReason = trim((string)($_POST['appeal_reason'] ?? ''));

        if ($username === '' || trim($password) === '' || $appealReason === '') {
            $this->json(['status' => 'error', 'message' => 'Username, password, and appeal reason are required.']);
        }

        try {
            $stmt = $this->pdo->prepare("
                SELECT id, original_user_id, username, password
                FROM deactivated_accounts_tbl
                WHERE LOWER(TRIM(username)) = LOWER(TRIM(?))
                ORDER BY deactivated_at DESC
                LIMIT 1
            ");
            $stmt->execute([$username]);
            $deact = $stmt->fetch();

            if (!$deact) {
                $this->json(['status' => 'error', 'message' => 'No deactivated account record found for that username.']);
            }

            if (!password_verify($password, (string)$deact['password']) && !password_verify(trim($password), (string)$deact['password'])) {
                $this->recordLog(null, 'USER', 'DEACTIVATION_APPEAL', 'FAILED', "Invalid password on appeal for: {$username}");
                $this->json(['status' => 'error', 'message' => 'Incorrect password. Please enter your account password to verify your identity.']);
            }

            $dup = $this->pdo->prepare("
                SELECT appeal_id
                FROM deactivation_appeals_tbl
                WHERE LOWER(TRIM(username)) = LOWER(TRIM(?)) AND status = 'pending'
                LIMIT 1
            ");
            $dup->execute([$username]);
            if ($dup->fetch()) {
                $this->json(['status' => 'error', 'message' => 'You already have a pending deactivation appeal awaiting manager review.']);
            }

            $this->pdo->prepare("
                INSERT INTO deactivation_appeals_tbl
                (deactivated_record_id, original_user_id, username, appeal_reason, status, created_at)
                VALUES (?, ?, ?, ?, 'pending', NOW())
            ")->execute([
                (int)$deact['id'],
                $deact['original_user_id'] !== null ? (int)$deact['original_user_id'] : null,
                $deact['username'],
                $appealReason
            ]);

            $this->recordLog(
                $deact['original_user_id'] !== null ? (int)$deact['original_user_id'] : null,
                'USER',
                'DEACTIVATION_APPEAL',
                'SUCCESS',
                "Submitted deactivation appeal for: {$username}"
            );

            $this->json([
                'status'  => 'success',
                'message' => 'Your deactivation appeal has been submitted! A manager will review it and either recover your account or respond with a decision.'
            ]);
        } catch (Throwable $e) {
            error_log("Deactivation appeal error: " . $e->getMessage());
            $this->json(['status' => 'error', 'message' => 'Failed to submit appeal. Please try again.']);
        }
    }

    private function forgotPassword(): void {
        $fname       = trim((string)($_POST['fname'] ?? ''));
        $lname       = trim((string)($_POST['lname'] ?? ''));
        $username    = trim((string)($_POST['username'] ?? ''));
        $newPassword = (string)($_POST['new_password'] ?? '');
        $confirmPass = (string)($_POST['confirm_password'] ?? '');

        if ($fname === '' || $lname === '' || $username === '' || $newPassword === '' || $confirmPass === '') {
            $this->json(['status' => 'error', 'message' => 'All fields are required.']);
        }

        if (!$this->isStrongPassword($newPassword)) {
            $this->json([
                'status'  => 'error',
                'message' => 'New password is not strong enough. It must be at least 8 characters and include uppercase, lowercase, a number, and a special symbol.'
            ]);
        }

        if ($newPassword !== $confirmPass) {
            $this->json(['status' => 'error', 'message' => 'Passwords do not match.']);
        }

        $stmt = $this->pdo->prepare("
            SELECT user_id, fname, lname, username,
                   COALESCE(TIMESTAMPDIFF(SECOND, NOW(), password_reset_expires_at), 0) AS seconds_left
            FROM user_accounts_tbl
            WHERE LOWER(TRIM(username)) = LOWER(TRIM(?))
            LIMIT 1
        ");
        $stmt->execute([$username]);
        $user = $stmt->fetch();

        if (!$user) {
            $this->recordLog(null, null, 'FORGOT_PASSWORD', 'FAILED', "No account match for username: {$username}");
            $this->json([
                'status'  => 'error',
                'message' => 'No active citizen account was found matching that username.'
            ]);
        }

        if (!$this->matchesName($fname, (string)$user['fname']) || !$this->matchesName($lname, (string)$user['lname'])) {
            $this->recordLog((int)$user['user_id'], 'USER', 'FORGOT_PASSWORD', 'FAILED', "Name verification failed for username: {$user['username']}");
            $this->json([
                'status'  => 'error',
                'message' => 'The first name or last name provided does not match the account records for this username.'
            ]);
        }

        $uid = (int)$user['user_id'];

        if ((int)$user['seconds_left'] <= 0) {
            $this->recordLog($uid, 'USER', 'FORGOT_PASSWORD', 'DENIED', "Reset not permitted or expired for: {$user['username']}");
            $this->json([
                'status'  => 'error',
                'message' => 'Password reset is not permitted or your 10-minute window has expired. Please contact a manager.'
            ]);
        }

        $hash = password_hash(trim($newPassword), PASSWORD_BCRYPT);
        $this->pdo->beginTransaction();
        try {
            $upd = $this->pdo->prepare("
                UPDATE user_accounts_tbl
                SET password = ?, password_reset_expires_at = NULL
                WHERE user_id = ?
                  AND password_reset_expires_at IS NOT NULL
                  AND password_reset_expires_at > NOW()
            ");
            $upd->execute([$hash, $uid]);

            if ($upd->rowCount() !== 1) {
                throw new RuntimeException('Your 10-minute reset window expired or was already used.');
            }

            $this->pdo->prepare("
                UPDATE user_sessions_tbl
                SET is_logged_in = 0, session_token = NULL
                WHERE user_id = ?
            ")->execute([$uid]);

            $this->pdo->prepare("
                INSERT INTO user_notifications_tbl (user_id, title, message, is_read, created_at)
                VALUES (?, 'Password Reset Successful', 'Your password was updated via the Forgot Password page.', 0, NOW())
            ")->execute([$uid]);

            $this->pdo->commit();

            $this->recordLog($uid, 'USER', 'FORGOT_PASSWORD', 'SUCCESS', "Password reset completed for: {$user['username']}");
            $this->json([
                'status'  => 'success',
                'message' => 'Password updated successfully! You may now sign in with your new password.'
            ]);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->recordLog($uid, 'USER', 'FORGOT_PASSWORD', 'FAILED', $e->getMessage());
            $this->json(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function processUserSession(array $userRow): void {
        $uid = (int)$userRow['user_id'];
        $sessStmt = $this->pdo->prepare("
            SELECT session_id, session_token, (is_logged_in = 1 AND TIMESTAMPDIFF(SECOND, last_active, NOW()) < 1800) AS session_active 
            FROM user_sessions_tbl WHERE user_id = ? LIMIT 1
        ");
        $sessStmt->execute([$uid]);
        $session = $sessStmt->fetch();

        $incomingDeviceToken = trim((string)($_COOKIE['pwdb_user_token'] ?? ''));
        $isSameDevice = false;

        if ($session && !empty($session['session_active']) && $incomingDeviceToken !== '' && !empty($session['session_token'])) {
            if (hash_equals((string)$session['session_token'], $incomingDeviceToken)) {
                $isSameDevice = true;
            }
        }

        if (!empty($session['session_active']) && !$isSameDevice) {
            $this->recordLog($uid, 'USER', 'LOGIN', 'CONFLICT', "Session conflict for user ID: {$uid} (different device)");
            $this->json([
                'status'  => 'session_conflict',
                'message' => 'Your account is currently logged into another device. Please logout of that device first!'
            ]);
        }

        $token = bin2hex(random_bytes(32));
        $sql = $session
            ? "UPDATE user_sessions_tbl SET is_logged_in = 1, session_token = ?, last_active = NOW() WHERE user_id = ?"
            : "INSERT INTO user_sessions_tbl (session_token, user_id, is_logged_in, last_active) VALUES (?, ?, 1, NOW())";
        $this->pdo->prepare($sql)->execute([$token, $uid]);

        $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        setcookie('pwdb_user_token', $token, [
            'expires'  => time() + 2592000,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isSecure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);

        $logNote = $isSameDevice ? 'User logged in (reconnected from same device)' : 'User logged in';
        $this->recordLog($uid, 'USER', 'LOGIN', 'SUCCESS', $logNote);

        session_regenerate_id(true);
        $_SESSION['role']          = 'user';
        $_SESSION['user_id']       = $uid;
        $_SESSION['username']      = $userRow['username'];
        $_SESSION['session_token'] = $token;

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }

        $this->json(['status' => 'redirect', 'url' => 'user_page.php']);
    }

    private function checkAccountState(string $sql, array $params, string $messagePrefix, bool $appendValue = true): void {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        if ($row = $stmt->fetch()) {
            $detail = $appendValue ? ($row['reason'] ?? '') : '';
            $this->recordLog(null, null, 'LOGIN', 'FAILED', $messagePrefix . $detail);
            $this->json(['status' => 'error', 'message' => $messagePrefix . $detail]);
        }
    }

    private function logClick(): void {
        $element = trim((string)($_POST['element_name'] ?? 'Unknown'));
        $accId   = $_SESSION['user_id'] ?? $_SESSION['manager_id'] ?? $_SESSION['super_admin_id'] ?? null;
        $accType = isset($_SESSION['role']) ? strtoupper((string)$_SESSION['role']) : null;
        $this->recordLog($accId, $accType, 'CLICK', 'SUCCESS', "Clicked: {$element}");
        $this->json(['status' => 'ok']);
    }

    private function json(array $data): void {
        echo json_encode($data);
        exit;
    }
}

(new AuthHandler($pdo))->handle();