<?php
// manager_auth.php
ini_set('session.gc_maxlifetime', '2592000');
session_name('PWDB_MGR_SESSID');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class ManagerAuth {
    private PDO $pdo;
    private const SESSION_LIFETIME = 2592000;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function handle(): void {
        header('Content-Type: application/json; charset=UTF-8');
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
            $this->json(['status' => 'error', 'message' => 'POST method required.']);
        }

        $action = trim((string)($_POST['action'] ?? 'login'));

        try {
            switch ($action) {
                case 'forgot_password':
                    $this->forgotPassword();
                    break;
                case 'login':
                    $this->authenticate();
                    break;
                default:
                    $this->json(['status' => 'error', 'message' => 'Invalid action.']);
            }
        } catch (Throwable $e) {
            error_log("Manager auth dispatch error: " . $e->getMessage());
            $this->json(['status' => 'error', 'message' => 'Authentication service error. Please try again.']);
        }
    }

    private function authenticate(): void {
        $user       = trim((string)($_POST['username'] ?? ''));
        $pass       = (string)($_POST['password'] ?? '');
        $forceLogin = (($_POST['force_login'] ?? '') === '1');

        if ($user === '' || $pass === '') {
            $this->json(['status' => 'error', 'message' => 'Credentials required.']);
        }

        try {
            // 1. Dummy Bootstrap Account (only permitted if explicitly enabled by Super Admin, or before Super Admin is initialized)
            if ($user === 'admin_setup' && $pass === 'setup123') {
                $mgrCount = (int)$this->pdo->query("SELECT COUNT(*) FROM manager_accounts_tbl")->fetchColumn();
                $dummyStmt = $this->pdo->query("SELECT setting_value FROM system_settings_tbl WHERE setting_key = 'allow_dummy_account'");
                $isEnabled = ($dummyStmt->fetchColumn() === '1');

                $saStmt = $this->pdo->query("SELECT setting_value FROM system_settings_tbl WHERE setting_key = 'super_admin_initialized'");
                $saInitialized = ($saStmt->fetchColumn() === '1');

                if ($isEnabled || ($mgrCount === 0 && !$saInitialized)) {
                    $this->processManagerSession(0, 'admin_setup', $forceLogin, true);
                }

                $this->recordLog(null, 'MANAGER', 'LOGIN', 'FAILED', 'Dummy bootstrap login attempted while disabled');
                $this->json(['status' => 'error', 'message' => 'Dummy account is disabled. Please contact the Super Admin.']);
            }

            // 2. Standard Manager Login (normalized case-insensitive lookup)
            $stmt = $this->pdo->prepare("
                SELECT * FROM manager_accounts_tbl 
                WHERE LOWER(TRIM(username)) = LOWER(TRIM(?)) 
                LIMIT 1
            ");
            $stmt->execute([$user]);
            $mgr = $stmt->fetch();

            if ($mgr && (password_verify($pass, (string)$mgr['password']) || password_verify(trim($pass), (string)$mgr['password']))) {
                $mgrId = (int)$mgr['manager_id'];
                $this->processManagerSession($mgrId, (string)$mgr['username'], $forceLogin, false);
            }

            // 3. Deactivated Manager Check
            $deactStmt = $this->pdo->prepare("
                SELECT reason
                FROM deactivated_managers_tbl
                WHERE LOWER(TRIM(username)) = LOWER(TRIM(?))
                ORDER BY deactivated_at DESC
                LIMIT 1
            ");
            $deactStmt->execute([$user]);
            if ($deactRow = $deactStmt->fetch()) {
                $reason = $deactRow['reason'] ?: 'Deactivated by Super Admin.';
                $this->recordLog(null, 'MANAGER', 'LOGIN', 'FAILED', "Deactivated manager login attempt: {$user}");
                $this->json([
                    'status'  => 'error',
                    'message' => "Access Denied: Your manager account has been deactivated. Reason: {$reason} Please contact the Super Admin."
                ]);
            }

            $this->recordLog(null, 'MANAGER', 'LOGIN', 'FAILED', "Invalid manager credentials for: {$user}");
            $this->json(['status' => 'error', 'message' => 'Invalid manager credentials.']);
        } catch (Throwable $e) {
            error_log("Manager auth error: " . $e->getMessage());
            $this->json(['status' => 'error', 'message' => 'Authentication service error. Please try again.']);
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

        // Substring / multi-word prefix matching (e.g. "Juan" matching "Juan Carlos")
        if (strpos($normStored, $normInput) !== false || strpos($normInput, $normStored) !== false) {
            return true;
        }

        return false;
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

        if (strtolower($username) === 'admin_setup') {
            $this->json(['status' => 'error', 'message' => 'Password reset is not available for the bootstrap account.']);
        }

        if (!$this->isStrongPassword($newPassword)) {
            $this->json([
                'status'  => 'error',
                'message' => 'Password is not strong enough. It must be at least 8 characters and contain uppercase, lowercase, a digit, and a special character.'
            ]);
        }

        if ($newPassword !== $confirmPass) {
            $this->json(['status' => 'error', 'message' => 'Passwords do not match.']);
        }

        try {
            // Step 1: Resolve account strictly by username first
            $stmt = $this->pdo->prepare("
                SELECT manager_id, fname, lname, username,
                       COALESCE(TIMESTAMPDIFF(SECOND, NOW(), password_reset_expires_at), 0) AS seconds_left
                FROM manager_accounts_tbl
                WHERE LOWER(TRIM(username)) = LOWER(TRIM(?))
                LIMIT 1
            ");
            $stmt->execute([$username]);
            $mgr = $stmt->fetch();

            if (!$mgr) {
                $this->recordLog(null, 'MANAGER', 'FORGOT_PASSWORD', 'FAILED', "No manager account match for username: {$username}");
                $this->json([
                    'status'  => 'error',
                    'message' => 'No active manager account was found matching that username.'
                ]);
            }

            // Step 2: Validate First and Last Name with normalized matching
            if (!$this->matchesName($fname, (string)$mgr['fname']) || !$this->matchesName($lname, (string)$mgr['lname'])) {
                $this->recordLog((int)$mgr['manager_id'], 'MANAGER', 'FORGOT_PASSWORD', 'FAILED', "Name verification failed for manager: {$mgr['username']}");
                $this->json([
                    'status'  => 'error',
                    'message' => 'The first name or last name provided does not match the account records for this username.'
                ]);
            }

            $mgrId = (int)$mgr['manager_id'];

            // Step 3: Validate 10-minute reset authorization window
            if ((int)$mgr['seconds_left'] <= 0) {
                $this->recordLog($mgrId, 'MANAGER', 'FORGOT_PASSWORD', 'DENIED', "Reset not permitted or expired for manager: {$mgr['username']}");
                $this->json([
                    'status'  => 'error',
                    'message' => 'Password reset is not permitted or your 10-minute window has expired. Please contact the Super Admin.'
                ]);
            }

            $hash = password_hash($newPassword, PASSWORD_BCRYPT);
            $this->pdo->beginTransaction();

            $upd = $this->pdo->prepare("
                UPDATE manager_accounts_tbl
                SET password = ?, password_reset_expires_at = NULL
                WHERE manager_id = ?
                  AND password_reset_expires_at IS NOT NULL
                  AND password_reset_expires_at > NOW()
            ");
            $upd->execute([$hash, $mgrId]);

            if ($upd->rowCount() !== 1) {
                throw new RuntimeException('Your 10-minute reset window expired or was already used.');
            }

            $this->pdo->prepare("
                UPDATE manager_sessions_tbl
                SET is_logged_in = 0, session_token = NULL
                WHERE manager_id = ?
            ")->execute([$mgrId]);

            $this->pdo->commit();

            $this->recordLog($mgrId, 'MANAGER', 'FORGOT_PASSWORD', 'SUCCESS', "Manager password reset completed for: {$mgr['username']}");
            $this->json([
                'status'  => 'success',
                'message' => 'Password updated successfully! You may now sign in with your new password.'
            ]);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            error_log("Manager forgot password error: " . $e->getMessage());
            $this->recordLog(null, 'MANAGER', 'FORGOT_PASSWORD', 'FAILED', $e->getMessage());
            $this->json(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function processManagerSession(int $id, string $username, bool $forceLogin, bool $isBootstrap): void {
        $sessStmt = $this->pdo->prepare("
            SELECT session_id, session_token,
                   (is_logged_in = 1 AND TIMESTAMPDIFF(SECOND, last_active, NOW()) < 1800) AS session_active
            FROM manager_sessions_tbl
            WHERE manager_id = ?
            LIMIT 1
        ");
        $sessStmt->execute([$id]);
        $existing = $sessStmt->fetch();

        $incomingToken = trim((string)($_COOKIE['pwdb_mgr_token'] ?? ''));
        $isSameDevice  = false;

        if ($existing && !empty($existing['session_active']) && $incomingToken !== '' && !empty($existing['session_token'])) {
            if (hash_equals((string)$existing['session_token'], $incomingToken)) {
                $isSameDevice = true;
            }
        }

        if (!empty($existing['session_active']) && !$isSameDevice && !$forceLogin) {
            $this->recordLog($id, 'MANAGER', 'LOGIN', 'CONFLICT', "Manager session conflict for ID: {$id}");
            $this->json([
                'status'  => 'session_conflict',
                'message' => 'This manager account is currently active on another device or browser. Wait for it to log out, or force sign in to end that session.'
            ]);
        }

        $this->setSession($id, $username);

        $prefix = $isBootstrap ? 'Dummy bootstrap manager logged in' : 'Manager logged in';
        if ($isSameDevice) {
            $detail = "{$prefix} (reconnected from same device)";
        } elseif ($forceLogin && !empty($existing['session_active'])) {
            $detail = "{$prefix} (forced session takeover)";
        } else {
            $detail = $prefix;
        }

        $this->recordLog($id, 'MANAGER', 'LOGIN', 'SUCCESS', $detail);
        $this->json(['status' => 'redirect', 'url' => 'manager_page.php']);
    }

    private function setSession(int $id, string $username): void {
        $token = bin2hex(random_bytes(32));

        $stmt = $this->pdo->prepare("
            INSERT INTO manager_sessions_tbl (manager_id, is_logged_in, session_token, last_active)
            VALUES (?, 1, ?, NOW())
            ON DUPLICATE KEY UPDATE is_logged_in = 1, session_token = VALUES(session_token), last_active = NOW()
        ");
        $stmt->execute([$id, $token]);

        $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        setcookie('pwdb_mgr_token', $token, [
            'expires'  => time() + self::SESSION_LIFETIME,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isSecure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);

        session_regenerate_id(true);
        $_SESSION['role']          = 'manager';
        $_SESSION['manager_id']    = $id;
        $_SESSION['username']      = $username;
        $_SESSION['session_token'] = $token;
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
            error_log("Manager auth logging error: " . $e->getMessage());
        }
    }

    private function json(array $data): void {
        echo json_encode($data);
        exit;
    }
}

(new ManagerAuth($pdo))->handle();