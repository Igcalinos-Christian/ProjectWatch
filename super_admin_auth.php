<?php
// super_admin_auth.php
ini_set('session.gc_maxlifetime', '2592000');
session_name('PWDB_SADMIN_SESSID');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class SuperAdminAuth {
    private PDO $pdo;
    private const SESSION_LIFETIME = 2592000;
    private const IDLE_CONFLICT_SECONDS = 1800;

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
                case 'init_super_admin':
                    $this->initializeSuperAdmin();
                    break;
                case 'login':
                    $this->login();
                    break;
                default:
                    $this->json(['status' => 'error', 'message' => 'Invalid action.']);
            }
        } catch (Throwable $e) {
            error_log('Super Admin handler error: ' . $e->getMessage());
            $this->json(['status' => 'error', 'message' => 'Authentication service error. Please try again.']);
        }
    }

    private function initializeSuperAdmin(): void {
        $fname       = trim((string)($_POST['fname'] ?? ''));
        $lname       = trim((string)($_POST['lname'] ?? ''));
        $username    = trim((string)($_POST['username'] ?? ''));
        $password    = trim((string)($_POST['password'] ?? ''));
        $confirmPass = trim((string)($_POST['confirm_password'] ?? ''));

        if ($fname === '' || $lname === '' || $username === '' || $password === '' || $confirmPass === '') {
            $this->json(['status' => 'error', 'message' => 'All setup fields are required.']);
        }

        if (strlen($password) < 8) {
            $this->json(['status' => 'error', 'message' => 'Password must be at least 8 characters long.']);
        }

        if ($password !== $confirmPass) {
            $this->json(['status' => 'error', 'message' => 'Passwords do not match.']);
        }

        if (strtolower($username) === 'admin_setup') {
            $this->json(['status' => 'error', 'message' => 'That username is reserved.']);
        }

        try {
            $this->pdo->beginTransaction();

            $count = (int)$this->pdo->query("SELECT COUNT(*) FROM super_admin_accounts_tbl FOR UPDATE")->fetchColumn();
            if ($count > 0) {
                $this->pdo->rollBack();
                $this->json(['status' => 'error', 'message' => 'Super Admin is already initialized. Please sign in.']);
            }

            $tablesToCheck = [
                'user_accounts_tbl'         => 'user_id',
                'manager_accounts_tbl'      => 'manager_id',
                'pending_registrations_tbl' => 'id',
                'deactivated_accounts_tbl'  => 'id',
                'deactivated_managers_tbl'  => 'id'
            ];

            foreach ($tablesToCheck as $tbl => $col) {
                $chk = $this->pdo->prepare("SELECT {$col} FROM {$tbl} WHERE username = ? LIMIT 1");
                $chk->execute([$username]);
                if ($chk->fetch()) {
                    $this->pdo->rollBack();
                    $this->json(['status' => 'error', 'message' => 'That username is already in use by another account.']);
                }
            }

            $hash = password_hash($password, PASSWORD_BCRYPT);
            $ins = $this->pdo->prepare("
                INSERT INTO super_admin_accounts_tbl (fname, lname, username, password, created_at)
                VALUES (?, ?, ?, ?, NOW())
            ");
            $ins->execute([$fname, $lname, $username, $hash]);
            $saId = (int)$this->pdo->lastInsertId();

            $settingStmt = $this->pdo->prepare("
                INSERT INTO system_settings_tbl (setting_key, setting_value)
                VALUES (?, ?)
                ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)
            ");
            $settingStmt->execute(['super_admin_initialized', '1']);
            $settingStmt->execute(['allow_dummy_account', '0']);

            $this->pdo->commit();

            $this->setSession($saId, $username);
            $this->recordLog($saId, 'SUPER_ADMIN', 'INIT_SETUP', 'SUCCESS', "Super Admin initialized: {$username}");

            $this->json(['status' => 'redirect', 'url' => 'super_admin_page.php']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            error_log("Super Admin init error: " . $e->getMessage());
            $this->json(['status' => 'error', 'message' => 'Failed to initialize Super Admin account.']);
        }
    }

    private function login(): void {
        $user       = trim((string)($_POST['username'] ?? ''));
        $pass       = trim((string)($_POST['password'] ?? ''));
        $forceLogin = (($_POST['force_login'] ?? '') === '1');

        if ($user === '' || $pass === '') {
            $this->json(['status' => 'error', 'message' => 'Username and password are required.']);
        }

        try {
            $stmt = $this->pdo->prepare("SELECT * FROM super_admin_accounts_tbl WHERE username = ? LIMIT 1");
            $stmt->execute([$user]);
            $sa = $stmt->fetch();

            if (!$sa || !password_verify($pass, (string)$sa['password'])) {
                $this->recordLog(null, 'SUPER_ADMIN', 'LOGIN', 'FAILED', "Invalid Super Admin credentials for: {$user}");
                $this->json(['status' => 'error', 'message' => 'Invalid Super Admin credentials.']);
            }

            $saId = (int)$sa['super_admin_id'];
            $this->processSession($saId, (string)$sa['username'], $forceLogin);
        } catch (Throwable $e) {
            error_log("Super Admin auth error: " . $e->getMessage());
            $this->json(['status' => 'error', 'message' => 'Authentication service error. Please try again.']);
        }
    }

    private function processSession(int $saId, string $username, bool $forceLogin): void {
        $sessStmt = $this->pdo->prepare("
            SELECT session_id, session_token,
                   (is_logged_in = 1 AND TIMESTAMPDIFF(SECOND, last_active, NOW()) < ?) AS session_active
            FROM super_admin_sessions_tbl
            WHERE super_admin_id = ?
            LIMIT 1
        ");
        $sessStmt->execute([self::IDLE_CONFLICT_SECONDS, $saId]);
        $existing = $sessStmt->fetch();

        $incomingToken = trim((string)($_COOKIE['pwdb_sadmin_token'] ?? ''));
        $isSameDevice  = false;

        if ($existing && !empty($existing['session_active']) && $incomingToken !== '' && !empty($existing['session_token'])) {
            if (hash_equals((string)$existing['session_token'], $incomingToken)) {
                $isSameDevice = true;
            }
        }

        if (!empty($existing['session_active']) && !$isSameDevice && !$forceLogin) {
            $this->recordLog($saId, 'SUPER_ADMIN', 'LOGIN', 'CONFLICT', "Super Admin session conflict for ID: {$saId}");
            $this->json([
                'status'  => 'session_conflict',
                'message' => 'This Super Admin account is currently active on another device or browser. Force sign in to terminate the other session.'
            ]);
        }

        $this->setSession($saId, $username);

        if ($isSameDevice) {
            $detail = 'Super Admin logged in (reconnected from same device)';
        } elseif ($forceLogin && !empty($existing['session_active'])) {
            $detail = 'Super Admin logged in (forced session takeover)';
        } else {
            $detail = 'Super Admin logged in';
        }

        $this->recordLog($saId, 'SUPER_ADMIN', 'LOGIN', 'SUCCESS', $detail);
        $this->json(['status' => 'redirect', 'url' => 'super_admin_page.php']);
    }

    private function setSession(int $saId, string $username): void {
        $token = bin2hex(random_bytes(32));

        $stmt = $this->pdo->prepare("
            INSERT INTO super_admin_sessions_tbl (super_admin_id, is_logged_in, session_token, last_active)
            VALUES (?, 1, ?, NOW())
            ON DUPLICATE KEY UPDATE is_logged_in = 1, session_token = VALUES(session_token), last_active = NOW()
        ");
        $stmt->execute([$saId, $token]);

        $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        setcookie('pwdb_sadmin_token', $token, [
            'expires'  => time() + self::SESSION_LIFETIME,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isSecure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);

        session_regenerate_id(true);
        $_SESSION['role']           = 'super_admin';
        $_SESSION['super_admin_id'] = $saId;
        $_SESSION['username']       = $username;
        $_SESSION['session_token']  = $token;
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
            error_log("Super Admin auth logging error: " . $e->getMessage());
        }
    }

    private function json(array $data): void {
        echo json_encode($data);
        exit;
    }
}

(new SuperAdminAuth($pdo))->handle();