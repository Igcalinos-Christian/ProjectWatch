<?php
// logout.php
require_once 'db.php';

class LogoutController {
    private PDO $pdo;
    private const SUPER_ADMIN_SESSION_NAME = 'PWDB_SADMIN_SESSID';
    private const MANAGER_SESSION_NAME     = 'PWDB_MGR_SESSID';
    private const SESSION_LIFETIME         = 2592000;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function execute(): void {
        $scope = $this->resolveScope();

        if ($scope === 'super_admin') {
            $this->logoutSuperAdmin();
            header("Location: super_admin_login.php");
            exit;
        }

        if ($scope === 'manager') {
            $this->logoutManager();
            header("Location: manager_login.php");
            exit;
        }

        $this->logoutUser();
        header("Location: index.php");
        exit;
    }

    private function contains(string $haystack, string $needle): bool {
        return $needle !== '' && strpos($haystack, $needle) !== false;
    }

    private function resolveScope(): string {
        $param = trim((string)($_GET['scope'] ?? $_GET['role'] ?? ''));
        if (in_array($param, ['super_admin', 'manager', 'user'], true)) {
            return $param;
        }

        $referer = (string)($_SERVER['HTTP_REFERER'] ?? '');
        if ($this->contains($referer, 'super_admin_page.php') || $this->contains($referer, 'super_admin_login.php')) {
            return 'super_admin';
        }
        if ($this->contains($referer, 'manager_page.php') || $this->contains($referer, 'manager_login.php')) {
            return 'manager';
        }
        if ($this->contains($referer, 'user_page.php') || $this->contains($referer, 'index.php')) {
            return 'user';
        }

        if (!empty($_COOKIE[self::SUPER_ADMIN_SESSION_NAME]) && empty($_COOKIE[self::MANAGER_SESSION_NAME]) && empty($_COOKIE['PHPSESSID'])) {
            return 'super_admin';
        }
        if (!empty($_COOKIE[self::MANAGER_SESSION_NAME]) && empty($_COOKIE['PHPSESSID'])) {
            return 'manager';
        }

        return 'user';
    }

    private function logoutSuperAdmin(): void {
        session_name(self::SUPER_ADMIN_SESSION_NAME);
        session_start([
            'cookie_lifetime' => self::SESSION_LIFETIME,
            'cookie_httponly' => true,
            'cookie_samesite' => 'Lax'
        ]);

        $saId = null;
        if (isset($_SESSION['super_admin_id']) && ($_SESSION['role'] ?? '') === 'super_admin') {
            $saId = (int)$_SESSION['super_admin_id'];
        }

        $deviceToken = trim((string)($_COOKIE['pwdb_sadmin_token'] ?? ''));

        if ($saId !== null) {
            try {
                $stmt = $this->pdo->prepare("UPDATE super_admin_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE super_admin_id = ?");
                $stmt->execute([$saId]);
            } catch (Throwable $e) {
                error_log("Super Admin logout error: " . $e->getMessage());
            }
        } elseif ($deviceToken !== '') {
            try {
                $stmt = $this->pdo->prepare("UPDATE super_admin_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE session_token = ?");
                $stmt->execute([$deviceToken]);
            } catch (Throwable $e) {
                error_log("Super Admin token logout error: " . $e->getMessage());
            }
        }

        $this->expireCookie('pwdb_sadmin_token');
        $this->destroyCurrentSession();
    }

    private function logoutUser(): void {
        session_start([
            'cookie_lifetime' => self::SESSION_LIFETIME,
            'cookie_httponly' => true,
            'cookie_samesite' => 'Lax'
        ]);

        $userId = 0;
        if (!empty($_SESSION['user_id']) && ($_SESSION['role'] ?? '') === 'user') {
            $userId = (int)$_SESSION['user_id'];
        }

        $deviceToken = trim((string)($_COOKIE['pwdb_user_token'] ?? ''));

        if ($userId > 0) {
            try {
                $stmt = $this->pdo->prepare("UPDATE user_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE user_id = ?");
                $stmt->execute([$userId]);
            } catch (Throwable $e) {
                error_log("User logout error: " . $e->getMessage());
            }
        } elseif ($deviceToken !== '') {
            try {
                $stmt = $this->pdo->prepare("UPDATE user_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE session_token = ?");
                $stmt->execute([$deviceToken]);
            } catch (Throwable $e) {
                error_log("User token logout error: " . $e->getMessage());
            }
        }

        $this->expireCookie('pwdb_user_token');
        $this->destroyCurrentSession();
    }

    private function logoutManager(): void {
        session_name(self::MANAGER_SESSION_NAME);
        session_start([
            'cookie_lifetime' => self::SESSION_LIFETIME,
            'cookie_httponly' => true,
            'cookie_samesite' => 'Lax'
        ]);

        $managerId = null;
        if (isset($_SESSION['manager_id']) && ($_SESSION['role'] ?? '') === 'manager') {
            $managerId = (int)$_SESSION['manager_id'];
        }

        $deviceToken = trim((string)($_COOKIE['pwdb_mgr_token'] ?? ''));

        if ($managerId !== null) {
            try {
                $stmt = $this->pdo->prepare("UPDATE manager_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE manager_id = ?");
                $stmt->execute([$managerId]);
            } catch (Throwable $e) {
                error_log("Manager logout error: " . $e->getMessage());
            }
        } elseif ($deviceToken !== '') {
            try {
                $stmt = $this->pdo->prepare("UPDATE manager_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE session_token = ?");
                $stmt->execute([$deviceToken]);
            } catch (Throwable $e) {
                error_log("Manager token logout error: " . $e->getMessage());
            }
        }

        $this->expireCookie('pwdb_mgr_token');
        $this->destroyCurrentSession();
    }

    private function destroyCurrentSession(): void {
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

    private function expireCookie(string $name): void {
        $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        setcookie($name, '', [
            'expires'  => time() - 86400,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isSecure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
    }
}

(new LogoutController($pdo))->execute();