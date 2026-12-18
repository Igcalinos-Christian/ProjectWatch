<?php
// super_admin_login.php
ini_set('session.gc_maxlifetime', '2592000');
session_name('PWDB_SADMIN_SESSID');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class SuperAdminLoginGate {
    private PDO $pdo;
    private bool $needsSetup = false;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function handleGate(): void {
        $hasSessionData = isset($_SESSION['role'], $_SESSION['super_admin_id'], $_SESSION['session_token'])
                          && $_SESSION['role'] === 'super_admin';

        if ($hasSessionData) {
            try {
                $stmt = $this->pdo->prepare("
                    SELECT s.is_logged_in, s.session_token
                    FROM super_admin_sessions_tbl s
                    JOIN super_admin_accounts_tbl a ON s.super_admin_id = a.super_admin_id
                    WHERE s.super_admin_id = ?
                    LIMIT 1
                ");
                $stmt->execute([(int)$_SESSION['super_admin_id']]);
                $sess = $stmt->fetch();

                if ($sess && (int)$sess['is_logged_in'] === 1 && hash_equals((string)$sess['session_token'], (string)$_SESSION['session_token'])) {
                    $this->pdo->prepare("UPDATE super_admin_sessions_tbl SET last_active = NOW() WHERE super_admin_id = ?")
                              ->execute([(int)$_SESSION['super_admin_id']]);
                    header("Location: super_admin_page.php");
                    exit;
                }
            } catch (Throwable $e) {
                error_log("Super Admin session check error: " . $e->getMessage());
            }
        }

        $deviceToken = trim((string)($_COOKIE['pwdb_sadmin_token'] ?? ''));
        if ($deviceToken !== '') {
            try {
                $tokenStmt = $this->pdo->prepare("
                    SELECT s.super_admin_id, s.session_token, a.username
                    FROM super_admin_sessions_tbl s
                    JOIN super_admin_accounts_tbl a ON s.super_admin_id = a.super_admin_id
                    WHERE s.session_token = ?
                      AND s.is_logged_in = 1
                      AND TIMESTAMPDIFF(SECOND, s.last_active, NOW()) < 2592000
                    LIMIT 1
                ");
                $tokenStmt->execute([$deviceToken]);
                $recovered = $tokenStmt->fetch();

                if ($recovered) {
                    $saId = (int)$recovered['super_admin_id'];
                    session_regenerate_id(true);
                    $_SESSION['role']           = 'super_admin';
                    $_SESSION['super_admin_id'] = $saId;
                    $_SESSION['username']       = (string)$recovered['username'];
                    $_SESSION['session_token']  = (string)$recovered['session_token'];

                    $this->pdo->prepare("UPDATE super_admin_sessions_tbl SET last_active = NOW() WHERE super_admin_id = ?")
                              ->execute([$saId]);
                    header("Location: super_admin_page.php");
                    exit;
                }
            } catch (Throwable $e) {
                error_log("Super Admin token recovery error: " . $e->getMessage());
            }

            $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
            setcookie('pwdb_sadmin_token', '', [
                'expires'  => time() - 86400,
                'path'     => '/',
                'domain'   => '',
                'secure'   => $isSecure,
                'httponly' => true,
                'samesite' => 'Lax'
            ]);
        }

        if (isset($_SESSION['role']) && $_SESSION['role'] === 'super_admin') {
            $_SESSION = [];
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_unset();
                session_destroy();
            }
        }

        try {
            $count = (int)$this->pdo->query("SELECT COUNT(*) FROM super_admin_accounts_tbl")->fetchColumn();
            $this->needsSetup = ($count === 0);
        } catch (Throwable $e) {
            error_log("Super Admin setup check error: " . $e->getMessage());
        }
    }

    public function needsInitialSetup(): bool {
        return $this->needsSetup;
    }
}

$gate = new SuperAdminLoginGate($pdo);
$gate->handleGate();
$needsSetup = $gate->needsInitialSetup();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PWDB Portal | Super Admin <?= $needsSetup ? 'Setup' : 'Login' ?></title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        body { background: #090d16; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 20px; }
        .card { background: #fff; width: 100%; max-width: 420px; border-radius: 12px; box-shadow: 0 16px 40px rgba(0,0,0,0.6); padding: 30px; border-top: 4px solid #b91c1c; }
        .brand { text-align: center; margin-bottom: 24px; }
        .brand h2 { color: #0f172a; margin-bottom: 6px; font-size: 24px; }
        .brand span { background: #b91c1c; color: #fff; font-size: 11px; padding: 3px 8px; border-radius: 4px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.4px; }
        .setup-note { font-size: 12px; color: #475569; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px 12px; margin-bottom: 16px; line-height: 1.45; }
        .form-group { margin-bottom: 14px; }
        label { display: block; font-size: 12px; font-weight: 700; color: #334155; margin-bottom: 5px; text-transform: uppercase; letter-spacing: 0.3px; }
        input { width: 100%; padding: 11px 12px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 14px; }
        input:focus { outline: none; border-color: #b91c1c; box-shadow: 0 0 0 3px rgba(185,28,28,0.12); }

        .pw-field-wrap { position: relative; display: flex; align-items: center; }
        .pw-field-wrap input { padding-right: 64px; }
        .pw-toggle-btn {
            position: absolute;
            right: 8px;
            background: #f1f5f9;
            border: 1px solid #cbd5e1;
            color: #334155;
            border-radius: 4px;
            padding: 5px 9px;
            font-size: 11px;
            font-weight: 700;
            cursor: pointer;
            user-select: none;
            line-height: 1.1;
            transition: 0.15s;
        }
        .pw-toggle-btn:hover { background: #e2e8f0; color: #0f172a; }

        .btn-primary { width: 100%; padding: 12px; background: #b91c1c; color: #fff; border: none; border-radius: 6px; font-size: 14px; font-weight: 700; cursor: pointer; transition: 0.2s; margin-top: 8px; }
        .btn-primary:hover { background: #991b1b; }
        .btn-primary:disabled { opacity: 0.65; cursor: not-allowed; }
        .btn-warning { width: 100%; padding: 10px; background: #d97706; color: #fff; border: none; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; transition: 0.2s; margin-top: 8px; }
        .btn-warning:hover { background: #b45309; }
        .alert { display: none; padding: 12px; border-radius: 6px; margin-bottom: 15px; font-size: 13px; text-align: center; background: #fee2e2; color: #991b1b; border: 1px solid #fecaca; line-height: 1.4; }
        .alert.warning { background: #fef3c7; color: #b45309; border-color: #fde68a; }
        .footer-links { text-align: center; margin-top: 20px; font-size: 12px; display: flex; justify-content: space-between; align-items: center; border-top: 1px solid #e2e8f0; padding-top: 15px; }
        .footer-links a { color: #475569; text-decoration: none; font-weight: 600; }
        .footer-links a:hover { color: #b91c1c; text-decoration: underline; }
    </style>
</head>
<body>

<div class="card">
    <div class="brand">
        <h2>PWDB Portal</h2>
        <span>Super Admin Console</span>
    </div>

    <div id="alertBox" class="alert"></div>

    <?php if ($needsSetup): ?>
        <div class="setup-note">
            <strong>Initial System Setup:</strong> No Super Admin account exists yet. Create the primary Super Admin account below.
        </div>
        <form id="superAdminSetupForm" onsubmit="saAuth.submitSetup(event)">
            <input type="hidden" name="action" value="init_super_admin">
            <div class="form-group"><label>First Name</label><input type="text" name="fname" required></div>
            <div class="form-group"><label>Last Name</label><input type="text" name="lname" required></div>
            <div class="form-group"><label>Super Admin Username</label><input type="text" name="username" required autocomplete="off"></div>
            <div class="form-group">
                <label>Password (min. 8 chars)</label>
                <div class="pw-field-wrap">
                    <input type="password" name="password" id="saSetupPassword" minlength="8" required>
                    <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="saAuth.togglePasswordVisibility('saSetupPassword', this)">Show</button>
                </div>
            </div>
            <div class="form-group">
                <label>Confirm Password</label>
                <div class="pw-field-wrap">
                    <input type="password" name="confirm_password" id="saSetupConfirmPassword" minlength="8" required>
                    <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="saAuth.togglePasswordVisibility('saSetupConfirmPassword', this)">Show</button>
                </div>
            </div>
            <button type="submit" class="btn-primary" id="btnSetupSubmit">Initialize Super Admin</button>
        </form>
    <?php else: ?>
        <form id="superAdminLoginForm" onsubmit="saAuth.submitLogin(event, false)">
            <input type="hidden" name="action" value="login">
            <div class="form-group"><label>Super Admin Username</label><input type="text" name="username" required autocomplete="off"></div>
            <div class="form-group">
                <label>Password</label>
                <div class="pw-field-wrap">
                    <input type="password" name="password" id="saLoginPassword" required>
                    <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="saAuth.togglePasswordVisibility('saLoginPassword', this)">Show</button>
                </div>
            </div>
            <button type="submit" class="btn-primary" id="btnSaLogin">Secure Log In</button>
            <button type="button" class="btn-warning" id="btnForceLogin" style="display:none;" onclick="saAuth.forceLogin()">Force Log In (End Other Session)</button>
        </form>
    <?php endif; ?>

    <div class="footer-links">
        <a href="index.php">&larr; Citizen Portal</a>
        <a href="manager_login.php">Manager Portal &rarr;</a>
    </div>
</div>

<script>
class SuperAdminLoginController {
    constructor() {
        this.loginForm = document.getElementById('superAdminLoginForm');
        this.setupForm = document.getElementById('superAdminSetupForm');
        this.alertBox  = document.getElementById('alertBox');
        this.loginBtn  = document.getElementById('btnSaLogin');
        this.setupBtn  = document.getElementById('btnSetupSubmit');
        this.forceBtn  = document.getElementById('btnForceLogin');
    }

    togglePasswordVisibility(inputId, btnEl) {
        const input = document.getElementById(inputId);
        if (!input || !btnEl) return;
        const isHidden = input.type === 'password';
        input.type = isHidden ? 'text' : 'password';
        btnEl.textContent = isHidden ? 'Hide' : 'Show';
        btnEl.setAttribute('aria-pressed', isHidden ? 'true' : 'false');
    }

    showAlert(msg, isWarning = false) {
        this.alertBox.className = isWarning ? 'alert warning' : 'alert';
        this.alertBox.textContent = msg;
        this.alertBox.style.display = 'block';
    }

    clearAlert() {
        this.alertBox.style.display = 'none';
        this.alertBox.textContent = '';
    }

    async submitSetup(e) {
        e.preventDefault();
        this.clearAlert();
        const fd = new FormData(this.setupForm);
        if (fd.get('password') !== fd.get('confirm_password')) {
            this.showAlert('Passwords do not match.');
            return;
        }

        if (this.setupBtn) {
            this.setupBtn.disabled = true;
            this.setupBtn.textContent = 'Initializing...';
        }

        try {
            const res = await fetch('super_admin_auth.php', { method: 'POST', body: fd });
            const data = await res.json();
            if (data.status === 'redirect') {
                window.location.href = data.url;
                return;
            }
            this.showAlert(data.message || 'Setup failed.');
        } catch {
            this.showAlert('Connection error. Please try again.');
        }

        if (this.setupBtn) {
            this.setupBtn.disabled = false;
            this.setupBtn.textContent = 'Initialize Super Admin';
        }
    }

    async submitLogin(e, force = false) {
        if (e) e.preventDefault();
        this.clearAlert();
        if (this.forceBtn) this.forceBtn.style.display = 'none';

        if (this.loginBtn) {
            this.loginBtn.disabled = true;
            this.loginBtn.textContent = force ? 'Taking Over Session...' : 'Signing In...';
        }

        try {
            const fd = new FormData(this.loginForm);
            if (force) fd.append('force_login', '1');

            const res = await fetch('super_admin_auth.php', { method: 'POST', body: fd });
            const data = await res.json();

            if (data.status === 'redirect') {
                window.location.href = data.url;
                return;
            }

            if (data.status === 'session_conflict') {
                this.showAlert(data.message || 'Active session detected elsewhere.', true);
                if (this.forceBtn) this.forceBtn.style.display = 'block';
            } else {
                this.showAlert(data.message || 'Login failed.');
            }
        } catch {
            this.showAlert('Connection error. Please try again.');
        }

        if (this.loginBtn) {
            this.loginBtn.disabled = false;
            this.loginBtn.textContent = 'Secure Log In';
        }
    }

    forceLogin() {
        this.submitLogin(null, true);
    }
}
const saAuth = new SuperAdminLoginController();
</script>
</body>
</html>