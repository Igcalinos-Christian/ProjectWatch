<?php
// manager_login.php
ini_set('session.gc_maxlifetime', '2592000');
session_name('PWDB_MGR_SESSID');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class ManagerLoginGate {
    private PDO $pdo;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function handleGate(): void {
        // 1. Check existing in-memory PHP session
        $hasSessionData = isset($_SESSION['role'], $_SESSION['manager_id'], $_SESSION['session_token'])
                          && $_SESSION['role'] === 'manager';

        if ($hasSessionData) {
            try {
                $stmt = $this->pdo->prepare("SELECT is_logged_in, session_token FROM manager_sessions_tbl WHERE manager_id = ? LIMIT 1");
                $stmt->execute([(int)$_SESSION['manager_id']]);
                $sess = $stmt->fetch();

                if ($sess && (int)$sess['is_logged_in'] === 1 && hash_equals((string)$sess['session_token'], (string)$_SESSION['session_token'])) {
                    $this->pdo->prepare("UPDATE manager_sessions_tbl SET last_active = NOW() WHERE manager_id = ?")->execute([(int)$_SESSION['manager_id']]);
                    header("Location: manager_page.php");
                    exit;
                }
            } catch (Throwable $e) {
                error_log("Manager session check error: " . $e->getMessage());
            }
        }

        // 2. Recover session using persistent device cookie if PHP session was cleared/restarted
        $deviceToken = trim((string)($_COOKIE['pwdb_mgr_token'] ?? ''));
        if ($deviceToken !== '') {
            try {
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

                if ($recovered) {
                    $mgrId    = (int)$recovered['manager_id'];
                    $username = $mgrId === 0 ? 'admin_setup' : (string)($recovered['username'] ?? '');

                    if ($username !== '') {
                        session_regenerate_id(true);
                        $_SESSION['role']          = 'manager';
                        $_SESSION['manager_id']    = $mgrId;
                        $_SESSION['username']      = $username;
                        $_SESSION['session_token'] = $recovered['session_token'];

                        $this->pdo->prepare("UPDATE manager_sessions_tbl SET last_active = NOW() WHERE manager_id = ?")->execute([$mgrId]);
                        header("Location: manager_page.php");
                        exit;
                    }
                }
            } catch (Throwable $e) {
                error_log("Manager token recovery error: " . $e->getMessage());
            }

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

        // 3. Purge stale manager session data
        if (isset($_SESSION['role']) && $_SESSION['role'] === 'manager') {
            $_SESSION = [];
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_unset();
                session_destroy();
            }
        }
    }
}

(new ManagerLoginGate($pdo))->handleGate();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PWDB Portal | Manager Login</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        body { background: #1e272e; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 20px; }
        .card { background: #fff; width: 100%; max-width: 440px; border-radius: 12px; box-shadow: 0 12px 30px rgba(0,0,0,0.5); padding: 30px; }
        .brand { text-align: center; margin-bottom: 24px; }
        .brand h2 { color: #0066cc; margin-bottom: 5px; font-size: 24px; }
        .brand span { background: #6c5ce7; color: #fff; font-size: 11px; padding: 3px 8px; border-radius: 4px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.3px; }
        .form-group { margin-bottom: 14px; }
        label { display: block; font-size: 12px; font-weight: 700; color: #333; margin-bottom: 5px; text-transform: uppercase; letter-spacing: 0.3px; }
        input { width: 100%; padding: 11px 12px; border: 1px solid #ccc; border-radius: 6px; font-size: 14px; }
        input:focus { outline: none; border-color: #6c5ce7; box-shadow: 0 0 0 3px rgba(108,92,231,0.12); }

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

        .forgot-row { text-align: right; margin: -6px 0 14px 0; }
        .btn-link { background: none; border: none; color: #6c5ce7; font-size: 13px; font-weight: 600; cursor: pointer; padding: 0; }
        .btn-link:hover { text-decoration: underline; }
        .btn-primary { width: 100%; padding: 12px; background: #6c5ce7; color: #fff; border: none; border-radius: 6px; font-size: 15px; font-weight: 600; cursor: pointer; transition: 0.2s; margin-top: 6px; }
        .btn-primary:hover { background: #5641e5; }
        .btn-primary:disabled { opacity: 0.55; cursor: not-allowed; }
        .btn-secondary { width: 100%; padding: 10px; background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; margin-top: 8px; }
        .btn-secondary:hover { background: #e2e8f0; }
        .btn-warning { width: 100%; padding: 10px; background: #e17055; color: #fff; border: none; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; transition: 0.2s; margin-top: 8px; }
        .btn-warning:hover { background: #d63031; }
        .alert { display: none; padding: 12px; border-radius: 6px; margin-bottom: 15px; font-size: 13px; text-align: center; background: #ffe6e6; color: #d63031; border: 1px solid #fab1a0; line-height: 1.4; }
        .alert.warning { background: #fff3cd; color: #856404; border-color: #ffeeba; }
        .alert.success { background: #f0fdf4; color: #15803d; border-color: #bbf7d0; }
        .footer-links { text-align: center; margin-top: 20px; font-size: 12px; display: flex; justify-content: space-between; align-items: center; border-top: 1px solid #eee; padding-top: 15px; }
        .footer-links a { color: #666; text-decoration: none; font-weight: 600; }
        .footer-links a:hover { color: #0066cc; text-decoration: underline; }
        .footer-links a.sadmin-link { color: #0f4c81; font-weight: 700; }

        /* PASSWORD STRENGTH MEASURING TOOL */
        .pw-strength-box { margin-top: 6px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px 12px; font-size: 12px; }
        .pw-meter-track { height: 6px; background: #cbd5e1; border-radius: 3px; overflow: hidden; margin-bottom: 6px; }
        .pw-meter-fill { height: 100%; width: 0%; transition: width 0.25s ease, background-color 0.25s ease; background-color: #ef4444; }
        .pw-meter-header { display: flex; justify-content: space-between; align-items: center; font-weight: 700; font-size: 11px; margin-bottom: 6px; }
        .pw-criteria-list { list-style: none; display: flex; flex-direction: column; gap: 3px; margin: 0; padding: 0; }
        .pw-criteria-item { display: flex; align-items: center; gap: 6px; font-size: 11px; color: #64748b; }
        .pw-criteria-item.valid { color: #059669; font-weight: 600; }
        .pw-criteria-item .icon { font-size: 11px; display: inline-block; width: 14px; text-align: center; }
        .pw-match-hint { display: block; font-size: 11px; margin-top: 4px; font-weight: 600; }
        .pw-match-hint.valid { color: #059669; }
        .pw-match-hint.invalid { color: #dc2626; }
    </style>
</head>
<body>

<div class="card">
    <div class="brand">
        <h2>PWDB Portal</h2>
        <span>Manager Command Center</span>
    </div>
    <div id="alertBox" class="alert"></div>

    <form id="managerLoginForm" onsubmit="mgrAuth.submitLogin(event, false)">
        <input type="hidden" name="action" value="login">
        <div class="form-group"><label>Manager Username</label><input type="text" name="username" required autocomplete="off"></div>
        <div class="form-group">
            <label>Password</label>
            <div class="pw-field-wrap">
                <input type="password" name="password" id="mgrLoginPassword" required>
                <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="mgrAuth.togglePasswordVisibility('mgrLoginPassword', this)">Show</button>
            </div>
        </div>
        <div class="forgot-row">
            <button type="button" class="btn-link" onclick="mgrAuth.switchView('forgot')">Forgot Password?</button>
        </div>
        <button type="submit" class="btn-primary" id="btnManagerLogin">Secure Log In</button>
        <button type="button" class="btn-warning" id="btnForceLogin" style="display:none;" onclick="mgrAuth.forceLogin()">Force Log In (End Other Session)</button>
    </form>

    <form id="managerForgotForm" style="display: none;" onsubmit="mgrAuth.submitForgotPassword(event)">
        <input type="hidden" name="action" value="forgot_password">
        <p style="font-size: 13px; color: #64748b; margin-bottom: 14px; line-height: 1.45;">
            Enter your manager account details and new password. The Super Admin must enable password reset for your account first (valid for 10 minutes).
        </p>
        <div class="form-group"><label>First Name</label><input type="text" name="fname" required></div>
        <div class="form-group"><label>Last Name</label><input type="text" name="lname" required></div>
        <div class="form-group"><label>Manager Username</label><input type="text" name="username" required autocomplete="off"></div>

        <div class="form-group">
            <label>New Password (Strong Password Required)</label>
            <div class="pw-field-wrap">
                <input type="password" name="new_password" id="mgrNewPassword" minlength="8" required oninput="mgrAuth.handlePasswordInput()">
                <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="mgrAuth.togglePasswordVisibility('mgrNewPassword', this)">Show</button>
            </div>
            <div class="pw-strength-box" id="mgrPwStrengthBox">
                <div class="pw-meter-header">
                    <span>Password Strength:</span>
                    <span id="mgrPwStrengthLabel" style="color:#dc2626;">Too Weak</span>
                </div>
                <div class="pw-meter-track">
                    <div class="pw-meter-fill" id="mgrPwMeterFill"></div>
                </div>
                <ul class="pw-criteria-list">
                    <li class="pw-criteria-item" id="critLen"><span class="icon">✕</span> At least 8 characters</li>
                    <li class="pw-criteria-item" id="critUpper"><span class="icon">✕</span> Contains uppercase letter (A-Z)</li>
                    <li class="pw-criteria-item" id="critLower"><span class="icon">✕</span> Contains lowercase letter (a-z)</li>
                    <li class="pw-criteria-item" id="critNum"><span class="icon">✕</span> Contains numeric digit (0-9)</li>
                    <li class="pw-criteria-item" id="critSym"><span class="icon">✕</span> Contains special symbol (!@#$%^&*...)</li>
                </ul>
            </div>
        </div>

        <div class="form-group">
            <label>Confirm New Password</label>
            <div class="pw-field-wrap">
                <input type="password" name="confirm_password" id="mgrConfirmPassword" minlength="8" required oninput="mgrAuth.handleConfirmPasswordInput()">
                <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="mgrAuth.togglePasswordVisibility('mgrConfirmPassword', this)">Show</button>
            </div>
            <small id="mgrPwMatchHint" class="pw-match-hint"></small>
        </div>

        <button type="submit" class="btn-primary" id="btnManagerForgotSubmit" disabled>Reset Password</button>
        <button type="button" class="btn-secondary" onclick="mgrAuth.switchView('login')">Back to Sign In</button>
    </form>

    <div class="footer-links">
        <a href="index.php">&larr; Citizen Portal</a>
        <a href="super_admin_login.php" class="sadmin-link">Super Admin &rarr;</a>
    </div>
</div>

<script>
class ManagerLoginController {
    constructor() {
        this.loginForm        = document.getElementById('managerLoginForm');
        this.forgotForm       = document.getElementById('managerForgotForm');
        this.alertBox         = document.getElementById('alertBox');
        this.submitBtn        = document.getElementById('btnManagerLogin');
        this.forgotBtn        = document.getElementById('btnManagerForgotSubmit');
        this.forceBtn         = document.getElementById('btnForceLogin');
        this.newPassInput     = document.getElementById('mgrNewPassword');
        this.confirmPassInput = document.getElementById('mgrConfirmPassword');
        this.isPasswordStrong = false;
    }

    togglePasswordVisibility(inputId, btnEl) {
        const input = document.getElementById(inputId);
        if (!input || !btnEl) return;
        const isHidden = input.type === 'password';
        input.type = isHidden ? 'text' : 'password';
        btnEl.textContent = isHidden ? 'Hide' : 'Show';
        btnEl.setAttribute('aria-pressed', isHidden ? 'true' : 'false');
    }

    resetPasswordMasking() {
        document.querySelectorAll('.pw-field-wrap').forEach(wrap => {
            const inp = wrap.querySelector('input');
            const btn = wrap.querySelector('.pw-toggle-btn');
            if (inp) inp.type = 'password';
            if (btn) {
                btn.textContent = 'Show';
                btn.setAttribute('aria-pressed', 'false');
            }
        });
    }

    switchView(view, shouldClearAlert = true) {
        if (shouldClearAlert) this.clearAlert();
        this.resetPasswordMasking();
        const isForgot = (view === 'forgot');
        this.loginForm.style.display  = isForgot ? 'none' : 'block';
        this.forgotForm.style.display = isForgot ? 'block' : 'none';
        if (isForgot && this.forceBtn) this.forceBtn.style.display = 'none';
    }

    showAlert(msg, type = 'error') {
        this.alertBox.className = type === 'error' ? 'alert' : `alert ${type}`;
        this.alertBox.textContent = msg;
        this.alertBox.style.display = 'block';
    }

    clearAlert() {
        this.alertBox.style.display = 'none';
        this.alertBox.textContent = '';
    }

    evaluatePassword(password) {
        const criteria = {
            length: password.length >= 8,
            upper: /[A-Z]/.test(password),
            lower: /[a-z]/.test(password),
            num: /[0-9]/.test(password),
            sym: /[^A-Za-z0-9]/.test(password)
        };

        let score = 0;
        if (criteria.length) score++;
        if (criteria.upper) score++;
        if (criteria.lower) score++;
        if (criteria.num) score++;
        if (criteria.sym) score++;

        return { criteria, score, isStrong: score === 5 };
    }

    handlePasswordInput() {
        const val = this.newPassInput.value;
        const res = this.evaluatePassword(val);
        this.isPasswordStrong = res.isStrong;

        const updateItem = (id, valid) => {
            const el = document.getElementById(id);
            if (!el) return;
            el.classList.toggle('valid', valid);
            el.querySelector('.icon').textContent = valid ? '✓' : '✕';
        };

        updateItem('critLen', res.criteria.length);
        updateItem('critUpper', res.criteria.upper);
        updateItem('critLower', res.criteria.lower);
        updateItem('critNum', res.criteria.num);
        updateItem('critSym', res.criteria.sym);

        const meter = document.getElementById('mgrPwMeterFill');
        const label = document.getElementById('mgrPwStrengthLabel');

        const configs = [
            { width: '0%', color: '#ef4444', text: 'Too Weak' },
            { width: '20%', color: '#ef4444', text: 'Weak' },
            { width: '40%', color: '#f59e0b', text: 'Fair' },
            { width: '60%', color: '#eab308', text: 'Medium' },
            { width: '80%', color: '#3b82f6', text: 'Good' },
            { width: '100%', color: '#10b981', text: 'Strong' }
        ];

        const cfg = configs[res.score];
        meter.style.width = cfg.width;
        meter.style.backgroundColor = cfg.color;
        label.textContent = cfg.text;
        label.style.color = cfg.color;

        this.handleConfirmPasswordInput();
    }

    handleConfirmPasswordInput() {
        const p1 = this.newPassInput.value;
        const p2 = this.confirmPassInput.value;
        const hint = document.getElementById('mgrPwMatchHint');

        if (hint) {
            if (p2.length === 0) {
                hint.textContent = '';
                hint.className = 'pw-match-hint';
            } else if (p1 === p2) {
                hint.textContent = '✓ Passwords match';
                hint.className = 'pw-match-hint valid';
            } else {
                hint.textContent = '✕ Passwords do not match';
                hint.className = 'pw-match-hint invalid';
            }
        }

        if (this.forgotBtn) {
            this.forgotBtn.disabled = !(this.isPasswordStrong && p1.length > 0 && p1 === p2);
        }
    }

    async submitLogin(e, force = false) {
        if (e) e.preventDefault();
        this.clearAlert();
        this.forceBtn.style.display = 'none';

        if (this.submitBtn) {
            this.submitBtn.disabled = true;
            this.submitBtn.textContent = force ? 'Taking Over Session...' : 'Signing In...';
        }

        try {
            const fd = new FormData(this.loginForm);
            if (force) fd.append('force_login', '1');

            const res = await fetch('manager_auth.php', { method: 'POST', body: fd });
            const data = await res.json();

            if (data.status === 'redirect') {
                window.location.href = data.url;
                return;
            }

            if (data.status === 'session_conflict') {
                this.showAlert(data.message || 'Active session detected elsewhere.', 'warning');
                this.forceBtn.style.display = 'block';
            } else {
                this.showAlert(data.message || 'Login failed.', 'error');
            }
        } catch {
            this.showAlert('Connection error. Please try again.', 'error');
        }

        if (this.submitBtn) {
            this.submitBtn.disabled = false;
            this.submitBtn.textContent = 'Secure Log In';
        }
    }

    async submitForgotPassword(e) {
        e.preventDefault();
        this.clearAlert();

        const p1 = this.newPassInput.value;
        const p2 = this.confirmPassInput.value;

        if (!this.isPasswordStrong) {
            this.showAlert('Password is not strong enough. Please fulfill all 5 security requirements.', 'error');
            return;
        }

        if (p1 !== p2) {
            this.showAlert('Passwords do not match.', 'error');
            return;
        }

        if (this.forgotBtn) {
            this.forgotBtn.disabled = true;
            this.forgotBtn.textContent = 'Resetting...';
        }

        try {
            const fd = new FormData(this.forgotForm);
            const res = await fetch('manager_auth.php', { method: 'POST', body: fd });
            const data = await res.json();
            this.showAlert(data.message || 'Request failed.', data.status === 'success' ? 'success' : 'error');

            if (data.status === 'success') {
                this.forgotForm.reset();
                this.handlePasswordInput();
                this.switchView('login', false);
            }
        } catch {
            this.showAlert('Connection error. Please try again.', 'error');
        }

        if (this.forgotBtn) {
            this.forgotBtn.textContent = 'Reset Password';
            this.handleConfirmPasswordInput();
        }
    }

    forceLogin() {
        this.submitLogin(null, true);
    }
}
const mgrAuth = new ManagerLoginController();
</script>
</body>
</html>