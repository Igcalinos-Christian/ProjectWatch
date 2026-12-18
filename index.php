<?php
// index.php
ini_set('session.gc_maxlifetime', '2592000');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class UserLoginGate {
    private PDO $pdo;
    private const IDLE_TIMEOUT_SECONDS = 1800; // 30 minutes
    private bool $sessionExpiredNotice = false;
    private ?array $deactivatedNotice = null;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function handleGate(): void {
        if (isset($_GET['expired']) && $_GET['expired'] === '1') {
            $this->sessionExpiredNotice = true;
        }

        if (isset($_GET['deactivated']) && $_GET['deactivated'] === '1') {
            $uname = trim((string)($_GET['u'] ?? ''));
            if ($uname !== '') {
                try {
                    $dStmt = $this->pdo->prepare("
                        SELECT username, reason, deactivated_at
                        FROM deactivated_accounts_tbl
                        WHERE LOWER(TRIM(username)) = LOWER(TRIM(?))
                        ORDER BY deactivated_at DESC
                        LIMIT 1
                    ");
                    $dStmt->execute([$uname]);
                    $dRow = $dStmt->fetch();

                    if ($dRow) {
                        $aStmt = $this->pdo->prepare("
                            SELECT appeal_id, status, manager_note, created_at, reviewed_at
                            FROM deactivation_appeals_tbl
                            WHERE LOWER(TRIM(username)) = LOWER(TRIM(?))
                            ORDER BY created_at DESC
                            LIMIT 1
                        ");
                        $aStmt->execute([$uname]);
                        $latestAppeal = $aStmt->fetch() ?: null;

                        $this->deactivatedNotice = [
                            'username'       => $dRow['username'],
                            'reason'         => $dRow['reason'] ?: 'Account deactivated by moderation.',
                            'deactivated_at' => $dRow['deactivated_at'],
                            'latest_appeal'  => $latestAppeal
                        ];
                    }
                } catch (Throwable $e) {
                    error_log("Deactivated notice lookup error: " . $e->getMessage());
                }
            }

            if ($this->deactivatedNotice === null) {
                $this->deactivatedNotice = [
                    'username'       => $uname,
                    'reason'         => 'Your account has been deactivated by moderation.',
                    'deactivated_at' => '',
                    'latest_appeal'  => null
                ];
            }
        }

        $hasSessionData = isset($_SESSION['role'], $_SESSION['user_id'], $_SESSION['session_token'])
                          && $_SESSION['role'] === 'user';

        if ($hasSessionData) {
            $uid   = (int)$_SESSION['user_id'];
            $token = (string)$_SESSION['session_token'];

            try {
                $stmt = $this->pdo->prepare("
                    SELECT s.is_logged_in, s.session_token,
                           COALESCE(TIMESTAMPDIFF(SECOND, s.last_active, NOW()), 0) AS idle_seconds
                    FROM user_sessions_tbl s
                    JOIN user_accounts_tbl u ON s.user_id = u.user_id
                    WHERE s.user_id = ?
                    LIMIT 1
                ");
                $stmt->execute([$uid]);
                $sess = $stmt->fetch();

                if ($sess && (int)$sess['is_logged_in'] === 1 && hash_equals((string)$sess['session_token'], $token)) {
                    if ((int)$sess['idle_seconds'] < self::IDLE_TIMEOUT_SECONDS) {
                        $this->pdo->prepare("UPDATE user_sessions_tbl SET last_active = NOW() WHERE user_id = ?")->execute([$uid]);
                        $this->closeSessionLock();
                        header("Location: user_page.php");
                        exit;
                    }

                    $this->invalidateUserSession($uid, $token);
                    $this->sessionExpiredNotice = true;
                }
            } catch (Throwable $e) {
                error_log("User session check error: " . $e->getMessage());
            }
        }

        $deviceToken = trim((string)($_COOKIE['pwdb_user_token'] ?? ''));
        if ($deviceToken !== '') {
            try {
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

                if ($recovered) {
                    $uid = (int)$recovered['user_id'];
                    if ((int)$recovered['idle_seconds'] < self::IDLE_TIMEOUT_SECONDS) {
                        session_regenerate_id(true);
                        $_SESSION['role']          = 'user';
                        $_SESSION['user_id']       = $uid;
                        $_SESSION['username']      = $recovered['username'];
                        $_SESSION['session_token'] = $recovered['session_token'];

                        $this->pdo->prepare("UPDATE user_sessions_tbl SET last_active = NOW() WHERE user_id = ?")->execute([$uid]);
                        $this->closeSessionLock();
                        header("Location: user_page.php");
                        exit;
                    }

                    $this->invalidateUserSession($uid, (string)$recovered['session_token']);
                    $this->sessionExpiredNotice = true;
                } else {
                    $this->expireDeviceCookie();
                }
            } catch (Throwable $e) {
                error_log("Persistent token recovery error: " . $e->getMessage());
            }
        }

        $this->purgePhpUserSession();
        $this->closeSessionLock();
    }

    public function hasExpiredNotice(): bool {
        return $this->sessionExpiredNotice;
    }

    public function getDeactivatedNotice(): ?array {
        return $this->deactivatedNotice;
    }

    private function invalidateUserSession(int $userId, string $token): void {
        try {
            $this->pdo->prepare("
                UPDATE user_sessions_tbl
                SET is_logged_in = 0, session_token = NULL
                WHERE user_id = ? AND session_token = ?
            ")->execute([$userId, $token]);
        } catch (Throwable $e) {
            error_log("Idle session invalidation error: " . $e->getMessage());
        }
        $this->expireDeviceCookie();
        $this->purgePhpUserSession();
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

    private function purgePhpUserSession(): void {
        if (isset($_SESSION['role']) && $_SESSION['role'] === 'user') {
            $_SESSION = [];
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_unset();
                session_destroy();
            }
        }
    }

    private function closeSessionLock(): void {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
    }
}

$loginGate         = new UserLoginGate($pdo);
$loginGate->handleGate();
$showExpiredNotice = $loginGate->hasExpiredNotice();
$deactivatedNotice = $loginGate->getDeactivatedNotice();
$deactNoticeJson   = json_encode($deactivatedNotice, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PWDB Portal | Barangay San Miguel</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        body { background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 20px; color: #0f172a; }
        .card { background: #ffffff; width: 100%; max-width: 450px; border-radius: 14px; box-shadow: 0 20px 45px rgba(0, 0, 0, 0.35); overflow: hidden; border: 1px solid #e2e8f0; }
        .portal-banner { background: #0f172a; color: #f8fafc; padding: 20px 24px; text-align: center; }
        .portal-banner h1 { font-size: 20px; font-weight: 800; letter-spacing: -0.3px; }
        .portal-banner p { font-size: 12px; color: #94a3b8; margin-top: 4px; }
        .tabs { display: flex; border-bottom: 1px solid #e2e8f0; background: #f8fafc; }
        .tab-btn { flex: 1; padding: 14px; border: none; background: transparent; cursor: pointer; font-weight: 700; font-size: 13px; color: #64748b; transition: 0.2s; border-bottom: 2px solid transparent; }
        .tab-btn.active { background: #ffffff; color: #2563eb; border-bottom-color: #2563eb; }
        .form-content { padding: 24px; }
        .form-group { margin-bottom: 14px; }
        label { display: block; font-size: 12px; font-weight: 700; color: #334155; margin-bottom: 5px; text-transform: uppercase; letter-spacing: 0.3px; }
        input, textarea { width: 100%; padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 14px; background: #f8fafc; color: #0f172a; transition: 0.15s; }
        input:focus, textarea:focus { outline: none; border-color: #2563eb; background: #fff; box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12); }

        .pw-field-wrap { position: relative; display: flex; align-items: center; }
        .pw-field-wrap input { padding-right: 64px; }
        .pw-toggle-btn {
            position: absolute;
            right: 8px;
            background: #e2e8f0;
            border: 1px solid #cbd5e1;
            color: #334155;
            border-radius: 5px;
            padding: 5px 9px;
            font-size: 11px;
            font-weight: 700;
            cursor: pointer;
            user-select: none;
            line-height: 1.1;
            transition: 0.15s;
        }
        .pw-toggle-btn:hover { background: #cbd5e1; color: #0f172a; }

        .btn-primary { width: 100%; padding: 12px; background: #2563eb; color: #fff; border: none; border-radius: 8px; font-size: 14px; font-weight: 700; cursor: pointer; transition: 0.15s; }
        .btn-primary:hover { background: #1d4ed8; }
        .btn-primary:disabled { opacity: 0.55; cursor: not-allowed; }
        .btn-warning { width: 100%; padding: 10px; background: #d97706; color: #fff; border: none; border-radius: 8px; font-size: 13px; font-weight: 700; cursor: pointer; margin-top: 8px; }
        .btn-warning:hover { background: #b45309; }
        .btn-secondary { width: 100%; padding: 10px; background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 13px; font-weight: 600; cursor: pointer; margin-top: 8px; }
        .btn-secondary:hover { background: #e2e8f0; }
        .forgot-row { text-align: right; margin: -6px 0 15px 0; }
        .btn-link { background: none; border: none; color: #2563eb; font-size: 13px; font-weight: 600; cursor: pointer; padding: 0; }
        .btn-link:hover { text-decoration: underline; }
        .alert { display: none; padding: 12px; border-radius: 8px; margin-bottom: 15px; font-size: 13px; line-height: 1.45; }
        .alert.error { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
        .alert.success { background: #f0fdf4; color: #15803d; border: 1px solid #bbf7d0; }
        .alert.warning { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }

        .deact-box { display: none; background: #fef2f2; border: 1px solid #fecaca; border-left: 4px solid #dc2626; border-radius: 8px; padding: 14px; margin-bottom: 16px; font-size: 13px; line-height: 1.45; color: #7f1d1d; }
        .deact-box h4 { font-size: 14px; font-weight: 800; color: #b91c1c; margin-bottom: 6px; }
        .deact-appeal-status { margin-top: 8px; padding: 8px 10px; background: #ffffff; border: 1px solid #fed7aa; border-radius: 6px; font-size: 12px; color: #334155; }

        /* PASSWORD STRENGTH INDICATOR & FILTER */
        .pw-strength-box { margin-top: 8px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px; font-size: 12px; }
        .pw-meter-track { height: 6px; background: #cbd5e1; border-radius: 3px; overflow: hidden; margin-bottom: 6px; }
        .pw-meter-fill { height: 100%; width: 0%; transition: width 0.25s ease, background-color 0.25s ease; background-color: #ef4444; }
        .pw-meter-header { display: flex; justify-content: space-between; align-items: center; font-weight: 700; font-size: 11px; margin-bottom: 6px; }
        .pw-criteria-list { list-style: none; display: flex; flex-direction: column; gap: 3px; margin: 0; padding: 0; }
        .pw-criteria-item { display: flex; align-items: center; gap: 6px; font-size: 11px; color: #64748b; }
        .pw-criteria-item.valid { color: #059669; font-weight: 600; }
        .pw-criteria-item .icon { font-size: 11px; display: inline-block; width: 14px; text-align: center; }
        .pw-match-hint { display: block; font-size: 11px; margin-top: 5px; font-weight: 600; }
        .pw-match-hint.valid { color: #059669; }
        .pw-match-hint.invalid { color: #dc2626; }
    </style>
</head>
<body>

<div class="card">
    <div class="portal-banner">
        <h1>PWDB Citizen Portal</h1>
        <p>Barangay San Miguel Public Works &amp; Infrastructure Reporting</p>
    </div>
    <div class="tabs">
        <button type="button" class="tab-btn active" id="tabSignIn" onclick="portal.switchTab('signin')">Sign In</button>
        <button type="button" class="tab-btn" id="tabRegister" onclick="portal.switchTab('register')">Register</button>
    </div>

    <div class="form-content">
        <div id="alertBox" class="alert<?= $showExpiredNotice ? ' warning' : '' ?>"<?= $showExpiredNotice ? ' style="display: block;"' : '' ?>><?= $showExpiredNotice ? 'Your session expired due to inactivity. Please sign in again.' : '' ?></div>

        <div id="deactivatedNoticeBox" class="deact-box">
            <h4>⚠️ Account Deactivated</h4>
            <p id="deactReasonText"></p>
            <div id="deactAppealStatusWrap" class="deact-appeal-status" style="display:none;"></div>
            <button type="button" class="btn-warning" id="btnOpenDeactAppeal" onclick="portal.switchTab('appeal')">Appeal Deactivation / Request Recovery</button>
        </div>

        <form id="signInForm" onsubmit="portal.handleSignIn(event)">
            <input type="hidden" name="action" value="login">
            <div class="form-group"><label>Username</label><input type="text" name="username" required autocomplete="off"></div>
            <div class="form-group">
                <label>Password</label>
                <div class="pw-field-wrap">
                    <input type="password" name="password" id="userLoginPassword" required>
                    <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="portal.togglePasswordVisibility('userLoginPassword', this)">Show</button>
                </div>
            </div>
            <div class="forgot-row">
                <button type="button" class="btn-link" onclick="portal.switchTab('forgot')">Forgot Password?</button>
            </div>
            <button type="submit" class="btn-primary" id="btnSignInSubmit">Sign In</button>
        </form>

        <form id="registerForm" style="display: none;" onsubmit="portal.handleRegister(event)">
            <input type="hidden" name="action" value="register">
            <div class="form-group"><label>First Name</label><input type="text" name="fname" required></div>
            <div class="form-group"><label>Last Name</label><input type="text" name="lname" required></div>
            <div class="form-group"><label>Username</label><input type="text" name="username" required autocomplete="off"></div>
            <div class="form-group">
                <label>Password (Strong Password Required)</label>
                <div class="pw-field-wrap">
                    <input type="password" name="password" id="userRegPassword" minlength="8" required oninput="portal.regMeter.update()">
                    <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="portal.togglePasswordVisibility('userRegPassword', this)">Show</button>
                </div>
                <div class="pw-strength-box" id="regPwStrengthBox">
                    <div class="pw-meter-header">
                        <span>Password Strength:</span>
                        <span data-pw-label style="color:#dc2626;">Too Weak</span>
                    </div>
                    <div class="pw-meter-track">
                        <div class="pw-meter-fill" data-pw-fill></div>
                    </div>
                    <ul class="pw-criteria-list">
                        <li class="pw-criteria-item" data-crit="length"><span class="icon">✕</span> At least 8 characters</li>
                        <li class="pw-criteria-item" data-crit="upper"><span class="icon">✕</span> Contains uppercase letter (A-Z)</li>
                        <li class="pw-criteria-item" data-crit="lower"><span class="icon">✕</span> Contains lowercase letter (a-z)</li>
                        <li class="pw-criteria-item" data-crit="num"><span class="icon">✕</span> Contains numeric digit (0-9)</li>
                        <li class="pw-criteria-item" data-crit="sym"><span class="icon">✕</span> Contains special symbol (!@#$%^&*...)</li>
                    </ul>
                </div>
            </div>
            <div class="form-group">
                <label>Confirm Password</label>
                <div class="pw-field-wrap">
                    <input type="password" name="confirm_password" id="userRegConfirmPassword" minlength="8" required oninput="portal.regMeter.update()">
                    <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="portal.togglePasswordVisibility('userRegConfirmPassword', this)">Show</button>
                </div>
                <small id="regPwMatchHint" class="pw-match-hint"></small>
            </div>
            <div class="form-group"><label>Address</label><textarea name="address" rows="2" required></textarea></div>
            <button type="submit" class="btn-primary" id="btnRegisterSubmit" disabled>Submit Registration</button>
        </form>

        <form id="forgotPasswordForm" style="display: none;" onsubmit="portal.handleForgotPassword(event)">
            <input type="hidden" name="action" value="forgot_password">
            <p style="font-size: 13px; color: #64748b; margin-bottom: 15px; line-height: 1.45;">
                Enter your account details and new password. A manager must enable password reset for your account first (valid for 10 minutes).
            </p>
            <div class="form-group"><label>First Name</label><input type="text" name="fname" required></div>
            <div class="form-group"><label>Last Name</label><input type="text" name="lname" required></div>
            <div class="form-group"><label>Username</label><input type="text" name="username" required autocomplete="off"></div>
            <div class="form-group">
                <label>New Password (Strong Password Required)</label>
                <div class="pw-field-wrap">
                    <input type="password" name="new_password" id="userForgotNewPassword" minlength="8" required oninput="portal.forgotMeter.update()">
                    <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="portal.togglePasswordVisibility('userForgotNewPassword', this)">Show</button>
                </div>
                <div class="pw-strength-box" id="forgotPwStrengthBox">
                    <div class="pw-meter-header">
                        <span>Password Strength:</span>
                        <span data-pw-label style="color:#dc2626;">Too Weak</span>
                    </div>
                    <div class="pw-meter-track">
                        <div class="pw-meter-fill" data-pw-fill></div>
                    </div>
                    <ul class="pw-criteria-list">
                        <li class="pw-criteria-item" data-crit="length"><span class="icon">✕</span> At least 8 characters</li>
                        <li class="pw-criteria-item" data-crit="upper"><span class="icon">✕</span> Contains uppercase letter (A-Z)</li>
                        <li class="pw-criteria-item" data-crit="lower"><span class="icon">✕</span> Contains lowercase letter (a-z)</li>
                        <li class="pw-criteria-item" data-crit="num"><span class="icon">✕</span> Contains numeric digit (0-9)</li>
                        <li class="pw-criteria-item" data-crit="sym"><span class="icon">✕</span> Contains special symbol (!@#$%^&*...)</li>
                    </ul>
                </div>
            </div>
            <div class="form-group">
                <label>Confirm New Password</label>
                <div class="pw-field-wrap">
                    <input type="password" name="confirm_password" id="userForgotConfirmPassword" minlength="8" required oninput="portal.forgotMeter.update()">
                    <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="portal.togglePasswordVisibility('userForgotConfirmPassword', this)">Show</button>
                </div>
                <small id="forgotPwMatchHint" class="pw-match-hint"></small>
            </div>
            <button type="submit" class="btn-primary" id="btnForgotSubmit" disabled>Reset Password</button>
            <button type="button" class="btn-secondary" onclick="portal.switchTab('signin')">Back to Sign In</button>
        </form>

        <form id="deactivationAppealForm" style="display: none;" onsubmit="portal.handleDeactivationAppeal(event)">
            <input type="hidden" name="action" value="appeal_deactivation">
            <p style="font-size: 13px; color: #64748b; margin-bottom: 15px; line-height: 1.45;">
                Submit an appeal to request manager review and account recovery. Confirm your password to verify ownership.
            </p>
            <div class="form-group"><label>Username</label><input type="text" name="username" id="appealDeactUsername" required autocomplete="off"></div>
            <div class="form-group">
                <label>Password</label>
                <div class="pw-field-wrap">
                    <input type="password" name="password" id="userAppealPassword" required>
                    <button type="button" class="pw-toggle-btn" aria-pressed="false" onclick="portal.togglePasswordVisibility('userAppealPassword', this)">Show</button>
                </div>
            </div>
            <div class="form-group"><label>Appeal Reason *</label><textarea name="appeal_reason" rows="3" required placeholder="Explain why your account should be recovered..."></textarea></div>
            <button type="submit" class="btn-warning" id="btnAppealDeactSubmit">Submit Appeal</button>
            <button type="button" class="btn-secondary" onclick="portal.switchTab('signin')">Back to Sign In</button>
        </form>
    </div>
</div>

<script>
class PasswordStrengthWidget {
    constructor({ inputId, boxId, submitBtnId, confirmInputId = null, matchHintId = null }) {
        this.input        = document.getElementById(inputId);
        this.box          = document.getElementById(boxId);
        this.submitBtn    = document.getElementById(submitBtnId);
        this.confirmInput = confirmInputId ? document.getElementById(confirmInputId) : null;
        this.matchHint    = matchHintId ? document.getElementById(matchHintId) : null;
        this.isStrong     = false;
    }

    evaluate(password) {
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

    update() {
        if (!this.input || !this.box) return;
        const val = this.input.value;
        const res = this.evaluate(val);
        this.isStrong = res.isStrong;

        Object.entries(res.criteria).forEach(([key, valid]) => {
            const item = this.box.querySelector(`[data-crit="${key}"]`);
            if (!item) return;
            item.classList.toggle('valid', valid);
            const icon = item.querySelector('.icon');
            if (icon) icon.textContent = valid ? '✓' : '✕';
        });

        const configs = [
            { width: '0%',   color: '#ef4444', text: 'Too Weak' },
            { width: '20%',  color: '#ef4444', text: 'Weak' },
            { width: '40%',  color: '#f59e0b', text: 'Fair' },
            { width: '60%',  color: '#eab308', text: 'Medium' },
            { width: '80%',  color: '#3b82f6', text: 'Good' },
            { width: '100%', color: '#10b981', text: 'Strong' }
        ];

        const cfg = configs[res.score];
        const fill = this.box.querySelector('[data-pw-fill]');
        const lbl  = this.box.querySelector('[data-pw-label]');
        if (fill) {
            fill.style.width = cfg.width;
            fill.style.backgroundColor = cfg.color;
        }
        if (lbl) {
            lbl.textContent = cfg.text;
            lbl.style.color = cfg.color;
        }

        let matches = true;
        if (this.confirmInput) {
            const cVal = this.confirmInput.value;
            matches = (val.length > 0 && val === cVal);
            if (this.matchHint) {
                if (cVal.length === 0) {
                    this.matchHint.textContent = '';
                    this.matchHint.className = 'pw-match-hint';
                } else if (val === cVal) {
                    this.matchHint.textContent = '✓ Passwords match';
                    this.matchHint.className = 'pw-match-hint valid';
                } else {
                    this.matchHint.textContent = '✕ Passwords do not match';
                    this.matchHint.className = 'pw-match-hint invalid';
                }
            }
        }

        if (this.submitBtn) {
            this.submitBtn.disabled = !(this.isStrong && matches);
        }
    }
}

class AuthPortal {
    constructor() {
        this.alertBox           = document.getElementById('alertBox');
        this.deactivatedBox     = document.getElementById('deactivatedNoticeBox');
        this.deactReasonText    = document.getElementById('deactReasonText');
        this.deactAppealWrap    = document.getElementById('deactAppealStatusWrap');
        this.btnOpenDeactAppeal = document.getElementById('btnOpenDeactAppeal');
        this.signInBtn          = document.getElementById('btnSignInSubmit');
        this.registerBtn        = document.getElementById('btnRegisterSubmit');
        this.forgotBtn          = document.getElementById('btnForgotSubmit');
        this.appealBtn          = document.getElementById('btnAppealDeactSubmit');
        this.initialDeactivated = <?= $deactNoticeJson ?>;

        this.regMeter = new PasswordStrengthWidget({
            inputId: 'userRegPassword',
            boxId: 'regPwStrengthBox',
            submitBtnId: 'btnRegisterSubmit',
            confirmInputId: 'userRegConfirmPassword',
            matchHintId: 'regPwMatchHint'
        });

        this.forgotMeter = new PasswordStrengthWidget({
            inputId: 'userForgotNewPassword',
            boxId: 'forgotPwStrengthBox',
            submitBtnId: 'btnForgotSubmit',
            confirmInputId: 'userForgotConfirmPassword',
            matchHintId: 'forgotPwMatchHint'
        });

        this.bindTelemetry();
        if (this.initialDeactivated) {
            this.renderDeactivatedNotice(this.initialDeactivated);
        }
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

    switchTab(tab, shouldClearAlert = true) {
        if (shouldClearAlert) this.clearAlert();
        this.resetPasswordMasking();
        const isSignIn   = tab === 'signin';
        const isRegister = tab === 'register';
        const isForgot   = tab === 'forgot';
        const isAppeal   = tab === 'appeal';

        document.getElementById('tabSignIn').classList.toggle('active', isSignIn || isForgot || isAppeal);
        document.getElementById('tabRegister').classList.toggle('active', isRegister);
        document.getElementById('signInForm').style.display             = isSignIn   ? 'block' : 'none';
        document.getElementById('registerForm').style.display           = isRegister ? 'block' : 'none';
        document.getElementById('forgotPasswordForm').style.display     = isForgot   ? 'block' : 'none';
        document.getElementById('deactivationAppealForm').style.display = isAppeal   ? 'block' : 'none';
    }

    showAlert(msg, type = 'error') {
        this.alertBox.className = `alert ${type}`;
        this.alertBox.textContent = msg;
        this.alertBox.style.display = 'block';
    }

    clearAlert() {
        this.alertBox.style.display = 'none';
        this.alertBox.textContent = '';
    }

    renderDeactivatedNotice(info) {
        if (!info) {
            this.deactivatedBox.style.display = 'none';
            return;
        }
        this.deactReasonText.textContent = info.reason || 'Your account has been deactivated by moderation.';
        if (info.username) {
            const uInput = document.getElementById('appealDeactUsername');
            if (uInput) uInput.value = info.username;
        }

        const appeal = info.latest_appeal;
        if (appeal) {
            this.deactAppealWrap.style.display = 'block';
            const st = String(appeal.status || '').toUpperCase();
            if (appeal.status === 'pending') {
                this.deactAppealWrap.innerHTML = `<strong>Latest Appeal (#${appeal.appeal_id}):</strong> <span style="color:#b45309; font-weight:700;">PENDING REVIEW</span> (${appeal.created_at})`;
                this.btnOpenDeactAppeal.style.display = 'none';
            } else if (appeal.status === 'rejected') {
                this.deactAppealWrap.innerHTML = `<strong>Latest Appeal (#${appeal.appeal_id}):</strong> <span style="color:#b91c1c; font-weight:700;">${st}</span><br>Manager Note: ${this.escape(appeal.manager_note || 'No note provided.')}`;
                this.btnOpenDeactAppeal.style.display = 'block';
            } else {
                this.deactAppealWrap.innerHTML = `<strong>Latest Appeal (#${appeal.appeal_id}):</strong> ${this.escape(st)}`;
                this.btnOpenDeactAppeal.style.display = 'block';
            }
        } else {
            this.deactAppealWrap.style.display = 'none';
            this.btnOpenDeactAppeal.style.display = 'block';
        }

        this.deactivatedBox.style.display = 'block';
    }

    async postForm(formData) {
        try {
            const res = await fetch('auth_handler.php', { method: 'POST', body: formData });
            const text = await res.text();
            try {
                return JSON.parse(text);
            } catch {
                return { status: 'error', message: `Server returned HTTP ${res.status}. Please check server logs.` };
            }
        } catch {
            return { status: 'error', message: 'Could not connect to server.' };
        }
    }

    async handleRegister(e) {
        e.preventDefault();
        this.clearAlert();

        if (!this.regMeter.isStrong) {
            this.showAlert('Password is not strong enough. Please fulfill all 5 security requirements.', 'error');
            return;
        }

        const fd = new FormData(e.target);
        if (fd.get('password') !== fd.get('confirm_password')) {
            this.showAlert('Passwords do not match.', 'error');
            return;
        }

        if (this.registerBtn) {
            this.registerBtn.disabled = true;
            this.registerBtn.textContent = 'Submitting...';
        }

        const data = await this.postForm(fd);
        this.showAlert(data.message, data.status === 'success' ? 'success' : 'error');
        if (data.status === 'success') {
            e.target.reset();
            this.resetPasswordMasking();
            this.regMeter.update();
        }

        if (this.registerBtn) {
            this.registerBtn.textContent = 'Submit Registration';
            this.regMeter.update();
        }
    }

    async handleSignIn(e) {
        e.preventDefault();
        this.clearAlert();
        this.deactivatedBox.style.display = 'none';
        if (this.signInBtn) {
            this.signInBtn.disabled = true;
            this.signInBtn.textContent = 'Signing In...';
        }

        await this.submitAuth(new FormData(document.getElementById('signInForm')));

        if (this.signInBtn) {
            this.signInBtn.disabled = false;
            this.signInBtn.textContent = 'Sign In';
        }
    }

    async handleForgotPassword(e) {
        e.preventDefault();
        this.clearAlert();

        if (!this.forgotMeter.isStrong) {
            this.showAlert('New password is not strong enough. Please fulfill all 5 security requirements.', 'error');
            return;
        }

        const fd = new FormData(e.target);
        if (fd.get('new_password') !== fd.get('confirm_password')) {
            this.showAlert('Passwords do not match.', 'error');
            return;
        }

        if (this.forgotBtn) {
            this.forgotBtn.disabled = true;
            this.forgotBtn.textContent = 'Resetting...';
        }

        const data = await this.postForm(fd);
        this.showAlert(data.message, data.status === 'success' ? 'success' : 'error');

        if (data.status === 'success') {
            e.target.reset();
            this.resetPasswordMasking();
            this.forgotMeter.update();
            this.switchTab('signin', false);
        }

        if (this.forgotBtn) {
            this.forgotBtn.textContent = 'Reset Password';
            this.forgotMeter.update();
        }
    }

    async handleDeactivationAppeal(e) {
        e.preventDefault();
        this.clearAlert();
        if (this.appealBtn) {
            this.appealBtn.disabled = true;
            this.appealBtn.textContent = 'Submitting Appeal...';
        }

        const fd = new FormData(e.target);
        const data = await this.postForm(fd);
        this.showAlert(data.message, data.status === 'success' ? 'success' : 'error');

        if (data.status === 'success') {
            e.target.reset();
            this.resetPasswordMasking();
            this.deactAppealWrap.style.display = 'block';
            this.deactAppealWrap.innerHTML = '<strong>Latest Appeal:</strong> <span style="color:#b45309; font-weight:700;">PENDING REVIEW</span>';
            this.btnOpenDeactAppeal.style.display = 'none';
            this.switchTab('signin', false);
        }

        if (this.appealBtn) {
            this.appealBtn.disabled = false;
            this.appealBtn.textContent = 'Submit Appeal';
        }
    }

    async submitAuth(formData) {
        const data = await this.postForm(formData);
        if (data.status === 'redirect') {
            window.location.href = data.url;
        } else if (data.status === 'deactivated') {
            this.renderDeactivatedNotice(data);
        } else if (data.status === 'session_conflict') {
            this.showAlert(data.message, 'warning');
        } else {
            this.showAlert(data.message, 'error');
        }
    }

    escape(s) {
        return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
    }

    bindTelemetry() {
        document.addEventListener('click', (e) => {
            const el = e.target.closest('button, a, input[type="submit"]');
            if (!el) return;
            const payload = new FormData();
            payload.append('action', 'log_click');
            payload.append('element_name', 'INDEX: ' + (el.innerText.trim() || el.id || el.name || el.tagName));
            navigator.sendBeacon('auth_handler.php', payload);
        });
    }
}

const portal = new AuthPortal();
</script>
</body>
</html>