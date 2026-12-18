<?php
// manager_page.php
ini_set('session.gc_maxlifetime', '2592000');
session_name('PWDB_MGR_SESSID');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';
require_once 'SanMiguelBoundary.php';

class ManagerPageRenderer {
    private PDO $pdo;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function getActiveManager(): array {
        $hasSession = isset($_SESSION['role'], $_SESSION['manager_id'], $_SESSION['session_token'])
                      && $_SESSION['role'] === 'manager';

        if (!$hasSession) {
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
                            $hasSession = true;
                        }
                    }
                } catch (Throwable $e) {
                    error_log("Manager page token recovery failed: " . $e->getMessage());
                }
            }
        }

        if (!$hasSession) {
            $this->expireDeviceCookie();
            $this->terminateSession();
            header("Location: manager_login.php");
            exit;
        }

        $managerId = (int)$_SESSION['manager_id'];
        $token     = (string)$_SESSION['session_token'];

        try {
            $sessStmt = $this->pdo->prepare("SELECT session_token, is_logged_in FROM manager_sessions_tbl WHERE manager_id = ? LIMIT 1");
            $sessStmt->execute([$managerId]);
            $sess = $sessStmt->fetch();
        } catch (Throwable $e) {
            error_log("Manager session query failed: " . $e->getMessage());
            $this->terminateSession();
            header("Location: manager_login.php");
            exit;
        }

        if (!$sess || (int)$sess['is_logged_in'] !== 1 || !hash_equals((string)$sess['session_token'], $token)) {
            $this->expireDeviceCookie();
            $this->terminateSession();
            header("Location: manager_login.php");
            exit;
        }

        try {
            $upd = $this->pdo->prepare("UPDATE manager_sessions_tbl SET last_active = NOW() WHERE manager_id = ?");
            $upd->execute([$managerId]);
        } catch (Throwable $e) {
            error_log("Heartbeat update failed: " . $e->getMessage());
        }

        $this->closeSessionLock();

        if ($managerId === 0) {
            return ['manager_id' => 0, 'fname' => 'Dummy', 'lname' => 'Account', 'username' => 'admin_setup'];
        }

        $stmt = $this->pdo->prepare("SELECT manager_id, fname, lname, username FROM manager_accounts_tbl WHERE manager_id = ? LIMIT 1");
        $stmt->execute([$managerId]);
        $mgr = $stmt->fetch();
        if (!$mgr) {
            header("Location: logout.php?scope=manager");
            exit;
        }
        return $mgr;
    }

    public function getPendingDeletionRequest(int $managerId): ?array {
        if ($managerId <= 0) {
            return null;
        }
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
            $stmt->execute([$managerId]);
            $row = $stmt->fetch();
            return $row ?: null;
        } catch (Throwable $e) {
            error_log("Manager pending deletion fetch failed: " . $e->getMessage());
            return null;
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

    private function terminateSession(): void {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_unset();
            session_destroy();
        }
    }

    public function getActivePostTypes(): array {
        return $this->pdo->query("SELECT * FROM post_types_tbl WHERE is_active = 1 ORDER BY type_name ASC")->fetchAll() ?: [];
    }
}

$renderer            = new ManagerPageRenderer($pdo);
$currentManager      = $renderer->getActiveManager();
$postTypes           = $renderer->getActivePostTypes();
$pendingDeletionReq  = $renderer->getPendingDeletionRequest((int)$currentManager['manager_id']);
$pendingDeletionJson = json_encode($pendingDeletionReq, JSON_THROW_ON_ERROR);
$boundaryPolygonJson = SanMiguelBoundary::getPolygonJson();
$paddedMapBoundsJson = SanMiguelBoundary::getPaddedMapBoundsJson();
$boundaryCenterJson  = json_encode(SanMiguelBoundary::getCenter(), JSON_THROW_ON_ERROR);
$defaultWeek         = date('o-\WW');
$defaultMonth        = date('Y-m');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <title>PWDB Portal | Manager Command Center</title>
    <!-- Leaflet & MarkerCluster CSS -->
    <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css" integrity="sha256-p4NxAoJBhIIN+hmNHrzRCf9tD/miZyoHS5obTRR9BMY=" crossorigin=""/>
    <link rel="stylesheet" href="https://unpkg.com/leaflet.markercluster@1.5.3/dist/MarkerCluster.css"/>
    <link rel="stylesheet" href="https://unpkg.com/leaflet.markercluster@1.5.3/dist/MarkerCluster.Default.css"/>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf-autotable/3.8.2/jspdf.plugin.autotable.min.js"></script>
    <style>
        :root {
            --surface-bg: #f8fafc;
            --surface-card: #ffffff;
            --sidebar-bg: #0f172a;
            --sidebar-hover: #1e293b;
            --sidebar-active: #2563eb;
            --text-primary: #0f172a;
            --text-secondary: #475569;
            --text-muted: #94a3b8;
            --border-color: #e2e8f0;
            --primary: #2563eb;
            --primary-hover: #1d4ed8;
            --success: #10b981;
            --success-light: #d1fae5;
            --warning: #f59e0b;
            --warning-light: #fef3c7;
            --danger: #ef4444;
            --danger-light: #fee2e2;
            --sidebar-width: 260px;
            --sidebar-collapsed-width: 72px;
            --header-height: 64px;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        html, body { max-width: 100%; overflow-x: hidden; }
        body { background: var(--surface-bg); color: var(--text-primary); min-height: 100vh; display: flex; }

        .sidebar {
            width: var(--sidebar-width);
            background: var(--sidebar-bg);
            color: #f8fafc;
            display: flex;
            flex-direction: column;
            position: fixed;
            top: 0;
            bottom: 0;
            left: 0;
            z-index: 1600;
            transition: width 0.25s ease, transform 0.25s ease;
            box-shadow: 2px 0 16px rgba(0,0,0,0.12);
        }

        .sidebar.collapsed { width: var(--sidebar-collapsed-width); }

        .sidebar-brand {
            height: var(--header-height);
            padding: 0 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-bottom: 1px solid #1e293b;
            flex-shrink: 0;
        }

        .brand-text-wrap { display: flex; align-items: center; gap: 10px; overflow: hidden; white-space: nowrap; }
        .brand-title { font-size: 17px; font-weight: 800; letter-spacing: -0.3px; color: #60a5fa; }
        .badge-mgr-tag { background: #6366f1; color: #fff; font-size: 10px; padding: 2px 6px; border-radius: 4px; font-weight: 700; text-transform: uppercase; }
        .sidebar.collapsed .brand-text-wrap { display: none; }

        .sidebar-nav { flex: 1; padding: 16px 10px; overflow-y: auto; display: flex; flex-direction: column; gap: 4px; scrollbar-width: none; }
        .sidebar-nav::-webkit-scrollbar { display: none; }

        .nav-item-btn {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 11px 14px;
            border: none;
            background: transparent;
            color: var(--text-muted);
            border-radius: 8px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.15s ease;
            text-align: left;
            width: 100%;
            white-space: nowrap;
            position: relative;
        }

        .nav-item-btn:hover { background: var(--sidebar-hover); color: #f8fafc; }
        .nav-item-btn.active { background: var(--sidebar-active); color: #ffffff; box-shadow: 0 4px 12px rgba(37,99,235,0.3); }

        .nav-icon { font-size: 17px; flex-shrink: 0; display: flex; align-items: center; justify-content: center; width: 24px; }
        .nav-label { flex: 1; overflow: hidden; text-overflow: ellipsis; }
        .sidebar.collapsed .nav-label { display: none; }

        .counter-badge { background: var(--danger); color: #fff; font-size: 11px; padding: 2px 7px; border-radius: 12px; font-weight: 700; margin-left: auto; }
        .counter-badge.tasks-badge { background: #6366f1; }
        .sidebar.collapsed .counter-badge { position: absolute; top: 6px; right: 8px; padding: 1px 5px; font-size: 9px; margin: 0; }

        .sidebar-footer { padding: 14px; border-top: 1px solid #1e293b; flex-shrink: 0; display: flex; align-items: center; justify-content: space-between; gap: 10px; }
        .manager-info { display: flex; flex-direction: column; overflow: hidden; white-space: nowrap; }
        .manager-name { font-size: 13px; font-weight: 700; color: #f8fafc; text-overflow: ellipsis; overflow: hidden; }
        .manager-sub { font-size: 11px; color: var(--text-muted); }
        .sidebar.collapsed .manager-info { display: none; }

        .sidebar-collapse-btn { background: #1e293b; border: 1px solid #334155; color: #94a3b8; border-radius: 6px; width: 32px; height: 32px; display: flex; align-items: center; justify-content: center; cursor: pointer; transition: 0.15s; flex-shrink: 0; }
        .sidebar-collapse-btn:hover { color: #ffffff; background: #334155; }

        .app-workspace { margin-left: var(--sidebar-width); flex: 1; display: flex; flex-direction: column; min-width: 0; max-width: 100%; transition: margin-left 0.25s ease; }
        .sidebar.collapsed ~ .app-workspace { margin-left: var(--sidebar-collapsed-width); }

        .top-app-header { min-height: var(--header-height); background: var(--surface-card); border-bottom: 1px solid var(--border-color); padding: 10px 24px; display: flex; align-items: center; justify-content: space-between; position: sticky; top: 0; z-index: 1400; gap: 10px; flex-wrap: wrap; }
        .header-title-wrap { display: flex; align-items: center; gap: 12px; min-width: 0; flex: 1 1 200px; }
        .mobile-menu-trigger { display: none; background: none; border: 1px solid var(--border-color); border-radius: 6px; width: 36px; height: 36px; font-size: 18px; cursor: pointer; align-items: center; justify-content: center; color: var(--text-primary); flex-shrink: 0; }
        .header-page-title { font-size: 16px; font-weight: 700; color: var(--text-primary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .header-actions-wrap { display: flex; align-items: center; gap: 8px; flex-shrink: 0; flex-wrap: wrap; }
        .logout-btn { padding: 7px 14px; background: var(--danger-light); color: var(--danger); border: 1px solid #fecaca; text-decoration: none; border-radius: 6px; font-size: 12px; font-weight: 700; transition: 0.15s; }
        .logout-btn:hover { background: var(--danger); color: #fff; }

        .live-clock-pill { display: inline-flex; align-items: center; gap: 7px; background: #f1f5f9; border: 1px solid var(--border-color); border-radius: 20px; padding: 5px 11px; font-size: 12px; font-weight: 600; color: var(--text-primary); }
        .live-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--success); display: inline-block; flex-shrink: 0; }
        .live-dot.paused { background: var(--warning); }
        .clock-toggle-btn { background: #fff; border: 1px solid #cbd5e1; border-radius: 12px; padding: 2px 8px; font-size: 11px; font-weight: 700; cursor: pointer; color: var(--text-secondary); }
        .clock-toggle-btn:hover { background: #e2e8f0; }

        .main-content { padding: 24px; max-width: 1400px; width: 100%; margin: 0 auto; min-width: 0; }
        .view-section { display: none; min-width: 0; }
        .view-section.active { display: block; }

        /* Dimensional Filter Panel */
        .filter-panel { background: var(--surface-card); border-radius: 12px; border: 1px solid var(--border-color); padding: 18px 20px; margin-bottom: 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.02); }
        .filter-panel-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 14px; }
        .filter-panel-title { font-size: 15px; font-weight: 700; color: var(--text-primary); display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
        .dimension-selector-row { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 12px; }
        .dimension-btn { padding: 6px 13px; border: 1px solid var(--border-color); border-radius: 20px; background: #f8fafc; color: var(--text-secondary); font-size: 12px; font-weight: 600; cursor: pointer; transition: 0.15s; }
        .dimension-btn:hover { background: #e2e8f0; color: var(--text-primary); }
        .dimension-btn.active { background: var(--primary); color: #fff; border-color: var(--primary); }
        .dynamic-subfilters-row { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; background: #f8fafc; border: 1px solid var(--border-color); padding: 12px 14px; border-radius: 8px; }
        .filter-input-group { display: flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 600; color: var(--text-secondary); flex-wrap: wrap; }
        .filter-input-group label { margin-bottom: 0; white-space: nowrap; }
        .filter-input-group input, .filter-input-group select { padding: 6px 10px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 12px; background: #fff; width: auto; max-width: 100%; }

        .data-card { background: var(--surface-card); border-radius: 12px; border: 1px solid var(--border-color); overflow: hidden; margin-bottom: 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.02); min-width: 0; }
        .data-card-header { padding: 16px 20px; background: #ffffff; border-bottom: 1px solid var(--border-color); font-size: 15px; font-weight: 700; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
        .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 16px; margin-bottom: 24px; }
        .kpi-card { background: var(--surface-card); padding: 18px 20px; border-radius: 12px; border: 1px solid var(--border-color); box-shadow: 0 1px 3px rgba(0,0,0,0.02); min-width: 0; }
        .kpi-title { font-size: 11px; font-weight: 700; color: var(--text-muted); text-transform: uppercase; margin-bottom: 6px; letter-spacing: 0.5px; }
        .kpi-value { font-size: 24px; font-weight: 800; color: var(--text-primary); }
        .kpi-card.alert-card { border-left: 4px solid var(--danger); }
        .kpi-card.success-card { border-left: 4px solid var(--success); }
        .kpi-card.info-card { border-left: 4px solid var(--primary); }

        .charts-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 20px; margin-bottom: 24px; }
        .charts-full-row { margin-bottom: 24px; }
        .two-col-sidebar-grid { display: grid; grid-template-columns: 340px minmax(0, 1fr); gap: 20px; align-items: start; }
        .chart-box { background: var(--surface-card); padding: 20px; border-radius: 12px; border: 1px solid var(--border-color); box-shadow: 0 1px 3px rgba(0,0,0,0.02); min-width: 0; overflow: hidden; }
        .chart-title { font-size: 14px; font-weight: 700; margin-bottom: 14px; color: var(--text-primary); }
        .chart-canvas-wrap { position: relative; width: 100%; height: 250px; }
        .chart-canvas-wrap.trend-wrap { height: 225px; }

        .table-responsive { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }
        table.data-table { width: 100%; border-collapse: collapse; font-size: 13px; text-align: left; }
        table.data-table th { background: #f8fafc; padding: 12px 18px; border-bottom: 1px solid var(--border-color); color: var(--text-secondary); font-weight: 700; font-size: 12px; text-transform: uppercase; letter-spacing: 0.3px; white-space: nowrap; }
        table.data-table td { padding: 14px 18px; border-bottom: 1px solid var(--border-color); vertical-align: middle; }
        table.data-table tr:hover { background: #f8fafc; }

        .badge { padding: 3px 8px; border-radius: 6px; font-weight: 700; text-transform: uppercase; font-size: 10px; display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
        .badge-pending { background: var(--warning-light); color: #b45309; border: 1px solid #fde68a; }
        .badge-unaddressed, .badge-status-unaddressed { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }
        .badge-acknowledged, .badge-status-acknowledged { background: #ede9fe; color: #6d28d9; border: 1px solid #ddd6fe; }
        .badge-ongoing, .badge-status-ongoing { background: #e0f2fe; color: #0369a1; border: 1px solid #bae6fd; }
        .badge-halted, .badge-status-halted { background: var(--warning-light); color: #b45309; border: 1px solid #fde68a; }
        .badge-resolved, .badge-verified, .badge-reviewed, .badge-actiontaken, .badge-approved, .badge-status-resolved { background: var(--success-light); color: #065f46; border: 1px solid #a7f3d0; }
        .badge-dismissed, .badge-unverified, .badge-rejected, .badge-status-dismissed, .badge-status-rejected, .badge-status-removed { background: var(--danger-light); color: #991b1b; border: 1px solid #fecaca; }
        .badge-offline { background: #f1f5f9; color: #64748b; border: 1px solid #cbd5e1; }

        .btn-primary, .btn-success, .btn-danger, .btn-secondary, .btn-warning, .btn-purple { padding: 7px 14px; border: none; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; transition: 0.15s; white-space: nowrap; }
        .btn-primary { background: var(--primary); color: #fff; }
        .btn-primary:hover { background: var(--primary-hover); }
        .btn-purple { background: #6366f1; color: #fff; }
        .btn-purple:hover { background: #4f46e5; }
        .btn-success { background: var(--success); color: #fff; }
        .btn-success:hover { background: #059669; }
        .btn-danger { background: var(--danger); color: #fff; }
        .btn-danger:hover { background: #dc2626; }
        .btn-warning { background: var(--warning); color: #fff; }
        .btn-warning:hover { background: #d97706; }
        .btn-secondary { background: #f1f5f9; color: var(--text-secondary); border: 1px solid var(--border-color); }
        .btn-secondary:hover { background: #e2e8f0; }

        #managerMap { height: 400px; width: 100%; position: relative; z-index: 1; }
        #mgrPickerMap { height: 180px; width: 100%; border-radius: 8px; border: 1px solid var(--border-color); margin: 6px 0 8px 0; }
        .inline-preview-map { height: 210px; width: 100%; border-radius: 8px; border: 1px solid var(--border-color); margin: 12px 0 4px 0; position: relative; z-index: 1; background: #f1f5f9; }
        .boundary-status-hint { display: block; margin-top: 6px; font-size: 11px; font-weight: 600; color: var(--text-secondary); }
        .boundary-status-hint.valid { color: #065f46; }
        .boundary-status-hint.invalid { color: #b91c1c; }

        .coords-row { display: flex; gap: 8px; align-items: stretch; flex-wrap: wrap; }
        .coords-row input { flex: 1 1 120px; min-width: 0; }
        .btn-gps { padding: 8px 12px; font-size: 12px; font-weight: 600; background: #eff6ff; color: var(--primary); border: 1px solid #bfdbfe; border-radius: 6px; cursor: pointer; }

        .feed-tabs-bar { display: flex; flex-wrap: wrap; gap: 8px; padding: 14px 20px; background: #ffffff; border-bottom: 1px solid var(--border-color); }
        .feed-tab-btn { padding: 6px 14px; border: 1px solid var(--border-color); border-radius: 20px; background: #fff; color: var(--text-secondary); font-size: 12px; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; transition: 0.15s; }
        .feed-tab-btn.active { background: var(--primary); color: #fff; border-color: var(--primary); }

        /* CLEAN WIREFRAME POST CARD LAYOUT (MODIFIED FOR MANAGER SIDE) */
        .feed-container, .submissions-grid { display: flex; flex-direction: column; gap: 16px; padding: 20px; }
        .post-card, .post-card-mgr {
            background: #ffffff;
            border-radius: 12px;
            border: 1px solid var(--border-color);
            box-shadow: 0 1px 4px rgba(15, 23, 42, 0.04);
            padding: 18px 20px;
            position: relative;
            display: flex;
            flex-direction: column;
            gap: 0;
            min-width: 0;
        }
        .post-card.highlighted { border-color: var(--primary); box-shadow: 0 0 14px rgba(37,99,235,0.35); }
        .post-card.reported-alert { border-left: 4px solid var(--danger); }

        .card-top-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 10px;
            flex-wrap: wrap;
            margin-bottom: 8px;
        }
        .card-user-meta {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 6px;
            font-size: 12px;
            min-width: 0;
        }
        .author-fullname-oneline { font-weight: 700; color: var(--text-primary); }
        .author-username-chip { color: var(--primary); font-weight: 700; }
        .author-address-chip { color: var(--text-secondary); font-size: 12px; overflow-wrap: anywhere; }

        .card-title-row {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 8px;
            margin-bottom: 5px;
        }
        .post-title {
            font-size: 16px;
            font-weight: 700;
            color: var(--text-primary);
            line-height: 1.35;
            overflow-wrap: anywhere;
        }
        .card-date-row {
            font-size: 12px;
            color: var(--text-muted);
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 8px;
        }

        .card-divider {
            border: 0;
            border-top: 1px solid var(--border-color);
            margin: 12px 0;
        }

        .card-body-section {
            display: flex;
            flex-direction: column;
            gap: 10px;
            min-width: 0;
        }
        .post-description {
            font-size: 14px;
            line-height: 1.55;
            color: #334155;
            overflow-wrap: anywhere;
            white-space: pre-line;
        }
        .post-explanation { background: #f8fafc; padding: 11px 13px; border-left: 3px solid var(--primary); font-size: 13px; color: #334155; border-radius: 0 6px 6px 0; overflow-wrap: anywhere; }
        .post-explanation.rejected-note { background: #fff5f5; border-left-color: var(--danger); color: #991b1b; }
        .completion-proof-box { background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 8px; padding: 12px; }
        .completion-proof-title { font-size: 12px; font-weight: 800; color: #065f46; margin-bottom: 8px; display: flex; align-items: center; justify-content: center; gap: 6px; }
        .post-report-alert-banner { background: #fff5f5; border: 1px solid #fecaca; color: #991b1b; padding: 10px 14px; border-radius: 8px; margin-bottom: 12px; font-size: 12px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }

        /* Moderation Report Sub-Cards */
        .mod-report-banner { background: #fef2f2; border: 1px solid #fecaca; border-left: 4px solid var(--danger); border-radius: 8px; padding: 10px 14px; font-size: 12px; color: #991b1b; margin-bottom: 12px; display: flex; flex-direction: column; gap: 4px; }
        .mod-subject-preview { background: #f8fafc; border: 1px solid var(--border-color); border-radius: 8px; padding: 14px; display: flex; flex-direction: column; gap: 10px; min-width: 0; }
        .mod-parent-context { background: #eff6ff; border: 1px solid #bfdbfe; border-left: 3px solid var(--primary); border-radius: 0 6px 6px 0; padding: 8px 12px; font-size: 12px; color: #1e3a8a; }

        /* Centered Media Container */
        .media-preview-box {
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            text-align: center;
            gap: 8px;
            background: #f8fafc;
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 12px;
        }
        .media-preview-img { max-width: 100%; max-height: 300px; width: auto; border-radius: 6px; border: 1px solid var(--border-color); object-fit: contain; display: block; margin: 0 auto; }
        .media-preview-video { max-width: 100%; max-height: 300px; border-radius: 6px; border: 1px solid var(--border-color); background: #000; display: block; margin: 0 auto; }
        .gdrive-btn { display: inline-flex; align-items: center; gap: 6px; padding: 7px 12px; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 12px; font-weight: 600; color: var(--primary); text-decoration: none; }
        .gdrive-btn:hover { background: #eff6ff; }

        /* Action Row */
        .card-actions-row {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
        }
        .card-actions-left, .card-actions-right {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 8px;
        }
        .btn-action-pill { display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px; border-radius: 6px; border: 1px solid var(--border-color); background: #fff; cursor: pointer; font-size: 12px; font-weight: 600; color: #334155; }
        .btn-action-pill:hover { background: #f8fafc; }
        .btn-action-pill:disabled { opacity: 0.6; cursor: wait; }

        /* Manager Bottom Testify Section */
        .card-testify-section {
            background: #f8fafc;
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 10px 14px;
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            font-size: 12px;
            font-weight: 600;
            color: var(--text-secondary);
        }
        .card-testify-metrics { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }

        .modal-overlay { display: none; position: fixed; inset: 0; background: rgba(15,23,42,0.65); z-index: 2000; align-items: flex-start; justify-content: center; overflow-y: auto; padding: max(16px, env(safe-area-inset-top, 16px)) 16px 24px 16px; }
        .modal-overlay.active { display: flex; }
        .modal-overlay.blocking-modal { z-index: 3000; background: rgba(15,23,42,0.82); }
        .modal-box { background: #fff; width: 100%; max-width: 540px; border-radius: 12px; margin: auto 0; max-height: calc(100vh - 48px); display: flex; flex-direction: column; overflow: hidden; box-shadow: 0 20px 40px rgba(0,0,0,0.25); }
        .modal-box > form { display: flex; flex-direction: column; flex: 1; min-height: 0; }
        .modal-header { padding: 14px 20px; background: #ffffff; border-bottom: 1px solid var(--border-color); display: flex; justify-content: space-between; align-items: center; flex-shrink: 0; gap: 10px; }
        .modal-title { font-size: 15px; font-weight: 700; color: var(--text-primary); }
        .modal-close { background: none; border: none; font-size: 22px; color: var(--text-muted); cursor: pointer; line-height: 1; padding: 2px 6px; }
        .modal-body { padding: 18px 20px; overflow-y: auto; flex: 1; min-height: 0; }
        .modal-footer { padding: 12px 20px; background: #f8fafc; border-top: 1px solid var(--border-color); display: flex; justify-content: flex-end; gap: 8px; flex-shrink: 0; flex-wrap: wrap; }
        .form-group { margin-bottom: 12px; }
        label { display: block; font-size: 12px; font-weight: 700; color: #334155; margin-bottom: 5px; }
        input, textarea, select { width: 100%; padding: 8px 11px; border: 1px solid var(--border-color); border-radius: 6px; font-size: 13px; color: var(--text-primary); }
        input:focus, textarea:focus, select:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 0 3px rgba(37,99,235,0.1); }

        .media-toggle-group { display: flex; gap: 8px; margin-bottom: 8px; }
        .media-toggle-btn { flex: 1; padding: 7px 10px; border: 1px solid var(--border-color); border-radius: 6px; background: #f8fafc; color: var(--text-secondary); font-size: 12px; font-weight: 600; cursor: pointer; text-align: center; }
        .media-toggle-btn.active { background: #eff6ff; border-color: var(--primary); color: var(--primary); font-weight: 700; }
        .media-hint { display: block; margin-top: 4px; font-size: 11px; color: var(--text-secondary); line-height: 1.35; }
        .media-hint.error-hint { color: var(--danger); font-weight: 600; }

        .ratio-bar-wrapper { margin-bottom: 15px; background: #f8fafc; padding: 12px; border-radius: 8px; border: 1px solid var(--border-color); }
        .ratio-bar-labels { display: flex; justify-content: space-between; font-size: 12px; font-weight: 700; margin-bottom: 6px; }
        .ratio-bar-container { display: flex; height: 10px; border-radius: 5px; overflow: hidden; background: #cbd5e1; }
        .ratio-bar-for { background: var(--success); transition: width 0.3s; }
        .ratio-bar-against { background: var(--danger); transition: width 0.3s; }
        .testimony-tabs { display: flex; gap: 6px; border-bottom: 2px solid var(--border-color); margin-bottom: 12px; }
        .testimony-tab-btn { border: none; background: none; padding: 6px 12px; font-weight: 600; font-size: 12px; color: var(--text-secondary); cursor: pointer; border-bottom: 3px solid transparent; margin-bottom: -2px; }
        .testimony-tab-btn.active { color: var(--primary); border-bottom-color: var(--primary); }
        .testimony-list-container, .reports-list-container { max-height: 240px; overflow-y: auto; display: flex; flex-direction: column; gap: 8px; }
        .testimony-card, .report-item-card { padding: 10px; border-radius: 6px; background: #f8fafc; border: 1px solid var(--border-color); font-size: 12px; }
        .report-item-card.pending-rep { background: #fff5f5; border-color: #fecaca; }
        .stock-pin-wrapper { background: none; border: none; }

        .deletion-choice-row { display: flex; gap: 10px; margin-top: 12px; flex-wrap: wrap; }
        .deletion-choice-row button { flex: 1 1 160px; padding: 10px 14px; font-size: 13px; font-weight: 700; }
        .appeals-section-header { font-size: 13px; font-weight: 800; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.4px; margin: 4px 0; padding-bottom: 6px; border-bottom: 1px solid var(--border-color); }

        @media (max-width: 1024px) {
            .sidebar { transform: translateX(-100%); width: var(--sidebar-width) !important; }
            .sidebar.mobile-open { transform: translateX(0); }
            .app-workspace { margin-left: 0 !important; }
            .mobile-menu-trigger { display: inline-flex; }
            .sidebar-collapse-btn { display: none; }
            .sidebar-overlay { display: none; position: fixed; inset: 0; background: rgba(15,23,42,0.6); z-index: 1550; }
            .sidebar-overlay.active { display: block; }
            .live-clock-pill .clock-sync-txt { display: none; }
        }

        @media (max-width: 880px) {
            .charts-row { grid-template-columns: minmax(0, 1fr); }
            .two-col-sidebar-grid { grid-template-columns: minmax(0, 1fr); }
        }

        @media (max-width: 768px) {
            .top-app-header { padding: 10px 14px; }
            .header-page-title { font-size: 14px; }
            .main-content { padding: 14px; }
            .filter-panel { padding: 14px; }
            .chart-box { padding: 14px; }
            .chart-canvas-wrap { height: 215px; }
            .chart-canvas-wrap.trend-wrap { height: 185px; }
            .data-card-header { padding: 12px 14px; font-size: 14px; }
            .feed-tabs-bar { padding: 12px 14px; gap: 6px; }
            .feed-container, .submissions-grid { padding: 14px; gap: 12px; }
            .post-card, .post-card-mgr { padding: 14px; }
            table.data-table th, table.data-table td { padding: 10px 12px; font-size: 12px; }
        }

        @media (max-width: 640px) {
            .header-actions-wrap { width: 100%; justify-content: space-between; }
            .dynamic-subfilters-row { flex-direction: column; align-items: stretch; gap: 10px; }
            .filter-input-group { width: 100%; justify-content: space-between; }
            .filter-input-group input, .filter-input-group select { flex: 1; min-width: 0; width: 100% !important; }
            .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
            .kpi-card { padding: 12px 14px; }
            .kpi-value { font-size: 20px; }
            .dimension-btn { padding: 5px 10px; font-size: 11px; }
            .data-card-header input, .data-card-header select { max-width: 100% !important; width: 100%; }
            #managerMap { height: 280px; }
            .card-actions-row { flex-direction: column; align-items: stretch; }
            .card-actions-left, .card-actions-right { width: 100%; justify-content: flex-start; }
            .modal-overlay { padding: 10px; }
            .modal-box { max-height: calc(100vh - 20px); }
            .modal-header, .modal-body, .modal-footer { padding: 12px 14px; }
        }

        @media (max-width: 380px) {
            .kpi-grid { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>

    <div class="sidebar-overlay" id="sidebarOverlay" onclick="App.toggleMobileSidebar()"></div>

    <aside class="sidebar" id="appSidebar">
        <div class="sidebar-brand">
            <div class="brand-text-wrap">
                <span class="brand-title">PWDB Portal</span>
                <span class="badge-mgr-tag">Manager</span>
            </div>
            <button type="button" class="sidebar-collapse-btn" id="btnCollapseSidebar" title="Toggle Sidebar" onclick="App.toggleDesktopSidebar()">◀</button>
        </div>

        <nav class="sidebar-nav">
            <button type="button" class="nav-item-btn active" id="tabNavAnalytics" onclick="App.switchView('analytics')">
                <span class="nav-icon">📊</span>
                <span class="nav-label">Analytics</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavTasks" onclick="App.switchView('tasks')">
                <span class="nav-icon">📋</span>
                <span class="nav-label">Tasks Queue</span>
                <span class="counter-badge tasks-badge" id="badgeTasks">0</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavSubmissions" onclick="App.switchView('submissions')">
                <span class="nav-icon">📥</span>
                <span class="nav-label">Citizen Submissions</span>
                <span class="counter-badge" id="badgeSubmissions">0</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavModeration" onclick="App.switchView('moderation')">
                <span class="nav-icon">🛡️</span>
                <span class="nav-label">Moderation Reports</span>
                <span class="counter-badge" id="badgeModeration">0</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavRegistrations" onclick="App.switchView('registrations')">
                <span class="nav-icon">👥</span>
                <span class="nav-label">Registrations</span>
                <span class="counter-badge" id="badgeRegistrations">0</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavMapFeed" onclick="App.switchView('mapFeed')">
                <span class="nav-icon">📍</span>
                <span class="nav-label">Live Map &amp; Feed</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavUsers" onclick="App.switchView('users')">
                <span class="nav-icon">👤</span>
                <span class="nav-label">Users &amp; Safeguards</span>
                <span class="counter-badge" id="badgeUsers">0</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavCategories" onclick="App.switchView('categories')">
                <span class="nav-icon">⚙️</span>
                <span class="nav-label">Post Categories</span>
            </button>
        </nav>

        <div class="sidebar-footer">
            <div class="manager-info">
                <span class="manager-name"><?= htmlspecialchars($currentManager['username']) ?></span>
                <span class="manager-sub">Active Manager</span>
            </div>
            <a href="logout.php?scope=manager" class="logout-btn" title="Sign Out">Exit</a>
        </div>
    </aside>

    <div class="app-workspace">
        <header class="top-app-header">
            <div class="header-title-wrap">
                <button type="button" class="mobile-menu-trigger" onclick="App.toggleMobileSidebar()">☰</button>
                <h1 class="header-page-title" id="activePageHeaderTitle">Manager Analytics</h1>
            </div>
            <div class="header-actions-wrap">
                <div class="live-clock-pill" title="Real-time Manila clock & auto-sync across all tabs">
                    <span class="live-dot" id="liveSyncDot"></span>
                    <span id="liveManilaClock">--:--:--</span>
                    <span class="clock-sync-txt" style="color:var(--text-muted);" id="liveSyncCountdown">(Sync: 10s)</span>
                    <button type="button" class="clock-toggle-btn" id="btnToggleAutoSync" onclick="App.toggleAutoSync()">Pause</button>
                </div>
                <button type="button" class="btn-primary" onclick="App.openManagerPostModal()">+ Post Notice</button>
            </div>
        </header>

        <main class="main-content">
            <!-- 1. MULTI-DIMENSIONAL ANALYTICS -->
            <section id="viewAnalytics" class="view-section active">
                <div class="filter-panel">
                    <div class="filter-panel-header">
                        <div class="filter-panel-title">
                            <span>🧭 Dimensional Analytics Filter</span>
                            <small style="color:var(--text-secondary); font-weight:normal;" id="analyticsWindowLabel">(All Time)</small>
                        </div>
                        <button type="button" class="btn-success" onclick="App.exportExcel()">📥 Export Filtered Report (.CSV)</button>
                    </div>

                    <div class="dimension-selector-row" id="dimensionSelectorBar">
                        <button type="button" class="dimension-btn active" data-dim="all" onclick="App.setDimension('all')">All Time</button>
                        <button type="button" class="dimension-btn" data-dim="day" onclick="App.setDimension('day')">Last 24h</button>
                        <button type="button" class="dimension-btn" data-dim="week" onclick="App.setDimension('week')">Last 7 Days</button>
                        <button type="button" class="dimension-btn" data-dim="month" onclick="App.setDimension('month')">Last 30 Days</button>
                        <button type="button" class="dimension-btn" data-dim="year" onclick="App.setDimension('year')">This Year (<?= date('Y') ?>)</button>
                        <button type="button" class="dimension-btn" data-dim="specific_date" onclick="App.setDimension('specific_date')">Specific Day</button>
                        <button type="button" class="dimension-btn" data-dim="date_range" onclick="App.setDimension('date_range')">Day Range</button>
                        <button type="button" class="dimension-btn" data-dim="specific_week" onclick="App.setDimension('specific_week')">Specific Week</button>
                        <button type="button" class="dimension-btn" data-dim="week_range" onclick="App.setDimension('week_range')">Week Range</button>
                        <button type="button" class="dimension-btn" data-dim="specific_month" onclick="App.setDimension('specific_month')">Specific Month</button>
                        <button type="button" class="dimension-btn" data-dim="month_range" onclick="App.setDimension('month_range')">Month Range</button>
                        <button type="button" class="dimension-btn" data-dim="specific_year" onclick="App.setDimension('specific_year')">Specific Year</button>
                        <button type="button" class="dimension-btn" data-dim="year_range" onclick="App.setDimension('year_range')">Year Range</button>
                    </div>

                    <div class="dynamic-subfilters-row">
                        <div class="filter-input-group" id="wrapSpecificDate" style="display:none;">
                            <label>Day:</label>
                            <input type="date" id="inputSpecificDate" value="<?= date('Y-m-d') ?>" onchange="App.loadAnalytics(true)">
                        </div>
                        <div class="filter-input-group" id="wrapDateRange" style="display:none;">
                            <label>From:</label>
                            <input type="date" id="inputStartDate" value="<?= date('Y-m-d', strtotime('-6 days')) ?>" onchange="App.loadAnalytics(true)">
                            <label>To:</label>
                            <input type="date" id="inputEndDate" value="<?= date('Y-m-d') ?>" onchange="App.loadAnalytics(true)">
                        </div>
                        <div class="filter-input-group" id="wrapSpecificWeek" style="display:none;">
                            <label>Week:</label>
                            <input type="week" id="inputSpecificWeek" value="<?= $defaultWeek ?>" onchange="App.loadAnalytics(true)">
                        </div>
                        <div class="filter-input-group" id="wrapWeekRange" style="display:none;">
                            <label>From Week:</label>
                            <input type="week" id="inputStartWeek" value="<?= $defaultWeek ?>" onchange="App.loadAnalytics(true)">
                            <label>To Week:</label>
                            <input type="week" id="inputEndWeek" value="<?= $defaultWeek ?>" onchange="App.loadAnalytics(true)">
                        </div>
                        <div class="filter-input-group" id="wrapSpecificMonth" style="display:none;">
                            <label>Month:</label>
                            <input type="month" id="inputSpecificMonth" value="<?= $defaultMonth ?>" onchange="App.loadAnalytics(true)">
                        </div>
                        <div class="filter-input-group" id="wrapMonthRange" style="display:none;">
                            <label>From Month:</label>
                            <input type="month" id="inputStartMonth" value="<?= date('Y-01') ?>" onchange="App.loadAnalytics(true)">
                            <label>To Month:</label>
                            <input type="month" id="inputEndMonth" value="<?= $defaultMonth ?>" onchange="App.loadAnalytics(true)">
                        </div>
                        <div class="filter-input-group" id="wrapSpecificYear" style="display:none;">
                            <label>Year:</label>
                            <input type="number" id="inputSpecificYear" min="2000" max="2100" value="<?= date('Y') ?>" onchange="App.loadAnalytics(true)" style="width:90px;">
                        </div>
                        <div class="filter-input-group" id="wrapYearRange" style="display:none;">
                            <label>From Year:</label>
                            <input type="number" id="inputStartYear" min="2000" max="2100" value="<?= ((int)date('Y') - 1) ?>" onchange="App.loadAnalytics(true)" style="width:90px;">
                            <label>To Year:</label>
                            <input type="number" id="inputEndYear" min="2000" max="2100" value="<?= date('Y') ?>" onchange="App.loadAnalytics(true)" style="width:90px;">
                        </div>

                        <div class="filter-input-group">
                            <label>Category:</label>
                            <select id="selectCategoryFilter" onchange="App.loadAnalytics(true)">
                                <option value="0">All Categories</option>
                                <?php foreach ($postTypes as $pt): ?>
                                    <option value="<?= htmlspecialchars($pt['type_id']) ?>"><?= htmlspecialchars($pt['type_name']) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>

                        <div class="filter-input-group">
                            <label>Status:</label>
                            <select id="selectStatusFilter" onchange="App.loadAnalytics(true)">
                                <option value="all">All Statuses</option>
                                <option value="unaddressed">Unaddressed</option>
                                <option value="acknowledged">Acknowledged</option>
                                <option value="on-going">On-going</option>
                                <option value="halted">Halted</option>
                                <option value="resolved">Resolved</option>
                                <option value="dismissed">Dismissed</option>
                            </select>
                        </div>

                        <button type="button" class="btn-secondary" onclick="App.resetAnalyticsFilter()">↺ Reset Filters</button>
                    </div>
                </div>

                <div class="kpi-grid">
                    <div class="kpi-card info-card"><div class="kpi-title">Total Filtered Posts</div><div class="kpi-value" id="kpiTotalPosts">0</div></div>
                    <div class="kpi-card alert-card"><div class="kpi-title">Active Hazards</div><div class="kpi-value" id="kpiHazards">0</div></div>
                    <div class="kpi-card success-card"><div class="kpi-title">Resolved Issues</div><div class="kpi-value" id="kpiCompleted">0</div></div>
                    <div class="kpi-card"><div class="kpi-title">Dismissed Issues</div><div class="kpi-value" id="kpiDismissed">0</div></div>
                    <div class="kpi-card alert-card"><div class="kpi-title">Unattended Pending</div><div class="kpi-value" id="kpiUnattended">0</div></div>
                    <div class="kpi-card info-card"><div class="kpi-title">Active Citizens</div><div class="kpi-value" id="kpiCitizens">0</div></div>
                    <div class="kpi-card"><div class="kpi-title">Engagement Ratio</div><div class="kpi-value" id="kpiEngagement">0.0</div></div>
                </div>

                <div class="charts-row">
                    <div class="chart-box">
                        <div class="chart-title">Posts by Issue Category</div>
                        <div class="chart-canvas-wrap"><canvas id="categoryChart"></canvas></div>
                    </div>
                    <div class="chart-box">
                        <div class="chart-title">Status Breakdown</div>
                        <div class="chart-canvas-wrap"><canvas id="statusChart"></canvas></div>
                    </div>
                </div>

                <div class="charts-full-row">
                    <div class="chart-box">
                        <div class="chart-title">Activity Trend Over Filtered Period</div>
                        <div class="chart-canvas-wrap trend-wrap"><canvas id="trendChart"></canvas></div>
                    </div>
                </div>

                <div class="data-card">
                    <div class="data-card-header">
                        <span>Top Ranked Community Posts (Filtered)</span>
                        <small style="color:var(--text-muted);">Ranked by testimony upvotes &amp; testimonies</small>
                    </div>
                    <div class="table-responsive">
                        <table class="data-table">
                            <thead><tr><th>Post ID</th><th>Title</th><th>Category</th><th>Status</th><th>Upvotes</th><th>Downvotes</th><th>Testimonies</th></tr></thead>
                            <tbody id="rankingsTableBody"><tr><td colspan="7" style="text-align:center;">Loading...</td></tr></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- 2. TASKS WORKSPACE -->
            <section id="viewTasks" class="view-section">
                <div class="data-card">
                    <div class="data-card-header">
                        <span>Operational Tasks Queue</span>
                        <input type="text" id="mgrTasksSearch" placeholder="Search task title..." oninput="App.filterTasks(this.value)" style="max-width:240px; padding:6px 12px; border:1px solid var(--border-color); border-radius:6px; font-size:12px;">
                    </div>
                    <div class="feed-tabs-bar" id="tasksFilterTabs">
                        <button type="button" class="feed-tab-btn active" data-task-tab="active" onclick="App.setTaskTab('active')">All Active Tasks <span id="taskCntActive">0</span></button>
                        <button type="button" class="feed-tab-btn" data-task-tab="acknowledged" onclick="App.setTaskTab('acknowledged')">Acknowledged <span id="taskCntAcknowledged">0</span></button>
                        <button type="button" class="feed-tab-btn" data-task-tab="on-going" onclick="App.setTaskTab('on-going')">On-going <span id="taskCntOngoing">0</span></button>
                        <button type="button" class="feed-tab-btn" data-task-tab="halted" onclick="App.setTaskTab('halted')">Halted <span id="taskCntHalted">0</span></button>
                        <button type="button" class="feed-tab-btn" data-task-tab="completed" onclick="App.setTaskTab('completed')">✓ Completed <span id="taskCntCompleted">0</span></button>
                    </div>
                    <div id="tasksContainer" class="feed-container">
                        <div style="text-align:center; color:var(--text-muted);">Loading tasks...</div>
                    </div>
                </div>
            </section>

            <!-- 3. SUBMISSIONS (WITH INLINE SINGLE-PIN MAP PREVIEW) -->
            <section id="viewSubmissions" class="view-section">
                <div class="data-card">
                    <div class="data-card-header">
                        <span>Citizen Issue Submissions</span>
                        <input type="text" id="mgrSubmissionsSearch" placeholder="Search submissions..." oninput="App.filterSubmissions(this.value)" style="max-width:240px; padding:6px 12px; border:1px solid var(--border-color); border-radius:6px; font-size:12px;">
                    </div>
                    <div class="feed-tabs-bar" id="submissionsFilterTabs">
                        <button type="button" class="feed-tab-btn active" data-sub-tab="pending" onclick="App.setSubmissionTab('pending')">Pending Review <span id="subCntPending">0</span></button>
                        <button type="button" class="feed-tab-btn" data-sub-tab="history" onclick="App.setSubmissionTab('history')">📜 History (All) <span id="subCntHistory">0</span></button>
                        <button type="button" class="feed-tab-btn" data-sub-tab="approved" onclick="App.setSubmissionTab('approved')">✓ Approved <span id="subCntApproved">0</span></button>
                        <button type="button" class="feed-tab-btn" data-sub-tab="rejected" onclick="App.setSubmissionTab('rejected')">✕ Rejected <span id="subCntRejected">0</span></button>
                    </div>
                    <div id="submissionsContainer" class="submissions-grid">
                        <div style="text-align:center; color:var(--text-muted);">Loading submissions...</div>
                    </div>
                </div>
            </section>

            <!-- 4. MODERATION & APPEALS SUB-TAB -->
            <section id="viewModeration" class="view-section">
                <div class="data-card">
                    <div class="data-card-header">
                        <span>Moderation Reports &amp; Appeals</span>
                        <input type="text" id="moderationSearchInput" placeholder="Search reports or appeals..." oninput="App.handleModerationSearch(this.value)" style="max-width:240px; padding:6px 12px; border:1px solid var(--border-color); border-radius:6px; font-size:12px;">
                    </div>
                    <div class="feed-tabs-bar" id="moderationFilterTabs">
                        <button type="button" class="feed-tab-btn active" data-mod-tab="pending" onclick="App.setModerationTab('pending')">Pending Reports <span id="modCntPending">0</span></button>
                        <button type="button" class="feed-tab-btn" data-mod-tab="appeals" onclick="App.setModerationTab('appeals')">⚖️ Appeals <span id="modCntAppeals">0</span></button>
                        <button type="button" class="feed-tab-btn" data-mod-tab="history" onclick="App.setModerationTab('history')">📜 History (All) <span id="modCntHistory">0</span></button>
                        <button type="button" class="feed-tab-btn" data-mod-tab="action" onclick="App.setModerationTab('action')">✓ Action Taken <span id="modCntAction">0</span></button>
                        <button type="button" class="feed-tab-btn" data-mod-tab="dismissed" onclick="App.setModerationTab('dismissed')">✕ Dismissed <span id="modCntDismissed">0</span></button>
                    </div>
                    <div id="moderationContainer" class="submissions-grid">
                        <div style="text-align:center; color:var(--text-muted);">Loading reports queue...</div>
                    </div>
                </div>
            </section>

            <!-- 5. REGISTRATIONS -->
            <section id="viewRegistrations" class="view-section">
                <div class="data-card">
                    <div class="data-card-header">
                        <span>Citizen Registrations</span>
                        <input type="text" id="registrationsSearchInput" placeholder="Search applicant..." oninput="App.handleRegistrationSearch(this.value)" style="max-width:240px; padding:6px 12px; border:1px solid var(--border-color); border-radius:6px; font-size:12px;">
                    </div>
                    <div class="feed-tabs-bar" id="registrationsFilterTabs">
                        <button type="button" class="feed-tab-btn active" data-reg-tab="pending" onclick="App.setRegistrationTab('pending')">Pending Review <span id="regCntPending">0</span></button>
                        <button type="button" class="feed-tab-btn" data-reg-tab="history" onclick="App.setRegistrationTab('history')">📜 History (All) <span id="regCntHistory">0</span></button>
                        <button type="button" class="feed-tab-btn" data-reg-tab="approved" onclick="App.setRegistrationTab('approved')">✓ Approved <span id="regCntApproved">0</span></button>
                        <button type="button" class="feed-tab-btn" data-reg-tab="rejected" onclick="App.setRegistrationTab('rejected')">✕ Rejected <span id="regCntRejected">0</span></button>
                    </div>
                    <div id="registrationsContainer" class="submissions-grid">
                        <div style="text-align:center; color:var(--text-muted);">Loading registrations...</div>
                    </div>
                </div>
            </section>

            <!-- 6. MAP & FEED -->
            <section id="viewMapFeed" class="view-section">
                <div class="data-card" style="margin-bottom:20px;">
                    <div class="data-card-header">
                        <span>Infrastructure Geographic Overview (Barangay San Miguel)</span>
                        <small style="color:var(--text-muted);">Blue dashed outline marks the Barangay San Miguel boundary.</small>
                    </div>
                    <div id="managerMap"></div>
                </div>
                <div class="data-card">
                    <div class="data-card-header">
                        <span>Community Live Feed</span>
                        <input type="text" id="mgrFeedSearch" placeholder="Search post title..." oninput="App.handleFeedSearchInput(this.value)" style="max-width:240px; padding:6px 12px; border:1px solid var(--border-color); border-radius:6px; font-size:12px;">
                    </div>
                    <div class="feed-tabs-bar" id="feedFilterTabs">
                        <button type="button" class="feed-tab-btn active" data-tab="all_active" onclick="App.setFeedTab('all_active')">All Active <span id="tabCntAllActive">0</span></button>
                        <button type="button" class="feed-tab-btn" data-tab="all" onclick="App.setFeedTab('all')">All Posts <span id="tabCntAll">0</span></button>
                        <button type="button" class="feed-tab-btn" data-tab="unverified" onclick="App.setFeedTab('unverified')">Unverified <span id="tabCntUnverified">0</span></button>
                        <button type="button" class="feed-tab-btn" data-tab="verified" onclick="App.setFeedTab('verified')">Verified <span id="tabCntVerified">0</span></button>
                        <button type="button" class="feed-tab-btn" data-tab="unaddressed" onclick="App.setFeedTab('unaddressed')">Unaddressed <span id="tabCntUnaddressed">0</span></button>
                        <button type="button" class="feed-tab-btn" data-tab="acknowledged" onclick="App.setFeedTab('acknowledged')">Acknowledged <span id="tabCntAcknowledged">0</span></button>
                        <button type="button" class="feed-tab-btn" data-tab="ongoing" onclick="App.setFeedTab('ongoing')">On-going <span id="tabCntOngoing">0</span></button>
                        <button type="button" class="feed-tab-btn" data-tab="halted" onclick="App.setFeedTab('halted')">Halted <span id="tabCntHalted">0</span></button>
                        <button type="button" class="feed-tab-btn" data-tab="resolved" onclick="App.setFeedTab('resolved')">Resolved <span id="tabCntResolved">0</span></button>
                        <button type="button" class="feed-tab-btn" data-tab="dismissed" onclick="App.setFeedTab('dismissed')">Dismissed <span id="tabCntDismissed">0</span></button>
                        <button type="button" class="feed-tab-btn" data-tab="reported" onclick="App.setFeedTab('reported')">🚩 Reported <span id="tabCntReported">0</span></button>
                    </div>
                    <div id="activeFeedContainer" class="feed-container"></div>
                    <div id="mgrFeedSentinel" style="height:1px;"></div>
                    <div id="mgrFeedSpinner" style="text-align:center; padding:18px; color:var(--primary); display:none;">Loading more...</div>
                    <div id="mgrFeedEndOfFeed" style="text-align:center; padding:14px; color:var(--text-muted); display:none;">End of feed</div>
                </div>
            </section>

            <!-- 7. USERS, SAFEGUARDS & DEACTIVATION RECOVERY -->
            <section id="viewUsers" class="view-section">
                <div class="data-card">
                    <div class="data-card-header">
                        <span>Citizens, Safeguards &amp; Accounts Directory</span>
                        <input type="text" id="usersSearchInput" placeholder="Search citizens..." oninput="App.handleUserSearch(this.value)" style="max-width:240px; padding:6px 12px; border:1px solid var(--border-color); border-radius:6px; font-size:12px;">
                    </div>
                    <div class="feed-tabs-bar" id="usersFilterTabs">
                        <button type="button" class="feed-tab-btn active" data-usr-tab="all" onclick="App.setUserTab('all')">Active Users <span id="usrCntAll">0</span></button>
                        <button type="button" class="feed-tab-btn" data-usr-tab="online" onclick="App.setUserTab('online')">🟢 Online <span id="usrCntOnline">0</span></button>
                        <button type="button" class="feed-tab-btn" data-usr-tab="offline" onclick="App.setUserTab('offline')">⚪ Offline <span id="usrCntOffline">0</span></button>
                        <button type="button" class="feed-tab-btn" data-usr-tab="requests" onclick="App.setUserTab('requests')">📩 Account Requests <span id="usrCntRequests">0</span></button>
                        <button type="button" class="feed-tab-btn" data-usr-tab="deletions" onclick="App.setUserTab('deletions')">🗑️ Deletion Requests <span id="usrCntDeletions">0</span></button>
                        <button type="button" class="feed-tab-btn" data-usr-tab="deactivated" onclick="App.setUserTab('deactivated')">✕ Deactivated (Recovery) <span id="usrCntDeactivated">0</span></button>
                    </div>
                    <div id="usersContainer" class="submissions-grid">
                        <div style="text-align:center; color:var(--text-muted);">Loading citizens and safeguards...</div>
                    </div>
                </div>
            </section>

            <!-- 8. CATEGORIES -->
            <section id="viewCategories" class="view-section">
                <div class="two-col-sidebar-grid">
                    <div class="data-card">
                        <div class="data-card-header">Add Category</div>
                        <form id="formAddType" onsubmit="App.addCategory(event)" style="padding: 20px;">
                            <div class="form-group"><label>Category Name *</label><input type="text" name="type_name" required></div>
                            <div class="form-group"><label>Map Pin Color *</label><input type="color" name="pin_color" value="#2563eb" style="height: 40px; padding: 2px;"></div>
                            <button type="submit" class="btn-primary" style="width:100%; margin-top:8px;">Create Category</button>
                        </form>
                    </div>
                    <div class="data-card">
                        <div class="data-card-header">System Configured Categories</div>
                        <div class="table-responsive">
                            <table class="data-table">
                                <thead><tr><th>ID</th><th>Name</th><th>Pin Color</th><th>Status</th><th>Action</th></tr></thead>
                                <tbody id="categoriesTableBody"><tr><td colspan="5" style="text-align:center;">Loading...</td></tr></tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </section>
        </main>
    </div>

    <!-- BLOCKING ADMIN DELETION PERMISSION MODAL -->
    <div class="modal-overlay blocking-modal" id="adminDeletionConsentModal">
        <div class="modal-box" style="border-top: 4px solid var(--danger);">
            <div class="modal-header">
                <h3 class="modal-title" style="color: var(--danger);">⚠️ Admin requesting permission to delete account</h3>
            </div>
            <div class="modal-body">
                <p style="font-size:13px; color:var(--text-secondary); margin-bottom:12px; line-height:1.5;">
                    The Super Admin has requested permission to permanently delete your manager account (<strong>@<?= htmlspecialchars($currentManager['username']) ?></strong>).
                </p>
                <div class="post-explanation rejected-note" style="margin-bottom:12px;">
                    <strong>Admin's Reason:</strong> <span id="adminDelReqReason"></span><br>
                    <small style="color:#64748b;" id="adminDelReqMeta"></small>
                </div>

                <div id="adminDelPrimaryChoices" class="deletion-choice-row">
                    <button type="button" class="btn-danger" id="btnDelConsentYes" onclick="App.approveAdminDeletion()">Yes — Delete My Account</button>
                    <button type="button" class="btn-secondary" id="btnDelConsentNoStart" onclick="App.showDeletionAppealForm()">No — Decline &amp; Appeal</button>
                </div>

                <form id="adminDelAppealForm" style="display:none; margin-top:14px;" onsubmit="App.submitDeletionAppeal(event)">
                    <div class="form-group">
                        <label>Reason / Appeal for Declining Deletion *</label>
                        <textarea name="appeal_reason" id="adminDelAppealInput" rows="3" required placeholder="State your reason or appeal for declining account deletion..."></textarea>
                    </div>
                    <div style="display:flex; justify-content:flex-end; gap:8px;">
                        <button type="button" class="btn-secondary" onclick="App.cancelDeletionAppealForm()">Back</button>
                        <button type="submit" class="btn-primary" id="btnSubmitDelAppeal">Submit "No" &amp; Appeal</button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <!-- CREATE MANAGER NOTICE MODAL -->
    <div class="modal-overlay" id="managerPostModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Create Official Public Notice</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('managerPostModal')">&times;</button>
            </div>
            <form onsubmit="App.publishManagerPost(event)">
                <div class="modal-body">
                    <div class="form-group"><label>Title *</label><input type="text" name="title" required placeholder="e.g. Scheduled Road Closure"></div>
                    <div class="form-group">
                        <label>Category *</label>
                        <select name="type_id" required>
                            <option value="">-- Select Category --</option>
                            <?php foreach ($postTypes as $pt): ?>
                                <option value="<?= htmlspecialchars($pt['type_id']) ?>"><?= htmlspecialchars($pt['type_name']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Initial Status *</label>
                        <select name="status" required>
                            <option value="unaddressed" selected>Unaddressed</option>
                            <option value="acknowledged">Acknowledged</option>
                            <option value="on-going">On-going</option>
                            <option value="halted">Halted</option>
                        </select>
                    </div>
                    <div class="form-group"><label>Description *</label><textarea name="description" rows="2" required placeholder="Public announcement details..."></textarea></div>

                    <div class="form-group">
                        <label>Media / Evidence *</label>
                        <div class="media-toggle-group">
                            <button type="button" class="media-toggle-btn active" id="mgrMediaBtnUpload" onclick="App.switchMediaOption('upload')">Upload File (&le;15MB)</button>
                            <button type="button" class="media-toggle-btn" id="mgrMediaBtnGdrive" onclick="App.switchMediaOption('gdrive')">Google Drive Link</button>
                        </div>
                        <input type="hidden" name="media_option" id="mgrMediaOption" value="upload">
                        <div id="mgrMediaUploadWrap">
                            <input type="file" name="media_file" id="mgrMediaFileInput" accept="image/jpeg,image/png,image/gif,image/webp,video/mp4,video/webm,video/quicktime,application/pdf" required onchange="App.handleMediaFileSelect(this)">
                            <small class="media-hint" id="mgrMediaHint">Max 15 MB direct to DB. Allowed: JPG, PNG, GIF, WEBP, MP4, WEBM, MOV, PDF.</small>
                        </div>
                        <div id="mgrMediaGdriveWrap" style="display:none;">
                            <input type="url" name="gdrive_link" id="mgrGdriveInput" placeholder="https://drive.google.com/...">
                            <small class="media-hint">Use a Google Drive link for files larger than 15 MB or folders.</small>
                        </div>
                    </div>

                    <div class="form-group"><label>Stakeholders (optional)</label><input type="text" name="stakeholders" placeholder="e.g. DPWH, Municipal Office"></div>
                    <div class="form-group">
                        <label>Pin Location Within Barangay San Miguel Boundary *</label>
                        <div id="mgrPickerMap"></div>
                        <div class="coords-row">
                            <input type="number" step="any" name="latitude" id="mgrInputLat" placeholder="Latitude" required oninput="App.syncInputsToPickerMap()">
                            <input type="number" step="any" name="longitude" id="mgrInputLng" placeholder="Longitude" required oninput="App.syncInputsToPickerMap()">
                            <button type="button" class="btn-gps" onclick="App.fetchGPS()">📍 GPS</button>
                        </div>
                        <small class="boundary-status-hint" id="mgrBoundaryHint">Tap inside the blue dashed Barangay San Miguel perimeter.</small>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('managerPostModal')">Cancel</button>
                    <button type="submit" class="btn-primary" id="btnPublishManagerPost">Publish Notice</button>
                </div>
            </form>
        </div>
    </div>

    <!-- UPDATE STATUS MODAL -->
    <div class="modal-overlay" id="updateStatusModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title" id="updateStatusModalTitle">Update Post Status</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('updateStatusModal')">&times;</button>
            </div>
            <form id="updateStatusForm" onsubmit="App.submitUpdateStatus(event)">
                <input type="hidden" name="post_id" id="statusPostId">
                <input type="hidden" name="origin_table" id="statusOriginTable">
                <input type="hidden" name="source_context" id="statusSourceContext">
                <div class="modal-body">
                    <div class="form-group">
                        <label>Status *</label>
                        <select name="status" id="statusSelect" required onchange="App.handleStatusSelectChange()"></select>
                        <small class="media-hint" id="statusContextHint"></small>
                    </div>
                    <div class="form-group" id="statusProofImageGroup" style="display:none;">
                        <label>Completion Image Proof (Required for Resolved) *</label>
                        <input type="file" name="proof_image" id="statusProofImageInput" accept="image/jpeg,image/png,image/gif,image/webp" onchange="App.validateProofFileInput(this, 'statusProofHint')">
                        <small class="media-hint" id="statusProofHint">Required: JPG, PNG, GIF, or WEBP (&le; 15 MB).</small>
                    </div>
                    <div class="form-group" id="statusExplanationGroup">
                        <label id="statusExplanationLabel">Resolution Note / Explanation</label>
                        <textarea name="explanation" id="statusExplanation" rows="3" placeholder="Note or reason for the citizen..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('updateStatusModal')">Cancel</button>
                    <button type="submit" class="btn-primary" id="btnSubmitStatusUpdate">Update Status</button>
                </div>
            </form>
        </div>
    </div>

    <!-- RESOLVE WITH MANDATORY IMAGE PROOF MODAL (TASKS TAB) -->
    <div class="modal-overlay" id="resolveWithProofModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Mark Resolved (Image Proof Required)</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('resolveWithProofModal')">&times;</button>
            </div>
            <form onsubmit="App.submitResolveWithProof(event)">
                <input type="hidden" name="item_id" id="resolveProofPostId">
                <input type="hidden" name="origin_table" id="resolveProofOrigin">
                <div class="modal-body">
                    <p style="font-size:13px; color:var(--text-secondary); margin-bottom:12px;">
                        Resolving Task: <strong id="resolveProofTitle"></strong>
                    </p>
                    <div class="form-group">
                        <label>Completion Image Proof (JPG, PNG, GIF, WEBP &le; 15MB) *</label>
                        <input type="file" name="proof_image" id="resolveProofFileInput" accept="image/jpeg,image/png,image/gif,image/webp" required onchange="App.validateProofFileInput(this, 'resolveProofHint')">
                        <small class="media-hint" id="resolveProofHint">Upload photographic proof that the issue has been resolved.</small>
                    </div>
                    <div class="form-group">
                        <label>Resolution Explanation *</label>
                        <textarea name="explanation" id="resolveProofExplanation" rows="3" required placeholder="Describe the completed work or resolution..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('resolveWithProofModal')">Cancel</button>
                    <button type="submit" class="btn-success" id="btnSubmitResolveProof">✓ Confirm Resolved</button>
                </div>
            </form>
        </div>
    </div>

    <!-- RESOLVE DEACTIVATION APPEAL MODAL -->
    <div class="modal-overlay" id="resolveDeactAppealModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Review Deactivation Appeal</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('resolveDeactAppealModal')">&times;</button>
            </div>
            <form onsubmit="App.submitResolveDeactAppeal(event)">
                <input type="hidden" name="appeal_id" id="deactAppealResolveId">
                <div class="modal-body">
                    <p style="font-size:13px; color:var(--text-secondary); margin-bottom:10px;">
                        Applicant: <strong id="deactAppealUserLabel"></strong>
                    </p>
                    <div class="post-explanation rejected-note" style="margin-bottom:10px;">
                        <strong>Deactivation Reason:</strong> <span id="deactAppealOrigReason"></span>
                    </div>
                    <div class="post-explanation" style="margin-bottom:12px;">
                        <strong>User's Appeal:</strong> "<span id="deactAppealStatement"></span>"
                    </div>
                    <div class="form-group">
                        <label>Manager Decision *</label>
                        <select name="decision" id="deactAppealDecisionSelect" required onchange="App.handleDeactAppealDecisionChange()">
                            <option value="recover">Recover Account (Reinstate User &amp; Pardon Active Warnings)</option>
                            <option value="dismiss">Dismiss Appeal (Requires Reason)</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label id="deactAppealNoteLabel">Manager Note (optional for recovery)</label>
                        <textarea name="manager_note" id="deactAppealNoteInput" rows="3" placeholder="Enter note or dismissal reason..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('resolveDeactAppealModal')">Cancel</button>
                    <button type="submit" class="btn-primary" id="btnSubmitDeactAppealResolve">Confirm Decision</button>
                </div>
            </form>
        </div>
    </div>

    <!-- POST TESTIMONIES INSPECTOR MODAL -->
    <div class="modal-overlay" id="postTestimoniesModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title" id="mgrTestimoniesTitle">Post Testimonies</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('postTestimoniesModal')">&times;</button>
            </div>
            <div class="modal-body">
                <div class="ratio-bar-wrapper">
                    <div class="ratio-bar-labels">
                        <span style="color:var(--success);" id="mgrLabelForRatio">For: 0 (0%)</span>
                        <span style="color:var(--danger);" id="mgrLabelAgainstRatio">Against: 0 (0%)</span>
                    </div>
                    <div class="ratio-bar-container">
                        <div class="ratio-bar-for" id="mgrBarForRatio" style="width: 50%;"></div>
                        <div class="ratio-bar-against" id="mgrBarAgainstRatio" style="width: 50%;"></div>
                    </div>
                </div>

                <div class="testimony-tabs">
                    <button type="button" class="testimony-tab-btn active" id="mgrTabTestimoniesFor" onclick="App.switchTestimonyTab('for')">👍 For (<span id="mgrCountTabFor">0</span>)</button>
                    <button type="button" class="testimony-tab-btn" id="mgrTabTestimoniesAgainst" onclick="App.switchTestimonyTab('against')">👎 Against (<span id="mgrCountTabAgainst">0</span>)</button>
                </div>

                <div class="testimony-list-container" id="mgrTestimoniesFeedList">
                    <div style="text-align:center; color:var(--text-muted);">Loading testimonies...</div>
                </div>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn-secondary" onclick="App.closeModal('postTestimoniesModal')">Close</button>
            </div>
        </div>
    </div>

    <!-- POST REPORTS INSPECTOR MODAL -->
    <div class="modal-overlay" id="postReportsModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title" id="mgrReportsTitle">Post Reports</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('postReportsModal')">&times;</button>
            </div>
            <div class="modal-body">
                <div class="reports-list-container" id="mgrPostReportsList">
                    <div style="text-align:center; color:var(--text-muted);">Loading reports...</div>
                </div>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn-secondary" onclick="App.closeModal('postReportsModal')">Close</button>
            </div>
        </div>
    </div>

    <!-- ISSUE CITIZEN WARNING MODAL -->
    <div class="modal-overlay" id="issueWarningModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Issue Formal Citizen Warning</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('issueWarningModal')">&times;</button>
            </div>
            <form onsubmit="App.submitIssueWarning(event)">
                <input type="hidden" name="user_id" id="warnTargetUserId">
                <div class="modal-body">
                    <p style="font-size:13px; color:var(--text-secondary); margin-bottom:12px;">
                        Citizen: <strong id="warnTargetUserLabel"></strong><br>
                        Current Standing: <span class="badge badge-unverified" id="warnTargetCurrentStanding"></span>
                    </p>
                    <div class="form-group">
                        <label>Warning Cause *</label>
                        <textarea name="reason" rows="3" required placeholder="State violation (e.g. fraudulent submissions, spam, abusive testimonies)..."></textarea>
                    </div>
                    <small style="font-size:11px; color:var(--text-muted);">Safeguard rule: At 5/5 warnings, the Warning button converts to Deactivate for any further violation.</small>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('issueWarningModal')">Cancel</button>
                    <button type="submit" class="btn-warning">Issue Warning</button>
                </div>
            </form>
        </div>
    </div>

    <!-- RESOLVE WARNING APPEAL MODAL -->
    <div class="modal-overlay" id="resolveAppealModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Review Warning Appeal</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('resolveAppealModal')">&times;</button>
            </div>
            <form onsubmit="App.submitResolveAppeal(event)">
                <input type="hidden" name="appeal_id" id="appealResolveIdInput">
                <div class="modal-body">
                    <div class="post-explanation" style="margin-bottom:10px;">
                        <strong>Original Warning:</strong> <span id="appealOriginalCauseText"></span>
                    </div>
                    <div class="post-explanation rejected-note" style="margin-bottom:12px;">
                        <strong>Citizen's Appeal:</strong> <span id="appealStatementText"></span>
                    </div>
                    <div class="form-group">
                        <label>Decision *</label>
                        <select name="decision" required>
                            <option value="approved">Approve Appeal (Nullify Warning &amp; Reduce Count)</option>
                            <option value="rejected">Reject Appeal (Keep Warning Active)</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Manager Note *</label>
                        <textarea name="manager_note" rows="2" required placeholder="Feedback to citizen..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('resolveAppealModal')">Cancel</button>
                    <button type="submit" class="btn-primary">Resolve Appeal</button>
                </div>
            </form>
        </div>
    </div>

    <!-- RESOLVE DELETION MODAL -->
    <div class="modal-overlay" id="resolveDeletionModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Authorize Permanent Account Deletion</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('resolveDeletionModal')">&times;</button>
            </div>
            <form onsubmit="App.submitResolveDeletion(event)">
                <input type="hidden" name="deletion_id" id="deletionResolveIdInput">
                <div class="modal-body">
                    <p style="font-size:13px; color:var(--text-secondary); margin-bottom:12px;">
                        Target: <strong id="deletionTargetUserLabel"></strong><br>
                        Reason Stated: <em id="deletionCitizenReasonText"></em>
                    </p>
                    <div class="form-group">
                        <label>Manager Decision *</label>
                        <select name="decision" required>
                            <option value="approve">Approve &amp; Permanently Delete Account</option>
                            <option value="reject">Reject Request</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Audit Resolution Note *</label>
                        <textarea name="resolution_note" rows="2" required placeholder="State justification..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('resolveDeletionModal')">Cancel</button>
                    <button type="submit" class="btn-danger">Confirm Deletion Decision</button>
                </div>
            </form>
        </div>
    </div>

    <!-- TRIAGE REPORT MODAL -->
    <div class="modal-overlay" id="moderationActionModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Triage Content Report</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('moderationActionModal')">&times;</button>
            </div>
            <form onsubmit="App.submitModerationDecision(event)">
                <input type="hidden" name="report_id" id="modReportId">
                <input type="hidden" name="target_type" id="modTargetType">
                <div class="modal-body">
                    <div class="form-group">
                        <label>Action</label>
                        <select name="decision" id="modDecisionSelect" required>
                            <option value="take_down">Action Taken (Enforce infraction/warning/removal)</option>
                            <option value="dismiss">Dismiss Report (Content/Account Remains Active)</option>
                        </select>
                    </div>
                    <div class="form-group"><label>Explanation *</label><textarea name="explanation" id="modExplanationText" rows="2" required placeholder="Explain moderation reasoning..."></textarea></div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('moderationActionModal')">Cancel</button>
                    <button type="submit" class="btn-primary">Confirm</button>
                </div>
            </form>
        </div>
    </div>

    <!-- ACTION REASON MODAL -->
    <div class="modal-overlay" id="actionReasonModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title" id="reasonModalTitle">Action Justification</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('actionReasonModal')">&times;</button>
            </div>
            <form onsubmit="App.submitReasonAction(event)">
                <input type="hidden" name="action_type" id="reasonActionType">
                <input type="hidden" name="item_id" id="reasonItemId">
                <input type="hidden" name="origin_table" id="reasonOriginTable">
                <div class="modal-body">
                    <div class="form-group"><label>Reason / Explanation *</label><textarea name="explanation" id="reasonInputText" rows="2" required placeholder="State explanation..."></textarea></div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('actionReasonModal')">Cancel</button>
                    <button type="submit" class="btn-primary">Confirm</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Leaflet & MarkerCluster JS -->
    <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js" integrity="sha256-20nQCchB9co0qIjJZRGuk2/Z9VM+kNiyxNV1lvTlZBo=" crossorigin=""></script>
    <script src="https://unpkg.com/leaflet.markercluster@1.5.3/dist/leaflet.markercluster.js"></script>

    <script>
    class ManagerCommandCenter {
        constructor() {
            this.map = null;
            this.clusterGroup = null;
            this.mapMarkers = {};
            this.focusMarker = null;
            this.pickerMap = null;
            this.pickerMarker = null;
            this.lastValidMgrCoords = null;
            this.inlineMaps = new Map();
            this.inlineMapObserver = null;

            this.boundaryPolygon        = <?= $boundaryPolygonJson ?>;
            this.mapBounds              = <?= $paddedMapBoundsJson ?>;
            this.defaultCoords          = <?= $boundaryCenterJson ?>;
            this.pendingDeletionRequest = <?= $pendingDeletionJson ?>;

            this.charts = { category: null, status: null, trend: null };
            this.activeDimension = 'all';
            this.api = 'manager_handler.php';
            this.maxUploadBytes = 15 * 1024 * 1024;

            this.clockTimer = null;
            this.syncCountdown = 10;
            this.autoSyncEnabled = true;
            this.isSyncingAll = false;
            this.lastDataHashes = {};

            this.feedPosts = [];
            this.seenPostKeys = new Set();
            this.lastCursor = null;
            this.hasMoreFeed = true;
            this.isFeedLoading = false;
            this.feedScrollObserver = null;
            this.feedSearchTimer = null;
            this.activeFeedSearch = '';
            this.activeFeedTab = 'all_active';

            this.cachedTasks = [];
            this.cachedSubmissions = [];
            this.cachedSubmissionHistory = [];
            this.activeTaskTab = 'active';
            this.activeSubmissionTab = 'pending';

            this.cachedModeration = [];
            this.cachedDeactAppeals = [];
            this.cachedWarningAppeals = [];
            this.activeModerationTab = 'pending';

            this.cachedRegistrations = [];
            this.cachedRegistrationHistory = [];
            this.activeRegistrationTab = 'pending';

            this.cachedUsers = [];
            this.cachedDeactivated = [];
            this.cachedAccountRequests = [];
            this.cachedDeletionRequests = [];
            this.activeUserTab = 'all';

            this.currentInspectedPost = null;
            this.currentTestimonies = [];
            this.activeTestimonyStance = 'for';
            this.triageFromFeedReports = false;
            this.pdfExportLocks = new Set();

            this.pageTitles = {
                'analytics': 'Manager Analytics',
                'tasks': 'Operational Tasks Queue',
                'submissions': 'Citizen Issue Submissions',
                'moderation': 'Moderation Reports & Appeals',
                'registrations': 'Citizen Account Registrations',
                'mapFeed': 'Live Infrastructure Map & Feed',
                'users': 'Users, Safeguards & Deactivation Recovery',
                'categories': 'Post Category Configuration'
            };
        }

        init() {
            this.initMap();
            this.initInlinePreviewObserver();
            this.initInfiniteScroll();
            this.initRealTimeClock();

            // Restore Sub-Tabs across sections
            const savedDim = sessionStorage.getItem('pwdb_mgr_analytics_dim');
            if (savedDim) {
                this.activeDimension = savedDim;
                document.querySelectorAll('#dimensionSelectorBar .dimension-btn').forEach(btn => {
                    btn.classList.toggle('active', btn.getAttribute('data-dim') === savedDim);
                });
                this.updateSubfilterRowVisibility(savedDim);
            }

            const savedTaskTab = sessionStorage.getItem('pwdb_mgr_task_tab');
            if (savedTaskTab) {
                this.activeTaskTab = savedTaskTab;
                document.querySelectorAll('#tasksFilterTabs .feed-tab-btn').forEach(b => {
                    b.classList.toggle('active', b.getAttribute('data-task-tab') === savedTaskTab);
                });
            }

            const savedSubTab = sessionStorage.getItem('pwdb_mgr_sub_tab');
            if (savedSubTab) {
                this.activeSubmissionTab = savedSubTab;
                document.querySelectorAll('#submissionsFilterTabs .feed-tab-btn').forEach(b => {
                    b.classList.toggle('active', b.getAttribute('data-sub-tab') === savedSubTab);
                });
            }

            const savedModTab = sessionStorage.getItem('pwdb_mgr_mod_tab');
            if (savedModTab) {
                this.activeModerationTab = savedModTab;
                document.querySelectorAll('#moderationFilterTabs .feed-tab-btn').forEach(b => {
                    b.classList.toggle('active', b.getAttribute('data-mod-tab') === savedModTab);
                });
            }

            const savedRegTab = sessionStorage.getItem('pwdb_mgr_reg_tab');
            if (savedRegTab) {
                this.activeRegistrationTab = savedRegTab;
                document.querySelectorAll('#registrationsFilterTabs .feed-tab-btn').forEach(b => {
                    b.classList.toggle('active', b.getAttribute('data-reg-tab') === savedRegTab);
                });
            }

            const savedFeedTab = sessionStorage.getItem('pwdb_mgr_feed_tab');
            if (savedFeedTab) {
                this.activeFeedTab = savedFeedTab;
                document.querySelectorAll('#feedFilterTabs .feed-tab-btn').forEach(b => {
                    b.classList.toggle('active', b.getAttribute('data-tab') === savedFeedTab);
                });
            }

            const savedUserTab = sessionStorage.getItem('pwdb_mgr_user_tab');
            if (savedUserTab) {
                this.activeUserTab = savedUserTab;
                document.querySelectorAll('#usersFilterTabs .feed-tab-btn').forEach(b => {
                    b.classList.toggle('active', b.getAttribute('data-usr-tab') === savedUserTab);
                });
            }

            // Restore Main Navigation View
            const savedView = sessionStorage.getItem('pwdb_mgr_active_view');
            if (savedView && this.pageTitles[savedView]) {
                this.switchView(savedView, true);
            } else {
                this.switchView('analytics', true);
            }

            this.syncAllTabs(true);

            if (this.pendingDeletionRequest) {
                this.openAdminDeletionConsentModal(this.pendingDeletionRequest);
            }
        }

        // ==========================================
        // REAL-TIME CLOCK & ALL-TAB SYNC ENGINE
        // ==========================================
        initRealTimeClock() {
            const updateClockDisplay = () => {
                const nowStr = new Intl.DateTimeFormat('en-PH', {
                    timeZone: 'Asia/Manila',
                    hour: '2-digit',
                    minute: '2-digit',
                    second: '2-digit',
                    hour12: true
                }).format(new Date());

                const clockEl = document.getElementById('liveManilaClock');
                if (clockEl) clockEl.textContent = nowStr;

                const cdEl = document.getElementById('liveSyncCountdown');
                if (cdEl) {
                    cdEl.textContent = this.autoSyncEnabled ? `(Sync: ${this.syncCountdown}s)` : '(Paused)';
                }
            };

            updateClockDisplay();

            this.clockTimer = setInterval(async () => {
                if (this.autoSyncEnabled) {
                    this.syncCountdown--;
                    if (this.syncCountdown <= 0) {
                        this.syncCountdown = 10;
                        await this.syncAllTabs(false);
                    }
                }
                updateClockDisplay();
            }, 1000);
        }

        toggleAutoSync() {
            this.autoSyncEnabled = !this.autoSyncEnabled;
            const dot = document.getElementById('liveSyncDot');
            const btn = document.getElementById('btnToggleAutoSync');
            if (dot) dot.classList.toggle('paused', !this.autoSyncEnabled);
            if (btn) btn.textContent = this.autoSyncEnabled ? 'Pause' : 'Resume';
            if (this.autoSyncEnabled) {
                this.syncCountdown = 10;
                this.syncAllTabs(false);
            }
        }

        async syncAllTabs(forceRender = false) {
            if (this.isSyncingAll) return;
            this.isSyncingAll = true;
            try {
                const pingRes = await fetch(`${this.api}?action=ping_session`);
                if (pingRes.status === 401) {
                    clearInterval(this.clockTimer);
                    alert('Session expired.');
                    window.location.href = 'manager_login.php';
                    return;
                }
                const pingData = await pingRes.json();
                if (pingData.pending_deletion_request) {
                    const modalOpen = document.getElementById('adminDeletionConsentModal')?.classList.contains('active');
                    if (!modalOpen || !this.pendingDeletionRequest || parseInt(this.pendingDeletionRequest.deletion_id, 10) !== parseInt(pingData.pending_deletion_request.deletion_id, 10)) {
                        this.openAdminDeletionConsentModal(pingData.pending_deletion_request);
                    }
                }

                await Promise.all([
                    this.loadBadgeCounts(),
                    this.loadAnalytics(forceRender),
                    this.loadTasks(forceRender),
                    this.loadSubmissions(forceRender),
                    this.loadModeration(document.getElementById('moderationSearchInput')?.value.trim() || '', forceRender),
                    this.loadRegistrations(document.getElementById('registrationsSearchInput')?.value.trim() || '', forceRender),
                    this.loadUsersAndSessions(document.getElementById('usersSearchInput')?.value.trim() || '', forceRender),
                    this.loadCategories(forceRender),
                    this.loadFeedCounts(),
                    this.loadMapPins()
                ]);

                if (document.getElementById('viewMapFeed')?.classList.contains('active') && this.feedPosts.length <= 20 && window.scrollY < 150 && !this.isFeedLoading) {
                    await this.syncFeedTopChunk();
                }
            } catch (e) {
                // Ignore transient network errors during background sync
            } finally {
                this.isSyncingAll = false;
            }
        }

        async syncFeedTopChunk() {
            const p = new URLSearchParams({ action: 'get_feed', tab: this.activeFeedTab });
            if (this.activeFeedSearch) p.set('search', this.activeFeedSearch);
            const res = await fetch(`${this.api}?${p.toString()}`);
            if (res.status === 401) return;
            const data = await res.json();
            if (data.status === 'success') {
                const sig = JSON.stringify(data.posts || []);
                if (this.lastDataHashes.feedTop !== sig) {
                    this.lastDataHashes.feedTop = sig;
                    this.feedPosts = data.posts || [];
                    this.seenPostKeys.clear();
                    this.feedPosts.forEach(post => this.seenPostKeys.add(`${post.origin_table}_${post.post_id}`));
                    this.hasMoreFeed = !!data.has_more;
                    this.lastCursor = data.next_cursor || null;
                    const c = document.getElementById('activeFeedContainer');
                    c.innerHTML = this.feedPosts.length
                        ? this.feedPosts.map(post => this.buildPostCardHTML(post, 'feed')).join('')
                        : '<div style="text-align:center; padding:30px; color:var(--text-muted);">No posts found.</div>';
                    document.getElementById('mgrFeedEndOfFeed').style.display = this.hasMoreFeed ? 'none' : 'block';
                }
            }
        }

        // ==========================================
        // CARD RECORD EXTRACTION & CLIENT-SIDE EXPORT ENGINE
        // ==========================================
        async findPostRecord(postId, originTable) {
            const nId = parseInt(postId, 10);
            const orig = String(originTable).toLowerCase();

            // 1. Search in local memory pools
            const match = this.feedPosts.find(p => parseInt(p.post_id, 10) === nId && String(p.origin_table).toLowerCase() === orig)
                       || this.cachedTasks.find(p => parseInt(p.post_id, 10) === nId && String(p.origin_table).toLowerCase() === orig)
                       || this.cachedSubmissions.find(s => parseInt(s.submission_id, 10) === nId && (orig === 'pending' || !orig))
                       || this.cachedSubmissionHistory.find(h => parseInt(h.ref_id, 10) === nId && String(h.origin_table).toLowerCase() === orig);

            if (match) {
                return this.normalizeCardObject(match, orig);
            }

            // 2. Fallback to API dossier lookup
            try {
                const res = await fetch(`${this.api}?action=get_individual_report&post_id=${encodeURIComponent(nId)}&origin_table=${encodeURIComponent(orig)}`);
                if (res.status === 401) {
                    window.location.href = 'manager_login.php';
                    return null;
                }
                const data = await res.json();
                if (data.status === 'success' && data.post) {
                    return this.normalizeCardObject(data.post, orig, data.testimonies || [], data.reports || []);
                }
            } catch {}

            return null;
        }

        normalizeCardObject(p, originTable, testimonies = [], reports = []) {
            let fname = (p.author_fname || '').trim();
            let lname = (p.author_lname || '').trim();
            const fullname = (p.author_fullname || '').trim();

            if (!fname && !lname && fullname && fullname !== 'Official Notice') {
                const parts = fullname.split(' ');
                fname = parts[0] || '';
                lname = parts.slice(1).join(' ') || '';
            }

            const mediaDesc = parseInt(p.media_id, 10) > 0
                ? `DB Media #${p.media_id} (${p.media_name || 'file'}, ${p.media_mime || 'application/octet-stream'}, ${this.formatBytes(parseInt(p.media_size, 10))})`
                : (p.gdrive_link || 'None');

            const proofDesc = parseInt(p.completion_proof_media_id, 10) > 0
                ? `Completion Image Proof #${p.completion_proof_media_id} (${p.proof_media_name || 'image'})`
                : 'N/A';

            return {
                post_id: p.post_id || p.submission_id || p.ref_id,
                origin_table: p.origin_table || originTable,
                username: p.author_username || 'Unknown',
                title: p.title || 'Untitled',
                date_posted: p.created_at || p.submitted_at || p.posted_at || p.action_at || 'N/A',
                type_name: p.type_name || 'Issue',
                status: p.status || p.current_status || 'unaddressed',
                verification_state: p.verification_state || originTable,
                description: p.description || '',
                media_info: mediaDesc,
                media_id: p.media_id || null,
                media_mime: p.media_mime || null,
                gdrive_link: p.gdrive_link || '',
                completion_proof_media_id: p.completion_proof_media_id || null,
                proof_media_mime: p.proof_media_mime || null,
                completion_proof_info: proofDesc,
                stakeholders: p.stakeholders || 'None',
                latitude: p.latitude || '0.000000',
                longitude: p.longitude || '0.000000',
                explanation: p.explanation || p.note || '',
                author_fname: fname || 'N/A',
                author_lname: lname || 'N/A',
                author_fullname: fullname || (fname + ' ' + lname).trim() || 'Citizen',
                author_address: p.author_address || 'Barangay San Miguel',
                testimonies: testimonies,
                reports: reports
            };
        }

        async downloadPostCsv(postId, originTable) {
            const post = await this.findPostRecord(postId, originTable);
            if (!post) {
                alert('Could not compile card content for CSV export.');
                return;
            }

            const escapeCsv = (str) => {
                if (str === null || str === undefined) return '""';
                const s = String(str).replace(/"/g, '""');
                return `"${s}"`;
            };

            const rows = [
                ['PWDB Portal - Incident & Post Dossier (Manager Export)'],
                ['Exported At', new Date().toISOString(), 'Exported By', '<?= htmlspecialchars($currentManager['username']) ?>'],
                [],
                ['Attribute', 'Value'],
                ['Post ID', `#${post.post_id} (${post.origin_table})`],
                ['Author Username', `@${post.username}`],
                ['Author First Name', post.author_fname],
                ['Author Last Name', post.author_lname],
                ['Author Full Name', post.author_fullname],
                ['Author Address', post.author_address],
                ['Title', post.title],
                ['Date Posted', post.date_posted],
                ['Category / Type', post.type_name],
                ['Verification State', post.verification_state.toUpperCase()],
                ['Status', post.status.toUpperCase()],
                ['Description', post.description],
                ['Attached Media', post.media_info],
                ['Completion Proof', post.completion_proof_info],
                ['Stakeholders', post.stakeholders],
                ['Coordinates', `${post.latitude}, ${post.longitude}`],
                ['Latitude', post.latitude],
                ['Longitude', post.longitude],
                ['Manager Explanation / Note', post.explanation || 'None']
            ];

            const csvContent = '\uFEFF' + rows.map(r => r.map(escapeCsv).join(',')).join('\r\n');
            const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
            const link = document.createElement('a');
            const url = URL.createObjectURL(blob);
            link.setAttribute('href', url);
            link.setAttribute('download', `PWDB_Post_${post.origin_table}_${post.post_id}.csv`);
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            URL.revokeObjectURL(url);
        }

        async fetchImageAsDataUrl(url) {
            let objectUrl = null;
            try {
                const res = await fetch(url);
                if (!res.ok) return null;
                const blob = await res.blob();
                if (!blob || !blob.type.startsWith('image/')) return null;

                objectUrl = URL.createObjectURL(blob);
                const img = await new Promise((resolve, reject) => {
                    const image = new Image();
                    image.onload = () => resolve(image);
                    image.onerror = reject;
                    image.src = objectUrl;
                });

                const maxDim = 1200;
                let w = img.naturalWidth || img.width;
                let h = img.naturalHeight || img.height;
                if (!w || !h) return null;

                if (w > maxDim || h > maxDim) {
                    const scale = Math.min(maxDim / w, maxDim / h);
                    w = Math.round(w * scale);
                    h = Math.round(h * scale);
                }

                const canvas = document.createElement('canvas');
                canvas.width = w;
                canvas.height = h;
                const ctx = canvas.getContext('2d');
                ctx.fillStyle = '#ffffff';
                ctx.fillRect(0, 0, w, h);
                ctx.drawImage(img, 0, 0, w, h);

                return {
                    dataUrl: canvas.toDataURL('image/jpeg', 0.88),
                    width: w,
                    height: h,
                    format: 'JPEG'
                };
            } catch {
                return null;
            } finally {
                if (objectUrl) {
                    URL.revokeObjectURL(objectUrl);
                }
            }
        }

        async downloadPostPdf(postId, originTable, btnEl = null) {
            const lockKey = `${originTable}_${postId}`;
            if (this.pdfExportLocks.has(lockKey)) return;
            this.pdfExportLocks.add(lockKey);

            const origText = btnEl ? btnEl.textContent : '';
            if (btnEl) {
                btnEl.disabled = true;
                btnEl.textContent = '⏳ PDF...';
            }

            try {
                const post = await this.findPostRecord(postId, originTable);
                if (!post) {
                    alert('Could not compile card content for PDF export.');
                    return;
                }

                const { jsPDF } = window.jspdf;
                const doc = new jsPDF('p', 'pt', 'a4');
                const pageW = doc.internal.pageSize.getWidth();
                const pageH = doc.internal.pageSize.getHeight();
                const margin = 40;

                doc.setFontSize(16);
                doc.setTextColor(15, 23, 42);
                doc.text('PWDB Portal - Official Post & Incident Dossier', margin, 42);

                doc.setFontSize(9.5);
                doc.setTextColor(100, 116, 139);
                doc.text(`Record #${post.post_id} (${post.origin_table}) | Exported by <?= htmlspecialchars($currentManager['username']) ?>`, margin, 58);

                doc.autoTable({
                    startY: 72,
                    theme: 'grid',
                    head: [['Card Attribute', 'Details & DB Author Information']],
                    body: [
                        ['Title', post.title],
                        ['Author Username', `@${post.username}`],
                        ['Author First Name', post.author_fname],
                        ['Author Last Name', post.author_lname],
                        ['Author Full Name', post.author_fullname],
                        ['Author Address', post.author_address],
                        ['Date Posted', post.date_posted],
                        ['Category / Type', post.type_name],
                        ['Verification State', String(post.verification_state).toUpperCase()],
                        ['Current Status', String(post.status).toUpperCase()],
                        ['Coordinates', `${post.latitude}, ${post.longitude}`],
                        ['Stakeholders', post.stakeholders],
                        ['Description', post.description],
                        ['Attached Media', post.media_info],
                        ['Completion Proof', post.completion_proof_info],
                        ['Manager Explanation / Note', post.explanation || 'None']
                    ],
                    styles: { fontSize: 8.5, cellPadding: 5, overflow: 'linebreak' },
                    columnStyles: { 0: { fontStyle: 'bold', cellWidth: 150, fillColor: [248, 250, 252] } },
                    headStyles: { fillColor: [15, 23, 42] }
                });

                let curY = doc.lastAutoTable.finalY + 14;

                const embedImageSection = async (label, mediaId) => {
                    const imgObj = await this.fetchImageAsDataUrl(`media.php?id=${mediaId}&scope=manager`);
                    if (!imgObj) return;

                    const maxW = pageW - margin * 2;
                    const maxH = 230;
                    const ratio = Math.min(maxW / imgObj.width, maxH / imgObj.height, 1);
                    const drawW = imgObj.width * ratio;
                    const drawH = imgObj.height * ratio;

                    if (curY + drawH + 34 > pageH - margin) {
                        doc.addPage();
                        curY = margin;
                    }

                    doc.setFontSize(10);
                    doc.setTextColor(15, 23, 42);
                    doc.text(label, margin, curY + 10);
                    doc.addImage(imgObj.dataUrl, imgObj.format, margin, curY + 18, drawW, drawH);
                    curY += drawH + 30;
                };

                if (post.media_id && String(post.media_mime || '').toLowerCase().startsWith('image/')) {
                    await embedImageSection('Attached Evidence Photo:', parseInt(post.media_id, 10));
                }

                if (post.completion_proof_media_id && String(post.proof_media_mime || '').toLowerCase().startsWith('image/')) {
                    await embedImageSection('Official Completion Proof Photo:', parseInt(post.completion_proof_media_id, 10));
                }

                doc.save(`PWDB_Post_${post.origin_table}_${post.post_id}.pdf`);
            } catch (err) {
                console.error(err);
                alert('Failed to generate PDF dossier.');
            } finally {
                this.pdfExportLocks.delete(lockKey);
                if (btnEl) {
                    btnEl.disabled = false;
                    btnEl.textContent = origText || '📄 PDF';
                }
            }
        }

        // ==========================================
        // ADMIN DELETION PERMISSION PROMPT
        // ==========================================
        openAdminDeletionConsentModal(req) {
            this.pendingDeletionRequest = req;
            document.getElementById('adminDelReqReason').textContent = req.reason || 'No reason provided.';
            document.getElementById('adminDelReqMeta').textContent   = `Ticket #${req.deletion_id} • Requested at ${req.created_at}`;
            this.cancelDeletionAppealForm();
            this.openModal('adminDeletionConsentModal');
        }

        showDeletionAppealForm() {
            document.getElementById('adminDelPrimaryChoices').style.display = 'none';
            document.getElementById('adminDelAppealForm').style.display     = 'block';
            document.getElementById('adminDelAppealInput').focus();
        }

        cancelDeletionAppealForm() {
            document.getElementById('adminDelPrimaryChoices').style.display = 'flex';
            document.getElementById('adminDelAppealForm').style.display     = 'none';
            document.getElementById('adminDelAppealInput').value            = '';
        }

        async approveAdminDeletion() {
            if (!this.pendingDeletionRequest) return;
            if (!confirm('Are you sure you want to answer YES and permanently delete your manager account? This cannot be undone.')) {
                return;
            }
            const btn = document.getElementById('btnDelConsentYes');
            btn.disabled = true;

            const fd = new FormData();
            fd.append('deletion_id', this.pendingDeletionRequest.deletion_id);
            fd.append('decision', 'yes');

            const d = await this.request('respond_deletion_request', 'POST', fd);
            btn.disabled = false;

            if (d.status === 'success') {
                clearInterval(this.clockTimer);
                alert(d.message || 'Your manager account has been permanently deleted.');
                window.location.href = 'manager_login.php';
            } else {
                alert(d.message || 'Failed to process deletion response.');
            }
        }

        async submitDeletionAppeal(e) {
            e.preventDefault();
            if (!this.pendingDeletionRequest) return;
            const appeal = document.getElementById('adminDelAppealInput').value.trim();
            if (!appeal) {
                alert('Please state your reason/appeal for declining.');
                return;
            }

            const btn = document.getElementById('btnSubmitDelAppeal');
            btn.disabled = true;

            const fd = new FormData();
            fd.append('deletion_id', this.pendingDeletionRequest.deletion_id);
            fd.append('decision', 'no');
            fd.append('appeal_reason', appeal);

            const d = await this.request('respond_deletion_request', 'POST', fd);
            btn.disabled = false;

            if (d.status === 'success') {
                alert(d.message || 'Your decline and appeal reason have been submitted.');
                this.pendingDeletionRequest = null;
                this.closeModal('adminDeletionConsentModal');
            } else {
                alert(d.message || 'Failed to submit appeal.');
            }
        }

        // ==========================================
        // INLINE SINGLE-PIN MAP PREVIEWS (LAZY)
        // ==========================================
        initInlinePreviewObserver() {
            this.inlineMapObserver = new IntersectionObserver((entries) => {
                entries.forEach(entry => {
                    if (!entry.isIntersecting) return;
                    const el = entry.target;
                    if (el.dataset.mapInit === '1') return;
                    this.mountSinglePinMap(el);
                });
            }, { rootMargin: '180px' });
        }

        destroyInlineMapsIn(container) {
            if (!container) return;
            container.querySelectorAll('.inline-preview-map').forEach(el => {
                const mapId = el.id;
                if (this.inlineMaps.has(mapId)) {
                    try { this.inlineMaps.get(mapId).remove(); } catch {}
                    this.inlineMaps.delete(mapId);
                }
                if (this.inlineMapObserver) {
                    this.inlineMapObserver.unobserve(el);
                }
            });
        }

        observeInlineMapsIn(container) {
            if (!container) return;
            container.querySelectorAll('.inline-preview-map').forEach(el => {
                if (this.inlineMapObserver) {
                    this.inlineMapObserver.observe(el);
                } else {
                    this.mountSinglePinMap(el);
                }
            });
        }

        mountSinglePinMap(el) {
            const lat = parseFloat(el.dataset.lat);
            const lng = parseFloat(el.dataset.lng);
            if (!Number.isFinite(lat) || !Number.isFinite(lng)) return;

            el.dataset.mapInit = '1';
            const color = el.dataset.color || '#2563eb';
            const title = el.dataset.title || 'Pinned Location';

            const miniMap = L.map(el.id, {
                center: [lat, lng],
                zoom: 16,
                minZoom: 11,
                maxZoom: 21,
                maxBounds: this.mapBounds,
                maxBoundsViscosity: 0.35,
                scrollWheelZoom: false
            });

            L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { maxNativeZoom: 19, maxZoom: 21 }).addTo(miniMap);
            this.addBoundaryOverlay(miniMap);

            const marker = L.marker([lat, lng], { icon: this.createStockColorPin(color) }).addTo(miniMap);
            marker.bindPopup(`<strong>${this.escape(title)}</strong><br><small>${lat.toFixed(6)}, ${lng.toFixed(6)}</small>`);

            this.inlineMaps.set(el.id, miniMap);
            setTimeout(() => { try { miniMap.invalidateSize(); } catch {} }, 120);
        }

        // ==========================================
        // GEOSPATIAL BOUNDARY VALIDATION & OVERLAY
        // ==========================================
        addBoundaryOverlay(targetMap) {
            if (!targetMap || !Array.isArray(this.boundaryPolygon)) return null;
            return L.polygon(this.boundaryPolygon, {
                color: '#2563eb',
                weight: 2.5,
                dashArray: '6, 4',
                fillColor: '#3b82f6',
                fillOpacity: 0.08,
                interactive: false
            }).addTo(targetMap);
        }

        isPointOnSegment(pLat, pLng, aLat, aLng, bLat, bLng, epsilon = 1e-9) {
            const cross = (pLat - aLat) * (bLng - aLng) - (pLng - aLng) * (bLat - aLat);
            if (Math.abs(cross) > epsilon) return false;
            const minLat = Math.min(aLat, bLat) - epsilon;
            const maxLat = Math.max(aLat, bLat) + epsilon;
            const minLng = Math.min(aLng, bLng) - epsilon;
            const maxLng = Math.max(aLng, bLng) + epsilon;
            return pLat >= minLat && pLat <= maxLat && pLng >= minLng && pLng <= maxLng;
        }

        isInsideBoundary(lat, lng) {
            const nLat = parseFloat(lat);
            const nLng = parseFloat(lng);
            if (!Number.isFinite(nLat) || !Number.isFinite(nLng)) return false;

            const poly = this.boundaryPolygon;
            const count = poly.length;
            if (count < 3) return false;

            let inside = false;
            for (let i = 0, j = count - 1; i < count; j = i++) {
                const latI = poly[i][0], lngI = poly[i][1];
                const latJ = poly[j][0], lngJ = poly[j][1];

                if (this.isPointOnSegment(nLat, nLng, latI, lngI, latJ, lngJ)) {
                    return true;
                }

                const intersects = ((latI > nLat) !== (latJ > nLat))
                    && (nLng < (lngJ - lngI) * (nLat - latI) / (latJ - latI) + lngI);
                if (intersects) inside = !inside;
            }
            return inside;
        }

        updateBoundaryHint(isValid, message) {
            const el = document.getElementById('mgrBoundaryHint');
            if (!el) return;
            el.className = `boundary-status-hint ${isValid === null ? '' : (isValid ? 'valid' : 'invalid')}`;
            el.textContent = message;
        }

        toggleDesktopSidebar() {
            const sidebar = document.getElementById('appSidebar');
            const btn = document.getElementById('btnCollapseSidebar');
            const isCollapsed = sidebar.classList.toggle('collapsed');
            btn.textContent = isCollapsed ? '▶' : '◀';
            setTimeout(() => {
                if (this.map) this.map.invalidateSize();
                if (this.charts.category) this.charts.category.resize();
                if (this.charts.status) this.charts.status.resize();
                if (this.charts.trend) this.charts.trend.resize();
            }, 260);
        }

        toggleMobileSidebar() {
            const sidebar = document.getElementById('appSidebar');
            const overlay = document.getElementById('sidebarOverlay');
            const isOpen = sidebar.classList.toggle('mobile-open');
            overlay.classList.toggle('active', isOpen);
        }

        switchView(view, skipAutoLoad = false) {
            if (!this.pageTitles[view]) view = 'analytics';
            sessionStorage.setItem('pwdb_mgr_active_view', view);

            document.querySelectorAll('.view-section').forEach(el => el.classList.remove('active'));
            document.querySelectorAll('.nav-item-btn').forEach(el => el.classList.remove('active'));

            const cap = view.charAt(0).toUpperCase() + view.slice(1);
            document.getElementById(`tabNav${cap}`)?.classList.add('active');
            document.getElementById(`view${cap}`)?.classList.add('active');
            document.getElementById('activePageHeaderTitle').textContent = this.pageTitles[view] || 'Manager Console';

            const sidebar = document.getElementById('appSidebar');
            if (sidebar.classList.contains('mobile-open')) {
                this.toggleMobileSidebar();
            }

            if (view === 'mapFeed') {
                setTimeout(() => this.map.invalidateSize(), 200);
                if (!skipAutoLoad) {
                    this.loadActiveMapFeed();
                }
            } else if (view === 'submissions' || view === 'moderation') {
                setTimeout(() => {
                    this.inlineMaps.forEach(m => { try { m.invalidateSize(); } catch {} });
                }, 150);
            }
        }

        initMap() {
            this.map = L.map('managerMap', {
                maxBounds: this.mapBounds,
                maxBoundsViscosity: 0.35,
                minZoom: 11,
                maxZoom: 21
            }).setView(this.defaultCoords, 14);
            L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { maxNativeZoom: 19, maxZoom: 21 }).addTo(this.map);
            this.addBoundaryOverlay(this.map);
            this.clusterGroup = L.markerClusterGroup({
                maxClusterRadius: 40,
                spiderfyOnMaxZoom: true,
                disableClusteringAtZoom: 18,
                showCoverageOnHover: false
            });
            this.map.addLayer(this.clusterGroup);
        }

        async request(action, method = 'GET', body = null) {
            const url = method === 'GET' ? `${this.api}?action=${action}` : this.api;
            const options = { method };
            if (method === 'POST') {
                if (!(body instanceof FormData)) body = new FormData();
                if (!body.has('action')) body.append('action', action);
                options.body = body;
            }
            const res = await fetch(url, options);
            if (res.status === 401) {
                clearInterval(this.clockTimer);
                alert('Session expired. Redirecting to login.');
                window.location.href = 'manager_login.php';
                return { status: 'error', message: 'Unauthorized' };
            }
            return await res.json();
        }

        // ==========================================
        // MULTI-DIMENSIONAL ANALYTICS + FILTERED CSV
        // ==========================================
        setDimension(dim) {
            this.activeDimension = dim;
            sessionStorage.setItem('pwdb_mgr_analytics_dim', dim);

            document.querySelectorAll('#dimensionSelectorBar .dimension-btn').forEach(btn => {
                btn.classList.toggle('active', btn.getAttribute('data-dim') === dim);
            });

            this.updateSubfilterRowVisibility(dim);
            this.loadAnalytics(true);
        }

        updateSubfilterRowVisibility(dim) {
            document.getElementById('wrapSpecificDate').style.display  = (dim === 'specific_date')  ? 'flex' : 'none';
            document.getElementById('wrapDateRange').style.display     = (dim === 'date_range')     ? 'flex' : 'none';
            document.getElementById('wrapSpecificWeek').style.display  = (dim === 'specific_week')  ? 'flex' : 'none';
            document.getElementById('wrapWeekRange').style.display     = (dim === 'week_range')     ? 'flex' : 'none';
            document.getElementById('wrapSpecificMonth').style.display = (dim === 'specific_month') ? 'flex' : 'none';
            document.getElementById('wrapMonthRange').style.display    = (dim === 'month_range')    ? 'flex' : 'none';
            document.getElementById('wrapSpecificYear').style.display  = (dim === 'specific_year')  ? 'flex' : 'none';
            document.getElementById('wrapYearRange').style.display     = (dim === 'year_range')     ? 'flex' : 'none';
        }

        buildAnalyticsQueryString(baseAction = 'get_analytics') {
            const p = new URLSearchParams();
            p.set('action', baseAction);
            p.set('dimension', this.activeDimension);

            if (this.activeDimension === 'specific_date') {
                p.set('specific_date', document.getElementById('inputSpecificDate').value);
            } else if (this.activeDimension === 'date_range') {
                p.set('start_date', document.getElementById('inputStartDate').value);
                p.set('end_date', document.getElementById('inputEndDate').value);
            } else if (this.activeDimension === 'specific_week') {
                p.set('specific_week', document.getElementById('inputSpecificWeek').value);
            } else if (this.activeDimension === 'week_range') {
                p.set('start_week', document.getElementById('inputStartWeek').value);
                p.set('end_week', document.getElementById('inputEndWeek').value);
            } else if (this.activeDimension === 'specific_month') {
                p.set('specific_month', document.getElementById('inputSpecificMonth').value);
            } else if (this.activeDimension === 'month_range') {
                p.set('start_month', document.getElementById('inputStartMonth').value);
                p.set('end_month', document.getElementById('inputEndMonth').value);
            } else if (this.activeDimension === 'specific_year') {
                p.set('specific_year', document.getElementById('inputSpecificYear').value);
            } else if (this.activeDimension === 'year_range') {
                p.set('start_year', document.getElementById('inputStartYear').value);
                p.set('end_year', document.getElementById('inputEndYear').value);
            }

            const cat = document.getElementById('selectCategoryFilter').value;
            const st  = document.getElementById('selectStatusFilter').value;
            if (cat !== '0') p.set('type_id', cat);
            if (st !== 'all') p.set('status_filter', st);

            return p.toString();
        }

        resetAnalyticsFilter() {
            document.getElementById('selectCategoryFilter').value = '0';
            document.getElementById('selectStatusFilter').value   = 'all';
            sessionStorage.removeItem('pwdb_mgr_analytics_dim');
            this.setDimension('all');
        }

        async loadAnalytics(forceRender = false) {
            const qs = this.buildAnalyticsQueryString('get_analytics');
            const res = await fetch(`${this.api}?${qs}`);
            if (res.status === 401) return;
            const d = await res.json();
            if (d.status !== 'success') return;

            const sig = JSON.stringify(d);
            if (!forceRender && this.lastDataHashes.analytics === sig) return;
            this.lastDataHashes.analytics = sig;

            document.getElementById('analyticsWindowLabel').textContent = `(${d.filter.label})`;
            document.getElementById('kpiTotalPosts').textContent = d.kpis.total_posts;
            ['Hazards', 'Completed', 'Dismissed', 'Unattended', 'Citizens'].forEach(k => {
                document.getElementById(`kpi${k}`).textContent = d.kpis[k.toLowerCase()];
            });
            document.getElementById('kpiEngagement').textContent = d.kpis.engagement_ratio;

            this.renderCharts(d.category_data, d.status_data, d.trend_data || []);
            this.renderRankings(d.rankings);
        }

        renderCharts(catData, stData, trendData) {
            const catLabels = catData.map(c => c.type_name);
            const catCounts = catData.map(c => c.count);
            const catColors = catData.map(c => c.pin_color || '#2563eb');

            if (this.charts.category) {
                this.charts.category.data.labels = catLabels;
                this.charts.category.data.datasets[0].data = catCounts;
                this.charts.category.data.datasets[0].backgroundColor = catColors;
                this.charts.category.update('none');
            } else {
                const ctxCat = document.getElementById('categoryChart').getContext('2d');
                this.charts.category = new Chart(ctxCat, {
                    type: 'bar',
                    data: { labels: catLabels, datasets: [{ data: catCounts, backgroundColor: catColors }] },
                    options: { responsive: true, maintainAspectRatio: false, animation: false, plugins: { legend: { display: false } } }
                });
            }

            const statusValues = [stData.unaddressed, stData.acknowledged, stData.ongoing, stData.halted, stData.resolved, stData.dismissed];
            if (this.charts.status) {
                this.charts.status.data.datasets[0].data = statusValues;
                this.charts.status.update('none');
            } else {
                const ctxSt = document.getElementById('statusChart').getContext('2d');
                this.charts.status = new Chart(ctxSt, {
                    type: 'doughnut',
                    data: {
                        labels: ['Unaddressed', 'Acknowledged', 'On-going', 'Halted', 'Resolved', 'Dismissed'],
                        datasets: [{
                            data: statusValues,
                            backgroundColor: ['#64748b', '#6d28d9', '#0284c7', '#f59e0b', '#10b981', '#ef4444']
                        }]
                    },
                    options: { responsive: true, maintainAspectRatio: false, animation: false }
                });
            }

            const trendLabels   = trendData.map(t => t.period_bucket);
            const trendTotal    = trendData.map(t => t.total_created);
            const trendResolved = trendData.map(t => t.resolved_cnt);

            if (this.charts.trend) {
                this.charts.trend.data.labels = trendLabels;
                this.charts.trend.data.datasets[0].data = trendTotal;
                this.charts.trend.data.datasets[1].data = trendResolved;
                this.charts.trend.update('none');
            } else {
                const ctxTr = document.getElementById('trendChart').getContext('2d');
                this.charts.trend = new Chart(ctxTr, {
                    type: 'line',
                    data: {
                        labels: trendLabels,
                        datasets: [
                            { label: 'Total Activity', data: trendTotal, borderColor: '#2563eb', backgroundColor: 'rgba(37,99,235,0.1)', fill: true, tension: 0.2 },
                            { label: 'Resolved', data: trendResolved, borderColor: '#10b981', borderDash: [4, 4], fill: false, tension: 0.2 }
                        ]
                    },
                    options: { responsive: true, maintainAspectRatio: false, animation: false }
                });
            }
        }

        renderRankings(posts) {
            document.getElementById('rankingsTableBody').innerHTML = posts.length ? posts.map(p => `
                <tr>
                    <td>#${p.post_id}</td><td><strong>${this.escape(p.title)}</strong></td>
                    <td><span class="badge" style="background:${p.pin_color}; color:#fff;">${this.escape(p.type_name)}</span></td>
                    <td><span class="badge badge-status-${String(p.status).toLowerCase().replace(/[^a-z]/g, '')}">${this.escape(p.status)}</span></td>
                    <td style="color:var(--success); font-weight:700;">▲ ${p.upvotes}</td>
                    <td style="color:var(--danger); font-weight:700;">▼ ${p.downvotes}</td>
                    <td>💬 ${p.testimonies_count}</td>
                </tr>
            `).join('') : '<tr><td colspan="7" style="text-align:center;">No records in this filter window.</td></tr>';
        }

        exportExcel() {
            const qs = this.buildAnalyticsQueryString('export_excel');
            window.location.href = `${this.api}?${qs}`;
        }

        // ==========================================
        // TASKS QUEUE
        // ==========================================
        async loadTasks(forceRender = false) {
            const d = await this.request('get_tasks');
            if (d.status !== 'success') return;
            const sig = JSON.stringify(d.tasks || []);
            if (!forceRender && this.lastDataHashes.tasks === sig) return;
            this.lastDataHashes.tasks = sig;

            this.cachedTasks = d.tasks || [];
            this.updateTaskTabCounters();
            this.filterTasks(document.getElementById('mgrTasksSearch')?.value || '');
        }

        setTaskTab(tab) {
            this.activeTaskTab = tab;
            sessionStorage.setItem('pwdb_mgr_task_tab', tab);

            document.querySelectorAll('#tasksFilterTabs .feed-tab-btn').forEach(btn => {
                btn.classList.toggle('active', btn.getAttribute('data-task-tab') === tab);
            });
            this.filterTasks(document.getElementById('mgrTasksSearch')?.value || '');
        }

        updateTaskTabCounters() {
            const all = this.cachedTasks;
            const active = all.filter(t => t.origin_table !== 'completed');
            document.getElementById('taskCntActive').textContent = active.length;
            document.getElementById('taskCntAcknowledged').textContent = active.filter(t => t.status === 'acknowledged').length;
            document.getElementById('taskCntOngoing').textContent = active.filter(t => t.status === 'on-going').length;
            document.getElementById('taskCntHalted').textContent = active.filter(t => t.status === 'halted').length;
            document.getElementById('taskCntCompleted').textContent = all.filter(t => t.origin_table === 'completed').length;
        }

        filterTasks(query = '') {
            const q = query.trim().toLowerCase();
            const tab = this.activeTaskTab;
            const filtered = this.cachedTasks.filter(t => {
                if (q && !String(t.title || '').toLowerCase().includes(q)) return false;
                if (tab === 'active') return t.origin_table !== 'completed';
                if (tab === 'completed') return t.origin_table === 'completed';
                return t.status === tab && t.origin_table !== 'completed';
            });
            const c = document.getElementById('tasksContainer');
            c.innerHTML = filtered.length ? filtered.map(p => this.buildPostCardHTML(p, 'tasks')).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No tasks in this category.</div>';
        }

        // ==========================================
        // SUBMISSIONS + INLINE SINGLE-PIN MAP PREVIEW
        // ==========================================
        async loadSubmissions(forceRender = false) {
            const [pRes, hRes] = await Promise.all([this.request('get_submissions'), this.request('get_submission_history')]);
            const sig = JSON.stringify({ p: pRes.submissions || [], h: hRes.history || [] });
            if (!forceRender && this.lastDataHashes.submissions === sig) return;
            this.lastDataHashes.submissions = sig;

            this.cachedSubmissions = pRes.submissions || [];
            this.cachedSubmissionHistory = hRes.history || [];
            document.getElementById('subCntPending').textContent = this.cachedSubmissions.length;
            document.getElementById('subCntHistory').textContent = this.cachedSubmissionHistory.length;
            document.getElementById('subCntApproved').textContent = this.cachedSubmissionHistory.filter(h => h.decision_type === 'approved').length;
            document.getElementById('subCntRejected').textContent = this.cachedSubmissionHistory.filter(h => h.decision_type === 'rejected').length;
            this.filterSubmissions(document.getElementById('mgrSubmissionsSearch')?.value || '');
        }

        setSubmissionTab(tab) {
            this.activeSubmissionTab = tab;
            sessionStorage.setItem('pwdb_mgr_sub_tab', tab);

            document.querySelectorAll('#submissionsFilterTabs .feed-tab-btn').forEach(btn => {
                btn.classList.toggle('active', btn.getAttribute('data-sub-tab') === tab);
            });
            this.filterSubmissions(document.getElementById('mgrSubmissionsSearch')?.value || '');
        }

        filterSubmissions(query = '') {
            const q = query.trim().toLowerCase();
            const tab = this.activeSubmissionTab;
            const c = document.getElementById('submissionsContainer');
            this.destroyInlineMapsIn(c);

            if (tab === 'pending') {
                const f = this.cachedSubmissions.filter(s => !q || String(s.title || '').toLowerCase().includes(q));
                c.innerHTML = f.length ? f.map(s => `
                    <div class="post-card-mgr">
                        <div class="card-top-row">
                            ${this.renderAuthorIdentityHTML(s)}
                            <span class="badge badge-pending">PENDING APPROVAL</span>
                        </div>
                        <div class="card-title-row">
                            <span class="badge" style="background:${s.pin_color}; color:#fff;">${this.escape(s.type_name)}</span>
                            <h4 class="post-title">${this.escape(s.title)}</h4>
                        </div>
                        <div class="card-date-row">
                            <span>Submitted: ${s.submitted_at}</span>
                            <span>• Submission #${s.submission_id}</span>
                            <span>• Coordinates: ${s.latitude}, ${s.longitude}</span>
                        </div>
                        <hr class="card-divider">
                        <div class="card-body-section">
                            <p class="post-description">${this.escape(s.description)}</p>
                            ${this.renderPostMediaHTML(s)}
                            ${this.renderInlineMapHTML('sub', s.submission_id, s.latitude, s.longitude, s.pin_color, s.title)}
                        </div>
                        <hr class="card-divider">
                        <div class="card-actions-row">
                            <div class="card-actions-left">
                                <button type="button" class="btn-action-pill" onclick="App.downloadPostPdf(${s.submission_id}, 'pending', this)">📄 PDF</button>
                                <button type="button" class="btn-action-pill" onclick="App.downloadPostCsv(${s.submission_id}, 'pending')">📥 CSV</button>
                            </div>
                            <div class="card-actions-right">
                                <button type="button" class="btn-success" onclick="App.approveSubmission(${s.submission_id}, 'unverified')">Approve Unverified</button>
                                <button type="button" class="btn-primary" onclick="App.approveSubmission(${s.submission_id}, 'verified')">Approve Verified</button>
                                <button type="button" class="btn-danger" onclick="App.openReasonModal('reject_submission', ${s.submission_id}, 'Reject Submission')">Reject</button>
                            </div>
                        </div>
                    </div>
                `).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No pending submissions.</div>';
                this.observeInlineMapsIn(c);
                return;
            }

            const hFiltered = this.cachedSubmissionHistory.filter(h => {
                if (q && !String(h.title || '').toLowerCase().includes(q)) return false;
                if (tab === 'approved') return h.decision_type === 'approved';
                if (tab === 'rejected') return h.decision_type === 'rejected';
                return true;
            });
            c.innerHTML = hFiltered.length ? hFiltered.map(h => {
                const canExport = h.origin_table && h.origin_table !== 'removed';
                return `
                    <div class="post-card-mgr" style="border-left:4px solid ${h.decision_type === 'rejected' ? 'var(--danger)' : 'var(--success)'};">
                        <div class="card-top-row">
                            ${this.renderAuthorIdentityHTML(h)}
                            <span class="badge ${h.decision_type === 'rejected' ? 'badge-rejected' : 'badge-verified'}">${h.decision_label}</span>
                        </div>
                        <div class="card-title-row">
                            <span class="badge" style="background:${h.pin_color || '#2563eb'}; color:#fff;">${this.escape(h.type_name || 'Issue')}</span>
                            <h4 class="post-title">${this.escape(h.title)}</h4>
                        </div>
                        <div class="card-date-row">Actioned: ${h.action_at} • Ref #${h.ref_id}</div>
                        <hr class="card-divider">
                        <div class="card-body-section">
                            <p class="post-description">${this.escape(h.description)}</p>
                            ${this.renderPostMediaHTML(h)}
                            ${h.note ? `<div class="post-explanation ${h.decision_type === 'rejected' ? 'rejected-note' : ''}"><strong>Note:</strong> ${this.escape(h.note)}</div>` : ''}
                        </div>
                        ${canExport ? `
                            <hr class="card-divider">
                            <div class="card-actions-row">
                                <div class="card-actions-left">
                                    <button type="button" class="btn-action-pill" onclick="App.downloadPostPdf(${h.ref_id}, '${h.origin_table}', this)">📄 PDF</button>
                                    <button type="button" class="btn-action-pill" onclick="App.downloadPostCsv(${h.ref_id}, '${h.origin_table}')">📥 CSV</button>
                                </div>
                                <div class="card-actions-right"></div>
                            </div>
                        ` : ''}
                    </div>
                `;
            }).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No historical records found.</div>';
        }

        async approveSubmission(id, state) {
            const fd = new FormData(); fd.append('submission_id', id); fd.append('verify_state', state);
            const d = await this.request('approve_submission', 'POST', fd);
            if (d.status === 'success') this.refreshAllActiveViews(); else alert(d.message);
        }

        // ==========================================
        // MODERATION QUEUE + APPEALS SUB-TAB
        // ==========================================
        async loadModeration(search = '', forceRender = false) {
            const [qRes, daRes, waRes] = await Promise.all([
                this.request(`get_moderation_queue${search ? '&search=' + encodeURIComponent(search) : ''}`),
                this.request('get_deactivation_appeals'),
                this.request('get_warning_appeals')
            ]);

            const sig = JSON.stringify({
                q: qRes.reports || [],
                da: daRes.deactivation_appeals || [],
                wa: waRes.appeals || []
            });
            if (!forceRender && this.lastDataHashes.moderation === sig) return;
            this.lastDataHashes.moderation = sig;

            if (qRes.status === 'success') {
                this.cachedModeration = qRes.reports || [];
                const c = qRes.counts || { pending: 0, history: 0, action: 0, dismissed: 0, appeals: 0 };
                document.getElementById('modCntPending').textContent   = c.pending;
                document.getElementById('modCntAppeals').textContent   = c.appeals || 0;
                document.getElementById('modCntHistory').textContent   = c.history;
                document.getElementById('modCntAction').textContent    = c.action;
                document.getElementById('modCntDismissed').textContent = c.dismissed;
            }
            this.cachedDeactAppeals   = daRes.deactivation_appeals || [];
            this.cachedWarningAppeals = waRes.appeals || [];
            this.renderModeration();
        }

        setModerationTab(tab) {
            this.activeModerationTab = tab;
            sessionStorage.setItem('pwdb_mgr_mod_tab', tab);

            document.querySelectorAll('#moderationFilterTabs .feed-tab-btn').forEach(btn => {
                btn.classList.toggle('active', btn.getAttribute('data-mod-tab') === tab);
            });
            this.renderModeration();
        }

        handleModerationSearch(val) {
            this.loadModeration(val.trim(), true);
        }

        renderModeration() {
            const tab = this.activeModerationTab;
            const c = document.getElementById('moderationContainer');
            this.destroyInlineMapsIn(c);

            if (tab === 'appeals') {
                const q = (document.getElementById('moderationSearchInput')?.value || '').trim().toLowerCase();
                const dAppeals = this.cachedDeactAppeals.filter(a => !q || `${a.username} ${a.fname || ''} ${a.lname || ''} ${a.appeal_reason}`.toLowerCase().includes(q));
                const wAppeals = this.cachedWarningAppeals.filter(a => !q || `${a.username} ${a.fullname || ''} ${a.appeal_reason}`.toLowerCase().includes(q));

                let html = `<div class="appeals-section-header">Deactivation Appeals (${dAppeals.filter(a => a.status === 'pending').length} Pending)</div>`;
                html += dAppeals.length ? dAppeals.map(a => {
                    const fullName = `${a.fname || ''} ${a.lname || ''}`.trim() || 'Citizen';
                    return `
                        <div class="post-card-mgr" style="border-left:4px solid ${a.status === 'pending' ? 'var(--warning)' : (a.status === 'approved' ? 'var(--success)' : 'var(--danger)')};">
                            <div class="card-top-row">
                                <div class="card-user-meta">
                                    <span class="author-fullname-oneline">${this.escape(fullName)}</span>
                                    <span class="author-username-chip">@${this.escape(a.username)}</span>
                                    ${a.address ? `<span class="author-address-chip">📍 ${this.escape(a.address)}</span>` : ''}
                                </div>
                                <span class="badge badge-${a.status}">${a.status}</span>
                            </div>
                            <div class="card-title-row">
                                <span class="badge badge-dismissed">DEACTIVATION APPEAL #${a.appeal_id}</span>
                            </div>
                            <div class="card-date-row">Submitted: ${a.created_at}</div>
                            <hr class="card-divider">
                            <div class="card-body-section">
                                <div class="post-explanation rejected-note"><strong>Deactivation Cause:</strong> ${this.escape(a.deactivation_reason || 'N/A')}</div>
                                <div class="post-explanation"><strong>User's Appeal:</strong> "${this.escape(a.appeal_reason)}"</div>
                                ${a.manager_note ? `<div class="post-explanation"><strong>Manager Decision Note:</strong> ${this.escape(a.manager_note)}</div>` : ''}
                            </div>
                            ${a.status === 'pending' ? `
                                <hr class="card-divider">
                                <div class="card-actions-row">
                                    <div class="card-actions-left"></div>
                                    <div class="card-actions-right">
                                        <button type="button" class="btn-success" onclick="App.openResolveDeactAppealModal(${a.appeal_id}, '${this.escape(fullName)} (@${this.escape(a.username)})', '${this.escape(a.deactivation_reason || '')}', '${this.escape(a.appeal_reason)}', 'recover')">↺ Recover</button>
                                        <button type="button" class="btn-danger" onclick="App.openResolveDeactAppealModal(${a.appeal_id}, '${this.escape(fullName)} (@${this.escape(a.username)})', '${this.escape(a.deactivation_reason || '')}', '${this.escape(a.appeal_reason)}', 'dismiss')">✕ Dismiss (w/ Reason)</button>
                                    </div>
                                </div>
                            ` : ''}
                        </div>
                    `;
                }).join('') : '<div style="text-align:center; padding:12px; color:var(--text-muted);">No deactivation appeals found.</div>';

                html += `<div class="appeals-section-header" style="margin-top:14px;">Warning Appeals (${wAppeals.filter(a => a.status === 'pending').length} Pending)</div>`;
                html += wAppeals.length ? wAppeals.map(a => `
                    <div class="post-card-mgr" style="border-left:4px solid ${a.status === 'pending' ? 'var(--warning)' : (a.status === 'approved' ? 'var(--success)' : 'var(--danger)')};">
                        <div class="card-top-row">
                            <div class="card-user-meta">
                                <span class="author-fullname-oneline">${this.escape(a.fullname)}</span>
                                <span class="author-username-chip">@${this.escape(a.username)}</span>
                                ${a.address ? `<span class="author-address-chip">📍 ${this.escape(a.address)}</span>` : ''}
                            </div>
                            <span class="badge badge-${a.status}">${a.status}</span>
                        </div>
                        <div class="card-title-row">
                            <span class="badge" style="background:#f1f5f9; color:#334155;">WARNING APPEAL #${a.appeal_id}</span>
                        </div>
                        <div class="card-date-row">Target Warning: #${a.warning_id} • Submitted: ${a.created_at}</div>
                        <hr class="card-divider">
                        <div class="card-body-section">
                            <div class="post-explanation rejected-note"><strong>Infraction:</strong> ${this.escape(a.original_warning_reason)}</div>
                            <div class="post-explanation"><strong>Citizen Appeal:</strong> "${this.escape(a.appeal_reason)}"</div>
                            ${a.manager_note ? `<div class="post-explanation"><strong>Manager Note:</strong> ${this.escape(a.manager_note)}</div>` : ''}
                        </div>
                        ${a.status === 'pending' ? `
                            <hr class="card-divider">
                            <div class="card-actions-row">
                                <div class="card-actions-left"></div>
                                <div class="card-actions-right">
                                    <button type="button" class="btn-primary" onclick="App.openResolveAppealModal(${a.appeal_id}, '${this.escape(a.original_warning_reason)}', '${this.escape(a.appeal_reason)}')">Triage Warning Appeal</button>
                                </div>
                            </div>
                        ` : ''}
                    </div>
                `).join('') : '<div style="text-align:center; padding:12px; color:var(--text-muted);">No warning appeals found.</div>';

                c.innerHTML = html;
                return;
            }

            const f = this.cachedModeration.filter(r => {
                const st = String(r.status).toLowerCase();
                if (tab === 'pending') return st === 'pending';
                if (tab === 'history') return st !== 'pending';
                if (tab === 'action') return st === 'reviewed' || st === 'action_taken';
                if (tab === 'dismissed') return st === 'dismissed';
                return true;
            });

            c.innerHTML = f.length ? f.map(r => {
                const isPost      = r.target_type === 'post';
                const isTestimony = r.target_type === 'testimony';
                const hasCoords   = Number.isFinite(parseFloat(r.latitude)) && Number.isFinite(parseFloat(r.longitude));
                const canInspectPost = isPost && ['unverified', 'verified', 'completed'].includes(r.post_origin_table);
                const canExportPost  = isPost && ['unverified', 'verified', 'completed', 'dismissed'].includes(r.post_origin_table);
                const canInspectParent = isTestimony && r.parent_post_id && ['unverified', 'verified', 'completed'].includes(r.parent_post_origin);

                let subjectPreviewHtml = '';
                if (isPost) {
                    const postStatusSlug = String(r.target_status || 'unaddressed').toLowerCase().replace(/[^a-z]/g, '');
                    subjectPreviewHtml = `
                        <div class="mod-subject-preview">
                            <div class="card-top-row" style="margin-bottom:4px;">
                                ${this.renderAuthorIdentityHTML(r)}
                                <span class="badge badge-status-${postStatusSlug}">${this.escape(r.target_status || r.post_origin_table)}</span>
                            </div>
                            <div class="card-title-row" style="margin-bottom:2px;">
                                <span class="badge" style="background:${r.pin_color || '#2563eb'}; color:#fff;">${this.escape(r.type_name)}</span>
                                <h4 class="post-title">${this.escape(r.subject_title)}</h4>
                                <small style="color:var(--text-muted);">#${r.target_id} (${this.escape(r.post_origin_table)})</small>
                            </div>
                            ${r.subject_content ? `<p class="post-description">${this.escape(r.subject_content)}</p>` : ''}
                            ${this.renderPostMediaHTML(r)}
                            ${this.renderInlineMapHTML('mod', r.report_id, r.latitude, r.longitude, r.pin_color, r.subject_title)}
                        </div>
                    `;
                } else if (isTestimony) {
                    const stanceUpper = String(r.testimony_stance || 'N/A').toUpperCase();
                    const stanceClass = r.testimony_stance === 'for' ? 'badge-verified' : (r.testimony_stance === 'against' ? 'badge-dismissed' : 'badge-pending');
                    subjectPreviewHtml = `
                        <div class="mod-subject-preview">
                            <div class="card-top-row" style="margin-bottom:4px;">
                                <div class="card-user-meta">
                                    <span style="color:var(--text-muted); font-weight:600;">Testimony Author:</span>
                                    ${this.renderAuthorIdentityHTML(r)}
                                </div>
                                <span class="badge ${stanceClass}">${stanceUpper === 'FOR' ? '👍 FOR' : (stanceUpper === 'AGAINST' ? '👎 AGAINST' : stanceUpper)}</span>
                            </div>
                            <div class="post-explanation" style="background:#ffffff; margin-bottom:0;">
                                <strong>Testimony #${r.target_id} Statement:</strong><br>
                                "${this.escape(r.subject_content)}"
                            </div>
                            <div class="mod-parent-context">
                                <strong>Parent Post #${r.parent_post_id || 0}:</strong> ${this.escape(r.parent_post_title || 'Unavailable / Removed')}
                                ${r.type_name ? ` <span class="badge" style="background:${r.pin_color || '#6c5ce7'}; color:#fff; margin-left:6px;">${this.escape(r.type_name)}</span>` : ''}
                            </div>
                        </div>
                    `;
                } else {
                    subjectPreviewHtml = `
                        <div class="mod-subject-preview">
                            <div class="card-top-row" style="margin-bottom:4px;">
                                ${this.renderAuthorIdentityHTML(r)}
                                <span class="badge" style="background:#f1f5f9; color:#334155;">USER #${r.target_id}</span>
                            </div>
                            <p class="post-description">${this.escape(r.subject_content)}</p>
                        </div>
                    `;
                }

                return `
                    <div class="post-card-mgr" style="border-left:4px solid ${r.status === 'pending' ? 'var(--warning)' : (r.status === 'dismissed' ? 'var(--danger)' : 'var(--success)')};">
                        <div class="card-top-row">
                            <span class="badge" style="background:#f1f5f9; color:#334155;">REPORT #${r.report_id} (${r.target_type.toUpperCase()})</span>
                            <span class="badge badge-${r.status}">${r.status}</span>
                        </div>
                        <div class="card-date-row" style="margin-bottom:10px;">
                            <span>Reported by <strong>@${this.escape(r.reporter_username)}</strong></span>
                            <span>• ${r.reported_at}</span>
                        </div>

                        <div class="mod-report-banner">
                            <div>🚩 <strong>Report Reason:</strong> "${this.escape(r.reason)}"</div>
                        </div>

                        ${subjectPreviewHtml}

                        <hr class="card-divider">
                        <div class="card-actions-row">
                            <div class="card-actions-left">
                                ${isPost && hasCoords ? `<button type="button" class="btn-action-pill" onclick="App.panToPost(${r.latitude}, ${r.longitude}, '${r.post_origin_table}_${r.target_id}')">📍 View Map</button>` : ''}
                                ${canInspectPost ? `<button type="button" class="btn-action-pill" onclick="App.openPostTestimoniesModal(${r.target_id}, '${r.post_origin_table}', '${this.escape(r.subject_title)}')">💬 Testimonies</button>` : ''}
                                ${canExportPost ? `<button type="button" class="btn-action-pill" onclick="App.downloadPostPdf(${r.target_id}, '${r.post_origin_table}', this)">📄 PDF</button><button type="button" class="btn-action-pill" onclick="App.downloadPostCsv(${r.target_id}, '${r.post_origin_table}')">📥 CSV</button>` : ''}
                                ${canInspectParent ? `<button type="button" class="btn-action-pill" onclick="App.openPostTestimoniesModal(${r.parent_post_id}, '${r.parent_post_origin}', '${this.escape(r.parent_post_title || 'Post #' + r.parent_post_id)}')">💬 Inspect Parent Post</button>` : ''}
                                ${isTestimony && hasCoords && r.parent_post_id ? `<button type="button" class="btn-action-pill" onclick="App.panToPost(${r.latitude}, ${r.longitude}, '${r.parent_post_origin}_${r.parent_post_id}')">📍 View Parent Map</button>` : ''}
                            </div>
                            <div class="card-actions-right">
                                ${r.status === 'pending' ? `<button type="button" class="btn-primary" onclick="App.openModerationModal(${r.report_id}, '${r.target_type}', false)">Triage Report</button>` : ''}
                            </div>
                        </div>
                    </div>
                `;
            }).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No reports in this category.</div>';
            this.observeInlineMapsIn(c);
        }

        openResolveDeactAppealModal(appealId, userLabel, origReason, statement, defaultDecision = 'recover') {
            document.getElementById('deactAppealResolveId').value = appealId;
            document.getElementById('deactAppealUserLabel').textContent = userLabel;
            document.getElementById('deactAppealOrigReason').textContent = origReason || 'N/A';
            document.getElementById('deactAppealStatement').textContent = statement;
            document.getElementById('deactAppealDecisionSelect').value = defaultDecision;
            document.getElementById('deactAppealNoteInput').value = '';
            this.handleDeactAppealDecisionChange();
            this.openModal('resolveDeactAppealModal');
        }

        handleDeactAppealDecisionChange() {
            const dec   = document.getElementById('deactAppealDecisionSelect').value;
            const label = document.getElementById('deactAppealNoteLabel');
            const input = document.getElementById('deactAppealNoteInput');
            const btn   = document.getElementById('btnSubmitDeactAppealResolve');
            if (dec === 'dismiss') {
                label.textContent = 'Dismissal Reason (Required) *';
                input.required = true;
                btn.className = 'btn-danger';
                btn.textContent = 'Dismiss Appeal';
            } else {
                label.textContent = 'Manager Note (optional for recovery)';
                input.required = false;
                btn.className = 'btn-success';
                btn.textContent = '↺ Recover Account';
            }
        }

        async submitResolveDeactAppeal(e) {
            e.preventDefault();
            const btn = document.getElementById('btnSubmitDeactAppealResolve');
            btn.disabled = true;
            const d = await this.request('resolve_deactivation_appeal', 'POST', new FormData(e.target));
            btn.disabled = false;
            if (d.status === 'success') {
                this.closeModal('resolveDeactAppealModal');
                this.refreshAllActiveViews();
            } else alert(d.message);
        }

        openModerationModal(id, targetType, fromFeedReports = false) {
            this.triageFromFeedReports = fromFeedReports;
            document.getElementById('modReportId').value = id;
            document.getElementById('modTargetType').value = targetType;
            document.getElementById('modExplanationText').value = '';
            this.openModal('moderationActionModal');
        }

        async submitModerationDecision(e) {
            e.preventDefault();
            const decision = document.getElementById('modDecisionSelect').value;
            const d = await this.request('resolve_report', 'POST', new FormData(e.target));
            if (d.status === 'success') {
                this.closeModal('moderationActionModal');
                this.refreshAllActiveViews();
                if (this.triageFromFeedReports && this.currentInspectedPost) {
                    if (decision === 'take_down') {
                        this.closeModal('postReportsModal');
                    } else {
                        this.loadPostReports(this.currentInspectedPost.post_id, this.currentInspectedPost.origin_table);
                    }
                }
                this.triageFromFeedReports = false;
            } else alert(d.message);
        }

        // ==========================================
        // REGISTRATIONS
        // ==========================================
        async loadRegistrations(search = '', forceRender = false) {
            const [pRes, hRes] = await Promise.all([
                this.request(`get_registrations${search ? '&search=' + encodeURIComponent(search) : ''}`),
                this.request(`get_registration_history${search ? '&search=' + encodeURIComponent(search) : ''}`)
            ]);
            const sig = JSON.stringify({ p: pRes.registrations || [], h: hRes.history || [] });
            if (!forceRender && this.lastDataHashes.registrations === sig) return;
            this.lastDataHashes.registrations = sig;

            this.cachedRegistrations = pRes.registrations || [];
            this.cachedRegistrationHistory = hRes.history || [];
            document.getElementById('regCntPending').textContent = this.cachedRegistrations.length;
            document.getElementById('regCntHistory').textContent = this.cachedRegistrationHistory.length;
            document.getElementById('regCntApproved').textContent = this.cachedRegistrationHistory.filter(h => h.decision_type === 'approved').length;
            document.getElementById('regCntRejected').textContent = this.cachedRegistrationHistory.filter(h => h.decision_type === 'rejected').length;
            this.renderRegistrations();
        }

        setRegistrationTab(tab) {
            this.activeRegistrationTab = tab;
            sessionStorage.setItem('pwdb_mgr_reg_tab', tab);

            document.querySelectorAll('#registrationsFilterTabs .feed-tab-btn').forEach(btn => {
                btn.classList.toggle('active', btn.getAttribute('data-reg-tab') === tab);
            });
            this.renderRegistrations();
        }

        handleRegistrationSearch(val) {
            this.loadRegistrations(val.trim(), true);
        }

        renderRegistrations() {
            const tab = this.activeRegistrationTab;
            const c = document.getElementById('registrationsContainer');
            if (tab === 'pending') {
                c.innerHTML = this.cachedRegistrations.length ? this.cachedRegistrations.map(u => `
                    <div class="post-card-mgr">
                        <div class="card-top-row">
                            <div class="card-user-meta">
                                <span class="author-fullname-oneline">${this.escape(u.fname + ' ' + u.lname)}</span>
                                <span class="author-username-chip">@${this.escape(u.username)}</span>
                            </div>
                            <span class="badge badge-pending">PENDING</span>
                        </div>
                        <div class="card-title-row">
                            <span class="badge badge-unverified">CITIZEN REGISTRATION #${u.id}</span>
                        </div>
                        <div class="card-date-row">📍 ${this.escape(u.address)} • Submitted: ${u.submitted_at}</div>
                        <hr class="card-divider">
                        <div class="card-actions-row">
                            <div class="card-actions-left"></div>
                            <div class="card-actions-right">
                                <button type="button" class="btn-success" onclick="App.approveRegistration(${u.id})">✓ Approve Account</button>
                                <button type="button" class="btn-danger" onclick="App.openReasonModal('reject_registration', ${u.id}, 'Reject Registration')">✕ Reject</button>
                            </div>
                        </div>
                    </div>
                `).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No pending registrations.</div>';
                return;
            }

            const h = this.cachedRegistrationHistory.filter(r => {
                if (tab === 'approved') return r.decision_type === 'approved';
                if (tab === 'rejected') return r.decision_type === 'rejected';
                return true;
            });
            c.innerHTML = h.length ? h.map(r => `
                <div class="post-card-mgr" style="border-left:4px solid ${r.decision_type === 'rejected' ? 'var(--danger)' : 'var(--success)'};">
                    <div class="card-top-row">
                        <div class="card-user-meta">
                            <span class="author-fullname-oneline">${this.escape(r.fname + ' ' + r.lname)}</span>
                            <span class="author-username-chip">@${this.escape(r.username)}</span>
                        </div>
                        <span class="badge ${r.decision_type === 'rejected' ? 'badge-rejected' : 'badge-verified'}">${r.decision_label}</span>
                    </div>
                    <div class="card-date-row">${r.address ? `📍 ${this.escape(r.address)} • ` : ''}Date: ${r.action_at}</div>
                    ${r.reason ? `<hr class="card-divider"><div class="post-explanation rejected-note"><strong>Reason:</strong> ${this.escape(r.reason)}</div>` : ''}
                </div>
            `).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No records found.</div>';
        }

        async approveRegistration(id) {
            const fd = new FormData(); fd.append('id', id);
            const d = await this.request('approve_registration', 'POST', fd);
            if (d.status === 'success') this.refreshAllActiveViews(); else alert(d.message);
        }

        // ==========================================
        // LIVE MAP & FEED
        // ==========================================
        initInfiniteScroll() {
            const sentinel = document.getElementById('mgrFeedSentinel');
            if (!sentinel) return;
            this.feedScrollObserver = new IntersectionObserver((entries) => {
                if (entries[0].isIntersecting && this.hasMoreFeed && !this.isFeedLoading) {
                    this.loadNextFeedChunk();
                }
            }, { rootMargin: '250px' });
            this.feedScrollObserver.observe(sentinel);
        }

        async loadActiveMapFeed() {
            await Promise.all([this.loadFeedCounts(), this.loadMapPins(), this.resetAndReloadFeed()]);
        }

        async loadFeedCounts() {
            const d = await this.request('get_feed_counts');
            if (d.status === 'success' && d.counts) {
                const c = d.counts;
                document.getElementById('tabCntAllActive').textContent = c.all_active;
                document.getElementById('tabCntAll').textContent = c.all;
                document.getElementById('tabCntUnverified').textContent = c.unverified;
                document.getElementById('tabCntVerified').textContent = c.verified;
                document.getElementById('tabCntUnaddressed').textContent = c.unaddressed;
                document.getElementById('tabCntAcknowledged').textContent = c.acknowledged;
                document.getElementById('tabCntOngoing').textContent = c.ongoing;
                document.getElementById('tabCntHalted').textContent = c.halted;
                document.getElementById('tabCntResolved').textContent = c.resolved;
                document.getElementById('tabCntDismissed').textContent = c.dismissed;
                document.getElementById('tabCntReported').textContent = c.reported;
            }
        }

        async loadMapPins() {
            const p = new URLSearchParams({ action: 'get_pins', tab: this.activeFeedTab });
            if (this.activeFeedSearch) p.set('search', this.activeFeedSearch);
            const res = await fetch(`${this.api}?${p.toString()}`);
            if (res.status === 401) return;
            const d = await res.json();
            if (d.status === 'success' && d.pins) {
                const sig = JSON.stringify(d.pins);
                if (this.lastDataHashes.pins === sig) return;
                this.lastDataHashes.pins = sig;

                this.clusterGroup.clearLayers();
                this.mapMarkers = {};
                d.pins.forEach(pin => {
                    const lat = parseFloat(pin.latitude), lng = parseFloat(pin.longitude);
                    if (isNaN(lat) || isNaN(lng)) return;
                    const icon = this.createStockColorPin(pin.pin_color || '#2563eb');
                    const marker = L.marker([lat, lng], { icon });
                    marker.bindPopup(`<strong>${this.escape(pin.title)}</strong><br>${this.escape(pin.type_name)} • ${pin.status}`);
                    this.clusterGroup.addLayer(marker);
                    this.mapMarkers[`${pin.origin_table}_${pin.post_id}`] = marker;
                });
            }
        }

        setFeedTab(tab) {
            this.activeFeedTab = tab;
            sessionStorage.setItem('pwdb_mgr_feed_tab', tab);

            if (this.focusMarker) {
                this.map.removeLayer(this.focusMarker);
                this.focusMarker = null;
            }
            document.querySelectorAll('#feedFilterTabs .feed-tab-btn').forEach(btn => {
                btn.classList.toggle('active', btn.getAttribute('data-tab') === tab);
            });
            this.lastDataHashes.pins = null;
            this.loadMapPins();
            this.resetAndReloadFeed();
        }

        handleFeedSearchInput(val) {
            clearTimeout(this.feedSearchTimer);
            this.feedSearchTimer = setTimeout(() => {
                this.activeFeedSearch = val.trim();
                if (this.focusMarker) {
                    this.map.removeLayer(this.focusMarker);
                    this.focusMarker = null;
                }
                this.lastDataHashes.pins = null;
                this.loadMapPins();
                this.resetAndReloadFeed();
            }, 300);
        }

        async resetAndReloadFeed() {
            this.feedPosts = [];
            this.seenPostKeys.clear();
            this.lastCursor = null;
            this.hasMoreFeed = true;
            this.lastDataHashes.feedTop = null;
            document.getElementById('activeFeedContainer').innerHTML = '';
            document.getElementById('mgrFeedEndOfFeed').style.display = 'none';
            await this.loadNextFeedChunk();
        }

        async loadNextFeedChunk() {
            if (this.isFeedLoading || !this.hasMoreFeed) return;
            this.isFeedLoading = true;
            document.getElementById('mgrFeedSpinner').style.display = 'block';

            const p = new URLSearchParams({ action: 'get_feed', tab: this.activeFeedTab });
            if (this.activeFeedSearch) p.set('search', this.activeFeedSearch);
            if (this.lastCursor) {
                p.set('cursor_created_at', this.lastCursor.created_at);
                p.set('cursor_post_id', this.lastCursor.post_id);
                p.set('cursor_origin', this.lastCursor.origin_table);
            }

            const res = await fetch(`${this.api}?${p.toString()}`);
            const data = await res.json();
            document.getElementById('mgrFeedSpinner').style.display = 'none';
            this.isFeedLoading = false;

            if (data.status === 'success') {
                const inc = data.posts || [];
                this.hasMoreFeed = !!data.has_more;
                this.lastCursor = data.next_cursor || null;

                if (!this.feedPosts.length) {
                    this.lastDataHashes.feedTop = JSON.stringify(inc);
                }

                const newItems = [];
                inc.forEach(post => {
                    const k = `${post.origin_table}_${post.post_id}`;
                    if (!this.seenPostKeys.has(k)) {
                        this.seenPostKeys.add(k);
                        this.feedPosts.push(post);
                        newItems.push(post);
                    }
                });

                const c = document.getElementById('activeFeedContainer');
                if (!this.feedPosts.length) {
                    c.innerHTML = '<div style="text-align:center; padding:30px; color:var(--text-muted);">No posts found.</div>';
                    return;
                }
                c.insertAdjacentHTML('beforeend', newItems.map(post => this.buildPostCardHTML(post, 'feed')).join(''));
                if (!this.hasMoreFeed) document.getElementById('mgrFeedEndOfFeed').style.display = 'block';
            }
        }

        renderAuthorIdentityHTML(item) {
            const isMgr = item.author_role === 'manager' || parseInt(item.user_id, 10) === 0 || item.author_username === 'Manager';
            if (isMgr) {
                return `
                    <div class="card-user-meta">
                        <span class="author-fullname-oneline">Official Manager Notice</span>
                        <span class="author-username-chip">@Manager</span>
                        <span class="author-address-chip">• 📍 Barangay San Miguel Office</span>
                    </div>
                `;
            }
            const fullName = (item.author_fullname || '').trim() || 'Citizen';
            const uname    = item.author_username || 'Unknown';
            const addr     = (item.author_address || '').trim();
            return `
                <div class="card-user-meta">
                    <span class="author-fullname-oneline">${this.escape(fullName)}</span>
                    <span class="author-username-chip">@${this.escape(uname)}</span>
                    ${addr ? `<span class="author-address-chip">• 📍 ${this.escape(addr)}</span>` : ''}
                </div>
            `;
        }

        renderInlineMapHTML(prefix, id, lat, lng, color, title) {
            const nLat = parseFloat(lat), nLng = parseFloat(lng);
            if (!Number.isFinite(nLat) || !Number.isFinite(nLng)) return '';
            const mapDomId = `inline-map-${prefix}-${id}`;
            return `<div class="inline-preview-map" id="${mapDomId}" data-lat="${nLat}" data-lng="${nLng}" data-color="${this.escape(color || '#2563eb')}" data-title="${this.escape(title)}"></div>`;
        }

        buildPostCardHTML(p, context = 'feed') {
            const key = `${p.origin_table}_${p.post_id}`;
            const pendingRepCnt = parseInt(p.pending_reports_count, 10) || 0;
            const totalRepCnt   = parseInt(p.total_reports_count, 10) || 0;
            const isActiveOrigin = (p.origin_table === 'unverified' || p.origin_table === 'verified');
            const supportsInteractions = (p.origin_table !== 'dismissed');
            const isTasksContext = (context === 'tasks');
            const statusSlug = String(p.status || '').toLowerCase().replace(/[^a-z]/g, '');

            return `
                <div class="post-card ${pendingRepCnt > 0 ? 'reported-alert' : ''}" id="post-card-${key}">
                    ${pendingRepCnt > 0 ? `
                        <div class="post-report-alert-banner">
                            <span>🚩 <strong>Attention:</strong> ${pendingRepCnt} pending citizen report(s) on this post.</span>
                            <button type="button" class="btn-danger" onclick="App.openPostReportsModal(${p.post_id}, '${p.origin_table}', '${this.escape(p.title)}')">Inspect Reports (${pendingRepCnt})</button>
                        </div>
                    ` : ''}

                    <!-- Wireframe Row 1: <Username> and <verification state> -->
                    <div class="card-top-row">
                        ${this.renderAuthorIdentityHTML(p)}
                        <span class="badge badge-${p.verification_state}">${this.escape(p.verification_state)}</span>
                    </div>

                    <!-- Wireframe Row 2: <Title>, <status> (+ Category Pill) -->
                    <div class="card-title-row">
                        <span class="badge" style="background:${p.pin_color || '#2563eb'}; color:#fff;">${this.escape(p.type_name)}</span>
                        <h3 class="post-title">${this.escape(p.title)}</h3>
                        <span class="badge badge-status-${statusSlug}">${this.escape(p.status)}</span>
                    </div>

                    <!-- Wireframe Row 3: <date posted> -->
                    <div class="card-date-row">
                        <span>Posted: ${p.created_at}</span>
                        <span>• #${p.post_id} (${this.escape(p.origin_table)})</span>
                    </div>

                    <hr class="card-divider">

                    <!-- Wireframe Body: <description> + <media (centered)> -->
                    <div class="card-body-section">
                        <p class="post-description">${this.escape(p.description)}</p>
                        ${p.explanation ? `<div class="post-explanation"><strong>Manager Note:</strong> ${this.escape(p.explanation)}</div>` : ''}
                        ${this.renderPostMediaHTML(p)}
                        ${this.renderCompletionProofHTML(p)}
                    </div>

                    <hr class="card-divider">

                    <!-- Wireframe Actions (Card Content CSV/PDF Exports Included) -->
                    <div class="card-actions-row">
                        <div class="card-actions-left">
                            <button type="button" class="btn-action-pill" onclick="App.panToPost(${p.latitude}, ${p.longitude}, '${key}')">📍 View Map</button>
                            ${supportsInteractions ? `
                                <button type="button" class="btn-action-pill" onclick="App.openPostTestimoniesModal(${p.post_id}, '${p.origin_table}', '${this.escape(p.title)}')">💬 Testimonies (${p.testimonies_count || 0})</button>
                                ${totalRepCnt > 0 ? `
                                    <button type="button" class="btn-action-pill" style="color:var(--danger); border-color:#fecaca;" onclick="App.openPostReportsModal(${p.post_id}, '${p.origin_table}', '${this.escape(p.title)}')">🚩 Reports (${totalRepCnt})</button>
                                ` : ''}
                            ` : ''}
                            <button type="button" class="btn-action-pill" onclick="App.downloadPostPdf(${p.post_id}, '${p.origin_table}', this)">📄 PDF</button>
                            <button type="button" class="btn-action-pill" onclick="App.downloadPostCsv(${p.post_id}, '${p.origin_table}')">📥 CSV</button>
                        </div>
                        <div class="card-actions-right">
                            ${p.origin_table === 'unverified' ? `<button type="button" class="btn-primary" onclick="App.promoteToVerified(${p.post_id})">✓ Verify</button>` : ''}
                            ${isActiveOrigin ? (isTasksContext ? `
                                <button type="button" class="btn-warning" onclick="App.openUpdateStatusModal(${p.post_id}, '${p.origin_table}', '${p.status}', 'tasks')">🔄 Update Status</button>
                                <button type="button" class="btn-success" onclick="App.openResolveWithProofModal(${p.post_id}, '${p.origin_table}', '${this.escape(p.title)}')">✓ Resolve (Proof)</button>
                                <button type="button" class="btn-danger" onclick="App.openReasonModal('dismiss_post', ${p.post_id}, 'Dismiss Post', '${p.origin_table}')">✕ Dismiss</button>
                            ` : `
                                <button type="button" class="btn-warning" onclick="App.openUpdateStatusModal(${p.post_id}, '${p.origin_table}', '${p.status}', 'feed')">🔄 Update Status</button>
                            `) : ''}
                        </div>
                    </div>

                    <hr class="card-divider">

                    <!-- Wireframe Bottom: <testify section> -->
                    <div class="card-testify-section">
                        ${supportsInteractions ? `
                            <div class="card-testify-metrics">
                                <span>Community Testimonies: <strong>${p.testimonies_count || 0}</strong></span>
                                <span style="color:var(--success);">▲ ${p.upvotes || 0} Testimony Upvotes</span>
                                <span style="color:var(--danger);">▼ ${p.downvotes || 0} Testimony Downvotes</span>
                            </div>
                            <button type="button" class="btn-secondary" style="padding:5px 10px; font-size:11px;" onclick="App.openPostTestimoniesModal(${p.post_id}, '${p.origin_table}', '${this.escape(p.title)}')">Moderate Testimonies</button>
                        ` : `
                            <span style="color:var(--text-muted); font-style:italic;">Archived in Dismissed Posts (Testimonies Disabled)</span>
                        `}
                    </div>
                </div>
            `;
        }

        async panToPost(lat, lng, key) {
            const nLat = parseFloat(lat);
            const nLng = parseFloat(lng);
            if (!Number.isFinite(nLat) || !Number.isFinite(nLng)) {
                alert('This post does not have valid map coordinates.');
                return;
            }

            const wasOnMapFeed = document.getElementById('viewMapFeed')?.classList.contains('active');
            if (!wasOnMapFeed) {
                this.switchView('mapFeed', true);
                this.lastDataHashes.pins = null;
                await Promise.all([this.loadFeedCounts(), this.loadMapPins(), this.resetAndReloadFeed()]);
            } else if (Object.keys(this.mapMarkers).length === 0) {
                await this.loadMapPins();
            }

            const mapEl = document.getElementById('managerMap');
            if (mapEl) {
                mapEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
            }

            setTimeout(() => {
                if (!this.map) return;
                this.map.invalidateSize();

                if (this.focusMarker) {
                    this.map.removeLayer(this.focusMarker);
                    this.focusMarker = null;
                }

                if (!L.latLngBounds(this.mapBounds).contains([nLat, nLng])) {
                    this.map.setMaxBounds(null);
                }

                const marker = this.mapMarkers[key];
                if (marker && this.clusterGroup) {
                    this.clusterGroup.zoomToShowLayer(marker, () => {
                        this.map.setView(marker.getLatLng(), Math.max(this.map.getZoom(), 18), { animate: true });
                        setTimeout(() => marker.openPopup(), 140);
                    });
                } else {
                    const post = this.feedPosts.find(item => `${item.origin_table}_${item.post_id}` === key)
                              || this.cachedTasks.find(item => `${item.origin_table}_${item.post_id}` === key);
                    const modItem = !post ? this.cachedModeration.find(m =>
                        (m.target_type === 'post' && `${m.post_origin_table}_${m.target_id}` === key)
                        || (m.target_type === 'testimony' && `${m.parent_post_origin}_${m.parent_post_id}` === key)
                    ) : null;

                    const popupTitle = post ? this.escape(post.title) : (modItem ? this.escape(modItem.parent_post_title || modItem.subject_title) : `Post #${key}`);
                    const popupMeta  = post
                        ? `${this.escape(post.type_name || 'Issue')} • ${this.escape(post.status || '')}`
                        : (modItem ? `${this.escape(modItem.type_name || 'Issue')} • ${nLat.toFixed(5)}, ${nLng.toFixed(5)}` : `${nLat.toFixed(6)}, ${nLng.toFixed(6)}`);
                    const pinColor = post?.pin_color || modItem?.pin_color || '#ef4444';

                    this.focusMarker = L.marker([nLat, nLng], { icon: this.createStockColorPin(pinColor) }).addTo(this.map);
                    this.focusMarker.bindPopup(`<strong>${popupTitle}</strong><br>${popupMeta}`);
                    this.map.setView([nLat, nLng], 18, { animate: true });
                    setTimeout(() => this.focusMarker?.openPopup(), 140);
                }
            }, 280);
        }

        async promoteToVerified(id) {
            const fd = new FormData(); fd.append('post_id', id);
            const d = await this.request('verify_post', 'POST', fd);
            if (d.status === 'success') this.refreshAllActiveViews(); else alert(d.message);
        }

        // ==========================================
        // UPDATE STATUS (FEED VS TASKS) & IMAGE PROOF
        // ==========================================
        openUpdateStatusModal(id, origin, currentStatus, context = 'feed') {
            document.getElementById('statusPostId').value      = id;
            document.getElementById('statusOriginTable').value = origin;
            document.getElementById('statusSourceContext').value = context;
            document.getElementById('statusExplanation').value = '';
            document.getElementById('statusProofImageInput').value = '';
            document.getElementById('statusProofHint').classList.remove('error-hint');
            document.getElementById('statusProofHint').textContent = 'Required: JPG, PNG, GIF, or WEBP (<= 15 MB).';

            const select = document.getElementById('statusSelect');
            const hint   = document.getElementById('statusContextHint');

            if (context === 'feed' || currentStatus === 'unaddressed') {
                document.getElementById('updateStatusModalTitle').textContent = 'Update Feed Post Status (Acknowledge / Dismiss)';
                select.innerHTML = `
                    <option value="acknowledged">Acknowledged (Move to Tasks)</option>
                    <option value="dismissed">Dismissed (Requires Reason)</option>
                `;
                hint.textContent = 'Live Map & Feed posts can only be Acknowledged (sent to Tasks) or Dismissed with a reason.';
            } else {
                document.getElementById('updateStatusModalTitle').textContent = 'Update Task Status';
                select.innerHTML = `
                    <option value="acknowledged">Acknowledged</option>
                    <option value="on-going">On-going</option>
                    <option value="halted">Halted</option>
                    <option value="resolved">Resolved (Requires Image Proof)</option>
                    <option value="dismissed">Dismissed (Requires Reason)</option>
                `;
                select.value = ['acknowledged', 'on-going', 'halted'].includes(currentStatus) ? currentStatus : 'acknowledged';
                hint.textContent = 'Select Resolved (with image proof) or Dismissed (with reason) to finalize.';
            }

            this.handleStatusSelectChange();
            this.openModal('updateStatusModal');
        }

        handleStatusSelectChange() {
            const val      = document.getElementById('statusSelect').value;
            const expLabel = document.getElementById('statusExplanationLabel');
            const expInput = document.getElementById('statusExplanation');
            const proofGrp = document.getElementById('statusProofImageGroup');
            const proofIn  = document.getElementById('statusProofImageInput');

            if (val === 'dismissed') {
                expLabel.textContent = 'Dismissal Reason (Required) *';
                expInput.required = true;
                proofGrp.style.display = 'none';
                proofIn.required = false;
            } else if (val === 'resolved') {
                expLabel.textContent = 'Resolution Explanation (Required) *';
                expInput.required = true;
                proofGrp.style.display = 'block';
                proofIn.required = true;
            } else {
                expLabel.textContent = 'Note / Explanation (Optional)';
                expInput.required = false;
                proofGrp.style.display = 'none';
                proofIn.required = false;
            }
        }

        validateProofFileInput(inputEl, hintId) {
            const hint = document.getElementById(hintId);
            const file = inputEl?.files?.[0];
            const allowed = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
            if (!file) {
                hint.classList.remove('error-hint');
                hint.textContent = 'Required: JPG, PNG, GIF, or WEBP (<= 15 MB).';
                return;
            }
            if (!allowed.includes(file.type)) {
                inputEl.value = '';
                hint.classList.add('error-hint');
                hint.textContent = 'Only image files (JPG, PNG, GIF, WEBP) are allowed for completion proof.';
                return;
            }
            if (file.size > this.maxUploadBytes) {
                inputEl.value = '';
                hint.classList.add('error-hint');
                hint.textContent = 'Image exceeds the 15 MB limit.';
                return;
            }
            hint.classList.remove('error-hint');
            hint.textContent = `Selected proof: ${file.name} (${this.formatBytes(file.size)})`;
        }

        async submitUpdateStatus(e) {
            e.preventDefault();
            const btn = document.getElementById('btnSubmitStatusUpdate');
            btn.disabled = true;
            const d = await this.request('update_post_status', 'POST', new FormData(e.target));
            btn.disabled = false;
            if (d.status === 'success') {
                this.closeModal('updateStatusModal');
                this.refreshAllActiveViews();
            } else alert(d.message);
        }

        openResolveWithProofModal(postId, originTable, title) {
            document.getElementById('resolveProofPostId').value = postId;
            document.getElementById('resolveProofOrigin').value = originTable;
            document.getElementById('resolveProofTitle').textContent = title;
            document.getElementById('resolveProofFileInput').value = '';
            document.getElementById('resolveProofExplanation').value = '';
            document.getElementById('resolveProofHint').classList.remove('error-hint');
            document.getElementById('resolveProofHint').textContent = 'Upload photographic proof that the issue has been resolved.';
            this.openModal('resolveWithProofModal');
        }

        async submitResolveWithProof(e) {
            e.preventDefault();
            const btn = document.getElementById('btnSubmitResolveProof');
            btn.disabled = true;
            const d = await this.request('mark_completed', 'POST', new FormData(e.target));
            btn.disabled = false;
            if (d.status === 'success') {
                this.closeModal('resolveWithProofModal');
                this.refreshAllActiveViews();
            } else alert(d.message);
        }

        // ==========================================
        // TESTIMONIES & REPORTS INSPECTOR
        // ==========================================
        async openPostTestimoniesModal(postId, originTable, title) {
            this.currentInspectedPost = { post_id: postId, origin_table: originTable, title };
            this.activeTestimonyStance = 'for';
            document.getElementById('mgrTestimoniesTitle').textContent = `Testimonies: ${title}`;
            document.getElementById('mgrTabTestimoniesFor').classList.add('active');
            document.getElementById('mgrTabTestimoniesAgainst').classList.remove('active');
            this.openModal('postTestimoniesModal');
            await this.loadPostTestimonies(postId, originTable);
        }

        async loadPostTestimonies(postId, originTable) {
            const container = document.getElementById('mgrTestimoniesFeedList');
            container.innerHTML = '<div style="text-align:center; color:var(--text-muted);">Loading testimonies...</div>';
            const res = await fetch(`${this.api}?action=get_post_testimonies&post_id=${postId}&post_origin_table=${encodeURIComponent(originTable)}`);
            const data = await res.json();
            if (data.status === 'success') {
                this.currentTestimonies = data.testimonies || [];
                const stats = data.stats || { total: 0, for: 0, against: 0, for_pct: 0, against_pct: 0 };
                document.getElementById('mgrLabelForRatio').textContent = `For: ${stats.for} (${stats.for_pct}%)`;
                document.getElementById('mgrLabelAgainstRatio').textContent = `Against: ${stats.against} (${stats.against_pct}%)`;
                document.getElementById('mgrCountTabFor').textContent = stats.for;
                document.getElementById('mgrCountTabAgainst').textContent = stats.against;
                document.getElementById('mgrBarForRatio').style.width = stats.total === 0 ? '50%' : `${stats.for_pct}%`;
                document.getElementById('mgrBarAgainstRatio').style.width = stats.total === 0 ? '50%' : `${stats.against_pct}%`;
                this.renderPostTestimonies();
            } else {
                container.innerHTML = `<div style="text-align:center; color:var(--danger);">${this.escape(data.message)}</div>`;
            }
        }

        switchTestimonyTab(stance) {
            this.activeTestimonyStance = stance;
            document.getElementById('mgrTabTestimoniesFor').classList.toggle('active', stance === 'for');
            document.getElementById('mgrTabTestimoniesAgainst').classList.toggle('active', stance === 'against');
            this.renderPostTestimonies();
        }

        renderPostTestimonies() {
            const container = document.getElementById('mgrTestimoniesFeedList');
            const filtered = this.currentTestimonies.filter(t => t.stance === this.activeTestimonyStance);
            if (!filtered.length) {
                container.innerHTML = `<div style="text-align:center; color:var(--text-muted); padding:15px;">No testimonies submitted ${this.activeTestimonyStance}.</div>`;
                return;
            }
            container.innerHTML = filtered.map(t => `
                <div class="testimony-card">
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                        <strong>@${this.escape(t.username)}</strong>
                        <button type="button" class="btn-danger" style="padding:3px 8px; font-size:11px;" onclick="App.openReasonModal('remove_testimony', ${t.testimony_id}, 'Remove Testimony')">🗑️ Remove</button>
                    </div>
                    <p>${this.escape(t.statement)}</p>
                    <small style="color:var(--text-muted); display:block; margin-top:4px;">${t.created_at}</small>
                </div>
            `).join('');
        }

        async openPostReportsModal(postId, originTable, title) {
            this.currentInspectedPost = { post_id: postId, origin_table: originTable, title };
            document.getElementById('mgrReportsTitle').textContent = `Reports for: ${title}`;
            this.openModal('postReportsModal');
            await this.loadPostReports(postId, originTable);
        }

        async loadPostReports(postId, originTable) {
            const container = document.getElementById('mgrPostReportsList');
            container.innerHTML = '<div style="text-align:center; color:var(--text-muted);">Loading reports...</div>';
            const res = await fetch(`${this.api}?action=get_post_reports&post_id=${postId}&post_origin_table=${encodeURIComponent(originTable)}`);
            const data = await res.json();
            if (data.status === 'success') {
                const reports = data.reports || [];
                container.innerHTML = reports.length ? reports.map(r => `
                    <div class="report-item-card ${r.status === 'pending' ? 'pending-rep' : ''}">
                        <div style="display:flex; justify-content:space-between; margin-bottom:4px;">
                            <strong>Report #${r.report_id} by @${this.escape(r.reporter_username)}</strong>
                            <span class="badge badge-${r.status}">${r.status}</span>
                        </div>
                        <p style="color:var(--danger); font-weight:600; margin-bottom:6px;">Reason: "${this.escape(r.reason)}"</p>
                        ${r.status === 'pending' ? `<button type="button" class="btn-primary" onclick="App.openModerationModal(${r.report_id}, 'post', true)">Triage Report</button>` : ''}
                    </div>
                `).join('') : '<div style="text-align:center; color:var(--text-muted);">No reports found.</div>';
            }
        }

        // ==========================================
        // CITIZENS, 5-WARNING->DEACTIVATE & RECOVERY
        // ==========================================
        async loadUsersAndSessions(search = '', forceRender = false) {
            const [uRes, dRes, rRes, delRes] = await Promise.all([
                this.request(`get_users${search ? '&search=' + encodeURIComponent(search) : ''}`),
                this.request(`get_deactivated_accounts${search ? '&search=' + encodeURIComponent(search) : ''}`),
                this.request(`get_account_requests${search ? '&search=' + encodeURIComponent(search) : ''}`),
                this.request('get_deletion_requests')
            ]);

            const sig = JSON.stringify({
                u: uRes.users || [],
                d: dRes.deactivated || [],
                r: rRes.requests || [],
                del: delRes.deletion_requests || []
            });
            if (!forceRender && this.lastDataHashes.users === sig) return;
            this.lastDataHashes.users = sig;

            this.cachedUsers = uRes.users || [];
            this.cachedDeactivated = dRes.deactivated || [];
            this.cachedAccountRequests = rRes.requests || [];
            this.cachedDeletionRequests = delRes.deletion_requests || [];

            document.getElementById('usrCntAll').textContent         = this.cachedUsers.length;
            document.getElementById('usrCntOnline').textContent      = this.cachedUsers.filter(u => parseInt(u.is_active, 10) === 1).length;
            document.getElementById('usrCntOffline').textContent     = this.cachedUsers.filter(u => parseInt(u.is_active, 10) !== 1).length;
            document.getElementById('usrCntRequests').textContent    = this.cachedAccountRequests.filter(r => r.status === 'pending').length;
            document.getElementById('usrCntDeletions').textContent   = this.cachedDeletionRequests.filter(d => d.status === 'pending').length;
            document.getElementById('usrCntDeactivated').textContent = this.cachedDeactivated.length;

            this.renderUsersAndSessions();
        }

        setUserTab(tab) {
            this.activeUserTab = tab;
            sessionStorage.setItem('pwdb_mgr_user_tab', tab);

            document.querySelectorAll('#usersFilterTabs .feed-tab-btn').forEach(btn => {
                btn.classList.toggle('active', btn.getAttribute('data-usr-tab') === tab);
            });
            this.renderUsersAndSessions();
        }

        handleUserSearch(val) {
            this.loadUsersAndSessions(val.trim(), true);
        }

        renderUsersAndSessions() {
            const tab = this.activeUserTab;
            const c = document.getElementById('usersContainer');

            if (tab === 'requests') {
                c.innerHTML = this.cachedAccountRequests.length ? this.cachedAccountRequests.map(r => {
                    const st = String(r.status || '').toLowerCase();
                    const isUpdate = r.request_type === 'update';
                    const isPending = (st === 'pending');
                    return `
                        <div class="post-card-mgr" style="border-left:4px solid ${isPending ? 'var(--warning)' : (st === 'approved' ? 'var(--success)' : 'var(--danger)')};">
                            <div class="card-top-row">
                                <div class="card-user-meta">
                                    <span class="author-fullname-oneline">${this.escape(r.fullname || 'Citizen')}</span>
                                    <span class="author-username-chip">@${this.escape(r.username)}</span>
                                </div>
                                <span class="badge badge-${st}">${st.toUpperCase()}</span>
                            </div>
                            <div class="card-title-row">
                                <span class="badge" style="background:#f1f5f9; color:#334155;">${isUpdate ? 'CREDENTIAL UPDATE' : 'DEACTIVATION REQUEST'} #${r.request_id}</span>
                            </div>
                            <div class="card-date-row">
                                User #${r.user_id}
                                ${isUpdate ? ` • Requested Username: ${r.requested_username ? '@' + this.escape(r.requested_username) : 'No change'} • Password Change: ${parseInt(r.has_new_password, 10) === 1 ? 'Yes' : 'No'}` : ''}
                                • Submitted: ${r.created_at}
                            </div>
                            <hr class="card-divider">
                            <div class="card-body-section">
                                <div class="post-explanation ${isUpdate ? '' : 'rejected-note'}"><strong>Reason:</strong> ${this.escape(r.reason)}</div>
                            </div>
                            ${isPending ? `
                                <hr class="card-divider">
                                <div class="card-actions-row">
                                    <div class="card-actions-left"></div>
                                    <div class="card-actions-right">
                                        <button type="button" class="btn-success" onclick="App.openReasonModal('${isUpdate ? 'approve_account_update' : 'approve_deactivation_request'}', ${r.request_id}, 'Approve Request')">✓ Approve</button>
                                        <button type="button" class="btn-danger" onclick="App.openReasonModal('${isUpdate ? 'reject_account_update' : 'reject_deactivation_request'}', ${r.request_id}, 'Reject Request')">✕ Reject</button>
                                    </div>
                                </div>
                            ` : ''}
                        </div>
                    `;
                }).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No account requests found.</div>';
                return;
            }

            if (tab === 'deactivated') {
                c.innerHTML = this.cachedDeactivated.length ? this.cachedDeactivated.map(d => `
                    <div class="post-card-mgr" style="border-left:4px solid var(--danger);">
                        <div class="card-top-row">
                            <div class="card-user-meta">
                                <span class="author-fullname-oneline">${this.escape(d.fname + ' ' + d.lname)}</span>
                                <span class="author-username-chip">@${this.escape(d.username)}</span>
                            </div>
                            <span class="badge badge-rejected">DEACTIVATED</span>
                        </div>
                        <div class="card-title-row">
                            <span class="badge badge-dismissed">DEACTIVATED CITIZEN #${d.original_user_id || d.id}</span>
                        </div>
                        <div class="card-date-row">${d.address ? `📍 ${this.escape(d.address)} • ` : ''}Deactivated: ${d.deactivated_at}</div>
                        <hr class="card-divider">
                        <div class="card-body-section">
                            <div class="post-explanation rejected-note"><strong>Reason:</strong> ${this.escape(d.reason)}</div>
                        </div>
                        <hr class="card-divider">
                        <div class="card-actions-row">
                            <div class="card-actions-left"></div>
                            <div class="card-actions-right">
                                <button type="button" class="btn-success" onclick="App.recoverUserAccount(${d.id}, '@${this.escape(d.username)}')">↺ Recover Account</button>
                            </div>
                        </div>
                    </div>
                `).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No deactivated citizens found.</div>';
                return;
            }

            if (tab === 'deletions') {
                c.innerHTML = this.cachedDeletionRequests.length ? this.cachedDeletionRequests.map(d => `
                    <div class="post-card-mgr" style="border-left:4px solid ${d.status === 'pending' ? 'var(--danger)' : 'var(--success)'};">
                        <div class="card-top-row">
                            <div class="card-user-meta">
                                <span class="author-username-chip">@${this.escape(d.target_username)}</span>
                                <span class="author-address-chip">(Citizen #${d.target_account_id})</span>
                            </div>
                            <span class="badge badge-${d.status}">${d.status}</span>
                        </div>
                        <div class="card-title-row">
                            <span class="badge badge-dismissed">DELETION TICKET #${d.deletion_id}</span>
                        </div>
                        <div class="card-date-row">Submitted: ${d.created_at}</div>
                        <hr class="card-divider">
                        <div class="card-body-section">
                            <div class="post-explanation rejected-note"><strong>Reason:</strong> ${this.escape(d.reason)}</div>
                        </div>
                        ${d.status === 'pending' ? `
                            <hr class="card-divider">
                            <div class="card-actions-row">
                                <div class="card-actions-left"></div>
                                <div class="card-actions-right">
                                    <button type="button" class="btn-danger" onclick="App.openResolveDeletionModal(${d.deletion_id}, '@${this.escape(d.target_username)}', '${this.escape(d.reason)}')">Authorize / Review Deletion</button>
                                </div>
                            </div>
                        ` : ''}
                    </div>
                `).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No deletion requests found.</div>';
                return;
            }

            const users = this.cachedUsers.filter(u => {
                const online = parseInt(u.is_active, 10) === 1;
                if (tab === 'online') return online;
                if (tab === 'offline') return !online;
                return true;
            });
            c.innerHTML = users.length ? users.map(u => {
                const isOnline  = parseInt(u.is_active, 10) === 1;
                const warnCount = parseInt(u.active_warnings, 10) || 0;
                const resetSecs = parseInt(u.reset_seconds_left, 10) || 0;
                const hasReset  = resetSecs > 0;
                const minsLeft  = Math.ceil(resetSecs / 60);
                const fullName  = `${u.fname} ${u.lname}`.trim();
                return `
                    <div class="post-card-mgr" style="border-left:4px solid ${isOnline ? 'var(--success)' : '#cbd5e1'};">
                        <div class="card-top-row">
                            <div class="card-user-meta">
                                <span class="author-fullname-oneline">${this.escape(fullName)}</span>
                                <span class="author-username-chip">@${this.escape(u.username)}</span>
                            </div>
                            <span class="badge ${isOnline ? 'badge-verified' : 'badge-offline'}">${isOnline ? '🟢 Online' : '⚪ Offline'}</span>
                        </div>
                        <div class="card-title-row">
                            <span class="badge" style="background:#f1f5f9; color:#334155;">CITIZEN #${u.user_id}</span>
                            <span class="badge ${warnCount >= 5 ? 'badge-dismissed' : 'badge-pending'}">⚠️ ${warnCount} / 5 Warnings</span>
                            ${hasReset ? `<span class="badge badge-pending">🔓 Reset Allowed (${minsLeft}m)</span>` : ''}
                        </div>
                        <div class="card-date-row">📍 ${this.escape(u.address)} • Joined: ${u.created_at}</div>
                        <hr class="card-divider">
                        <div class="card-actions-row">
                            <div class="card-actions-left"></div>
                            <div class="card-actions-right">
                                ${warnCount >= 5
                                    ? `<button type="button" class="btn-danger" onclick="App.openReasonModal('deactivate_account', ${u.user_id}, 'Deactivate Citizen Account (5/5 Warnings Reached)')">✕ Deactivate</button>`
                                    : `<button type="button" class="btn-warning" onclick="App.openIssueWarningModal(${u.user_id}, '@${this.escape(u.username)}', ${warnCount})">⚠️ Issue Warning</button>`
                                }
                                ${hasReset
                                    ? `<button type="button" class="btn-secondary" onclick="App.revokePasswordReset(${u.user_id})">🔒 Revoke Reset</button>`
                                    : `<button type="button" class="btn-purple" onclick="App.allowPasswordReset(${u.user_id})">🔑 Allow Reset (10m)</button>`
                                }
                                ${isOnline ? `<button type="button" class="btn-secondary" onclick="App.killSession(${u.user_id})">Force Logout</button>` : ''}
                            </div>
                        </div>
                    </div>
                `;
            }).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No citizens match this view.</div>';
        }

        async allowPasswordReset(uid) {
            const fd = new FormData(); fd.append('user_id', uid);
            const d = await this.request('allow_password_reset', 'POST', fd);
            if (d.status === 'success') {
                alert(`Password reset enabled for @${d.username} for 10 minutes.`);
                this.loadUsersAndSessions('', true);
            } else alert(d.message);
        }

        async revokePasswordReset(uid) {
            const fd = new FormData(); fd.append('user_id', uid);
            const d = await this.request('revoke_password_reset', 'POST', fd);
            if (d.status === 'success') this.loadUsersAndSessions('', true);
            else alert(d.message);
        }

        openIssueWarningModal(userId, label, warnCount) {
            document.getElementById('warnTargetUserId').value = userId;
            document.getElementById('warnTargetUserLabel').textContent = label;
            document.getElementById('warnTargetCurrentStanding').textContent = `${warnCount} / 5 Active Warnings`;
            document.querySelector('#issueWarningModal textarea[name="reason"]').value = '';
            this.openModal('issueWarningModal');
        }

        async submitIssueWarning(e) {
            e.preventDefault();
            const d = await this.request('issue_warning', 'POST', new FormData(e.target));
            if (d.status === 'success') {
                alert(d.message);
                this.closeModal('issueWarningModal');
                this.refreshAllActiveViews();
            } else alert(d.message);
        }

        openResolveAppealModal(id, cause, statement) {
            document.getElementById('appealResolveIdInput').value = id;
            document.getElementById('appealOriginalCauseText').textContent = cause;
            document.getElementById('appealStatementText').textContent = statement;
            document.querySelector('#resolveAppealModal textarea[name="manager_note"]').value = '';
            this.openModal('resolveAppealModal');
        }

        async submitResolveAppeal(e) {
            e.preventDefault();
            const d = await this.request('resolve_warning_appeal', 'POST', new FormData(e.target));
            if (d.status === 'success') {
                this.closeModal('resolveAppealModal');
                this.refreshAllActiveViews();
            } else alert(d.message);
        }

        openResolveDeletionModal(id, username, reason) {
            document.getElementById('deletionResolveIdInput').value = id;
            document.getElementById('deletionTargetUserLabel').textContent = username;
            document.getElementById('deletionCitizenReasonText').textContent = reason;
            document.querySelector('#resolveDeletionModal textarea[name="resolution_note"]').value = '';
            this.openModal('resolveDeletionModal');
        }

        async submitResolveDeletion(e) {
            e.preventDefault();
            if (!confirm('Execute permanent deletion decision?')) return;
            const d = await this.request('resolve_deletion_request', 'POST', new FormData(e.target));
            if (d.status === 'success') {
                this.closeModal('resolveDeletionModal');
                this.refreshAllActiveViews();
            } else alert(d.message);
        }

        async recoverUserAccount(archiveId, username) {
            if (!confirm(`Reinstate ${username}? Past warnings will be pardoned.`)) return;
            const fd = new FormData(); fd.append('id', archiveId);
            const d = await this.request('recover_user_account', 'POST', fd);
            if (d.status === 'success') {
                alert(`${username} reinstated successfully.`);
                this.refreshAllActiveViews();
            } else alert(d.message);
        }

        async killSession(uid) {
            const fd = new FormData(); fd.append('user_id', uid);
            await this.request('kill_session', 'POST', fd);
            this.loadUsersAndSessions('', true);
        }

        // ==========================================
        // CATEGORIES
        // ==========================================
        async loadCategories(forceRender = false) {
            const d = await this.request('get_categories');
            if (d.status !== 'success') return;
            const sig = JSON.stringify(d.categories || []);
            if (!forceRender && this.lastDataHashes.categories === sig) return;
            this.lastDataHashes.categories = sig;

            document.getElementById('categoriesTableBody').innerHTML = d.categories?.map(c => `
                <tr>
                    <td>#${c.type_id}</td><td><strong>${this.escape(c.type_name)}</strong></td>
                    <td><span style="display:inline-block; width:14px; height:14px; border-radius:50%; background:${c.pin_color};"></span> ${c.pin_color}</td>
                    <td><span class="badge badge-${c.is_active == 1 ? 'verified' : 'dismissed'}">${c.is_active == 1 ? 'Active' : 'Disabled'}</span></td>
                    <td><button type="button" class="btn-secondary" onclick="App.toggleCategory(${c.type_id}, ${c.is_active == 1 ? 0 : 1})">${c.is_active == 1 ? 'Disable' : 'Enable'}</button></td>
                </tr>
            `).join('') || '';
        }

        async addCategory(e) {
            e.preventDefault();
            const d = await this.request('add_category', 'POST', new FormData(e.target));
            if (d.status === 'success') { e.target.reset(); this.loadCategories(true); } else alert(d.message);
        }

        async toggleCategory(id, status) {
            const fd = new FormData(); fd.append('type_id', id); fd.append('is_active', status);
            await this.request('toggle_category', 'POST', fd);
            this.loadCategories(true);
        }

        // ==========================================
        // CREATE MANAGER NOTICE MODAL
        // ==========================================
        openManagerPostModal() {
            this.switchMediaOption('upload');
            this.updateBoundaryHint(null, 'Tap inside the blue dashed Barangay San Miguel perimeter.');
            this.openModal('managerPostModal');
            if (!this.pickerMap) {
                this.pickerMap = L.map('mgrPickerMap', {
                    maxBounds: this.mapBounds,
                    maxBoundsViscosity: 0.35,
                    minZoom: 11,
                    maxZoom: 21
                }).setView(this.defaultCoords, 14);
                L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { maxNativeZoom: 19, maxZoom: 21 }).addTo(this.pickerMap);
                this.addBoundaryOverlay(this.pickerMap);
                this.pickerMap.on('click', (e) => this.setPickerCoordinates(e.latlng.lat, e.latlng.lng, true));
            }
            setTimeout(() => this.pickerMap.invalidateSize(), 200);
        }

        setPickerCoordinates(lat, lng, alertOnFail = true) {
            if (!this.isInsideBoundary(lat, lng)) {
                this.updateBoundaryHint(false, '⚠️ Coordinates are outside the Barangay San Miguel boundary.');
                if (this.pickerMarker && this.lastValidMgrCoords) {
                    this.pickerMarker.setLatLng(this.lastValidMgrCoords);
                    document.getElementById('mgrInputLat').value = this.lastValidMgrCoords[0].toFixed(6);
                    document.getElementById('mgrInputLng').value = this.lastValidMgrCoords[1].toFixed(6);
                }
                if (alertOnFail) {
                    alert('Selected location is outside the Barangay San Miguel boundary. Please pin within the highlighted perimeter.');
                }
                return false;
            }

            this.lastValidMgrCoords = [lat, lng];
            document.getElementById('mgrInputLat').value = lat.toFixed(6);
            document.getElementById('mgrInputLng').value = lng.toFixed(6);
            this.updateBoundaryHint(true, '✓ Valid location within Barangay San Miguel.');

            if (!this.pickerMarker) {
                this.pickerMarker = L.marker([lat, lng], { icon: this.createStockColorPin('#2563eb'), draggable: true }).addTo(this.pickerMap);
                this.pickerMarker.on('dragend', (e) => {
                    const p = e.target.getLatLng();
                    this.setPickerCoordinates(p.lat, p.lng, true);
                });
            } else {
                this.pickerMarker.setLatLng([lat, lng]);
            }
            return true;
        }

        syncInputsToPickerMap() {
            const lat = parseFloat(document.getElementById('mgrInputLat').value);
            const lng = parseFloat(document.getElementById('mgrInputLng').value);
            if (!isNaN(lat) && !isNaN(lng)) {
                if (this.isInsideBoundary(lat, lng)) {
                    this.setPickerCoordinates(lat, lng, false);
                } else {
                    this.updateBoundaryHint(false, '⚠️ Coordinates are outside the Barangay San Miguel boundary.');
                }
            }
        }

        fetchGPS() {
            if (navigator.geolocation) {
                navigator.geolocation.getCurrentPosition(
                    (p) => {
                        if (this.setPickerCoordinates(p.coords.latitude, p.coords.longitude, false)) {
                            this.pickerMap.setView([p.coords.latitude, p.coords.longitude], 15);
                        } else {
                            alert('Your GPS location is outside the Barangay San Miguel boundary.');
                        }
                    },
                    () => alert('GPS not found.')
                );
            }
        }

        formatBytes(bytes) {
            if (!bytes || isNaN(bytes)) return '0 B';
            if (bytes < 1024) return `${bytes} B`;
            if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
            return `${(bytes / 1048576).toFixed(2)} MB`;
        }

        switchMediaOption(opt) {
            const isUp = opt === 'upload';
            document.getElementById('mgrMediaOption').value = opt;
            document.getElementById('mgrMediaBtnUpload').classList.toggle('active', isUp);
            document.getElementById('mgrMediaBtnGdrive').classList.toggle('active', !isUp);
            document.getElementById('mgrMediaUploadWrap').style.display = isUp ? 'block' : 'none';
            document.getElementById('mgrMediaGdriveWrap').style.display = isUp ? 'none' : 'block';
            document.getElementById('mgrMediaFileInput').required = isUp;
            document.getElementById('mgrGdriveInput').required = !isUp;
            const hint = document.getElementById('mgrMediaHint');
            if (hint && isUp && !document.getElementById('mgrMediaFileInput')?.files?.length) {
                hint.classList.remove('error-hint');
                hint.textContent = 'Max 15 MB direct to DB. Allowed: JPG, PNG, GIF, WEBP, MP4, WEBM, MOV, PDF.';
            }
        }

        handleMediaFileSelect(inputEl) {
            const hint = document.getElementById('mgrMediaHint');
            const file = inputEl?.files?.[0];
            if (!file) {
                if (hint) {
                    hint.classList.remove('error-hint');
                    hint.textContent = 'Max 15 MB direct to DB. Allowed: JPG, PNG, GIF, WEBP, MP4, WEBM, MOV, PDF.';
                }
                return;
            }
            if (file.size > this.maxUploadBytes) {
                const sizeMb = (file.size / 1048576).toFixed(2);
                inputEl.value = '';
                if (hint) {
                    hint.classList.add('error-hint');
                    hint.textContent = `Selected file is ${sizeMb} MB, exceeding the 15 MB limit. Switch to Google Drive Link.`;
                }
                return;
            }
            if (hint) {
                hint.classList.remove('error-hint');
                hint.textContent = `Selected: ${file.name} (${this.formatBytes(file.size)})`;
            }
        }

        async publishManagerPost(e) {
            e.preventDefault();
            const lat = parseFloat(document.getElementById('mgrInputLat').value);
            const lng = parseFloat(document.getElementById('mgrInputLng').value);

            if (!this.isInsideBoundary(lat, lng)) {
                this.updateBoundaryHint(false, '⚠️ Coordinates must be inside the Barangay San Miguel boundary.');
                alert('Publish blocked: coordinates must be strictly inside the Barangay San Miguel boundary.');
                return;
            }

            const btn = document.getElementById('btnPublishManagerPost');
            btn.disabled = true;
            const d = await this.request('create_manager_post', 'POST', new FormData(e.target));
            btn.disabled = false;
            if (d.status === 'success') {
                this.closeModal('managerPostModal');
                e.target.reset();
                this.lastValidMgrCoords = null;
                if (this.pickerMarker) {
                    this.pickerMap.removeLayer(this.pickerMarker);
                    this.pickerMarker = null;
                }
                this.switchView('mapFeed');
                this.refreshAllActiveViews();
            } else alert(d.message);
        }

        openReasonModal(action, id, title, origin = '') {
            document.getElementById('reasonActionType').value = action;
            document.getElementById('reasonItemId').value = id;
            document.getElementById('reasonOriginTable').value = origin;
            document.getElementById('reasonModalTitle').textContent = title;
            document.getElementById('reasonInputText').value = '';
            this.openModal('actionReasonModal');
        }

        async submitReasonAction(e) {
            e.preventDefault();
            const action = document.getElementById('reasonActionType').value;
            const fd = new FormData(e.target);
            let endpoint = action;
            if (action === 'approve_account_update' || action === 'reject_account_update') {
                endpoint = 'resolve_account_update';
                fd.append('request_id', fd.get('item_id'));
                fd.append('decision', action === 'approve_account_update' ? 'approve' : 'reject');
            } else if (action === 'approve_deactivation_request' || action === 'reject_deactivation_request') {
                endpoint = 'resolve_deactivation_request';
                fd.append('request_id', fd.get('item_id'));
                fd.append('decision', action === 'approve_deactivation_request' ? 'approve' : 'reject');
            }
            const d = await this.request(endpoint, 'POST', fd);
            if (d.status === 'success') {
                this.closeModal('actionReasonModal');
                this.refreshAllActiveViews();
                if (action === 'remove_testimony' && this.currentInspectedPost) {
                    this.loadPostTestimonies(this.currentInspectedPost.post_id, this.currentInspectedPost.origin_table);
                }
            } else alert(d.message);
        }

        async loadBadgeCounts() {
            const d = await this.request('get_badge_counts');
            if (d.status === 'success') {
                document.getElementById('badgeSubmissions').textContent   = d.counts.submissions;
                document.getElementById('badgeModeration').textContent    = d.counts.moderation;
                document.getElementById('badgeRegistrations').textContent = d.counts.registrations;
                document.getElementById('badgeTasks').textContent         = d.counts.tasks || 0;
                document.getElementById('badgeUsers').textContent         = d.counts.account_requests || 0;
            }
        }

        async refreshAllActiveViews() {
            this.lastDataHashes = {};
            await this.syncAllTabs(true);
            if (document.getElementById('viewMapFeed')?.classList.contains('active')) {
                await this.loadActiveMapFeed();
            }
        }

        createStockColorPin(color = '#2563eb') {
            const pinSvg = `
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 25 41" width="25" height="41">
                    <path fill="${color}" stroke="#ffffff" stroke-width="1.2" d="M12.5 0C5.596 0 0 5.596 0 12.5c0 9.375 12.5 28.5 12.5 28.5S25 21.875 25 12.5C25 5.596 19.404 0 12.5 0z"/>
                    <circle cx="12.5" cy="12.5" r="4.5" fill="#ffffff" opacity="0.95"/>
                </svg>
            `;
            return L.divIcon({ className: 'stock-pin-wrapper', html: pinSvg, iconSize: [25, 41], iconAnchor: [12.5, 41], popupAnchor: [0, -36] });
        }

        renderPostMediaHTML(p) {
            const mediaId = parseInt(p.media_id, 10) || 0;
            if (mediaId > 0) {
                const url = `media.php?id=${mediaId}&scope=manager`;
                const dlUrl = `media.php?id=${mediaId}&download=1&scope=manager`;
                const mime = String(p.media_mime || '').toLowerCase();
                if (mime.startsWith('image/')) {
                    return `<div class="media-preview-box"><a href="${url}" target="_blank"><img src="${url}" class="media-preview-img" loading="lazy"></a><a href="${dlUrl}" class="gdrive-btn">⬇ Download Image</a></div>`;
                }
                if (mime.startsWith('video/')) {
                    return `<div class="media-preview-box"><video class="media-preview-video" controls src="${url}"></video><a href="${dlUrl}" class="gdrive-btn">⬇ Download Video</a></div>`;
                }
                return `<div class="media-preview-box"><a href="${url}" target="_blank" class="gdrive-btn">📄 View Document</a></div>`;
            }
            if (p.gdrive_link) {
                return `<div class="media-preview-box"><a href="${this.escape(p.gdrive_link)}" target="_blank" class="gdrive-btn">📁 View Google Drive Evidence</a></div>`;
            }
            return '';
        }

        renderCompletionProofHTML(p) {
            const proofId = parseInt(p.completion_proof_media_id, 10) || 0;
            if (proofId <= 0) return '';
            const url   = `media.php?id=${proofId}&scope=manager`;
            const dlUrl = `media.php?id=${proofId}&download=1&scope=manager`;
            return `
                <div class="completion-proof-box">
                    <div class="completion-proof-title">✅ Official Completion Image Proof</div>
                    <div class="media-preview-box" style="margin-bottom:0; background:#ffffff;">
                        <a href="${url}" target="_blank"><img src="${url}" class="media-preview-img" loading="lazy" alt="Completion proof"></a>
                        <a href="${dlUrl}" class="gdrive-btn">⬇ Download Proof Image</a>
                    </div>
                </div>
            `;
        }

        openModal(id) { document.getElementById(id).classList.add('active'); }
        closeModal(id) { document.getElementById(id).classList.remove('active'); }
        escape(s) { return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]); }
    }

    const App = new ManagerCommandCenter();
    document.addEventListener('DOMContentLoaded', () => App.init());
    </script>
</body>
</html>