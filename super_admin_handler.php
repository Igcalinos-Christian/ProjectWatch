<?php
// super_admin_handler.php
ini_set('session.gc_maxlifetime', '2592000');
session_name('PWDB_SADMIN_SESSID');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class SuperAdminHandler {
    private PDO $pdo;
    private int $superAdminId = 0;
    private string $superAdminUsername = '';

    private const SESSION_LIFETIME = 2592000;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
        $this->authenticate();
    }

    private function authenticate(): void {
        if (
            !isset($_SESSION['role'], $_SESSION['super_admin_id'], $_SESSION['session_token'])
            || $_SESSION['role'] !== 'super_admin'
        ) {
            $deviceToken = trim((string)($_COOKIE['pwdb_sadmin_token'] ?? ''));
            if ($deviceToken === '') {
                $this->closeSessionLock();
                $this->sendJson(['status' => 'error', 'message' => 'Unauthorized Super Admin session.'], 401);
            }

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

            if (!$recovered) {
                $this->expireDeviceCookie();
                $this->closeSessionLock();
                $this->sendJson(['status' => 'error', 'message' => 'Unauthorized Super Admin session.'], 401);
            }

            session_regenerate_id(true);
            $_SESSION['role']           = 'super_admin';
            $_SESSION['super_admin_id'] = (int)$recovered['super_admin_id'];
            $_SESSION['username']       = (string)$recovered['username'];
            $_SESSION['session_token']  = (string)$recovered['session_token'];
        }

        $saId  = (int)$_SESSION['super_admin_id'];
        $token = (string)$_SESSION['session_token'];

        $stmt = $this->pdo->prepare("
            SELECT s.session_token, s.is_logged_in, a.username
            FROM super_admin_sessions_tbl s
            JOIN super_admin_accounts_tbl a ON s.super_admin_id = a.super_admin_id
            WHERE s.super_admin_id = ?
            LIMIT 1
        ");
        $stmt->execute([$saId]);
        $sess = $stmt->fetch();

        if (!$sess || (int)$sess['is_logged_in'] !== 1 || !hash_equals((string)$sess['session_token'], $token)) {
            $this->expireDeviceCookie();
            $this->purgePhpSession();
            $this->sendJson(['status' => 'error', 'message' => 'Super Admin session has been superseded or invalidated.'], 401);
        }

        $this->superAdminId       = $saId;
        $this->superAdminUsername = (string)$sess['username'];

        $this->pdo->prepare("UPDATE super_admin_sessions_tbl SET last_active = NOW() WHERE super_admin_id = ?")
                  ->execute([$saId]);

        $this->closeSessionLock();
    }

    private function closeSessionLock(): void {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
    }

    private function expireDeviceCookie(): void {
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

    private function purgePhpSession(): void {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_unset();
            session_destroy();
        }
    }

    public function handle(string $action): void {
        try {
            switch ($action) {
                case 'ping_session':
                    $this->pingSession();
                    break;
                case 'get_analytics':
                    $this->getAnalytics();
                    break;
                case 'export_csv':
                    $this->exportCsv();
                    break;
                case 'get_pdf_summary_payload':
                    $this->getPdfSummaryPayload();
                    break;
                case 'get_reportable_items':
                    $this->getReportableItems();
                    break;
                case 'get_individual_report':
                    $this->getIndividualReport();
                    break;
                case 'export_individual_csv':
                    $this->exportIndividualCsv();
                    break;
                case 'get_managers':
                    $this->getManagers();
                    break;
                case 'get_deactivated_managers':
                    $this->getDeactivatedManagers();
                    break;
                case 'create_manager':
                    $this->createManager();
                    break;
                case 'allow_manager_password_reset':
                    $this->allowManagerPasswordReset();
                    break;
                case 'revoke_manager_password_reset':
                    $this->revokeManagerPasswordReset();
                    break;
                case 'deactivate_manager':
                    $this->deactivateManager();
                    break;
                case 'recover_manager':
                    $this->recoverManager();
                    break;
                case 'kill_manager_session':
                    $this->killManagerSession();
                    break;
                case 'get_deletion_requests':
                    $this->getDeletionRequests();
                    break;
                case 'request_manager_deletion':
                    $this->requestManagerDeletion();
                    break;
                case 'resolve_deletion_request':
                    $this->resolveDeletionRequest();
                    break;
                case 'cancel_deletion_request':
                    $this->cancelDeletionRequest();
                    break;
                case 'get_dummy_setting':
                    $this->getDummySetting();
                    break;
                case 'toggle_dummy_setting':
                    $this->toggleDummySetting();
                    break;
                case 'get_logs':
                    $this->getLogs();
                    break;
                default:
                    $this->sendJson(['status' => 'error', 'message' => 'Invalid action.']);
            }
        } catch (Throwable $e) {
            error_log('SuperAdminHandler error: ' . $e->getMessage());
            $this->sendJson(['status' => 'error', 'message' => 'Server error processing request.']);
        }
    }

    private function pingSession(): void {
        $this->sendJson(['status' => 'success', 'is_logged_in' => 1]);
    }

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

    private function getUnifiedPostsBaseSql(): string {
        return "
            SELECT
                all_posts.*,
                COALESCE(t.testimonies_count, 0) AS testimonies_count,
                COALESCE(t.for_count, 0) AS for_count,
                COALESCE(t.against_count, 0) AS against_count,
                COALESCE(tv_agg.testimony_upvotes, 0) AS testimony_upvotes,
                COALESCE(tv_agg.testimony_downvotes, 0) AS testimony_downvotes
            FROM (
                SELECT p.post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#0284c7') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders,
                       p.latitude, p.longitude, p.status, p.explanation,
                       'unverified' AS verification_state, 'unverified' AS origin_table,
                       p.created_at AS event_at,
                       COALESCE(u.username, 'Citizen') AS author_username,
                       CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, '')) AS author_fullname
                FROM unverified_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                UNION ALL

                SELECT p.post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#0284c7') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders,
                       p.latitude, p.longitude, p.status, p.explanation,
                       'verified' AS verification_state, 'verified' AS origin_table,
                       p.created_at AS event_at,
                       IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                       IF(p.user_id = 0, 'Official Notice', CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname
                FROM verified_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                UNION ALL

                SELECT p.post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#0284c7') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, p.completion_proof_media_id, p.stakeholders,
                       p.latitude, p.longitude, 'resolved' AS status, p.explanation,
                       'resolved' AS verification_state, 'completed' AS origin_table,
                       p.completed_at AS event_at,
                       IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                       IF(p.user_id = 0, 'Official Notice', CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname
                FROM completed_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id

                UNION ALL

                SELECT COALESCE(p.original_post_id, p.dismissed_id) AS post_id, p.user_id, p.type_id,
                       COALESCE(pt.type_name, 'Issue') AS type_name,
                       COALESCE(pt.pin_color, '#0284c7') AS pin_color,
                       p.title, p.description, p.gdrive_link, p.media_id, NULL AS completion_proof_media_id, p.stakeholders,
                       p.latitude, p.longitude, 'dismissed' AS status, p.explanation,
                       'dismissed' AS verification_state, 'dismissed' AS origin_table,
                       p.dismissed_at AS event_at,
                       IF(p.user_id = 0, 'Manager', COALESCE(u.username, 'Citizen')) AS author_username,
                       IF(p.user_id = 0, 'Official Notice', CONCAT(COALESCE(u.fname, ''), ' ', COALESCE(u.lname, ''))) AS author_fullname
                FROM dismissed_posts_tbl p
                LEFT JOIN post_types_tbl pt ON p.type_id = pt.type_id
                LEFT JOIN user_accounts_tbl u ON p.user_id = u.user_id
            ) all_posts
            LEFT JOIN (
                SELECT post_id,
                       CAST(post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                       COUNT(*) AS testimonies_count,
                       SUM(CASE WHEN stance = 'for' THEN 1 ELSE 0 END) AS for_count,
                       SUM(CASE WHEN stance = 'against' THEN 1 ELSE 0 END) AS against_count
                FROM post_testimonies_tbl
                GROUP BY post_id, post_origin_table
            ) t ON all_posts.post_id = t.post_id
               AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = t.origin_key
            LEFT JOIN (
                SELECT pt.post_id,
                       CAST(pt.post_origin_table AS CHAR) COLLATE utf8mb4_general_ci AS origin_key,
                       COALESCE(SUM(CASE WHEN tv.vote_type = 1 THEN 1 ELSE 0 END), 0) AS testimony_upvotes,
                       COALESCE(SUM(CASE WHEN tv.vote_type = -1 THEN 1 ELSE 0 END), 0) AS testimony_downvotes
                FROM post_testimonies_tbl pt
                LEFT JOIN testimony_votes_tbl tv ON pt.testimony_id = tv.testimony_id
                GROUP BY pt.post_id, pt.post_origin_table
            ) tv_agg ON all_posts.post_id = tv_agg.post_id
               AND (all_posts.origin_table COLLATE utf8mb4_general_ci) = tv_agg.origin_key
        ";
    }

    private function buildAnalyticsDataset(): array {
        $filter = $this->parseFilterSpec();
        $base   = $this->getUnifiedPostsBaseSql();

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

            $upTotal   += (int)$p['testimony_upvotes'];
            $downTotal += (int)$p['testimony_downvotes'];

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
                   (SELECT COUNT(*) FROM account_deletion_requests_tbl WHERE status = 'pending')
        ")->fetchColumn();

        $citizens       = (int)$this->pdo->query("SELECT COUNT(*) FROM user_accounts_tbl")->fetchColumn();
        $managers       = (int)$this->pdo->query("SELECT COUNT(*) FROM manager_accounts_tbl")->fetchColumn();
        $activeWarnings = (int)$this->pdo->query("SELECT COUNT(*) FROM user_warnings_tbl WHERE status = 'active'")->fetchColumn();
        $ratio          = $downTotal > 0 ? round($upTotal / $downTotal, 2) : ($upTotal > 0 ? (float)$upTotal : 1.0);

        $rankable = array_values(array_filter($posts, static fn(array $r): bool => $r['origin_table'] !== 'dismissed'));
        usort($rankable, static function (array $a, array $b): int {
            $cmp = ((int)$b['testimonies_count']) <=> ((int)$a['testimonies_count']);
            if ($cmp !== 0) {
                return $cmp;
            }
            return ((int)$b['testimony_upvotes']) <=> ((int)$a['testimony_upvotes']);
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
                'resolved'         => $resolved,
                'dismissed'        => $dismissed,
                'unattended'       => $unattended,
                'citizens'         => $citizens,
                'managers'         => $managers,
                'active_warnings'  => $activeWarnings,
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

    private function getPdfSummaryPayload(): void {
        try {
            $dataset = $this->buildAnalyticsDataset();
            $posts   = $dataset['posts'];
            unset($dataset['posts']);

            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'EXPORT_PDF_SUMMARY', 'SUCCESS', "Filter: {$dataset['filter']['label']}");

            $this->sendJson([
                'status'       => 'success',
                'generated_at' => date('Y-m-d H:i:s'),
                'generated_by' => $this->superAdminUsername,
                'analytics'    => $dataset,
                'posts'        => $posts
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function exportCsv(): void {
        try {
            $dataset = $this->buildAnalyticsDataset();
            $posts   = $dataset['posts'];

            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'EXPORT_CSV_SUMMARY', 'SUCCESS', "Filter: {$dataset['filter']['label']}");

            header('Content-Type: text/csv; charset=UTF-8');
            header('Content-Disposition: attachment; filename="PWDB_SuperAdmin_Summary_' . date('Y-m-d_H-i') . '.csv"');
            $out = fopen('php://output', 'w');
            fprintf($out, chr(0xEF) . chr(0xBB) . chr(0xBF));

            fputcsv($out, ['PWDB Portal - Super Admin Filtered Summary']);
            fputcsv($out, ['Generated At', date('Y-m-d H:i:s'), 'Generated By', $this->superAdminUsername, 'Filter Window', $dataset['filter']['label']]);
            fputcsv($out, []);
            fputcsv($out, ['Total Posts', 'Active Hazards', 'Resolved', 'Dismissed', 'Unattended Pending', 'Citizens', 'Managers', 'Active Warnings', 'Testimony Vote Ratio']);
            $k = $dataset['kpis'];
            fputcsv($out, [$k['total_posts'], $k['hazards'], $k['resolved'], $k['dismissed'], $k['unattended'], $k['citizens'], $k['managers'], $k['active_warnings'], $k['engagement_ratio']]);
            fputcsv($out, []);
            fputcsv($out, ['Post ID', 'Origin', 'Title', 'Category', 'Verification', 'Status', 'Author', 'Latitude', 'Longitude', 'Stakeholders', 'Testimonies (For/Against)', 'Testimony Votes (+Up/-Down)', 'Media / Drive Link', 'Completion Proof ID', 'Explanation', 'Date']);

            foreach ($posts as $r) {
                $mediaRef = !empty($r['media_id'])
                    ? ('Uploaded DB Media (ID #' . $r['media_id'] . ')')
                    : ($r['gdrive_link'] ?: 'N/A');

                $proofRef = !empty($r['completion_proof_media_id'])
                    ? ('Proof Media ID #' . $r['completion_proof_media_id'])
                    : 'N/A';

                fputcsv($out, [
                    $r['post_id'],
                    $r['origin_table'],
                    $r['title'],
                    $r['type_name'],
                    $r['verification_state'],
                    $r['status'],
                    $r['author_username'],
                    $r['latitude'],
                    $r['longitude'],
                    $r['stakeholders'] ?: 'N/A',
                    $r['testimonies_count'] . ' (' . $r['for_count'] . ' For / ' . $r['against_count'] . ' Against)',
                    '+' . $r['testimony_upvotes'] . ' / -' . $r['testimony_downvotes'],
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

    private function getReportableItems(): void {
        try {
            $filter = $this->parseFilterSpec();
            $base   = $this->getUnifiedPostsBaseSql();
            $search = trim((string)($_GET['search'] ?? ''));

            $whereSql = $filter['where_sql'];
            $params   = $filter['params'];

            if ($search !== '') {
                $escaped = str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $search);
                $like    = '%' . $escaped . '%';
                $clause  = "(p.title LIKE ? OR p.author_username LIKE ? OR p.author_fullname LIKE ? OR CAST(p.post_id AS CHAR) = ?)";
                $whereSql .= ($whereSql === '' ? 'WHERE ' : ' AND ') . $clause;
                $params[] = $like;
                $params[] = $like;
                $params[] = $like;
                $params[] = $search;
            }

            $stmt = $this->pdo->prepare("SELECT p.* FROM ({$base}) p {$whereSql} ORDER BY p.event_at DESC, p.post_id DESC LIMIT 200");
            $stmt->execute($params);
            $this->sendJson(['status' => 'success', 'items' => $stmt->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function fetchSingleDossierData(int $postId, string $originTable): ?array {
        $validOrigins = ['unverified', 'verified', 'completed', 'dismissed'];
        if ($postId <= 0 || !in_array($originTable, $validOrigins, true)) {
            return null;
        }

        $base = $this->getUnifiedPostsBaseSql();
        $stmt = $this->pdo->prepare("SELECT p.* FROM ({$base}) p WHERE p.post_id = ? AND (p.origin_table COLLATE utf8mb4_general_ci) = ? LIMIT 1");
        $stmt->execute([$postId, $originTable]);
        $post = $stmt->fetch();
        if (!$post) {
            return null;
        }

        $testimonies = [];
        $reports     = [];

        if ($originTable !== 'dismissed') {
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
            $tStmt->execute([$postId, $originTable]);
            $testimonies = $tStmt->fetchAll();

            $rStmt = $this->pdo->prepare("
                SELECT r.report_id, r.reason, r.status, r.reported_at,
                       COALESCE(u.username, 'Deactivated User') AS reporter_username
                FROM reported_posts_tbl r
                LEFT JOIN user_accounts_tbl u ON r.reporter_user_id = u.user_id
                WHERE r.post_id = ? AND r.post_origin_table = ?
                ORDER BY r.reported_at DESC
            ");
            $rStmt->execute([$postId, $originTable]);
            $reports = $rStmt->fetchAll();
        }

        return [
            'post'        => $post,
            'testimonies' => $testimonies,
            'reports'     => $reports
        ];
    }

    private function getIndividualReport(): void {
        $postId = (int)($_GET['post_id'] ?? 0);
        $origin = trim((string)($_GET['origin_table'] ?? ''));

        $dossier = $this->fetchSingleDossierData($postId, $origin);
        if (!$dossier) {
            $this->sendJson(['status' => 'error', 'message' => 'Incident record not found.']);
        }

        $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'EXPORT_DOSSIER_PDF', 'SUCCESS', "Post #{$postId} ({$origin})");

        $this->sendJson([
            'status'       => 'success',
            'generated_at' => date('Y-m-d H:i:s'),
            'generated_by' => $this->superAdminUsername,
            'post'         => $dossier['post'],
            'testimonies'  => $dossier['testimonies'],
            'reports'      => $dossier['reports']
        ]);
    }

    private function exportIndividualCsv(): void {
        $postId = (int)($_GET['post_id'] ?? 0);
        $origin = trim((string)($_GET['origin_table'] ?? ''));

        $dossier = $this->fetchSingleDossierData($postId, $origin);
        if (!$dossier) {
            $this->sendJson(['status' => 'error', 'message' => 'Incident record not found.'], 404);
        }

        $p = $dossier['post'];
        $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'EXPORT_DOSSIER_CSV', 'SUCCESS', "Post #{$postId} ({$origin})");

        header('Content-Type: text/csv; charset=UTF-8');
        header('Content-Disposition: attachment; filename="PWDB_Dossier_' . $origin . '_' . $postId . '.csv"');
        $out = fopen('php://output', 'w');
        fprintf($out, chr(0xEF) . chr(0xBB) . chr(0xBF));

        fputcsv($out, ['PWDB Portal - Individual Complaint Dossier']);
        fputcsv($out, ['Generated At', date('Y-m-d H:i:s'), 'Generated By', $this->superAdminUsername]);
        fputcsv($out, []);
        fputcsv($out, ['Field', 'Value']);
        fputcsv($out, ['Post ID', '#' . $p['post_id'] . ' (' . $p['origin_table'] . ')']);
        fputcsv($out, ['Title', $p['title']]);
        fputcsv($out, ['Category', $p['type_name']]);
        fputcsv($out, ['Verification', $p['verification_state']]);
        fputcsv($out, ['Status', $p['status']]);
        fputcsv($out, ['Author', '@' . $p['author_username'] . ($p['author_fullname'] ? ' (' . trim($p['author_fullname']) . ')' : '')]);
        fputcsv($out, ['Coordinates', $p['latitude'] . ', ' . $p['longitude']]);
        fputcsv($out, ['Stakeholders', $p['stakeholders'] ?: 'N/A']);
        fputcsv($out, ['Description', $p['description']]);
        fputcsv($out, ['Manager Note', $p['explanation'] ?: 'None']);
        fputcsv($out, ['Completion Proof Media ID', $p['completion_proof_media_id'] ?: 'N/A']);
        fputcsv($out, ['Testimony Ratio', $p['for_count'] . ' For / ' . $p['against_count'] . ' Against']);
        fputcsv($out, ['Testimony Votes', '+' . $p['testimony_upvotes'] . ' Upvotes | -' . $p['testimony_downvotes'] . ' Downvotes']);
        fputcsv($out, ['Timestamp', $p['event_at']]);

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

    private function getManagers(): void {
        try {
            $sql = "
                SELECT m.manager_id, m.fname, m.lname, m.sex, m.age, m.date_of_birth, m.date_joined,
                       m.username, m.created_at, m.password_reset_expires_at,
                       GREATEST(0, COALESCE(TIMESTAMPDIFF(SECOND, NOW(), m.password_reset_expires_at), 0)) AS reset_seconds_left,
                       s.last_active,
                       COALESCE((s.is_logged_in = 1 AND TIMESTAMPDIFF(SECOND, s.last_active, NOW()) < 1800), 0) AS is_active
                FROM manager_accounts_tbl m
                LEFT JOIN manager_sessions_tbl s ON m.manager_id = s.manager_id
                ORDER BY is_active DESC, m.created_at DESC
            ";
            $this->sendJson(['status' => 'success', 'managers' => $this->pdo->query($sql)->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getDeactivatedManagers(): void {
        try {
            $sql = "
                SELECT id, original_manager_id, fname, lname, sex, age, date_of_birth, date_joined,
                       username, reason, deactivated_by_super_admin_id, deactivated_at
                FROM deactivated_managers_tbl
                ORDER BY deactivated_at DESC
            ";
            $this->sendJson(['status' => 'success', 'deactivated_managers' => $this->pdo->query($sql)->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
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

    private function createManager(): void {
        $fname       = trim((string)($_POST['fname'] ?? ''));
        $lname       = trim((string)($_POST['lname'] ?? ''));
        $sex         = trim((string)($_POST['sex'] ?? ''));
        $dobRaw      = trim((string)($_POST['date_of_birth'] ?? ''));
        $joinedRaw   = trim((string)($_POST['date_joined'] ?? ''));
        $ageRaw      = trim((string)($_POST['age'] ?? ''));
        $username    = trim((string)($_POST['username'] ?? ''));
        $password    = (string)($_POST['password'] ?? '');
        $confirmPass = (string)($_POST['confirm_password'] ?? '');

        if ($fname === '' || $lname === '' || $sex === '' || $dobRaw === '' || $joinedRaw === '' || $username === '' || $password === '') {
            $this->sendJson(['status' => 'error', 'message' => 'All manager profile and credential fields are required.']);
        }

        if ($confirmPass !== '' && $password !== $confirmPass) {
            $this->sendJson(['status' => 'error', 'message' => 'Passwords do not match. Please verify the confirmation field.']);
        }

        if (!$this->isStrongPassword($password)) {
            $this->sendJson([
                'status'  => 'error',
                'message' => 'Password is not strong enough. It must be at least 8 characters long and contain uppercase, lowercase, a number, and a special character.'
            ]);
        }

        if (!in_array($sex, ['Male', 'Female'], true)) {
            $this->sendJson(['status' => 'error', 'message' => 'Sex must be either Male or Female.']);
        }

        $dob = DateTimeImmutable::createFromFormat('Y-m-d', $dobRaw);
        if (!$dob || $dob->format('Y-m-d') !== $dobRaw) {
            $this->sendJson(['status' => 'error', 'message' => 'Invalid Date of Birth format.']);
        }

        $today = new DateTimeImmutable('today');
        if ($dob > $today) {
            $this->sendJson(['status' => 'error', 'message' => 'Date of Birth cannot be in the future.']);
        }

        $computedAge = $dob->diff($today)->y;
        if ($computedAge < 18 || $computedAge > 120) {
            $this->sendJson(['status' => 'error', 'message' => 'Manager must be between 18 and 120 years old based on Date of Birth.']);
        }

        if ($ageRaw !== '' && (!ctype_digit($ageRaw) || (int)$ageRaw !== $computedAge)) {
            $this->sendJson(['status' => 'error', 'message' => "Provided age ({$ageRaw}) does not match Date of Birth (computed age: {$computedAge})."]);
        }

        $joined = DateTimeImmutable::createFromFormat('Y-m-d', $joinedRaw);
        if (!$joined || $joined->format('Y-m-d') !== $joinedRaw) {
            $this->sendJson(['status' => 'error', 'message' => 'Invalid Date Joined format.']);
        }

        if (strtolower($username) === 'admin_setup') {
            $this->sendJson(['status' => 'error', 'message' => 'That username is reserved.']);
        }

        $tables = [
            'manager_accounts_tbl'      => 'manager_id',
            'deactivated_managers_tbl'  => 'id',
            'super_admin_accounts_tbl'  => 'super_admin_id',
            'user_accounts_tbl'         => 'user_id',
            'pending_registrations_tbl' => 'id',
            'deactivated_accounts_tbl'  => 'id'
        ];

        foreach ($tables as $tbl => $col) {
            $chk = $this->pdo->prepare("SELECT {$col} FROM {$tbl} WHERE LOWER(TRIM(username)) = LOWER(TRIM(?)) LIMIT 1");
            $chk->execute([$username]);
            if ($chk->fetch()) {
                $this->sendJson(['status' => 'error', 'message' => "Username '@{$username}' is already taken or archived in the system."]);
            }
        }

        $hash = password_hash(trim($password), PASSWORD_BCRYPT);

        try {
            $stmt = $this->pdo->prepare("
                INSERT INTO manager_accounts_tbl (fname, lname, sex, age, date_of_birth, date_joined, username, password, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW())
            ");
            $stmt->execute([$fname, $lname, $sex, $computedAge, $dobRaw, $joinedRaw, $username, $hash]);
            $newId = (int)$this->pdo->lastInsertId();

            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'CREATE_MANAGER', 'SUCCESS', "Created manager #{$newId} (@{$username})");
            $this->sendJson(['status' => 'success', 'manager_id' => $newId]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function allowManagerPasswordReset(): void {
        $mgrId = (int)($_POST['manager_id'] ?? 0);
        if ($mgrId <= 0) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid manager ID is required.']);
        }

        try {
            $stmt = $this->pdo->prepare("SELECT manager_id, username FROM manager_accounts_tbl WHERE manager_id = ? LIMIT 1");
            $stmt->execute([$mgrId]);
            $mgr = $stmt->fetch();
            if (!$mgr) {
                $this->sendJson(['status' => 'error', 'message' => 'Active manager account not found.']);
            }

            $this->pdo->prepare("
                UPDATE manager_accounts_tbl
                SET password_reset_expires_at = DATE_ADD(NOW(), INTERVAL 10 MINUTE)
                WHERE manager_id = ?
            ")->execute([$mgrId]);

            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'ALLOW_MGR_PW_RESET', 'SUCCESS', "Enabled 10m password reset for manager @{$mgr['username']}");
            $this->sendJson(['status' => 'success', 'username' => $mgr['username']]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function revokeManagerPasswordReset(): void {
        $mgrId = (int)($_POST['manager_id'] ?? 0);
        if ($mgrId <= 0) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid manager ID is required.']);
        }

        try {
            $this->pdo->prepare("
                UPDATE manager_accounts_tbl
                SET password_reset_expires_at = NULL
                WHERE manager_id = ?
            ")->execute([$mgrId]);

            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'REVOKE_MGR_PW_RESET', 'SUCCESS', "Revoked password reset for manager #{$mgrId}");
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function deactivateManager(): void {
        $mgrId  = (int)($_POST['target_id'] ?? 0);
        $reason = trim((string)($_POST['reason'] ?? ''));

        if ($mgrId <= 0 || $reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Valid manager ID and deactivation reason are required.']);
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare("SELECT * FROM manager_accounts_tbl WHERE manager_id = ? LIMIT 1 FOR UPDATE");
            $stmt->execute([$mgrId]);
            $mgr = $stmt->fetch();

            if (!$mgr) {
                throw new RuntimeException('Active manager account not found.');
            }

            $this->pdo->prepare("
                INSERT INTO deactivated_managers_tbl
                (original_manager_id, fname, lname, sex, age, date_of_birth, date_joined, username, password, reason, deactivated_by_super_admin_id, deactivated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
            ")->execute([
                $mgr['manager_id'],
                $mgr['fname'],
                $mgr['lname'],
                $mgr['sex'],
                $mgr['age'],
                $mgr['date_of_birth'],
                $mgr['date_joined'],
                $mgr['username'],
                $mgr['password'],
                $reason,
                $this->superAdminId
            ]);

            $this->pdo->prepare("DELETE FROM manager_accounts_tbl WHERE manager_id = ?")->execute([$mgrId]);
            $this->pdo->prepare("UPDATE manager_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE manager_id = ?")->execute([$mgrId]);

            $this->pdo->commit();
            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'DEACTIVATE_MANAGER', 'SUCCESS', "Deactivated manager #{$mgrId} (@{$mgr['username']})");
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function recoverManager(): void {
        $archiveId = (int)($_POST['id'] ?? 0);
        if ($archiveId <= 0) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid archive ID required.']);
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare("SELECT * FROM deactivated_managers_tbl WHERE id = ? LIMIT 1 FOR UPDATE");
            $stmt->execute([$archiveId]);
            $arch = $stmt->fetch();

            if (!$arch) {
                throw new RuntimeException('Deactivated manager record not found.');
            }

            $origId   = (int)$arch['original_manager_id'];
            $username = (string)$arch['username'];

            $chk = $this->pdo->prepare("SELECT manager_id FROM manager_accounts_tbl WHERE LOWER(TRIM(username)) = LOWER(TRIM(?)) OR manager_id = ? LIMIT 1");
            $chk->execute([$username, $origId]);
            if ($chk->fetch()) {
                throw new RuntimeException("Cannot recover: manager ID #{$origId} or username '@{$username}' is already active.");
            }

            $this->pdo->prepare("
                INSERT INTO manager_accounts_tbl
                (manager_id, fname, lname, sex, age, date_of_birth, date_joined, username, password, password_reset_expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NOW())
            ")->execute([
                $origId,
                $arch['fname'],
                $arch['lname'],
                $arch['sex'],
                $arch['age'],
                $arch['date_of_birth'],
                $arch['date_joined'],
                $username,
                $arch['password']
            ]);

            $this->pdo->prepare("DELETE FROM deactivated_managers_tbl WHERE id = ?")->execute([$archiveId]);

            $this->pdo->commit();
            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'RECOVER_MANAGER', 'SUCCESS', "Recovered manager #{$origId} (@{$username})");
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function killManagerSession(): void {
        $mgrId = (int)($_POST['manager_id'] ?? 0);
        $this->pdo->prepare("UPDATE manager_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE manager_id = ?")
                  ->execute([$mgrId]);
        $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'KILL_MGR_SESSION', 'SUCCESS', "Terminated session for manager #{$mgrId}");
        $this->sendJson(['status' => 'success']);
    }

    private function getDeletionRequests(): void {
        try {
            $sql = "
                SELECT *
                FROM account_deletion_requests_tbl
                ORDER BY FIELD(status, 'pending', 'approved', 'rejected', 'cancelled'), created_at DESC
                LIMIT 200
            ";
            $this->sendJson(['status' => 'success', 'deletion_requests' => $this->pdo->query($sql)->fetchAll()]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function requestManagerDeletion(): void {
        $mgrId  = (int)($_POST['target_id'] ?? 0);
        $reason = trim((string)($_POST['reason'] ?? ''));

        if ($mgrId <= 0 || $reason === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Valid active manager ID and reason are required.']);
        }

        try {
            $stmt = $this->pdo->prepare("SELECT manager_id, username FROM manager_accounts_tbl WHERE manager_id = ? LIMIT 1");
            $stmt->execute([$mgrId]);
            $mgr = $stmt->fetch();

            if (!$mgr) {
                $this->sendJson([
                    'status'  => 'error',
                    'message' => 'Permanent deletion requests can only be initiated for active managers so they can review and respond upon login. Reinstate any deactivated manager first.'
                ]);
            }

            $dup = $this->pdo->prepare("
                SELECT deletion_id
                FROM account_deletion_requests_tbl
                WHERE target_role = 'manager' AND target_account_id = ? AND status = 'pending'
                LIMIT 1
            ");
            $dup->execute([$mgrId]);
            if ($dup->fetch()) {
                $this->sendJson(['status' => 'error', 'message' => 'A pending permanent deletion request already exists for this manager.']);
            }

            $this->pdo->prepare("
                INSERT INTO account_deletion_requests_tbl
                (target_role, target_account_id, target_username, initiated_by_role, initiated_by_id, reason, status, created_at)
                VALUES ('manager', ?, ?, 'super_admin', ?, ?, 'pending', NOW())
            ")->execute([$mgrId, $mgr['username'], $this->superAdminId, $reason]);

            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'REQUEST_MGR_DELETION', 'SUCCESS', "Requested permanent deletion for manager @{$mgr['username']}");
            $this->sendJson([
                'status'  => 'success',
                'message' => "Deletion permission request sent to @{$mgr['username']}. They will be prompted to confirm (Yes) or appeal (No) upon logging in."
            ]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function resolveDeletionRequest(): void {
        $deletionId = (int)($_POST['deletion_id'] ?? 0);
        $decision   = trim((string)($_POST['decision'] ?? ''));
        $note       = trim((string)($_POST['resolution_note'] ?? ''));

        if ($deletionId <= 0 || !in_array($decision, ['approve', 'reject'], true) || $note === '') {
            $this->sendJson(['status' => 'error', 'message' => 'Valid deletion ticket ID, decision, and audit note are required.']);
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare("SELECT * FROM account_deletion_requests_tbl WHERE deletion_id = ? AND status = 'pending' LIMIT 1 FOR UPDATE");
            $stmt->execute([$deletionId]);
            $req = $stmt->fetch();

            if (!$req) {
                throw new RuntimeException('Pending deletion request not found.');
            }

            if ($req['initiated_by_role'] === 'super_admin' && (int)$req['initiated_by_id'] === $this->superAdminId) {
                throw new RuntimeException('Two-Party Safeguard Violation: You cannot authorize a deletion request that you initiated.');
            }

            if ($req['target_role'] === 'manager' && $req['initiated_by_role'] === 'super_admin') {
                throw new RuntimeException('Manager Consent Required: Only the target manager can respond Yes or No to an Admin-initiated manager deletion request.');
            }

            $targetId = (int)$req['target_account_id'];

            if ($decision === 'approve') {
                if ($req['target_role'] === 'manager') {
                    $this->pdo->prepare("UPDATE manager_sessions_tbl SET is_logged_in = 0, session_token = NULL WHERE manager_id = ?")->execute([$targetId]);
                    $this->pdo->prepare("DELETE FROM manager_accounts_tbl WHERE manager_id = ?")->execute([$targetId]);
                    $this->pdo->prepare("DELETE FROM deactivated_managers_tbl WHERE original_manager_id = ?")->execute([$targetId]);
                } else {
                    $this->pdo->prepare("DELETE FROM user_sessions_tbl WHERE user_id = ?")->execute([$targetId]);
                    $this->pdo->prepare("DELETE FROM user_accounts_tbl WHERE user_id = ?")->execute([$targetId]);
                    $this->pdo->prepare("DELETE FROM deactivated_accounts_tbl WHERE original_user_id = ?")->execute([$targetId]);
                }

                $this->pdo->prepare("
                    UPDATE account_deletion_requests_tbl
                    SET status = 'approved', approved_by_role = 'super_admin', approved_by_id = ?, resolution_note = ?, resolved_at = NOW()
                    WHERE deletion_id = ?
                ")->execute([$this->superAdminId, $note, $deletionId]);
            } else {
                $this->pdo->prepare("
                    UPDATE account_deletion_requests_tbl
                    SET status = 'rejected', approved_by_role = 'super_admin', approved_by_id = ?, resolution_note = ?, resolved_at = NOW()
                    WHERE deletion_id = ?
                ")->execute([$this->superAdminId, $note, $deletionId]);

                if ($req['target_role'] === 'user') {
                    $this->pdo->prepare("
                        INSERT INTO user_notifications_tbl (user_id, title, message, is_read, created_at)
                        VALUES (?, 'Account Deletion Request Rejected', ?, 0, NOW())
                    ")->execute([$targetId, "Your permanent account deletion request was rejected.\nNote: {$note}"]);
                }
            }

            $this->pdo->commit();
            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'RESOLVE_DELETION', 'SUCCESS', "Ticket #{$deletionId}: {$decision}");
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function cancelDeletionRequest(): void {
        $deletionId = (int)($_POST['deletion_id'] ?? 0);
        if ($deletionId <= 0) {
            $this->sendJson(['status' => 'error', 'message' => 'Valid deletion ticket ID required.']);
        }

        try {
            $upd = $this->pdo->prepare("
                UPDATE account_deletion_requests_tbl
                SET status = 'cancelled', resolution_note = 'Cancelled by initiating Super Admin.', resolved_at = NOW()
                WHERE deletion_id = ? AND initiated_by_role = 'super_admin' AND initiated_by_id = ? AND status = 'pending'
            ");
            $upd->execute([$deletionId, $this->superAdminId]);

            if ($upd->rowCount() < 1) {
                $this->sendJson(['status' => 'error', 'message' => 'No matching pending deletion request found to cancel.']);
            }

            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'CANCEL_DELETION', 'SUCCESS', "Cancelled deletion ticket #{$deletionId}");
            $this->sendJson(['status' => 'success']);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getDummySetting(): void {
        try {
            $stmt = $this->pdo->query("SELECT setting_value FROM system_settings_tbl WHERE setting_key = 'allow_dummy_account' LIMIT 1");
            $val  = $stmt->fetchColumn();
            $this->sendJson(['status' => 'success', 'is_enabled' => ($val === '1')]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function toggleDummySetting(): void {
        $val = (($_POST['status'] ?? '0') === '1') ? '1' : '0';
        try {
            $stmt = $this->pdo->prepare("
                INSERT INTO system_settings_tbl (setting_key, setting_value)
                VALUES ('allow_dummy_account', ?)
                ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)
            ");
            $stmt->execute([$val]);
            $this->recordLog($this->superAdminId, 'SUPER_ADMIN', 'TOGGLE_DUMMY_ACCOUNT', 'SUCCESS', "allow_dummy_account={$val}");
            $this->sendJson(['status' => 'success', 'is_enabled' => ($val === '1')]);
        } catch (Throwable $e) {
            $this->sendJson(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function getLogs(): void {
        $type = trim((string)($_GET['account_type'] ?? 'all'));
        $allowed = ['SUPER_ADMIN', 'MANAGER', 'USER'];

        try {
            if (in_array($type, $allowed, true)) {
                $stmt = $this->pdo->prepare("SELECT * FROM user_logs_tbl WHERE account_type = ? ORDER BY logged_at DESC LIMIT 200");
                $stmt->execute([$type]);
                $logs = $stmt->fetchAll();
            } else {
                $logs = $this->pdo->query("SELECT * FROM user_logs_tbl ORDER BY logged_at DESC LIMIT 200")->fetchAll();
            }
            $this->sendJson(['status' => 'success', 'logs' => $logs]);
        } catch (Throwable $e) {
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
            error_log("Super Admin handler logging error: " . $e->getMessage());
        }
    }

    private function sendJson(array $data, int $code = 200): void {
        header('Content-Type: application/json; charset=UTF-8');
        http_response_code($code);
        echo json_encode($data);
        exit;
    }
}

(new SuperAdminHandler($pdo))->handle((string)($_REQUEST['action'] ?? ''));