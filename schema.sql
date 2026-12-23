-- =====================================================================
-- Windows Vulnerability & Network Scanner : DATABASE SCHEMA v2 (SQLite)
--
-- v2 adds (nothing from v1 is removed or renamed):
--   * schema_version      : which schema this file was built with
--   * scan_sources        : where each scan came from (tool, version, command, hash, timings)
--   * ports.latency_ms    : probe latency when the scanner provides it
--   * rules.rule_source / rules.data_source : which kind of rule, and which data it needs
--   * benchmarks, benchmark_recommendations, rule_benchmark_map : CIS tables, created EMPTY
--   * evaluation_ground_truth : known answers, for detection accuracy / false-positive rate
--   * v_* views           : readable "tables" for DB Browser for SQLite
--
-- Design principles (unchanged):
--   1. "not_checked" is a FIRST-CLASS status. It is never counted as passed.
--   2. Severity is a PROJECT severity (Critical/High/Medium/Low). It is NOT CVSS.
--   3. An open port is an OBSERVATION (ports table), not a vulnerability.
--   4. NO passwords, tokens or credentials are stored anywhere.
--   5. All timestamps are UTC, ISO-8601 text (e.g. 2026-11-20T09:30:00Z).
--   6. Hosts belong to ONE scan (a snapshot). Scans are compared by IP.
--
-- Safe to run more than once. Tables use CREATE ... IF NOT EXISTS; views are
-- dropped and re-created. A schema v1 database must be upgraded by db.init_db()
-- (it adds the new columns first), not by running this file directly.
-- Connection-level PRAGMAs (foreign_keys, WAL) are set in db.py.
-- =====================================================================

CREATE TABLE IF NOT EXISTS schema_version (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT    NOT NULL,
    description TEXT
);

-- ---------------------------------------------------------------------
-- scans : one row per scan run (the scan "history")
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scans (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at              TEXT    NOT NULL,                -- UTC ISO-8601
    finished_at             TEXT,                            -- NULL while running
    status                  TEXT    NOT NULL DEFAULT 'running'
                            CHECK (status IN ('running','completed','failed','cancelled')),
    scope                   TEXT    NOT NULL,                -- e.g. "192.168.56.0/24"
    authorization_confirmed INTEGER NOT NULL
                            CHECK (authorization_confirmed = 1),  -- must be confirmed
    started_by              TEXT,                            -- name/label only
    notes                   TEXT,
    is_sample               INTEGER NOT NULL DEFAULT 0
                            CHECK (is_sample IN (0,1)),      -- 1 = demo/sample data
    CHECK (finished_at IS NULL OR finished_at >= started_at)
);

-- ---------------------------------------------------------------------
-- scan_sources : provenance of a scan imported from a scanner file
--   One row per imported file. sha256 is UNIQUE, so importing the same
--   file twice is detected instead of creating a duplicate scan.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scan_sources (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id            INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    source_file        TEXT,                                 -- file name only, no folders
    sha256             TEXT    UNIQUE,                       -- hash of the imported file
    tool               TEXT,                                 -- e.g. "nmap" or "discover.py"
    tool_mode          TEXT,                                 -- e.g. "converted_from_nmap_xml"
    tool_version       TEXT,
    tool_args          TEXT,                                 -- command line, secrets redacted
    json_schema_version TEXT,
    source_cidr        TEXT,
    scan_started_at    TEXT,                                 -- as reported by the scanner (UTC)
    scan_finished_at   TEXT,
    elapsed_seconds    REAL CHECK (elapsed_seconds IS NULL OR elapsed_seconds >= 0),
    addresses_expanded INTEGER CHECK (addresses_expanded IS NULL OR addresses_expanded >= 0),
    hosts_alive        INTEGER CHECK (hosts_alive IS NULL OR hosts_alive >= 0),
    hosts_unknown      INTEGER CHECK (hosts_unknown IS NULL OR hosts_unknown >= 0),
    imported_at        TEXT    NOT NULL
);

-- ---------------------------------------------------------------------
-- hosts : every IP examined in a scan (reachable or not)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS hosts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id          INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip               TEXT    NOT NULL,
    hostname         TEXT,
    is_reachable     INTEGER NOT NULL DEFAULT 0 CHECK (is_reachable IN (0,1)),
    os_name          TEXT,
    os_version       TEXT,
    os_build         TEXT,
    winrm_status     TEXT    NOT NULL DEFAULT 'unknown'
                     CHECK (winrm_status IN ('ok','auth_failed','unreachable','not_enabled','unknown')),
    discovery_method TEXT,                                   -- e.g. "nmap:syn-ack"
    UNIQUE (scan_id, ip)
);

-- ---------------------------------------------------------------------
-- ports : observations from the port/service check
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id         INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port            INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol        TEXT    NOT NULL DEFAULT 'tcp' CHECK (protocol IN ('tcp','udp')),
    state           TEXT    NOT NULL CHECK (state IN ('open','closed','filtered')),
    service_name    TEXT,
    service_version TEXT,
    latency_ms      REAL CHECK (latency_ms IS NULL OR latency_ms >= 0),
    UNIQUE (host_id, port, protocol)
);

-- ---------------------------------------------------------------------
-- rules : the rulebook (mirrors the YAML/JSON rulebook file)
--   rule_source : where the rule comes from
--       project       = the team's own rule
--       nmap_exposure = port-exposure rule decided from port-scan data
--       cis           = derived from a CIS recommendation (see benchmark tables)
--       nvd           = derived from a CVE record
--   data_source : which data is needed to evaluate the rule
--       nmap | winrm | other
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rules (
    rule_id           TEXT PRIMARY KEY,                       -- e.g. "FW-001"
    title             TEXT NOT NULL,
    description       TEXT,
    cis_reference     TEXT,                                   -- guidance reference, may be NULL
    default_severity  TEXT NOT NULL
                      CHECK (default_severity IN ('Critical','High','Medium','Low')),
    check_description TEXT,                                   -- what is checked / which query
    remediation       TEXT,                                   -- suggested fix
    rule_version      TEXT NOT NULL DEFAULT '1',
    enabled           INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    rule_source       TEXT NOT NULL DEFAULT 'project'
                      CHECK (rule_source IN ('project','nmap_exposure','cis','nvd')),
    data_source       TEXT NOT NULL DEFAULT 'winrm'
                      CHECK (data_source IN ('nmap','winrm','other'))
);

-- ---------------------------------------------------------------------
-- check_results : one row per (host, rule). This is the "finding" table.
--   passed       -> rule evaluated, system meets expectation
--   failed       -> rule evaluated, system does NOT meet expectation (a finding)
--   not_checked  -> rule could not be evaluated (e.g. WinRM data not collected)
--   error        -> evaluation crashed unexpectedly
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS check_results (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id            INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    rule_id            TEXT    NOT NULL REFERENCES rules(rule_id),
    status             TEXT    NOT NULL
                       CHECK (status IN ('passed','failed','not_checked','error')),
    severity           TEXT
                       CHECK (severity IS NULL OR severity IN ('Critical','High','Medium','Low')),
    observed_value     TEXT,
    expected_value     TEXT,
    reason_not_checked TEXT,
    checked_at         TEXT    NOT NULL,                      -- UTC ISO-8601
    UNIQUE (host_id, rule_id),
    -- a failed result MUST carry a severity
    CHECK (status <> 'failed' OR severity IS NOT NULL),
    -- not_checked / error MUST explain why
    CHECK (status NOT IN ('not_checked','error') OR reason_not_checked IS NOT NULL)
);

-- ---------------------------------------------------------------------
-- OPTIONAL: CVE information (only when software/version matches reliably)
-- cvss_score belongs to the CVE record, NOT to project severity.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cve_cache (
    cve_id            TEXT PRIMARY KEY,                       -- e.g. CVE-2019-0708
    cvss_score        REAL CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)),
    description       TEXT,
    affected_software TEXT,
    fetched_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS check_result_cves (
    check_result_id INTEGER NOT NULL REFERENCES check_results(id) ON DELETE CASCADE,
    cve_id          TEXT    NOT NULL REFERENCES cve_cache(cve_id),
    PRIMARY KEY (check_result_id, cve_id)
);

CREATE TABLE IF NOT EXISTS scan_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id   INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host_ip   TEXT,
    level     TEXT NOT NULL DEFAULT 'info' CHECK (level IN ('info','warning','error')),
    message   TEXT NOT NULL,
    logged_at TEXT NOT NULL
);

-- =====================================================================
-- CIS BENCHMARK TABLES  (created EMPTY: the team fills them in later)
--
--   benchmarks                 one row per benchmark document + version
--                              (e.g. Windows 11, Windows Server 2022)
--   benchmark_recommendations  one row per recommendation in that benchmark
--   rule_benchmark_map         links a scanner rule to the recommendation(s)
--                              it implements (many-to-many)
--
-- Load them with import_cis_csv.py (see cis_import_template.csv).
-- CIS benchmarks are copyrighted: store the recommendation NUMBER and a
-- title in your OWN words. Do not paste the benchmark text.
-- =====================================================================
CREATE TABLE IF NOT EXISTS benchmarks (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    publisher    TEXT NOT NULL DEFAULT 'CIS',
    name         TEXT NOT NULL,                              -- benchmark name
    version      TEXT NOT NULL,                              -- benchmark version, e.g. "v3.0.0"
    target_os    TEXT,                                       -- e.g. "Windows 11"
    release_date TEXT,
    source_note  TEXT,                                       -- where your copy came from
    license_note TEXT,                                       -- licence / terms you accepted
    added_at     TEXT NOT NULL,
    UNIQUE (publisher, name, version)
);

CREATE TABLE IF NOT EXISTS benchmark_recommendations (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    benchmark_id        INTEGER NOT NULL REFERENCES benchmarks(id) ON DELETE CASCADE,
    rec_number          TEXT NOT NULL,                       -- e.g. "9.1.1"
    section_title       TEXT,
    title               TEXT NOT NULL,                       -- your own words
    profile_level       TEXT CHECK (profile_level IS NULL OR
                                    profile_level IN ('L1','L2','BL','NG','Other')),
    assessment_type     TEXT NOT NULL DEFAULT 'Automated'
                        CHECK (assessment_type IN ('Automated','Manual')),
    check_method        TEXT CHECK (check_method IS NULL OR check_method IN
                        ('winrm_registry','winrm_secedit','winrm_powershell','nmap','manual')),
    expected_value      TEXT,
    remediation_summary TEXT,                                -- your own words
    project_severity    TEXT CHECK (project_severity IS NULL OR
                                    project_severity IN ('Critical','High','Medium','Low')),
    notes               TEXT,
    added_at            TEXT NOT NULL,
    UNIQUE (benchmark_id, rec_number)
);

CREATE TABLE IF NOT EXISTS rule_benchmark_map (
    rule_id           TEXT    NOT NULL REFERENCES rules(rule_id) ON DELETE CASCADE,
    recommendation_id INTEGER NOT NULL REFERENCES benchmark_recommendations(id) ON DELETE CASCADE,
    mapping_note      TEXT,
    PRIMARY KEY (rule_id, recommendation_id)
);

-- ---------------------------------------------------------------------
-- evaluation_ground_truth : the KNOWN answers for a scan, entered by the team
--   expected = 'present' : the weakness really exists on that host
--   expected = 'absent'  : the host is really fine for that rule
-- Used to compute detection accuracy and false-positive rate. Empty until
-- the team supplies it (import_ground_truth.py).
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS evaluation_ground_truth (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host_ip     TEXT    NOT NULL,
    rule_id     TEXT    NOT NULL REFERENCES rules(rule_id),
    expected    TEXT    NOT NULL CHECK (expected IN ('present','absent')),
    source_note TEXT,                                        -- how you know (e.g. "seeded by hand")
    added_at    TEXT    NOT NULL,
    UNIQUE (scan_id, host_ip, rule_id)
);

-- ---------------------------------------------------------------------
-- Indexes for the dashboard queries and views
-- ---------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_hosts_scan        ON hosts(scan_id);
CREATE INDEX IF NOT EXISTS idx_hosts_ip          ON hosts(ip);
CREATE INDEX IF NOT EXISTS idx_ports_host        ON ports(host_id);
CREATE INDEX IF NOT EXISTS idx_results_host      ON check_results(host_id);
CREATE INDEX IF NOT EXISTS idx_results_rule      ON check_results(rule_id);
CREATE INDEX IF NOT EXISTS idx_results_status    ON check_results(status);
CREATE INDEX IF NOT EXISTS idx_log_scan          ON scan_log(scan_id);
CREATE INDEX IF NOT EXISTS idx_recs_benchmark    ON benchmark_recommendations(benchmark_id);
CREATE INDEX IF NOT EXISTS idx_map_rec           ON rule_benchmark_map(recommendation_id);
CREATE INDEX IF NOT EXISTS idx_truth_scan        ON evaluation_ground_truth(scan_id);

-- =====================================================================
-- VIEWS: read-only, show as tables in DB Browser (Database Structure > Views,
-- or Browse Data > pick the view). They are dropped and re-created on every
-- init_db(), so they always match the tables.
-- Note: views use SQLite-specific shortcuts (SUM of comparisons).
-- =====================================================================
DROP VIEW IF EXISTS v_scan_overview;
CREATE VIEW v_scan_overview AS
SELECT s.id AS scan_id,
       s.started_at,
       s.finished_at,
       COALESCE((SELECT ss.elapsed_seconds FROM scan_sources ss WHERE ss.scan_id = s.id),
                ROUND((julianday(s.finished_at) - julianday(s.started_at)) * 86400.0, 1)) AS elapsed_seconds,
       s.status,
       s.scope,
       CASE s.is_sample WHEN 1 THEN 'SAMPLE' ELSE 'REAL' END AS data_origin,
       (SELECT COUNT(*) FROM hosts h WHERE h.scan_id = s.id)                       AS hosts_found,
       (SELECT COUNT(*) FROM hosts h WHERE h.scan_id = s.id AND h.is_reachable = 1) AS hosts_reachable,
       (SELECT COUNT(*) FROM ports p JOIN hosts h ON h.id = p.host_id
         WHERE h.scan_id = s.id AND p.state = 'open')                              AS open_ports,
       COALESCE(r.p, 0)  AS passed,
       COALESCE(r.f, 0)  AS failed,
       COALESCE(r.nc, 0) AS not_checked,
       ROUND(100.0 * (COALESCE(r.p, 0) + COALESCE(r.f, 0))
             / NULLIF(COALESCE(r.p, 0) + COALESCE(r.f, 0) + COALESCE(r.nc, 0), 0), 1) AS coverage_pct
FROM scans s
LEFT JOIN (SELECT h.scan_id AS scan_id,
                  SUM(c.status = 'passed') AS p,
                  SUM(c.status = 'failed') AS f,
                  SUM(c.status IN ('not_checked','error')) AS nc
           FROM hosts h JOIN check_results c ON c.host_id = h.id
           GROUP BY h.scan_id) r ON r.scan_id = s.id
ORDER BY s.started_at DESC, s.id DESC;

DROP VIEW IF EXISTS v_scan_sources;
CREATE VIEW v_scan_sources AS
SELECT scan_id, source_file, tool, tool_mode, tool_version, tool_args, source_cidr,
       scan_started_at, scan_finished_at, elapsed_seconds,
       addresses_expanded, hosts_alive, hosts_unknown,
       ROUND(1.0 * addresses_expanded / NULLIF(elapsed_seconds, 0), 2) AS addresses_per_second,
       substr(sha256, 1, 12) AS sha256_short, imported_at
FROM scan_sources
ORDER BY scan_id DESC;

DROP VIEW IF EXISTS v_hosts;
CREATE VIEW v_hosts AS
SELECT scan_id, ip, hostname, reachable, winrm_status, discovery_method,
       open_ports, passed, failed, not_checked,
       CASE WHEN failed > 0 THEN worst_severity
            WHEN passed > 0 AND not_checked = 0 THEN 'Clean'
            WHEN passed > 0 THEN 'Partially checked'
            ELSE 'Not checked' END AS risk
FROM (
    SELECT h.scan_id, h.ip, h.hostname,
           CASE h.is_reachable WHEN 1 THEN 'Yes' ELSE 'No' END AS reachable,
           h.winrm_status, h.discovery_method,
           (SELECT COUNT(*) FROM ports p WHERE p.host_id = h.id AND p.state = 'open') AS open_ports,
           (SELECT COUNT(*) FROM check_results c WHERE c.host_id = h.id AND c.status = 'passed') AS passed,
           (SELECT COUNT(*) FROM check_results c WHERE c.host_id = h.id AND c.status = 'failed') AS failed,
           (SELECT COUNT(*) FROM check_results c WHERE c.host_id = h.id
              AND c.status IN ('not_checked','error')) AS not_checked,
           (SELECT CASE MAX(CASE c.severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3
                                            WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END)
                        WHEN 4 THEN 'Critical' WHEN 3 THEN 'High' WHEN 2 THEN 'Medium'
                        WHEN 1 THEN 'Low' END
              FROM check_results c WHERE c.host_id = h.id AND c.status = 'failed') AS worst_severity
    FROM hosts h
)
ORDER BY scan_id DESC, ip;

DROP VIEW IF EXISTS v_ports;
CREATE VIEW v_ports AS
SELECT h.scan_id, h.ip, h.hostname, p.port, p.protocol, p.state,
       p.service_name, p.service_version, p.latency_ms
FROM ports p JOIN hosts h ON h.id = p.host_id
ORDER BY h.scan_id DESC, h.ip, p.port;

DROP VIEW IF EXISTS v_open_ports;
CREATE VIEW v_open_ports AS
SELECT scan_id, ip, hostname, port, protocol, service_name, service_version, latency_ms
FROM v_ports WHERE state = 'open';

DROP VIEW IF EXISTS v_services;
CREATE VIEW v_services AS
SELECT h.scan_id, p.port, p.protocol, COALESCE(p.service_name, '(unknown)') AS service_name,
       COUNT(DISTINCT h.id) AS hosts_with_port_open
FROM ports p JOIN hosts h ON h.id = p.host_id
WHERE p.state = 'open'
GROUP BY h.scan_id, p.port, p.protocol, COALESCE(p.service_name, '(unknown)')
ORDER BY h.scan_id DESC, hosts_with_port_open DESC, p.port;

DROP VIEW IF EXISTS v_findings;
CREATE VIEW v_findings AS
SELECT h.scan_id, h.ip, h.hostname, c.rule_id, r.title, c.severity,
       c.observed_value, c.expected_value, r.remediation,
       r.rule_source, r.data_source, r.cis_reference
FROM check_results c
JOIN hosts h ON h.id = c.host_id
JOIN rules r ON r.rule_id = c.rule_id
WHERE c.status = 'failed'
ORDER BY h.scan_id DESC,
         CASE c.severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3
                         WHEN 'Medium' THEN 2 ELSE 1 END DESC,
         h.ip, c.rule_id;

DROP VIEW IF EXISTS v_not_checked;
CREATE VIEW v_not_checked AS
SELECT h.scan_id, h.ip, c.rule_id, r.title, r.data_source, c.status, c.reason_not_checked
FROM check_results c
JOIN hosts h ON h.id = c.host_id
JOIN rules r ON r.rule_id = c.rule_id
WHERE c.status IN ('not_checked','error')
ORDER BY h.scan_id DESC, h.ip, c.rule_id;

DROP VIEW IF EXISTS v_rules;
CREATE VIEW v_rules AS
SELECT r.rule_id, r.title, r.rule_source, r.data_source, r.default_severity,
       CASE r.enabled WHEN 1 THEN 'enabled' ELSE 'disabled' END AS state,
       r.cis_reference,
       (SELECT COUNT(*) FROM rule_benchmark_map m WHERE m.rule_id = r.rule_id) AS cis_recommendations_linked
FROM rules r
ORDER BY r.rule_source, r.rule_id;

DROP VIEW IF EXISTS v_cis_coverage;
CREATE VIEW v_cis_coverage AS
SELECT b.id AS benchmark_id, b.name AS benchmark, b.version, b.target_os,
       COUNT(rec.id) AS recommendations,
       COALESCE(SUM(rec.assessment_type = 'Automated'), 0) AS automated,
       COALESCE(SUM(rec.assessment_type = 'Manual'), 0)    AS manual,
       COALESCE(SUM(EXISTS (SELECT 1 FROM rule_benchmark_map m
                            WHERE m.recommendation_id = rec.id)), 0) AS linked_to_a_rule
FROM benchmarks b
LEFT JOIN benchmark_recommendations rec ON rec.benchmark_id = b.id
GROUP BY b.id
UNION ALL
SELECT NULL, '(all benchmarks)', NULL, NULL,
       (SELECT COUNT(*) FROM benchmark_recommendations),
       (SELECT COUNT(*) FROM benchmark_recommendations WHERE assessment_type = 'Automated'),
       (SELECT COUNT(*) FROM benchmark_recommendations WHERE assessment_type = 'Manual'),
       (SELECT COUNT(DISTINCT recommendation_id) FROM rule_benchmark_map);

DROP VIEW IF EXISTS v_eval_confusion;
CREATE VIEW v_eval_confusion AS
SELECT g.scan_id,
       CAST(TOTAL(g.expected = 'present' AND c.status = 'failed') AS INTEGER) AS true_positives,
       CAST(TOTAL(g.expected = 'present' AND c.status = 'passed') AS INTEGER) AS false_negatives,
       CAST(TOTAL(g.expected = 'absent'  AND c.status = 'failed') AS INTEGER) AS false_positives,
       CAST(TOTAL(g.expected = 'absent'  AND c.status = 'passed') AS INTEGER) AS true_negatives,
       CAST(TOTAL(c.status IS NULL OR c.status IN ('not_checked','error')) AS INTEGER) AS not_evaluated
FROM evaluation_ground_truth g
LEFT JOIN hosts h ON h.scan_id = g.scan_id AND h.ip = g.host_ip
LEFT JOIN check_results c ON c.host_id = h.id AND c.rule_id = g.rule_id
GROUP BY g.scan_id;

-- Percentages are NULL (not 0, not 100) when the denominator is zero.
-- not_evaluated items are excluded from every percentage and reported separately.
DROP VIEW IF EXISTS v_eval_metrics;
CREATE VIEW v_eval_metrics AS
SELECT scan_id, true_positives, false_negatives, false_positives, true_negatives, not_evaluated,
       ROUND(100.0 * (true_positives + true_negatives) /
             NULLIF(true_positives + true_negatives + false_positives + false_negatives, 0), 1)
             AS detection_accuracy_pct,
       ROUND(100.0 * true_positives / NULLIF(true_positives + false_negatives, 0), 1)
             AS detection_rate_pct,
       ROUND(100.0 * true_positives / NULLIF(true_positives + false_positives, 0), 1)
             AS precision_pct,
       ROUND(100.0 * false_positives / NULLIF(false_positives + true_negatives, 0), 1)
             AS false_positive_rate_pct
FROM v_eval_confusion;
