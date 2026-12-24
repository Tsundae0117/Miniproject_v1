import React, { useState, useEffect, useCallback } from 'react';
import {
  Shield,
  Sun,
  Moon,
  RefreshCw,
  PlusCircle,
  Activity,
  Network as NetworkIcon,
  AlertOctagon,
  GitCompare,
  BookOpen,
  FileText,
  Download,
  ExternalLink,
  Copy,
  Check,
  XOctagon,
  CheckCircle2,
  AlertTriangle,
  HelpCircle,
  Server,
  Terminal,
  Eye,
} from 'lucide-react';
import { api } from './api/client';
import TopologyMap from './components/TopologyMap';
import ChartsPanel from './components/ChartsPanel';
import ScanModal, { AUTHORIZED_HOST_OPTIONS } from './components/ScanModal';
import HostDrawer from './components/HostDrawer';
import FindingModal from './components/FindingModal';

export default function App() {
  const [theme, setTheme] = useState(() => localStorage.getItem('vulnscan_theme') || 'dark');
  const [activeTab, setActiveTab] = useState('overview');

  // Handshake & global data
  const [health, setHealth] = useState(null);
  const [handshakeError, setHandshakeError] = useState('');
  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState(null);
  const [loading, setLoading] = useState(true);

  // Per-scan & dashboard data
  const [summary, setSummary] = useState(null);
  const [topology, setTopology] = useState(null);
  const [devices, setDevices] = useState([]);
  const [findings, setFindings] = useState([]);
  const [scanLogs, setScanLogs] = useState([]);
  const [trend, setTrend] = useState([]);
  const [repeatOffenders, setRepeatOffenders] = useState([]);
  const [notEvaluated, setNotEvaluated] = useState([]);
  const [rules, setRules] = useState([]);
  const [ruleMapping, setRuleMapping] = useState(null);

  // Comparison state
  const [compareOldId, setCompareOldId] = useState('');
  const [compareNewId, setCompareNewId] = useState('');
  const [comparison, setComparison] = useState(null);

  // Filters
  const [severityFilter, setSeverityFilter] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [ruleIdFilter, setRuleIdFilter] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  // Modals & Drawers
  const [scanModalOpen, setScanModalOpen] = useState(false);
  const [submittingScan, setSubmittingScan] = useState(false);
  const [inspectIp, setInspectIp] = useState(null);
  const [hostDetails, setHostDetails] = useState(null);
  const [loadingHost, setLoadingHost] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState(null);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('vulnscan_theme', theme);
  }, [theme]);

  const checkBackendHandshake = useCallback(async () => {
    try {
      const h = await api.checkHandshake();
      setHealth(h);
      setHandshakeError('');
      return true;
    } catch (err) {
      setHealth(null);
      setHandshakeError(err.message || 'Cannot connect to FastAPI backend on port 8000.');
      return false;
    }
  }, []);

  const loadGlobalData = useCallback(
    async (preferredScanId = null) => {
      const ok = await checkBackendHandshake();
      if (!ok) {
        setLoading(false);
        return;
      }

      try {
        const [scanList, trendData, offendersData, rulesData] = await Promise.all([
          api.listScans(),
          api.getDashboardTrend(),
          api.getRepeatOffenders(2),
          api.getRules({ enabledOnly: false }),
        ]);

        setScans(scanList || []);
        setTrend(trendData || []);
        setRepeatOffenders(offendersData || []);
        setRules(rulesData || []);

        const targetId =
          preferredScanId ||
          selectedScanId ||
          (scanList && scanList.length > 0 ? scanList[0].id : null);

        if (targetId) {
          setSelectedScanId(Number(targetId));
        }
      } catch (err) {
        setHandshakeError(err.message || 'Error loading dashboard datasets.');
      } finally {
        setLoading(false);
      }
    },
    [checkBackendHandshake, selectedScanId]
  );

  const loadScanBundle = useCallback(async (scanId) => {
    if (!scanId) return;
    try {
      const [sum, topo, devs, finds, logs, notEval, mappingData] = await Promise.all([
        api.getScanSummary(scanId),
        api.getDashboardTopology(scanId),
        api.getDevices(scanId),
        api.getFindings(scanId),
        api.getScanLog(scanId),
        api.getNotEvaluatedBreakdown(scanId),
        api.getRulebookMapping(scanId),
      ]);
      setSummary(sum);
      setTopology(topo);
      setDevices(devs || []);
      setFindings(finds || []);
      setScanLogs(logs || []);
      setNotEvaluated(notEval || []);
      setRuleMapping(mappingData);
    } catch (err) {
      console.error('Failed loading scan bundle:', err);
    }
  }, []);

  useEffect(() => {
    loadGlobalData();
  }, []);

  useEffect(() => {
    if (selectedScanId) {
      loadScanBundle(selectedScanId);
    }
  }, [selectedScanId, loadScanBundle]);

  // Poll automatically while selected scan is "running"
  useEffect(() => {
    if (!selectedScanId || summary?.status !== 'running') return undefined;

    const timer = setInterval(async () => {
      try {
        const [sum, logs] = await Promise.all([
          api.getScanSummary(selectedScanId),
          api.getScanLog(selectedScanId),
        ]);
        setSummary(sum);
        setScanLogs(logs || []);

        if (sum.status !== 'running') {
          await loadGlobalData(selectedScanId);
          await loadScanBundle(selectedScanId);
        }
      } catch (err) {
        console.error('Polling error:', err);
      }
    }, 1500);

    return () => clearInterval(timer);
  }, [selectedScanId, summary?.status, loadGlobalData, loadScanBundle]);

  // Load scan comparison when Compare tab opens or IDs change
  useEffect(() => {
    if (activeTab !== 'compare') return;
    api
      .getCompareScans(compareOldId || undefined, compareNewId || selectedScanId || undefined)
      .then((res) => {
        setComparison(res);
        if (res.old_scan_id && !compareOldId) setCompareOldId(String(res.old_scan_id));
        if (res.new_scan_id && !compareNewId) setCompareNewId(String(res.new_scan_id));
      })
      .catch(() => setComparison(null));
  }, [activeTab, compareOldId, compareNewId, selectedScanId]);

  const handleSelectHost = useCallback(
    async (ip) => {
      if (!selectedScanId || !ip) return;
      setInspectIp(ip);
      setLoadingHost(true);
      try {
        const detail = await api.getDeviceDetails(selectedScanId, ip);
        setHostDetails(detail);
      } catch (err) {
        console.error('Host detail error:', err);
      } finally {
        setLoadingHost(false);
      }
    },
    [selectedScanId]
  );

  const handleStartScan = async (payload) => {
    setSubmittingScan(true);
    try {
      const res = await api.createScan(payload);
      setScanModalOpen(false);
      setSelectedScanId(res.scan_id);
      await new Promise((r) => setTimeout(r, 400));
      await loadGlobalData(res.scan_id);
      await loadScanBundle(res.scan_id);
    } finally {
      setSubmittingScan(false);
    }
  };

  const handleCancelScan = async () => {
    if (!selectedScanId) return;
    try {
      await api.cancelScan(selectedScanId);
      await loadScanBundle(selectedScanId);
      await loadGlobalData(selectedScanId);
    } catch (err) {
      alert(err.message);
    }
  };

  const handleCopy = (key, text) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
  };

  const visibleFindings = findings.filter((f) => {
    if (severityFilter && f.severity !== severityFilter) return false;
    if (ipFilter && f.ip !== ipFilter) return false;
    if (ruleIdFilter && f.rule_id !== ruleIdFilter) return false;
    return true;
  });

  const inspectedComplianceRow = devices.find((d) => d.ip === inspectIp) || null;
  const hostIpChoices = AUTHORIZED_HOST_OPTIONS.filter((h) => !h.value.includes('-'));

  return (
    <div className="app-shell">
      {/* Top Header & Live Backend Handshake Bar */}
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={22} />
          </div>
          <div>
            <div className="brand-title">Agent-less Windows System Vulnerability &amp; Network Scanner</div>
            <div className="brand-subtitle">
              Nmap TCP Port Discovery · Rulebook Vulnerability Detection · Curated CVE Intelligence
            </div>
          </div>
        </div>

        <div className="topbar-controls">
          <div
            className={`handshake-pill ${health?.database_connected ? 'online' : 'offline'}`}
            title={
              health
                ? `Connected to ${health.endpoint} | DB: ${health.database_path} | Schema v${health.schema_version}`
                : handshakeError
            }
          >
            <span className="pulse-dot" />
            {health?.database_connected ? (
              <span>
                API + SQLite Live ({health.latencyMs}ms · {health.enabled_rules} Active Rules · 3 CVEs)
              </span>
            ) : (
              <span>Backend Disconnected</span>
            )}
          </div>

          {scans.length > 0 && (
            <select
              className="select-input"
              value={selectedScanId || ''}
              onChange={(e) => setSelectedScanId(Number(e.target.value))}
              aria-label="Select scan"
            >
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  Scan #{s.id} · {s.scope} [{s.status}]
                </option>
              ))}
            </select>
          )}

          <button
            type="button"
            className="btn"
            onClick={() => {
              loadGlobalData(selectedScanId);
              if (selectedScanId) loadScanBundle(selectedScanId);
            }}
            title="Refresh handshake and scan data"
          >
            <RefreshCw size={15} /> Refresh
          </button>

          <button
            type="button"
            className="btn"
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            title="Switch Dark / Light mode for classroom projector"
          >
            {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
            {theme === 'dark' ? 'Projector Light' : 'Cyber Dark'}
          </button>

          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setScanModalOpen(true)}
            disabled={!health}
          >
            <PlusCircle size={16} /> New Scan
          </button>
        </div>
      </header>

      {/* Navigation Tabs */}
      <nav className="nav-tabs">
        <button
          type="button"
          className={`nav-tab ${activeTab === 'overview' ? 'active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >
          <Activity size={16} /> Overview &amp; Trends
        </button>
        <button
          type="button"
          className={`nav-tab ${activeTab === 'topology' ? 'active' : ''}`}
          onClick={() => setActiveTab('topology')}
        >
          <NetworkIcon size={16} /> Topology &amp; Hosts ({devices.length})
        </button>
        <button
          type="button"
          className={`nav-tab ${activeTab === 'findings' ? 'active' : ''}`}
          onClick={() => setActiveTab('findings')}
        >
          <AlertOctagon size={16} /> Failed Findings ({findings.length})
        </button>
        <button
          type="button"
          className={`nav-tab ${activeTab === 'rules' ? 'active' : ''}`}
          onClick={() => setActiveTab('rules')}
        >
          <BookOpen size={16} /> Rulebook &amp; CVEs ({rules.length})
        </button>
        <button
          type="button"
          className={`nav-tab ${activeTab === 'compare' ? 'active' : ''}`}
          onClick={() => setActiveTab('compare')}
        >
          <GitCompare size={16} /> Compare Scans
        </button>
        <button
          type="button"
          className={`nav-tab ${activeTab === 'reports' ? 'active' : ''}`}
          onClick={() => setActiveTab('reports')}
        >
          <FileText size={16} /> Reports &amp; Logs
        </button>
      </nav>

      {/* Main Content */}
      <main className="main-container">
        {handshakeError && (
          <div className="error-banner">
            <div>
              <strong>Backend Handshake Failed:</strong> {handshakeError}
              <div className="mono" style={{ fontSize: '0.78rem', marginTop: 6 }}>
                Start FastAPI in terminal: cd D:\Projects\NetworkVulnerabilityScanner_miniproject\backend &amp;&amp; .\venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000
              </div>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => loadGlobalData()}>
              Retry Handshake
            </button>
          </div>
        )}

        {summary?.status === 'running' && (
          <div className="running-banner">
            <div>
              <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <RefreshCw size={16} /> Scan #{summary.scan_id} Running on {summary.scope}...
              </strong>
              <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', marginTop: 3 }}>
                Executing Nmap TCP probes and Rulebook evaluation ({scanLogs.length} log events)
              </div>
            </div>
            <button type="button" className="btn btn-danger btn-sm" onClick={handleCancelScan}>
              <XOctagon size={15} /> Cancel Scan
            </button>
          </div>
        )}

        {loading ? (
          <div className="panel" style={{ textAlign: 'center', padding: '4rem 1rem' }}>
            Establishing handshake with FastAPI backend and loading SQLite telemetry...
          </div>
        ) : !summary ? (
          <div className="panel" style={{ textAlign: 'center', padding: '4rem 1rem' }}>
            <h3>No Scans Recorded Yet</h3>
            <p style={{ color: 'var(--text-secondary)' }}>
              Launch an authorized Nmap scan across the 6 host devices to evaluate the Rulebook.
            </p>
            <button type="button" className="btn btn-primary" onClick={() => setScanModalOpen(true)}>
              <PlusCircle size={16} /> Launch First Scan
            </button>
          </div>
        ) : (
          <>
            {/* ==================== TAB 1: OVERVIEW ==================== */}
            {activeTab === 'overview' && (
              <>
                <div className="kpi-grid">
                  <div
                    className="kpi-card clickable-row"
                    onClick={() => setActiveTab('topology')}
                    title="Click to inspect the 6 host devices"
                  >
                    <div className="kpi-label">
                      <span>Host Devices</span>
                      <Server size={15} />
                    </div>
                    <div className="kpi-value">{summary.hosts_found}</div>
                    <div className="kpi-sub">
                      {summary.hosts_reachable} reachable · {summary.hosts_checked} evaluated
                    </div>
                  </div>

                  <div
                    className="kpi-card clickable-row"
                    onClick={() => setActiveTab('rules')}
                    title="Click to view Rulebook mapping"
                  >
                    <div className="kpi-label">
                      <span>Passed Checks</span>
                      <CheckCircle2 size={15} color="var(--status-passed)" />
                    </div>
                    <div className="kpi-value" style={{ color: 'var(--status-passed)' }}>
                      {summary.passed}
                    </div>
                    <div className="kpi-sub">Verified closed ports ({summary.rules_applied} rules)</div>
                  </div>

                  <div
                    className="kpi-card clickable-row"
                    onClick={() => setActiveTab('findings')}
                    style={{ borderColor: summary.failed > 0 ? 'var(--sev-critical)' : undefined }}
                    title="Click to inspect all Failed Findings & Why They Failed"
                  >
                    <div className="kpi-label">
                      <span>Failed Findings</span>
                      <AlertTriangle size={15} color="var(--sev-critical)" />
                    </div>
                    <div className="kpi-value" style={{ color: 'var(--sev-critical)' }}>
                      {summary.failed}
                    </div>
                    <div className="kpi-sub">
                      {summary.failed_by_severity?.Critical || 0} Crit ·{' '}
                      {summary.failed_by_severity?.High || 0} High ·{' '}
                      {summary.failed_by_severity?.Medium || 0} Med ·{' '}
                      {summary.failed_by_severity?.Low || 0} Low → <strong>View All</strong>
                    </div>
                  </div>

                  <div
                    className="kpi-card clickable-row"
                    onClick={() => setActiveTab('rules')}
                    title="Ports not included in selected scan scope"
                  >
                    <div className="kpi-label">
                      <span>Not in Port Scope</span>
                      <HelpCircle size={15} color="var(--status-partial)" />
                    </div>
                    <div className="kpi-value" style={{ color: 'var(--text-secondary)' }}>
                      {summary.not_checked}
                    </div>
                    <div className="kpi-sub">Unscanned ports (never counted as passed)</div>
                  </div>

                  <div className="kpi-card">
                    <div className="kpi-label">
                      <span>Scanned Scope</span>
                    </div>
                    <div className="kpi-value mono" style={{ fontSize: '1.2rem', marginTop: '0.65rem' }}>
                      {summary.scope}
                    </div>
                    <div className="kpi-sub">
                      Scan #{summary.scan_id} · <span className={`badge badge-${summary.status}`}>{summary.status}</span>
                    </div>
                  </div>
                </div>

                {/* Charts */}
                <ChartsPanel
                  summary={summary}
                  trend={trend}
                  notEvaluated={notEvaluated}
                  theme={theme}
                />

                {/* Directly Accessible Failed Findings Preview right on Overview */}
                <div className="panel" style={{ marginTop: '1.25rem' }}>
                  <div className="panel-header">
                    <div>
                      <h3 className="panel-title">
                        <AlertOctagon size={18} color="var(--sev-critical)" /> Failed Vulnerability Findings in Scan #{selectedScanId} ({findings.length})
                      </h3>
                      <div className="panel-subtitle">
                        Click any row to inspect <strong>Why It Failed</strong>, Nmap evidence, and mapped <strong>CVE</strong> intelligence
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setActiveTab('findings')}
                    >
                      Open Full Findings Explorer ({findings.length})
                    </button>
                  </div>

                  {findings.length > 0 ? (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Severity</th>
                            <th>Host IP</th>
                            <th>Rule ID</th>
                            <th>Vulnerability &amp; Why It Failed</th>
                            <th>Mapped CVE</th>
                            <th>Details</th>
                          </tr>
                        </thead>
                        <tbody>
                          {findings.slice(0, 8).map((f, idx) => (
                            <tr
                              key={`${f.ip}-${f.rule_id}-${idx}`}
                              className="clickable-row"
                              onClick={() => setSelectedFinding(f)}
                            >
                              <td>
                                <span className={`badge badge-${f.severity}`}>{f.severity}</span>
                              </td>
                              <td className="mono" style={{ fontWeight: 700 }}>{f.ip}</td>
                              <td className="mono">{f.rule_id}</td>
                              <td>
                                <strong>{f.title}</strong>
                                <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: 2 }}>
                                  {f.observed_value} (Expected: {f.expected_value})
                                </div>
                              </td>
                              <td>
                                {f.cves && f.cves.length > 0 ? (
                                  f.cves.map((c) => (
                                    <span key={c.cve_id} className="badge badge-Low mono">
                                      {c.cve_id} · CVSS {c.cvss_score}
                                    </span>
                                  ))
                                ) : (
                                  <span style={{ color: 'var(--text-muted)' }}>-</span>
                                )}
                              </td>
                              <td>
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setSelectedFinding(f);
                                  }}
                                >
                                  <Eye size={13} /> Why Failed
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div style={{ color: 'var(--status-passed)' }}>
                      No failed vulnerability findings in Scan #{selectedScanId}.
                    </div>
                  )}
                </div>

                {/* Repeat Offenders */}
                {repeatOffenders.length > 0 && (
                  <div className="panel">
                    <div className="panel-header">
                      <div>
                        <h3 className="panel-title">Repeat Offenders Across Scans</h3>
                        <div className="panel-subtitle">
                          Host devices failing the exact same Rulebook check across 2+ scans
                        </div>
                      </div>
                      <span className="badge badge-Medium">{repeatOffenders.length} Recurring</span>
                    </div>

                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Host IP</th>
                            <th>Hostname</th>
                            <th>Rule ID</th>
                            <th>Vulnerability</th>
                            <th>Worst Severity</th>
                            <th>Scans Failed</th>
                          </tr>
                        </thead>
                        <tbody>
                          {repeatOffenders.map((ro) => (
                            <tr
                              key={`${ro.ip}-${ro.rule_id}`}
                              className="clickable-row"
                              onClick={() => handleSelectHost(ro.ip)}
                            >
                              <td className="mono" style={{ fontWeight: 700 }}>{ro.ip}</td>
                              <td>{ro.hostname || '-'}</td>
                              <td className="mono">{ro.rule_id}</td>
                              <td>{ro.title}</td>
                              <td>
                                <span className={`badge badge-${ro.worst_severity}`}>
                                  {ro.worst_severity}
                                </span>
                              </td>
                              <td><strong>{ro.scans_failed}</strong> scans</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </>
            )}

            {/* ==================== TAB 2: TOPOLOGY & HOSTS ==================== */}
            {activeTab === 'topology' && (
              <>
                <div className="panel">
                  <div className="panel-header">
                    <div>
                      <h3 className="panel-title">
                        <NetworkIcon size={18} /> Interactive Network Risk Topology (Scan #{selectedScanId})
                      </h3>
                      <div className="panel-subtitle">
                        Click any of the 6 host nodes to inspect Nmap port observations, Rulebook evaluations, and mapped CVEs
                      </div>
                    </div>
                  </div>
                  <TopologyMap
                    topology={topology}
                    theme={theme}
                    onSelectHost={handleSelectHost}
                  />
                </div>

                <div className="panel">
                  <div className="panel-header">
                    <div>
                      <h3 className="panel-title">Host Devices Compliance &amp; Rulebook Coverage</h3>
                      <div className="panel-subtitle">
                        Compliance % = Passed / (Passed + Failed). Paired with Rulebook Coverage % for honest reporting.
                      </div>
                    </div>
                  </div>

                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Host IP</th>
                          <th>Hostname</th>
                          <th>State</th>
                          <th>Compliance %</th>
                          <th>Rulebook Coverage %</th>
                          <th>Passed</th>
                          <th>Failed</th>
                          <th>Unscanned Ports</th>
                          <th>Inspect</th>
                        </tr>
                      </thead>
                      <tbody>
                        {devices.map((d) => (
                          <tr
                            key={d.ip}
                            className="clickable-row"
                            onClick={() => handleSelectHost(d.ip)}
                          >
                            <td className="mono" style={{ fontWeight: 700 }}>{d.ip}</td>
                            <td>{d.hostname || '-'}</td>
                            <td>
                              <span className={`badge ${d.is_reachable ? 'badge-Clean' : 'badge-Not'}`}>
                                {d.is_reachable ? 'Online' : 'Offline'}
                              </span>
                            </td>
                            <td>
                              <div className="metric-pair">
                                <strong>
                                  {d.compliance_pct !== null ? `${d.compliance_pct}%` : 'N/A (0 eval)'}
                                </strong>
                                <div className="progress-track">
                                  <div
                                    className="progress-fill"
                                    style={{
                                      width: `${d.compliance_pct || 0}%`,
                                      background:
                                        d.compliance_pct === null
                                          ? 'transparent'
                                          : d.compliance_pct >= 80
                                          ? 'var(--status-passed)'
                                          : d.compliance_pct >= 50
                                          ? 'var(--sev-medium)'
                                          : 'var(--sev-critical)',
                                    }}
                                  />
                                </div>
                              </div>
                            </td>
                            <td>
                              <div className="metric-pair">
                                <span>
                                  <strong>{d.coverage_pct ?? 0}%</strong> ({d.evaluated}/{rules.length || 17} rules)
                                </span>
                                <div className="progress-track">
                                  <div
                                    className="progress-fill"
                                    style={{
                                      width: `${d.coverage_pct || 0}%`,
                                      background: 'var(--accent)',
                                    }}
                                  />
                                </div>
                              </div>
                            </td>
                            <td style={{ color: 'var(--status-passed)', fontWeight: 600 }}>{d.passed}</td>
                            <td style={{ color: d.failed > 0 ? 'var(--sev-critical)' : 'inherit', fontWeight: 700 }}>
                              {d.failed}
                            </td>
                            <td style={{ color: 'var(--text-secondary)' }}>{d.not_checked}</td>
                            <td>
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleSelectHost(d.ip);
                                }}
                              >
                                Ports &amp; Rules
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </>
            )}

            {/* ==================== TAB 3: FAILED FINDINGS ==================== */}
            {activeTab === 'findings' && (
              <div className="panel">
                <div className="panel-header">
                  <div>
                    <h3 className="panel-title">
                      <AlertOctagon size={18} /> Failed Findings &amp; CVE Mapping ({visibleFindings.length})
                    </h3>
                    <div className="panel-subtitle">
                      Click any finding row to open full Why-It-Failed root cause, MSRC CVE link, and remediation
                    </div>
                  </div>

                  <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
                    <select
                      className="select-input"
                      value={severityFilter}
                      onChange={(e) => setSeverityFilter(e.target.value)}
                    >
                      <option value="">All Severities</option>
                      <option value="Critical">Critical</option>
                      <option value="High">High</option>
                      <option value="Medium">Medium</option>
                      <option value="Low">Low</option>
                    </select>

                    <select
                      className="select-input mono"
                      value={ipFilter}
                      onChange={(e) => setIpFilter(e.target.value)}
                    >
                      <option value="">All 6 Host Devices</option>
                      {hostIpChoices.map((h) => (
                        <option key={h.value} value={h.value}>
                          {h.label}
                        </option>
                      ))}
                    </select>

                    {ruleIdFilter && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setRuleIdFilter('')}
                      >
                        Rule: {ruleIdFilter} ×
                      </button>
                    )}
                  </div>
                </div>

                {visibleFindings.length > 0 ? (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Severity</th>
                          <th>Host IP</th>
                          <th>Rule &amp; Port</th>
                          <th>Vulnerability &amp; Why It Failed</th>
                          <th>Mapped CVE (`cve_rules.csv`)</th>
                          <th>Remediation</th>
                          <th>Inspect</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visibleFindings.map((f, idx) => {
                          const rowKey = `${f.ip}-${f.rule_id}-${idx}`;
                          return (
                            <tr
                              key={rowKey}
                              className="clickable-row"
                              onClick={() => setSelectedFinding(f)}
                            >
                              <td>
                                <span className={`badge badge-${f.severity}`}>{f.severity}</span>
                              </td>
                              <td>
                                <button
                                  type="button"
                                  className="btn btn-sm mono"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleSelectHost(f.ip);
                                  }}
                                >
                                  {f.ip}
                                </button>
                                {f.hostname && (
                                  <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', marginTop: 3 }}>
                                    {f.hostname}
                                  </div>
                                )}
                              </td>
                              <td className="mono">
                                <div style={{ fontWeight: 700 }}>{f.rule_id}</div>
                                {f.port && (
                                  <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                                    TCP/{f.port}
                                  </div>
                                )}
                              </td>
                              <td>
                                <strong>{f.title}</strong>
                                <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: 4 }}>
                                  {f.why_failed}
                                </div>
                              </td>
                              <td>
                                {f.cves && f.cves.length > 0 ? (
                                  f.cves.map((c) => (
                                    <div key={c.cve_id} style={{ marginBottom: 4 }}>
                                      <span className="badge badge-Low mono">
                                        {c.cve_id} · CVSS {c.cvss_score}
                                      </span>
                                      <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', marginTop: 2 }}>
                                        {c.title}
                                      </div>
                                    </div>
                                  ))
                                ) : (
                                  <span style={{ color: 'var(--text-muted)' }}>-</span>
                                )}
                              </td>
                              <td onClick={(e) => e.stopPropagation()}>
                                {f.remediation ? (
                                  <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.45rem' }}>
                                    <code className="mono" style={{ fontSize: '0.76rem', wordBreak: 'break-word' }}>
                                      {f.remediation}
                                    </code>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      onClick={() => handleCopy(rowKey, f.remediation)}
                                      title="Copy remediation"
                                    >
                                      {copiedKey === rowKey ? <Check size={13} /> : <Copy size={13} />}
                                    </button>
                                  </div>
                                ) : (
                                  '-'
                                )}
                              </td>
                              <td>
                                <button
                                  type="button"
                                  className="btn btn-primary btn-sm"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setSelectedFinding(f);
                                  }}
                                >
                                  <Eye size={13} /> Details
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div style={{ padding: '2.5rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                    No failed findings match the selected filters.
                  </div>
                )}
              </div>
            )}

            {/* ==================== TAB 4: RULEBOOK & CVE MAPPING ==================== */}
            {activeTab === 'rules' && (
              <>
                {/* Live Rulebook Mapping Proof Banner */}
                {ruleMapping && (
                  <div
                    style={{
                      padding: '1rem 1.25rem',
                      borderRadius: 10,
                      border: '1px solid var(--status-passed)',
                      background: 'var(--status-passed-bg)',
                      marginBottom: '1.25rem',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: '0.75rem',
                    }}
                  >
                    <div>
                      <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 7, color: 'var(--status-passed-text)' }}>
                        <CheckCircle2 size={17} />
                        {ruleMapping.verified_100_pct_mapped
                          ? `VERIFIED: Scan #${selectedScanId} is 100% Mapped to the Active Nmap Rulebook`
                          : `Rulebook Mapping Check for Scan #${selectedScanId}`}
                      </strong>
                      <div style={{ fontSize: '0.81rem', color: 'var(--text-secondary)', marginTop: 3 }}>
                        {ruleMapping.enabled_rules}/{ruleMapping.total_rules} Rules Enabled ·{' '}
                        {ruleMapping.disabled_rules} Disabled ·{' '}
                        {ruleMapping.total_check_results_in_scan} Check Evaluations Stored ·{' '}
                        {ruleMapping.orphan_results_count} Unmapped Results ·{' '}
                        {ruleMapping.cve_catalog?.length || 0} Curated CVE Rules Active
                      </div>
                    </div>
                    <span className="badge badge-Clean">100% SQLite FK Enforced</span>
                  </div>
                )}

                {/* Nmap Rulebook Table with Live Scan #X Telemetry */}
                <div className="panel">
                  <div className="panel-header">
                    <div>
                      <h3 className="panel-title">
                        <BookOpen size={18} /> Active Nmap Vulnerability Rulebook ({rules.length} Rules)
                      </h3>
                      <div className="panel-subtitle">
                        Every scan reads these enabled rules from SQLite (`rules` table) and maps open TCP ports to findings &amp; CVEs
                      </div>
                    </div>
                  </div>

                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Rule ID</th>
                          <th>Port</th>
                          <th>State</th>
                          <th>Severity</th>
                          <th>Vulnerability Title &amp; Check Formula</th>
                          <th>Mapped CVE</th>
                          <th>Scan #{selectedScanId} Outcome</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(ruleMapping?.rules_breakdown || rules).map((r) => (
                          <tr key={r.rule_id}>
                            <td className="mono" style={{ fontWeight: 700 }}>{r.rule_id}</td>
                            <td className="mono">TCP/{r.port_spec || r.port || '-'}</td>
                            <td>
                              <span className="badge badge-Clean">Enabled</span>
                            </td>
                            <td>
                              <span className={`badge badge-${r.default_severity}`}>
                                {r.default_severity}
                              </span>
                            </td>
                            <td>
                              <strong>{r.title}</strong>
                              {r.check_description && (
                                <div className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: 3 }}>
                                  {r.check_description}
                                </div>
                              )}
                            </td>
                            <td>
                              {r.mapped_cves && r.mapped_cves.length > 0 ? (
                                r.mapped_cves.map((c) => (
                                  <span key={c.cve_id} className="badge badge-Low mono">
                                    {c.cve_id}
                                  </span>
                                ))
                              ) : (
                                '-'
                              )}
                            </td>
                            <td>
                              {r.passed_count !== undefined ? (
                                <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                                  {r.failed_count > 0 && (
                                    <button
                                      type="button"
                                      className="badge badge-Critical"
                                      style={{ cursor: 'pointer' }}
                                      onClick={() => {
                                        setRuleIdFilter(r.rule_id);
                                        setActiveTab('findings');
                                      }}
                                      title="Click to inspect failed hosts for this rule"
                                    >
                                      {r.failed_count} Failed →
                                    </button>
                                  )}
                                  {r.passed_count > 0 && (
                                    <span className="badge badge-Clean">{r.passed_count} Passed</span>
                                  )}
                                  {r.not_checked_count > 0 && (
                                    <span className="badge badge-Partially">
                                      {r.not_checked_count} Unscanned Port
                                    </span>
                                  )}
                                </div>
                              ) : (
                                '-'
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* 3 Curated GitHub CVE Rules Table (from win_checks_module/cve_rules.csv) */}
                {ruleMapping?.cve_catalog && (
                  <div className="panel">
                    <div className="panel-header">
                      <div>
                        <h3 className="panel-title">
                          Curated CVE Vulnerability Rules (`cve_rules.csv` — 3 Rules)
                        </h3>
                        <div className="panel-subtitle">
                          Loaded into SQLite `cve_cache` and automatically linked via `check_result_cves` whenever mapped Nmap findings fail
                        </div>
                      </div>
                    </div>

                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>CVE ID</th>
                            <th>CVSS / Severity</th>
                            <th>Title &amp; Vulnerability Description</th>
                            <th>Mapped Nmap Rules</th>
                            <th>Failed Hits (Scan #{selectedScanId})</th>
                            <th>Advisory</th>
                          </tr>
                        </thead>
                        <tbody>
                          {ruleMapping.cve_catalog.map((c) => (
                            <tr key={c.cve_id}>
                              <td className="mono" style={{ fontWeight: 700, color: 'var(--accent)' }}>
                                {c.cve_id}
                              </td>
                              <td>
                                <span className={`badge badge-${c.project_severity || 'High'}`}>
                                  {c.project_severity || 'High'} · CVSS {c.cvss_score}
                                </span>
                              </td>
                              <td>
                                <strong>{c.title}</strong>
                                <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: 3 }}>
                                  {c.description}
                                </div>
                                {c.affected_software && (
                                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: 3 }}>
                                    Affected: {c.affected_software}
                                  </div>
                                )}
                              </td>
                              <td>
                                <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                                  {(c.mapped_rule_ids || []).map((rid) => (
                                    <span key={rid} className="badge badge-Partially mono">
                                      {rid}
                                    </span>
                                  ))}
                                </div>
                              </td>
                              <td>
                                <strong style={{ color: c.failed_findings_in_scan > 0 ? 'var(--sev-critical)' : 'var(--text-secondary)' }}>
                                  {c.failed_findings_in_scan} finding(s)
                                </strong>
                              </td>
                              <td>
                                {c.source_url ? (
                                  <a
                                    href={c.source_url}
                                    target="_blank"
                                    rel="noreferrer"
                                    className="btn btn-sm"
                                  >
                                    <ExternalLink size={13} /> MSRC
                                  </a>
                                ) : (
                                  '-'
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </>
            )}

            {/* ==================== TAB 5: COMPARE SCANS ==================== */}
            {activeTab === 'compare' && (
              <div className="panel">
                <div className="panel-header">
                  <div>
                    <h3 className="panel-title">
                      <GitCompare size={18} /> Honest Scan-to-Scan Comparison
                    </h3>
                    <div className="panel-subtitle">
                      A finding is marked Fixed ONLY if its port is verified closed in the newer scan. Unscanned ports show as Not Verified.
                    </div>
                  </div>

                  <div style={{ display: 'flex', gap: '0.6rem', alignItems: 'center', flexWrap: 'wrap' }}>
                    <span style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>Baseline:</span>
                    <select
                      className="select-input"
                      value={compareOldId}
                      onChange={(e) => setCompareOldId(e.target.value)}
                    >
                      <option value="">Auto (Previous)</option>
                      {scans.map((s) => (
                        <option key={s.id} value={s.id}>
                          Scan #{s.id} ({s.scope})
                        </option>
                      ))}
                    </select>

                    <span style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>Target:</span>
                    <select
                      className="select-input"
                      value={compareNewId}
                      onChange={(e) => setCompareNewId(e.target.value)}
                    >
                      <option value="">Latest Scan</option>
                      {scans.map((s) => (
                        <option key={s.id} value={s.id}>
                          Scan #{s.id} ({s.scope})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {!comparison?.available ? (
                  <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                    Run one more scan (e.g. with a different TCP Port profile) to compare two scans side-by-side!
                  </div>
                ) : (
                  <>
                    <div className="kpi-grid" style={{ marginBottom: '1.25rem' }}>
                      <div className="kpi-card">
                        <div className="kpi-label">New Findings</div>
                        <div className="kpi-value" style={{ color: 'var(--sev-critical)' }}>
                          {comparison.diff.new.length}
                        </div>
                        <div className="kpi-sub">Failed now; passed/absent before</div>
                      </div>
                      <div className="kpi-card">
                        <div className="kpi-label">Verified Fixed</div>
                        <div className="kpi-value" style={{ color: 'var(--status-passed)' }}>
                          {comparison.diff.fixed.length}
                        </div>
                        <div className="kpi-sub">Failed before; verified closed now</div>
                      </div>
                      <div className="kpi-card">
                        <div className="kpi-label">Unchanged</div>
                        <div className="kpi-value" style={{ color: 'var(--sev-high)' }}>
                          {comparison.diff.unchanged.length}
                        </div>
                        <div className="kpi-sub">Failed in both scans</div>
                      </div>
                      <div className="kpi-card">
                        <div className="kpi-label">Not Verified</div>
                        <div className="kpi-value" style={{ color: 'var(--text-secondary)' }}>
                          {comparison.diff.not_verified.length}
                        </div>
                        <div className="kpi-sub">Failed before; port not scanned now</div>
                      </div>
                    </div>

                    {['new', 'fixed', 'unchanged', 'not_verified', 'newly_checked'].map((bucket) => {
                      const items = comparison.diff[bucket] || [];
                      if (items.length === 0) return null;
                      return (
                        <div key={bucket} style={{ marginBottom: '1.1rem' }}>
                          <h4 style={{ textTransform: 'uppercase', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                            {bucket.replace('_', ' ')} ({items.length})
                          </h4>
                          <div className="table-wrap">
                            <table className="data-table">
                              <thead>
                                <tr>
                                  <th>IP</th>
                                  <th>Rule ID</th>
                                  <th>Vulnerability</th>
                                  <th>Severity</th>
                                  <th>Observed</th>
                                </tr>
                              </thead>
                              <tbody>
                                {items.map((it, idx) => (
                                  <tr key={`${bucket}-${it.ip}-${it.rule_id}-${idx}`}>
                                    <td className="mono">{it.ip}</td>
                                    <td className="mono">{it.rule_id}</td>
                                    <td>{it.title}</td>
                                    <td>
                                      {it.severity && <span className={`badge badge-${it.severity}`}>{it.severity}</span>}
                                    </td>
                                    <td className="mono">{it.observed_value || '-'}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      );
                    })}
                  </>
                )}
              </div>
            )}

            {/* ==================== TAB 6: REPORTS & LOGS ==================== */}
            {activeTab === 'reports' && (
              <>
                <div className="panel">
                  <div className="panel-header">
                    <div>
                      <h3 className="panel-title">
                        <FileText size={18} /> Export Scan #{selectedScanId} Audit Reports
                      </h3>
                      <div className="panel-subtitle">
                        Includes mapped CVEs, Why-It-Failed root cause, and remediation steps
                      </div>
                    </div>
                  </div>

                  <div className="kpi-grid" style={{ marginBottom: 0 }}>
                    <div className="kpi-card">
                      <div className="kpi-label">Executive HTML Report</div>
                      <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', margin: '0.6rem 0 1rem' }}>
                        Standalone printable security report with summary cards, host compliance, and CVE-mapped findings.
                      </p>
                      <a
                        className="btn btn-primary btn-sm"
                        href={api.getReportUrl(selectedScanId, 'html')}
                        target="_blank"
                        rel="noreferrer"
                      >
                        <ExternalLink size={14} /> Open HTML Report
                      </a>
                    </div>

                    <div className="kpi-card">
                      <div className="kpi-label">CSV Findings Export</div>
                      <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', margin: '0.6rem 0 1rem' }}>
                        Spreadsheet-ready tabular export of failed findings, mapped CVEs, Why-It-Failed, and remediations.
                      </p>
                      <a
                        className="btn btn-sm"
                        href={api.getReportUrl(selectedScanId, 'csv')}
                        download={`scan_${selectedScanId}_report.csv`}
                      >
                        <Download size={14} /> Download CSV
                      </a>
                    </div>

                    <div className="kpi-card">
                      <div className="kpi-label">Raw JSON Bundle</div>
                      <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', margin: '0.6rem 0 1rem' }}>
                        Complete machine-readable JSON snapshot containing summary, hosts, CVE findings, and logs.
                      </p>
                      <a
                        className="btn btn-sm"
                        href={api.getReportUrl(selectedScanId, 'json')}
                        target="_blank"
                        rel="noreferrer"
                      >
                        <Download size={14} /> View / Save JSON
                      </a>
                    </div>
                  </div>
                </div>

                <div className="panel">
                  <div className="panel-header">
                    <div>
                      <h3 className="panel-title">
                        <Terminal size={18} /> Scan #{selectedScanId} Execution Log ({scanLogs.length} events)
                      </h3>
                      <div className="panel-subtitle">
                        Audit trail of Nmap port probes, Rulebook evaluations, and CVE mappings
                      </div>
                    </div>
                  </div>

                  <div className="log-box mono">
                    {scanLogs.length > 0 ? (
                      scanLogs.map((l, idx) => (
                        <div key={idx} className="log-line">
                          <span style={{ color: '#64748b' }}>[{l.logged_at}]</span>{' '}
                          <span
                            style={{
                              color:
                                l.level === 'error'
                                  ? '#ef4444'
                                  : l.level === 'warning'
                                  ? '#eab308'
                                  : '#38bdf8',
                              fontWeight: 700,
                            }}
                          >
                            {l.level.toUpperCase()}
                          </span>{' '}
                          {l.host_ip && <span style={{ color: '#a78bfa' }}>({l.host_ip}) </span>}
                          <span>{l.message}</span>
                        </div>
                      ))
                    ) : (
                      <div style={{ color: '#94a3b8' }}>No log entries recorded for this scan.</div>
                    )}
                  </div>
                </div>
              </>
            )}
          </>
        )}
      </main>

      {/* Launch Scan Modal */}
      <ScanModal
        isOpen={scanModalOpen}
        onClose={() => setScanModalOpen(false)}
        onSubmit={handleStartScan}
        isSubmitting={submittingScan}
      />

      {/* Failed Finding Why-It-Failed + CVE Inspector Modal */}
      <FindingModal
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onInspectHost={handleSelectHost}
      />

      {/* Slide-over Host Inspector Drawer */}
      {(inspectIp || loadingHost) && (
        <HostDrawer
          details={hostDetails}
          complianceRow={inspectedComplianceRow}
          loading={loadingHost}
          onClose={() => {
            setInspectIp(null);
            setHostDetails(null);
          }}
        />
      )}
    </div>
  );
}
