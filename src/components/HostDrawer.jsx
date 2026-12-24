import React from 'react';
import { X, Server, ShieldCheck, AlertTriangle, HelpCircle, Terminal, ExternalLink } from 'lucide-react';

export default function HostDrawer({ details, complianceRow, onClose, loading }) {
  if (!details && !loading) return null;

  const host = details?.host || {};
  const ports = details?.ports || [];
  const results = details?.results || [];
  const openPortsCount = ports.filter((p) => p.state === 'open').length;

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div className="panel-header">
          <div>
            <h2 className="panel-title" style={{ fontSize: '1.2rem' }}>
              <Server size={19} /> {host.ip || 'Loading Host...'}
              {host.hostname && (
                <span style={{ fontWeight: 500, color: 'var(--text-secondary)', fontSize: '0.95rem' }}>
                  ({host.hostname})
                </span>
              )}
            </h2>
            <div className="panel-subtitle">
              Nmap TCP Port Observations &amp; Rulebook Vulnerability Evaluations
            </div>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            <X size={16} /> Close
          </button>
        </div>

        {loading ? (
          <div style={{ padding: '3rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
            Fetching host Nmap observations and Rulebook evaluations from SQLite...
          </div>
        ) : (
          <>
            {/* Host Metadata Summary (Nmap-only, zero WinRM clutter) */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(155px, 1fr))',
                gap: '0.75rem',
                marginBottom: '1.25rem',
              }}
            >
              <div className="kpi-card" style={{ padding: '0.85rem' }}>
                <div className="kpi-label">Host Reachability</div>
                <div style={{ marginTop: 6 }}>
                  <span className={`badge ${host.is_reachable ? 'badge-Clean' : 'badge-Not'}`}>
                    {host.is_reachable ? 'Reachable (Up)' : 'Unreachable'}
                  </span>
                </div>
                <div className="kpi-sub mono">{host.discovery_method || 'nmap'}</div>
              </div>

              <div className="kpi-card" style={{ padding: '0.85rem' }}>
                <div className="kpi-label">Probed TCP Ports</div>
                <div style={{ fontWeight: 700, fontSize: '1.1rem', marginTop: 6 }}>
                  {openPortsCount} open / {ports.length} probed
                </div>
                <div className="kpi-sub">Nmap TCP Connect (`-sT`)</div>
              </div>

              {complianceRow && (
                <div className="kpi-card" style={{ padding: '0.85rem' }}>
                  <div className="kpi-label">Compliance / Coverage</div>
                  <div style={{ fontWeight: 700, fontSize: '1.05rem', marginTop: 6 }}>
                    {complianceRow.compliance_pct !== null ? `${complianceRow.compliance_pct}%` : 'N/A'}
                  </div>
                  <div className="kpi-sub">
                    Rulebook Coverage: <strong>{complianceRow.coverage_pct ?? 0}%</strong> ({complianceRow.not_checked} unchecked)
                  </div>
                </div>
              )}
            </div>

            {/* Probed Ports Table */}
            <div className="panel" style={{ padding: '1rem' }}>
              <div className="panel-header" style={{ marginBottom: '0.65rem' }}>
                <div>
                  <h3 className="panel-title" style={{ fontSize: '0.95rem' }}>
                    Nmap Port Observations ({ports.length})
                  </h3>
                  <div className="panel-subtitle">
                    Open ports are recorded as observations; Rulebook checks below determine pass/fail findings.
                  </div>
                </div>
              </div>
              {ports.length > 0 ? (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Port</th>
                        <th>State</th>
                        <th>Detected Service</th>
                      </tr>
                    </thead>
                    <tbody>
                      {ports.map((p) => (
                        <tr key={`${p.protocol}-${p.port}`}>
                          <td className="mono">
                            {p.protocol.toUpperCase()}/{p.port}
                          </td>
                          <td>
                            <span
                              className={`badge ${
                                p.state === 'open'
                                  ? 'badge-High'
                                  : p.state === 'closed'
                                  ? 'badge-Clean'
                                  : 'badge-Partially'
                              }`}
                            >
                              {p.state}
                            </span>
                          </td>
                          <td className="mono">{p.service_name || '-'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div style={{ fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                  No port observations recorded for this host.
                </div>
              )}
            </div>

            {/* Rulebook Evaluations */}
            <div className="panel" style={{ padding: '1rem', marginBottom: 0 }}>
              <div className="panel-header" style={{ marginBottom: '0.65rem' }}>
                <div>
                  <h3 className="panel-title" style={{ fontSize: '0.95rem' }}>
                    Rulebook Check Results ({results.length} Active Rules)
                  </h3>
                  <div className="panel-subtitle">
                    Failed rules include Why-It-Failed analysis and mapped CVE intelligence.
                  </div>
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                {results.map((r) => (
                  <div
                    key={r.rule_id}
                    style={{
                      padding: '0.85rem',
                      borderRadius: 8,
                      border: r.status === 'failed' ? '1px solid var(--sev-critical)' : '1px solid var(--border)',
                      background: 'var(--bg-elevated)',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem', flexWrap: 'wrap' }}>
                      <div>
                        <span className="mono" style={{ fontWeight: 700, fontSize: '0.82rem', marginRight: 8 }}>
                          {r.rule_id}
                        </span>
                        <strong style={{ fontSize: '0.88rem' }}>{r.title}</strong>
                      </div>
                      <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center', flexWrap: 'wrap' }}>
                        {r.cves &&
                          r.cves.map((c) => (
                            <span key={c.cve_id} className="badge badge-Low mono">
                              {c.cve_id} (CVSS {c.cvss_score})
                            </span>
                          ))}
                        {r.severity && <span className={`badge badge-${r.severity}`}>{r.severity}</span>}
                        <span className={`badge badge-${r.status}`}>
                          {r.status === 'passed' && <ShieldCheck size={12} />}
                          {r.status === 'failed' && <AlertTriangle size={12} />}
                          {r.status === 'not_checked' && <HelpCircle size={12} />}
                          {r.status}
                        </span>
                      </div>
                    </div>

                    <div style={{ marginTop: '0.5rem', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      {r.why_failed && (
                        <div style={{ color: 'var(--text-primary)', marginBottom: 6 }}>
                          <strong>Why Failed:</strong> {r.why_failed}
                        </div>
                      )}
                      {r.observed_value && (
                        <div>
                          <strong>Observed:</strong> <span className="mono">{r.observed_value}</span>
                        </div>
                      )}
                      {r.expected_value && (
                        <div>
                          <strong>Expected:</strong> <span className="mono">{r.expected_value}</span>
                        </div>
                      )}
                      {r.reason_not_checked && (
                        <div>
                          <strong>Reason Not Checked:</strong> {r.reason_not_checked}
                        </div>
                      )}
                      {r.cves && r.cves.length > 0 && (
                        <div style={{ marginTop: 6 }}>
                          {r.cves.map((c) => (
                            <div key={c.cve_id} style={{ fontSize: '0.78rem', color: 'var(--accent)' }}>
                              <strong>{c.cve_id}:</strong> {c.description}{' '}
                              {c.source_url && (
                                <a href={c.source_url} target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>
                                  [MSRC <ExternalLink size={11} />]
                                </a>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                      {r.status === 'failed' && r.remediation && (
                        <div
                          style={{
                            marginTop: '0.45rem',
                            padding: '0.45rem 0.6rem',
                            borderRadius: 6,
                            background: 'var(--bg-surface)',
                            border: '1px solid var(--border)',
                            color: 'var(--text-primary)',
                          }}
                        >
                          <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                            <Terminal size={12} /> Remediation:
                          </strong>{' '}
                          <span className="mono">{r.remediation}</span>
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
