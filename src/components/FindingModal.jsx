import React from 'react';
import { X, AlertTriangle, ShieldAlert, ExternalLink, Terminal, CheckCircle2 } from 'lucide-react';

export default function FindingModal({ finding, onClose, onInspectHost }) {
  if (!finding) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" style={{ maxWidth: 680 }} onClick={(e) => e.stopPropagation()}>
        <div className="panel-header" style={{ marginBottom: '1rem' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: 4 }}>
              <span className={`badge badge-${finding.severity}`}>{finding.severity} Severity</span>
              <span className="badge badge-Partially mono">{finding.rule_id}</span>
              {finding.port && <span className="badge badge-Low mono">TCP/{finding.port}</span>}
            </div>
            <h2 className="panel-title" style={{ fontSize: '1.15rem', marginTop: 6 }}>
              <AlertTriangle size={18} color="var(--sev-critical)" /> {finding.title}
            </h2>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            <X size={16} /> Close
          </button>
        </div>

        {/* Target Host Box */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '0.75rem 1rem',
            borderRadius: 8,
            background: 'var(--bg-elevated)',
            border: '1px solid var(--border)',
            marginBottom: '1rem',
          }}
        >
          <div style={{ fontSize: '0.86rem' }}>
            <strong>Affected Host:</strong>{' '}
            <span className="mono" style={{ fontWeight: 700 }}>{finding.ip}</span>
            {finding.hostname && <span style={{ color: 'var(--text-secondary)' }}> ({finding.hostname})</span>}
            {finding.service_name && (
              <span style={{ marginLeft: 10, color: 'var(--text-secondary)' }}>
                · Service: <span className="mono">{finding.service_name}</span>
              </span>
            )}
          </div>
          {onInspectHost && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                const ip = finding.ip;
                onClose();
                onInspectHost(ip);
              }}
            >
              Inspect Host Ports &amp; Rules
            </button>
          )}
        </div>

        {/* WHY IT FAILED */}
        <div
          style={{
            padding: '0.95rem 1rem',
            borderRadius: 8,
            border: '1px solid var(--sev-critical)',
            background: 'var(--sev-critical-bg)',
            marginBottom: '1rem',
          }}
        >
          <div style={{ fontWeight: 700, fontSize: '0.84rem', marginBottom: 6, display: 'flex', alignItems: 'center', gap: 6 }}>
            <ShieldAlert size={15} /> Why This Check Failed (Rulebook Evaluation)
          </div>
          <div style={{ fontSize: '0.86rem', lineHeight: 1.55 }}>{finding.why_failed}</div>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: '1fr 1fr',
              gap: '0.75rem',
              marginTop: '0.75rem',
              paddingTop: '0.65rem',
              borderTop: '1px solid rgba(239, 68, 68, 0.3)',
              fontSize: '0.8rem',
            }}
          >
            <div>
              <strong>Nmap Observed:</strong>{' '}
              <span className="mono">{finding.observed_value || '-'}</span>
            </div>
            <div>
              <strong>Rulebook Expected:</strong>{' '}
              <span className="mono">{finding.expected_value || '-'}</span>
            </div>
          </div>
        </div>

        {/* MAPPED CVE RULES FROM GITHUB (cve_rules.csv) */}
        <div style={{ marginBottom: '1rem' }}>
          <div style={{ fontWeight: 700, fontSize: '0.86rem', marginBottom: '0.5rem' }}>
            Mapped CVE Vulnerability Intelligence ({finding.cves?.length || 0})
          </div>
          {finding.cves && finding.cves.length > 0 ? (
            finding.cves.map((cve) => (
              <div
                key={cve.cve_id}
                style={{
                  padding: '0.9rem 1rem',
                  borderRadius: 8,
                  border: '1px solid var(--border-strong)',
                  background: 'var(--bg-elevated)',
                  marginBottom: '0.5rem',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                  <strong className="mono" style={{ fontSize: '0.92rem', color: 'var(--accent)' }}>
                    {cve.cve_id}: {cve.title}
                  </strong>
                  <div style={{ display: 'flex', gap: 6 }}>
                    {cve.cvss_score != null && (
                      <span className="badge badge-High">CVSS {cve.cvss_score}</span>
                    )}
                    {cve.project_severity && (
                      <span className={`badge badge-${cve.project_severity}`}>
                        {cve.project_severity}
                      </span>
                    )}
                  </div>
                </div>
                <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', margin: '0.5rem 0' }}>
                  {cve.description}
                </p>
                {cve.affected_software && (
                  <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: 6 }}>
                    <strong>Affected Systems:</strong> {cve.affected_software}
                    {cve.fixed_in && <span> · Fixed builds: <span className="mono">{cve.fixed_in}</span></span>}
                  </div>
                )}
                {cve.source_url && (
                  <a
                    href={cve.source_url}
                    target="_blank"
                    rel="noreferrer"
                    className="btn btn-sm"
                    style={{ marginTop: 4 }}
                  >
                    <ExternalLink size={13} /> Official Microsoft MSRC Advisory ({cve.cve_id})
                  </a>
                )}
              </div>
            ))
          ) : (
            <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
              Direct network port-exposure rule (no separate CVE attached).
            </div>
          )}
        </div>

        {/* REMEDIATION */}
        {finding.remediation && (
          <div
            style={{
              padding: '0.85rem 1rem',
              borderRadius: 8,
              background: 'var(--bg-elevated)',
              border: '1px solid var(--border)',
              fontSize: '0.83rem',
            }}
          >
            <div style={{ fontWeight: 700, marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
              <Terminal size={14} /> Recommended Remediation
            </div>
            <div className="mono" style={{ fontSize: '0.8rem', lineHeight: 1.5 }}>
              {finding.remediation}
            </div>
          </div>
        )}

        <div style={{ marginTop: '1rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span style={{ fontSize: '0.76rem', color: 'var(--text-muted)', display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <CheckCircle2 size={13} color="var(--status-passed)" /> Verified via SQLite Rulebook Foreign Key (`{finding.rule_id}`)
          </span>
          <button type="button" className="btn btn-primary btn-sm" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
