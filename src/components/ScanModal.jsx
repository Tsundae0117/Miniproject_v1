import React, { useState } from 'react';
import { ShieldAlert, Play, X, CheckCircle2 } from 'lucide-react';

export const AUTHORIZED_HOST_OPTIONS = [
  { label: 'All 6 Host Devices (127.0.0.1-6)', value: '127.0.0.1-6' },
  { label: 'Host 1 — 127.0.0.1 (localhost)', value: '127.0.0.1' },
  { label: 'Host 2 — 127.0.0.2 (HOST-02)', value: '127.0.0.2' },
  { label: 'Host 3 — 127.0.0.3 (HOST-03)', value: '127.0.0.3' },
  { label: 'Host 4 — 127.0.0.4 (HOST-04)', value: '127.0.0.4' },
  { label: 'Host 5 — 127.0.0.5 (HOST-05)', value: '127.0.0.5' },
  { label: 'Host 6 — 127.0.0.6 (HOST-06)', value: '127.0.0.6' },
];

export const PORT_PROFILE_OPTIONS = [
  {
    label: 'All 17 Rulebook Vulnerability Ports (21,23,80,88,135,139,389,443,445,636,1433,3389,5900,5985,5986)',
    value: '21,23,80,88,135,139,389,443,445,636,1433,3389,5900,5985,5986',
    rules: 'Evaluates all 17/17 Nmap Rulebook rules (100% Rulebook Coverage)',
  },
  {
    label: 'Windows Lab Baseline 11 Ports (80,88,135,139,389,443,445,636,3389,5985,5986)',
    value: '80,88,135,139,389,443,445,636,3389,5985,5986',
    rules: 'Evaluates 13/17 rules (FW-001, SMB-001, UAC-001, PWD-001, LOCK-001, UPD-001, ACC-001, RDP-001, EXP-*)',
  },
  {
    label: 'Critical & High Exposure Ports (23,135,139,443,445,1433,3389,5900,5985,5986)',
    value: '23,135,139,443,445,1433,3389,5900,5985,5986',
    rules: 'Evaluates Critical/High rules (EXP-TELNET-23, FW-001, SMB-001, UAC-001, EXP-SMB-445, EXP-RPC-135, RDP-001)',
  },
  {
    label: 'SMB, NetBIOS & Guest Share Surface (139,445,443)',
    value: '139,445,443',
    rules: 'Evaluates EXP-SMB-445, EXP-NETBIOS-139, SMB-001, ACC-001, FW-001',
  },
  {
    label: 'RPC, Firewall & Admin Elevation Ports (135,445,5985,5986)',
    value: '135,445,5985,5986',
    rules: 'Evaluates EXP-RPC-135, EXP-WINRM-5985, FW-001, UAC-001, LOCK-001 (CVE-2024-43572)',
  },
  {
    label: 'Authentication & Password Spraying Ports (88,389,636)',
    value: '88,389,636',
    rules: 'Evaluates PWD-001, EXP-LDAP-389, UPD-001 (CVE-2024-43573)',
  },
  {
    label: 'Remote Desktop & Login Brute-Force Ports (3389,5900,5985,5986)',
    value: '3389,5900,5985,5986',
    rules: 'Evaluates RDP-001, EXP-VNC-5900, LOCK-001 (CVE-2024-43582)',
  },
  {
    label: 'Legacy Plaintext & Database Ports (21,23,1433)',
    value: '21,23,1433',
    rules: 'Evaluates EXP-FTP-21, EXP-TELNET-23, EXP-MSSQL-1433',
  },
];

export default function ScanModal({ isOpen, onClose, onSubmit, isSubmitting }) {
  const [scope, setScope] = useState(AUTHORIZED_HOST_OPTIONS[0].value);
  const [ports, setPorts] = useState(PORT_PROFILE_OPTIONS[0].value);
  const [authorized, setAuthorized] = useState(false);
  const [startedBy, setStartedBy] = useState('admin');
  const [notes, setNotes] = useState('');
  const [formError, setFormError] = useState('');

  if (!isOpen) return null;

  const selectedPortProfile =
    PORT_PROFILE_OPTIONS.find((p) => p.value === ports) || PORT_PROFILE_OPTIONS[0];

  const handleSubmit = async (e) => {
    e.preventDefault();
    setFormError('');

    if (!ports) {
      setFormError('Please select a TCP Port profile to scan.');
      return;
    }

    if (!authorized) {
      setFormError('You must confirm explicit authorization before initiating a scan.');
      return;
    }

    const payload = {
      scope,
      ports,
      authorization_confirmed: true,
      started_by: startedBy.trim() || 'admin',
      notes: notes.trim() || `Ports: ${ports}`,
    };

    try {
      await onSubmit(payload);
    } catch (err) {
      setFormError(err.message || 'Failed to start scan.');
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="panel-header" style={{ marginBottom: '1.1rem' }}>
          <div>
            <h2 className="panel-title" style={{ fontSize: '1.15rem' }}>
              <Play size={18} /> Launch Rulebook-Driven Nmap Scan
            </h2>
            <div className="panel-subtitle">
              Agent-less Nmap TCP vulnerability detection mapped strictly to the Rulebook &amp; CVEs
            </div>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        {formError && (
          <div
            className="error-banner"
            style={{ marginBottom: '1rem', padding: '0.65rem 0.9rem', fontSize: '0.84rem' }}
          >
            <span>{formError}</span>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          {/* Required Host Scope Dropdown (Restricted strictly to the 6 Host Devices) */}
          <div className="form-group">
            <label className="form-label">Target Host Device(s) *</label>
            <select
              className="select-input mono"
              style={{ width: '100%' }}
              value={scope}
              onChange={(e) => setScope(e.target.value)}
              required
            >
              {AUTHORIZED_HOST_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <div className="form-hint">
              Restricted strictly to the 6 authorized lab host devices (`127.0.0.1` – `127.0.0.6`).
            </div>
          </div>

          {/* Required TCP Port Dropdown (Mapped to Rulebook) */}
          <div className="form-group">
            <label className="form-label">TCP Ports to Scan (Required) *</label>
            <select
              className="select-input"
              style={{ width: '100%' }}
              value={ports}
              onChange={(e) => setPorts(e.target.value)}
              required
            >
              {PORT_PROFILE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <div
              style={{
                marginTop: '0.5rem',
                padding: '0.55rem 0.75rem',
                borderRadius: 8,
                background: 'var(--bg-elevated)',
                border: '1px solid var(--border)',
                fontSize: '0.79rem',
                display: 'flex',
                alignItems: 'center',
                gap: '0.45rem',
                color: 'var(--accent)',
              }}
            >
              <CheckCircle2 size={15} />
              <span>
                <strong>Rulebook Mapping:</strong> {selectedPortProfile.rules}
              </span>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
            <div className="form-group">
              <label className="form-label">Operator Label</label>
              <input
                type="text"
                className="text-input"
                style={{ width: '100%' }}
                value={startedBy}
                onChange={(e) => setStartedBy(e.target.value)}
                placeholder="admin"
              />
            </div>

            <div className="form-group">
              <label className="form-label">Scan Notes (Optional)</label>
              <input
                type="text"
                className="text-input"
                style={{ width: '100%' }}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="e.g., Full 10-rule Nmap port audit"
              />
            </div>
          </div>

          {/* Mandatory Authorization Guardrail */}
          <div
            style={{
              padding: '0.85rem',
              borderRadius: 8,
              border: authorized ? '1px solid var(--status-passed)' : '1px solid var(--sev-medium)',
              background: authorized ? 'var(--status-passed-bg)' : 'var(--sev-medium-bg)',
              marginBottom: '1.25rem',
            }}
          >
            <label
              style={{
                display: 'flex',
                alignItems: 'flex-start',
                gap: '0.6rem',
                cursor: 'pointer',
                fontSize: '0.84rem',
              }}
            >
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
                style={{ marginTop: 3 }}
              />
              <span>
                <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                  <ShieldAlert size={14} /> Explicit Authorization Confirmation:
                </strong>{' '}
                I confirm permission to scan the selected host device(s) across TCP ports{' '}
                <span className="mono">[{ports}]</span>.
              </span>
            </label>
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.65rem' }}>
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={isSubmitting}>
              <Play size={15} /> {isSubmitting ? 'Scanning...' : 'Run Nmap Scan'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
