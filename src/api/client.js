const DEFAULT_DIRECT_BACKEND = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000';

let activeBaseUrl = DEFAULT_DIRECT_BACKEND;

export function getActiveApiBaseUrl() {
  return activeBaseUrl;
}

async function request(path, options = {}) {
  const candidates = [activeBaseUrl, ''];
  let lastError = null;

  for (const base of [...new Set(candidates)]) {
    const url = `${base}${path}`;
    try {
      const res = await fetch(url, {
        headers: {
          'Content-Type': 'application/json',
          ...(options.headers || {}),
        },
        ...options,
      });

      const contentType = res.headers.get('content-type') || '';
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        if (contentType.includes('application/json')) {
          const errBody = await res.json().catch(() => ({}));
          if (typeof errBody.detail === 'string') {
            detail = errBody.detail;
          } else if (Array.isArray(errBody.detail)) {
            detail = errBody.detail.map((d) => d.msg || JSON.stringify(d)).join('; ');
          }
        }
        throw new Error(detail);
      }

      if (contentType.includes('application/json')) {
        activeBaseUrl = base;
        return await res.json();
      }
      // If Vite preview returned HTML fallback for /api, try direct backend next
      if (base === '' && contentType.includes('text/html')) {
        continue;
      }
      activeBaseUrl = base;
      return await res.text();
    } catch (err) {
      lastError = err;
      // Only retry alternate base on network/fetch connection errors, not HTTP 4xx/5xx validation errors
      if (err.message && !err.message.includes('Failed to fetch') && !err.message.includes('NetworkError') && !err.message.includes('Load failed')) {
        throw err;
      }
    }
  }

  throw lastError || new Error('Backend server unreachable at http://127.0.0.1:8000');
}

export const api = {
  async checkHandshake() {
    const t0 = performance.now();
    const data = await request('/api/health');
    const latencyMs = Math.round(performance.now() - t0);
    return {
      ...data,
      latencyMs,
      endpoint: activeBaseUrl || window.location.origin,
    };
  },

  listScans() {
    return request('/api/scans');
  },

  createScan(payload) {
    return request('/api/scans', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  getScanSummary(scanId) {
    return request(`/api/scans/${scanId}`);
  },

  cancelScan(scanId) {
    return request(`/api/scans/${scanId}/cancel`, {
      method: 'POST',
    });
  },

  getScanLog(scanId) {
    return request(`/api/scans/${scanId}/log`);
  },

  getDevices(scanId) {
    return request(`/api/scans/${scanId}/devices`);
  },

  getDeviceDetails(scanId, ip) {
    return request(`/api/scans/${scanId}/devices/${encodeURIComponent(ip)}`);
  },

  getFindings(scanId, { severity = '', ip = '' } = {}) {
    const params = new URLSearchParams();
    if (severity) params.set('severity', severity);
    if (ip) params.set('ip', ip);
    const qs = params.toString();
    return request(`/api/scans/${scanId}/findings${qs ? `?${qs}` : ''}`);
  },

  getRules({ enabledOnly = false, ruleSource = '', dataSource = '' } = {}) {
    const params = new URLSearchParams();
    if (enabledOnly) params.set('enabled_only', 'true');
    if (ruleSource) params.set('rule_source', ruleSource);
    if (dataSource) params.set('data_source', dataSource);
    const qs = params.toString();
    return request(`/api/rules${qs ? `?${qs}` : ''}`);
  },

  getRulebookMapping(scanId) {
    const qs = scanId ? `?scan_id=${scanId}` : '';
    return request(`/api/rules/mapping${qs}`);
  },

  getDashboardSummary(scanId) {
    const qs = scanId ? `?scan_id=${scanId}` : '';
    return request(`/api/dashboard/summary${qs}`);
  },

  getDashboardTopology(scanId) {
    const qs = scanId ? `?scan_id=${scanId}` : '';
    return request(`/api/dashboard/topology${qs}`);
  },

  getDashboardTrend() {
    return request('/api/dashboard/trend');
  },

  getRepeatOffenders(minScans = 2) {
    return request(`/api/dashboard/repeat-offenders?min_scans=${minScans}`);
  },

  getCompareScans(oldScanId, newScanId) {
    const params = new URLSearchParams();
    if (oldScanId) params.set('old_scan_id', oldScanId);
    if (newScanId) params.set('new_scan_id', newScanId);
    const qs = params.toString();
    return request(`/api/dashboard/compare${qs ? `?${qs}` : ''}`);
  },

  getNotEvaluatedBreakdown(scanId) {
    const qs = scanId ? `?scan_id=${scanId}` : '';
    return request(`/api/dashboard/not-evaluated${qs}`);
  },

  getReportUrl(scanId, format = 'html') {
    const base = activeBaseUrl || DEFAULT_DIRECT_BACKEND;
    return `${base}/api/scans/${scanId}/report?format=${format}`;
  },
};
