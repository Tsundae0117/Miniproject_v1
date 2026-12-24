import React from 'react';
import {
  Chart as ChartJS,
  ArcElement,
  Tooltip,
  Legend,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Filler,
} from 'chart.js';
import { Doughnut, Line } from 'react-chartjs-2';
import { PieChart, TrendingUp, HelpCircle } from 'lucide-react';

ChartJS.register(
  ArcElement,
  Tooltip,
  Legend,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Filler
);

export default function ChartsPanel({ summary, trend, notEvaluated, theme }) {
  const isLight = theme === 'light';
  const textColor = isLight ? '#334155' : '#cbd5e1';
  const gridColor = isLight ? 'rgba(148, 163, 184, 0.25)' : 'rgba(148, 163, 184, 0.12)';

  const sev = summary?.failed_by_severity || { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const totalFailed = (sev.Critical || 0) + (sev.High || 0) + (sev.Medium || 0) + (sev.Low || 0);

  const donutData = {
    labels: ['Critical', 'High', 'Medium', 'Low'],
    datasets: [
      {
        data: [sev.Critical || 0, sev.High || 0, sev.Medium || 0, sev.Low || 0],
        backgroundColor: ['#ef4444', '#f97316', '#eab308', '#3b82f6'],
        borderColor: isLight ? '#ffffff' : '#111827',
        borderWidth: 2,
      },
    ],
  };

  const donutOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        position: 'right',
        labels: { color: textColor, font: { size: 12, weight: '600' }, padding: 14 },
      },
    },
    cutout: '64%',
  };

  const trendLabels = (trend || []).map((t) => {
    const shortDate = t.started_at ? t.started_at.slice(5, 16).replace('T', ' ') : '';
    return `Scan #${t.scan_id}${shortDate ? ` (${shortDate})` : ''}`;
  });

  const lineData = {
    labels: trendLabels,
    datasets: [
      {
        label: 'Failed Findings',
        data: (trend || []).map((t) => t.failed_total),
        borderColor: '#ef4444',
        backgroundColor: 'rgba(239, 68, 68, 0.15)',
        fill: true,
        tension: 0.3,
        pointRadius: 4,
      },
      {
        label: 'Passed Checks',
        data: (trend || []).map((t) => t.passed),
        borderColor: '#22c55e',
        backgroundColor: 'rgba(34, 197, 94, 0.1)',
        fill: false,
        tension: 0.3,
        pointRadius: 4,
      },
      {
        label: 'Not Checked',
        data: (trend || []).map((t) => t.not_checked),
        borderColor: '#94a3b8',
        borderDash: [5, 5],
        fill: false,
        tension: 0.3,
        pointRadius: 3,
      },
    ],
  };

  const lineOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        position: 'top',
        labels: { color: textColor, font: { size: 12 } },
      },
    },
    scales: {
      x: { ticks: { color: textColor }, grid: { color: gridColor } },
      y: { beginAtZero: true, ticks: { color: textColor, precision: 0 }, grid: { color: gridColor } },
    },
  };

  return (
    <div className="grid-2">
      <div className="panel" style={{ marginBottom: 0 }}>
        <div className="panel-header">
          <div>
            <h3 className="panel-title">
              <PieChart size={18} /> Findings by Project Severity
            </h3>
            <div className="panel-subtitle">
              Project severity ratings (Critical / High / Medium / Low — not CVSS)
            </div>
          </div>
          <span className="badge badge-High">{totalFailed} Failed</span>
        </div>

        <div style={{ height: 220, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          {totalFailed > 0 ? (
            <Doughnut data={donutData} options={donutOptions} />
          ) : (
            <div style={{ textAlign: 'center', color: 'var(--status-passed)' }}>
              <strong>0 Failed Findings</strong>
              <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', marginTop: 4 }}>
                No failed security rules in the selected scan.
              </div>
            </div>
          )}
        </div>

        {notEvaluated && notEvaluated.length > 0 && (
          <div
            style={{
              marginTop: '1rem',
              paddingTop: '0.85rem',
              borderTop: '1px solid var(--border)',
              fontSize: '0.8rem',
              color: 'var(--text-secondary)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: '0.5rem',
            }}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <HelpCircle size={14} /> Unchecked rules by source:
            </span>
            <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
              {notEvaluated.map((item) => (
                <span key={item.data_source} className="badge badge-Partially">
                  {item.data_source.toUpperCase()}: {item.not_checked} not_checked
                </span>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="panel" style={{ marginBottom: 0 }}>
        <div className="panel-header">
          <div>
            <h3 className="panel-title">
              <TrendingUp size={18} /> Security Posture Trend
            </h3>
            <div className="panel-subtitle">
              Completed scans over time (oldest to newest)
            </div>
          </div>
          <span className="badge badge-Clean">{(trend || []).length} Completed Scans</span>
        </div>

        <div style={{ height: 250 }}>
          {trend && trend.length > 0 ? (
            <Line data={lineData} options={lineOptions} />
          ) : (
            <div style={{ padding: '3rem 1rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
              Complete at least one scan to populate the trend chart.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
