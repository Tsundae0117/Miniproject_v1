import React, { useEffect, useRef } from 'react';
import { Network } from 'vis-network';
import { Maximize2 } from 'lucide-react';

const RISK_STYLES = {
  Critical: { bg: '#ef4444', border: '#991b1b', font: '#ffffff', dashes: false },
  High: { bg: '#f97316', border: '#9a3412', font: '#ffffff', dashes: false },
  Medium: { bg: '#eab308', border: '#854d0e', font: '#0f172a', dashes: false },
  Low: { bg: '#3b82f6', border: '#1e40af', font: '#ffffff', dashes: false },
  Clean: { bg: '#22c55e', border: '#166534', font: '#052e16', dashes: false },
  'Partially checked': { bg: '#cbd5e1', border: '#475569', font: '#0f172a', dashes: [6, 4] },
  'Not checked': { bg: '#64748b', border: '#334155', font: '#ffffff', dashes: [3, 3] },
};

export default function TopologyMap({ topology, theme, onSelectHost }) {
  const containerRef = useRef(null);
  const networkRef = useRef(null);

  useEffect(() => {
    if (!containerRef.current || !topology) return;

    const isLight = theme === 'light';
    const labelColor = isLight ? '#0f172a' : '#f1f5f9';
    const edgeColor = isLight ? '#94a3b8' : '#475569';

    const visNodes = (topology.nodes || []).map((n) => {
      if (n.id === 'scanner') {
        return {
          id: n.id,
          label: 'Scanner Hub\n(Agent-less)',
          title: n.title || 'Central Agent-less Scanner',
          shape: 'hexagon',
          size: 30,
          color: {
            background: '#0284c7',
            border: '#38bdf8',
            highlight: { background: '#0ea5e9', border: '#7dd3fc' },
          },
          font: { color: labelColor, size: 13, face: 'Inter, sans-serif', bold: true },
          borderWidth: 3,
        };
      }

      const style = RISK_STYLES[n.risk] || RISK_STYLES['Not checked'];
      const displayLabel = `${n.label}\n[${n.risk}]`;

      return {
        id: n.id,
        label: displayLabel,
        title: `${n.id} (${n.risk})\n${n.title || ''}\nClick node to inspect host`,
        shape: 'dot',
        size: n.finding_count > 0 ? 24 : 20,
        borderWidth: 3,
        shapeProperties: { borderDashes: style.dashes },
        color: {
          background: style.bg,
          border: style.border,
          highlight: { background: style.bg, border: '#38bdf8' },
        },
        font: {
          color: labelColor,
          size: 12,
          face: 'Inter, sans-serif',
          multi: false,
        },
      };
    });

    const visEdges = (topology.edges || []).map((e, idx) => ({
      id: `edge-${idx}`,
      from: e.from || e.source,
      to: e.to || e.target,
      color: { color: edgeColor, highlight: '#38bdf8' },
      width: 2,
      smooth: { type: 'continuous' },
    }));

    const options = {
      physics: {
        enabled: true,
        barnesHut: {
          gravitationalConstant: -3800,
          centralGravity: 0.25,
          springLength: 145,
          damping: 0.35,
        },
        stabilization: { iterations: 120 },
      },
      interaction: {
        hover: true,
        tooltipDelay: 120,
        zoomView: true,
      },
    };

    if (networkRef.current) {
      networkRef.current.destroy();
    }

    const net = new Network(containerRef.current, { nodes: visNodes, edges: visEdges }, options);
    networkRef.current = net;

    net.on('click', (params) => {
      if (params.nodes && params.nodes.length > 0) {
        const clickedId = params.nodes[0];
        if (clickedId !== 'scanner' && onSelectHost) {
          onSelectHost(clickedId);
        }
      }
    });

    return () => {
      if (networkRef.current) {
        networkRef.current.destroy();
        networkRef.current = null;
      }
    };
  }, [topology, theme, onSelectHost]);

  const handleFit = () => {
    if (networkRef.current) {
      networkRef.current.fit({ animation: true });
    }
  };

  return (
    <div>
      <div style={{ position: 'relative' }}>
        <div ref={containerRef} className="topology-container" />
        <button
          type="button"
          className="btn btn-sm"
          onClick={handleFit}
          style={{ position: 'absolute', top: 12, right: 12 }}
          title="Center and fit topology graph"
        >
          <Maximize2 size={14} /> Fit Graph
        </button>
      </div>
      <div className="topology-legend">
        {Object.entries(RISK_STYLES).map(([label, st]) => (
          <span key={label} className="badge" style={{ borderColor: st.border }}>
            <span
              style={{
                width: 10,
                height: 10,
                borderRadius: '50%',
                background: st.bg,
                border: st.dashes ? `2px dashed ${st.border}` : `1px solid ${st.border}`,
                display: 'inline-block',
              }}
            />
            {label}
          </span>
        ))}
      </div>
    </div>
  );
}
