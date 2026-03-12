import { useEffect, useState } from 'react';
import { api, type DashboardData } from '../api';

const SEVERITY_COLORS: Record<string, string> = {
    critical: 'bg-red-500/20 text-red-400 border-red-500/30',
    high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
    medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
    low: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
    info: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
};

function RiskGauge({ score }: { score: number }) {
    const color = score <= 20 ? '#22c55e' : score <= 40 ? '#eab308' : score <= 60 ? '#f97316' : '#ef4444';
    const label = score <= 20 ? 'Low' : score <= 40 ? 'Moderate' : score <= 60 ? 'Elevated' : score <= 80 ? 'High' : 'Critical';
    const circumference = 2 * Math.PI * 60;
    const progress = (score / 100) * circumference;

    return (
        <div className="flex flex-col items-center">
            <svg width="160" height="160" viewBox="0 0 160 160">
                <circle cx="80" cy="80" r="60" fill="none" stroke="#334155" strokeWidth="12" />
                <circle
                    cx="80" cy="80" r="60" fill="none" stroke={color} strokeWidth="12"
                    strokeDasharray={circumference} strokeDashoffset={circumference - progress}
                    strokeLinecap="round" transform="rotate(-90 80 80)"
                    style={{ transition: 'stroke-dashoffset 1s ease-out' }}
                />
                <text x="80" y="72" textAnchor="middle" fill={color} fontSize="36" fontWeight="900">{Math.round(score)}</text>
                <text x="80" y="94" textAnchor="middle" fill="#94a3b8" fontSize="12" fontWeight="500">{label} Risk</text>
            </svg>
        </div>
    );
}

export default function Home() {
    const [data, setData] = useState<DashboardData | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);

    useEffect(() => {
        api.getDashboard()
            .then(setData)
            .catch(() => setError('Could not connect to API. Is the backend running?'))
            .finally(() => setLoading(false));
    }, []);

    if (loading) return (
        <div className="flex items-center justify-center h-64">
            <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-sentinel-400"></div>
        </div>
    );

    if (error) return (
        <div className="card text-center py-16">
            <p className="text-4xl mb-4">🛡️</p>
            <h2 className="text-2xl font-bold text-gray-200 mb-2">Welcome to SentinelScope</h2>
            <p className="text-gray-400 mb-6">{error}</p>
            <p className="text-sm text-gray-500">
                Start the API with: <code className="bg-dark-surface-2 px-2 py-1 rounded text-sentinel-300 font-mono">make api</code>
            </p>
        </div>
    );

    if (!data) return null;

    return (
        <div className="space-y-6">
            {/* Header */}
            <div>
                <h1 className="text-3xl font-extrabold tracking-tight">
                    <span className="bg-gradient-to-r from-sentinel-400 to-indigo-400 bg-clip-text text-transparent">
                        Security Dashboard
                    </span>
                </h1>
                <p className="text-gray-400 mt-1">Defensive audit overview for your authorized assets</p>
            </div>

            {/* Stats Cards */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <div className="card">
                    <div className="text-sm text-gray-400 font-medium">Total Scans</div>
                    <div className="text-3xl font-bold text-gray-100 mt-1">{data.total_scans}</div>
                </div>
                <div className="card">
                    <div className="text-sm text-gray-400 font-medium">Total Findings</div>
                    <div className="text-3xl font-bold text-gray-100 mt-1">{data.total_findings}</div>
                </div>
                <div className="card">
                    <div className="text-sm text-gray-400 font-medium">Avg Risk Score</div>
                    <div className="text-3xl font-bold text-gray-100 mt-1">{data.avg_risk_score.toFixed(1)}</div>
                </div>
                <div className="card flex items-center justify-center">
                    <RiskGauge score={data.avg_risk_score} />
                </div>
            </div>

            {/* Findings by Severity */}
            <div className="card">
                <h2 className="text-lg font-bold text-gray-200 mb-4">Findings by Severity</h2>
                <div className="flex flex-wrap gap-3">
                    {['critical', 'high', 'medium', 'low', 'info'].map(sev => (
                        <div key={sev} className={`flex items-center gap-2 px-4 py-2 rounded-lg border ${SEVERITY_COLORS[sev]}`}>
                            <span className="font-bold text-lg">{data.findings_by_severity[sev] || 0}</span>
                            <span className="text-sm capitalize">{sev}</span>
                        </div>
                    ))}
                </div>
            </div>

            {/* Recent Scans */}
            <div className="card">
                <h2 className="text-lg font-bold text-gray-200 mb-4">Recent Scans</h2>
                {data.recent_scans.length === 0 ? (
                    <p className="text-gray-500 text-center py-8">No scans yet. Start your first scan!</p>
                ) : (
                    <div className="overflow-x-auto">
                        <table className="w-full">
                            <thead>
                                <tr className="text-left text-xs text-gray-500 uppercase tracking-wider border-b border-dark-border">
                                    <th className="pb-3 font-semibold">Type</th>
                                    <th className="pb-3 font-semibold">Target</th>
                                    <th className="pb-3 font-semibold">Risk</th>
                                    <th className="pb-3 font-semibold">Findings</th>
                                    <th className="pb-3 font-semibold">Duration</th>
                                    <th className="pb-3 font-semibold">Date</th>
                                </tr>
                            </thead>
                            <tbody>
                                {data.recent_scans.map(scan => (
                                    <tr key={scan.id} className="border-b border-dark-border/50 hover:bg-sentinel-500/5 transition-colors">
                                        <td className="py-3">
                                            <span className="tag bg-sentinel-500/20 text-sentinel-300">{scan.scan_type}</span>
                                        </td>
                                        <td className="py-3 font-mono text-sm text-gray-300 max-w-xs truncate">{scan.target}</td>
                                        <td className="py-3">
                                            <span className={`font-bold ${scan.risk_score > 60 ? 'text-red-400' : scan.risk_score > 40 ? 'text-yellow-400' : 'text-green-400'}`}>
                                                {scan.risk_score.toFixed(0)}
                                            </span>
                                        </td>
                                        <td className="py-3 text-gray-300">{scan.total_findings}</td>
                                        <td className="py-3 text-gray-400 text-sm">{scan.duration_seconds}s</td>
                                        <td className="py-3 text-gray-500 text-sm">{new Date(scan.started_at).toLocaleDateString()}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>

            {/* Disclaimer */}
            <div className="text-center text-xs text-gray-600 py-4">
                ⚖️ SentinelScope is a defensive auditing tool. Use only on authorized targets.
                Results are heuristic and require human validation.
            </div>
        </div>
    );
}
