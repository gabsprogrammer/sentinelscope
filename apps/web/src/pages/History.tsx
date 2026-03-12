import { useEffect, useState } from 'react';
import { api, type ScanSummary } from '../api';

export default function History() {
    const [scans, setScans] = useState<ScanSummary[]>([]);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        api.getScans(50)
            .then(setScans)
            .catch(() => { })
            .finally(() => setLoading(false));
    }, []);

    if (loading) return (
        <div className="flex items-center justify-center h-64">
            <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-sentinel-400"></div>
        </div>
    );

    return (
        <div className="space-y-6">
            <div>
                <h1 className="text-3xl font-extrabold tracking-tight">
                    <span className="bg-gradient-to-r from-sentinel-400 to-indigo-400 bg-clip-text text-transparent">
                        Scan History
                    </span>
                </h1>
                <p className="text-gray-400 mt-1">All security scans performed</p>
            </div>

            <div className="card">
                {scans.length === 0 ? (
                    <p className="text-gray-500 text-center py-12">No scans found. Run your first scan to see results here.</p>
                ) : (
                    <div className="overflow-x-auto">
                        <table className="w-full">
                            <thead>
                                <tr className="text-left text-xs text-gray-500 uppercase tracking-wider border-b border-dark-border">
                                    <th className="pb-3 font-semibold">ID</th>
                                    <th className="pb-3 font-semibold">Type</th>
                                    <th className="pb-3 font-semibold">Target</th>
                                    <th className="pb-3 font-semibold">Status</th>
                                    <th className="pb-3 font-semibold">Risk</th>
                                    <th className="pb-3 font-semibold">Findings</th>
                                    <th className="pb-3 font-semibold">Duration</th>
                                    <th className="pb-3 font-semibold">Date</th>
                                </tr>
                            </thead>
                            <tbody>
                                {scans.map(scan => (
                                    <tr key={scan.id} className="border-b border-dark-border/50 hover:bg-sentinel-500/5 transition-colors cursor-pointer">
                                        <td className="py-3 font-mono text-sm text-sentinel-300">{scan.id.slice(0, 8)}</td>
                                        <td className="py-3">
                                            <span className="tag bg-sentinel-500/20 text-sentinel-300">{scan.scan_type}</span>
                                        </td>
                                        <td className="py-3 font-mono text-sm text-gray-300 max-w-xs truncate">{scan.target}</td>
                                        <td className="py-3">
                                            <span className={`tag ${scan.status === 'completed' ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'}`}>
                                                {scan.status}
                                            </span>
                                        </td>
                                        <td className="py-3">
                                            <span className={`font-bold ${scan.risk_score > 60 ? 'text-red-400' : scan.risk_score > 40 ? 'text-yellow-400' : 'text-green-400'}`}>
                                                {scan.risk_score.toFixed(0)}
                                            </span>
                                        </td>
                                        <td className="py-3 text-gray-300">{scan.total_findings}</td>
                                        <td className="py-3 text-gray-400 text-sm">{scan.duration_seconds}s</td>
                                        <td className="py-3 text-gray-500 text-sm">{new Date(scan.started_at).toLocaleString()}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>
        </div>
    );
}
