import { useState } from 'react';
import { api } from '../api';

export default function NewScan() {
    const [scanType, setScanType] = useState<'url' | 'code'>('url');
    const [target, setTarget] = useState('');
    const [loading, setLoading] = useState(false);
    const [result, setResult] = useState<Record<string, unknown> | null>(null);
    const [error, setError] = useState<string | null>(null);

    const handleScan = async () => {
        if (!target.trim()) return;
        setLoading(true);
        setError(null);
        setResult(null);

        try {
            const data = scanType === 'url'
                ? await api.scanUrl(target)
                : await api.scanCode(target);
            setResult(data);
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Scan failed');
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="space-y-6 max-w-3xl mx-auto">
            <div>
                <h1 className="text-3xl font-extrabold tracking-tight">
                    <span className="bg-gradient-to-r from-sentinel-400 to-indigo-400 bg-clip-text text-transparent">
                        New Scan
                    </span>
                </h1>
                <p className="text-gray-400 mt-1">Analyze an authorized URL or local code repository</p>
            </div>

            {/* Scan Type Selector */}
            <div className="card">
                <div className="flex gap-2 mb-6">
                    <button
                        onClick={() => setScanType('url')}
                        className={`flex-1 py-3 px-4 rounded-lg font-semibold transition-all ${scanType === 'url'
                                ? 'bg-sentinel-500/20 text-sentinel-300 border border-sentinel-500/40'
                                : 'bg-dark-surface-2 text-gray-400 border border-transparent hover:text-gray-200'
                            }`}
                    >
                        🌐 URL Scan
                    </button>
                    <button
                        onClick={() => setScanType('code')}
                        className={`flex-1 py-3 px-4 rounded-lg font-semibold transition-all ${scanType === 'code'
                                ? 'bg-sentinel-500/20 text-sentinel-300 border border-sentinel-500/40'
                                : 'bg-dark-surface-2 text-gray-400 border border-transparent hover:text-gray-200'
                            }`}
                    >
                        📝 Code Scan (SAST)
                    </button>
                </div>

                <div className="space-y-4">
                    <div>
                        <label className="block text-sm font-medium text-gray-300 mb-2">
                            {scanType === 'url' ? '🔗 Target URL' : '📂 Code Path'}
                        </label>
                        <input
                            type="text"
                            className="input"
                            placeholder={scanType === 'url' ? 'https://app.example.com' : './my-project'}
                            value={target}
                            onChange={(e) => setTarget(e.target.value)}
                            onKeyDown={(e) => e.key === 'Enter' && handleScan()}
                        />
                        {scanType === 'url' && (
                            <p className="text-xs text-gray-500 mt-2">
                                ⚠️ The URL's domain must be in the authorized allowlist.
                            </p>
                        )}
                    </div>

                    <button
                        onClick={handleScan}
                        disabled={loading || !target.trim()}
                        className={`btn-primary w-full flex items-center justify-center gap-2 ${loading ? 'opacity-50 cursor-not-allowed' : ''
                            }`}
                    >
                        {loading ? (
                            <>
                                <div className="animate-spin rounded-full h-5 w-5 border-t-2 border-b-2 border-white"></div>
                                Scanning...
                            </>
                        ) : (
                            <>🔍 Start Scan</>
                        )}
                    </button>
                </div>
            </div>

            {/* Error */}
            {error && (
                <div className="card border-red-500/30 bg-red-500/5">
                    <p className="text-red-400 font-medium">🚫 {error}</p>
                </div>
            )}

            {/* Result */}
            {result && (
                <div className="card border-green-500/30 bg-green-500/5">
                    <h3 className="text-lg font-bold text-green-400 mb-3">✅ Scan Complete</h3>
                    <div className="grid grid-cols-2 gap-4">
                        <div>
                            <span className="text-sm text-gray-400">Risk Score</span>
                            <p className="text-2xl font-bold text-gray-200">{(result.risk_score as number)?.toFixed(0)}/100</p>
                        </div>
                        <div>
                            <span className="text-sm text-gray-400">Findings</span>
                            <p className="text-2xl font-bold text-gray-200">{result.total_findings as number}</p>
                        </div>
                        <div>
                            <span className="text-sm text-gray-400">Duration</span>
                            <p className="text-lg text-gray-300">{result.duration_seconds as number}s</p>
                        </div>
                        <div>
                            <span className="text-sm text-gray-400">Scan ID</span>
                            <p className="text-sm font-mono text-sentinel-300">{(result.scan_id as string)?.slice(0, 8)}</p>
                        </div>
                    </div>
                </div>
            )}

            {/* Legal Notice */}
            <div className="card border-yellow-500/20 bg-yellow-500/5">
                <p className="text-yellow-400/80 text-sm">
                    ⚖️ <strong>Legal Notice:</strong> SentinelScope performs only passive, non-intrusive analysis.
                    Only scan targets you own or have written authorization to audit.
                    Results are heuristic and require human validation.
                </p>
            </div>
        </div>
    );
}
