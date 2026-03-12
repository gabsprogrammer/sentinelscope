import { useEffect, useState } from 'react';
import { api } from '../api';

export default function Settings() {
    const [domains, setDomains] = useState<string[]>([]);
    const [newDomain, setNewDomain] = useState('');
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const [success, setSuccess] = useState<string | null>(null);

    useEffect(() => {
        api.getTargets()
            .then(data => setDomains(data.domains))
            .catch(() => { })
            .finally(() => setLoading(false));
    }, []);

    const handleAdd = async () => {
        if (!newDomain.trim()) return;
        setError(null);
        setSuccess(null);
        try {
            await api.addTarget(newDomain.trim());
            setDomains(prev => [...prev, newDomain.trim().toLowerCase()]);
            setSuccess(`Domain '${newDomain}' added to allowlist.`);
            setNewDomain('');
        } catch {
            setError('Failed to add domain.');
        }
    };

    return (
        <div className="space-y-6 max-w-3xl mx-auto">
            <div>
                <h1 className="text-3xl font-extrabold tracking-tight">
                    <span className="bg-gradient-to-r from-sentinel-400 to-indigo-400 bg-clip-text text-transparent">
                        Settings
                    </span>
                </h1>
                <p className="text-gray-400 mt-1">Manage authorized targets and configuration</p>
            </div>

            {/* Allowlist */}
            <div className="card">
                <h2 className="text-lg font-bold text-gray-200 mb-4">🛡️ Authorized Domains (Allowlist)</h2>
                <p className="text-sm text-gray-400 mb-4">
                    Only domains listed here can be scanned remotely. Add domains you own or have authorization to audit.
                </p>

                <div className="flex gap-2 mb-4">
                    <input
                        type="text"
                        className="input flex-1"
                        placeholder="example.com"
                        value={newDomain}
                        onChange={(e) => setNewDomain(e.target.value)}
                        onKeyDown={(e) => e.key === 'Enter' && handleAdd()}
                    />
                    <button onClick={handleAdd} className="btn-primary">Add</button>
                </div>

                {error && <p className="text-red-400 text-sm mb-3">❌ {error}</p>}
                {success && <p className="text-green-400 text-sm mb-3">✅ {success}</p>}

                {loading ? (
                    <div className="text-gray-500 text-center py-4">Loading...</div>
                ) : domains.length === 0 ? (
                    <div className="text-gray-500 text-center py-8">
                        No domains authorized. Add one above to start scanning.
                    </div>
                ) : (
                    <div className="space-y-2">
                        {domains.map(domain => (
                            <div key={domain} className="flex items-center justify-between bg-dark-bg rounded-lg px-4 py-3 border border-dark-border">
                                <span className="font-mono text-sm text-sentinel-300">{domain}</span>
                                <span className="tag bg-green-500/20 text-green-400">Authorized</span>
                            </div>
                        ))}
                    </div>
                )}
            </div>

            {/* About */}
            <div className="card">
                <h2 className="text-lg font-bold text-gray-200 mb-3">ℹ️ About</h2>
                <div className="space-y-2 text-sm text-gray-400">
                    <p><strong className="text-gray-200">SentinelScope</strong> v0.1.0</p>
                    <p>Defensive security auditing and triage platform for authorized web applications.</p>
                    <p className="text-yellow-400/70">
                        ⚠️ This tool does NOT perform exploitation, brute force, or active attacks.
                        Results are heuristic and require human validation.
                    </p>
                </div>
            </div>
        </div>
    );
}
