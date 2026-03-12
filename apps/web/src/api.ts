const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000';

export interface ScanSummary {
    id: string;
    scan_type: string;
    target: string;
    status: string;
    risk_score: number;
    total_findings: number;
    duration_seconds: number;
    started_at: string;
}

export interface DashboardData {
    total_scans: number;
    total_findings: number;
    avg_risk_score: number;
    scans_by_type: Record<string, number>;
    findings_by_severity: Record<string, number>;
    recent_scans: ScanSummary[];
}

export const api = {
    async getDashboard(): Promise<DashboardData> {
        const res = await fetch(`${API_BASE}/dashboard/summary`);
        if (!res.ok) throw new Error('Failed to fetch dashboard');
        return res.json();
    },

    async getScans(limit = 20): Promise<ScanSummary[]> {
        const res = await fetch(`${API_BASE}/scans?limit=${limit}`);
        if (!res.ok) throw new Error('Failed to fetch scans');
        return res.json();
    },

    async getScan(id: string) {
        const res = await fetch(`${API_BASE}/scans/${id}`);
        if (!res.ok) throw new Error('Scan not found');
        return res.json();
    },

    async scanUrl(url: string) {
        const res = await fetch(`${API_BASE}/scans/url`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url }),
        });
        if (!res.ok) {
            const err = await res.json();
            throw new Error(err.detail || 'Scan failed');
        }
        return res.json();
    },

    async scanCode(path: string) {
        const res = await fetch(`${API_BASE}/scans/code`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path }),
        });
        if (!res.ok) {
            const err = await res.json();
            throw new Error(err.detail || 'Scan failed');
        }
        return res.json();
    },

    async getTargets(): Promise<{ domains: string[]; count: number }> {
        const res = await fetch(`${API_BASE}/targets`);
        if (!res.ok) throw new Error('Failed to fetch targets');
        return res.json();
    },

    async addTarget(domain: string) {
        const res = await fetch(`${API_BASE}/targets`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain, authorized: true }),
        });
        if (!res.ok) throw new Error('Failed to add target');
        return res.json();
    },

    async getFindings(scanId?: string, severity?: string) {
        const params = new URLSearchParams();
        if (scanId) params.set('scan_id', scanId);
        if (severity) params.set('severity', severity);
        const res = await fetch(`${API_BASE}/findings?${params}`);
        if (!res.ok) throw new Error('Failed to fetch findings');
        return res.json();
    },
};
