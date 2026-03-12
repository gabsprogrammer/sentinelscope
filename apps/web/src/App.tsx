import { BrowserRouter, Routes, Route, Link, useLocation } from 'react-router-dom';
import Home from './pages/Home';
import NewScan from './pages/NewScan';
import History from './pages/History';
import Settings from './pages/Settings';

const NAV_ITEMS = [
    { path: '/', label: 'Dashboard', icon: '📊' },
    { path: '/scan', label: 'New Scan', icon: '🔍' },
    { path: '/history', label: 'History', icon: '📋' },
    { path: '/settings', label: 'Settings', icon: '⚙️' },
];

function Navbar() {
    const location = useLocation();
    return (
        <nav className="bg-dark-surface border-b border-dark-border sticky top-0 z-50 backdrop-blur-xl bg-opacity-80">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
                <div className="flex items-center justify-between h-16">
                    <div className="flex items-center gap-3">
                        <span className="text-2xl">🛡️</span>
                        <span className="text-xl font-extrabold bg-gradient-to-r from-sentinel-400 to-indigo-400 bg-clip-text text-transparent">
                            SentinelScope
                        </span>
                        <span className="tag bg-sentinel-500/20 text-sentinel-300 ml-2">v0.1</span>
                    </div>
                    <div className="flex items-center gap-1">
                        {NAV_ITEMS.map((item) => (
                            <Link
                                key={item.path}
                                to={item.path}
                                className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-all duration-200 ${location.pathname === item.path
                                        ? 'bg-sentinel-500/20 text-sentinel-300'
                                        : 'text-gray-400 hover:text-gray-200 hover:bg-dark-surface-2'
                                    }`}
                            >
                                <span>{item.icon}</span>
                                <span className="hidden sm:inline">{item.label}</span>
                            </Link>
                        ))}
                    </div>
                </div>
            </div>
        </nav>
    );
}

export default function App() {
    return (
        <BrowserRouter>
            <div className="min-h-screen bg-dark-bg">
                <Navbar />
                <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
                    <Routes>
                        <Route path="/" element={<Home />} />
                        <Route path="/scan" element={<NewScan />} />
                        <Route path="/history" element={<History />} />
                        <Route path="/settings" element={<Settings />} />
                    </Routes>
                </main>
                <footer className="text-center py-6 text-gray-600 text-sm border-t border-dark-border">
                    <p>SentinelScope v0.1.0 — Defensive security auditing for authorized targets only.</p>
                </footer>
            </div>
        </BrowserRouter>
    );
}
