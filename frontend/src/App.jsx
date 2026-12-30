import React, { useState } from 'react';
import Editor from '@monaco-editor/react';
import {
    ShieldCheck, ScanLine, History, User, Settings, LogOut, ArrowRight,
    Upload, FolderGit2, Play, Download, CheckCircle2, Code2, LockKeyhole,
    Sparkles, FileCode2, ChevronRight
} from 'lucide-react';

const API = 'https://code-sight-using-spring-boot-production.up.railway.app/api';
const TOKEN_KEY = 'codesight_token';

const langs = ['JavaScript', 'Java', 'TypeScript', 'Python', 'C/C++', 'Go', 'Rust', 'PHP'];

const samples = {
    JavaScript: "const password = 'admin123';\nconst query = \"SELECT * FROM users WHERE name='\" + username + \"'\";\ndocument.querySelector('#output').innerHTML = userInput;\n",
    Java: "String password = \"admin123\";\nStatement st = connection.createStatement();\nst.executeQuery(\"SELECT * FROM users WHERE name='\" + username + \"'\");\n",
    TypeScript: "const apiKey: string = 'secret-key';\nelement.innerHTML = userInput;\n",
    Python: "password = 'admin123'\nquery = \"SELECT * FROM users WHERE name='\" + username\n",
    'C/C++': "char password[] = \"admin123\";\nstrcpy(buffer, userInput);\n",
    Go: "password := \"admin123\"\nquery := \"SELECT * FROM users WHERE name='\" + username\n",
    Rust: "let password = \"admin123\";\nlet query = format!(\"SELECT * FROM users WHERE name='{}'\", username);\n",
    PHP: "$password = 'admin123';\n$query = \"SELECT * FROM users WHERE name='\" . $username;\necho $_GET['name'];\n"
};

const seedFindings = (code, file) => {
    const rules = [
        [/rejectUnauthorized\s*:\s*false/i, 'DISABLED_CERT_VERIFY', 'TLS certificate verification disabled', 'Enable certificate verification and configure a trusted CA.', 'HIGH', 'Security'],
        [/innerHTML\s*=|document\.write\s*\(/i, 'DOM_XSS', 'Potential DOM-based cross-site scripting', 'Avoid inserting untrusted input as HTML. Use textContent or a safe sanitization library.', 'HIGH', 'Security'],
        [/SELECT\s+.*\+|\+\s*username|\$username/i, 'SQL_INJECTION', 'Potential SQL injection', 'Use parameterized queries or prepared statements.', 'HIGH', 'Security'],
        [/(password|api[_-]?key|secret)\s*[:=]\s*['"][^'"]+['"]/i, 'HARDCODED_SECRET', 'Hardcoded credential or secret', 'Move secrets to a secure environment variable or secret manager.', 'HIGH', 'Security'],
        [/eval\s*\(|exec\s*\(.*\+/i, 'DYNAMIC_EXECUTION', 'Unsafe dynamic code execution', 'Avoid evaluating untrusted strings; use a safe, constrained alternative.', 'MEDIUM', 'Security'],
        [/http:\/\//i, 'INSECURE_HTTP', 'Insecure HTTP URL', 'Use HTTPS for network communication.', 'LOW', 'Security'],
        [/\*\s*TODO|console\.log\s*\(/i, 'DEBUG_ARTIFACT', 'Debug or TODO artifact', 'Remove debug output and resolve TODOs before production.', 'INFO', 'Quality']
    ];

    const out = [];
    code.split('\n').forEach((line, i) => {
        rules.forEach(([re, id, title, fix, severity, category]) => {
            if (re.test(line)) {
                out.push({
                    id, title, description: title, fix, severity, category,
                    line: i + 1, file, status: 'Open', evidence: line.trim()
                });
            }
        });
    });

    if (/\bfetch\s*\(/i.test(code) && !/\.catch\s*\(|\bcatch\s*\(/i.test(code)) {
        const line = code.split('\n').findIndex(x => /\bfetch\s*\(/i.test(x)) + 1;
        out.push({
            id: 'ASYNC_ERROR_HANDLING',
            title: 'Fetch request lacks visible error handling',
            description: 'Network failures may leave the interface in a loading state or go unreported.',
            fix: 'Wrap the request in try/catch/finally, handle non-2xx responses, and always reset loading state in finally.',
            severity: 'MEDIUM', category: 'Quality', line, file, status: 'Open', evidence: 'fetch(...)'
        });
    }
    return out;
};

function App() {
    const [token, setToken] = useState(() => localStorage.getItem(TOKEN_KEY) || '');
    const [page, setPage] = useState(() => localStorage.getItem(TOKEN_KEY) ? 'app' : 'home');
    const [authed, setAuthed] = useState(() => !!localStorage.getItem(TOKEN_KEY));
    const [name, setName] = useState(() => localStorage.getItem('codesight_name') || 'Developer');
    const [email, setEmail] = useState(() => localStorage.getItem('codesight_email') || '');
    const [password, setPassword] = useState('');
    const [fullName, setFullName] = useState('');
    const [authMode, setAuthMode] = useState('signin');
    const [authBusy, setAuthBusy] = useState(false);
    const [authError, setAuthError] = useState('');
    const [nav, setNav] = useState('Scanner');

    const [lang, setLang] = useState('JavaScript');
    const [mode, setMode] = useState('Standard');
    const [scope, setScope] = useState('Selected file');
    const [file, setFile] = useState('sample.js');
    const [code, setCode] = useState(samples.JavaScript);
    const [repo, setRepo] = useState('');
    const [files, setFiles] = useState([]);
    const [busy, setBusy] = useState(false);
    const [findings, setFindings] = useState([]);
    const [score, setScore] = useState(100);
    const [scanMeta, setScanMeta] = useState(null);
    const [filter, setFilter] = useState('All');
    const [history, setHistory] = useState([]);
    const [message, setMessage] = useState('');

    const ext = {
        JavaScript: 'js', Java: 'java', TypeScript: 'ts', Python: 'py',
        'C/C++': 'cpp', Go: 'go', Rust: 'rs', PHP: 'php'
    };

    const authHeaders = () => ({
        Authorization: `Bearer ${token}`
    });

    const handleUnauthorized = () => {
        localStorage.removeItem(TOKEN_KEY);
        localStorage.removeItem('codesight_name');
        localStorage.removeItem('codesight_email');
        setToken('');
        setAuthed(false);
        setPage('auth');
        setAuthMode('signin');
        setAuthError('Your session has expired. Please sign in again.');
    };

    const doAuth = async (e) => {
        e.preventDefault();
        setAuthBusy(true);
        setAuthError('');

        try {
            const endpoint = authMode === 'signup'
                ? `${API}/auth/register`
                : `${API}/auth/login`;

            const payload = authMode === 'signup'
                ? { name: fullName.trim(), email: email.trim(), password }
                : { email: email.trim(), password };

            const response = await fetch(endpoint, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });

            const data = await response.json().catch(() => ({}));

            if (!response.ok) {
                throw new Error(
                    data.message ||
                    data.error ||
                    (response.status === 409
                        ? 'An account with this email already exists.'
                        : 'Authentication failed. Check your details.')
                );
            }

            if (!data.token) {
                throw new Error('The server did not return a JWT token.');
            }

            const userName = data.name || fullName.trim() || email.split('@')[0] || 'Developer';
            const userEmail = data.email || email.trim();

            localStorage.setItem(TOKEN_KEY, data.token);
            localStorage.setItem('codesight_name', userName);
            localStorage.setItem('codesight_email', userEmail);

            setToken(data.token);
            setName(userName);
            setEmail(userEmail);
            setAuthed(true);
            setPassword('');
            setFullName('');
            setPage('app');
            setNav('Scanner');
        } catch (error) {
            setAuthError(error.message || 'Unable to connect to the authentication server.');
        } finally {
            setAuthBusy(false);
        }
    };

    const scan = async () => {
        if (!token) {
            setMessage('Please sign in before running an analysis.');
            setPage('auth');
            return;
        }

        setBusy(true);
        setMessage('');
        try {
            const r = await fetch(`${API}/analyze`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    ...authHeaders()
                },
                body: JSON.stringify({ code, language: lang, mode, scope, fileName: file })
            });

            if (r.status === 401 || r.status === 403) {
                handleUnauthorized();
                throw new Error('Your session is no longer valid. Please sign in again.');
            }
            if (!r.ok) throw new Error(`Backend request failed (${r.status}).`);

            const d = await r.json();
            setFindings(d.findings || []);
            setScore(d.score ?? 100);
            setScanMeta({
                status: d.assessmentStatus || 'LIMITED_STATIC_ANALYSIS',
                message: d.assessmentMessage || 'Static source analysis only. This result does not prove the application is secure.',
                notPerformed: d.checksNotPerformed || [],
                confidence: d.confidence || 'LOW',
                aiStatus: d.aiStatus || 'NOT_REQUESTED',
                aiMessage: d.aiMessage || ''
            });
            setHistory(h => [{
                file, language: lang, mode, score: d.score ?? 100,
                count: (d.findings || []).length, date: new Date().toLocaleString()
            }, ...h]);
        } catch (e) {
            if (e.message?.includes('session is no longer valid')) {
                setMessage(e.message);
            } else {
                const f = seedFindings(code, file);
                setFindings(f);
                setScore(Math.max(0, 100 - f.reduce((a, x) => a + ({
                    HIGH: 18, MEDIUM: 10, LOW: 4, INFO: 1
                }[x.severity] || 0), 0)));
                setScanMeta({
                    status: 'LIMITED_STATIC_ANALYSIS',
                    message: 'Local pattern scan only. Backend analysis, dependencies, runtime behavior and deployment settings were not checked.',
                    notPerformed: [
                        'Runtime and integration testing', 'Dependency and CVE scanning',
                        'Authentication and authorization review', 'Server-side validation review',
                        'Infrastructure and deployment configuration', 'Manual penetration testing'
                    ],
                    confidence: 'LOW'
                });
                setMessage('Backend analysis unavailable — showing local rule-based results only.');
                setHistory(h => [{
                    file, language: lang, mode, score: Math.max(0, 100 - f.length * 12),
                    count: f.length, date: new Date().toLocaleString()
                }, ...h]);
            }
        } finally {
            setBusy(false);
        }
    };

    const fetchRepo = async () => {
        if (!token) {
            setMessage('Please sign in before importing a repository.');
            setPage('auth');
            return;
        }

        setBusy(true);
        setMessage('');
        try {
            const r = await fetch(`${API}/github/files?url=${encodeURIComponent(repo)}`, {
                headers: authHeaders()
            });

            if (r.status === 401 || r.status === 403) {
                handleUnauthorized();
                throw new Error('Your session is no longer valid. Please sign in again.');
            }
            if (!r.ok) throw new Error(await r.text());

            const d = await r.json();
            setFiles(d.files || []);
            if (d.files?.length) {
                setFile(d.files[0].path);
                setCode(d.files[0].content || '');
                setLang(d.files[0].language || 'JavaScript');
            }
            setMessage(`Loaded ${d.files?.length || 0} supported source files.`);
        } catch (e) {
            setMessage(`GitHub import failed: ${e.message}`);
        } finally {
            setBusy(false);
        }
    };

    const loadGitFile = (f) => {
        setFile(f.path);
        setCode(f.content || '');
        setLang(f.language || 'JavaScript');
    };

    const logout = () => {
        localStorage.removeItem(TOKEN_KEY);
        localStorage.removeItem('codesight_name');
        localStorage.removeItem('codesight_email');
        setToken('');
        setAuthed(false);
        setPassword('');
        setPage('home');
        setNav('Scanner');
    };

    const exportCsv = () => {
        const rows = [
            ['ID', 'Severity', 'Finding', 'File', 'Line', 'Evidence', 'Remediation', 'Status'],
            ...findings.map(x => [x.id, x.severity, x.title, x.file, x.line, x.evidence, x.fix, x.status])
        ];
        const csv = rows.map(r => r.map(v => '"' + String(v ?? '').replaceAll('"', '""') + '"').join(',')).join('\n');
        const a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
        a.download = 'code-sight-report.csv';
        a.click();
        URL.revokeObjectURL(a.href);
    };

    const filtered = findings.filter(f => filter === 'All' || f.category === filter);
    const updateStatus = (i, s) => setFindings(a => a.map((f, n) => n === i ? { ...f, status: s } : f));

    if (page === 'auth') {
        return (
            <main className="auth">
                <button className="brand" onClick={() => setPage('home')}><ShieldCheck /> Code Sight</button>
                <section className="authbox">
                    <div className="eyebrow">SECURE YOUR CODE</div>
                    <h1>{authMode === 'signin' ? 'Welcome back' : 'Create your account'}</h1>
                    <p>Sign in to continue to your security workspace.</p>
                    <form onSubmit={doAuth}>
                        {authMode === 'signup' && (
                            <label>
                                Full name
                                <input required minLength="2" maxLength="100" value={fullName}
                                       onChange={e => setFullName(e.target.value)} placeholder="Your name" />
                            </label>
                        )}
                        <label>
                            Email
                            <input required type="email" value={email}
                                   onChange={e => setEmail(e.target.value)} placeholder="you@example.com" />
                        </label>
                        <label>
                            Password
                            <input required type="password" minLength="8" maxLength="72" value={password}
                                   onChange={e => setPassword(e.target.value)}
                                   placeholder="At least 8 characters" />
                        </label>
                        {authError && <p className="notice" role="alert">{authError}</p>}
                        <button className="primary full" disabled={authBusy}>
                            {authBusy ? 'Please wait...' : authMode === 'signin' ? 'Sign In' : 'Create Account'}
                            <ArrowRight size={17} />
                        </button>
                    </form>
                    <p className="switch">
                        {authMode === 'signin' ? "Don't have an account?" : 'Already have an account?'}
                        <button onClick={() => {
                            setAuthMode(authMode === 'signin' ? 'signup' : 'signin');
                            setAuthError('');
                        }}>
                            {authMode === 'signin' ? 'Sign up' : 'Sign in'}
                        </button>
                    </p>
                </section>
            </main>
        );
    }

    if (page === 'home') {
        return (
            <div className="site">
                <header className="top">
                    <button className="brand" onClick={() => setPage('home')}><ShieldCheck /> Code Sight</button>
                    <nav><a href="#features">Features</a><a href="#how">How it works</a></nav>
                    <div>
                        <button className="ghost" onClick={() => {
                            setAuthMode('signin'); setAuthError(''); setPage('auth');
                        }}>Sign In</button>
                        <button className="primary" onClick={() => {
                            setAuthMode('signup'); setAuthError(''); setPage('auth');
                        }}>Get Started <ArrowRight size={16} /></button>
                    </div>
                </header>
                <section className="hero">
                    <div className="eyebrow"><span className="pulse" /> AI-POWERED CODE SECURITY</div>
                    <h1>Find vulnerabilities<br />before <span>attackers do.</span></h1>
                    <p>Paste your code, choose your language, and get an AI-powered security audit with actionable fixes in seconds.</p>
                    <div className="heroactions">
                        <button className="primary big" onClick={() => {
                            setAuthMode('signup'); setAuthError(''); setPage('auth');
                        }}>Get Started Free <ArrowRight /></button>
                        <a href="#features">Explore features <ChevronRight size={17} /></a>
                    </div>
                    <div className="stats">
                        <div><b>10+</b><small>Vulnerability rules</small></div>
                        <div><b>8</b><small>Languages supported</small></div>
                        <div><b>3</b><small>Analysis modes</small></div>
                        <div><b>AI</b><small>Assisted fixes</small></div>
                    </div>
                </section>
                <section id="features" className="section">
                    <div className="eyebrow">BUILT FOR DEVELOPERS</div>
                    <h2>Security that fits your workflow</h2>
                    <div className="featuregrid">
                        {[
                            [ScanLine, 'Smart Detection', 'Identify common security weaknesses and risky patterns.'],
                            [Sparkles, 'AI-Powered Review', 'Get contextual suggestions with optional Groq analysis.'],
                            [ShieldCheck, 'Security Score', 'Understand risk at a glance with a clear score.'],
                            [Code2, 'Multi-Language', 'Scan eight popular programming language groups.'],
                            [History, 'Scan History', 'Keep a record of recent scans in your workspace.'],
                            [LockKeyhole, 'Actionable Fixes', 'See evidence, severity and practical remediation.']
                        ].map(([I, t, d]) => (
                            <article className="feature" key={t}><I /><h3>{t}</h3><p>{d}</p></article>
                        ))}
                    </div>
                </section>
                <section id="how" className="section how">
                    <div className="eyebrow">SIMPLE BY DESIGN</div>
                    <h2>Three steps to safer code</h2>
                    <div className="steps">
                        <article><b>01</b><h3>Paste or import code</h3><p>Use the editor, upload a file, or import a public GitHub repository.</p></article>
                        <article><b>02</b><h3>Choose scan depth</h3><p>Run a quick pattern scan, standard review, or deeper AI-assisted audit.</p></article>
                        <article><b>03</b><h3>Fix with confidence</h3><p>Review findings, apply remediation and export your report.</p></article>
                    </div>
                </section>
                <footer>© 2026 Code Sight. Built for developers who care about security.</footer>
            </div>
        );
    }

    if (!authed || !token) {
        return (
            <main className="auth">
                <section className="authbox">
                    <h1>Please sign in</h1>
                    <button className="primary" onClick={() => { setAuthMode('signin'); setPage('auth'); }}>
                        Sign In <ArrowRight size={17} />
                    </button>
                </section>
            </main>
        );
    }

    return (
        <div className="workspace">
            <aside className="sidebar">
                <button className="brand" onClick={() => setPage('home')}><ShieldCheck /> Code Sight</button>
                <div className="sidecap">WORKSPACE</div>
                {[
                    ['Scanner', ScanLine], ['History', History], ['Profile', User], ['Settings', Settings]
                ].map(([t, I]) => (
                    <button className={`navitem ${nav === t ? 'active' : ''}`} onClick={() => setNav(t)} key={t}>
                        <I size={18} />{t}
                    </button>
                ))}
                <div className="sidebottom">
                    <div className="userdot">{name[0]?.toUpperCase()}</div>
                    <div><b>{name}</b><small>{email || 'developer@example.com'}</small></div>
                    <button title="Sign out" onClick={logout}><LogOut size={17} /></button>
                </div>
            </aside>

            <main className="main">
                <div className="pagehead">
                    <div>
                        <div className="eyebrow">PROJECT / MY PROJECT</div>
                        <h1>{nav === 'Scanner' ? 'Code Scanner' : nav}</h1>
                    </div>
                    <span className="ready"><i /> Scanner ready</span>
                </div>

                {nav === 'Scanner' ? (
                    <>
                        <section className="config card">
                            <div className="configrow">
                                <label>Language
                                    <select value={lang} onChange={e => {
                                        setLang(e.target.value);
                                        setCode(samples[e.target.value]);
                                        setFile(`sample.${ext[e.target.value]}`);
                                    }}>
                                        {langs.map(x => <option key={x}>{x}</option>)}
                                    </select>
                                </label>
                                <label>Framework<input placeholder="Optional (e.g. Express, Spring Boot)" /></label>
                                <label>Scan scope
                                    <select value={scope} onChange={e => setScope(e.target.value)}>
                                        <option>Selected file</option><option>Whole project</option>
                                    </select>
                                </label>
                            </div>
                            <div className="modes">
                                {[
                                    ['Quick Scan', 'Pattern matching only · Fast results'],
                                    ['Standard', 'Patterns + AI analysis'],
                                    ['Deep Analysis', 'Security, performance & best practices']
                                ].map(([m, d]) => (
                                    <button className={`mode ${mode === m ? 'chosen' : ''}`} onClick={() => setMode(m)} key={m}>
                                        <b>{m}</b><small>{d}</small>
                                    </button>
                                ))}
                            </div>
                        </section>

                        <section className="card source">
                            <div className="tabs">
                                <b><Code2 size={17} /> Code Editor</b>
                                <button onClick={() => document.getElementById('fileup').click()}><Upload size={16} /> Upload file</button>
                                <input hidden id="fileup" type="file" onChange={e => {
                                    const f = e.target.files?.[0];
                                    if (f) {
                                        setFile(f.name);
                                        const reader = new FileReader();
                                        reader.onload = () => setCode(String(reader.result));
                                        reader.readAsText(f);
                                    }
                                }} />
                            </div>
                            <div className="github">
                                <FolderGit2 size={18} />
                                <input value={repo} onChange={e => setRepo(e.target.value)}
                                       placeholder="Paste public GitHub repository or file URL" />
                                <button className="secondary" disabled={!repo || busy} onClick={fetchRepo}>Fetch</button>
                            </div>
                            {files.length > 0 && (
                                <div className="filelist">
                                    {files.map(f => (
                                        <button key={f.path} className={file === f.path ? 'selected' : ''}
                                                onClick={() => loadGitFile(f)}>
                                            <FileCode2 size={14} />{f.path}
                                        </button>
                                    ))}
                                </div>
                            )}
                            <div className="editorhead"><span>{file}</span><span>{lang.toUpperCase()}</span></div>
                            <Editor
                                height="330px"
                                language={{
                                    JavaScript: 'javascript', TypeScript: 'typescript', 'C/C++': 'cpp',
                                    Python: 'python', Java: 'java', Go: 'go', Rust: 'rust', PHP: 'php'
                                }[lang]}
                                theme="vs-dark"
                                value={code}
                                onChange={v => setCode(v || '')}
                                options={{ minimap: { enabled: false }, fontSize: 13, scrollBeyondLastLine: false, wordWrap: 'on' }}
                            />
                            <div className="runrow">
                                <span>{code.split('\n').length} lines · {lang}</span>
                                <button className="primary" disabled={busy || !code.trim()} onClick={scan}>
                                    <Play size={16} />{busy ? 'Working…' : 'Run Analysis'}
                                </button>
                            </div>
                            {message && <p className="notice">{message}</p>}
                        </section>

                        <section className="results">
                            <div className="resulthead">
                                <div><div className="eyebrow">SCAN REPORT</div><h2>Analysis Results</h2></div>
                                <div>
                                    <button className="secondary" onClick={exportCsv} disabled={!findings.length}>
                                        <Download size={15} /> CSV
                                    </button>
                                    <button className="secondary" onClick={() => window.print()}>PDF / Print</button>
                                </div>
                            </div>
                            <div className="scorecard card">
                                <div className="score"><b>{score}</b><small>/100</small></div>
                                <div><b>{findings.length} issue{findings.length === 1 ? '' : 's'} found</b><p>{lang} · {mode} · {scope}</p></div>
                                <div className="severitycount">
                                    <b className="high">{findings.filter(x => x.severity === 'HIGH').length} High</b>
                                    <b className="med">{findings.filter(x => x.severity === 'MEDIUM').length} Medium</b>
                                </div>
                            </div>
                            {scanMeta && (
                                <div className="notice assessment">
                                    <b>Limited security assessment · {scanMeta.confidence} confidence</b>
                                    <p>{scanMeta.message}</p>
                                    {scanMeta.aiStatus && (
                                        <small className="ai-status">
                                            Groq AI: {scanMeta.aiStatus.replaceAll('_', ' ')}
                                            {scanMeta.aiMessage ? ` — ${scanMeta.aiMessage}` : ''}
                                        </small>
                                    )}
                                    <small>Not checked: {scanMeta.notPerformed.join(' · ')}</small>
                                </div>
                            )}
                            <div className="filters">
                                {['All', 'Security', 'Quality'].map(x => (
                                    <button key={x} className={filter === x ? 'selected' : ''} onClick={() => setFilter(x)}>
                                        {x} {x === 'All' ? findings.length : findings.filter(f => f.category === x).length}
                                    </button>
                                ))}
                            </div>
                            {filtered.length ? filtered.map((f, i) => (
                                <article className="finding card" key={`${f.id}-${f.file}-${f.line}-${i}`}>
                                    <div className="findingtop">
                                        <div>
                                            <span className={`sev ${f.severity.toLowerCase()}`}>{f.severity}</span>
                                            <b>{f.title}</b><small>{f.id} · {f.file} · Line {f.line}</small>
                                        </div>
                                        <select value={f.status} onChange={e => updateStatus(findings.indexOf(f), e.target.value)}>
                                            <option>Open</option><option>Fixed</option><option>Ignored</option>
                                        </select>
                                    </div>
                                    <p>{f.description}</p>
                                    <pre>{f.evidence}</pre>
                                    <div className="fix"><b>Recommended fix</b><p>{f.fix}</p></div>
                                </article>
                            )) : (
                                <div className="empty card">
                                    <CheckCircle2 /><b>No findings to show</b>
                                    <p>Run an analysis to see security results here.</p>
                                </div>
                            )}
                        </section>
                    </>
                ) : nav === 'History' ? (
                    <section className="card history">
                        {history.length ? history.map((h, i) => (
                            <div key={`${h.file}-${h.date}-${i}`}>
                                <b>{h.file}</b><span>{h.language} · {h.mode} · {h.date}</span>
                                <strong>{h.count} issues · {h.score}/100</strong>
                            </div>
                        )) : <p>No scans yet. Run your first analysis from Scanner.</p>}
                    </section>
                ) : (
                    <section className="card history">
                        <h2>{nav}</h2>
                        <p>{nav === 'Profile'
                            ? `Signed in as ${name} (${email || 'account email unavailable'}).`
                            : 'Workspace preferences and account options.'}</p>
                        {nav === 'Settings' && <p>Your account is protected using JWT authentication.</p>}
                    </section>
                )}
            </main>
        </div>
    );
}

export default App;
