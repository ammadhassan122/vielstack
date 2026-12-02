'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';

interface AttackLog {
  id: string;
  timestamp: string;
  ip: string;
  method: string;
  path: string;
  attackType: string;
  payload: string;
  score: number;
  deceptionResponse: unknown;
  status: string;
}

interface RuleDraft {
  id: string;
  attackType: string;
  targetPath: string;
  regexPattern: string;
  confidence: number;
  sourcePayload: string;
}

const LOGS_ENDPOINT =
  process.env.NEXT_PUBLIC_MIRAGE_LOGS_URL || 'http://localhost:4000/api/mirage/logs';

const SAMPLE_RULE_DRAFTS: RuleDraft[] = [
  {
    id: 'draft-sqli-union',
    attackType: 'SQL Injection',
    targetPath: '/api/login',
    regexPattern: String.raw`/\bunion\b\s+(?:all\s+)?\bselect\b|'\s+or\s+1\s*=\s*1/i`,
    confidence: 0.96,
    sourcePayload: "admin' OR 1=1 --",
  },
  {
    id: 'draft-xss-script',
    attackType: 'Cross-Site Scripting (XSS)',
    targetPath: '/api/products',
    regexPattern: String.raw`/<\s*script\b|\bon(?:error|load)\s*=/i`,
    confidence: 0.94,
    sourcePayload: '<script>alert(1)</script>',
  },
  {
    id: 'draft-behavioral-burst',
    attackType: 'Behavioral Anomaly',
    targetPath: '/api/*',
    regexPattern: String.raw`/(?:[^\w\s]{6,}|(?:\.\.[\\/]){2,})/i`,
    confidence: 0.87,
    sourcePayload: 'High special-character ratio anomaly',
  },
];

function buildRuleDraftFromLog(log: AttackLog): RuleDraft {
  const escapedSnippet = (log.payload || '')
    .slice(0, 36)
    .replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  let regexPattern = String.raw`/${escapedSnippet || 'anomaly_signature'}/i`;
  if (log.attackType === 'SQL Injection') {
    regexPattern = String.raw`/(?:'\s*or\s+\d+=\d+|\bunion\b\s+\bselect\b|;\s*drop\s+table)/i`;
  } else if (log.attackType === 'Cross-Site Scripting (XSS)') {
    regexPattern = String.raw`/(?:<\s*\/?\s*script\b|\bon(?:error|load|click)\s*=)/i`;
  } else if (log.attackType === 'Path Traversal') {
    regexPattern = String.raw`/(?:\.\.[\\/]){1,}(?:etc[\\/]passwd|\.env)/i`;
  } else if (log.attackType === 'Command Injection') {
    regexPattern = String.raw`/(?:;|\||&&)\s*(?:rm\s+-rf|cat|wget|curl|whoami)\b/i`;
  }

  return {
    id: `draft-${log.id}`,
    attackType: log.attackType,
    targetPath: log.path || '/',
    regexPattern,
    confidence: Math.min(0.99, Math.max(0.75, Number((log.score || 0.85).toFixed(2)))),
    sourcePayload: log.payload || '(empty payload)',
  };
}

function attackBadgeClass(attackType: string): string {
  switch (attackType) {
    case 'SQL Injection':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/30';
    case 'Cross-Site Scripting (XSS)':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
    case 'Path Traversal':
      return 'bg-orange-500/15 text-orange-300 border-orange-500/30';
    case 'Command Injection':
      return 'bg-red-500/15 text-red-300 border-red-500/30';
    case 'Behavioral Anomaly':
      return 'bg-violet-500/15 text-violet-300 border-violet-500/30';
    default:
      return 'bg-slate-500/15 text-slate-300 border-slate-500/30';
  }
}

export default function DashboardPage() {
  const [logs, setLogs] = useState<AttackLog[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string>('Never');
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);
  const [expandedRows, setExpandedRows] = useState<Record<string, boolean>>({});
  const [approvedRules, setApprovedRules] = useState<Record<string, boolean>>({});

  const fetchLogs = useCallback(async () => {
    try {
      const response = await fetch(LOGS_ENDPOINT, { cache: 'no-store' });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const data: AttackLog[] = await response.json();
      setLogs(Array.isArray(data) ? data : []);
      setError(null);
      setLastUpdated(new Date().toLocaleTimeString());
    } catch (err) {
      setError(
        err instanceof Error
          ? `Unable to reach ${LOGS_ENDPOINT} (${err.message})`
          : 'Unable to fetch attack logs'
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  useEffect(() => {
    if (!autoRefresh) return;
    const interval = setInterval(fetchLogs, 3000);
    return () => clearInterval(interval);
  }, [autoRefresh, fetchLogs]);

  const metrics = useMemo(() => {
    const total = logs.length;
    const sqliXssCount = logs.filter(
      (l) => l.attackType === 'SQL Injection' || l.attackType === 'Cross-Site Scripting (XSS)'
    ).length;
    const avgScore =
      total > 0
        ? (logs.reduce((acc, item) => acc + (Number(item.score) || 0), 0) / total).toFixed(2)
        : '0.00';

    return { total, sqliXssCount, avgScore };
  }, [logs]);

  const ruleDrafts = useMemo(() => {
    if (logs.length === 0) return SAMPLE_RULE_DRAFTS;
    const seenTypes = new Set<string>();
    const generated: RuleDraft[] = [];
    for (const log of logs) {
      const key = `${log.attackType}:${log.path}`;
      if (seenTypes.has(key)) continue;
      seenTypes.add(key);
      generated.push(buildRuleDraftFromLog(log));
      if (generated.length >= 4) break;
    }
    return generated;
  }, [logs]);

  const toggleRow = (id: string) => {
    setExpandedRows((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const toggleRuleApproval = (id: string) => {
    setApprovedRules((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800/80 bg-slate-900/60 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-300 font-bold">
              MS
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-white">
                MirageShield SOC
              </h1>
              <p className="text-xs text-slate-400">
                Real-Time Deception Telemetry &amp; Behavioral Defense
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900 px-3 py-1 text-xs text-slate-300">
              <span
                className={`h-2 w-2 rounded-full ${
                  error ? 'bg-rose-500' : 'bg-emerald-400 animate-pulse'
                }`}
              />
              {error ? 'Victim App Offline' : `Live • Updated ${lastUpdated}`}
            </span>

            <button
              type="button"
              onClick={() => setAutoRefresh((prev) => !prev)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                autoRefresh
                  ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200 hover:bg-cyan-500/20'
                  : 'border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700'
              }`}
            >
              Auto-Refresh (3s): {autoRefresh ? 'ON' : 'OFF'}
            </button>

            <button
              type="button"
              onClick={fetchLogs}
              className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
            >
              Refresh Now
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        {error && (
          <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
            {error}. Start <code className="rounded bg-rose-950/60 px-1.5 py-0.5">demo-victim-app</code> on port 4000 to stream live attacks.
          </div>
        )}

        {/* Top Summary Cards */}
        <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Total Intercepted Attacks
            </p>
            <p className="mt-2 text-3xl font-bold text-white">{metrics.total}</p>
            <p className="mt-1 text-xs text-slate-400">Trapped in deception layer</p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              SQLi / XSS Count
            </p>
            <p className="mt-2 text-3xl font-bold text-amber-300">{metrics.sqliXssCount}</p>
            <p className="mt-1 text-xs text-slate-400">High-risk injection probes</p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Average Threat Score
            </p>
            <p className="mt-2 text-3xl font-bold text-rose-300">{metrics.avgScore}</p>
            <p className="mt-1 text-xs text-slate-400">Combined signature &amp; ML score</p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Active Deception Mode
            </p>
            <p className="mt-2 text-2xl font-bold text-cyan-300">Groq LLM</p>
            <p className="mt-1 text-xs text-emerald-400">llama-3.1-8b-instant + Fallback</p>
          </div>
        </section>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          {/* Live Attack Logs Table */}
          <section className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <div>
                <h2 className="text-base font-semibold text-white">Live Attack Logs</h2>
                <p className="text-xs text-slate-400">
                  Newest intercepted payloads and generated decoy responses
                </p>
              </div>
              <span className="rounded-md bg-slate-800 px-2.5 py-1 text-xs text-slate-300">
                Showing {logs.length} / 50
              </span>
            </div>

            {loading ? (
              <div className="p-8 text-center text-sm text-slate-400">
                Loading attack telemetry...
              </div>
            ) : logs.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-400">
                No attacks intercepted yet. Send a test SQLi, XSS, or anomaly payload to{' '}
                <code className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-200">
                  http://localhost:4000
                </code>
                .
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-950/60 text-slate-400 uppercase">
                    <tr>
                      <th className="px-4 py-3">Timestamp</th>
                      <th className="px-4 py-3">IP</th>
                      <th className="px-4 py-3">Method &amp; Path</th>
                      <th className="px-4 py-3">Attack Type</th>
                      <th className="px-4 py-3">Payload</th>
                      <th className="px-4 py-3">Score</th>
                      <th className="px-4 py-3 text-right">Decoy</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {logs.map((log) => {
                      const isExpanded = Boolean(expandedRows[log.id]);
                      return (
                        <FragmentRow
                          key={log.id}
                          log={log}
                          isExpanded={isExpanded}
                          onToggle={() => toggleRow(log.id)}
                        />
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Self-Learning Rule Drafts (Preview) */}
          <section className="rounded-xl border border-slate-800 bg-slate-900/70 flex flex-col">
            <div className="border-b border-slate-800 px-5 py-4">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-semibold text-white">
                  Self-Learning Rule Drafts (Preview)
                </h2>
                <span className="rounded-full bg-cyan-500/15 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
                  AI-Drafted
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Candidate regex rules synthesized from recent intercepted payloads
              </p>
            </div>

            <div className="flex-1 space-y-3 p-4">
              {ruleDrafts.map((draft) => {
                const isApproved = Boolean(approvedRules[draft.id]);
                return (
                  <div
                    key={draft.id}
                    className={`rounded-lg border p-3.5 transition ${
                      isApproved
                        ? 'border-emerald-500/40 bg-emerald-500/5'
                        : 'border-slate-800 bg-slate-950/60'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${attackBadgeClass(
                          draft.attackType
                        )}`}
                      >
                        {draft.attackType}
                      </span>
                      <span className="text-[11px] text-slate-400">
                        Conf: {(draft.confidence * 100).toFixed(0)}%
                      </span>
                    </div>

                    <p className="mt-2 text-[11px] text-slate-400">
                      Target: <code className="text-slate-200">{draft.targetPath}</code>
                    </p>

                    <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-2 text-[11px] text-cyan-300">
                      {draft.regexPattern}
                    </pre>

                    <div className="mt-3 flex items-center justify-between gap-2">
                      <span className="truncate text-[11px] text-slate-500" title={draft.sourcePayload}>
                        Trigger: {draft.sourcePayload}
                      </span>
                      <button
                        type="button"
                        onClick={() => toggleRuleApproval(draft.id)}
                        className={`shrink-0 rounded-md px-2.5 py-1 text-xs font-medium transition ${
                          isApproved
                            ? 'bg-emerald-500 text-slate-950 hover:bg-emerald-400'
                            : 'border border-slate-700 bg-slate-800 text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200'
                        }`}
                      >
                        {isApproved ? 'Active ✓' : 'Approve & Activate'}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        </div>
      </main>
    </div>
  );
}

function FragmentRow({
  log,
  isExpanded,
  onToggle,
}: {
  log: AttackLog;
  isExpanded: boolean;
  onToggle: () => void;
}) {
  return (
    <>
      <tr className="hover:bg-slate-800/40 transition-colors">
        <td className="whitespace-nowrap px-4 py-3 text-slate-400">
          {new Date(log.timestamp).toLocaleTimeString()}
        </td>
        <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-300">{log.ip}</td>
        <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-200">
          <span className="mr-1.5 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-cyan-300">
            {log.method}
          </span>
          {log.path}
        </td>
        <td className="whitespace-nowrap px-4 py-3">
          <span
            className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${attackBadgeClass(
              log.attackType
            )}`}
          >
            {log.attackType}
          </span>
        </td>
        <td className="max-w-[200px] truncate px-4 py-3 font-mono text-slate-300" title={log.payload}>
          {log.payload || '—'}
        </td>
        <td className="whitespace-nowrap px-4 py-3 font-semibold text-rose-300">
          {Number(log.score).toFixed(2)}
        </td>
        <td className="whitespace-nowrap px-4 py-3 text-right">
          <button
            type="button"
            onClick={onToggle}
            className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200"
          >
            {isExpanded ? 'Hide' : 'Inspect'}
          </button>
        </td>
      </tr>
      {isExpanded && (
        <tr className="bg-slate-950/80">
          <td colSpan={7} className="px-4 py-3">
            <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
              <div className="mb-1.5 flex items-center justify-between text-[11px] text-slate-400">
                <span>AI Deception Response Returned to Attacker</span>
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-300">
                  {log.status}
                </span>
              </div>
              <pre className="max-h-48 overflow-auto text-[11px] text-emerald-300">
                {JSON.stringify(log.deceptionResponse, null, 2)}
              </pre>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
