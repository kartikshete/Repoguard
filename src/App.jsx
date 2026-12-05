import { useEffect, useState } from 'react';
import ScanHistory from './components/ScanHistory.jsx';

const AI_REVIEW_STATUSES = new Set([
  'not_started',
  'not_configured',
  'completed',
  'failed',
]);
const NPM_AUDIT_STATUSES = new Set([
  'not_started',
  'running',
  'not_applicable',
  'completed',
  'failed',
]);
const NPM_AUDIT_STATUS_LABELS = {
  not_started: 'Not started',
  running: 'Running',
  not_applicable: 'Not applicable',
  completed: 'Completed',
  failed: 'Failed',
};

function getNpmAuditStatusLabel(status) {
  return NPM_AUDIT_STATUS_LABELS[status] ?? 'Not started';
}

function isSafeGitHubUrl(value) {
  if (typeof value !== 'string') {
    return false;
  }

  try {
    const url = new URL(value);
    return (
      url.protocol === 'https:' &&
      url.hostname === 'github.com' &&
      !url.username &&
      !url.password &&
      !url.port &&
      !url.search &&
      !url.hash
    );
  } catch {
    return false;
  }
}

function isRepositorySummary(repository) {
  return (
    repository &&
    typeof repository === 'object' &&
    !Array.isArray(repository) &&
    Number.isSafeInteger(repository.id) &&
    typeof repository.name === 'string' &&
    typeof repository.fullName === 'string' &&
    (typeof repository.description === 'string' ||
      repository.description === null) &&
    (typeof repository.language === 'string' || repository.language === null) &&
    (typeof repository.defaultBranch === 'string' ||
      repository.defaultBranch === null) &&
    (typeof repository.updatedAt === 'string' || repository.updatedAt === null) &&
    typeof repository.archived === 'boolean' &&
    typeof repository.fork === 'boolean' &&
    isSafeGitHubUrl(repository.htmlUrl)
  );
}

function isScanFinding(finding) {
  return (
    finding &&
    typeof finding === 'object' &&
    !Array.isArray(finding) &&
    typeof finding.tool === 'string' &&
    typeof finding.ruleId === 'string' &&
    typeof finding.title === 'string' &&
    typeof finding.message === 'string' &&
    ['critical', 'high', 'medium', 'low', 'info'].includes(finding.severity) &&
    (typeof finding.filePath === 'string' || finding.filePath === null) &&
    (finding.startLine === null ||
      (Number.isSafeInteger(finding.startLine) && finding.startLine >= 1)) &&
    (finding.endLine === null ||
      (Number.isSafeInteger(finding.endLine) && finding.endLine >= 1))
  );
}

function isScanAiReview(review, findingCount) {
  return (
    review &&
    typeof review === 'object' &&
    !Array.isArray(review) &&
    Number.isSafeInteger(review.findingIndex) &&
    review.findingIndex >= 0 &&
    review.findingIndex < findingCount &&
    typeof review.explanation === 'string' &&
    review.explanation.length > 0 &&
    review.explanation.length <= 2000 &&
    typeof review.remediation === 'string' &&
    review.remediation.length > 0 &&
    review.remediation.length <= 2000 &&
    ['low', 'medium', 'high'].includes(review.confidence)
  );
}

function isScanResponse(scan) {
  return (
    scan &&
    typeof scan === 'object' &&
    !Array.isArray(scan) &&
    typeof scan.id === 'string' &&
    /^[a-f0-9]{24}$/i.test(scan.id) &&
    typeof scan.repositoryFullName === 'string' &&
    typeof scan.defaultBranch === 'string' &&
    typeof scan.commitSha === 'string' &&
    /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(scan.commitSha) &&
    ['queued', 'running', 'completed', 'failed'].includes(scan.status) &&
    AI_REVIEW_STATUSES.has(scan.aiReviewStatus) &&
    NPM_AUDIT_STATUSES.has(scan.npmAuditStatus ?? 'not_started') &&
    Array.isArray(scan.findings) &&
    scan.findings.every(isScanFinding) &&
    Array.isArray(scan.aiReviews) &&
    scan.aiReviews.every((review) =>
      isScanAiReview(review, scan.findings.length),
    )
  );
}

function isScanSummary(scan) {
  return (
    scan &&
    typeof scan === 'object' &&
    !Array.isArray(scan) &&
    typeof scan.id === 'string' &&
    /^[a-f0-9]{24}$/i.test(scan.id) &&
    typeof scan.repositoryFullName === 'string' &&
    typeof scan.defaultBranch === 'string' &&
    typeof scan.commitSha === 'string' &&
    /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(scan.commitSha) &&
    ['queued', 'running', 'completed', 'failed'].includes(scan.status) &&
    AI_REVIEW_STATUSES.has(scan.aiReviewStatus) &&
    NPM_AUDIT_STATUSES.has(scan.npmAuditStatus ?? 'not_started') &&
    typeof scan.createdAt === 'string' &&
    Number.isFinite(Date.parse(scan.createdAt)) &&
    (scan.completedAt === null ||
      (typeof scan.completedAt === 'string' &&
        Number.isFinite(Date.parse(scan.completedAt))))
  );
}

function isScanHistoryResponse(payload) {
  return (
    payload &&
    typeof payload === 'object' &&
    !Array.isArray(payload) &&
    Array.isArray(payload.scans) &&
    payload.scans.every(isScanSummary) &&
    (payload.nextCursor === null ||
      (typeof payload.nextCursor === 'string' &&
        /^[a-f0-9]{24}$/i.test(payload.nextCursor)))
  );
}

function formatUpdatedAt(value) {
  const timestamp = Date.parse(value);

  if (!Number.isFinite(timestamp)) {
    return null;
  }

  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' }).format(
    timestamp,
  );
}

export default function App() {
  const [sessionState, setSessionState] = useState('loading');
  const [user, setUser] = useState(null);
  const [errorMessage, setErrorMessage] = useState('');
  const [isSigningOut, setIsSigningOut] = useState(false);
  const [repositories, setRepositories] = useState([]);
  const [repositoryState, setRepositoryState] = useState('idle');
  const [repositoryError, setRepositoryError] = useState('');
  const [hasMoreRepositories, setHasMoreRepositories] = useState(false);
  const [repositoryAttempt, setRepositoryAttempt] = useState(0);
  const [scanTarget, setScanTarget] = useState(null);
  const [scanError, setScanError] = useState('');
  const [scanResult, setScanResult] = useState(null);
  const [scanHistory, setScanHistory] = useState(null);
  const [scanHistoryCursor, setScanHistoryCursor] = useState(null);
  const [scanHistoryLoading, setScanHistoryLoading] = useState(false);
  const [scanHistoryLoadingMore, setScanHistoryLoadingMore] = useState(false);
  const [scanHistoryError, setScanHistoryError] = useState('');
  const [activeScanId, setActiveScanId] = useState(null);

  function clearSignedInWorkspace() {
    setUser(null);
    setSessionState('signed-out');
    setRepositories([]);
    setRepositoryState('idle');
    setScanTarget(null);
    setScanError('');
    setScanResult(null);
    setScanHistory(null);
    setScanHistoryCursor(null);
    setScanHistoryError('');
    setActiveScanId(null);
  }

  useEffect(() => {
    const controller = new AbortController();

    async function loadSession() {
      try {
        const response = await fetch('/api/auth/me', {
          credentials: 'include',
          signal: controller.signal,
        });

        if (response.status === 401) {
          clearSignedInWorkspace();
          return;
        }

        if (!response.ok) {
          throw new Error('The session request failed.');
        }

        const payload = await response.json();

        if (!payload.user || typeof payload.user.username !== 'string') {
          throw new Error('The session response was invalid.');
        }

        setUser(payload.user);
        setSessionState('signed-in');
      } catch {
        if (controller.signal.aborted) {
          return;
        }

        setUser(null);
        setSessionState('error');
        setErrorMessage(
          'Could not load your RepoGuard session. Check that the API is available and try again.',
        );
      }
    }

    loadSession();

    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (sessionState !== 'signed-in' || !user) {
      return undefined;
    }

    const controller = new AbortController();

    async function loadRepositories() {
      setRepositoryState('loading');
      setRepositoryError('');

      try {
        const response = await fetch('/api/repositories', {
          credentials: 'include',
          signal: controller.signal,
        });

        if (response.status === 401) {
          clearSignedInWorkspace();
          return;
        }

        if (!response.ok) {
          throw new Error('The repository request failed.');
        }

        const payload = await response.json();

        if (
          !Array.isArray(payload.repositories) ||
          typeof payload.hasMore !== 'boolean' ||
          !payload.repositories.every(isRepositorySummary)
        ) {
          throw new Error('The repository response was invalid.');
        }

        setRepositories(payload.repositories);
        setHasMoreRepositories(payload.hasMore);
        setRepositoryState('loaded');
      } catch {
        if (controller.signal.aborted) {
          return;
        }

        setRepositoryState('error');
        setRepositoryError(
          'Could not load public repositories. Check the API connection and try again.',
        );
      }
    }

    loadRepositories();

    return () => controller.abort();
  }, [repositoryAttempt, sessionState, user]);

  async function handleSignOut() {
    setIsSigningOut(true);
    setErrorMessage('');

    try {
      const response = await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'include',
      });

      if (!response.ok) {
        throw new Error('The logout request failed.');
      }

      clearSignedInWorkspace();
    } catch {
      setErrorMessage('Could not sign out. Please try again.');
    } finally {
      setIsSigningOut(false);
    }
  }

  async function handleScan(repository) {
    if (scanTarget !== null || activeScanId !== null) {
      return;
    }

    setScanTarget(repository.id);
    setScanError('');
    setScanResult(null);

    try {
      const response = await fetch(
        `/api/repositories/${encodeURIComponent(repository.name)}/scans`,
        {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ repositoryId: repository.id }),
        },
      );

      if (response.status === 401) {
        clearSignedInWorkspace();
        return;
      }

      let payload;

      try {
        payload = await response.json();
      } catch {
        throw new Error('The scan response was invalid.');
      }

      if (!response.ok) {
        const message =
          typeof payload?.error === 'string' && payload.error.length <= 300
            ? payload.error
            : 'Could not complete the repository scan.';
        throw new Error(message);
      }

      if (!isScanResponse(payload?.scan)) {
        throw new Error('The scan response was invalid.');
      }

      setScanResult(payload.scan);
      setScanHistory((currentScans) => {
        if (currentScans === null) {
          return currentScans;
        }

        const summary = {
          id: payload.scan.id,
          repositoryFullName: payload.scan.repositoryFullName,
          defaultBranch: payload.scan.defaultBranch,
          commitSha: payload.scan.commitSha,
          status: payload.scan.status,
          aiReviewStatus: payload.scan.aiReviewStatus,
          npmAuditStatus: payload.scan.npmAuditStatus ?? 'not_started',
          createdAt: payload.scan.createdAt,
          completedAt: payload.scan.completedAt,
        };

        return [
          summary,
          ...currentScans.filter((scan) => scan.id !== summary.id),
        ].slice(0, 20);
      });
    } catch (error) {
      setScanError(
        error instanceof Error
          ? error.message
          : 'Could not complete the repository scan.',
      );
    } finally {
      setScanTarget(null);
    }
  }

  async function handleLoadScanHistory(cursor = null) {
    const nextCursor = typeof cursor === 'string' && cursor.length > 0 ? cursor : null;
    const loadingMore = nextCursor !== null;

    if (scanHistoryLoading || scanHistoryLoadingMore) {
      return;
    }

    if (loadingMore) {
      setScanHistoryLoadingMore(true);
    } else {
      setScanHistoryLoading(true);
    }
    setScanHistoryError('');

    try {
      const query = new URLSearchParams({ limit: '20' });

      if (nextCursor) {
        query.set('cursor', nextCursor);
      }

      const response = await fetch(`/api/scans?${query.toString()}`, {
        credentials: 'include',
      });

      if (response.status === 401) {
        clearSignedInWorkspace();
        return;
      }

      let payload;

      try {
        payload = await response.json();
      } catch {
        throw new Error('The scan history response was invalid.');
      }

      if (!response.ok) {
        const message =
          typeof payload?.error === 'string' && payload.error.length <= 300
            ? payload.error
            : 'Could not load scan history.';
        throw new Error(message);
      }

      if (!isScanHistoryResponse(payload)) {
        throw new Error('The scan history response was invalid.');
      }

      setScanHistory((currentScans) => {
        if (!loadingMore || currentScans === null) {
          return payload.scans;
        }

        const existingIds = new Set(currentScans.map((scan) => scan.id));
        return [
          ...currentScans,
          ...payload.scans.filter((scan) => !existingIds.has(scan.id)),
        ];
      });
      setScanHistoryCursor(payload.nextCursor);
    } catch (error) {
      setScanHistoryError(
        error instanceof Error
          ? error.message
          : 'Could not load scan history.',
      );
    } finally {
      setScanHistoryLoading(false);
      setScanHistoryLoadingMore(false);
    }
  }

  async function handleViewScan(scanId) {
    if (activeScanId !== null || scanTarget !== null) {
      return;
    }

    setActiveScanId(scanId);
    setScanError('');

    try {
      const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, {
        credentials: 'include',
      });

      if (response.status === 401) {
        clearSignedInWorkspace();
        return;
      }

      let payload;

      try {
        payload = await response.json();
      } catch {
        throw new Error('The scan response was invalid.');
      }

      if (!response.ok) {
        const message =
          typeof payload?.error === 'string' && payload.error.length <= 300
            ? payload.error
            : 'Could not load scan results.';
        throw new Error(message);
      }

      if (!isScanResponse(payload?.scan)) {
        throw new Error('The scan response was invalid.');
      }

      setScanResult(payload.scan);
    } catch (error) {
      setScanError(
        error instanceof Error ? error.message : 'Could not load scan results.',
      );
    } finally {
      setActiveScanId(null);
    }
  }

  return (
    <main className="app-shell">
      <header className="app-header">
        <p className="app-eyebrow">Repository intelligence</p>
        <h1>RepoGuard</h1>
        <p className="app-description">
          AI-powered code review and security analysis.
        </p>
      </header>

      <section
        className="welcome-panel"
        aria-labelledby="welcome-title"
        aria-busy={sessionState === 'loading'}
      >
        {sessionState === 'loading' ? (
          <>
            <h2 id="welcome-title">Checking your session</h2>
            <p role="status">Checking your GitHub session…</p>
          </>
        ) : user ? (
          <>
            <h2 id="welcome-title">Welcome, {user.displayName || user.username}</h2>
            <div className="user-profile">
              {user.avatarUrl ? (
                <img
                  className="user-avatar"
                  src={user.avatarUrl}
                  alt=""
                  referrerPolicy="no-referrer"
                />
              ) : null}
              <p className="user-handle">@{user.username}</p>
            </div>
            <p>Your GitHub account is connected to RepoGuard.</p>
            <section
              className="repository-section"
              aria-labelledby="repositories-title"
              aria-busy={
                repositoryState === 'loading' ||
                scanTarget !== null ||
                activeScanId !== null
              }
            >
              <h2 id="repositories-title">Public repositories</h2>
              {repositoryState === 'loading' ? (
                <p role="status">Loading your public repositories…</p>
              ) : repositoryState === 'error' ? (
                <>
                  <p className="app-feedback" role="alert">
                    {repositoryError}
                  </p>
                  <button
                    className="auth-button"
                    type="button"
                    onClick={() => setRepositoryAttempt((attempt) => attempt + 1)}
                  >
                    Try again
                  </button>
                </>
              ) : repositories.length === 0 ? (
                <p>No public repositories were found for this account.</p>
              ) : (
                <>
                  <ul className="repository-list">
                    {repositories.map((repository) => {
                      const updatedAt = formatUpdatedAt(repository.updatedAt);

                      return (
                        <li key={repository.id} className="repository-card">
                          <h3>
                            <a
                              href={repository.htmlUrl}
                              rel="noreferrer"
                              target="_blank"
                            >
                              {repository.fullName}
                            </a>
                          </h3>
                          {repository.description ? (
                            <p>{repository.description}</p>
                          ) : null}
                          <p>
                            {repository.language || 'Language not specified'}
                            {updatedAt ? ` · Updated ${updatedAt}` : ''}
                            {repository.archived ? ' · Archived' : ''}
                          </p>
                          <button
                            className="auth-button"
                            type="button"
                            onClick={() => handleScan(repository)}
                            disabled={scanTarget !== null || activeScanId !== null}
                          >
                            {scanTarget === repository.id
                              ? 'Scanning…'
                              : 'Run security scan'}
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                  {hasMoreRepositories ? (
                    <p>
                      More repositories are available. This list shows the 100
                      most recently updated public repositories.
                    </p>
                  ) : null}
                </>
              )}
              {scanError ? (
                <p className="app-feedback" role="alert">
                  {scanError}
                </p>
              ) : null}
              {scanTarget !== null ? (
                <p role="status">Scanning the selected repository…</p>
              ) : null}
              {scanResult ? (
                <section
                  className="scan-results"
                  aria-labelledby="scan-results-title"
                  aria-live="polite"
                >
                  <h3 id="scan-results-title">
                    Scan results for {scanResult.repositoryFullName}
                  </h3>
                  <p>
                    Commit {scanResult.commitSha.slice(0, 12)} ·{' '}
                    {scanResult.findings.length} finding
                    {scanResult.findings.length === 1 ? '' : 's'}
                  </p>
                  <p>
                    npm audit:{' '}
                    {getNpmAuditStatusLabel(scanResult.npmAuditStatus)}
                  </p>
                  {scanResult.status !== 'completed' ? (
                    <p>
                      This scan is {scanResult.status}; findings are not
                      available.
                    </p>
                  ) : scanResult.findings.length === 0 ? (
                    <p>No findings were reported by the configured scanners.</p>
                  ) : (
                    <ul className="scan-finding-list">
                      {scanResult.findings.map((finding, index) => (
                        <li
                          className="scan-finding"
                          key={`${finding.ruleId}-${finding.filePath}-${finding.startLine}-${index}`}
                        >
                          <p>
                            <strong>{finding.title}</strong>{' '}
                            <span>{finding.severity.toUpperCase()}</span>
                          </p>
                          <p>{finding.message}</p>
                          {finding.filePath ? (
                            <p>
                              <code>
                                {finding.filePath}
                                {finding.startLine
                                  ? `:${finding.startLine}`
                                  : ''}
                              </code>
                            </p>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  )}
                  {scanResult.aiReviewStatus === 'not_configured' ? (
                    <p>Gemini review is not configured. Scanner findings are shown.</p>
                  ) : null}
                  {scanResult.aiReviewStatus === 'failed' ? (
                    <p>
                      Gemini review could not be completed. Scanner findings are
                      still available.
                    </p>
                  ) : null}
                  {scanResult.aiReviewStatus === 'completed' &&
                  scanResult.aiReviews.length > 0 ? (
                    <section aria-labelledby="gemini-reviews-title">
                      <h4 id="gemini-reviews-title">Gemini review guidance</h4>
                      <ul className="scan-finding-list">
                        {scanResult.aiReviews.map((review) => {
                          const finding = scanResult.findings[review.findingIndex];

                          return (
                            <li
                              className="scan-finding"
                              key={`ai-review-${review.findingIndex}`}
                            >
                              <p>
                                <strong>{finding.title}</strong>{' '}
                                <span>
                                  {review.confidence.toUpperCase()} CONFIDENCE
                                </span>
                              </p>
                              <p>{review.explanation}</p>
                              <p>
                                <strong>Suggested remediation</strong>
                              </p>
                              <p>{review.remediation}</p>
                            </li>
                          );
                        })}
                      </ul>
                    </section>
                  ) : null}
                </section>
              ) : null}
              <ScanHistory
                scans={scanHistory}
                nextCursor={scanHistoryCursor}
                isLoading={scanHistoryLoading}
                isLoadingMore={scanHistoryLoadingMore}
                activeScanId={
                  scanTarget !== null ? 'scan-running' : activeScanId
                }
                error={scanHistoryError}
                onLoad={handleLoadScanHistory}
                onLoadMore={handleLoadScanHistory}
                onViewScan={handleViewScan}
              />
            </section>
            <button
              className="auth-button"
              type="button"
              onClick={handleSignOut}
              disabled={
                isSigningOut || scanTarget !== null || activeScanId !== null
              }
            >
              {isSigningOut ? 'Signing out…' : 'Sign out'}
            </button>
          </>
        ) : (
          <>
            <h2 id="welcome-title">Connect your GitHub account</h2>
            <p>
              Sign in to access your RepoGuard workspace. Repository reviews
              will appear here when you add one.
            </p>
            <a className="auth-button" href="/api/auth/github">
              Continue with GitHub
            </a>
          </>
        )}

        {errorMessage ? (
          <p className="app-feedback" role="alert">
            {errorMessage}
          </p>
        ) : null}
      </section>
    </main>
  );
}
