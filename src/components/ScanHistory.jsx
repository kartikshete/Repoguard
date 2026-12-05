function formatScanDate(value) {
  const timestamp = Date.parse(value);

  if (!Number.isFinite(timestamp)) {
    return 'Date unavailable';
  }

  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  }).format(timestamp);
}

function getStatusLabel(status) {
  return status.charAt(0).toUpperCase() + status.slice(1);
}

function getAiReviewStatusLabel(status) {
  const labels = {
    not_started: 'Not started',
    not_configured: 'Not configured',
    completed: 'Completed',
    failed: 'Failed',
  };

  return labels[status] ?? 'Not started';
}

function getNpmAuditStatusLabel(status) {
  const labels = {
    not_started: 'Not started',
    running: 'Running',
    not_applicable: 'Not applicable',
    completed: 'Completed',
    failed: 'Failed',
  };

  return labels[status] ?? 'Not started';
}

export default function ScanHistory({
  scans = null,
  nextCursor = null,
  isLoading = false,
  isLoadingMore = false,
  activeScanId = null,
  error = '',
  onLoad,
  onLoadMore,
  onViewScan,
}) {
  return (
    <section className="scan-history" aria-labelledby="scan-history-title">
      <div className="scan-history-header">
        <h2 id="scan-history-title">Recent scans</h2>
        {scans === null && !isLoading && !error ? (
          <button
            className="auth-button"
            type="button"
            onClick={() => onLoad?.()}
            disabled={!onLoad}
          >
            Load scan history
          </button>
        ) : null}
      </div>

      {isLoading && scans === null ? (
        <p role="status">Loading scan history…</p>
      ) : null}

      {error ? (
        <p className="app-feedback" role="alert">
          {error}
        </p>
      ) : null}

      {error && scans === null ? (
        <button
          className="auth-button"
          type="button"
          onClick={() => onLoad?.()}
          disabled={!onLoad || isLoading}
        >
          Try again
        </button>
      ) : null}

      {scans !== null && scans.length === 0 ? (
        <p>No scans have been run for this account yet.</p>
      ) : null}

      {scans?.length > 0 ? (
        <ul className="scan-history-list">
          {scans.map((scan) => (
            <li className="scan-history-item" key={scan.id}>
              <div className="scan-history-summary">
                <h3>{scan.repositoryFullName}</h3>
                <p>
                  <span className={`scan-status scan-status--${scan.status}`}>
                    {getStatusLabel(scan.status)}
                  </span>
                  {' · '}
                  {formatScanDate(scan.createdAt)}
                </p>
                <p>
                  <span>{scan.defaultBranch}</span>
                  {' · Commit '}
                  <code>{scan.commitSha.slice(0, 12)}</code>
                </p>
                <p>
                  Gemini review:{' '}
                  <span
                    className={`scan-status scan-status--${scan.aiReviewStatus}`}
                  >
                    {getAiReviewStatusLabel(scan.aiReviewStatus)}
                  </span>
                </p>
                <p>
                  npm audit:{' '}
                  <span
                    className={`scan-status scan-status--${scan.npmAuditStatus ?? 'not_started'}`}
                  >
                    {getNpmAuditStatusLabel(scan.npmAuditStatus)}
                  </span>
                </p>
              </div>
              {scan.status === 'completed' ? (
                <button
                  className="auth-button"
                  type="button"
                  onClick={() => onViewScan?.(scan.id)}
                  disabled={!onViewScan || activeScanId !== null}
                  aria-label={`View results for ${scan.repositoryFullName}`}
                >
                  {activeScanId === scan.id ? 'Loading…' : 'View results'}
                </button>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}

      {isLoadingMore ? <p role="status">Loading more scans…</p> : null}

      {nextCursor ? (
        <button
          className="auth-button"
          type="button"
          onClick={() => onLoadMore?.(nextCursor)}
          disabled={!onLoadMore || isLoadingMore}
        >
          Load more scans
        </button>
      ) : null}
    </section>
  );
}
