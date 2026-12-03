import { afterEach, beforeEach, describe, expect, jest, test } from '@jest/globals';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import App from './App.jsx';

const testRepository = {
  id: 42,
  name: 'repoguard',
  fullName: 'kartik/repoguard',
  description: 'Code review and security analysis',
  language: 'JavaScript',
  defaultBranch: 'main',
  updatedAt: '2026-11-26T12:00:00Z',
  archived: false,
  fork: false,
  htmlUrl: 'https://github.com/kartik/repoguard',
};

function createSessionResponse(user = { username: 'kartik' }) {
  return {
    ok: true,
    status: 200,
    json: async () => ({ user }),
  };
}

function createRepositoryResponse(repositories = [], hasMore = false) {
  return {
    ok: true,
    status: 200,
    json: async () => ({ repositories, hasMore }),
  };
}

function createScanResponse(overrides = {}) {
  return {
    ok: true,
    status: 201,
    json: async () => ({
      scan: {
        id: 'a'.repeat(24),
        repositoryFullName: testRepository.fullName,
        defaultBranch: 'main',
        commitSha: 'b'.repeat(40),
        status: 'completed',
        aiReviewStatus: 'completed',
        npmAuditStatus: 'completed',
        aiReviews: [
          {
            findingIndex: 0,
            explanation: 'Dynamic execution can run attacker-controlled input.',
            remediation: 'Use explicit parsing instead of dynamic evaluation.',
            confidence: 'medium',
          },
        ],
        findings: [
          {
            tool: 'semgrep',
            ruleId: 'repoguard.javascript.dynamic-code-execution',
            severity: 'high',
            title: 'Dynamic Code Execution',
            message: 'Avoid evaluating strings as code.',
            filePath: 'src/index.js',
            startLine: 3,
            endLine: 3,
          },
        ],
        ...overrides,
      },
    }),
  };
}

const testScanSummary = {
  id: 'c'.repeat(24),
  repositoryFullName: testRepository.fullName,
  defaultBranch: 'main',
  commitSha: 'd'.repeat(40),
  status: 'completed',
  aiReviewStatus: 'not_configured',
  npmAuditStatus: 'not_applicable',
  createdAt: '2026-11-28T10:00:00.000Z',
  completedAt: '2026-11-28T10:00:05.000Z',
};

function createScanHistoryResponse(scans = [testScanSummary], nextCursor = null) {
  return {
    ok: true,
    status: 200,
    json: async () => ({ scans, nextCursor }),
  };
}

function createStoredScanResponse(overrides = {}) {
  return {
    ok: true,
    status: 200,
    json: async () => ({
      scan: {
        ...testScanSummary,
        aiReviewStatus: 'completed',
        npmAuditStatus: 'completed',
        aiReviews: [
          {
            findingIndex: 0,
            explanation: 'Dynamic execution can run attacker-controlled input.',
            remediation: 'Use explicit parsing instead of dynamic evaluation.',
            confidence: 'medium',
          },
        ],
        findings: [
          {
            tool: 'semgrep',
            ruleId: 'repoguard.javascript.dynamic-code-execution',
            severity: 'high',
            title: 'Dynamic Code Execution',
            message: 'Avoid evaluating strings as code.',
            filePath: 'src/index.js',
            startLine: 3,
            endLine: 3,
          },
        ],
        ...overrides,
      },
    }),
  };
}

beforeEach(() => {
  globalThis.fetch = jest.fn();
});

afterEach(() => {
  cleanup();
});

describe('App workspace', () => {
  test('shows a loading status while the session request is pending', () => {
    globalThis.fetch.mockReturnValue(new Promise(() => {}));

    render(<App />);

    expect(screen.getByRole('status').textContent).toBe(
      'Checking your GitHub session…',
    );
  });

  test('shows the GitHub sign-in link when there is no active session', async () => {
    globalThis.fetch.mockResolvedValue({ ok: false, status: 401 });

    render(<App />);

    expect(
      await screen.findByRole('heading', {
        name: 'Connect your GitHub account',
      }),
    ).toBeTruthy();
    expect(
      screen
        .getByRole('link', { name: 'Continue with GitHub' })
        .getAttribute('href'),
    ).toBe('/api/auth/github');
  });

  test('loads the public repository list after authentication', async () => {
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockReturnValueOnce(new Promise(() => {}));

    render(<App />);

    expect(
      await screen.findByRole('heading', { name: 'Welcome, kartik' }),
    ).toBeTruthy();
    expect(
      await screen.findByText('Loading your public repositories…'),
    ).toBeTruthy();
    expect(globalThis.fetch).toHaveBeenNthCalledWith(
      2,
      '/api/repositories',
      expect.objectContaining({ credentials: 'include' }),
    );
  });

  test('shows the authenticated profile and signs out successfully', async () => {
    globalThis.fetch
      .mockResolvedValueOnce(
        createSessionResponse({
          username: 'kartik',
          displayName: 'Kartik Shete',
        }),
      )
      .mockResolvedValueOnce(createRepositoryResponse([testRepository], true))
      .mockResolvedValueOnce({ ok: true, status: 204 });

    const user = userEvent.setup();
    render(<App />);

    expect(
      await screen.findByRole('heading', { name: 'Welcome, Kartik Shete' }),
    ).toBeTruthy();
    expect(screen.getByText('@kartik')).toBeTruthy();
    expect(
      await screen.findByRole('link', { name: 'kartik/repoguard' }),
    ).toBeTruthy();
    expect(
      screen.getByText(/100 most recently updated public repositories/),
    ).toBeTruthy();

    await user.click(await screen.findByRole('button', { name: 'Sign out' }));

    expect(
      await screen.findByRole('link', { name: 'Continue with GitHub' }),
    ).toBeTruthy();
    expect(globalThis.fetch).toHaveBeenNthCalledWith(3, '/api/auth/logout', {
      method: 'POST',
      credentials: 'include',
    });
  });

  test('shows an empty state when no public repositories are returned', async () => {
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockResolvedValueOnce(createRepositoryResponse());

    render(<App />);

    expect(
      await screen.findByText(
        'No public repositories were found for this account.',
      ),
    ).toBeTruthy();
  });

  test('offers a retry after the repository request fails', async () => {
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockResolvedValueOnce({ ok: false, status: 502 })
      .mockResolvedValueOnce(createRepositoryResponse([testRepository]));

    const user = userEvent.setup();
    render(<App />);

    expect(await screen.findByRole('alert')).toHaveProperty(
      'textContent',
      'Could not load public repositories. Check the API connection and try again.',
    );

    await user.click(screen.getByRole('button', { name: 'Try again' }));

    expect(
      await screen.findByRole('link', { name: 'kartik/repoguard' }),
    ).toBeTruthy();
  });

  test('does not render an unsafe repository URL', async () => {
    const unsafeRepository = {
      ...testRepository,
      htmlUrl: 'javascript:alert(1)',
    };
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockResolvedValueOnce(createRepositoryResponse([unsafeRepository]));

    render(<App />);

    expect(await screen.findByRole('alert')).toHaveProperty(
      'textContent',
      'Could not load public repositories. Check the API connection and try again.',
    );
    expect(screen.queryByRole('link', { name: 'kartik/repoguard' })).toBeNull();
  });

  test('shows a safe message when the session request fails', async () => {
    globalThis.fetch.mockRejectedValue(new Error('internal service detail'));

    render(<App />);

    expect(await screen.findByRole('alert')).toHaveProperty(
      'textContent',
      'Could not load your RepoGuard session. Check that the API is available and try again.',
    );
    expect(screen.queryByText('internal service detail')).toBeNull();
  });

  test('keeps the user signed in and shows a safe message when sign-out fails', async () => {
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockResolvedValueOnce(createRepositoryResponse())
      .mockResolvedValueOnce({ ok: false, status: 500 });

    const user = userEvent.setup();
    render(<App />);

    const signOutButton = await screen.findByRole('button', { name: 'Sign out' });
    await user.click(signOutButton);

    expect(await screen.findByRole('alert')).toHaveProperty(
      'textContent',
      'Could not sign out. Please try again.',
    );
    expect(signOutButton.disabled).toBe(false);
  });

  test('starts a scan and displays its returned findings', async () => {
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockResolvedValueOnce(createRepositoryResponse([testRepository]))
      .mockResolvedValueOnce(createScanResponse());

    const user = userEvent.setup();
    render(<App />);

    await user.click(
      await screen.findByRole('button', { name: 'Run security scan' }),
    );

    expect(
      await screen.findByRole('heading', {
        name: 'Scan results for kartik/repoguard',
      }),
    ).toBeTruthy();
    expect(screen.getByText('Avoid evaluating strings as code.')).toBeTruthy();
    expect(screen.getByText('npm audit: Completed')).toBeTruthy();
    expect(screen.getByText('HIGH')).toBeTruthy();
    expect(screen.getByText('src/index.js:3')).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Gemini review guidance' })).toBeTruthy();
    expect(
      screen.getByText('Dynamic execution can run attacker-controlled input.'),
    ).toBeTruthy();
    expect(
      screen.getByText('Use explicit parsing instead of dynamic evaluation.'),
    ).toBeTruthy();
    expect(globalThis.fetch).toHaveBeenNthCalledWith(
      3,
      '/api/repositories/repoguard/scans',
      {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repositoryId: 42 }),
      },
    );
  });

  test.each([
    [
      'not_configured',
      'Gemini review is not configured. Scanner findings are shown.',
    ],
    [
      'failed',
      'Gemini review could not be completed. Scanner findings are still available.',
    ],
  ])('explains when Gemini review status is %s', async (aiReviewStatus, message) => {
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockResolvedValueOnce(createRepositoryResponse([testRepository]))
      .mockResolvedValueOnce(
        createScanResponse({ aiReviewStatus, aiReviews: [] }),
      );

    const user = userEvent.setup();
    render(<App />);

    await user.click(
      await screen.findByRole('button', { name: 'Run security scan' }),
    );

    expect(await screen.findByText(message)).toBeTruthy();
    expect(screen.getByText('Avoid evaluating strings as code.')).toBeTruthy();
  });

  test('shows a safe error when the scan request is rejected', async () => {
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockResolvedValueOnce(createRepositoryResponse([testRepository]))
      .mockResolvedValueOnce({
        ok: false,
        status: 429,
        json: async () => ({ error: 'Repository scan rate limit exceeded.' }),
      });

    const user = userEvent.setup();
    render(<App />);

    await user.click(
      await screen.findByRole('button', { name: 'Run security scan' }),
    );

    expect(await screen.findByRole('alert')).toHaveProperty(
      'textContent',
      'Repository scan rate limit exceeded.',
    );
    expect(screen.queryByText('internal server detail')).toBeNull();
  });

  test('returns to sign-in when the scan request reports an expired session', async () => {
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockResolvedValueOnce(createRepositoryResponse([testRepository]))
      .mockResolvedValueOnce({ ok: false, status: 401 });

    const user = userEvent.setup();
    render(<App />);

    await user.click(
      await screen.findByRole('button', { name: 'Run security scan' }),
    );

    expect(
      await screen.findByRole('heading', {
        name: 'Connect your GitHub account',
      }),
    ).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Run security scan' })).toBeNull();
  });

  test('loads saved scan history and opens a completed scan result', async () => {
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockResolvedValueOnce(createRepositoryResponse([testRepository]))
      .mockResolvedValueOnce(createScanHistoryResponse())
      .mockResolvedValueOnce(createStoredScanResponse());

    const user = userEvent.setup();
    render(<App />);

    await user.click(
      await screen.findByRole('button', { name: 'Load scan history' }),
    );

    const viewResultsButton = await screen.findByRole('button', {
      name: 'View results for kartik/repoguard',
    });
    expect(screen.getByText('Completed')).toBeTruthy();
    expect(screen.getByText('Not configured')).toBeTruthy();
    expect(screen.getByText('Not applicable')).toBeTruthy();
    expect(globalThis.fetch).toHaveBeenNthCalledWith(
      3,
      '/api/scans?limit=20',
      { credentials: 'include' },
    );

    await user.click(viewResultsButton);

    expect(
      await screen.findByRole('heading', {
        name: 'Scan results for kartik/repoguard',
      }),
    ).toBeTruthy();
    expect(screen.getByText('Avoid evaluating strings as code.')).toBeTruthy();
    expect(screen.getByText('npm audit: Completed')).toBeTruthy();
    expect(
      screen.getByText('Dynamic execution can run attacker-controlled input.'),
    ).toBeTruthy();
    expect(globalThis.fetch).toHaveBeenNthCalledWith(
      4,
      `/api/scans/${testScanSummary.id}`,
      { credentials: 'include' },
    );
  });

  test('loads another scan history page using the returned cursor', async () => {
    const cursor = 'e'.repeat(24);
    const secondScan = {
      ...testScanSummary,
      id: 'f'.repeat(24),
      repositoryFullName: 'kartik/another-repository',
      aiReviewStatus: 'failed',
    };
    globalThis.fetch
      .mockResolvedValueOnce(createSessionResponse())
      .mockResolvedValueOnce(createRepositoryResponse([testRepository]))
      .mockResolvedValueOnce(createScanHistoryResponse([testScanSummary], cursor))
      .mockResolvedValueOnce(createScanHistoryResponse([secondScan]));

    const user = userEvent.setup();
    render(<App />);

    await user.click(
      await screen.findByRole('button', { name: 'Load scan history' }),
    );
    expect(
      await screen.findByRole('button', { name: 'Load more scans' }),
    ).toBeTruthy();

    await user.click(screen.getByRole('button', { name: 'Load more scans' }));

    expect(
      await screen.findByRole('heading', {
        name: 'kartik/another-repository',
      }),
    ).toBeTruthy();
    expect(screen.getByText('Failed')).toBeTruthy();
    expect(globalThis.fetch).toHaveBeenNthCalledWith(
      4,
      `/api/scans?limit=20&cursor=${cursor}`,
      { credentials: 'include' },
    );
  });
});
