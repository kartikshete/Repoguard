import {
  afterAll,
  beforeEach,
  describe,
  expect,
  it,
  jest,
} from '@jest/globals';

const scanCreateMock = jest.fn();
const fetchSnapshotMock = jest.fn();
const runSemgrepScanMock = jest.fn();
const runNpmAuditMock = jest.fn();
const runEslintScanMock = jest.fn();
const reviewFindingsWithGeminiMock = jest.fn();
const originalFetch = globalThis.fetch;
const originalGeminiApiKey = process.env.GEMINI_API_KEY;

class MockNpmAuditRunnerError extends Error {
  constructor(message, status = 502) {
    super(message);
    this.name = 'NpmAuditRunnerError';
    this.status = status;
  }
}

class MockEslintRunnerError extends Error {
  constructor(message, status = 502) {
    super(message);
    this.name = 'EslintRunnerError';
    this.status = status;
  }
}

jest.unstable_mockModule('../models/Scan.js', () => ({
  default: { create: scanCreateMock },
}));
jest.unstable_mockModule('./publicRepositorySnapshot.js', () => ({
  fetchPublicRepositorySnapshot: fetchSnapshotMock,
}));
jest.unstable_mockModule('./semgrepRunner.js', () => ({
  runSemgrepScan: runSemgrepScanMock,
}));
jest.unstable_mockModule('./npmAuditRunner.js', () => ({
  NpmAuditRunnerError: MockNpmAuditRunnerError,
  runNpmAudit: runNpmAuditMock,
}));
jest.unstable_mockModule('./eslintRunner.js', () => ({
  EslintRunnerError: MockEslintRunnerError,
  runEslintScan: runEslintScanMock,
}));
jest.unstable_mockModule('./geminiReviewService.js', () => ({
  reviewFindingsWithGemini: reviewFindingsWithGeminiMock,
}));

const { createRepositoryScan, RepositoryScanServiceError } = await import(
  './repositoryScanService.js'
);

const requestInput = {
  userId: 'user-123',
  githubUsername: 'repo-user',
  repositoryName: 'project',
  githubRepositoryId: 42,
};
const commitSha = 'a'.repeat(40);

function githubRepository(overrides = {}) {
  return {
    id: 42,
    private: false,
    name: 'project',
    full_name: 'repo-user/project',
    default_branch: 'main',
    owner: { login: 'repo-user' },
    ...overrides,
  };
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function configureGitHubResponses(repository = githubRepository()) {
  globalThis.fetch
    .mockResolvedValueOnce(jsonResponse(repository))
    .mockResolvedValueOnce(jsonResponse({ sha: commitSha }));
}

function configureScanDocument() {
  const scan = {
    _id: { toString: () => 'scan-123' },
    status: 'queued',
    aiReviewStatus: 'not_started',
    npmAuditStatus: 'not_started',
    eslintStatus: 'not_started',
    statusHistory: [],
    npmAuditStatusHistory: [],
    eslintStatusHistory: [],
    findings: [],
    aiReviews: [],
    completedAt: null,
    save: jest.fn().mockImplementation(async () => {
      if (scan.statusHistory.at(-1) !== scan.status) {
        scan.statusHistory.push(scan.status);
      }
      scan.npmAuditStatusHistory.push(scan.npmAuditStatus);
      scan.eslintStatusHistory.push(scan.eslintStatus);
    }),
  };

  scanCreateMock.mockResolvedValue(scan);
  return scan;
}

beforeEach(() => {
  scanCreateMock.mockReset();
  fetchSnapshotMock.mockReset();
  runSemgrepScanMock.mockReset();
  runNpmAuditMock.mockReset();
  runEslintScanMock.mockReset();
  reviewFindingsWithGeminiMock.mockReset();
  runNpmAuditMock.mockResolvedValue({
    scanner: 'npm-audit',
    status: 'not_applicable',
    reason: 'root_lockfile_missing',
    findings: [],
  });
  runEslintScanMock.mockResolvedValue({
    scanner: 'eslint',
    status: 'not_applicable',
    complete: true,
    filesScanned: 0,
    findings: [],
  });
  delete process.env.GEMINI_API_KEY;
  globalThis.fetch = jest.fn();
});

afterAll(() => {
  globalThis.fetch = originalFetch;

  if (originalGeminiApiKey === undefined) {
    delete process.env.GEMINI_API_KEY;
  } else {
    process.env.GEMINI_API_KEY = originalGeminiApiKey;
  }
});

function configureSuccessfulAnalysis(findings) {
  configureGitHubResponses();
  fetchSnapshotMock.mockResolvedValue({
    repositoryFullName: 'repo-user/project',
    commitSha,
    files: [],
    truncated: false,
  });
  runSemgrepScanMock.mockResolvedValue({ complete: true, findings });
}

function createSemgrepFinding(index) {
  return {
    ruleId: `repoguard.javascript.rule-${index}`,
    message: 'Review this security finding.',
    severity: 'WARNING',
    location: {
      path: `src/file-${index}.js`,
      start: { line: index + 1 },
      end: { line: index + 1 },
    },
  };
}

function createGeminiReview(findingIndex) {
  return {
    findingIndex,
    explanation: 'This pattern may expose untrusted data to an unsafe operation.',
    remediation: 'Validate the input and use a safe operation.',
    confidence: 'medium',
  };
}

describe('repository scan service', () => {
  it('verifies the public repository, scans its default-branch commit, and stores findings', async () => {
    const scan = configureScanDocument();
    configureGitHubResponses();
    fetchSnapshotMock.mockResolvedValue({
      repositoryFullName: 'repo-user/project',
      commitSha,
      files: [],
      truncated: false,
    });
    runSemgrepScanMock.mockResolvedValue({
      complete: true,
      findings: [
        {
          ruleId: 'repoguard.javascript.dynamic-code-execution',
          message: 'Avoid evaluating strings as code.',
          severity: 'ERROR',
          location: {
            path: 'src/index.js',
            start: { line: 4, column: 2 },
            end: { line: 4, column: 14 },
          },
        },
        {
          ruleId: 'repoguard.javascript.document-write',
          message: 'Review untrusted document.write content.',
          severity: 'WARNING',
          location: { path: 'src/page.js', start: { line: 8 }, end: { line: 8 } },
        },
        {
          ruleId: 'repoguard.generic.hardcoded-credential',
          message: 'Potential hardcoded credential.',
          severity: 'INFO',
          location: { path: '.env.example', start: {}, end: {} },
        },
      ],
    });

    const result = await createRepositoryScan(requestInput);

    expect(result).toBe(scan);
    expect(scan.statusHistory).toEqual(['running', 'completed']);
    expect(scan.status).toBe('completed');
    expect(scan.aiReviewStatus).toBe('not_configured');
    expect(scan.npmAuditStatus).toBe('not_applicable');
    expect(scan.npmAuditStatusHistory).toEqual([
      'not_started',
      'running',
      'not_applicable',
    ]);
    expect(scan.eslintStatus).toBe('not_applicable');
    expect(scan.eslintStatusHistory).toEqual([
      'not_started',
      'running',
      'not_applicable',
    ]);
    expect(scan.aiReviews).toEqual([]);
    expect(scan.completedAt).toBeInstanceOf(Date);
    expect(scan.findings).toEqual([
      {
        tool: 'semgrep',
        ruleId: 'repoguard.javascript.dynamic-code-execution',
        severity: 'high',
        title: 'Dynamic Code Execution',
        message: 'Avoid evaluating strings as code.',
        filePath: 'src/index.js',
        startLine: 4,
        endLine: 4,
      },
      {
        tool: 'semgrep',
        ruleId: 'repoguard.javascript.document-write',
        severity: 'medium',
        title: 'Document Write',
        message: 'Review untrusted document.write content.',
        filePath: 'src/page.js',
        startLine: 8,
        endLine: 8,
      },
      {
        tool: 'semgrep',
        ruleId: 'repoguard.generic.hardcoded-credential',
        severity: 'info',
        title: 'Hardcoded Credential',
        message: 'Potential hardcoded credential.',
        filePath: '.env.example',
        startLine: null,
        endLine: null,
      },
    ]);
    expect(scanCreateMock).toHaveBeenCalledWith({
      userId: 'user-123',
      githubRepositoryId: 42,
      repositoryFullName: 'repo-user/project',
      defaultBranch: 'main',
      commitSha,
      status: 'queued',
    });
    expect(fetchSnapshotMock).toHaveBeenCalledWith({
      repositoryFullName: 'repo-user/project',
      commitSha,
    });
    expect(runSemgrepScanMock).toHaveBeenCalledWith(
      await fetchSnapshotMock.mock.results[0].value,
    );
    expect(runNpmAuditMock).toHaveBeenCalledWith(
      await fetchSnapshotMock.mock.results[0].value,
    );
    expect(runEslintScanMock).toHaveBeenCalledWith(
      await fetchSnapshotMock.mock.results[0].value,
    );
    expect(reviewFindingsWithGeminiMock).not.toHaveBeenCalled();
    expect(
      globalThis.fetch.mock.calls.map(([url]) => url.toString()),
    ).toEqual([
      'https://api.github.com/repos/repo-user/project',
      'https://api.github.com/repos/repo-user/project/commits/main',
    ]);
    expect(globalThis.fetch.mock.calls[0][1].headers).toMatchObject({
      Accept: 'application/vnd.github+json',
      'User-Agent': 'RepoGuard',
      'X-GitHub-Api-Version': '2026-03-10',
    });
  });

  it('reviews and stores at most 25 findings when Gemini is configured', async () => {
    const scan = configureScanDocument();
    const findings = Array.from({ length: 30 }, (_, index) =>
      createSemgrepFinding(index),
    );
    const reviews = Array.from({ length: 25 }, (_, index) =>
      createGeminiReview(index),
    );
    process.env.GEMINI_API_KEY = 'test-gemini-api-key';
    configureSuccessfulAnalysis(findings);
    reviewFindingsWithGeminiMock.mockResolvedValue(reviews);

    await createRepositoryScan(requestInput);

    expect(reviewFindingsWithGeminiMock).toHaveBeenCalledWith(
      scan.findings.slice(0, 25),
    );
    expect(scan.aiReviewStatus).toBe('completed');
    expect(scan.aiReviews).toEqual(reviews);
    expect(scan.findings).toHaveLength(30);
    expect(scan.status).toBe('completed');
  });

  it('keeps Semgrep results when Gemini review fails', async () => {
    const scan = configureScanDocument();
    process.env.GEMINI_API_KEY = 'test-gemini-api-key';
    configureSuccessfulAnalysis([createSemgrepFinding(0)]);
    reviewFindingsWithGeminiMock.mockRejectedValue(
      new Error('Provider details must not escape into scan responses.'),
    );

    await createRepositoryScan(requestInput);

    expect(scan.findings).toHaveLength(1);
    expect(scan.aiReviews).toEqual([]);
    expect(scan.aiReviewStatus).toBe('failed');
    expect(scan.status).toBe('completed');
  });

  it('merges normalized npm audit findings with Semgrep findings', async () => {
    const scan = configureScanDocument();
    configureSuccessfulAnalysis([createSemgrepFinding(0)]);
    runNpmAuditMock.mockResolvedValue({
      scanner: 'npm-audit',
      status: 'completed',
      findings: [
        {
          tool: 'npm-audit',
          ruleId: 'npm.audit.high',
          severity: 'high',
          title: 'Vulnerable dependency: lodash',
          message: 'lodash has a high severity vulnerability.',
          filePath: null,
          startLine: null,
          endLine: null,
          referenceUrl: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm',
        },
      ],
    });

    await createRepositoryScan(requestInput);

    expect(scan.status).toBe('completed');
    expect(scan.npmAuditStatus).toBe('completed');
    expect(scan.findings).toHaveLength(2);
    expect(scan.findings[0]).toMatchObject({ tool: 'semgrep' });
    expect(scan.findings[1]).toEqual({
      tool: 'npm-audit',
      ruleId: 'npm.audit.high',
      severity: 'high',
      title: 'Vulnerable dependency: lodash',
      message: 'lodash has a high severity vulnerability.',
      filePath: null,
      startLine: null,
      endLine: null,
      referenceUrl: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm',
    });
  });

  it('fails the scan safely when npm audit is unavailable', async () => {
    const scan = configureScanDocument();
    configureSuccessfulAnalysis([createSemgrepFinding(0)]);
    runNpmAuditMock.mockRejectedValue(
      new MockNpmAuditRunnerError('Internal Docker error details.', 503),
    );

    await expect(createRepositoryScan(requestInput)).rejects.toMatchObject({
      name: 'RepositoryScanServiceError',
      status: 503,
      scanId: 'scan-123',
      message: 'npm audit scanner is unavailable.',
    });
    expect(scan.statusHistory).toEqual(['running', 'failed']);
    expect(scan.status).toBe('failed');
    expect(scan.npmAuditStatus).toBe('failed');
    expect(scan.npmAuditStatusHistory).toEqual(['not_started', 'running', 'failed']);
    expect(scan.findings).toEqual([]);
  });

  it('keeps a completed npm audit status when Semgrep later fails', async () => {
    const scan = configureScanDocument();
    configureSuccessfulAnalysis([]);
    runNpmAuditMock.mockResolvedValue({
      scanner: 'npm-audit',
      status: 'completed',
      findings: [],
    });
    runSemgrepScanMock.mockRejectedValue(new Error('Semgrep failed internally.'));

    await expect(createRepositoryScan(requestInput)).rejects.toMatchObject({
      name: 'RepositoryScanServiceError',
      status: 502,
      scanId: 'scan-123',
    });
    expect(scan.status).toBe('failed');
    expect(scan.npmAuditStatus).toBe('completed');
    expect(scan.eslintStatus).toBe('not_applicable');
  });

  it('merges normalized ESLint findings with Semgrep and npm audit findings', async () => {
    const scan = configureScanDocument();
    configureSuccessfulAnalysis([createSemgrepFinding(0)]);
    runEslintScanMock.mockResolvedValue({
      scanner: 'eslint',
      status: 'completed',
      complete: true,
      filesScanned: 1,
      findings: [
        {
          tool: 'eslint',
          ruleId: 'no-eval',
          severity: 'high',
          title: 'No Eval',
          message: 'eval can be harmful.',
          filePath: 'src/index.js',
          startLine: 4,
          endLine: 4,
          referenceUrl: null,
        },
      ],
    });

    await createRepositoryScan(requestInput);

    expect(scan.status).toBe('completed');
    expect(scan.eslintStatus).toBe('completed');
    expect(scan.eslintStatusHistory).toEqual([
      'not_started',
      'running',
      'completed',
    ]);
    expect(scan.findings).toHaveLength(2);
    expect(scan.findings[1]).toEqual({
      tool: 'eslint',
      ruleId: 'no-eval',
      severity: 'high',
      title: 'No Eval',
      message: 'eval can be harmful.',
      filePath: 'src/index.js',
      startLine: 4,
      endLine: 4,
      referenceUrl: null,
    });
  });

  it('fails the scan safely when ESLint is unavailable', async () => {
    const scan = configureScanDocument();
    configureSuccessfulAnalysis([createSemgrepFinding(0)]);
    runEslintScanMock.mockRejectedValue(
      new MockEslintRunnerError('Internal Docker error details.', 503),
    );

    await expect(createRepositoryScan(requestInput)).rejects.toMatchObject({
      name: 'RepositoryScanServiceError',
      status: 503,
      scanId: 'scan-123',
      message: 'ESLint scanner is unavailable.',
    });
    expect(scan.statusHistory).toEqual(['running', 'failed']);
    expect(scan.status).toBe('failed');
    expect(scan.eslintStatus).toBe('failed');
    expect(scan.eslintStatusHistory).toEqual(['not_started', 'running', 'failed']);
    expect(scan.findings).toEqual([]);
  });

  it('rejects invalid ESLint finding paths', async () => {
    const scan = configureScanDocument();
    configureSuccessfulAnalysis([]);
    runEslintScanMock.mockResolvedValue({
      scanner: 'eslint',
      status: 'completed',
      complete: true,
      filesScanned: 1,
      findings: [
        {
          tool: 'eslint',
          ruleId: 'no-eval',
          severity: 'high',
          title: 'No Eval',
          message: 'eval can be harmful.',
          filePath: '../outside.js',
          startLine: 1,
          endLine: 1,
          referenceUrl: null,
        },
      ],
    });

    await expect(createRepositoryScan(requestInput)).rejects.toMatchObject({
      name: 'RepositoryScanServiceError',
      status: 502,
      message: 'ESLint returned an invalid finding.',
    });
    expect(scan.status).toBe('failed');
    expect(scan.findings).toEqual([]);
  });

  it('rejects invalid npm audit references and enforces the combined finding limit', async () => {
    const invalidReferenceScan = configureScanDocument();
    configureSuccessfulAnalysis([]);
    runNpmAuditMock.mockResolvedValue({
      scanner: 'npm-audit',
      status: 'completed',
      findings: [
        {
          tool: 'npm-audit',
          ruleId: 'npm.audit.high',
          severity: 'high',
          title: 'Vulnerable dependency: lodash',
          message: 'lodash has a high severity vulnerability.',
          filePath: null,
          startLine: null,
          endLine: null,
          referenceUrl: 'http://unsafe.example/advisory',
        },
      ],
    });

    await expect(createRepositoryScan(requestInput)).rejects.toMatchObject({
      name: 'RepositoryScanServiceError',
      status: 502,
      message: 'npm audit returned an invalid finding.',
    });
    expect(invalidReferenceScan.status).toBe('failed');

    const combinedLimitScan = configureScanDocument();
    configureSuccessfulAnalysis(
      Array.from({ length: 1000 }, (_, index) => createSemgrepFinding(index)),
    );
    runNpmAuditMock.mockResolvedValue({
      scanner: 'npm-audit',
      status: 'completed',
      findings: [
        {
          tool: 'npm-audit',
          ruleId: 'npm.audit.high',
          severity: 'high',
          title: 'Vulnerable dependency: lodash',
          message: 'lodash has a high severity vulnerability.',
          filePath: null,
          startLine: null,
          endLine: null,
          referenceUrl: null,
        },
      ],
    });

    await expect(createRepositoryScan(requestInput)).rejects.toMatchObject({
      name: 'RepositoryScanServiceError',
      status: 502,
      message: 'Scan produced more findings than the storage limit.',
    });
    expect(combinedLimitScan.status).toBe('failed');
    expect(combinedLimitScan.findings).toEqual([]);
  });

  it('rejects a private or mismatched repository before creating a scan', async () => {
    configureGitHubResponses(githubRepository({ id: 43 }));

    await expect(createRepositoryScan(requestInput)).rejects.toMatchObject({
      name: 'RepositoryScanServiceError',
      status: 404,
      message: 'Public repository was not found.',
    });
    expect(scanCreateMock).not.toHaveBeenCalled();
    expect(fetchSnapshotMock).not.toHaveBeenCalled();
    expect(runSemgrepScanMock).not.toHaveBeenCalled();
  });

  it('records a failed scan when the analysis is incomplete', async () => {
    const scan = configureScanDocument();
    configureGitHubResponses();
    fetchSnapshotMock.mockResolvedValue({
      repositoryFullName: 'repo-user/project',
      commitSha,
      files: [],
      truncated: true,
    });
    runSemgrepScanMock.mockResolvedValue({ complete: false, findings: [] });

    await expect(createRepositoryScan(requestInput)).rejects.toMatchObject({
      name: 'RepositoryScanServiceError',
      status: 502,
      scanId: 'scan-123',
      message: 'Scan could not analyze the complete repository snapshot.',
    });
    expect(scan.statusHistory).toEqual(['running', 'failed']);
    expect(scan.status).toBe('failed');
    expect(scan.findings).toEqual([]);
    expect(scan.completedAt).toBeInstanceOf(Date);
  });

  it('rejects invalid input before contacting GitHub', async () => {
    await expect(
      createRepositoryScan({ ...requestInput, repositoryName: '../project' }),
    ).rejects.toMatchObject({
      name: 'RepositoryScanServiceError',
      status: 400,
    });

    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(scanCreateMock).not.toHaveBeenCalled();
  });

  it('exposes the service error type for route handling', () => {
    const error = new RepositoryScanServiceError('Scanner unavailable.', 503);

    expect(error).toMatchObject({
      name: 'RepositoryScanServiceError',
      status: 503,
      scanId: null,
    });
  });
});
