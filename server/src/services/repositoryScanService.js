import Scan from '../models/Scan.js';
import { fetchPublicRepositorySnapshot } from './publicRepositorySnapshot.js';
import { EslintRunnerError, runEslintScan } from './eslintRunner.js';
import { reviewFindingsWithGemini } from './geminiReviewService.js';
import { NpmAuditRunnerError, runNpmAudit } from './npmAuditRunner.js';
import { runSemgrepScan } from './semgrepRunner.js';

const GITHUB_API_VERSION = '2026-03-10';
const GITHUB_API_ROOT = new URL('https://api.github.com/');
const GITHUB_USERNAME_PATTERN = /^[A-Za-z0-9](?:-?[A-Za-z0-9])*$/;
const REPOSITORY_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;
const REPOSITORY_FULL_NAME_PATTERN =
  /^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;
const COMMIT_SHA_PATTERN = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i;
const MAX_FINDINGS_PER_SCAN = 1000;
const MAX_AI_FINDINGS_PER_SCAN = 25;
const SCAN_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const SEMGREP_SEVERITY = new Map([
  ['ERROR', 'high'],
  ['WARNING', 'medium'],
  ['INFO', 'info'],
]);

export class RepositoryScanServiceError extends Error {
  constructor(message, status = 502, scanId = null) {
    super(message);
    this.name = 'RepositoryScanServiceError';
    this.status = status;
    this.scanId = scanId;
  }
}

function validateRequest({
  userId,
  githubUsername,
  repositoryName,
  githubRepositoryId,
}) {
  if (
    typeof userId !== 'string' ||
    userId.length === 0 ||
    userId.length > 128 ||
    typeof githubUsername !== 'string' ||
    !GITHUB_USERNAME_PATTERN.test(githubUsername) ||
    typeof repositoryName !== 'string' ||
    !REPOSITORY_NAME_PATTERN.test(repositoryName) ||
    !Number.isSafeInteger(githubRepositoryId) ||
    githubRepositoryId < 1
  ) {
    throw new RepositoryScanServiceError('Repository scan request is invalid.', 400);
  }

  return { userId, githubUsername, repositoryName };
}

async function cancelResponseBody(response) {
  try {
    await response.body?.cancel();
  } catch {
    // Keep the safe GitHub API error that caused the response body to be discarded.
  }
}

async function fetchGithubJson(url, messages) {
  let response;

  try {
    response = await fetch(url, {
      headers: {
        Accept: 'application/vnd.github+json',
        'User-Agent': 'RepoGuard',
        'X-GitHub-Api-Version': GITHUB_API_VERSION,
      },
      signal: AbortSignal.timeout(10_000),
    });
  } catch (error) {
    const timedOut = error?.name === 'TimeoutError';
    throw new RepositoryScanServiceError(
      timedOut ? 'GitHub request timed out.' : messages.unavailable,
      timedOut ? 504 : 502,
    );
  }

  let responseUrl;

  try {
    responseUrl = new URL(response.url || url);
  } catch {
    await cancelResponseBody(response);
    throw new RepositoryScanServiceError(messages.unavailable, 502);
  }

  if (responseUrl.origin !== GITHUB_API_ROOT.origin) {
    await cancelResponseBody(response);
    throw new RepositoryScanServiceError(messages.unavailable, 502);
  }

  if (!response.ok) {
    await cancelResponseBody(response);
    const rateLimited = response.status === 403 || response.status === 429;
    const notFound = response.status === 404;

    throw new RepositoryScanServiceError(
      rateLimited
        ? 'GitHub API rate limit was reached.'
        : notFound
          ? messages.notFound
          : messages.unavailable,
      rateLimited ? 503 : notFound ? 404 : 502,
    );
  }

  try {
    return await response.json();
  } catch {
    throw new RepositoryScanServiceError(messages.unavailable, 502);
  }
}

async function getPublicRepository({ githubUsername, repositoryName, githubRepositoryId }) {
  const repositoryUrl = new URL(
    `repos/${encodeURIComponent(githubUsername)}/${encodeURIComponent(repositoryName)}`,
    GITHUB_API_ROOT,
  );
  const repository = await fetchGithubJson(repositoryUrl, {
    unavailable: 'GitHub repository details could not be loaded.',
    notFound: 'Public repository was not found.',
  });

  if (
    !repository ||
    repository.private !== false ||
    repository.id !== githubRepositoryId ||
    typeof repository.name !== 'string' ||
    repository.name.toLowerCase() !== repositoryName.toLowerCase() ||
    typeof repository.owner?.login !== 'string' ||
    repository.owner.login.toLowerCase() !== githubUsername.toLowerCase() ||
    typeof repository.full_name !== 'string' ||
    !REPOSITORY_FULL_NAME_PATTERN.test(repository.full_name) ||
    repository.full_name.split('/')[0].toLowerCase() !==
      githubUsername.toLowerCase() ||
    repository.full_name.split('/')[1].toLowerCase() !==
      repositoryName.toLowerCase() ||
    typeof repository.default_branch !== 'string' ||
    repository.default_branch.length === 0 ||
    repository.default_branch.length > 255 ||
    repository.default_branch.trim() !== repository.default_branch ||
    /[\u0000-\u001f\u007f]/.test(repository.default_branch)
  ) {
    throw new RepositoryScanServiceError('Public repository was not found.', 404);
  }

  return repository;
}

async function getDefaultBranchCommit(repository) {
  const [owner, name] = repository.full_name.split('/');
  const commitUrl = new URL(
    `repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/commits/${encodeURIComponent(repository.default_branch)}`,
    GITHUB_API_ROOT,
  );
  const commit = await fetchGithubJson(commitUrl, {
    unavailable: 'Default-branch commit could not be loaded.',
    notFound: 'Repository has no commit on its default branch.',
  });

  if (typeof commit?.sha !== 'string' || !COMMIT_SHA_PATTERN.test(commit.sha)) {
    throw new RepositoryScanServiceError(
      'GitHub returned an invalid default-branch commit.',
      502,
    );
  }

  return commit.sha.toLowerCase();
}

function toScanFinding(finding) {
  const ruleId = finding?.ruleId;
  const title =
    typeof ruleId === 'string'
      ? ruleId
          .split('.')
          .at(-1)
          .replace(/[-_]+/g, ' ')
          .replace(/\b[a-z]/g, (letter) => letter.toUpperCase())
          .slice(0, 200)
      : '';

  if (
    typeof ruleId !== 'string' ||
    ruleId.length === 0 ||
    ruleId.length > 200 ||
    typeof finding.message !== 'string' ||
    finding.message.length === 0 ||
    finding.message.length > 5000 ||
    !SEMGREP_SEVERITY.has(finding.severity) ||
    typeof finding.location?.path !== 'string' ||
    finding.location.path.length > 1024
  ) {
    throw new RepositoryScanServiceError('Semgrep returned an invalid finding.', 502);
  }

  return {
    tool: 'semgrep',
    ruleId,
    severity: SEMGREP_SEVERITY.get(finding.severity),
    title: title || 'Security finding',
    message: finding.message,
    filePath: finding.location.path,
    startLine: finding.location.start?.line ?? null,
    endLine: finding.location.end?.line ?? null,
  };
}

function toNpmAuditScanFinding(finding) {
  if (
    finding?.tool !== 'npm-audit' ||
    typeof finding.ruleId !== 'string' ||
    finding.ruleId.length === 0 ||
    finding.ruleId.length > 200 ||
    !SCAN_SEVERITIES.has(finding.severity) ||
    typeof finding.title !== 'string' ||
    finding.title.length === 0 ||
    finding.title.length > 200 ||
    typeof finding.message !== 'string' ||
    finding.message.length === 0 ||
    finding.message.length > 5000 ||
    finding.filePath !== null ||
    finding.startLine !== null ||
    finding.endLine !== null ||
    (finding.referenceUrl !== null && typeof finding.referenceUrl !== 'string')
  ) {
    throw new RepositoryScanServiceError('npm audit returned an invalid finding.', 502);
  }

  if (finding.referenceUrl !== null) {
    let referenceUrl;

    try {
      referenceUrl = new URL(finding.referenceUrl);
    } catch {
      throw new RepositoryScanServiceError('npm audit returned an invalid finding.', 502);
    }

    if (
      finding.referenceUrl.length > 2048 ||
      referenceUrl.protocol !== 'https:' ||
      referenceUrl.username ||
      referenceUrl.password ||
      referenceUrl.port
    ) {
      throw new RepositoryScanServiceError('npm audit returned an invalid finding.', 502);
    }
  }

  return {
    tool: 'npm-audit',
    ruleId: finding.ruleId,
    severity: finding.severity,
    title: finding.title,
    message: finding.message,
    filePath: null,
    startLine: null,
    endLine: null,
    referenceUrl: finding.referenceUrl,
  };
}

function isSafeRelativePath(value) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 1024 ||
    value.startsWith('/') ||
    value.includes('\\')
  ) {
    return false;
  }

  return value
    .split('/')
    .every((segment) => segment !== '' && segment !== '.' && segment !== '..');
}

function isOptionalLineNumber(value) {
  return value === null || (Number.isSafeInteger(value) && value >= 1);
}

function toEslintScanFinding(finding) {
  if (
    finding?.tool !== 'eslint' ||
    typeof finding.ruleId !== 'string' ||
    finding.ruleId.length === 0 ||
    finding.ruleId.length > 200 ||
    !SCAN_SEVERITIES.has(finding.severity) ||
    typeof finding.title !== 'string' ||
    finding.title.length === 0 ||
    finding.title.length > 200 ||
    typeof finding.message !== 'string' ||
    finding.message.length === 0 ||
    finding.message.length > 5000 ||
    !isSafeRelativePath(finding.filePath) ||
    !isOptionalLineNumber(finding.startLine) ||
    !isOptionalLineNumber(finding.endLine) ||
    finding.referenceUrl !== null
  ) {
    throw new RepositoryScanServiceError('ESLint returned an invalid finding.', 502);
  }

  return {
    tool: 'eslint',
    ruleId: finding.ruleId,
    severity: finding.severity,
    title: finding.title,
    message: finding.message,
    filePath: finding.filePath,
    startLine: finding.startLine,
    endLine: finding.endLine,
    referenceUrl: null,
  };
}

function toSafeScanError(error, scanId) {
  if (error instanceof RepositoryScanServiceError) {
    error.scanId = scanId;
    return error;
  }

  if (error instanceof NpmAuditRunnerError && error.status === 503) {
    return new RepositoryScanServiceError(
      'npm audit scanner is unavailable.',
      503,
      scanId,
    );
  }

  if (error instanceof EslintRunnerError && error.status === 503) {
    return new RepositoryScanServiceError(
      'ESLint scanner is unavailable.',
      503,
      scanId,
    );
  }

  if (error?.status === 413) {
    return new RepositoryScanServiceError(
      'Repository snapshot exceeds the supported scan limits.',
      413,
      scanId,
    );
  }

  if (error?.status === 503) {
    return new RepositoryScanServiceError(
      'Semgrep scanner is unavailable.',
      503,
      scanId,
    );
  }

  if (error?.status === 504) {
    return new RepositoryScanServiceError('Repository scan timed out.', 504, scanId);
  }

  return new RepositoryScanServiceError('Repository scan failed.', 502, scanId);
}

async function addAiReviews(scan) {
  if (
    typeof process.env.GEMINI_API_KEY !== 'string' ||
    process.env.GEMINI_API_KEY.trim().length === 0
  ) {
    scan.aiReviewStatus = 'not_configured';
    scan.aiReviews = [];
    return;
  }

  try {
    scan.aiReviews = await reviewFindingsWithGemini(
      scan.findings.slice(0, MAX_AI_FINDINGS_PER_SCAN),
    );
    scan.aiReviewStatus = 'completed';
  } catch {
    scan.aiReviews = [];
    scan.aiReviewStatus = 'failed';
  }
}

export async function createRepositoryScan(input) {
  const request = validateRequest(input ?? {});
  const repository = await getPublicRepository({
    ...request,
    githubRepositoryId: input.githubRepositoryId,
  });
  const commitSha = await getDefaultBranchCommit(repository);
  const scan = await Scan.create({
    userId: request.userId,
    githubRepositoryId: repository.id,
    repositoryFullName: repository.full_name,
    defaultBranch: repository.default_branch,
    commitSha,
    status: 'queued',
  });

  try {
    scan.status = 'running';
    await scan.save();

    const snapshot = await fetchPublicRepositorySnapshot({
      repositoryFullName: repository.full_name,
      commitSha,
    });
    scan.npmAuditStatus = 'running';
    scan.eslintStatus = 'running';
    await scan.save();

    const [semgrepOutcome, npmAuditOutcome, eslintOutcome] =
      await Promise.allSettled([
        Promise.resolve().then(() => runSemgrepScan(snapshot)),
        Promise.resolve().then(() => runNpmAudit(snapshot)),
        Promise.resolve().then(() => runEslintScan(snapshot)),
      ]);

    let npmAuditResult = null;
    let npmAuditError = null;

    if (npmAuditOutcome.status === 'rejected') {
      scan.npmAuditStatus = 'failed';
      npmAuditError = npmAuditOutcome.reason;
    } else {
      npmAuditResult = npmAuditOutcome.value;

      if (
        !npmAuditResult ||
        npmAuditResult.scanner !== 'npm-audit' ||
        !['completed', 'not_applicable'].includes(npmAuditResult.status) ||
        !Array.isArray(npmAuditResult.findings) ||
        (npmAuditResult.status === 'not_applicable' &&
          npmAuditResult.findings.length !== 0)
      ) {
        scan.npmAuditStatus = 'failed';
        npmAuditError = new RepositoryScanServiceError(
          'npm audit returned an invalid scan result.',
          502,
        );
      } else {
        scan.npmAuditStatus = npmAuditResult.status;
      }
    }

    let eslintResult = null;
    let eslintError = null;

    if (eslintOutcome.status === 'rejected') {
      scan.eslintStatus = 'failed';
      eslintError = eslintOutcome.reason;
    } else {
      eslintResult = eslintOutcome.value;

      if (
        !eslintResult ||
        eslintResult.scanner !== 'eslint' ||
        !['completed', 'not_applicable', 'incomplete'].includes(
          eslintResult.status,
        ) ||
        !Array.isArray(eslintResult.findings) ||
        (eslintResult.status === 'not_applicable' &&
          eslintResult.findings.length !== 0)
      ) {
        scan.eslintStatus = 'failed';
        eslintError = new RepositoryScanServiceError(
          'ESLint returned an invalid scan result.',
          502,
        );
      } else if (eslintResult.status === 'incomplete' || !eslintResult.complete) {
        scan.eslintStatus = 'failed';
        eslintError = new RepositoryScanServiceError(
          'Scan could not analyze the complete repository snapshot.',
          502,
        );
      } else {
        scan.eslintStatus = eslintResult.status;
      }
    }

    if (npmAuditError) {
      throw npmAuditError;
    }

    if (eslintError) {
      throw eslintError;
    }

    if (semgrepOutcome.status === 'rejected') {
      throw semgrepOutcome.reason;
    }

    const semgrepResult = semgrepOutcome.value;

    if (!semgrepResult.complete) {
      throw new RepositoryScanServiceError(
        'Scan could not analyze the complete repository snapshot.',
        502,
      );
    }

    if (
      semgrepResult.findings.length +
        npmAuditResult.findings.length +
        eslintResult.findings.length >
      MAX_FINDINGS_PER_SCAN
    ) {
      throw new RepositoryScanServiceError(
        'Scan produced more findings than the storage limit.',
        502,
      );
    }

    scan.findings = [
      ...semgrepResult.findings.map(toScanFinding),
      ...npmAuditResult.findings.map(toNpmAuditScanFinding),
      ...eslintResult.findings.map(toEslintScanFinding),
    ];
    await addAiReviews(scan);
    scan.status = 'completed';
    scan.completedAt = new Date();
    await scan.save();
    return scan;
  } catch (error) {
    scan.findings = [];
    scan.aiReviews = [];
    if (scan.npmAuditStatus === 'running') {
      scan.npmAuditStatus = 'failed';
    }
    if (scan.eslintStatus === 'running') {
      scan.eslintStatus = 'failed';
    }
    if (scan.aiReviewStatus === 'completed') {
      scan.aiReviewStatus = 'failed';
    }
    scan.status = 'failed';
    scan.completedAt = new Date();

    try {
      await scan.save();
    } catch {
      throw new RepositoryScanServiceError(
        'Repository scan state could not be saved.',
        500,
        scan._id.toString(),
      );
    }

    throw toSafeScanError(error, scan._id.toString());
  }
}
