import { describe, expect, it } from '@jest/globals';
import mongoose from 'mongoose';
import Scan from './Scan.js';

function createValidScan(overrides = {}) {
  return new Scan({
    userId: new mongoose.Types.ObjectId(),
    githubRepositoryId: 42,
    repositoryFullName: 'kartik/repoguard',
    defaultBranch: 'main',
    commitSha: 'a'.repeat(40),
    ...overrides,
  });
}

function createValidFinding(overrides = {}) {
  return {
    tool: 'semgrep',
    ruleId: 'javascript.lang.security.audit.xss',
    severity: 'high',
    title: 'Potential cross-site scripting',
    message: 'Review the untrusted value before rendering it.',
    filePath: 'src/components/Example.jsx',
    startLine: 12,
    endLine: 14,
    referenceUrl: 'https://semgrep.dev/rules/example',
    ...overrides,
  };
}

function createValidAIReview(overrides = {}) {
  return {
    findingIndex: 0,
    explanation: 'Dynamic code execution can run attacker-controlled input.',
    remediation: 'Replace dynamic evaluation with an explicit parser.',
    confidence: 'medium',
    ...overrides,
  };
}

describe('Scan model', () => {
  it('defaults a valid scan to queued with no findings', async () => {
    const scan = createValidScan();

    await expect(scan.validate()).resolves.toBeUndefined();
    expect(scan.status).toBe('queued');
    expect(scan.aiReviewStatus).toBe('not_started');
    expect(scan.npmAuditStatus).toBe('not_started');
    expect(scan.eslintStatus).toBe('not_started');
    expect(scan.findings).toHaveLength(0);
    expect(scan.aiReviews).toHaveLength(0);
    expect(scan.completedAt).toBeNull();
  });

  it('accepts a valid finding without storing a source snippet', async () => {
    const scan = createValidScan({ findings: [createValidFinding()] });

    await expect(scan.validate()).resolves.toBeUndefined();
    expect(scan.findings[0].filePath).toBe('src/components/Example.jsx');
    expect(scan.findings[0].toObject()).not.toHaveProperty('_id');
  });

  it('accepts a valid AI review without adding a subdocument ID', async () => {
    const scan = createValidScan({
      findings: [createValidFinding()],
      aiReviews: [createValidAIReview()],
    });

    await expect(scan.validate()).resolves.toBeUndefined();
    expect(scan.aiReviews[0].findingIndex).toBe(0);
    expect(scan.aiReviews[0].toObject()).not.toHaveProperty('_id');
  });

  it.each(['not_started', 'not_configured', 'completed', 'failed'])(
    'accepts the AI review status %s',
    async (aiReviewStatus) => {
      const scan = createValidScan({ aiReviewStatus });

      await expect(scan.validate()).resolves.toBeUndefined();
    },
  );

  it('rejects an unsupported AI review status', async () => {
    const scan = createValidScan({ aiReviewStatus: 'successful' });

    await expect(scan.validate()).rejects.toThrow();
  });

  it.each(['not_started', 'running', 'not_applicable', 'completed', 'failed'])(
    'accepts the npm audit status %s',
    async (npmAuditStatus) => {
      const scan = createValidScan({ npmAuditStatus });

      await expect(scan.validate()).resolves.toBeUndefined();
    },
  );

  it('rejects an unsupported npm audit status', async () => {
    const scan = createValidScan({ npmAuditStatus: 'successful' });

    await expect(scan.validate()).rejects.toThrow();
  });

  it.each(['not_started', 'running', 'not_applicable', 'completed', 'failed'])(
    'accepts the ESLint status %s',
    async (eslintStatus) => {
      const scan = createValidScan({ eslintStatus });

      await expect(scan.validate()).resolves.toBeUndefined();
    },
  );

  it('rejects an unsupported ESLint status', async () => {
    const scan = createValidScan({ eslintStatus: 'successful' });

    await expect(scan.validate()).rejects.toThrow();
  });

  it.each([
    { findingIndex: -1 },
    { findingIndex: 0.5 },
    { findingIndex: 1000 },
    { confidence: 'certain' },
  ])('rejects invalid AI review metadata: %o', async (overrides) => {
    const scan = createValidScan({
      findings: [createValidFinding()],
      aiReviews: [createValidAIReview(overrides)],
    });

    await expect(scan.validate()).rejects.toThrow();
  });

  it('rejects AI review text longer than the storage limit', async () => {
    const scan = createValidScan({
      aiReviews: [createValidAIReview({ explanation: 'x'.repeat(2001) })],
    });

    await expect(scan.validate()).rejects.toThrow();
  });

  it('normalizes a 64-character commit SHA', async () => {
    const scan = createValidScan({ commitSha: 'A'.repeat(64) });

    await expect(scan.validate()).resolves.toBeUndefined();
    expect(scan.commitSha).toBe('a'.repeat(64));
  });

  it.each(['owner', '../private/repo', 'owner/has spaces'])(
    'rejects invalid repository identifiers: %s',
    async (repositoryFullName) => {
      const scan = createValidScan({ repositoryFullName });

      await expect(scan.validate()).rejects.toThrow();
    },
  );

  it('rejects a malformed commit SHA', async () => {
    const scan = createValidScan({ commitSha: 'not-a-commit' });

    await expect(scan.validate()).rejects.toThrow();
  });

  it.each(['../secrets.env', '/etc/passwd', 'src\\secret.js'])(
    'rejects an unsafe finding path: %s',
    async (filePath) => {
      const scan = createValidScan({
        findings: [createValidFinding({ filePath })],
      });

      await expect(scan.validate()).rejects.toThrow(
        'Finding file paths must be safe relative paths.',
      );
    },
  );

  it('rejects non-integer finding line numbers', async () => {
    const scan = createValidScan({
      findings: [createValidFinding({ startLine: 12.5 })],
    });

    await expect(scan.validate()).rejects.toThrow(
      'Finding line numbers must be positive integers.',
    );
  });

  it('rejects non-HTTPS finding references', async () => {
    const scan = createValidScan({
      findings: [createValidFinding({ referenceUrl: 'http://example.com/rule' })],
    });

    await expect(scan.validate()).rejects.toThrow(
      'Finding reference URLs must use HTTPS.',
    );
  });

  it('caps the number of findings stored in one scan', async () => {
    const findings = Array.from({ length: 1001 }, (_, index) =>
      createValidFinding({ title: `Finding ${index}` }),
    );
    const scan = createValidScan({ findings });

    await expect(scan.validate()).rejects.toThrow(
      'A scan cannot store more than 1000 findings.',
    );
  });

  it('caps the number of AI reviews stored in one scan', async () => {
    const aiReviews = Array.from({ length: 26 }, (_, findingIndex) =>
      createValidAIReview({ findingIndex }),
    );
    const scan = createValidScan({ aiReviews });

    await expect(scan.validate()).rejects.toThrow(
      'A scan cannot store more than 25 AI reviews.',
    );
  });

  it('rejects undeclared source-code fields', async () => {
    expect(() => createValidScan({ sourceCode: 'sensitive source' })).toThrow();

    const scanWithFindingSnippet = createValidScan({
      findings: [createValidFinding({ codeSnippet: 'secret' })],
    });
    await expect(scanWithFindingSnippet.validate()).rejects.toThrow();
  });
});
