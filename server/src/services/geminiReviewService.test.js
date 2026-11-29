import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import {
  GeminiReviewServiceError,
  reviewFindingsWithGemini,
} from './geminiReviewService.js';

const findings = [
  {
    tool: 'semgrep',
    ruleId: 'repoguard.javascript.dynamic-code-execution',
    severity: 'high',
    title: 'Dynamic Code Execution',
    message: 'Avoid evaluating strings as code.',
    filePath: 'src/private.js',
    startLine: 12,
    sourceCode: 'secret source text',
  },
  {
    tool: 'npm-audit',
    ruleId: 'GHSA-example',
    severity: 'medium',
    title: 'Vulnerable dependency',
    message: 'Update the affected dependency.',
    filePath: 'package-lock.json',
    startLine: 1,
  },
];

function createAnalysis(findingIndex, overrides = {}) {
  return {
    findingIndex,
    explanation: `Explanation for finding ${findingIndex}.`,
    remediation: `Remediation for finding ${findingIndex}.`,
    confidence: 'medium',
    ...overrides,
  };
}

function createClient(response) {
  return {
    interactions: {
      create: jest.fn().mockResolvedValue(response),
    },
  };
}

beforeEach(() => {
  jest.clearAllMocks();
});

describe('Gemini review service', () => {
  it('sends bounded finding metadata and returns validated reviews in finding order', async () => {
    const client = createClient({
      status: 'completed',
      output_text: JSON.stringify({
        analyses: [createAnalysis(1), createAnalysis(0)],
      }),
    });

    const reviews = await reviewFindingsWithGemini(findings, {
      apiKey: 'test-api-key',
      model: 'gemini-3.8-flash',
      client,
    });

    expect(reviews).toEqual([createAnalysis(0), createAnalysis(1)]);
    expect(client.interactions.create).toHaveBeenCalledTimes(1);

    const [request, options] = client.interactions.create.mock.calls[0];
    const sentFindings = JSON.parse(request.input);

    expect(request.model).toBe('gemini-3.8-flash');
    expect(sentFindings).toEqual([
      {
        findingIndex: 0,
        tool: 'semgrep',
        ruleId: 'repoguard.javascript.dynamic-code-execution',
        severity: 'high',
        title: 'Dynamic Code Execution',
        message: 'Avoid evaluating strings as code.',
      },
      {
        findingIndex: 1,
        tool: 'npm-audit',
        ruleId: 'GHSA-example',
        severity: 'medium',
        title: 'Vulnerable dependency',
        message: 'Update the affected dependency.',
      },
    ]);
    expect(request.input).not.toContain('src/private.js');
    expect(request.input).not.toContain('secret source text');
    expect(request.response_format).toMatchObject({
      type: 'text',
      mime_type: 'application/json',
    });
    expect(request.generation_config.max_output_tokens).toBe(4096);
    expect(options).toEqual({ timeout_ms: 20_000 });
  });

  it('returns an empty result without a provider request when there are no findings', async () => {
    const client = createClient(null);

    await expect(reviewFindingsWithGemini([], { client })).resolves.toEqual([]);
    expect(client.interactions.create).not.toHaveBeenCalled();
  });

  it('uses the optional Gemini model environment override', async () => {
    const originalModel = process.env.GEMINI_MODEL;
    const client = createClient({
      status: 'completed',
      output_text: JSON.stringify({ analyses: [createAnalysis(0)] }),
    });
    process.env.GEMINI_MODEL = 'gemini-test-model';

    try {
      await reviewFindingsWithGemini([findings[0]], {
        apiKey: 'test-api-key',
        client,
      });

      expect(client.interactions.create.mock.calls[0][0].model).toBe(
        'gemini-test-model',
      );
    } finally {
      if (originalModel === undefined) {
        delete process.env.GEMINI_MODEL;
      } else {
        process.env.GEMINI_MODEL = originalModel;
      }
    }
  });

  it('rejects requests when the API key is not configured', async () => {
    const client = createClient(null);

    await expect(
      reviewFindingsWithGemini([findings[0]], { apiKey: '', client }),
    ).rejects.toMatchObject({
      name: 'GeminiReviewServiceError',
      status: 503,
      message: 'Gemini review is not configured.',
    });
    expect(client.interactions.create).not.toHaveBeenCalled();
  });

  it('rejects invalid, oversized, and normalization-empty input before Gemini', async () => {
    const client = createClient(null);
    const tooManyFindings = Array.from({ length: 26 }, () => findings[0]);

    await expect(
      reviewFindingsWithGemini([{ ...findings[0], tool: 'gemini' }], {
        apiKey: 'test-api-key',
        client,
      }),
    ).rejects.toMatchObject({ status: 400 });
    await expect(
      reviewFindingsWithGemini(tooManyFindings, {
        apiKey: 'test-api-key',
        client,
      }),
    ).rejects.toMatchObject({ status: 400 });
    await expect(
      reviewFindingsWithGemini(
        [{ ...findings[0], title: '\u0000' }],
        { apiKey: 'test-api-key', client },
      ),
    ).rejects.toMatchObject({ status: 400 });
    await expect(
      reviewFindingsWithGemini(
        [{ ...findings[0], title: '\uFB03'.repeat(67) }],
        { apiKey: 'test-api-key', client },
      ),
    ).rejects.toMatchObject({ status: 400 });
    expect(client.interactions.create).not.toHaveBeenCalled();
  });

  it('rejects malformed or incomplete provider output', async () => {
    const malformedClient = createClient({
      status: 'completed',
      output_text: '{invalid json',
    });
    const incompleteClient = createClient({
      status: 'completed',
      output_text: JSON.stringify({ analyses: [createAnalysis(0)] }),
    });

    await expect(
      reviewFindingsWithGemini([findings[0]], {
        apiKey: 'test-api-key',
        client: malformedClient,
      }),
    ).rejects.toMatchObject({
      name: 'GeminiReviewServiceError',
      status: 502,
      message: 'Gemini returned an invalid review.',
    });
    await expect(
      reviewFindingsWithGemini(findings, {
        apiKey: 'test-api-key',
        client: incompleteClient,
      }),
    ).rejects.toMatchObject({
      name: 'GeminiReviewServiceError',
      status: 502,
      message: 'Gemini returned an invalid review.',
    });
  });

  it('rejects duplicate finding indexes in provider output', async () => {
    const client = createClient({
      status: 'completed',
      output_text: JSON.stringify({
        analyses: [createAnalysis(0), createAnalysis(0)],
      }),
    });

    await expect(
      reviewFindingsWithGemini(findings, { apiKey: 'test-api-key', client }),
    ).rejects.toMatchObject({
      name: 'GeminiReviewServiceError',
      status: 502,
    });
  });

  it('maps provider timeouts to a safe 504 service error', async () => {
    const timeoutError = new Error('sensitive provider details');
    timeoutError.name = 'RequestTimeoutError';
    const client = {
      interactions: {
        create: jest.fn().mockRejectedValue(timeoutError),
      },
    };

    await expect(
      reviewFindingsWithGemini([findings[0]], {
        apiKey: 'test-api-key',
        client,
      }),
    ).rejects.toEqual(
      expect.objectContaining({
        name: 'GeminiReviewServiceError',
        status: 504,
        message: 'Gemini review request timed out.',
      }),
    );
  });

  it('exposes a consistent service error type', () => {
    expect(new GeminiReviewServiceError('Review failed.', 502)).toMatchObject({
      name: 'GeminiReviewServiceError',
      status: 502,
    });
  });
});
