import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  jest,
} from '@jest/globals';
import { EventEmitter } from 'node:events';
import { access, chmod, readdir, readFile, rm, stat } from 'node:fs/promises';
import path from 'node:path';

const mockSpawn = jest.fn();
let dockerArguments;
let workspaceDirectory;
let workspaceInspection;
let workspaceInspectionError;

jest.unstable_mockModule('node:child_process', () => ({ spawn: mockSpawn }));

const { runEslintScan, EslintRunnerError } = await import('./eslintRunner.js');

function createSnapshot(overrides = {}) {
  const source = 'const payload = eval(input);\n';

  return {
    repositoryFullName: 'kartik/repoguard',
    commitSha: 'a'.repeat(40),
    truncated: false,
    files: [
      {
        path: 'src/index.js',
        content: source,
        size: Buffer.byteLength(source, 'utf8'),
      },
    ],
    ...overrides,
  };
}

function createReport(entries) {
  return (
    entries ?? [
      {
        filePath: '/workspace/repository/src/index.js',
        messages: [
          {
            ruleId: 'no-eval',
            severity: 2,
            message: 'eval can be harmful.\n',
            line: 1,
            endLine: 1,
          },
          {
            ruleId: 'no-debugger',
            severity: 1,
            message: 'Unexpected\tdebugger statement.',
            line: 2,
            endLine: 2,
          },
          {
            ruleId: null,
            severity: 2,
            message: 'Parsing error: Unexpected token',
            line: 3,
          },
        ],
      },
    ]
  );
}

function configureDocker(report, exitCode = 0) {
  const child = new EventEmitter();
  child.stdout = new EventEmitter();
  child.kill = jest.fn();

  mockSpawn.mockImplementation((command, args, options) => {
    dockerArguments = args;
    const mount = args[args.indexOf('--mount') + 1];
    const match = mount.match(
      /^type=bind,source=(.+),target=\/workspace,readonly$/,
    );
    workspaceDirectory = match?.[1];

    setImmediate(async () => {
      try {
        const repositoryDirectory = path.join(workspaceDirectory, 'repository');
        const rootEntries = await readdir(repositoryDirectory);
        const sourcePath = path.join(repositoryDirectory, 'src/index.js');
        const [source, workspaceStats, repositoryStats, sourceStats] =
          await Promise.all([
            readFile(sourcePath, 'utf8'),
            stat(workspaceDirectory),
            stat(repositoryDirectory),
            stat(sourcePath),
          ]);

        workspaceInspection = {
          rootEntries,
          source,
          workspaceMode: workspaceStats.mode & 0o777,
          repositoryMode: repositoryStats.mode & 0o777,
          sourceMode: sourceStats.mode & 0o777,
        };
      } catch (error) {
        workspaceInspectionError = error;
      }

      child.stdout.emit(
        'data',
        Buffer.from(typeof report === 'string' ? report : JSON.stringify(report)),
      );
      child.emit('close', exitCode, null);
    });

    expect(command).toBe('docker');
    expect(options).toEqual({ stdio: ['ignore', 'pipe', 'ignore'] });
    return child;
  });

  return child;
}

beforeEach(() => {
  mockSpawn.mockReset();
  dockerArguments = null;
  workspaceDirectory = null;
  workspaceInspection = null;
  workspaceInspectionError = null;
});

afterEach(async () => {
  if (workspaceDirectory) {
    await chmod(workspaceDirectory, 0o700).catch(() => {});
    await rm(workspaceDirectory, { recursive: true, force: true }).catch(() => {});
  }
});

describe('ESLint runner', () => {
  it('runs in a restricted container on JS files only and normalizes findings', async () => {
    const readme = '# RepoGuard\n';
    const snapshot = createSnapshot({
      files: [
        ...createSnapshot().files,
        {
          path: 'README.md',
          content: readme,
          size: Buffer.byteLength(readme, 'utf8'),
        },
      ],
    });
    configureDocker(createReport(), 1);

    const result = await runEslintScan(snapshot);

    expect(result).toEqual({
      scanner: 'eslint',
      scannerVersion: '10.15.0',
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
          startLine: 1,
          endLine: 1,
          referenceUrl: null,
        },
        {
          tool: 'eslint',
          ruleId: 'no-debugger',
          severity: 'medium',
          title: 'No Debugger',
          message: 'Unexpected debugger statement.',
          filePath: 'src/index.js',
          startLine: 2,
          endLine: 2,
          referenceUrl: null,
        },
        {
          tool: 'eslint',
          ruleId: 'eslint.parse-error',
          severity: 'high',
          title: 'Parse Error',
          message: 'Parsing error: Unexpected token',
          filePath: 'src/index.js',
          startLine: 3,
          endLine: null,
          referenceUrl: null,
        },
      ],
    });
    expect(workspaceInspectionError).toBeNull();
    expect(workspaceInspection).toEqual({
      rootEntries: ['src'],
      source: 'const payload = eval(input);\n',
      workspaceMode: 0o555,
      repositoryMode: 0o555,
      sourceMode: 0o444,
    });
    expect(dockerArguments).toEqual(
      expect.arrayContaining([
        '--pull=never',
        '--network',
        'none',
        '--read-only',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges',
        '--pids-limit=64',
        '--memory=512m',
        '--cpus=1',
        '--user',
        '65532:65532',
        'repoguard-eslint:10.15.0',
        './src/index.js',
      ]),
    );
    expect(dockerArguments).not.toContain('./README.md');
    expect(mockSpawn).toHaveBeenCalledTimes(1);
    await expect(access(workspaceDirectory)).rejects.toMatchObject({
      code: 'ENOENT',
    });
  });

  it('allows exit code 0 when only warning-level findings are returned', async () => {
    configureDocker(
      createReport([
        {
          filePath: './src/index.js',
          messages: [
            {
              ruleId: 'no-debugger',
              severity: 1,
              message: 'Unexpected debugger statement.',
              line: 1,
            },
          ],
        },
      ]),
      0,
    );

    const result = await runEslintScan(createSnapshot());

    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].severity).toBe('medium');
  });

  it('skips Docker when no JavaScript files are present in the snapshot', async () => {
    const readmeSnapshot = createSnapshot({
      files: [{ path: 'README.md', content: '# RepoGuard\n' }],
    });

    await expect(runEslintScan(readmeSnapshot)).resolves.toEqual({
      scanner: 'eslint',
      scannerVersion: '10.15.0',
      status: 'not_applicable',
      complete: true,
      filesScanned: 0,
      findings: [],
    });
    await expect(
      runEslintScan(createSnapshot({ truncated: true, files: [] })),
    ).resolves.toEqual({
      scanner: 'eslint',
      scannerVersion: '10.15.0',
      status: 'incomplete',
      complete: false,
      filesScanned: 0,
      findings: [],
    });
    expect(mockSpawn).not.toHaveBeenCalled();
  });

  it('rejects invalid, traversal, duplicate, conflicting, and oversized snapshots', async () => {
    await expect(
      runEslintScan(
        createSnapshot({
          files: [{ path: '../outside.js', content: 'const x = 1;' }],
        }),
      ),
    ).rejects.toMatchObject({ name: 'EslintRunnerError', status: 400 });

    await expect(
      runEslintScan(
        createSnapshot({
          files: [{ path: 'node_modules/pkg/index.js', content: 'const x = 1;' }],
        }),
      ),
    ).rejects.toMatchObject({ name: 'EslintRunnerError', status: 400 });

    await expect(
      runEslintScan(
        createSnapshot({
          files: [
            { path: 'src/index.js', content: 'first' },
            { path: 'src/index.js', content: 'second' },
          ],
        }),
      ),
    ).rejects.toMatchObject({ name: 'EslintRunnerError', status: 400 });

    await expect(
      runEslintScan(
        createSnapshot({
          files: [
            { path: 'src/app.js', content: 'first' },
            { path: 'src/app.js/index.js', content: 'second' },
          ],
        }),
      ),
    ).rejects.toMatchObject({ name: 'EslintRunnerError', status: 400 });

    await expect(
      runEslintScan(
        createSnapshot({
          files: [{ path: 'src/huge.js', content: 'x'.repeat(1024 * 1024 + 1) }],
        }),
      ),
    ).rejects.toMatchObject({ name: 'EslintRunnerError', status: 413 });

    const manyLongPaths = Array.from({ length: 40 }, (_, index) => ({
      path: `${'a'.repeat(820)}/${index}.js`,
      content: 'const x = 1;',
    }));
    await expect(
      runEslintScan(createSnapshot({ files: manyLongPaths })),
    ).rejects.toMatchObject({ name: 'EslintRunnerError', status: 413 });

    expect(mockSpawn).not.toHaveBeenCalled();
  });

  it('marks results incomplete when the snapshot was truncated', async () => {
    configureDocker(
      createReport([{ filePath: '/workspace/repository/src/index.js', messages: [] }]),
      0,
    );

    const result = await runEslintScan(createSnapshot({ truncated: true }));

    expect(result.status).toBe('incomplete');
    expect(result.complete).toBe(false);
  });

  it('rejects invalid, incomplete, or inconsistent ESLint output and cleans up workspace', async () => {
    configureDocker('{not-json}', 0);
    await expect(runEslintScan(createSnapshot())).rejects.toMatchObject({
      name: 'EslintRunnerError',
      status: 502,
      message: 'ESLint returned an invalid scan report.',
    });
    await expect(access(workspaceDirectory)).rejects.toMatchObject({
      code: 'ENOENT',
    });

    configureDocker([], 0);
    await expect(runEslintScan(createSnapshot())).rejects.toMatchObject({
      name: 'EslintRunnerError',
      status: 502,
      message: 'ESLint returned an incomplete scan report.',
    });
    await expect(access(workspaceDirectory)).rejects.toMatchObject({
      code: 'ENOENT',
    });

    configureDocker(
      [{ filePath: '/workspace/repository/src/index.js', messages: [] }],
      1,
    );
    await expect(runEslintScan(createSnapshot())).rejects.toMatchObject({
      name: 'EslintRunnerError',
      status: 502,
      message: 'ESLint returned an inconsistent scan report.',
    });
    await expect(access(workspaceDirectory)).rejects.toMatchObject({
      code: 'ENOENT',
    });

    configureDocker(createReport(), 0);
    await expect(runEslintScan(createSnapshot())).rejects.toMatchObject({
      name: 'EslintRunnerError',
      status: 502,
      message: 'ESLint returned an inconsistent scan report.',
    });
    await expect(access(workspaceDirectory)).rejects.toMatchObject({
      code: 'ENOENT',
    });
  });

  it('maps Docker spawn failures to a 503 error and cleans up workspace', async () => {
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.kill = jest.fn();

    mockSpawn.mockImplementation((command, args) => {
      const mount = args[args.indexOf('--mount') + 1];
      workspaceDirectory = mount.match(
        /^type=bind,source=(.+),target=\/workspace,readonly$/,
      )?.[1];

      setImmediate(() => {
        child.emit('error', new Error('spawn docker ENOENT'));
        child.emit('close', null, null);
      });
      return child;
    });

    await expect(runEslintScan(createSnapshot())).rejects.toMatchObject({
      name: 'EslintRunnerError',
      status: 503,
      message: 'Docker is not available for ESLint scans.',
    });
    await expect(access(workspaceDirectory)).rejects.toMatchObject({
      code: 'ENOENT',
    });
  });

  it('exposes the runner error type for API error handling', () => {
    const error = new EslintRunnerError('ESLint failed.', 503);

    expect(error).toMatchObject({
      name: 'EslintRunnerError',
      message: 'ESLint failed.',
      status: 503,
    });
  });
});
