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

const { runNpmAudit, NpmAuditRunnerError } = await import('./npmAuditRunner.js');

function createLockfile(name = 'package-lock.json') {
  const content = JSON.stringify({
    name: 'sample-project',
    version: '1.0.0',
    lockfileVersion: 3,
    packages: {
      '': { name: 'sample-project', version: '1.0.0' },
    },
  });

  return {
    path: name,
    content,
    size: Buffer.byteLength(content, 'utf8'),
  };
}

function createSnapshot(overrides = {}) {
  return {
    truncated: false,
    files: [createLockfile()],
    ...overrides,
  };
}

function createReport(overrides = {}) {
  return {
    auditReportVersion: 2,
    vulnerabilities: {
      lodash: {
        name: 'lodash',
        severity: 'high',
        via: [
          {
            source: 1108253,
            name: 'lodash',
            dependency: 'lodash',
            title: 'Command Injection',
            url: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm',
            range: '<4.17.21',
          },
        ],
        range: '<4.17.21',
        nodes: ['node_modules/lodash'],
        fixAvailable: true,
      },
    },
    metadata: { vulnerabilities: { high: 1, total: 1 } },
    ...overrides,
  };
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
        const fileNames = await readdir(repositoryDirectory);
        const lockfileName = fileNames[0];
        const lockfilePath = path.join(repositoryDirectory, lockfileName);
        const [lockfile, workspaceStats, repositoryStats, lockfileStats] =
          await Promise.all([
            readFile(lockfilePath, 'utf8'),
            stat(workspaceDirectory),
            stat(repositoryDirectory),
            stat(lockfilePath),
          ]);

        workspaceInspection = {
          lockfile,
          fileNames,
          lockfileName,
          workspaceMode: workspaceStats.mode & 0o777,
          repositoryMode: repositoryStats.mode & 0o777,
          lockfileMode: lockfileStats.mode & 0o777,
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

describe('npm audit runner', () => {
  it('runs npm audit in a restricted container and normalizes real findings', async () => {
    configureDocker(createReport(), 1);

    const result = await runNpmAudit(createSnapshot());

    expect(result).toEqual({
      scanner: 'npm-audit',
      status: 'completed',
      findings: [
        {
          tool: 'npm-audit',
          ruleId: 'npm.audit.high',
          severity: 'high',
          title: 'Vulnerable dependency: lodash',
          message:
            'lodash has a high severity vulnerability. Affected versions: <4.17.21. Command Injection (affected range: <4.17.21)',
          filePath: null,
          startLine: null,
          endLine: null,
          referenceUrl:
            'https://github.com/advisories/GHSA-35jh-r3h4-6jhm',
        },
      ],
    });
    expect(workspaceInspectionError).toBeNull();
    expect(workspaceInspection).toMatchObject({
      lockfile: createLockfile().content,
      lockfileName: 'package-lock.json',
      workspaceMode: 0o555,
      repositoryMode: 0o555,
      lockfileMode: 0o444,
    });
    expect(dockerArguments).toEqual(
      expect.arrayContaining([
        '--pull=never',
        '--network',
        'bridge',
        '--read-only',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges',
        '--memory=512m',
        '--cpus=1',
        '--pids-limit=64',
        '--user',
        '65532:65532',
        'node:22.23.4-alpine3.24',
        'npm',
        'audit',
        '--json',
        '--ignore-scripts',
        '--audit-level=low',
        '--registry=https://registry.npmjs.org/',
        '--userconfig=/dev/null',
      ]),
    );
    expect(mockSpawn).toHaveBeenCalledTimes(1);
    await expect(access(workspaceDirectory)).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('prefers npm-shrinkwrap.json when both root lockfiles exist', async () => {
    const shrinkwrap = createLockfile('npm-shrinkwrap.json');
    configureDocker({
      auditReportVersion: 2,
      vulnerabilities: {},
      metadata: { vulnerabilities: { total: 0 } },
    });

    const result = await runNpmAudit(
      createSnapshot({ files: [createLockfile(), shrinkwrap] }),
    );

    expect(result).toMatchObject({ scanner: 'npm-audit', status: 'completed', findings: [] });
    expect(workspaceInspectionError).toBeNull();
    expect(workspaceInspection.lockfileName).toBe('npm-shrinkwrap.json');
    expect(workspaceInspection.fileNames).toEqual(['npm-shrinkwrap.json']);
  });

  it('reports missing or truncated root lockfiles without starting Docker', async () => {
    await expect(runNpmAudit({ truncated: false, files: [] })).resolves.toEqual({
      scanner: 'npm-audit',
      status: 'not_applicable',
      reason: 'root_lockfile_missing',
      findings: [],
    });
    await expect(runNpmAudit({ truncated: true, files: [] })).resolves.toEqual({
      scanner: 'npm-audit',
      status: 'incomplete',
      reason: 'snapshot_truncated',
      findings: [],
    });
    expect(mockSpawn).not.toHaveBeenCalled();
  });

  it('rejects malformed, unsupported, and oversized lockfiles before Docker starts', async () => {
    await expect(
      runNpmAudit(createSnapshot({ files: [{ path: 'package-lock.json', content: '{' }] })),
    ).rejects.toMatchObject({ name: 'NpmAuditRunnerError', status: 422 });
    await expect(
      runNpmAudit(
        createSnapshot({
          files: [
            {
              path: 'package-lock.json',
              content: JSON.stringify({ lockfileVersion: 4 }),
            },
          ],
        }),
      ),
    ).rejects.toMatchObject({ name: 'NpmAuditRunnerError', status: 422 });
    await expect(
      runNpmAudit(
        createSnapshot({
          files: [
            {
              path: 'package-lock.json',
              content: 'x'.repeat(1024 * 1024 + 1),
            },
          ],
        }),
      ),
    ).rejects.toMatchObject({ name: 'NpmAuditRunnerError', status: 413 });
    expect(mockSpawn).not.toHaveBeenCalled();
  });

  it('rejects invalid or inconsistent npm output and removes the workspace', async () => {
    configureDocker('{not-json}', 0);

    await expect(runNpmAudit(createSnapshot())).rejects.toMatchObject({
      name: 'NpmAuditRunnerError',
      status: 502,
      message: 'npm returned an invalid audit report.',
    });
    await expect(access(workspaceDirectory)).rejects.toMatchObject({ code: 'ENOENT' });

    configureDocker({ auditReportVersion: 2, vulnerabilities: {} }, 1);

    await expect(runNpmAudit(createSnapshot())).rejects.toMatchObject({
      name: 'NpmAuditRunnerError',
      status: 502,
      message: 'npm returned an inconsistent audit report.',
    });
    await expect(access(workspaceDirectory)).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('exposes the runner error type for API error handling', () => {
    const error = new NpmAuditRunnerError('Audit failed.', 503);

    expect(error).toMatchObject({
      name: 'NpmAuditRunnerError',
      message: 'Audit failed.',
      status: 503,
    });
  });
});
