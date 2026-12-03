import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';

const ESLINT_IMAGE = 'repoguard-eslint:10.15.0';
const ESLINT_VERSION = '10.15.0';
const MAX_SNAPSHOT_FILES = 250;
const MAX_SOURCE_FILE_BYTES = 1024 * 1024;
const MAX_TOTAL_SOURCE_BYTES = 8 * 1024 * 1024;
const MAX_TOTAL_PATH_BYTES = 32 * 1024;
const MAX_SCAN_OUTPUT_BYTES = 16 * 1024 * 1024;
const MAX_FINDINGS = 1000;
const SCAN_TIMEOUT_MS = 90_000;
const REPOSITORY_NAME_PATTERN =
  /^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;
const COMMIT_SHA_PATTERN = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i;
const IGNORED_DIRECTORY_NAMES = new Set(['.git', 'node_modules']);
const JAVASCRIPT_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.jsx']);
const ESLINT_SEVERITY = new Map([
  [1, 'medium'],
  [2, 'high'],
]);
const CONTAINER_REPOSITORY_ROOT = '/workspace/repository/';

export class EslintRunnerError extends Error {
  constructor(message, status = 502) {
    super(message);
    this.name = 'EslintRunnerError';
    this.status = status;
  }
}

function validateRelativePath(relativePath) {
  if (
    typeof relativePath !== 'string' ||
    relativePath.length === 0 ||
    relativePath.length > 1024 ||
    path.posix.isAbsolute(relativePath) ||
    relativePath.includes('\\') ||
    /[\u0000-\u001f\u007f]/.test(relativePath)
  ) {
    throw new EslintRunnerError('Repository snapshot contains an invalid path.', 400);
  }

  const segments = relativePath.split('/');

  if (
    segments.some(
      (segment) =>
        segment === '' ||
        segment === '.' ||
        segment === '..' ||
        segment.includes(':') ||
        IGNORED_DIRECTORY_NAMES.has(segment.toLowerCase()),
    )
  ) {
    throw new EslintRunnerError('Repository snapshot contains an invalid path.', 400);
  }

  return segments;
}

function validateSnapshot(snapshot) {
  if (
    !snapshot ||
    typeof snapshot.repositoryFullName !== 'string' ||
    !REPOSITORY_NAME_PATTERN.test(snapshot.repositoryFullName) ||
    typeof snapshot.commitSha !== 'string' ||
    !COMMIT_SHA_PATTERN.test(snapshot.commitSha) ||
    typeof snapshot.truncated !== 'boolean' ||
    !Array.isArray(snapshot.files) ||
    snapshot.files.length > MAX_SNAPSHOT_FILES
  ) {
    throw new EslintRunnerError('Repository snapshot is invalid.', 400);
  }

  const filePaths = new Set();
  const javascriptFiles = [];
  let totalBytes = 0;
  let totalPathBytes = 0;

  for (const file of snapshot.files) {
    const segments = validateRelativePath(file?.path);

    if (typeof file.content !== 'string' || filePaths.has(file.path)) {
      throw new EslintRunnerError('Repository snapshot is invalid.', 400);
    }

    const size = Buffer.byteLength(file.content, 'utf8');

    if (
      size > MAX_SOURCE_FILE_BYTES ||
      (file.size !== undefined && file.size !== size) ||
      totalBytes + size > MAX_TOTAL_SOURCE_BYTES
    ) {
      throw new EslintRunnerError(
        'Repository snapshot exceeds the supported size limit.',
        413,
      );
    }

    filePaths.add(file.path);
    totalBytes += size;

    if (JAVASCRIPT_EXTENSIONS.has(path.posix.extname(file.path).toLowerCase())) {
      totalPathBytes += Buffer.byteLength(file.path, 'utf8');

      if (totalPathBytes > MAX_TOTAL_PATH_BYTES) {
        throw new EslintRunnerError(
          'Repository snapshot contains too many JavaScript path characters.',
          413,
        );
      }

      javascriptFiles.push({
        path: file.path,
        segments,
        content: file.content,
      });
    }
  }

  const javascriptFilePaths = new Set(
    javascriptFiles.map((file) => file.path),
  );

  for (const file of javascriptFiles) {
    for (let index = 1; index < file.segments.length; index += 1) {
      const parentPath = file.segments.slice(0, index).join('/');

      if (javascriptFilePaths.has(parentPath)) {
        throw new EslintRunnerError('Repository snapshot contains conflicting paths.', 400);
      }
    }
  }

  return {
    repositoryFullName: snapshot.repositoryFullName,
    commitSha: snapshot.commitSha.toLowerCase(),
    truncated: snapshot.truncated,
    files: javascriptFiles,
  };
}

async function prepareWorkspace(snapshot, workspaceDirectory, directories) {
  const repositoryDirectory = path.join(workspaceDirectory, 'repository');
  directories.add(repositoryDirectory);

  for (const file of snapshot.files) {
    let currentDirectory = repositoryDirectory;

    for (const segment of file.segments.slice(0, -1)) {
      currentDirectory = path.join(currentDirectory, segment);
      directories.add(currentDirectory);
    }
  }

  try {
    for (const directory of [...directories].sort(
      (left, right) => left.length - right.length,
    )) {
      if (directory !== workspaceDirectory) {
        await mkdir(directory, { mode: 0o700 });
      }
    }

    for (const file of snapshot.files) {
      const filePath = path.join(repositoryDirectory, ...file.segments);
      await writeFile(filePath, file.content, { flag: 'wx', mode: 0o444 });
    }

    for (const directory of directories) {
      await chmod(directory, 0o555);
    }
  } catch {
    throw new EslintRunnerError('ESLint scan workspace could not be prepared.', 500);
  }
}

async function removeWorkspace(workspaceDirectory, directories) {
  for (const directory of [...directories].sort(
    (left, right) => left.length - right.length,
  )) {
    try {
      await chmod(directory, 0o700);
    } catch {
      // Keep trying to clean the rest of the temporary workspace.
    }
  }

  try {
    await rm(workspaceDirectory, { recursive: true, force: true });
  } catch {
    throw new EslintRunnerError('Temporary ESLint workspace could not be removed.', 500);
  }
}

function stopContainer(containerName) {
  try {
    const stopProcess = spawn('docker', ['kill', containerName], {
      stdio: 'ignore',
    });
    stopProcess.on('error', () => {});
  } catch {
    // The main Docker process is also signaled by the caller.
  }
}

function executeEslintScan(containerName, workspaceDirectory, files) {
  const args = [
    'run',
    '--rm',
    '--pull=never',
    '--name',
    containerName,
    '--network',
    'none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--pids-limit=64',
    '--memory=512m',
    '--cpus=1',
    '--tmpfs',
    '/tmp:rw,nosuid,nodev,noexec,size=128m,uid=65532,gid=65532,mode=1777',
    '--user',
    '65532:65532',
    '--env',
    'HOME=/tmp',
    '--workdir',
    '/workspace/repository',
    '--mount',
    `type=bind,source=${workspaceDirectory},target=/workspace,readonly`,
    ESLINT_IMAGE,
    ...files.map((file) => `./${file.path}`),
  ];

  return new Promise((resolve, reject) => {
    let child;

    try {
      child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'ignore'] });
    } catch {
      reject(new EslintRunnerError('Docker could not start the ESLint scan.', 503));
      return;
    }

    const outputChunks = [];
    let outputBytes = 0;
    let stopReason = null;
    let spawnError = null;
    let forceKillTimer;

    const stopScan = (reason) => {
      if (stopReason) {
        return;
      }

      stopReason = reason;
      stopContainer(containerName);
      child.kill('SIGTERM');
      forceKillTimer = setTimeout(() => child.kill('SIGKILL'), 5_000);
    };

    const timeout = setTimeout(() => stopScan('timeout'), SCAN_TIMEOUT_MS);

    child.stdout.on('data', (chunk) => {
      outputBytes += chunk.length;

      if (outputBytes > MAX_SCAN_OUTPUT_BYTES) {
        stopScan('output-limit');
        return;
      }

      outputChunks.push(chunk);
    });

    child.on('error', (error) => {
      spawnError = error;
    });

    child.on('close', (code) => {
      clearTimeout(timeout);
      clearTimeout(forceKillTimer);

      if (spawnError) {
        reject(new EslintRunnerError('Docker is not available for ESLint scans.', 503));
        return;
      }

      if (stopReason === 'timeout') {
        reject(new EslintRunnerError('ESLint scan timed out.', 504));
        return;
      }

      if (stopReason === 'output-limit') {
        reject(new EslintRunnerError('ESLint output exceeded the supported limit.', 502));
        return;
      }

      if (code !== 0 && code !== 1) {
        reject(new EslintRunnerError('ESLint scan could not be completed.', 502));
        return;
      }

      resolve({ output: Buffer.concat(outputChunks).toString('utf8'), exitCode: code });
    });
  });
}

function cleanText(value, maximumLength) {
  if (typeof value !== 'string') {
    return '';
  }

  return value
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maximumLength);
}

function normalizeFindingPath(value) {
  if (typeof value !== 'string') {
    return null;
  }

  let relativePath = value;

  if (relativePath.startsWith(CONTAINER_REPOSITORY_ROOT)) {
    relativePath = relativePath.slice(CONTAINER_REPOSITORY_ROOT.length);
  } else if (path.posix.isAbsolute(relativePath)) {
    return null;
  }

  relativePath = relativePath.replace(/^\.\//, '');

  try {
    validateRelativePath(relativePath);

    return JAVASCRIPT_EXTENSIONS.has(
      path.posix.extname(relativePath).toLowerCase(),
    )
      ? relativePath
      : null;
  } catch {
    return null;
  }
}

function normalizePosition(value) {
  return Number.isSafeInteger(value) && value > 0 ? value : null;
}

function titleFromRuleId(ruleId) {
  return ruleId
    .split('.')
    .at(-1)
    .replace(/[-_]+/g, ' ')
    .replace(/\b[a-z]/g, (letter) => letter.toUpperCase())
    .slice(0, 200);
}

function normalizeMessage(message) {
  if (
    typeof message?.message !== 'string' ||
    !ESLINT_SEVERITY.has(message.severity)
  ) {
    throw new EslintRunnerError('ESLint returned an invalid finding.', 502);
  }

  const filePath = normalizeFindingPath(message.filePath);

  if (!filePath) {
    throw new EslintRunnerError('ESLint returned an invalid finding path.', 502);
  }

  const ruleId =
    typeof message.ruleId === 'string' &&
    message.ruleId.length > 0 &&
    message.ruleId.length <= 200
      ? message.ruleId
      : 'eslint.parse-error';
  const normalizedMessage = cleanText(message.message, 5000);

  if (!normalizedMessage) {
    throw new EslintRunnerError('ESLint returned an invalid finding message.', 502);
  }

  return {
    tool: 'eslint',
    ruleId,
    severity: ESLINT_SEVERITY.get(message.severity),
    title: titleFromRuleId(ruleId) || 'JavaScript syntax error',
    message: normalizedMessage,
    filePath,
    startLine: normalizePosition(message.line),
    endLine: normalizePosition(message.endLine),
    referenceUrl: null,
  };
}

function parseEslintReport(output, exitCode, snapshot) {
  let report;

  try {
    report = JSON.parse(output);
  } catch {
    throw new EslintRunnerError('ESLint returned an invalid scan report.', 502);
  }

  if (
    !Array.isArray(report) ||
    report.length !== snapshot.files.length ||
    report.some(
      (result) =>
        !result ||
        typeof result !== 'object' ||
        !Array.isArray(result.messages) ||
        !normalizeFindingPath(result.filePath),
    )
  ) {
    throw new EslintRunnerError('ESLint returned an incomplete scan report.', 502);
  }

  const findings = [];

  for (const result of report) {
    for (const message of result.messages) {
      findings.push(normalizeMessage({ ...message, filePath: result.filePath }));

      if (findings.length > MAX_FINDINGS) {
        throw new EslintRunnerError(
          'ESLint scan produced more findings than the supported limit.',
          502,
        );
      }
    }
  }

  const hasErrors = findings.some((finding) => finding.severity === 'high');

  if ((exitCode === 0 && hasErrors) || (exitCode === 1 && !hasErrors)) {
    throw new EslintRunnerError('ESLint returned an inconsistent scan report.', 502);
  }

  return {
    scanner: 'eslint',
    scannerVersion: ESLINT_VERSION,
    status: snapshot.truncated ? 'incomplete' : 'completed',
    complete: !snapshot.truncated,
    filesScanned: report.length,
    findings,
  };
}

export async function runEslintScan(repositorySnapshot) {
  const snapshot = validateSnapshot(repositorySnapshot);

  if (snapshot.files.length === 0) {
    return {
      scanner: 'eslint',
      scannerVersion: ESLINT_VERSION,
      status: snapshot.truncated ? 'incomplete' : 'not_applicable',
      complete: !snapshot.truncated,
      filesScanned: 0,
      findings: [],
    };
  }

  let workspaceDirectory;

  try {
    workspaceDirectory = await mkdtemp(path.join(tmpdir(), 'repoguard-eslint-'));
  } catch {
    throw new EslintRunnerError('ESLint scan workspace could not be created.', 500);
  }

  const directories = new Set([workspaceDirectory]);

  try {
    await prepareWorkspace(snapshot, workspaceDirectory, directories);
    const containerName = `repoguard-eslint-${randomUUID()}`;
    const execution = await executeEslintScan(
      containerName,
      workspaceDirectory,
      snapshot.files,
    );

    return parseEslintReport(execution.output, execution.exitCode, snapshot);
  } finally {
    await removeWorkspace(workspaceDirectory, directories);
  }
}
