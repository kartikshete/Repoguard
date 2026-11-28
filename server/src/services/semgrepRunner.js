import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const SEMGREP_IMAGE = 'semgrep/semgrep:1.187.0';
const SEMGREP_VERSION = '1.187.0';
const MAX_SOURCE_FILES = 250;
const MAX_SOURCE_FILE_BYTES = 1024 * 1024;
const MAX_TOTAL_SOURCE_BYTES = 8 * 1024 * 1024;
const MAX_SCAN_OUTPUT_BYTES = 16 * 1024 * 1024;
const SCAN_TIMEOUT_MS = 120_000;
const REPOSITORY_NAME_PATTERN =
  /^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;
const COMMIT_SHA_PATTERN = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i;
const IGNORED_DIRECTORY_NAMES = new Set(['.git', 'node_modules']);
const RULES_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../config/semgrep-rules.yml',
);

export class SemgrepRunnerError extends Error {
  constructor(message, status = 502) {
    super(message);
    this.name = 'SemgrepRunnerError';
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
    relativePath.includes('\0')
  ) {
    throw new SemgrepRunnerError('Repository snapshot contains an invalid path.', 400);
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
    throw new SemgrepRunnerError('Repository snapshot contains an invalid path.', 400);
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
    snapshot.files.length > MAX_SOURCE_FILES
  ) {
    throw new SemgrepRunnerError('Repository snapshot is invalid.', 400);
  }

  const filePaths = new Set();
  let totalBytes = 0;
  const files = snapshot.files.map((file) => {
    const segments = validateRelativePath(file?.path);

    if (typeof file.content !== 'string' || filePaths.has(file.path)) {
      throw new SemgrepRunnerError('Repository snapshot is invalid.', 400);
    }

    const size = Buffer.byteLength(file.content, 'utf8');

    if (
      size > MAX_SOURCE_FILE_BYTES ||
      (file.size !== undefined && file.size !== size) ||
      totalBytes + size > MAX_TOTAL_SOURCE_BYTES
    ) {
      throw new SemgrepRunnerError('Repository snapshot exceeds the supported size limit.', 413);
    }

    filePaths.add(file.path);
    totalBytes += size;
    return { path: file.path, segments, content: file.content };
  });

  for (const file of files) {
    for (let index = 1; index < file.segments.length; index += 1) {
      const parentPath = file.segments.slice(0, index).join('/');

      if (filePaths.has(parentPath)) {
        throw new SemgrepRunnerError('Repository snapshot contains conflicting paths.', 400);
      }
    }
  }

  return {
    repositoryFullName: snapshot.repositoryFullName,
    commitSha: snapshot.commitSha.toLowerCase(),
    truncated: snapshot.truncated,
    files,
  };
}

async function prepareWorkspace(snapshot, workspaceDirectory) {
  let rules;

  try {
    rules = await readFile(RULES_PATH);
  } catch {
    throw new SemgrepRunnerError('Local Semgrep rules are unavailable.', 503);
  }

  const repositoryDirectory = path.join(workspaceDirectory, 'repository');
  const directories = new Set([workspaceDirectory, repositoryDirectory]);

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

    await writeFile(path.join(workspaceDirectory, 'semgrep-rules.yml'), rules, {
      flag: 'wx',
      mode: 0o444,
    });

    for (const file of snapshot.files) {
      const filePath = path.join(repositoryDirectory, ...file.segments);
      await writeFile(filePath, file.content, { flag: 'wx', mode: 0o444 });
    }

    for (const directory of directories) {
      await chmod(directory, 0o555);
    }
  } catch {
    throw new SemgrepRunnerError('Semgrep scan workspace could not be prepared.', 500);
  }

  return directories;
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
    throw new SemgrepRunnerError('Temporary scan workspace could not be removed.', 500);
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

function executeDockerScan(containerName, workspaceDirectory) {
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
    '--pids-limit=128',
    '--memory=1g',
    '--cpus=2',
    '--tmpfs',
    '/tmp:rw,nosuid,nodev,noexec,size=128m,uid=65532,gid=65532,mode=1777',
    '--user',
    '65532:65532',
    '--env',
    'HOME=/tmp',
    '--env',
    'XDG_CACHE_HOME=/tmp/.cache',
    '--workdir',
    '/workspace/repository',
    '--mount',
    `type=bind,source=${workspaceDirectory},target=/workspace,readonly`,
    SEMGREP_IMAGE,
    'semgrep',
    'scan',
    '--config=/workspace/semgrep-rules.yml',
    '--json',
    '--metrics=off',
    '--disable-version-check',
    '--no-git-ignore',
    '--error',
    '--jobs=2',
    '--timeout=30',
    '.',
  ];

  return new Promise((resolve, reject) => {
    let child;

    try {
      child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'ignore'] });
    } catch {
      reject(new SemgrepRunnerError('Docker could not start the Semgrep scan.', 503));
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

    const timeout = setTimeout(
      () => stopScan('timeout'),
      SCAN_TIMEOUT_MS,
    );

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
        reject(new SemgrepRunnerError('Docker is not available for code scanning.', 503));
        return;
      }

      if (stopReason === 'timeout') {
        reject(new SemgrepRunnerError('Semgrep scan timed out.', 504));
        return;
      }

      if (stopReason === 'output-limit') {
        reject(new SemgrepRunnerError('Semgrep scan output exceeded the supported limit.', 502));
        return;
      }

      if (code !== 0 && code !== 1) {
        reject(new SemgrepRunnerError('Semgrep scan could not be completed.', 502));
        return;
      }

      resolve({ output: Buffer.concat(outputChunks).toString('utf8'), exitCode: code });
    });
  });
}

function normalizeFindingPath(value) {
  if (typeof value !== 'string') {
    return null;
  }

  const relativePath = value.replace(/^\.\//, '');

  try {
    validateRelativePath(relativePath);
    return relativePath;
  } catch {
    return null;
  }
}

function normalizePosition(position) {
  return {
    line:
      Number.isSafeInteger(position?.line) && position.line > 0
        ? position.line
        : null,
    column:
      Number.isSafeInteger(position?.col) && position.col > 0
        ? position.col
        : null,
  };
}

function normalizeFinding(result) {
  const extra = result?.extra;
  const metadata = extra?.metadata;
  const pathName = normalizeFindingPath(result?.path);
  const allowedSeverities = new Set(['ERROR', 'WARNING', 'INFO']);

  if (
    typeof result?.check_id !== 'string' ||
    typeof extra?.message !== 'string' ||
    !allowedSeverities.has(extra?.severity) ||
    !pathName
  ) {
    throw new SemgrepRunnerError('Semgrep returned an invalid scan result.', 502);
  }

  const cwe = Array.isArray(metadata?.cwe)
    ? metadata.cwe.filter((value) => typeof value === 'string')
    : typeof metadata?.cwe === 'string'
      ? [metadata.cwe]
      : [];

  return {
    ruleId: result.check_id,
    message: extra.message,
    severity: extra.severity,
    category: typeof metadata?.category === 'string' ? metadata.category : null,
    cwe,
    location: {
      path: pathName,
      start: normalizePosition(result.start),
      end: normalizePosition(result.end),
    },
  };
}

function countSkippedFiles(skipped) {
  if (Array.isArray(skipped)) {
    return skipped.length;
  }

  if (!skipped || typeof skipped !== 'object') {
    return null;
  }

  const skippedGroups = Object.values(skipped);

  if (!skippedGroups.every(Array.isArray)) {
    return null;
  }

  return skippedGroups.reduce((total, group) => total + group.length, 0);
}

function normalizeScanError(error) {
  return {
    code: Number.isSafeInteger(error?.code) ? error.code : null,
    type: typeof error?.type === 'string' ? error.type.slice(0, 120) : null,
    path: normalizeFindingPath(error?.path),
  };
}

function parseSemgrepReport(output, exitCode, snapshot) {
  let report;

  try {
    report = JSON.parse(output);
  } catch {
    throw new SemgrepRunnerError('Semgrep returned an invalid scan report.', 502);
  }

  if (
    !report ||
    !Array.isArray(report.results) ||
    !Array.isArray(report.errors)
  ) {
    throw new SemgrepRunnerError('Semgrep returned an invalid scan report.', 502);
  }

  if (exitCode === 1 && report.results.length === 0) {
    throw new SemgrepRunnerError('Semgrep scan could not be completed.', 502);
  }

  const scannedFiles = report.paths?.scanned;
  const skippedFiles = countSkippedFiles(report.paths?.skipped);
  const errors = report.errors.map(normalizeScanError);

  return {
    scanner: 'semgrep',
    scannerVersion:
      typeof report.version === 'string' ? report.version : SEMGREP_VERSION,
    repositoryFullName: snapshot.repositoryFullName,
    commitSha: snapshot.commitSha,
    complete:
      !snapshot.truncated && errors.length === 0 && skippedFiles === 0,
    filesScanned: Array.isArray(scannedFiles) ? scannedFiles.length : null,
    filesSkipped: skippedFiles,
    errors,
    findings: report.results.map(normalizeFinding),
  };
}

export async function runSemgrepScan(repositorySnapshot) {
  const snapshot = validateSnapshot(repositorySnapshot);
  let workspaceDirectory;

  try {
    workspaceDirectory = await mkdtemp(path.join(tmpdir(), 'repoguard-semgrep-'));
  } catch {
    throw new SemgrepRunnerError('Semgrep scan workspace could not be created.', 500);
  }

  let directories = new Set([workspaceDirectory]);

  try {
    directories = await prepareWorkspace(snapshot, workspaceDirectory);
    const containerName = `repoguard-semgrep-${randomUUID()}`;
    const execution = await executeDockerScan(containerName, workspaceDirectory);
    return parseSemgrepReport(execution.output, execution.exitCode, snapshot);
  } finally {
    await removeWorkspace(workspaceDirectory, directories);
  }
}
