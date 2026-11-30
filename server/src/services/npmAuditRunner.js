import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';

const NODE_IMAGE = 'node:22.23.4-alpine3.24';
const MAX_SNAPSHOT_FILES = 250;
const MAX_LOCKFILE_BYTES = 1024 * 1024;
const MAX_AUDIT_OUTPUT_BYTES = 16 * 1024 * 1024;
const MAX_FINDINGS = 1000;
const AUDIT_TIMEOUT_MS = 90_000;
const NPM_REGISTRY = 'https://registry.npmjs.org/';
const LOCKFILE_NAMES = ['npm-shrinkwrap.json', 'package-lock.json'];
const SEVERITY_MAP = new Map([
  ['critical', 'critical'],
  ['high', 'high'],
  ['moderate', 'medium'],
  ['low', 'low'],
  ['info', 'info'],
]);

export class NpmAuditRunnerError extends Error {
  constructor(message, status = 502) {
    super(message);
    this.name = 'NpmAuditRunnerError';
    this.status = status;
  }
}

function selectRootLockfile(snapshot) {
  if (
    !snapshot ||
    !Array.isArray(snapshot.files) ||
    snapshot.files.length > MAX_SNAPSHOT_FILES ||
    typeof snapshot.truncated !== 'boolean'
  ) {
    throw new NpmAuditRunnerError('Repository snapshot is invalid.', 400);
  }

  const rootFiles = new Map();

  for (const file of snapshot.files) {
    if (!LOCKFILE_NAMES.includes(file?.path)) {
      continue;
    }

    if (rootFiles.has(file.path) || typeof file.content !== 'string') {
      throw new NpmAuditRunnerError('Repository lockfile is invalid.', 422);
    }

    const size = Buffer.byteLength(file.content, 'utf8');

    if (size > MAX_LOCKFILE_BYTES || (file.size !== undefined && file.size !== size)) {
      throw new NpmAuditRunnerError(
        'Repository lockfile exceeds the supported size limit.',
        413,
      );
    }

    rootFiles.set(file.path, file.content);
  }

  const lockfileName = LOCKFILE_NAMES.find((name) => rootFiles.has(name));

  if (!lockfileName) {
    return {
      status: snapshot.truncated ? 'incomplete' : 'not_applicable',
      reason: snapshot.truncated ? 'snapshot_truncated' : 'root_lockfile_missing',
      findings: [],
    };
  }

  const lockfileContent = rootFiles.get(lockfileName);
  let lockfile;

  try {
    lockfile = JSON.parse(lockfileContent);
  } catch {
    throw new NpmAuditRunnerError('Repository lockfile is not valid JSON.', 422);
  }

  if (
    !lockfile ||
    typeof lockfile !== 'object' ||
    Array.isArray(lockfile) ||
    !Number.isSafeInteger(lockfile.lockfileVersion) ||
    ![1, 2, 3].includes(lockfile.lockfileVersion)
  ) {
    throw new NpmAuditRunnerError('Repository lockfile format is unsupported.', 422);
  }

  return { status: 'ready', lockfileName, lockfileContent };
}

async function prepareWorkspace(workspaceDirectory, lockfileName, lockfileContent) {
  const repositoryDirectory = path.join(workspaceDirectory, 'repository');

  try {
    await mkdir(repositoryDirectory, { mode: 0o700 });
    await writeFile(path.join(repositoryDirectory, lockfileName), lockfileContent, {
      flag: 'wx',
      mode: 0o444,
    });
    await chmod(repositoryDirectory, 0o555);
    await chmod(workspaceDirectory, 0o555);
  } catch {
    throw new NpmAuditRunnerError('npm audit workspace could not be prepared.', 500);
  }

  return repositoryDirectory;
}

async function removeWorkspace(workspaceDirectory) {
  try {
    await chmod(path.join(workspaceDirectory, 'repository'), 0o700);
  } catch {
    // Keep trying to remove the temporary directory after a partial setup.
  }

  try {
    await chmod(workspaceDirectory, 0o700);
  } catch {
    // Keep trying to remove the temporary directory after a partial setup.
  }

  try {
    await rm(workspaceDirectory, { recursive: true, force: true });
  } catch {
    throw new NpmAuditRunnerError('Temporary npm audit workspace could not be removed.', 500);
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

function executeNpmAudit(containerName, workspaceDirectory) {
  const args = [
    'run',
    '--rm',
    '--pull=never',
    '--name',
    containerName,
    '--network',
    'bridge',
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
    NODE_IMAGE,
    'npm',
    'audit',
    '--json',
    '--ignore-scripts',
    '--audit-level=low',
    `--registry=${NPM_REGISTRY}`,
    '--userconfig=/dev/null',
    '--cache=/tmp/.npm',
  ];

  return new Promise((resolve, reject) => {
    let child;

    try {
      child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'ignore'] });
    } catch {
      reject(new NpmAuditRunnerError('Docker could not start the npm audit scan.', 503));
      return;
    }

    const outputChunks = [];
    let outputBytes = 0;
    let stopReason = null;
    let spawnError = null;
    let forceKillTimer;

    const stopAudit = (reason) => {
      if (stopReason) {
        return;
      }

      stopReason = reason;
      stopContainer(containerName);
      child.kill('SIGTERM');
      forceKillTimer = setTimeout(() => child.kill('SIGKILL'), 5_000);
    };

    const timeout = setTimeout(() => stopAudit('timeout'), AUDIT_TIMEOUT_MS);

    child.stdout.on('data', (chunk) => {
      outputBytes += chunk.length;

      if (outputBytes > MAX_AUDIT_OUTPUT_BYTES) {
        stopAudit('output-limit');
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
        reject(new NpmAuditRunnerError('Docker is not available for npm audit.', 503));
        return;
      }

      if (stopReason === 'timeout') {
        reject(new NpmAuditRunnerError('npm audit scan timed out.', 504));
        return;
      }

      if (stopReason === 'output-limit') {
        reject(
          new NpmAuditRunnerError('npm audit output exceeded the supported limit.', 502),
        );
        return;
      }

      if (code !== 0 && code !== 1) {
        reject(new NpmAuditRunnerError('npm audit scan could not be completed.', 502));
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

function normalizeReferenceUrl(value) {
  if (typeof value !== 'string' || value.length > 2048) {
    return null;
  }

  try {
    const url = new URL(value);

    if (url.protocol !== 'https:' || url.username || url.password || url.port) {
      return null;
    }

    return url.toString();
  } catch {
    return null;
  }
}

function normalizeVulnerability(packageName, vulnerability) {
  if (
    typeof packageName !== 'string' ||
    packageName.length === 0 ||
    packageName.length > 214 ||
    !vulnerability ||
    typeof vulnerability !== 'object' ||
    !SEVERITY_MAP.has(vulnerability.severity) ||
    !Array.isArray(vulnerability.via)
  ) {
    throw new NpmAuditRunnerError('npm returned an invalid audit finding.', 502);
  }

  const packageTitle = cleanText(packageName, 160);
  const range = cleanText(vulnerability.range, 500);
  const advisoryDescriptions = [];
  let referenceUrl = null;

  for (const advisory of vulnerability.via.slice(0, 20)) {
    if (typeof advisory === 'string') {
      const dependencyName = cleanText(advisory, 300);

      if (dependencyName) {
        advisoryDescriptions.push(`Related dependency: ${dependencyName}`);
      }
      continue;
    }

    if (!advisory || typeof advisory !== 'object' || Array.isArray(advisory)) {
      throw new NpmAuditRunnerError('npm returned an invalid audit advisory.', 502);
    }

    const title = cleanText(advisory.title, 500);
    const affectedRange = cleanText(advisory.range, 500);

    if (title) {
      advisoryDescriptions.push(
        affectedRange ? `${title} (affected range: ${affectedRange})` : title,
      );
    }

    referenceUrl ??= normalizeReferenceUrl(advisory.url);
  }

  const description = advisoryDescriptions.join('; ');
  const rangeMessage = range ? `Affected versions: ${range}.` : '';
  const advisoryMessage = description ? ` ${description}` : '';
  const message = cleanText(
    `${packageTitle} has a ${vulnerability.severity} severity vulnerability. ${rangeMessage}${advisoryMessage}`,
    5000,
  );

  return {
    tool: 'npm-audit',
    ruleId: `npm.audit.${vulnerability.severity}`,
    severity: SEVERITY_MAP.get(vulnerability.severity),
    title: cleanText(`Vulnerable dependency: ${packageTitle}`, 200),
    message,
    filePath: null,
    startLine: null,
    endLine: null,
    referenceUrl,
  };
}

function parseAuditReport(output, exitCode) {
  let report;

  try {
    report = JSON.parse(output);
  } catch {
    throw new NpmAuditRunnerError('npm returned an invalid audit report.', 502);
  }

  if (
    !report ||
    typeof report !== 'object' ||
    Array.isArray(report) ||
    ![1, 2].includes(report.auditReportVersion) ||
    !report.vulnerabilities ||
    typeof report.vulnerabilities !== 'object' ||
    Array.isArray(report.vulnerabilities) ||
    report.error
  ) {
    throw new NpmAuditRunnerError('npm returned an invalid audit report.', 502);
  }

  const vulnerabilities = Object.entries(report.vulnerabilities);

  if (
    vulnerabilities.length > MAX_FINDINGS ||
    (exitCode === 0 && vulnerabilities.length > 0) ||
    (exitCode === 1 && vulnerabilities.length === 0)
  ) {
    throw new NpmAuditRunnerError('npm returned an inconsistent audit report.', 502);
  }

  return vulnerabilities.map(([packageName, vulnerability]) =>
    normalizeVulnerability(packageName, vulnerability),
  );
}

export async function runNpmAudit(repositorySnapshot) {
  const selectedLockfile = selectRootLockfile(repositorySnapshot);

  if (selectedLockfile.status !== 'ready') {
    return {
      scanner: 'npm-audit',
      ...selectedLockfile,
    };
  }

  let workspaceDirectory;

  try {
    workspaceDirectory = await mkdtemp(path.join(tmpdir(), 'repoguard-npm-audit-'));
  } catch {
    throw new NpmAuditRunnerError('npm audit workspace could not be created.', 500);
  }

  try {
    await prepareWorkspace(
      workspaceDirectory,
      selectedLockfile.lockfileName,
      selectedLockfile.lockfileContent,
    );
    const containerName = `repoguard-npm-audit-${randomUUID()}`;
    const execution = await executeNpmAudit(containerName, workspaceDirectory);

    return {
      scanner: 'npm-audit',
      status: 'completed',
      findings: parseAuditReport(execution.output, execution.exitCode),
    };
  } finally {
    await removeWorkspace(workspaceDirectory);
  }
}
