import { realpath } from "node:fs/promises";
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, resolve } from "node:path";

const HOME = homedir();

export type Host = "omp" | "pi" | "claude" | "codex" | "antigravity" | "opencode" | "hermes";

/** Tools whose output is checked for sensitive path targets (cloak, no block). */
const PATH_TOOLS: Record<string, true> = {
  read: true,
  write: true,
  edit: true,
  apply_patch: true,
  grep: true,
  glob: true,
  find: true,
};

/** Files whose direct read/write/grep access is blocked outright. */
const STRICT_BLOCKED_FILES: Record<string, true> = {
  ".env": true,
  "auth.json": true,
  "mcp.json": true,
  "save-md-to-wiki.json": true,
  // omp-native secret stores
  "secrets.yml": true,
  "agent.db": true,
  "agent.db-wal": true,
  "agent.db-shm": true,
  "secret-placeholder.key": true,
  // common plain-credential files
  ".netrc": true,
  _netrc: true,
  ".git-credentials": true,
  ".git-credentials-work": true,
};

/** Pure credential files blocked only when located inside their tool dir. */
const STRICT_DIR_FILES: Record<string, Record<string, true>> = {
  ".aws": { credentials: true },
  ".saml2aws": { "cookies.json": true },
};

/** Directory names that make any path under them sensitive (cloak, no block). */
const SENSITIVE_DIRS: Record<string, true> = {
  ".ssh": true,
  ".aws": true,
  ".gnupg": true,
  ".kube": true,
  ".saml2aws": true,
  ".docker": true,
};

/** Sensitive basenames without a recognizable extension. */
const SENSITIVE_NAMES: Record<string, true> = {
  ".envrc": true,
  ".netrc": true,
  _netrc: true,
  ".git-credentials": true,
  ".git-credentials-work": true,
};

/** Example-style .env variants that are safe to read. */
const ENV_EXAMPLE_NAMES: Record<string, true> = {
  ".env.example": true,
  ".env.sample": true,
  ".env.template": true,
  ".env.defaults": true,
};

/** Object keys whose values are treated as path candidates in xd:// payloads. */
const PATHISH_KEY_RE = /(?:path|file|dir|target|cwd|root|location)/i;

export type GuardConfig = {
  enabled: boolean;
  blockCommands: boolean;
  extraBlockedFiles: string[];
  allowedFiles: string[];
  extraSensitiveDirs: string[];
};

/** Exported default: public test seam and the restore point for overrides. */
export function defaultGuardConfig(): GuardConfig {
  return {
    enabled: true,
    blockCommands: true,
    extraBlockedFiles: [],
    allowedFiles: [],
    extraSensitiveDirs: [],
  };
}

function stringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value.filter((item): item is string => typeof item === "string");
}

export function readPolicyJson(filePath: string): unknown {
  const fd = openSync(filePath, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > 64 * 1024) throw new Error("Policy file is not a bounded regular file");
    const buffer = Buffer.allocUnsafe(stat.size + 1);
    const size = readSync(fd, buffer);
    if (size !== stat.size) throw new Error("Policy file changed while reading");
    return JSON.parse(buffer.toString("utf8", 0, size));
  } finally {
    closeSync(fd);
  }
}

function readGuardConfigFile(filePath: string): Partial<GuardConfig> {
  let parsed: unknown;
  try {
    parsed = readPolicyJson(filePath);
  } catch {
    return {}; // missing, unreadable, or invalid JSON: no overrides
  }
  const values = record(parsed);
  const layer: Partial<GuardConfig> = {};
  if (typeof values.enabled === "boolean") layer.enabled = values.enabled;
  if (typeof values.blockCommands === "boolean") layer.blockCommands = values.blockCommands;
  const extra = stringArray(values.extraBlockedFiles);
  if (extra !== undefined) layer.extraBlockedFiles = extra;
  const allowed = stringArray(values.allowedFiles);
  if (allowed !== undefined) layer.allowedFiles = allowed;
  const dirs = stringArray(values.extraSensitiveDirs);
  if (dirs !== undefined) layer.extraSensitiveDirs = dirs;
  return layer;
}

function normalizedPath(host: Host, cwd: string, input: string): string {
  let p = host === "omp" ? input.trim().replace(/^@/, "") : input;
  if (p === "~") p = HOME;
  else if (p.startsWith("~/") || p.startsWith("~\\")) p = join(HOME, p.slice(2));
  return resolve(cwd, p);
}

const SCOPED_STORES: Record<string, readonly string[]> = {
  ".claude": [".credentials.json"],
  ".local/share/opencode": ["opencode.db", "opencode.db-wal", "opencode.db-shm"],
};

const hermesHome = normalizedPath("hermes", process.cwd(), process.env.HERMES_HOME || join(HOME, ".hermes"))
  .replaceAll("\\", "/").toLowerCase();
const hermesStateFiles = ["state.db", "state.db-wal", "state.db-shm"];

function isStrictBlockedPath(path: string, strict: ReadonlySet<string>): boolean {
  const norm = path.replaceAll("\\", "/").toLowerCase();
  const name = basename(norm);
  if (strict.has(name)) return true;
  const parts = norm.split("/").filter(Boolean);
  for (const [dir, files] of Object.entries(STRICT_DIR_FILES)) {
    if (parts.includes(dir) && files[name] === true) return true;
  }
  const parent = norm.slice(0, norm.lastIndexOf("/"));
  return (parent === hermesHome && hermesStateFiles.includes(name)) ||
    Object.entries(SCOPED_STORES).some(([dir, files]) => parent.endsWith(`/${dir}`) && files.includes(name));
}

function isSensitivePath(path: string, dirs: ReadonlySet<string>): boolean {
  const norm = path.replaceAll("\\", "/").toLowerCase();
  const parts = norm.split("/").filter(Boolean);
  const name = basename(norm).toLowerCase();

  if (name === ".env" || name.startsWith(".env.")) return ENV_EXAMPLE_NAMES[name] !== true;
  if (SENSITIVE_NAMES[name] === true) return true;
  if (/\.vars(?:\..*)?$/.test(name)) return true;
  if (/\.(?:tfvars|tfstate)(?:\..+)?$/.test(name)) return true;
  if (/^id_(?:rsa|dsa|ecdsa|ed25519)(?:\.\w+)?$/.test(name)) return true;
  if (/^(?:credentials?|secrets?|tokens?|api[-_]?keys?|auth)\.(?:json|jsonc|ya?ml|toml|ini|env)$/i.test(name)) {
    return true;
  }
  if (/\.(?:pem|key|p12|pfx|kdbx)$/i.test(name)) return true;
  // credential-word stems with separators: db-creds.yaml, secrets-prod.yml,
  // reset-passwords.json, auth-tokens.ini — but not tokenize-config.yaml
  const dot = name.lastIndexOf(".");
  const stem = dot > 0 ? name.slice(0, dot) : name;
  if (
    /\.(?:json|jsonc|ya?ml|toml|ini|cfg|conf|env|properties)$/i.test(name) &&
    /(?:^|[-_.])(?:creds?|credentials?|secrets?|tokens?|passwords?|passwd|auth)(?:[-_.]|$)/i.test(stem)
  ) {
    return true;
  }

  return parts.some((part) => dirs.has(part));
}

/** Strip a copied "[path#TAG]" wrapper and surrounding quotes. */
function unwrapTaggedPath(raw: string): string {
  let p = raw.trim();
  const wrapped = p.match(/^\[(.+)#[0-9A-Fa-f]{1,8}\]$/);
  if (wrapped) p = wrapped[1];
  const quoted = p.match(/^["'](.*)["']$/);
  if (quoted) p = quoted[1];
  return p;
}

/**
 * Literal path variants to check for a single omp path argument. omp paths may
 * carry trailing selectors (".env:50", ".env?q=x"), address an archive
 * member ("a.zip:.env", "a.zip:configs/.env:50") or a SQLite table
 * ("agent.db:table"); checking the raw string plus colon/query-cut variants
 * covers each spelling.
 */
function pathCandidates(raw: string): string[] {
  const p = unwrapTaggedPath(raw);
  const out = new Set<string>([p]);
  const q = p.indexOf("?");
  if (q > 0) out.add(p.slice(0, q));
  const first = p.indexOf(":");
  if (first > 0) {
    out.add(p.slice(0, first));
    // member/table side of the first colon: "a.zip:.env", "a.zip:configs/.env:50"
    const tail = p.slice(first + 1);
    out.add(tail);
    const tailColon = tail.indexOf(":");
    if (tailColon > 0) out.add(tail.slice(0, tailColon));
  }
  const last = p.lastIndexOf(":");
  if (last > 0 && last !== first) out.add(p.slice(0, last));
  return [...out];
}

/** File paths addressed by an edit/apply_patch patch payload. */
function editSectionPaths(patch: string): string[] {
  const out: string[] = [];
  for (const m of patch.matchAll(/^\[([^\]\r\n]+)#[0-9A-Fa-f]{1,8}\][ \t]*$/gm)) out.push(m[1]);
  for (const m of patch.matchAll(/^MV[ \t]+(\S.*)$/gm)) out.push(m[1].trim());
  for (const m of patch.matchAll(/^\*\*\*[ \t]*(?:(?:Update|Add|Delete)[ \t]+File|Move to):[ \t]*(\S.*)$/gm)) out.push(m[1].trim());
  for (const m of patch.matchAll(/^\*\*\*[ \t]*Move[ \t]+File:[ \t]*(.+?)[ \t]*->[ \t]*(.+)$/gm)) {
    out.push(m[1].trim(), m[2].trim());
  }
  return out;
}

/**
 * Path-bearing strings inside an "xd://<device>" JSON payload. Only values
 * under path-ish keys are collected, so code templates such as ast_edit
 * "pat"/"out" strings that merely mention ".env" are not treated as paths.
 */
function collectPathishStrings(value: unknown, key: string, out: string[] = [], depth = 0): string[] {
  if (depth > 6) return out;
  if (typeof value === "string") {
    if (PATHISH_KEY_RE.test(key)) out.push(value);
    return out;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectPathishStrings(item, key, out, depth + 1);
    return out;
  }
  if (typeof value === "object" && value !== null) {
    for (const [childKey, childValue] of Object.entries(value)) {
      collectPathishStrings(childValue, childKey, out, depth + 1);
    }
  }
  return out;
}

/** All path-ish arguments of a tool input, including ";"-separated lists. */
function ompInputPaths(toolName: string, input: Record<string, unknown>): string[] {
  const out: string[] = [];
  if (typeof input.path === "string") {
    for (const entry of input.path.split(";")) out.push(entry);
  }
  if ((toolName === "edit" || toolName === "apply_patch") && typeof input.input === "string") {
    out.push(...editSectionPaths(input.input));
  }
  if (typeof input.path === "string" && input.path.startsWith("xd://") && typeof input.content === "string") {
    try {
      out.push(...collectPathishStrings(JSON.parse(input.content), ""));
    } catch {
      // non-JSON device payload; nothing path-like to inspect
    }
  }
  return out;
}

const SHELL_TOOLS: Record<string, true> = {
  bash: true, shell: true, shell_command: true, exec_command: true, powershell: true, terminal: true, run_command: true,
};

function commandPayload(host: Host, toolName: string, input: Record<string, unknown>): string | undefined {
  if (SHELL_TOOLS[toolName] === true) return stringArg(input, "command", "CommandLine", "command_line");
  if (host === "omp" && toolName === "eval") return stringArg(input, "code");
  if (host === "omp" && toolName === "debug") return stringArg(input, "expression");
  return undefined;
}

/**
 * Deliberately heuristic tokenization: recognizes ordinary literal paths and
 * quoted substrings without pretending to be a complete shell parser. Quoted
 * content is extracted separately so shapes like open('.env') or
 * Path("~/.env") are also caught.
 */
function commandPathTokens(command: string): string[] {
  const tokens = command.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
  const out = new Set<string>();
  for (const token of tokens) {
    const cleaned = token.replace(/^["'(]+/, "").replace(/["';|&)<>(]+$/g, "");
    if (cleaned) out.add(cleaned);
    for (const quoted of token.matchAll(/"([^"]*)"|'([^']*)'/g)) {
      const inner = quoted[1] ?? quoted[2];
      if (inner) out.add(inner);
    }
  }
  return [...out];
}

export const blockReason = "ContextGuard: access to a protected secret store is blocked. Ask the user for a redacted copy.";

export function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
}

export function stringArg(args: Record<string, unknown>, ...names: string[]): string | undefined {
  for (const name of names) {
    const value = args[name];
    if (typeof value === "string" && value !== "") return value;
  }
  return undefined;
}

const CONFIG_NAME = "sensitive-file-guard.json";

export function userConfigDirectory(): string {
  const xdg = process.env.XDG_CONFIG_HOME;
  return xdg && isAbsolute(xdg) ? xdg : join(HOME, ".config");
}

export function decisionPolicyPath(): string {
  return join(userConfigDirectory(), "context-guard", "config.json");
}

export function configPaths(host: Host, cwd: string): string[] {
  const userConfig = join(userConfigDirectory(), "sensitive-file-guard", "config.json");
  return host === "omp"
    ? [userConfig, join(HOME, ".omp", "agent", CONFIG_NAME), join(cwd, `.${CONFIG_NAME}`), join(cwd, ".omp", CONFIG_NAME)]
    : [userConfig, join(cwd, `.${CONFIG_NAME}`)];
}

function nativePaths(name: string, input: Record<string, unknown>): string[] {
  const paths: string[] = [];
  if (name === "patch" || name === "apply_patch") {
    const patch = stringArg(input, "patch", "patchText", "patch_text", "command", "input");
    if (patch !== undefined) paths.push(...editSectionPaths(patch));
  }
  for (const [key, value] of Object.entries(input)) {
    if (!/^(?:absolute_?path|file_?path|target_?file|directory_?path|directory|search_?path|path|paths|file_?paths)$/i.test(key)) continue;
    if (typeof value === "string") paths.push(value);
    else if (Array.isArray(value)) {
      for (const item of value) if (typeof item === "string") paths.push(item);
    }
  }
  return paths;
}

interface ToolCall {
  cwd: string;
  paths: string[];
  strictPaths: boolean;
  command: string | undefined;
}

export function prepareCall(host: Host, cwd: string, tool: string, input: unknown): ToolCall {
  const args = record(input);
  const name = tool.toLowerCase();
  const workdir = host === "omp"
    ? name === "bash" ? stringArg(args, "cwd") : undefined
    : stringArg(args, "workdir", "work_dir", "cwd", "Cwd", "WorkingDirectory");
  const paths = host === "omp"
    ? PATH_TOOLS[name] === true ? ompInputPaths(name, args) : []
    : nativePaths(name, args);
  return {
    cwd: workdir === undefined ? cwd : host === "omp"
      ? isAbsolute(workdir) ? workdir : `${cwd}/${workdir}`
      : literalAbsolutePath(host, cwd, workdir),
    paths,
    strictPaths: host !== "omp" || (name !== "glob" && name !== "find"),
    command: commandPayload(host, name, args),
  };
}

// Resolve the literal spelling before normalizing "..": a symlink can change
// the directory from which the filesystem interprets a subsequent component.
// Resolve the nearest existing parent as writes commonly target new files.
async function nativeResolvedPath(path: string): Promise<string | undefined> {
  let prefix = path;
  const suffix: string[] = [];
  for (;;) {
    try {
      return resolve(await realpath(prefix), ...suffix);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTDIR") return undefined;
      const end = prefix.lastIndexOf("/");
      if (end < 0 || (end === 0 && prefix.length === 1)) return undefined;
      suffix.unshift(prefix.slice(end + 1));
      prefix = end === 0 ? "/" : prefix.slice(0, end);
    }
  }
}

function literalAbsolutePath(host: Host, cwd: string, input: string): string {
  let path = host === "omp" ? input.trim().replace(/^@/, "") : input;
  if (path === "~") return HOME;
  if (path.startsWith("~/") || path.startsWith("~\\")) path = `${HOME}/${path.slice(2)}`;
  return isAbsolute(path) ? path : `${cwd}/${path}`;
}

async function anyPathMatches(
  host: Host, cwd: string, targets: string[], matches: (path: string, includeDirs: boolean) => boolean,
  command = false, resolveMissing = false,
): Promise<boolean> {
  for (const raw of targets) {
    for (const candidate of host === "omp" ? pathCandidates(raw) : [raw]) {
      const absolute = normalizedPath(host, cwd, candidate);
      // A bare shell word is not necessarily a path. Apply directory rules to
      // explicit paths or names that actually resolve on disk.
      const includeDirs = !command || host !== "codex" || /[/\\]/.test(candidate);
      if (matches(absolute, includeDirs)) return true;
      const literal = literalAbsolutePath(host, cwd, candidate);
      const canonical = resolveMissing
        ? await nativeResolvedPath(literal)
        : await realpath(literal).catch(() => undefined);
      if (canonical !== undefined && (canonical !== absolute || !includeDirs) && matches(canonical, true)) return true;
    }
  }
  return false;
}

export function createGuard(host: Host, cwd: string) {
  const files = configPaths(host, cwd);
  const policyDirs = [join(userConfigDirectory(), "sensitive-file-guard"), join(userConfigDirectory(), "context-guard")];
  const policyTargets = [...policyDirs, files[0], decisionPolicyPath(), join(HOME, ".omp", "agent", CONFIG_NAME)];
  const userLayers = host === "omp" ? 2 : 1;
  const config = Object.assign(defaultGuardConfig(), ...files.slice(0, userLayers).map(readGuardConfigFile));
  for (const file of files.slice(userLayers)) {
    const project = readGuardConfigFile(file);
    if (project.blockCommands === true) config.blockCommands = true;
    if (project.extraBlockedFiles !== undefined) config.extraBlockedFiles = config.extraBlockedFiles.concat(project.extraBlockedFiles);
    if (project.extraSensitiveDirs !== undefined) config.extraSensitiveDirs = config.extraSensitiveDirs.concat(project.extraSensitiveDirs);
  }
  const strict = new Set(Object.keys(STRICT_BLOCKED_FILES));
  const allowed = new Set(config.allowedFiles.map((name) => name.toLowerCase()));
  for (const name of allowed) strict.delete(name);
  for (const name of config.extraBlockedFiles) strict.add(name.toLowerCase());
  const dirs = new Set([...Object.keys(SENSITIVE_DIRS), ...config.extraSensitiveDirs.map((dir) => dir.toLowerCase())]);
  const sensitive = (path: string) => isSensitivePath(path, dirs);
  const blocked = (path: string, includeDirs: boolean) =>
    isStrictBlockedPath(path, strict) ||
    (host === "codex" && !allowed.has(basename(path).toLowerCase()) && sensitive(includeDirs ? path : basename(path)));

  async function protectsPolicy(call: ToolCall): Promise<boolean> {
    const protectedDirs = new Set(policyTargets.map((path) => resolve(path).replaceAll("\\", "/").toLowerCase()));
    for (const dir of policyTargets) {
      const canonical = await nativeResolvedPath(dir);
      if (canonical !== undefined) protectedDirs.add(canonical.replaceAll("\\", "/").toLowerCase());
    }
    const matches = (path: string) => {
      const normalized = path.replaceAll("\\", "/").toLowerCase();
      for (const dir of protectedDirs) {
        if (normalized === dir || normalized.startsWith(`${dir}/`)) return true;
      }
      return false;
    };
    if (await anyPathMatches(host, call.cwd, call.paths, matches, false, true)) return true;
    return call.command !== undefined &&
      await anyPathMatches(host, call.cwd, commandPathTokens(call.command), matches, true, true);
  }

  return {
    ...config,
    strictFiles: [...strict],
    async blocks(call: ToolCall) {
      if (await protectsPolicy(call)) return true;
      if (!config.enabled) return false;
      if (call.strictPaths && await anyPathMatches(host, call.cwd, call.paths, blocked)) return true;
      return config.blockCommands && call.command !== undefined &&
        await anyPathMatches(host, call.cwd, commandPathTokens(call.command), blocked, true);
    },
    async aggressive(call: ToolCall) {
      if (!config.enabled) return false;
      if (await anyPathMatches(host, call.cwd, call.paths, sensitive)) return true;
      return config.blockCommands && call.command !== undefined &&
        await anyPathMatches(host, call.cwd, commandPathTokens(call.command), sensitive, true);
    },
  };
}
