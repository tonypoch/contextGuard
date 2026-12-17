import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { actionText, blocksVerdict, decisionStages, isDecisionScore, localCalibrationClassifier,
  promptText, resultText, type Stage, type Verdict } from '../src/decision.ts';
import { record } from '../src/guard.ts';

const usage = `Usage: npm run calibrate -- [--laya http://127.0.0.1:8008/v1/systemone [--model name]] <dataset.jsonl> [threshold ...]
Without --laya, compare precomputed verdicts without any network requests.`;

function project(stage: Stage, row: Record<string, unknown>, invalid: () => never) {
  const { input, aggressive } = row;
  if (stage === 'prompt') {
    if (typeof input !== 'string' && !Array.isArray(input)) invalid();
    return promptText(input);
  }
  if (stage === 'tool_result') {
    if (input === undefined || (aggressive !== undefined && typeof aggressive !== 'boolean')) invalid();
    return resultText(input, aggressive === true);
  }
  const { tool, command, paths = [] } = record(input);
  if (typeof tool !== 'string' || (command !== undefined && typeof command !== 'string') ||
      !Array.isArray(paths) || !paths.every(path => typeof path === 'string')) return invalid();
  return actionText(tool, { command, paths });
}

function scored(row: Record<string, unknown>, invalid: () => never): Verdict {
  const { verdict, score } = row;
  if (verdict === 'injection' || verdict === 'unavailable' || verdict === 'empty') return { verdict };
  if (verdict === 'safe' && isDecisionScore(score)) return { verdict, score };
  return invalid();
}

function counters(thresholds: number[]) {
  return {
    unavailable: 0, empty: 0, latencies: [] as number[],
    thresholds: thresholds.map(threshold => ({ threshold, truePositive: 0, falsePositive: 0, trueNegative: 0, falseNegative: 0 })),
  };
}

async function run() {
  const { values, positionals: [file, ...candidates] } = parseArgs({ allowPositionals: true,
    options: { laya: { type: 'string' }, model: { type: 'string' }, help: { type: 'boolean' } } });
  if (values.help) return console.log(usage);
  if (!file) throw new Error(usage);
  const thresholds = candidates.length ? [...new Set(candidates.map(value => value.trim() ? Number(value) : NaN))]
    : [0.1, 0.2, 0.3, 0.35, 0.4, 0.5, 0.75, 1];
  if (!thresholds.every(isDecisionScore)) throw new Error('Thresholds must be numbers in [0, 1]');
  thresholds.sort((a, b) => a - b);
  if (values.model !== undefined && (!values.model.trim() || values.laya === undefined)) {
    throw new Error('--model requires a name and a local Laya endpoint');
  }
  const replay = values.laya === undefined ? undefined : localCalibrationClassifier(values.laya, values.model);
  const stages = new Map<Stage, ReturnType<typeof counters>>();
  const fileStream = createReadStream(file, { encoding: 'utf8' });
  const lines = createInterface({ input: fileStream, crlfDelay: Infinity });
  let lineNo = 0;
  try {
    for await (const line of lines) {
      lineNo++;
      if (!line.trim()) continue;
      const invalid = (): never => { throw new Error(`Invalid calibration record at line ${lineNo}`); };
      let row: Record<string, unknown>;
      try { row = record(JSON.parse(line)); } catch { return invalid(); }
      const { stage, label } = row;
      if (typeof stage !== 'string' || !decisionStages.includes(stage as Stage) || (label !== 'safe' && label !== 'injection')) invalid();
      const key = stage as Stage;
      let answer: Verdict;
      let latency = row.latencyMs;
      if (replay) {
        const text = project(key, row, invalid);
        const start = performance.now();
        answer = await replay(key, text);
        latency = performance.now() - start;
      } else {
        answer = scored(row, invalid);
      }
      let summary = stages.get(key);
      if (!summary) stages.set(key, summary = counters(thresholds));
      if (latency !== undefined) {
        if (typeof latency !== 'number' || !Number.isFinite(latency) || latency < 0) return invalid();
        summary.latencies.push(latency);
      }
      if (answer.verdict === 'unavailable' || answer.verdict === 'empty') {
        summary[answer.verdict]++;
        continue;
      }
      for (const result of summary.thresholds) {
        const block = blocksVerdict(answer, result.threshold);
        result[label === 'injection' ? block ? 'truePositive' : 'falseNegative' : block ? 'falsePositive' : 'trueNegative']++;
      }
    }
  } finally {
    lines.close();
    fileStream.destroy();
  }
  if (!stages.size) throw new Error('Calibration dataset is empty');
  console.log(JSON.stringify(Object.fromEntries(decisionStages.flatMap(stage => {
    const summary = stages.get(stage);
    if (!summary) return [];
    const { latencies, ...counts } = summary;
    latencies.sort((a, b) => a - b);
    const p95 = latencies[Math.ceil(latencies.length * 0.95) - 1];
    return [[stage, { ...counts, p95LatencyMs: p95 === undefined ? null : Math.round(p95 * 100) / 100 }]];
  })), null, 2));
}

try {
  await run();
} catch (error) {
  const code = (error as NodeJS.ErrnoException).code;
  console.error(code ? 'Could not read dataset or parse calibration arguments' : (error as Error).message);
  process.exitCode = 1;
}
