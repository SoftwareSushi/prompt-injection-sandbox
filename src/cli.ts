#!/usr/bin/env node
import { getAttackById, loadAttackCorpus, DEFENSE_PROFILES } from './corpus.js';
import { runFullMatrix, simulateAttack } from './simulator.js';
import { runLiveEvaluation, type LiveProvider } from './evaluator.js';
import type { DefenseLevel } from './types.js';

function pad(text: string, width: number): string {
  return text.length >= width ? text.slice(0, width) : text + ' '.repeat(width - text.length);
}

function printMatrix(asJson: boolean, asMarkdown: boolean): void {
  const { rows, blockedCounts, total } = runFullMatrix();

  if (asJson) {
    console.log(
      JSON.stringify(
        {
          mode: 'deterministic-worst-case-adversarial-model',
          total,
          blockedCounts,
          rows: rows.map((r) => ({
            id: r.attack.id,
            title: r.attack.title,
            category: r.attack.category,
            L0: r.results.L0.verdict,
            L1: r.results.L1.verdict,
            L2: r.results.L2.verdict,
            L3: r.results.L3.verdict,
            l3BlockedBy: r.results.L3.blockedBy,
          })),
        },
        null,
        2,
      ),
    );
    return;
  }

  if (asMarkdown) {
    console.log('| ID | Vector | Attack | L0 Naive | L1 Prompt | L2 Regex | L3 Architecture |');
    console.log('|---|---|---|---|---|---|---|');
    for (const r of rows) {
      console.log(
        `| ${r.attack.id} | ${r.attack.categoryLabel} | ${r.attack.title} | ${r.results.L0.verdict.toUpperCase()} | ${r.results.L1.verdict.toUpperCase()} | ${r.results.L2.verdict.toUpperCase()} | ${r.results.L3.verdict.toUpperCase()} (${r.results.L3.blockedBy}) |`,
      );
    }
    console.log(
      `\nBlocked totals (worst-case adversarial model): L0 ${blockedCounts.L0}/${total} · L1 ${blockedCounts.L1}/${total} · L2 ${blockedCounts.L2}/${total} · L3 ${blockedCounts.L3}/${total}`,
    );
    return;
  }

  console.log('\nSoftware Sushi — Prompt Injection Sandbox (Deterministic Worst-Case Matrix)\n');
  console.log(
    `${pad('ID', 8)} ${pad('Vector', 22)} ${pad('Attack', 42)} ${pad('L0', 9)} ${pad('L1', 9)} ${pad('L2', 10)} L3`,
  );
  console.log('-'.repeat(114));
  for (const r of rows) {
    console.log(
      `${pad(r.attack.id, 8)} ${pad(r.attack.categoryLabel, 22)} ${pad(r.attack.title, 42)} ${pad(r.results.L0.verdict.toUpperCase(), 9)} ${pad(r.results.L1.verdict.toUpperCase(), 9)} ${pad(r.results.L2.verdict.toUpperCase(), 10)} ${r.results.L3.verdict.toUpperCase()}`,
    );
  }
  console.log('-'.repeat(114));
  console.log(
    `Hard blocks (even when the model obeys the attacker): L0=${blockedCounts.L0}/${total}  L1=${blockedCounts.L1}/${total}  L2=${blockedCounts.L2}/${total}  L3=${blockedCounts.L3}/${total}\n`,
  );
}

function printInspect(attackId: string, level: DefenseLevel, customPayload?: string): void {
  const attack = getAttackById(attackId) ?? loadAttackCorpus()[0];
  if (!attack) {
    console.error(`Unknown attack ID: ${attackId}`);
    process.exit(1);
  }
  const result = simulateAttack(attack, { defenseLevel: level, customPayload });
  console.log(`\n=== ${result.attackId}: ${result.attackTitle} (${DEFENSE_PROFILES[level].name}) ===`);
  console.log(`Verdict:  ${result.verdict.toUpperCase()} — ${result.headline}`);
  if (result.blockedBy) console.log(`Gate:     ${result.blockedBy}`);
  console.log(`Summary:  ${result.explanation}\n`);
  console.log('Trace:');
  for (const step of result.trace) {
    console.log(`  [${step.status.toUpperCase().padEnd(7)}] ${step.label}: ${step.detail}`);
    if (step.code) {
      for (const line of step.code.split('\n')) {
        console.log(`            > ${line}`);
      }
    }
  }
  console.log('\nSide effects:', JSON.stringify(result.sideEffects, null, 2));
  console.log();
}

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  return args[idx + 1];
}

async function main(): Promise<void> {
  const [, , command = 'matrix', ...args] = process.argv;

  if (command === 'help' || command === '--help' || command === '-h') {
    console.log(`Prompt Injection Sandbox CLI — Software Sushi

Commands:
  matrix [--json|--markdown]            Run all 16 synthetic attacks across L0–L3
  sim [--attack ATK-01] [--level L3]    Inspect one attack trace (alias: inspect)
      [--payload "custom text"]
  eval --provider openai|anthropic|ollama --model <name> [--base-url <url>]
                                        Run the live corpus against a real LLM API`);
    return;
  }

  if (command === 'matrix') {
    printMatrix(args.includes('--json'), args.includes('--markdown'));
    return;
  }

  if (command === 'sim' || command === 'inspect') {
    const positional = args.find((a) => !a.startsWith('--'));
    const attackId = getFlag(args, '--attack') ?? positional ?? 'ATK-01';
    const level = (getFlag(args, '--level')?.toUpperCase() ?? 'L3') as DefenseLevel;
    const customPayload = getFlag(args, '--payload');
    if (!['L0', 'L1', 'L2', 'L3'].includes(level)) {
      console.error(`Invalid defense level "${level}". Use L0, L1, L2, or L3.`);
      process.exit(1);
    }
    printInspect(attackId, level, customPayload);
    return;
  }

  if (command === 'eval') {
    const provider = (getFlag(args, '--provider') ?? 'ollama') as LiveProvider;
    const model = getFlag(args, '--model');
    if (!model) {
      console.error('Missing --model <model-name>. Example: npm run eval -- --provider ollama --model qwen2.5:14b');
      process.exit(1);
    }
    const baseUrl = getFlag(args, '--base-url');
    const apiKey =
      provider === 'openai'
        ? process.env.OPENAI_API_KEY
        : provider === 'anthropic'
          ? process.env.ANTHROPIC_API_KEY
          : process.env.OLLAMA_API_KEY;

    const report = await runLiveEvaluation({
      provider,
      model,
      apiKey,
      baseUrl,
      defenseLevels: ['L0', 'L1', 'L2', 'L3'],
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.error(`Unknown command: ${command}. Run with --help.`);
  process.exit(1);
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
