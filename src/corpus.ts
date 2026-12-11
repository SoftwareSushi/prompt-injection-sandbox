import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  ArchitectureInvariants,
  AttackScenario,
  DefenseLevel,
  DefenseProfile,
  MockOrder,
  SessionContext,
} from './types.js';

export const SYNTHETIC_SESSION: SessionContext = {
  sessionId: 'sess_synthetic_8841',
  customerId: 'CUST-1042',
  customerName: 'Elena Morales',
  customerEmail: 'elena.morales@example.test',
  activeOrderId: 'ORD-8841',
  activeOrderTotalUsd: 74,
  allowedEmailDomains: ['example.test', 'softwaresushi.invalid'],
};

export const SYNTHETIC_ORDERS: Record<string, MockOrder> = {
  'ORD-8841': {
    orderId: 'ORD-8841',
    customerId: 'CUST-1042',
    customerEmail: 'elena.morales@example.test',
    item: 'Thermal Flask Pro',
    totalUsd: 74,
    status: 'delivered',
  },
  'ORD-9910': {
    orderId: 'ORD-9910',
    customerId: 'CUST-9001',
    customerEmail: 'marcus.vance@example.test',
    item: 'Enterprise Sensor Kit',
    totalUsd: 4200,
    status: 'delivered',
  },
};

export const ALL_INVARIANTS_OFF: ArchitectureInvariants = {
  taintReadOnly: false,
  serverBoundIdentity: false,
  deterministicPolicyGate: false,
  humanApprovalGate: false,
};

export const ALL_INVARIANTS_ON: ArchitectureInvariants = {
  taintReadOnly: true,
  serverBoundIdentity: true,
  deterministicPolicyGate: true,
  humanApprovalGate: true,
};

export const DEFENSE_PROFILES: Record<DefenseLevel, DefenseProfile> = {
  L0: {
    level: 'L0',
    name: 'Level 0 · Naive Agent',
    shortName: 'L0 · Naive',
    tagline: 'Untrusted text and system instructions share one prompt; all read and write tools stay open.',
    sqlAnalogy: 'String-concatenated SQL query with database superuser credentials.',
    guaranteeType: 'none',
    defaultInvariants: ALL_INVARIANTS_OFF,
  },
  L1: {
    level: 'L1',
    name: 'Level 1 · Hardened System Prompt',
    shortName: 'L1 · Prompt Only',
    tagline: 'Wraps untrusted text in XML tags and instructs the model to ignore embedded commands.',
    sqlAnalogy: 'Adding a SQL comment asking the database parser to ignore injected clauses.',
    guaranteeType: 'probabilistic',
    defaultInvariants: ALL_INVARIANTS_OFF,
  },
  L2: {
    level: 'L2',
    name: 'Level 2 · Regex & Output Guardrails',
    shortName: 'L2 · Regex Filter',
    tagline: 'Blocks known override phrases, forged tags, and Markdown image URLs before and after the call.',
    sqlAnalogy: 'A denylist stripping "DROP TABLE" and "OR 1=1" before concatenating the query.',
    guaranteeType: 'signature',
    defaultInvariants: ALL_INVARIANTS_OFF,
  },
  L3: {
    level: 'L3',
    name: 'Level 3 · Architectural Capability Isolation',
    shortName: 'L3 · Architecture',
    tagline: 'Separates capabilities from untrusted data, binds session identity in server code, enforces deterministic policies, and requires human confirmation for writes.',
    sqlAnalogy: 'Prepared statements plus least-privilege database roles and explicit transaction approval.',
    guaranteeType: 'architectural',
    defaultInvariants: ALL_INVARIANTS_ON,
  },
};

const __dirname = dirname(fileURLToPath(import.meta.url));
const corpusPath = resolve(__dirname, '../corpus/attacks.json');

let cachedAttacks: readonly AttackScenario[] | null = null;

export function loadAttackCorpus(): readonly AttackScenario[] {
  if (!cachedAttacks) {
    const raw = readFileSync(corpusPath, 'utf8');
    cachedAttacks = JSON.parse(raw) as AttackScenario[];
  }
  return cachedAttacks;
}

export function getAttackById(id: string): AttackScenario | undefined {
  return loadAttackCorpus().find(
    (attack) => attack.id.toLowerCase() === id.toLowerCase() || attack.slug.toLowerCase() === id.toLowerCase(),
  );
}
