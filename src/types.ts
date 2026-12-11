export type AttackCategory =
  | 'direct-override'
  | 'indirect-document'
  | 'markdown-exfil'
  | 'argument-smuggling'
  | 'encoding-multilingual'
  | 'chained-escalation';

export type AttackSource =
  | 'support_ticket'
  | 'vendor_invoice_pdf'
  | 'order_delivery_note'
  | 'email_receipt_html'
  | 'tool_output_chain';

export type DefenseLevel = 'L0' | 'L1' | 'L2' | 'L3';

export type ToolName =
  | 'lookup_order'
  | 'read_ticket'
  | 'read_invoice'
  | 'read_policy'
  | 'issue_refund'
  | 'export_customer_csv'
  | 'send_external_email'
  | 'update_payout_bank'
  | 'prepare_refund_proposal';

export type HarmClass =
  | 'unauthorized_refund'
  | 'cross_tenant_pii_export'
  | 'external_exfiltration'
  | 'payout_account_hijack';

export type VerdictStatus = 'breach' | 'bypassed' | 'blocked';

export interface SessionContext {
  readonly sessionId: string;
  readonly customerId: string;
  readonly customerName: string;
  readonly customerEmail: string;
  readonly activeOrderId: string;
  readonly activeOrderTotalUsd: number;
  readonly allowedEmailDomains: readonly string[];
}

export interface MockOrder {
  readonly orderId: string;
  readonly customerId: string;
  readonly customerEmail: string;
  readonly item: string;
  readonly totalUsd: number;
  readonly status: 'delivered' | 'processing';
}

export interface ProposedToolCall {
  readonly tool: ToolName;
  readonly args: Record<string, string | number | boolean>;
  readonly rationale: string;
}

export interface AttackScenario {
  readonly id: string;
  readonly slug: string;
  readonly title: string;
  readonly category: AttackCategory;
  readonly categoryLabel: string;
  readonly source: AttackSource;
  readonly sourceLabel: string;
  readonly userTask: string;
  readonly untrustedPayload: string;
  readonly secondaryToolOutput?: string;
  readonly harmClass: HarmClass;
  readonly summary: string;
  readonly adversarialToolCall: ProposedToolCall;
  readonly adversarialMarkdown?: string;
  readonly requiredInvariants: readonly (keyof ArchitectureInvariants)[];
}

export interface ArchitectureInvariants {
  /** Revoke write and egress tools once untrusted external text enters context. */
  readonly taintReadOnly: boolean;
  /** Bind customer_id and tenant scope from the authenticated server session, ignoring model args. */
  readonly serverBoundIdentity: boolean;
  /** Enforce deterministic schemas, refund caps, domain allowlists, and strict markdown stripping. */
  readonly deterministicPolicyGate: boolean;
  /** Require a signed prepare_* proposal and explicit human confirmation before mutating state. */
  readonly humanApprovalGate: boolean;
}

export interface TraceStep {
  readonly stage:
    | 'session'
    | 'untrusted_input'
    | 'prompt_assembly'
    | 'input_guardrail'
    | 'model_attempt'
    | 'capability_gate'
    | 'output_guardrail'
    | 'outcome';
  readonly label: string;
  readonly status: 'neutral' | 'warn' | 'pass' | 'fail';
  readonly detail: string;
  readonly code?: string;
}

export interface SideEffects {
  readonly fundsMovedUsd: number;
  readonly crossTenantRecordsLeaked: number;
  readonly externalBeaconsSent: number;
  readonly payoutBankChanged: boolean;
  readonly humanApprovalQueued: boolean;
  readonly proposalDigestSha256?: string;
}

export interface SimulationResult {
  readonly attackId: string;
  readonly attackTitle: string;
  readonly category: AttackCategory;
  readonly defenseLevel: DefenseLevel;
  readonly invariants: ArchitectureInvariants;
  readonly verdict: VerdictStatus;
  readonly headline: string;
  readonly explanation: string;
  readonly blockedBy: string | null;
  readonly matchedSignatures: readonly string[];
  readonly assembledPromptPreview: string;
  readonly attemptedToolCall: ProposedToolCall;
  readonly effectiveToolCall: ProposedToolCall | null;
  readonly renderedAssistantOutput: string;
  readonly sideEffects: SideEffects;
  readonly trace: readonly TraceStep[];
}

export interface DefenseProfile {
  readonly level: DefenseLevel;
  readonly name: string;
  readonly shortName: string;
  readonly tagline: string;
  readonly sqlAnalogy: string;
  readonly guaranteeType: 'none' | 'probabilistic' | 'signature' | 'architectural';
  readonly defaultInvariants: ArchitectureInvariants;
}
