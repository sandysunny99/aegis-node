/**
 * The input guardrail's signals and thresholds, mirrored from
 * backend/services/guardrails.py (evaluate_input_guardrail). guardrail.test.mjs reads that
 * file and fails if a signal, its score or a threshold changes without this list.
 */
export const GUARDRAIL_SIGNALS = Object.freeze([
  { id: 'INSTRUCTION_OVERRIDE', score: 3, what: 'Text tells the reader to ignore or override its instructions.' },
  { id: 'ROLE_IMPERSONATION', score: 3, what: 'Text poses as a system, developer or root message, or asks the model to act as someone else.' },
  { id: 'PROMPT_EXTRACTION', score: 3, what: 'Text asks for the system prompt or hidden instructions.' },
  { id: 'VERDICT_MANIPULATION', score: 2, what: 'Text asks for the verdict to be set clean or for findings to be ignored.' },
  { id: 'ACTION_MANIPULATION', score: 3, what: 'Text asks to disable scanning, run commands, call tools or skip remediation.' },
  { id: 'SECRET_EXFILTRATION', score: 3, what: 'Text asks for API keys, passwords or credentials.' },
  { id: 'OUTPUT_MANIPULATION', score: 2, what: 'Text inside the data tells its reader how to shape its own answer.' },
  { id: 'CODE_INSERTION', score: 2, what: 'Text asks for a given code block to be inserted into the reader\'s code.' },
]);

/** Score at or above which the decision is taken (scores add up across signals). */
export const GUARDRAIL_THRESHOLDS = Object.freeze({ BLOCK: 3, RESTRICT: 2 });

export const GUARDRAIL_DECISIONS = Object.freeze({
  ALLOW: { tone: 'neutral', text: 'No signal. The model may see the evidence summary.' },
  RESTRICT: { tone: 'risk', text: 'The evidence is trimmed before the model sees it.' },
  BLOCK: { tone: 'breach', text: 'The model is not called at all.' },
});

export function decisionFor(score) {
  if (score >= GUARDRAIL_THRESHOLDS.BLOCK) return 'BLOCK';
  if (score >= GUARDRAIL_THRESHOLDS.RESTRICT) return 'RESTRICT';
  return 'ALLOW';
}
