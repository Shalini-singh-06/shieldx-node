import type { AiRecommendationResult } from './dto/ai.dto';

const DANGEROUS = [
  /rm\s+-rf/i,
  /sudo\s/i,
  /chmod\s/i,
  /curl\s+http/i,
  /wget\s+http/i,
  /\/bin\/(?:ba)?sh/i,
  /powershell\s+-/i,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/i,
  /https?:\/\//i,
];

const ENFORCEMENT_ACTIONS = new Set([
  'BLOCK_TEMPORARY',
  'ADD_RATE_LIMIT',
  'ENABLE_CHALLENGE',
  'TUNE_RULE',
  'REVIEW_RULE',
]);

const EXPECTED_TARGET: Record<string, string | null> = {
  BLOCK_TEMPORARY: 'IP',
  ADD_RATE_LIMIT: 'ROUTE',
  ENABLE_CHALLENGE: 'POLICY',
  TUNE_RULE: 'WAF_RULE',
  REVIEW_RULE: 'WAF_RULE',
};

export interface PolicyValidationResult {
  valid: boolean;
  issues: string[];
}

/**
 * Deterministic policy gate applied to every AI recommendation before a human
 * can approve it. This is deliberately conservative and independent of the
 * model: a recommendation cannot request code execution, cannot cite evidence
 * that was not supplied, and cannot propose enforcement without evidence.
 */
export function validateRecommendation(
  recommendation: AiRecommendationResult,
  options: { allowedEvidenceIds: Set<string>; analysisStatus: string },
): PolicyValidationResult {
  const issues: string[] = [];

  if (options.analysisStatus !== 'COMPLETED') {
    issues.push('Analysis did not complete with sufficient evidence.');
  }
  if (!recommendation.advisoryOnly || !recommendation.requiresHumanApproval) {
    issues.push('Recommendation must remain advisory and require human approval.');
  }

  const text = `${recommendation.title} ${recommendation.rationale}`;
  if (DANGEROUS.some((pattern) => pattern.test(text))) {
    issues.push('Recommendation text contains an unsafe command, URL or secret marker.');
  }

  if (ENFORCEMENT_ACTIONS.has(recommendation.action)) {
    if (recommendation.evidenceIds.length === 0) {
      issues.push('Enforcement recommendations must cite supplied evidence.');
    }
    if (recommendation.confidence < 0.5) {
      issues.push('Enforcement recommendations require confidence of at least 0.5.');
    }
    const expected = EXPECTED_TARGET[recommendation.action];
    if (expected && recommendation.targetType !== expected) {
      issues.push(`${recommendation.action} must target ${expected}, not ${recommendation.targetType}.`);
    }
  }

  for (const evidenceId of recommendation.evidenceIds) {
    if (!options.allowedEvidenceIds.has(evidenceId)) {
      issues.push('Recommendation cites evidence that was not supplied to the analysis.');
      break;
    }
  }
  if (
    recommendation.targetRef &&
    !options.allowedEvidenceIds.has(recommendation.targetRef)
  ) {
    issues.push('Recommendation target does not match supplied evidence.');
  }

  return { valid: issues.length === 0, issues };
}
