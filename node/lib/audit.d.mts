/** Bounded heuristic only; no certificate or automatic determination of safe sharing. */
export type RiskCategory = 'hiddenText' | 'coveredText' | 'imageDetails' | 'details' | 'notes' | 'navigation' | 'layers' | 'history' | 'orphanedObjects';
export type CheckStatus = 'flagged' | 'not_detected' | 'not_completed';
export interface AuditCheck { category: RiskCategory; status: CheckStatus; }
export interface AuditResult {
  schema: 'redactseal-verify/2';
  scope: 'bounded-local-structural-and-content-stream-triage';
  verdict: 'RISK_DETECTED' | 'NO_RISK_DETECTED' | 'UNKNOWN';
  exitCode: 0 | 2 | 3;
  riskCategoryCount: number;
  checks: AuditCheck[];
  limitations: string[];
}
export declare const MAX_BYTES: number;
export declare const findings: readonly RiskCategory[];
export declare function boundedResult(status: 'ok' | 'partial' | 'unavailable', riskCategories?: readonly RiskCategory[]): AuditResult;
/** Caller owns and is responsible for disposing of input bytes. */
export declare function auditBytes(input: Uint8Array): AuditResult;
/** Explicit local file path, read-only. Caller is responsible for authorization. */
export declare function auditFile(file: string): AuditResult;
