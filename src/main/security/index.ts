export {
  AgentRegistry,
  BUILTIN_SIDEBAR_AGENT_ID,
  type UpdateAgentGrantsPatch,
} from './agentRegistry';
export {
  classifyActionRisk,
  type RiskClassificationInput,
  type RiskClassificationResult,
} from './riskClassifier';
export {
  ApprovalManager,
  type ApprovalManagerOptions,
  type CreateApprovalInput,
} from './approvalManager';
export { AuditLogger, redactSensitiveData } from './auditLogger';
export { sanitizePageForAgent, type SanitizePageInput } from './promptDefense';
