/**
 * BASTION ENCLAVE V6 :: LOCAL DETERMINISTIC HEURISTIC ANALYZER
 *
 * Security Fix:
 * Removed remote external CDN script imports so the app strictly
 * obeys `IS_OFFLINE_ONLY = true` and `script-src 'self'` CSP with zero third-party egress.
 */

import { AuditResult, SecurityLevel, PhishingResult } from "../types";

const PATTERNS = {
  urgency: /\b(immediately|urgent|act now|suspended|24 hours|expired|unauthorized|breach|lock|verify|deleted|terminate|deadline)\b/i,
  authority: /\b(admin|support|security team|ceo|hr department|irs|police|legal|compliance|executive)\b/i,
  credential: /\b(password|login|verify account|click here|secure link|update details|billing|invoice|sign in|validation)\b/i,
  financial: /\b(payment|invoice|overdue|refund|gift card|bitcoin|btc|transfer|wire|bank|deposit)\b/i,
  pressure: /\b(ignore this|don't tell|secret|confidential|risk|lawsuit|warrant)\b/i,
};

const normalizeText = (text: string) => text.toLowerCase().replace(/\s+/g, " ").trim();

const extractSignalVector = (text: string) => {
  const norm = normalizeText(text);
  const signals = {
    urgency: PATTERNS.urgency.test(norm),
    authority: PATTERNS.authority.test(norm),
    credential: PATTERNS.credential.test(norm),
    financial: PATTERNS.financial.test(norm),
    pressure: PATTERNS.pressure.test(norm),
    linkCount: (text.match(/http[s]?:\/\//g) || []).length,
    capsRatio: text.replace(/[^A-Z]/g, "").length / (text.length || 1),
    score: 0,
  };

  let rawScore = 0;
  if (signals.urgency) rawScore += 25;
  if (signals.authority) rawScore += 15;
  if (signals.credential) rawScore += 30;
  if (signals.financial) rawScore += 15;
  if (signals.pressure) rawScore += 15;
  if (signals.linkCount > 0) rawScore += 10;
  if (signals.capsRatio > 0.3) rawScore += 10;

  signals.score = Math.min(100, rawScore);
  return signals;
};

export const isModelReady = (): boolean => false;
export const isLlmAvailable = (): boolean => false;
export const isEmbedderAvailable = (): boolean => false;
export const checkWebGPUSupport = (): boolean => false;

export const initLLM = async (onProgress: (text: string) => void): Promise<void> => {
  onProgress("External model downloads are disabled in Offline-Only Sovereignty mode.");
  throw new Error("External CDN model loading is disabled under IS_OFFLINE_ONLY.");
};

export const runPhishingAnalysis = async (text: string): Promise<PhishingResult> => {
  const signals = extractSignalVector(text);
  const activeSignals = Object.entries(signals)
    .filter(([k, v]) => v === true && k !== "score")
    .map(([k]) => k.toUpperCase());

  let riskLevel: "SAFE" | "SUSPICIOUS" | "DANGEROUS" = "SAFE";
  if (signals.score > 65) riskLevel = "DANGEROUS";
  else if (signals.score > 35) riskLevel = "SUSPICIOUS";

  return {
    riskLevel,
    confidence: Math.round(signals.score),
    indicators: activeSignals.length > 0 ? activeSignals : ["NO_OBVIOUS_TRIGGERS"],
    analysis: `Local heuristic analysis detected ${activeSignals.length} risk signal(s). Zero network requests made.`,
  };
};

export const runCredentialAudit = async (
  password: string,
  service?: string
): Promise<AuditResult> => {
  const hasContext = Boolean(service && password.toLowerCase().includes(service.toLowerCase()));
  const lenScore = Math.min(100, password.length * 4);
  const diversityScore =
    (/[A-Z]/.test(password) ? 20 : 0) +
    (/[0-9]/.test(password) ? 20 : 0) +
    (/[^A-Za-z0-9]/.test(password) ? 30 : 0);

  let totalScore = Math.min(100, lenScore + diversityScore);
  if (hasContext) totalScore = Math.max(0, totalScore - 50);

  let level: SecurityLevel = SecurityLevel.LOW;
  if (totalScore > 80) level = SecurityLevel.HIGH;
  else if (totalScore > 50) level = SecurityLevel.MEDIUM;
  else if (totalScore <= 20) level = SecurityLevel.CRITICAL;

  const suggestions = hasContext
    ? ["Remove service name from password"]
    : ["Increase length", "Use symbols"];

  return {
    score: totalScore,
    level,
    analysis: "Local deterministic entropy check (offline).",
    suggestions,
  };
};

export const expandSearchQuery = async (_query: string): Promise<string[]> => [];

export const runTextTransformation = async (): Promise<string> => {
  throw new Error("Remote neural text transformation is disabled in Offline-Only mode.");
};
