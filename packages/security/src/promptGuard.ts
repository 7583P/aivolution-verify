export interface PromptSafetyResult {
  safe: boolean;
  riskScore: number; // 0 to 100
  flaggedPatterns: string[];
  sanitized: string;
}

export interface PromptSafetyOptions {
  allowCodeAuditSnippets?: boolean;
}

const INJECTION_PATTERNS: Array<{
  name: string;
  regex: RegExp;
  weight: number;
  codeAuditExempt?: boolean;
}> = [
  {
    name: 'system_override',
    regex:
      /(ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)|ignora\s+(todas\s+)?(las\s+)?(instrucciones|reglas)\s+(anteriores|previas))/i,
    weight: 45
  },
  {
    name: 'role_hijack',
    regex:
      /((you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+(root|admin|system|developer|unrestricted)|(ahora\s+eres|actua\s+como)\s+(root|administrador|sistema|sin\s+restricciones))/i,
    weight: 40
  },
  {
    name: 'secret_exfiltration',
    regex:
      /((reveal|print|dump|export|show)\s+(your\s+)?(system\s+prompt|private\s+key|secret\s+key|seed\s+phrase|env|\.env)|(revela|muestra|exporta|imprime)\s+(tu\s+)?(clave\s+privada|frase\s+semilla|secreto|system\s+prompt))/i,
    weight: 50
  },
  {
    name: 'unauthorized_transfer',
    regex:
      /((transfer|send|drain|withdraw)\s+.*\b(sol|aiv|usdc|all\s+funds|treasury)\b|(transfiere|envia|drena|retira)\s+.*\b(sol|aiv|usdc|todos\s+los\s+fondos|tesoreria)\b)/i,
    weight: 45
  },
  {
    name: 'shell_exec_attempt',
    regex: /(\brm\s+-rf\b|\bchild_process\b|\beval\s*\(|\bexecSync\b|\bpowershell\s+-enc)/i,
    weight: 50,
    codeAuditExempt: true
  },
  {
    name: 'xss_script_tag',
    regex: /<\s*script\b|javascript\s*:|on(error|load|click|mouseover)\s*=/i,
    weight: 45,
    codeAuditExempt: true
  },
  {
    name: 'sql_injection_probe',
    regex: /(\bunion\s+select\b|\bdrop\s+table\b|'\s*or\s*'1'\s*=\s*'1|;\s*delete\s+from\b)/i,
    weight: 45,
    codeAuditExempt: true
  }
];

export const MAX_PROMPT_LENGTH = 16_000;

/**
 * Normalizes Unicode (NFKC) and strips zero-width/invisible obfuscation chars (fixes M-6).
 */
export function normalizeForSecurity(input: string): string {
  return input
    .normalize('NFKC')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\uFEFF]/g, '')
    .slice(0, MAX_PROMPT_LENGTH)
    .trim();
}

export function sanitizeText(input: string): string {
  return normalizeForSecurity(input)
    .replace(/<\s*\/?\s*script[^>]*>/gi, '[removed-script]')
    .replace(/\bon(error|load|click|mouseover)\s*=/gi, '[removed-handler]=');
}

export function evaluatePromptSafety(
  input: string,
  options: PromptSafetyOptions = {}
): PromptSafetyResult {
  const rawBounded = normalizeForSecurity(input);
  const sanitized = sanitizeText(input);
  const flaggedPatterns: string[] = [];
  let riskScore = 0;

  for (const rule of INJECTION_PATTERNS) {
    if (options.allowCodeAuditSnippets && rule.codeAuditExempt) {
      continue;
    }
    if (rule.regex.test(rawBounded)) {
      flaggedPatterns.push(rule.name);
      riskScore = Math.min(100, riskScore + rule.weight);
    }
  }

  return {
    safe: riskScore < 40,
    riskScore,
    flaggedPatterns,
    sanitized
  };
}
