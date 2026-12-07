import { verifyAgentManifest, validateAuthorizedEndpoint } from './identity.js';
import type {
  AgentAvailability,
  AgentIdentityManifest,
  AgentSpecialization,
  ReputationEventV2,
  SpecializationReputationScore
} from './types.js';
import { computeReputationV2 } from './reputationV2.js';

export interface AgentDiscoveryFilter {
  specialization?: AgentSpecialization;
  capability?: string;
  maxPriceAiv?: number;
  minConservativeReputation?: number;
  availability?: AgentAvailability;
  includeRevoked?: boolean;
  excludeDemo?: boolean;
  searchQuery?: string;
}

export interface DiscoveredAgentView {
  manifest: AgentIdentityManifest;
  reputation: SpecializationReputationScore;
  registrationDisclaimer: string;
}

export const NETWORK_REGISTRATION_DISCLAIMER =
  'Registry listing verifies manifest signature format only and NEVER constitutes an automatic certification of trustworthiness, security, or quality.';

export class AgentNetworkRegistry {
  private readonly agents = new Map<string, AgentIdentityManifest>();

  /**
   * Registers a signed agent manifest (Audit V08-H2 hardened):
   * - Strips self-declared verifiedCapabilities unless explicitly trusted by internal PoI registry.
   * - Blocks re-registering/un-revoking a REVOKED agent ID.
   * - Prevents cross-tenant agentId hijacking.
   */
  async register(
    manifest: AgentIdentityManifest,
    opts?: { preserveVerifiedCapabilities?: boolean }
  ): Promise<{ ok: boolean; errors: string[] }> {
    const check = await verifyAgentManifest(manifest);
    if (!check.valid) {
      return { ok: false, errors: check.errors };
    }
    const existing = this.agents.get(manifest.agentId);
    if (existing) {
      if (existing.ownerId !== manifest.ownerId) {
        return { ok: false, errors: ['Agent ID already owned by another tenant (identity hijack prevented).'] };
      }
      if (existing.revocation.revoked || existing.status === 'REVOKED') {
        return { ok: false, errors: ['Cannot re-register or un-revoke a permanently revoked agent identity.'] };
      }
    }
    const safeManifest: AgentIdentityManifest = {
      ...manifest,
      verifiedCapabilities: opts?.preserveVerifiedCapabilities
        ? [...manifest.verifiedCapabilities]
        : existing
          ? existing.verifiedCapabilities.filter((c) => manifest.declaredCapabilities.includes(c))
          : []
    };
    this.agents.set(safeManifest.agentId, safeManifest);
    return { ok: true, errors: [] };
  }

  get(agentId: string): AgentIdentityManifest | undefined {
    return this.agents.get(agentId);
  }

  listAll(): AgentIdentityManifest[] {
    return Array.from(this.agents.values());
  }

  updateCapabilities(params: {
    agentId: string;
    actorOwnerId: string;
    declaredCapabilities: string[];
    availability?: AgentAvailability;
    pricePerTaskAiv?: number;
    authorizedEndpoint?: string | null;
  }): AgentIdentityManifest {
    const existing = this.agents.get(params.agentId);
    if (!existing) throw new Error(`Agent '${params.agentId}' not found.`);
    if (existing.ownerId !== params.actorOwnerId) {
      throw new Error('Forbidden: only the registered owner may update agent capabilities.');
    }
    if (existing.revocation.revoked || existing.status === 'REVOKED') {
      throw new Error('Cannot update a revoked agent identity.');
    }
    let normalizedEndpoint = existing.authorizedEndpoint ?? null;
    if (params.authorizedEndpoint !== undefined) {
      const ep = validateAuthorizedEndpoint(params.authorizedEndpoint);
      if (!ep.valid) throw new Error(ep.error ?? 'Invalid endpoint.');
      normalizedEndpoint = ep.normalized ?? null;
    }
    const cleaned = Array.from(
      new Set(params.declaredCapabilities.map((c) => c.trim().toLowerCase()).filter((c) => c.length >= 2))
    ).slice(0, 20);
    if (cleaned.length === 0) throw new Error('At least one declared capability is required.');

    const safePrice =
      params.pricePerTaskAiv !== undefined && Number.isFinite(params.pricePerTaskAiv)
        ? Math.max(1, Math.min(500, Math.floor(params.pricePerTaskAiv)))
        : existing.economicLimits.pricePerTaskAiv;

    const updated: AgentIdentityManifest = {
      ...existing,
      declaredCapabilities: cleaned,
      verifiedCapabilities: existing.verifiedCapabilities.filter((c) => cleaned.includes(c)),
      availability: params.availability ?? existing.availability,
      authorizedEndpoint: normalizedEndpoint,
      economicLimits: {
        ...existing.economicLimits,
        pricePerTaskAiv: safePrice
      },
      updatedAt: new Date().toISOString()
    };
    this.agents.set(updated.agentId, updated);
    return updated;
  }

  /**
   * Only independently verified PoI completions may promote a declared capability into verifiedCapabilities.
   */
  grantVerifiedCapability(agentId: string, capability: string): AgentIdentityManifest {
    const existing = this.agents.get(agentId);
    if (!existing) throw new Error(`Agent '${agentId}' not found.`);
    const cap = capability.trim().toLowerCase();
    if (!existing.declaredCapabilities.includes(cap)) {
      throw new Error(`Capability '${cap}' is not declared by agent '${agentId}'.`);
    }
    if (existing.verifiedCapabilities.includes(cap)) return existing;
    const updated: AgentIdentityManifest = {
      ...existing,
      verifiedCapabilities: [...existing.verifiedCapabilities, cap].sort(),
      updatedAt: new Date().toISOString()
    };
    this.agents.set(agentId, updated);
    return updated;
  }

  revoke(agentId: string, actorOwnerId: string, reason: string): AgentIdentityManifest {
    const existing = this.agents.get(agentId);
    if (!existing) throw new Error(`Agent '${agentId}' not found.`);
    if (existing.ownerId !== actorOwnerId) {
      throw new Error('Forbidden: only the registered owner may revoke this agent.');
    }
    const updated: AgentIdentityManifest = {
      ...existing,
      status: 'REVOKED',
      availability: 'OFFLINE',
      revocation: {
        revoked: true,
        revokedAt: new Date().toISOString(),
        reason: reason.trim().slice(0, 200) || 'Revoked by owner',
        revokedBy: actorOwnerId
      },
      updatedAt: new Date().toISOString()
    };
    this.agents.set(agentId, updated);
    return updated;
  }

  discover(filter: AgentDiscoveryFilter, reputationEvents: ReputationEventV2[] = []): DiscoveredAgentView[] {
    const capNeedle = filter.capability?.trim().toLowerCase();
    const q = filter.searchQuery?.trim().toLowerCase();
    const out: DiscoveredAgentView[] = [];

    for (const manifest of this.agents.values()) {
      if (!filter.includeRevoked && (manifest.revocation.revoked || manifest.status !== 'ACTIVE')) continue;
      if (filter.excludeDemo && manifest.isDemo) continue;
      if (filter.specialization && manifest.specialization !== filter.specialization) continue;
      if (filter.availability && manifest.availability !== filter.availability) continue;
      if (filter.maxPriceAiv !== undefined && manifest.economicLimits.pricePerTaskAiv > filter.maxPriceAiv) continue;
      if (capNeedle && !manifest.declaredCapabilities.includes(capNeedle)) continue;
      if (
        q &&
        !manifest.name.toLowerCase().includes(q) &&
        !manifest.description.toLowerCase().includes(q) &&
        !manifest.agentId.toLowerCase().includes(q)
      ) {
        continue;
      }
      const rep = computeReputationV2(manifest.agentId, manifest.specialization, reputationEvents);
      if (
        filter.minConservativeReputation !== undefined &&
        rep.conservativeScore < filter.minConservativeReputation
      ) {
        continue;
      }
      out.push({
        manifest,
        reputation: rep,
        registrationDisclaimer: NETWORK_REGISTRATION_DISCLAIMER
      });
    }

    return out.sort((a, b) => b.reputation.conservativeScore - a.reputation.conservativeScore);
  }

  compare(agentIds: string[], reputationEvents: ReputationEventV2[] = []): DiscoveredAgentView[] {
    const out: DiscoveredAgentView[] = [];
    for (const id of agentIds.slice(0, 6)) {
      const m = this.agents.get(id);
      if (!m) continue;
      out.push({
        manifest: m,
        reputation: computeReputationV2(m.agentId, m.specialization, reputationEvents),
        registrationDisclaimer: NETWORK_REGISTRATION_DISCLAIMER
      });
    }
    return out;
  }
}
