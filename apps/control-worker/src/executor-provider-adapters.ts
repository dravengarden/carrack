import type { ReconcileAction } from "./executor-pool-reconcile";

const ID = /^[a-z0-9][a-z0-9._:-]{1,127}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const AWS_ACCOUNT = /^[0-9]{12}$/;
const AWS_REGION = /^[a-z]{2}(?:-gov)?-[a-z]+-\d$/;

interface LightsailSpec {
    account_id: string;
    region: string;
    availability_zone: string;
    blueprint_id: string;
    bundle_id: string;
    ssh_key_pair_name: string;
    ssh_key_pair_fingerprint: string;
    public_ipv4_required: boolean;
    static_ipv4: boolean;
    maximum_lifetime_seconds: number;
    maximum_cost_microusd: number;
    release_sha256_hex: string;
    capabilities_digest_hex: string;
}

export interface PlannedExecutor {
    executor_id: string;
    executor_generation: number;
    instance_name: string;
}

export interface CompiledProviderOperation {
    adapter_schema: 1;
    operation_kind: ReconcileAction["action"];
    estimated_maximum_cost_microusd: number;
    operation: Record<string, unknown>;
}

function parseLightsailSpec(value: unknown): LightsailSpec | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const fields = [
        "account_id",
        "region",
        "availability_zone",
        "blueprint_id",
        "bundle_id",
        "ssh_key_pair_name",
        "ssh_key_pair_fingerprint",
        "public_ipv4_required",
        "static_ipv4",
        "maximum_lifetime_seconds",
        "maximum_cost_microusd",
        "release_sha256_hex",
        "capabilities_digest_hex",
    ];
    if (Object.keys(input).some((key) => !fields.includes(key))) return null;
    if (
        typeof input.account_id !== "string" ||
        !AWS_ACCOUNT.test(input.account_id) ||
        typeof input.region !== "string" ||
        !AWS_REGION.test(input.region) ||
        typeof input.availability_zone !== "string" ||
        input.availability_zone.length < input.region.length + 1 ||
        !input.availability_zone.startsWith(input.region) ||
        !/^[a-z]{2}(?:-gov)?-[a-z]+-\d[a-z]$/.test(input.availability_zone) ||
        typeof input.blueprint_id !== "string" ||
        !ID.test(input.blueprint_id) ||
        typeof input.bundle_id !== "string" ||
        !ID.test(input.bundle_id) ||
        typeof input.ssh_key_pair_name !== "string" ||
        !ID.test(input.ssh_key_pair_name) ||
        typeof input.ssh_key_pair_fingerprint !== "string" ||
        !(
            /^(?:[0-9a-f]{2}:){15}[0-9a-f]{2}$/.test(input.ssh_key_pair_fingerprint) ||
            /^[A-Za-z0-9+/]{43}=?$/.test(input.ssh_key_pair_fingerprint)
        ) ||
        input.public_ipv4_required !== true ||
        input.static_ipv4 !== false ||
        !Number.isSafeInteger(input.maximum_lifetime_seconds) ||
        (input.maximum_lifetime_seconds as number) < 300 ||
        (input.maximum_lifetime_seconds as number) > 2_678_400 ||
        !Number.isSafeInteger(input.maximum_cost_microusd) ||
        (input.maximum_cost_microusd as number) <= 0 ||
        typeof input.release_sha256_hex !== "string" ||
        !SHA256.test(input.release_sha256_hex) ||
        typeof input.capabilities_digest_hex !== "string" ||
        !SHA256.test(input.capabilities_digest_hex)
    )
        return null;
    return input as unknown as LightsailSpec;
}

export function compileProviderOperation(
    providerId: string,
    action: ReconcileAction,
    providerSpec: unknown,
    targetResourceIdentity: string | null,
    plannedExecutor: PlannedExecutor | null = null,
): CompiledProviderOperation | null {
    if (providerId !== "aws-lightsail") return null;
    if (action.action === "drain") {
        if (targetResourceIdentity === null) return null;
        return {
            adapter_schema: 1,
            operation_kind: "drain",
            estimated_maximum_cost_microusd: 0,
            operation: {
                provider: providerId,
                provider_resource_identity: targetResourceIdentity,
                executor_id: action.executor_id,
                executor_generation: action.executor_generation,
                sequence: ["mark_draining", "wait_for_zero_leases", "retire_after_approval"],
            },
        };
    }
    if (!action.eligible_providers.includes(providerId)) return null;
    if (action.action === "replace" && targetResourceIdentity === null) return null;
    if (
        plannedExecutor === null ||
        !ID.test(plannedExecutor.executor_id) ||
        plannedExecutor.executor_generation !== 1 ||
        !ID.test(plannedExecutor.instance_name)
    )
        return null;
    const spec = parseLightsailSpec(providerSpec);
    if (spec === null) return null;
    return {
        adapter_schema: 1,
        operation_kind: action.action,
        estimated_maximum_cost_microusd: spec.maximum_cost_microusd,
        operation: {
            provider: providerId,
            account_id: spec.account_id,
            region: spec.region,
            availability_zone: spec.availability_zone,
            blueprint_id: spec.blueprint_id,
            bundle_id: spec.bundle_id,
            ssh_key_pair_name: spec.ssh_key_pair_name,
            ssh_key_pair_fingerprint: spec.ssh_key_pair_fingerprint,
            public_ipv4_required: true,
            static_ipv4: false,
            maximum_lifetime_seconds: spec.maximum_lifetime_seconds,
            maximum_cost_microusd: spec.maximum_cost_microusd,
            release_sha256_hex: spec.release_sha256_hex,
            capabilities_digest_hex: spec.capabilities_digest_hex,
            role: action.role,
            executor_id: plannedExecutor.executor_id,
            executor_generation: plannedExecutor.executor_generation,
            instance_name: plannedExecutor.instance_name,
            provider_resource_identity: `aws:lightsail:${spec.account_id}:${spec.region}:instance/${plannedExecutor.instance_name}`,
            avoid_failure_domains: action.avoid_failure_domains,
            replacement_target:
                action.action === "replace"
                    ? {
                          executor_id: action.executor_id,
                          executor_generation: action.executor_generation,
                          provider_resource_identity: targetResourceIdentity,
                      }
                    : null,
            sequence:
                action.action === "replace"
                    ? [
                          "provision",
                          "enroll",
                          "verify_ready",
                          "drain_old",
                          "retire_old_after_approval",
                      ]
                    : ["provision", "enroll", "verify_ready"],
        },
    };
}
