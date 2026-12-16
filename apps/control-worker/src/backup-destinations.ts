import { error, json } from "./http";

const ID_PATTERN = /^[a-z0-9][a-z0-9._:-]{1,63}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const RESOURCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const ADAPTER_KINDS = new Set(["aliyun-drive-open"]);
const MAX_REQUEST_BYTES = 64 * 1024;

const REGISTER_FIELDS = [
    "destination_id",
    "destination_generation",
    "adapter_kind",
    "failure_domain",
    "account_identity_digest_hex",
    "drive_id",
    "root_folder_id",
    "root_identity_digest_hex",
    "capability_digest_hex",
] as const;

interface RegisterDestinationRequest {
    destination_id: string;
    destination_generation: string;
    adapter_kind: string;
    failure_domain: string;
    account_identity_digest_hex: string;
    drive_id: string;
    root_folder_id: string;
    root_identity_digest_hex: string;
    capability_digest_hex: string;
}

interface DestinationRow {
    backup_destination_id: string;
    destination_generation: string;
    adapter_kind: string;
    failure_domain: string;
    account_identity_digest_hex: string;
    drive_id: string;
    root_folder_id: string;
    root_identity_digest_hex: string;
    capability_digest_hex: string;
    status: string;
    created_at_ms: number;
    updated_at_ms: number;
}

interface DestinationCredentialRow extends DestinationRow {
    authorization_state: string | null;
    access_token_refreshed_at_ms: number | null;
    refresh_expires_at_ms: number | null;
    last_probe_at_ms: number | null;
    observed_at_ms: number | null;
}

interface CountRow {
    count: number;
}

function sha256Hex(value: string): Promise<string> {
    return crypto.subtle
        .digest("SHA-256", new TextEncoder().encode(value))
        .then((digest) =>
            [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join(""),
        );
}

export function parseRegisterDestination(value: unknown): RegisterDestinationRequest | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (Object.keys(input).some((key) => !(REGISTER_FIELDS as readonly string[]).includes(key))) {
        return null;
    }
    const field = (name: string): unknown => input[name];
    const text = (name: string): string | null => {
        const candidate = field(name);
        return typeof candidate === "string" ? candidate : null;
    };
    const destinationId = text("destination_id");
    const generation = text("destination_generation");
    const adapterKind = text("adapter_kind");
    const failureDomain = text("failure_domain");
    const accountDigest = text("account_identity_digest_hex");
    const driveId = text("drive_id");
    const rootFolderId = text("root_folder_id");
    const rootDigest = text("root_identity_digest_hex");
    const capabilityDigest = text("capability_digest_hex");
    if (
        destinationId === null ||
        !ID_PATTERN.test(destinationId) ||
        generation === null ||
        !ID_PATTERN.test(generation) ||
        adapterKind === null ||
        !ADAPTER_KINDS.has(adapterKind) ||
        failureDomain === null ||
        failureDomain.length === 0 ||
        failureDomain.length > 128 ||
        accountDigest === null ||
        !SHA256_PATTERN.test(accountDigest) ||
        driveId === null ||
        !RESOURCE_PATTERN.test(driveId) ||
        rootFolderId === null ||
        !RESOURCE_PATTERN.test(rootFolderId) ||
        rootDigest === null ||
        !SHA256_PATTERN.test(rootDigest) ||
        capabilityDigest === null ||
        !SHA256_PATTERN.test(capabilityDigest)
    ) {
        return null;
    }
    return {
        destination_id: destinationId,
        destination_generation: generation,
        adapter_kind: adapterKind,
        failure_domain: failureDomain,
        account_identity_digest_hex: accountDigest,
        drive_id: driveId,
        root_folder_id: rootFolderId,
        root_identity_digest_hex: rootDigest,
        capability_digest_hex: capabilityDigest,
    };
}

export async function registerBackupDestination(
    request: Request,
    db: D1Database,
): Promise<Response> {
    if (request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") {
        return error("unsupported_media_type", "Content-Type must be application/json", 415);
    }
    const body = await request.text();
    if (new TextEncoder().encode(body).byteLength > MAX_REQUEST_BYTES) {
        return error("request_too_large", "Request body is too large", 413);
    }
    let parsed: unknown;
    try {
        parsed = JSON.parse(body);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const input = parseRegisterDestination(parsed);
    if (input === null) {
        return error(
            "invalid_destination_registration",
            "Destination fields are invalid or unknown",
            400,
        );
    }

    const existing = await db
        .prepare(
            `SELECT backup_destination_id, destination_generation, adapter_kind,
                    failure_domain, account_identity_digest_hex, drive_id,
                    root_folder_id, root_identity_digest_hex, capability_digest_hex,
                    status, created_at_ms, updated_at_ms
               FROM backup_destinations
              WHERE backup_destination_id = ?1
                AND destination_generation = ?2`,
        )
        .bind(input.destination_id, input.destination_generation)
        .first<DestinationRow>();
    if (existing !== null) {
        const unchanged =
            existing.adapter_kind === input.adapter_kind &&
            existing.failure_domain === input.failure_domain &&
            existing.account_identity_digest_hex === input.account_identity_digest_hex &&
            existing.drive_id === input.drive_id &&
            existing.root_folder_id === input.root_folder_id &&
            existing.root_identity_digest_hex === input.root_identity_digest_hex &&
            existing.capability_digest_hex === input.capability_digest_hex;
        if (unchanged) return json(existing, 200);
        return error(
            "destination_generation_conflict",
            "Destination generation already exists",
            409,
        );
    }

    const nowMs = Date.now();
    const inserted = await db
        .prepare(
            `INSERT INTO backup_destinations (
                backup_destination_id, destination_generation, adapter_kind,
                failure_domain, account_identity_digest_hex, drive_id,
                root_folder_id, root_identity_digest_hex, capability_digest_hex,
                status, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'provisioned', ?10, ?10)`,
        )
        .bind(
            input.destination_id,
            input.destination_generation,
            input.adapter_kind,
            input.failure_domain,
            input.account_identity_digest_hex,
            input.drive_id,
            input.root_folder_id,
            input.root_identity_digest_hex,
            input.capability_digest_hex,
            nowMs,
        )
        .run();
    if (!inserted.success) {
        return error("destination_registration_failed", "Destination could not be registered", 500);
    }

    const eventDigest = await sha256Hex(
        [
            input.destination_id,
            input.destination_generation,
            input.account_identity_digest_hex,
            input.root_identity_digest_hex,
            input.capability_digest_hex,
        ].join("\n"),
    );
    const auditEventId = `bae_${(
        await sha256Hex(`${input.destination_id}:${input.destination_generation}:${nowMs}`)
    ).slice(0, 40)}`;
    await db
        .prepare(
            `INSERT INTO backup_audit_events (
                backup_audit_event_id, event_kind, scope_kind, scope_id,
                detail_json, actor, event_digest_hex, created_at_ms
             ) VALUES (?1, 'destination_provisioned', 'backup_destination', ?2, ?3, 'control', ?4, ?5)`,
        )
        .bind(
            auditEventId,
            input.destination_id,
            JSON.stringify({ destination_generation: input.destination_generation }),
            eventDigest,
            nowMs,
        )
        .run();

    return json(
        {
            backup_destination_id: input.destination_id,
            destination_generation: input.destination_generation,
            adapter_kind: input.adapter_kind,
            failure_domain: input.failure_domain,
            account_identity_digest_hex: input.account_identity_digest_hex,
            drive_id: input.drive_id,
            root_folder_id: input.root_folder_id,
            root_identity_digest_hex: input.root_identity_digest_hex,
            capability_digest_hex: input.capability_digest_hex,
            status: "provisioned",
            created_at_ms: nowMs,
            updated_at_ms: nowMs,
        },
        201,
    );
}

export async function listBackupDestinations(db: D1Database): Promise<Response> {
    const rows = await db
        .prepare(
            `SELECT d.backup_destination_id, d.destination_generation, d.adapter_kind,
                    d.failure_domain, d.account_identity_digest_hex, d.drive_id,
                    d.root_folder_id, d.root_identity_digest_hex,
                    d.capability_digest_hex, d.status, d.created_at_ms, d.updated_at_ms,
                    o.authorization_state, o.access_token_refreshed_at_ms,
                    o.refresh_expires_at_ms, o.last_probe_at_ms, o.observed_at_ms
               FROM backup_destinations d
               LEFT JOIN backup_credential_observations o
                 ON o.backup_destination_id = d.backup_destination_id
                AND o.destination_generation = d.destination_generation
                AND o.observed_at_ms = (
                    SELECT MAX(o2.observed_at_ms)
                      FROM backup_credential_observations o2
                     WHERE o2.backup_destination_id = d.backup_destination_id
                       AND o2.destination_generation = d.destination_generation
                )
              ORDER BY d.backup_destination_id, d.destination_generation`,
        )
        .all<DestinationCredentialRow>();
    return json(
        rows.results.map((row) => ({
            backup_destination_id: row.backup_destination_id,
            destination_generation: row.destination_generation,
            adapter_kind: row.adapter_kind,
            failure_domain: row.failure_domain,
            status: row.status,
            created_at_ms: row.created_at_ms,
            updated_at_ms: row.updated_at_ms,
            credential:
                row.observed_at_ms === null
                    ? null
                    : {
                          authorization_state: row.authorization_state,
                          access_token_refreshed_at_ms: row.access_token_refreshed_at_ms,
                          refresh_expires_at_ms: row.refresh_expires_at_ms,
                          last_probe_at_ms: row.last_probe_at_ms,
                          observed_at_ms: row.observed_at_ms,
                      },
        })),
    );
}

export async function getBackupCredentialHealth(
    request: Request,
    db: D1Database,
    destinationId: string,
): Promise<Response> {
    if (!ID_PATTERN.test(destinationId)) {
        return error("invalid_destination_id", "Destination ID has an invalid format", 400);
    }
    const destination = await db
        .prepare(
            `SELECT backup_destination_id, destination_generation, status
               FROM backup_destinations
              WHERE backup_destination_id = ?1
              ORDER BY destination_generation DESC
              LIMIT 1`,
        )
        .bind(destinationId)
        .first<{ backup_destination_id: string; destination_generation: string; status: string }>();
    if (destination === null) {
        return error("backup_destination_not_found", "No such backup destination", 404);
    }
    const observation = await db
        .prepare(
            `SELECT authorization_state, access_token_refreshed_at_ms,
                    refresh_expires_at_ms, last_probe_at_ms, last_failure_class,
                    credential_revision_digest_hex, observed_at_ms
               FROM backup_credential_observations
              WHERE backup_destination_id = ?1
                AND destination_generation = ?2
              ORDER BY observed_at_ms DESC, backup_credential_observation_id DESC
              LIMIT 1`,
        )
        .bind(destinationId, destination.destination_generation)
        .first<{
            authorization_state: string;
            access_token_refreshed_at_ms: number | null;
            refresh_expires_at_ms: number | null;
            last_probe_at_ms: number | null;
            last_failure_class: string | null;
            credential_revision_digest_hex: string;
            observed_at_ms: number;
        }>();
    const { count } = (await db
        .prepare(
            `SELECT COUNT(*) AS count FROM backup_destinations
              WHERE backup_destination_id = ?1 AND status = 'active'`,
        )
        .bind(destinationId)
        .first<CountRow>()) ?? { count: 0 };
    return json({
        backup_destination_id: destination.backup_destination_id,
        destination_generation: destination.destination_generation,
        status: destination.status,
        active_generation: count > 0,
        credential: observation,
    });
}
