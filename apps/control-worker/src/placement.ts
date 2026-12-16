import type { StoragePool } from "./types";

export function selectStoragePool(pools: readonly StoragePool[]): StoragePool | null {
    const eligible = pools.filter((pool) => pool.preference >= 0);
    eligible.sort(
        (left, right) =>
            left.preference - right.preference ||
            left.failure_domain.localeCompare(right.failure_domain) ||
            left.storage_pool_id.localeCompare(right.storage_pool_id),
    );
    return eligible[0] ?? null;
}

export async function resolveStoragePool(
    db: D1Database,
    sourceRegion: string,
): Promise<StoragePool | null> {
    const result = await db
        .prepare(
            `SELECT p.storage_pool_id, p.name, p.bucket_name, p.location_hint,
              p.jurisdiction, p.failure_domain, r.source_region, r.preference
         FROM storage_pool_regions r
         JOIN storage_pools p USING (storage_pool_id)
        WHERE r.source_region = ?1 AND p.status = 'active'
        ORDER BY r.preference, p.write_priority, p.failure_domain, p.storage_pool_id`,
        )
        .bind(sourceRegion)
        .all<StoragePool>();
    return selectStoragePool(result.results);
}
