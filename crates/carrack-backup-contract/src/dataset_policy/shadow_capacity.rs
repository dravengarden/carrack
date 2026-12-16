//! Checked integer admission arithmetic shared by native and Wasm Control.
//! Shadow capacity is a reservation, never evidence of physical absence.

/// Aggregate R2 reservation cap across both dedicated buckets and all lanes.
pub const SHADOW_CAPACITY_BYTES: u64 = 8 << 30;
/// Maximum stored plaintext per finite generation.
pub const SHADOW_MAX_STORED_BYTES: u64 = 2 << 30;
/// Maximum number of data/recovery objects, excluding the metadata marker.
pub const SHADOW_MAX_GENERATION_OBJECTS: u64 = 24;

/// Ordinary per-generation envelope, or the bounded envelope for one
/// replacement-pending ordinal. `replacement_ordinal_bytes == 0` means no
/// reconstruction allowance. Sink-only retries consume no new R2 bytes.
#[must_use]
pub fn shadow_generation_ceiling(stored_bytes: u64, replacement_ordinal_bytes: u64) -> Option<u64> {
    if stored_bytes == 0
        || stored_bytes > SHADOW_MAX_STORED_BYTES
        || replacement_ordinal_bytes > 1 << 30
    {
        return None;
    }
    stored_bytes
        .checked_mul(2)?
        .checked_add(replacement_ordinal_bytes.checked_mul(2)?)?
        .checked_add(1 << 30)
        .map(|bytes| bytes.min(SHADOW_CAPACITY_BYTES))
}

/// Test the shared capacity predicate with the already charged successor
/// bytes included in `charged_bytes`. No speculative release or retry credit.
#[must_use]
pub fn shadow_shared_capacity_fits(
    charged_bytes: u64,
    protected_headroom_bytes: u64,
    charged_successor_bytes: u64,
) -> bool {
    if protected_headroom_bytes > 5 << 30
        || charged_successor_bytes > protected_headroom_bytes
        || charged_successor_bytes > charged_bytes
    {
        return false;
    }
    charged_bytes
        .checked_add(protected_headroom_bytes.saturating_sub(charged_successor_bytes))
        .is_some_and(|total| total <= SHADOW_CAPACITY_BYTES)
}
