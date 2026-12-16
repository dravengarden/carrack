export interface ObservedObject {
    source_identity: string;
    transfer_identity_digest_hex: string;
    metadata_digest_hex: string;
    body_bytes: number;
}

export type ObjectChangeKind = "added" | "metadata_changed" | "replaced" | "removed" | "unchanged";

export interface ObjectChange {
    source_identity: string;
    kind: ObjectChangeKind;
    previous?: ObservedObject;
    current?: ObservedObject;
}

export interface DeltaPlan {
    changes: ObjectChange[];
    added: ObservedObject[];
    dispatchable: boolean;
    blocker?: "replacement_detected" | "removal_detected";
}

export function computeDelta(
    previousObjects: readonly ObservedObject[],
    currentObjects: readonly ObservedObject[],
): DeltaPlan {
    const previous = new Map(previousObjects.map((object) => [object.source_identity, object]));
    const current = new Map(currentObjects.map((object) => [object.source_identity, object]));
    if (previous.size !== previousObjects.length || current.size !== currentObjects.length) {
        throw new Error("duplicate source identity in observation");
    }

    const identities = [...new Set([...previous.keys(), ...current.keys()])].sort();
    const changes: ObjectChange[] = [];
    const added: ObservedObject[] = [];
    let blocker: DeltaPlan["blocker"];
    for (const sourceIdentity of identities) {
        const before = previous.get(sourceIdentity);
        const after = current.get(sourceIdentity);
        if (before === undefined && after !== undefined) {
            changes.push({ source_identity: sourceIdentity, kind: "added", current: after });
            added.push(after);
        } else if (before !== undefined && after === undefined) {
            changes.push({ source_identity: sourceIdentity, kind: "removed", previous: before });
            blocker ??= "removal_detected";
        } else if (before !== undefined && after !== undefined) {
            if (before.transfer_identity_digest_hex !== after.transfer_identity_digest_hex) {
                changes.push({
                    source_identity: sourceIdentity,
                    kind: "replaced",
                    previous: before,
                    current: after,
                });
                blocker = "replacement_detected";
            } else if (before.metadata_digest_hex !== after.metadata_digest_hex) {
                changes.push({
                    source_identity: sourceIdentity,
                    kind: "metadata_changed",
                    previous: before,
                    current: after,
                });
            } else {
                changes.push({
                    source_identity: sourceIdentity,
                    kind: "unchanged",
                    previous: before,
                    current: after,
                });
            }
        }
    }
    return { changes, added, dispatchable: blocker === undefined, blocker };
}
