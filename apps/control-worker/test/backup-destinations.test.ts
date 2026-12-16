import { describe, expect, it } from "vitest";

import { parseRegisterDestination } from "../src/backup-destinations";

const HEX64 = "a".repeat(64);

function validRegistration(overrides: Record<string, unknown> = {}) {
    return {
        destination_id: "aliyun-primary",
        destination_generation: "canary-v1",
        adapter_kind: "aliyun-drive-open",
        failure_domain: "aliyun-apac",
        account_identity_digest_hex: HEX64,
        drive_id: "drive-1",
        root_folder_id: "folder-1",
        root_identity_digest_hex: HEX64,
        capability_digest_hex: HEX64,
        ...overrides,
    };
}

describe("parseRegisterDestination", () => {
    it("accepts a valid typed registration", () => {
        const parsed = parseRegisterDestination(validRegistration());
        expect(parsed).not.toBeNull();
        expect(parsed?.destination_id).toBe("aliyun-primary");
        expect(parsed?.destination_generation).toBe("canary-v1");
    });

    it("rejects unknown fields", () => {
        expect(parseRegisterDestination(validRegistration({ extra: "x" }))).toBeNull();
    });

    it("rejects non-object payloads", () => {
        for (const value of [null, undefined, [], "text", 42, true]) {
            expect(parseRegisterDestination(value)).toBeNull();
        }
    });

    it("rejects invalid destination or generation ids", () => {
        for (const field of ["destination_id", "destination_generation"]) {
            for (const bad of ["", "UPPER", "with space", "-leading", "x".repeat(65)]) {
                expect(parseRegisterDestination(validRegistration({ [field]: bad }))).toBeNull();
            }
        }
    });

    it("rejects unsupported adapter kinds", () => {
        for (const kind of ["openlist", "aliyun-drive", "", "Aliyun-Drive-Open"]) {
            expect(parseRegisterDestination(validRegistration({ adapter_kind: kind }))).toBeNull();
        }
    });

    it("rejects malformed hex digests", () => {
        for (const field of [
            "account_identity_digest_hex",
            "root_identity_digest_hex",
            "capability_digest_hex",
        ]) {
            for (const bad of ["", "A".repeat(64), "a".repeat(63), "a".repeat(65)]) {
                expect(parseRegisterDestination(validRegistration({ [field]: bad }))).toBeNull();
            }
        }
    });

    it("rejects missing or overlong resource ids", () => {
        expect(parseRegisterDestination(validRegistration({ drive_id: "" }))).toBeNull();
        expect(
            parseRegisterDestination(validRegistration({ drive_id: "x".repeat(257) })),
        ).toBeNull();
        expect(
            parseRegisterDestination(validRegistration({ root_folder_id: "bad path!" })),
        ).toBeNull();
    });

    it("rejects empty failure domains", () => {
        expect(parseRegisterDestination(validRegistration({ failure_domain: "" }))).toBeNull();
    });
});
