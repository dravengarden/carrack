import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BackupFiles } from "./BackupFiles";

const rootDirectoryId = "a".repeat(64);
const childDirectoryId = "b".repeat(64);

function response(value: unknown): Response {
    return new Response(JSON.stringify(value), {
        status: 200,
        headers: { "content-type": "application/json" },
    });
}

afterEach(() => vi.unstubAllGlobals());

describe("BackupFiles", () => {
    it("browses only paged verified file metadata", async () => {
        const fetch = vi.fn((input: RequestInfo | URL) => {
            const url =
                typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
            if (url === "/api/v1/browser/backup-archives") {
                return Promise.resolve(
                    response({
                        schema: "carrack-backup-vfs-archive-list/v1",
                        generations: [
                            {
                                archive_id: "hyperliquid_raw",
                                backup_set_id: "hyperliquid-set-1",
                                backup_replica_plan_id: "brplan_generation_1",
                                backup_destination_id: "aliyun-primary",
                                destination_generation: "aliyun-v1",
                                adapter_kind: "aliyun-drive-open",
                                adapter_version: "aliyun-open/v1",
                                codec_suite: "plaintext/v1",
                                verified_at_ms: 1_800_000_000_000,
                                root_directory_id: rootDirectoryId,
                                directory_count: 2,
                                file_count: 2,
                                total_logical_bytes: 3072,
                                replica_content_object_count: 1,
                                replica_total_stored_bytes: 2048,
                                driver_generation_status: "active",
                                driver_authorization_state: "healthy",
                                driver_health_observed_at_ms: 1_800_000_000_000,
                                clean_restore_state: "not_recorded",
                            },
                        ],
                        next_cursor: null,
                    }),
                );
            }
            if (url.includes(`/directories/${rootDirectoryId}`)) {
                return Promise.resolve(
                    response({
                        schema: "carrack-backup-vfs-directory-page/v1",
                        generation: {},
                        directory: {
                            directory_id: rootDirectoryId,
                            logical_path: "",
                            entry_count: 2,
                            recursive_file_count: 2,
                            recursive_directory_count: 1,
                            recursive_logical_bytes: 3072,
                        },
                        page: {
                            sequence: 0,
                            page_count: 1,
                            entries: [
                                {
                                    kind: "directory",
                                    name: "market_data",
                                    directory_id: childDirectoryId,
                                    manifest_sha256: "c".repeat(64),
                                    recursive_file_count: 1,
                                    recursive_directory_count: 1,
                                    recursive_logical_bytes: 2048,
                                },
                                {
                                    kind: "file",
                                    name: "root.json",
                                    member_id: "member-root",
                                    plaintext_bytes: 1024,
                                    plaintext_sha256: "d".repeat(64),
                                    metadata_root: null,
                                },
                            ],
                        },
                    }),
                );
            }
            return Promise.resolve(
                response({
                    schema: "carrack-backup-vfs-directory-page/v1",
                    generation: {},
                    directory: {
                        directory_id: childDirectoryId,
                        logical_path: "market_data",
                        entry_count: 1,
                        recursive_file_count: 1,
                        recursive_directory_count: 0,
                        recursive_logical_bytes: 2048,
                    },
                    page: {
                        sequence: 0,
                        page_count: 1,
                        entries: [
                            {
                                kind: "file",
                                name: "BTC.lz4",
                                member_id: "member-btc",
                                plaintext_bytes: 2048,
                                plaintext_sha256: "e".repeat(64),
                                metadata_root: null,
                            },
                        ],
                    },
                }),
            );
        });
        vi.stubGlobal("fetch", fetch);
        const user = userEvent.setup();

        render(<BackupFiles authenticated onAuthenticationLost={vi.fn()} />);

        expect(await screen.findByText("root.json")).toBeInTheDocument();
        expect(screen.getByText("plaintext/v1")).toBeInTheDocument();
        expect(screen.getByText("aliyun-drive-open · aliyun-open/v1")).toBeInTheDocument();
        expect(screen.getByText("Driver active · healthy")).toBeInTheDocument();
        expect(screen.getByText("Clean restore not recorded")).toBeInTheDocument();
        expect(screen.getByText("2.0 KiB cloud · 1 object")).toBeInTheDocument();
        await user.click(screen.getByRole("button", { name: /market_data/ }));
        expect(await screen.findByText("BTC.lz4")).toBeInTheDocument();
        expect(screen.getByText("/market_data")).toBeInTheDocument();
        await waitFor(() => expect(fetch).toHaveBeenCalledTimes(3));
        expect(screen.queryByRole("button", { name: /open content/i })).not.toBeInTheDocument();
    });

    it("loads older generations through an exact keyset cursor", async () => {
        const olderRootDirectoryId = "c".repeat(64);
        const fetch = vi.fn((input: RequestInfo | URL) => {
            const url =
                typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
            if (url === "/api/v1/browser/backup-archives") {
                return Promise.resolve(
                    response({
                        schema: "carrack-backup-vfs-archive-list/v1",
                        generations: [
                            {
                                archive_id: "hyperliquid_raw",
                                backup_set_id: "hyperliquid-set-2",
                                backup_replica_plan_id: "brplan_generation_2",
                                backup_destination_id: "aliyun-primary",
                                destination_generation: "aliyun-v1",
                                adapter_kind: "aliyun-drive-open",
                                adapter_version: "aliyun-open/v1",
                                codec_suite: "plaintext/v1",
                                verified_at_ms: 1_800_000_000_000,
                                root_directory_id: rootDirectoryId,
                                directory_count: 1,
                                file_count: 1,
                                total_logical_bytes: 1024,
                                replica_content_object_count: 1,
                                replica_total_stored_bytes: 768,
                                driver_generation_status: "active",
                                driver_authorization_state: "healthy",
                                driver_health_observed_at_ms: 1_800_000_000_000,
                                clean_restore_state: "not_recorded",
                            },
                        ],
                        next_cursor: {
                            verified_at_ms: 1_800_000_000_000,
                            backup_replica_plan_id: "brplan_generation_2",
                        },
                    }),
                );
            }
            if (url.startsWith("/api/v1/browser/backup-archives?")) {
                return Promise.resolve(
                    response({
                        schema: "carrack-backup-vfs-archive-list/v1",
                        generations: [
                            {
                                archive_id: "hyperliquid_raw",
                                backup_set_id: "hyperliquid-set-1",
                                backup_replica_plan_id: "brplan_generation_1",
                                backup_destination_id: "aliyun-primary",
                                destination_generation: "aliyun-v1",
                                adapter_kind: "aliyun-drive-open",
                                adapter_version: "aliyun-open/v1",
                                codec_suite: "plaintext/v1",
                                verified_at_ms: 1_700_000_000_000,
                                root_directory_id: olderRootDirectoryId,
                                directory_count: 1,
                                file_count: 1,
                                total_logical_bytes: 512,
                                replica_content_object_count: 1,
                                replica_total_stored_bytes: 384,
                                driver_generation_status: "superseded",
                                driver_authorization_state: null,
                                driver_health_observed_at_ms: null,
                                clean_restore_state: "not_recorded",
                            },
                        ],
                        next_cursor: null,
                    }),
                );
            }
            return Promise.resolve(
                response({
                    schema: "carrack-backup-vfs-directory-page/v1",
                    generation: {},
                    directory: {
                        directory_id: rootDirectoryId,
                        logical_path: "",
                        entry_count: 0,
                        recursive_file_count: 1,
                        recursive_directory_count: 0,
                        recursive_logical_bytes: 1024,
                    },
                    page: { sequence: 0, page_count: 0, entries: [] },
                }),
            );
        });
        vi.stubGlobal("fetch", fetch);
        const user = userEvent.setup();

        render(<BackupFiles authenticated onAuthenticationLost={vi.fn()} />);

        await user.click(await screen.findByRole("button", { name: "Load older generations" }));
        await waitFor(() =>
            expect(fetch).toHaveBeenCalledWith(
                "/api/v1/browser/backup-archives?after_verified_at_ms=1800000000000&after_plan_id=brplan_generation_2",
                expect.anything(),
            ),
        );
        await waitFor(() =>
            expect(
                screen.queryByRole("button", { name: "Load older generations" }),
            ).not.toBeInTheDocument(),
        );
    });
});
