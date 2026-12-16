import ArrowBackRoundedIcon from "@mui/icons-material/ArrowBackRounded";
import ChevronLeftRoundedIcon from "@mui/icons-material/ChevronLeftRounded";
import ChevronRightRoundedIcon from "@mui/icons-material/ChevronRightRounded";
import DescriptionOutlinedIcon from "@mui/icons-material/DescriptionOutlined";
import FolderOutlinedIcon from "@mui/icons-material/FolderOutlined";
import {
    Alert,
    Box,
    Button,
    Chip,
    CircularProgress,
    Divider,
    FormControl,
    IconButton,
    InputLabel,
    List,
    ListItem,
    ListItemButton,
    ListItemIcon,
    ListItemText,
    MenuItem,
    Paper,
    Select,
    Stack,
    Typography,
} from "@mui/material";
import { useEffect, useMemo, useState } from "react";

interface BackupGeneration {
    readonly archiveId: string;
    readonly backupSetId: string;
    readonly planId: string;
    readonly destinationId: string;
    readonly destinationGeneration: string;
    readonly adapterKind: string;
    readonly adapterVersion: string;
    readonly codecSuite: string;
    readonly verifiedAtMs: number;
    readonly rootDirectoryId: string;
    readonly directoryCount: number;
    readonly fileCount: number;
    readonly totalLogicalBytes: number;
    readonly replicaContentObjectCount: number;
    readonly replicaTotalStoredBytes: number;
    readonly driverGenerationStatus: string;
    readonly driverAuthorizationState: string | null;
    readonly driverHealthObservedAtMs: number | null;
    readonly cleanRestoreState: string;
}

interface GenerationCursor {
    readonly verifiedAtMs: number;
    readonly planId: string;
}

interface GenerationListPage {
    readonly generations: readonly BackupGeneration[];
    readonly nextCursor: GenerationCursor | null;
}

interface FileEntry {
    readonly kind: "file";
    readonly name: string;
    readonly memberId: string;
    readonly plaintextBytes: number;
    readonly plaintextSha256: string;
}

interface DirectoryEntry {
    readonly kind: "directory";
    readonly name: string;
    readonly directoryId: string;
    readonly recursiveFileCount: number;
    readonly recursiveDirectoryCount: number;
    readonly recursiveLogicalBytes: number;
}

type BackupEntry = FileEntry | DirectoryEntry;

interface DirectoryPage {
    readonly directory: {
        readonly directoryId: string;
        readonly logicalPath: string;
        readonly entryCount: number;
        readonly recursiveFileCount: number;
        readonly recursiveDirectoryCount: number;
        readonly recursiveLogicalBytes: number;
    };
    readonly page: {
        readonly sequence: number;
        readonly pageCount: number;
        readonly entries: readonly BackupEntry[];
    };
}

interface TrailEntry {
    readonly directoryId: string;
    readonly label: string;
}

interface BackupFilesProps {
    readonly authenticated: boolean;
    readonly onAuthenticationLost: () => void;
}

function object(value: unknown): Record<string, unknown> | null {
    return typeof value === "object" && value !== null && !Array.isArray(value)
        ? (value as Record<string, unknown>)
        : null;
}

function text(value: unknown): string | null {
    return typeof value === "string" && value.length > 0 ? value : null;
}

function count(value: unknown): number | null {
    return Number.isSafeInteger(value) && (value as number) >= 0 ? (value as number) : null;
}

function parseGeneration(value: unknown): BackupGeneration | null {
    const row = object(value);
    if (row === null) return null;
    const archiveId = text(row.archive_id);
    const backupSetId = text(row.backup_set_id);
    const planId = text(row.backup_replica_plan_id);
    const destinationId = text(row.backup_destination_id);
    const destinationGeneration = text(row.destination_generation);
    const adapterKind = text(row.adapter_kind);
    const adapterVersion = text(row.adapter_version);
    const codecSuite = text(row.codec_suite);
    const rootDirectoryId = text(row.root_directory_id);
    const verifiedAtMs = count(row.verified_at_ms);
    const directoryCount = count(row.directory_count);
    const fileCount = count(row.file_count);
    const totalLogicalBytes = count(row.total_logical_bytes);
    const replicaContentObjectCount = count(row.replica_content_object_count);
    const replicaTotalStoredBytes = count(row.replica_total_stored_bytes);
    const driverGenerationStatus = text(row.driver_generation_status);
    const driverAuthorizationState =
        row.driver_authorization_state === null ? null : text(row.driver_authorization_state);
    const driverHealthObservedAtMs =
        row.driver_health_observed_at_ms === null ? null : count(row.driver_health_observed_at_ms);
    const cleanRestoreState = text(row.clean_restore_state);
    if (
        archiveId === null ||
        backupSetId === null ||
        planId === null ||
        destinationId === null ||
        destinationGeneration === null ||
        adapterKind === null ||
        adapterVersion === null ||
        codecSuite === null ||
        rootDirectoryId === null ||
        verifiedAtMs === null ||
        directoryCount === null ||
        fileCount === null ||
        totalLogicalBytes === null ||
        replicaContentObjectCount === null ||
        replicaTotalStoredBytes === null ||
        driverGenerationStatus === null ||
        (driverAuthorizationState === null && row.driver_authorization_state !== null) ||
        (driverHealthObservedAtMs === null && row.driver_health_observed_at_ms !== null) ||
        cleanRestoreState === null
    )
        return null;
    return {
        archiveId,
        backupSetId,
        planId,
        destinationId,
        destinationGeneration,
        adapterKind,
        adapterVersion,
        codecSuite,
        rootDirectoryId,
        verifiedAtMs,
        directoryCount,
        fileCount,
        totalLogicalBytes,
        replicaContentObjectCount,
        replicaTotalStoredBytes,
        driverGenerationStatus,
        driverAuthorizationState,
        driverHealthObservedAtMs,
        cleanRestoreState,
    };
}

function parseGenerationList(value: unknown): GenerationListPage | null {
    const response = object(value);
    if (
        response?.schema !== "carrack-backup-vfs-archive-list/v1" ||
        !Array.isArray(response.generations)
    )
        return null;
    const generations = response.generations.map(parseGeneration);
    if (generations.some((generation) => generation === null)) return null;
    if (response.next_cursor === null) {
        return { generations: generations as BackupGeneration[], nextCursor: null };
    }
    const cursor = object(response.next_cursor);
    const verifiedAtMs = count(cursor?.verified_at_ms);
    const planId = text(cursor?.backup_replica_plan_id);
    const last = generations.at(-1);
    if (
        verifiedAtMs === null ||
        planId === null ||
        last === null ||
        last === undefined ||
        last.verifiedAtMs !== verifiedAtMs ||
        last.planId !== planId
    )
        return null;
    return {
        generations: generations as BackupGeneration[],
        nextCursor: { verifiedAtMs, planId },
    };
}

function parseEntry(value: unknown): BackupEntry | null {
    const entry = object(value);
    if (entry === null || text(entry.name) === null) return null;
    if (entry.kind === "file") {
        const memberId = text(entry.member_id);
        const plaintextBytes = count(entry.plaintext_bytes);
        const plaintextSha256 = text(entry.plaintext_sha256);
        return memberId === null || plaintextBytes === null || plaintextSha256 === null
            ? null
            : {
                  kind: "file",
                  name: entry.name as string,
                  memberId,
                  plaintextBytes,
                  plaintextSha256,
              };
    }
    if (entry.kind === "directory") {
        const directoryId = text(entry.directory_id);
        const recursiveFileCount = count(entry.recursive_file_count);
        const recursiveDirectoryCount = count(entry.recursive_directory_count);
        const recursiveLogicalBytes = count(entry.recursive_logical_bytes);
        return directoryId === null ||
            recursiveFileCount === null ||
            recursiveDirectoryCount === null ||
            recursiveLogicalBytes === null
            ? null
            : {
                  kind: "directory",
                  name: entry.name as string,
                  directoryId,
                  recursiveFileCount,
                  recursiveDirectoryCount,
                  recursiveLogicalBytes,
              };
    }
    return null;
}

function parseDirectoryPage(value: unknown): DirectoryPage | null {
    const response = object(value);
    const directory = object(response?.directory);
    const page = object(response?.page);
    if (
        response?.schema !== "carrack-backup-vfs-directory-page/v1" ||
        directory === null ||
        page === null ||
        !Array.isArray(page.entries)
    )
        return null;
    const entries = page.entries.map(parseEntry);
    const directoryId = text(directory.directory_id);
    const logicalPath = typeof directory.logical_path === "string" ? directory.logical_path : null;
    const entryCount = count(directory.entry_count);
    const recursiveFileCount = count(directory.recursive_file_count);
    const recursiveDirectoryCount = count(directory.recursive_directory_count);
    const recursiveLogicalBytes = count(directory.recursive_logical_bytes);
    const sequence = count(page.sequence);
    const pageCount = count(page.page_count);
    if (
        entries.some((entry) => entry === null) ||
        directoryId === null ||
        logicalPath === null ||
        entryCount === null ||
        recursiveFileCount === null ||
        recursiveDirectoryCount === null ||
        recursiveLogicalBytes === null ||
        sequence === null ||
        pageCount === null
    )
        return null;
    return {
        directory: {
            directoryId,
            logicalPath,
            entryCount,
            recursiveFileCount,
            recursiveDirectoryCount,
            recursiveLogicalBytes,
        },
        page: {
            sequence,
            pageCount,
            entries: entries as BackupEntry[],
        },
    };
}

async function fetchJson(
    path: string,
    signal: AbortSignal,
    onAuthenticationLost: () => void,
): Promise<unknown> {
    const response = await fetch(path, {
        credentials: "include",
        headers: { accept: "application/json" },
        signal,
    });
    if (response.status === 401) {
        onAuthenticationLost();
        throw new Error("The Carrack browser session expired.");
    }
    if (!response.ok) throw new Error(`Backup namespace request failed (${response.status}).`);
    return response.json();
}

function generationListPath(cursor: GenerationCursor | null): string {
    if (cursor === null) return "/api/v1/browser/backup-archives";
    const query = new URLSearchParams({
        after_verified_at_ms: cursor.verifiedAtMs.toString(),
        after_plan_id: cursor.planId,
    });
    return `/api/v1/browser/backup-archives?${query.toString()}`;
}

function bytesLabel(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    const units = ["KiB", "MiB", "GiB", "TiB"];
    let value = bytes;
    let unit = "B";
    for (const candidate of units) {
        value /= 1024;
        unit = candidate;
        if (value < 1024 || candidate === units.at(-1)) break;
    }
    return `${value.toFixed(value >= 100 ? 0 : 1)} ${unit}`;
}

function compact(value: number): string {
    return new Intl.NumberFormat(undefined, {
        notation: "compact",
        maximumFractionDigits: 1,
    }).format(value);
}

export function BackupFiles({ authenticated, onAuthenticationLost }: BackupFilesProps) {
    const [generations, setGenerations] = useState<readonly BackupGeneration[]>([]);
    const [requestedGenerationCursor, setRequestedGenerationCursor] =
        useState<GenerationCursor | null>(null);
    const [nextGenerationCursor, setNextGenerationCursor] = useState<GenerationCursor | null>(null);
    const [selectedPlanId, setSelectedPlanId] = useState("");
    const [trail, setTrail] = useState<readonly TrailEntry[]>([]);
    const [pageSequence, setPageSequence] = useState(0);
    const [directoryPage, setDirectoryPage] = useState<DirectoryPage>();
    const [loadingGenerations, setLoadingGenerations] = useState(false);
    const [loadingDirectory, setLoadingDirectory] = useState(false);
    const [error, setError] = useState<string>();
    const selected = useMemo(
        () => generations.find((generation) => generation.planId === selectedPlanId),
        [generations, selectedPlanId],
    );
    const currentDirectory = trail.at(-1);

    useEffect(() => {
        if (!authenticated) {
            setGenerations([]);
            setSelectedPlanId("");
            setRequestedGenerationCursor(null);
            setNextGenerationCursor(null);
            return;
        }
        const controller = new AbortController();
        const append = requestedGenerationCursor !== null;
        setLoadingGenerations(true);
        setError(undefined);
        void fetchJson(
            generationListPath(requestedGenerationCursor),
            controller.signal,
            onAuthenticationLost,
        )
            .then((value) => {
                const parsed = parseGenerationList(value);
                if (parsed === null) throw new Error("Carrack returned an invalid backup list.");
                setGenerations((current) =>
                    append ? [...current, ...parsed.generations] : parsed.generations,
                );
                setNextGenerationCursor(parsed.nextCursor);
                setSelectedPlanId((current) =>
                    append || parsed.generations.some((generation) => generation.planId === current)
                        ? current
                        : (parsed.generations[0]?.planId ?? ""),
                );
            })
            .catch((reason: unknown) => {
                if (!controller.signal.aborted)
                    setError(reason instanceof Error ? reason.message : "Backup list failed.");
            })
            .finally(() => {
                if (!controller.signal.aborted) setLoadingGenerations(false);
            });
        return (): void => controller.abort();
    }, [authenticated, onAuthenticationLost, requestedGenerationCursor]);

    useEffect(() => {
        if (selected === undefined) {
            setTrail([]);
            setDirectoryPage(undefined);
            return;
        }
        setDirectoryPage(undefined);
        setTrail([{ directoryId: selected.rootDirectoryId, label: "/" }]);
        setPageSequence(0);
    }, [selected]);

    useEffect(() => {
        if (selected === undefined || currentDirectory === undefined) return;
        const controller = new AbortController();
        const path = `/api/v1/browser/backup-archives/${encodeURIComponent(selected.archiveId)}/generations/${encodeURIComponent(selected.planId)}/directories/${encodeURIComponent(currentDirectory.directoryId)}?page=${pageSequence}`;
        setLoadingDirectory(true);
        setDirectoryPage(undefined);
        setError(undefined);
        void fetchJson(path, controller.signal, onAuthenticationLost)
            .then((value) => {
                const parsed = parseDirectoryPage(value);
                if (
                    parsed === null ||
                    parsed.directory.directoryId !== currentDirectory.directoryId
                )
                    throw new Error("Carrack returned an invalid directory page.");
                setDirectoryPage(parsed);
            })
            .catch((reason: unknown) => {
                if (!controller.signal.aborted)
                    setError(reason instanceof Error ? reason.message : "Directory load failed.");
            })
            .finally(() => {
                if (!controller.signal.aborted) setLoadingDirectory(false);
            });
        return (): void => controller.abort();
    }, [currentDirectory, onAuthenticationLost, pageSequence, selected]);

    const openDirectory = (entry: DirectoryEntry): void => {
        setTrail((current) => [...current, { directoryId: entry.directoryId, label: entry.name }]);
        setPageSequence(0);
    };
    const goBack = (): void => {
        setTrail((current) => current.slice(0, -1));
        setPageSequence(0);
    };

    return (
        <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 } }}>
            <Stack
                direction={{ xs: "column", sm: "row" }}
                spacing={1}
                sx={{ justifyContent: "space-between", alignItems: { sm: "flex-start" } }}
            >
                <Box sx={{ minWidth: 0 }}>
                    <Typography
                        variant="overline"
                        color="text.secondary"
                        sx={{ display: "block", lineHeight: 1.15 }}
                    >
                        RECOVERY NAMESPACE
                    </Typography>
                    <Typography variant="h4" component="h2">
                        Backup files
                    </Typography>
                    <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ display: "block", mt: 0.5, lineHeight: 1.4 }}
                    >
                        Verified file names and sizes from D1. File contents stay on the cloud
                        drive.
                    </Typography>
                </Box>
                {loadingGenerations && <CircularProgress size={20} aria-label="Loading backups" />}
            </Stack>

            {error !== undefined && (
                <Alert severity="error" sx={{ mt: 1.5 }}>
                    {error}
                </Alert>
            )}
            {!authenticated ? (
                <Alert severity="info" sx={{ mt: 1.5 }}>
                    Sign in to browse verified backup generations.
                </Alert>
            ) : generations.length === 0 && !loadingGenerations ? (
                <Alert severity="info" sx={{ mt: 1.5 }}>
                    No fully readback-verified backup namespace has been finalized yet.
                </Alert>
            ) : (
                selected !== undefined && (
                    <>
                        <FormControl fullWidth size="small" sx={{ mt: 1.5 }}>
                            <InputLabel id="backup-generation-label">Generation</InputLabel>
                            <Select
                                labelId="backup-generation-label"
                                label="Generation"
                                value={selectedPlanId}
                                onChange={(event) => setSelectedPlanId(event.target.value)}
                            >
                                {generations.map((generation) => (
                                    <MenuItem
                                        key={generation.planId}
                                        value={generation.planId}
                                        sx={{ whiteSpace: "normal", overflowWrap: "anywhere" }}
                                    >
                                        {generation.archiveId} ·{" "}
                                        {new Date(generation.verifiedAtMs).toLocaleString()}
                                    </MenuItem>
                                ))}
                            </Select>
                        </FormControl>
                        {nextGenerationCursor !== null && (
                            <Box sx={{ display: "flex", justifyContent: "flex-end", mt: 0.75 }}>
                                <Button
                                    size="small"
                                    disabled={loadingGenerations}
                                    onClick={() =>
                                        setRequestedGenerationCursor(nextGenerationCursor)
                                    }
                                >
                                    Load older generations
                                </Button>
                            </Box>
                        )}
                        <Stack
                            direction="row"
                            spacing={0.5}
                            useFlexGap
                            sx={{ mt: 1.25, flexWrap: "wrap" }}
                        >
                            <Chip label={`${compact(selected.fileCount)} files`} size="small" />
                            <Chip
                                label={`${compact(selected.directoryCount)} directories`}
                                size="small"
                            />
                            <Chip label={bytesLabel(selected.totalLogicalBytes)} size="small" />
                            <Chip
                                label={`${bytesLabel(selected.replicaTotalStoredBytes)} cloud · ${compact(selected.replicaContentObjectCount)} ${selected.replicaContentObjectCount === 1 ? "object" : "objects"}`}
                                size="small"
                            />
                            <Chip
                                label={`${selected.adapterKind} · ${selected.adapterVersion}`}
                                size="small"
                                variant="outlined"
                            />
                            <Chip
                                label={`Driver ${selected.driverGenerationStatus}${selected.driverAuthorizationState === null ? " · health unknown" : ` · ${selected.driverAuthorizationState}`}`}
                                size="small"
                                color={
                                    selected.driverGenerationStatus === "active" &&
                                    selected.driverAuthorizationState === "healthy"
                                        ? "success"
                                        : "warning"
                                }
                                variant="outlined"
                            />
                            <Chip
                                label={
                                    selected.cleanRestoreState === "succeeded"
                                        ? "Clean restore succeeded"
                                        : "Clean restore not recorded"
                                }
                                size="small"
                                color={
                                    selected.cleanRestoreState === "succeeded"
                                        ? "success"
                                        : "warning"
                                }
                                variant="outlined"
                            />
                            <Chip label={selected.codecSuite} size="small" variant="outlined" />
                        </Stack>
                        <Divider sx={{ my: 1.5 }} />
                        <Stack direction="row" spacing={0.75} sx={{ alignItems: "center" }}>
                            <IconButton
                                aria-label="Parent directory"
                                disabled={trail.length <= 1}
                                onClick={goBack}
                                size="small"
                            >
                                <ArrowBackRoundedIcon fontSize="small" />
                            </IconButton>
                            <Typography
                                variant="body2"
                                sx={{
                                    fontFamily: "monospace",
                                    fontSize: "0.78rem",
                                    fontWeight: 600,
                                    overflowWrap: "anywhere",
                                }}
                            >
                                {directoryPage?.directory.logicalPath === ""
                                    ? "/"
                                    : `/${directoryPage?.directory.logicalPath ?? trail.map((item) => item.label).join("/")}`}
                            </Typography>
                            {loadingDirectory && <CircularProgress size={16} />}
                        </Stack>
                        {directoryPage !== undefined && (
                            <>
                                <Typography
                                    variant="caption"
                                    color="text.secondary"
                                    sx={{ display: "block", ml: 4.5 }}
                                >
                                    {compact(directoryPage.directory.recursiveFileCount)} files ·{" "}
                                    {bytesLabel(directoryPage.directory.recursiveLogicalBytes)}{" "}
                                    below this directory
                                </Typography>
                                <List
                                    dense
                                    disablePadding
                                    sx={{ mt: 0.75 }}
                                    aria-label="Backup directory entries"
                                >
                                    {directoryPage.page.entries.map((entry) =>
                                        entry.kind === "directory" ? (
                                            <ListItemButton
                                                key={`directory:${entry.directoryId}`}
                                                onClick={() => openDirectory(entry)}
                                                sx={{ borderRadius: "8px", px: 1 }}
                                            >
                                                <ListItemIcon sx={{ minWidth: 32 }}>
                                                    <FolderOutlinedIcon
                                                        fontSize="small"
                                                        color="primary"
                                                    />
                                                </ListItemIcon>
                                                <ListItemText
                                                    primary={entry.name}
                                                    secondary={`${compact(entry.recursiveFileCount)} files · ${bytesLabel(entry.recursiveLogicalBytes)}`}
                                                    slotProps={{
                                                        primary: {
                                                            sx: { overflowWrap: "anywhere" },
                                                        },
                                                    }}
                                                />
                                            </ListItemButton>
                                        ) : (
                                            <ListItem
                                                key={`file:${entry.memberId}`}
                                                sx={{ borderRadius: "8px", px: 1 }}
                                            >
                                                <ListItemIcon sx={{ minWidth: 32 }}>
                                                    <DescriptionOutlinedIcon
                                                        fontSize="small"
                                                        color="action"
                                                    />
                                                </ListItemIcon>
                                                <ListItemText
                                                    primary={entry.name}
                                                    secondary={`${bytesLabel(entry.plaintextBytes)} · SHA-256 ${entry.plaintextSha256.slice(0, 12)}…`}
                                                    slotProps={{
                                                        primary: {
                                                            sx: { overflowWrap: "anywhere" },
                                                        },
                                                    }}
                                                />
                                            </ListItem>
                                        ),
                                    )}
                                </List>
                                {directoryPage.page.entries.length === 0 && (
                                    <Typography
                                        variant="body2"
                                        color="text.secondary"
                                        sx={{ py: 2.5, textAlign: "center" }}
                                    >
                                        This directory is empty.
                                    </Typography>
                                )}
                                {directoryPage.page.pageCount > 1 && (
                                    <Stack
                                        direction="row"
                                        spacing={1}
                                        sx={{
                                            justifyContent: "flex-end",
                                            alignItems: "center",
                                            mt: 1,
                                        }}
                                    >
                                        <Button
                                            size="small"
                                            startIcon={<ChevronLeftRoundedIcon />}
                                            disabled={pageSequence === 0}
                                            onClick={() =>
                                                setPageSequence((current) => current - 1)
                                            }
                                        >
                                            Previous
                                        </Button>
                                        <Typography variant="caption" color="text.secondary">
                                            {pageSequence + 1} / {directoryPage.page.pageCount}
                                        </Typography>
                                        <Button
                                            size="small"
                                            endIcon={<ChevronRightRoundedIcon />}
                                            disabled={
                                                pageSequence + 1 >= directoryPage.page.pageCount
                                            }
                                            onClick={() =>
                                                setPageSequence((current) => current + 1)
                                            }
                                        >
                                            Next
                                        </Button>
                                    </Stack>
                                )}
                            </>
                        )}
                    </>
                )
            )}
        </Paper>
    );
}
