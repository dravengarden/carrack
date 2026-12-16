export type TaskState =
    | "pending"
    | "leased"
    | "running"
    | "output_uploaded"
    | "verified"
    | "committed"
    | "retry_wait"
    | "failed"
    | "cancelled"
    | "blocked"
    | "quarantined";

const CONTROL_TRANSITIONS: Readonly<Record<TaskState, readonly TaskState[]>> = {
    pending: ["leased", "cancelled", "blocked"],
    leased: ["running", "retry_wait", "cancelled", "quarantined"],
    running: ["output_uploaded", "retry_wait", "failed", "cancelled", "quarantined"],
    output_uploaded: ["verified", "retry_wait", "quarantined"],
    verified: ["committed", "quarantined"],
    committed: [],
    retry_wait: ["pending", "failed", "cancelled", "blocked"],
    failed: [],
    cancelled: [],
    blocked: ["pending", "cancelled"],
    quarantined: ["retry_wait", "failed", "cancelled"],
};

export function controlMayTransition(from: TaskState, to: TaskState): boolean {
    return CONTROL_TRANSITIONS[from].includes(to);
}

export function executorMayTransitionTask(): false {
    return false;
}
