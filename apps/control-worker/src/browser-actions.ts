import {
    acknowledgeAlert,
    updateExecutorHealthMonitorPolicy,
    updateLifecycleMonitorPolicy,
} from "./alerts";
import { authenticateBrowserMutation, browserCanMutate } from "./browser-auth";
import { error } from "./http";
import type { Env } from "./types";

function actor(subject: string, email: string): string {
    return `access:${subject}:${email}`;
}

export async function updateBrowserLifecycleMonitorPolicy(
    request: Request,
    env: Env,
): Promise<Response> {
    const identity = await authenticateBrowserMutation(request, env);
    if (identity === null)
        return error(
            "browser_mutation_authentication_required",
            "Same-origin Access authentication is required",
            401,
        );
    if (!browserCanMutate(identity, env))
        return error("browser_mutation_forbidden", "Access identity is read-only", 403);
    return updateLifecycleMonitorPolicy(
        request,
        env.CONTROL_DB,
        Date.now(),
        actor(identity.subject, identity.email),
    );
}

export async function updateBrowserExecutorHealthMonitorPolicy(
    request: Request,
    env: Env,
): Promise<Response> {
    const identity = await authenticateBrowserMutation(request, env);
    if (identity === null)
        return error(
            "browser_mutation_authentication_required",
            "Same-origin Access authentication is required",
            401,
        );
    if (!browserCanMutate(identity, env))
        return error("browser_mutation_forbidden", "Access identity is read-only", 403);
    return updateExecutorHealthMonitorPolicy(
        request,
        env.CONTROL_DB,
        Date.now(),
        actor(identity.subject, identity.email),
    );
}

export async function acknowledgeBrowserAlert(
    request: Request,
    env: Env,
    alertId: string,
): Promise<Response> {
    const identity = await authenticateBrowserMutation(request, env);
    if (identity === null)
        return error(
            "browser_mutation_authentication_required",
            "Same-origin Access authentication is required",
            401,
        );
    if (!browserCanMutate(identity, env))
        return error("browser_mutation_forbidden", "Access identity is read-only", 403);
    return acknowledgeAlert(
        request,
        env.CONTROL_DB,
        alertId,
        actor(identity.subject, identity.email),
    );
}
