export function json(value: unknown, status = 200): Response {
    return Response.json(value, { status, headers: { "cache-control": "no-store" } });
}

export function error(code: string, message: string, status: number): Response {
    return json({ error: { code, message } }, status);
}

export async function authorized(request: Request, token: string): Promise<boolean> {
    const authorization = request.headers.get("authorization");
    if (!authorization?.startsWith("Bearer ") || token.length < 32) return false;
    const encode = (value: string) => new TextEncoder().encode(value);
    const [suppliedHash, expectedHash] = await Promise.all([
        crypto.subtle.digest("SHA-256", encode(authorization.slice(7))),
        crypto.subtle.digest("SHA-256", encode(token)),
    ]);
    const left = new Uint8Array(suppliedHash);
    const right = new Uint8Array(expectedHash);
    let different = left.length ^ right.length;
    for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
        different |= (left[index] ?? 0) ^ (right[index] ?? 0);
    }
    return different === 0;
}
