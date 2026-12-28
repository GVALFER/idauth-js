import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { createNextAuth } from "../src/adapters/next/index.js";
import { isAuthError } from "../src/errors.js";

const token = "a".repeat(43);

const createContext = ({
    expiresAt = Math.floor(Date.now() / 1000) + 3_600,
    renewAt = Math.floor(Date.now() / 1000) + 60,
}: {
    expiresAt?: number;
    renewAt?: number;
} = {}) => {
    const body = Buffer.from(
        JSON.stringify({ cache: null, exp: expiresAt, renew: renewAt }),
    ).toString("base64url");

    return `${body}.${"s".repeat(43)}`;
};

const createRequest = ({
    context = createContext(),
}: { context?: string | null } = {}) => {
    const cookies = [`other=private`, `session=${token}`];
    if (context !== null) cookies.push(`session-context=${context}`);

    return new NextRequest("https://admin.example.com/account", {
        headers: {
            Authorization: "Bearer private",
            Cookie: cookies.join("; "),
            "CF-Connecting-IP": "192.0.2.10",
            "User-Agent": "Next Test",
            "X-Private-Header": "private",
            "X-Route": "client",
            "X-Forwarded-Host": "admin.example.com",
            "X-Forwarded-Proto": "https",
        },
    });
};

describe("Next adapter", () => {
    it("does not call the renewal endpoint before the signed context schedule", async () => {
        const originalFetch = globalThis.fetch;
        let calls = 0;
        globalThis.fetch = async () => {
            calls += 1;
            return new Response(null, { status: 204 });
        };

        try {
            const auth = createNextAuth({
                cookie: { contextName: "session-context", sessionName: "session" },
                renewUrl: "https://api.example.com/auth/renew",
            });
            const result = await auth.renew({
                request: createRequest(),
                response: NextResponse.next(),
            });

            assert.equal(result.attempted, false);
            assert.equal(result.status, null);
            assert.equal(calls, 0);
        } finally {
            globalThis.fetch = originalFetch;
        }
    });

    it("renews when session context is missing and forwards every Set-Cookie", async () => {
        const originalFetch = globalThis.fetch;
        let request: Parameters<typeof fetch>[0] | undefined;
        let init: RequestInit | undefined;
        globalThis.fetch = async (input, options) => {
            request = input;
            init = options;
            const headers = new Headers();
            headers.append("Set-Cookie", "session=updated; Path=/; HttpOnly");
            headers.append("Set-Cookie", "session-context=updated; Path=/; HttpOnly");

            return new Response(null, { headers, status: 204 });
        };

        try {
            const auth = createNextAuth({
                cookie: { contextName: "session-context", sessionName: "session" },
                renewUrl: "https://api.example.com/auth/renew",
            });
            const result = await auth.renew({
                request: createRequest({ context: null }),
                response: NextResponse.next(),
            });

            assert.equal(result.attempted, true);
            assert.equal(result.status, 204);
            assert.equal(request, "https://api.example.com/auth/renew");
            assert.equal(init?.method, "POST");
            assert.equal(init?.redirect, "error");
            assert.ok(init?.signal instanceof AbortSignal);

            const headers = new Headers(init?.headers);
            assert.equal(headers.get("cookie"), `session=${token}`);
            assert.equal(headers.get("cookie")?.includes("other=private"), false);
            assert.equal(headers.get("authorization"), null);
            assert.equal(headers.get("x-private-header"), null);
            assert.equal(headers.get("x-route"), null);
            assert.equal(headers.get("cf-connecting-ip"), "192.0.2.10");
            assert.equal(headers.get("origin"), "https://admin.example.com");
            assert.equal(headers.get("user-agent"), "Next Test");
            assert.equal(headers.get("x-forwarded-host"), "admin.example.com");

            const setCookies = (
                result.response.headers as Headers & { getSetCookie: () => string[] }
            ).getSetCookie();
            assert.deepEqual(setCookies, [
                "session=updated; Path=/; HttpOnly",
                "session-context=updated; Path=/; HttpOnly",
            ]);
        } finally {
            globalThis.fetch = originalFetch;
        }
    });

    for (const extra of [
        {
            name: "record",
            value: {
                "X-Route": "admin",
                Authorization: "Bearer service",
                Cookie: "other=ignored",
            },
        },
        {
            name: "Headers",
            value: new Headers({
                "X-Route": "admin",
                Authorization: "Bearer service",
                Cookie: "other=ignored",
            }),
        },
        {
            name: "tuples",
            value: [
                ["X-Route", "admin"],
                ["Authorization", "Bearer service"],
                ["Cookie", "other=ignored"],
            ] as [string, string][],
        },
    ]) {
        it(`sends configured ${extra.name} headers without replacing the session cookie`, async (t) => {
            let sent: Headers | undefined;
            t.mock.method(globalThis, "fetch", (_input: unknown, init: RequestInit) => {
                sent = new Headers(init.headers);
                return Promise.resolve(new Response(null, {
                    status: 204,
                }));
            });

            const auth = createNextAuth({
                cookie: {
                    contextName: "session-context",
                    sessionName: "session",
                },
                headers: extra.value,
                renewUrl: "https://api.example.com/auth/renew",
            });
            const result = await auth.renew({
                request: createRequest({
                    context: null,
                }),
                response: NextResponse.next(),
            });

            assert.equal(result.status, 204);
            assert.equal(sent?.get("x-route"), "admin");
            assert.equal(sent?.get("authorization"), "Bearer service");
            assert.equal(sent?.get("cookie"), `session=${token}`);
            assert.equal(sent?.get("user-agent"), "Next Test");
            assert.equal(sent?.get("origin"), "https://admin.example.com");
            assert.equal(sent?.get("x-private-header"), null);
            assert.equal(result.response.headers.get("x-route"), null);
            assert.equal(result.response.headers.get("authorization"), null);
        });
    }

    it("rejects malformed configured headers during initialization", () => {
        const invalid: Record<string, string>[] = [
            {
                "Invalid Header": "value",
            },
            {
                "X-Route": "admin\r\nX-Injected: value",
            },
        ];

        for (const headers of invalid) {
            assert.throws(
                () => createNextAuth({
                    headers,
                    renewUrl: "https://api.example.com/auth/renew",
                }),
                (error) => isAuthError(error) && error.code === "AUTH_CONFIG_INVALID",
            );
        }
    });

    it("snapshots configured headers and creates independent renewal headers", async (t) => {
        const configured = new Headers({
            "X-Route": "admin",
            Origin: "https://configured.example.com",
        });
        const auth = createNextAuth({
            cookie: {
                contextName: "session-context",
                sessionName: "session",
            },
            headers: configured,
            renewUrl: "https://api.example.com/auth/renew",
        });
        configured.set("X-Route", "changed");

        const requests: Headers[] = [];
        t.mock.method(globalThis, "fetch", (_input: unknown, init: RequestInit) => {
            assert.ok(init.headers instanceof Headers);
            requests.push(init.headers);
            return Promise.resolve(new Response(null, {
                status: 204,
            }));
        });

        for (const current of [token, "b".repeat(43)]) {
            const request = createRequest({
                context: null,
            });
            request.cookies.set("session", current);

            await auth.renew({
                request,
                response: NextResponse.next(),
            });

            const sent = requests.at(-1)!;
            assert.equal(sent.get("x-route"), "admin");
            assert.equal(sent.get("origin"), "https://configured.example.com");
            assert.equal(sent.get("cookie"), `session=${current}`);
            sent.set("X-Route", "modified request");
        }

        assert.notEqual(requests[0], requests[1]);
        assert.equal(requests[0]?.get("cookie"), `session=${token}`);
    });

    it("applies renewal cookies to the application unauthorized response", async () => {
        const originalFetch = globalThis.fetch;
        globalThis.fetch = async () => {
            const headers = new Headers();
            headers.append("Set-Cookie", "session=; Max-Age=0; Path=/; HttpOnly");
            headers.append("Set-Cookie", "session-context=; Max-Age=0; Path=/; HttpOnly");

            return new Response(null, { headers, status: 401 });
        };

        try {
            const auth = createNextAuth({
                cookie: { contextName: "session-context", sessionName: "session" },
                renewUrl: "https://api.example.com/auth/renew",
            });
            const result = await auth.renew({
                request: createRequest({ context: null }),
                response: NextResponse.next(),
                unauthorizedUrl: "/auth/login",
            });

            assert.equal(result.attempted, true);
            assert.equal(result.status, 401);
            assert.equal(result.response.status, 307);
            assert.equal(
                result.response.headers.get("location"),
                "https://admin.example.com/auth/login",
            );
            assert.deepEqual(
                (
                    result.response.headers as Headers & {
                        getSetCookie: () => string[];
                    }
                ).getSetCookie(),
                [
                    "session=; Max-Age=0; Path=/; HttpOnly",
                    "session-context=; Max-Age=0; Path=/; HttpOnly",
                ],
            );
        } finally {
            globalThis.fetch = originalFetch;
        }
    });

    it("derives the public origin from the forwarded host", async () => {
        const originalFetch = globalThis.fetch;
        let init: RequestInit | undefined;
        globalThis.fetch = async (_input, options) => {
            init = options;
            return new Response(null, { status: 204 });
        };

        try {
            const auth = createNextAuth({
                cookie: { contextName: "session-context", sessionName: "session" },
                renewUrl: "http://api:4002/auth/renew",
            });
            const request = new NextRequest("https://0.0.0.0:4001/account", {
                headers: {
                    Cookie: `session=${token}`,
                    "X-Forwarded-Host": "admin.example.com",
                    "X-Forwarded-Proto": "https",
                },
            });

            await auth.renew({
                request,
                response: NextResponse.next(),
            });

            const headers = new Headers(init?.headers);
            assert.equal(headers.get("origin"), "https://admin.example.com");
            assert.equal(headers.get("x-forwarded-host"), "admin.example.com");
        } finally {
            globalThis.fetch = originalFetch;
        }
    });

    it("does not invent missing proxy headers", async () => {
        const originalFetch = globalThis.fetch;
        let init: RequestInit | undefined;
        globalThis.fetch = async (_input, options) => {
            init = options;
            return new Response(null, { status: 204 });
        };

        try {
            const auth = createNextAuth({
                cookie: { contextName: "session-context", sessionName: "session" },
                renewUrl: "http://api:4002/auth/renew",
            });
            const request = new NextRequest("https://0.0.0.0:4001/account", {
                headers: { Cookie: `session=${token}` },
            });

            await auth.renew({
                request,
                response: NextResponse.next(),
            });

            const headers = new Headers(init?.headers);
            assert.equal(headers.get("origin"), null);
            assert.equal(headers.get("x-forwarded-host"), null);
            assert.equal(headers.get("x-forwarded-proto"), null);
        } finally {
            globalThis.fetch = originalFetch;
        }
    });

    it("renews when context scheduling is expired or invalid", async () => {
        const originalFetch = globalThis.fetch;
        let calls = 0;
        globalThis.fetch = async () => {
            calls += 1;
            return new Response(null, { status: 204 });
        };

        try {
            const auth = createNextAuth({
                cookie: { contextName: "session-context", sessionName: "session" },
                renewUrl: "https://api.example.com/auth/renew",
            });

            const current = Math.floor(Date.now() / 1000);
            const contexts = [
                createContext({ renewAt: current - 1 }),
                "invalid",
                createContext({ renewAt: 0 }),
                createContext({ expiresAt: current - 1, renewAt: current + 60 }),
                createContext({ expiresAt: current + 60, renewAt: current + 120 }),
            ];

            for (const context of contexts) {
                const result = await auth.renew({
                    request: createRequest({ context }),
                    response: NextResponse.next(),
                });

                assert.equal(result.attempted, true);
                assert.equal(result.status, 204);
            }

            assert.equal(calls, contexts.length);
        } finally {
            globalThis.fetch = originalFetch;
        }
    });

    it("reports a missing or malformed session cookie without calling the API", async () => {
        const auth = createNextAuth({
            cookie: { contextName: "session-context", sessionName: "session" },
            renewUrl: "https://api.example.com/auth/renew",
        });
        const missing = await auth.renew({
            request: new NextRequest("https://admin.example.com/account"),
            response: NextResponse.next(),
            unauthorizedUrl: "/auth/login",
        });
        const malformed = await auth.renew({
            request: new NextRequest("https://admin.example.com/account", {
                headers: { Cookie: "session=invalid" },
            }),
            response: NextResponse.next(),
        });

        assert.equal(missing.attempted, false);
        assert.equal(missing.status, 401);
        assert.equal(missing.response.status, 307);
        assert.equal(malformed.attempted, false);
        assert.equal(malformed.status, 401);
    });

    it("rejects invalid configuration", () => {
        assert.throws(
            () => createNextAuth({ renewUrl: "not-a-url" }),
            (error) => isAuthError(error) && error.code === "AUTH_CONFIG_INVALID",
        );
        assert.throws(
            () =>
                createNextAuth({
                    cookie: { sessionName: "invalid cookie" },
                    renewUrl: "https://api.example.com/auth/renew",
                }),
            (error) => isAuthError(error) && error.code === "AUTH_CONFIG_INVALID",
        );
        assert.throws(
            () =>
                createNextAuth({
                    cookie: { contextName: "session", sessionName: "session" },
                    renewUrl: "https://api.example.com/auth/renew",
                }),
            (error) => isAuthError(error) && error.code === "AUTH_CONFIG_INVALID",
        );
    });
});
