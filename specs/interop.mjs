import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createAuth } from "@gauts/idauth-js";
import { createSessionState } from "../dist/session/state.js";
import { createOAuthState, resolveOAuthState } from "../dist/social/state.js";
import { normalizeClient } from "../dist/client/index.js";

const input = JSON.parse(readFileSync(0, "utf8"));
const { secret, password, client } = input;
const account = { id: "acct", email: "test@example.org", user: { id: "usr", name: "João & A" } };
let row;
const db = {
    create: async (value) => {
        row = { ...value, revoked_at: null, updated_at: null };
    },
    findToken: async (hash) =>
        row?.token_hash === hash ? { ...row, account, allowed: true } : null,
    find: assert.fail,
    findActive: assert.fail,
    updateExpiry: assert.fail,
    revoke: assert.fail,
};

const auth = createAuth({ db });
const bcrypt = createAuth({ db, password: { algorithm: "bcrypt", rounds: 4 } }).password;
const context = createSessionState({ secret, session: auth.config.session, cache: { ttl: 60 } });
const navigation = { returnTo: "/home", errorTo: "/login", registerTo: null };
const provider = "github";
const send = (value) => process.stdout.write(JSON.stringify(value));

if (input.fromGo) {
    const { argonHash, bcryptHash, token, cookie, state, social } = input.fromGo;
    assert.ok(await auth.password.verify({ password, storedHash: argonHash }));
    assert.ok(await bcrypt.verify({ password, storedHash: bcryptHash }));
    const cached = context.resolve({ client, token, value: cookie })?.cache;
    assert.deepEqual(cached?.account, account);
    assert.deepEqual(cached.session.client, normalizeClient(client));
    assert.equal(context.resolve({ client, token: token + "a", value: cookie }), null);
    const tx = resolveOAuthState({ secret, provider, state, value: social });
    assert.equal(tx?.returnTo, navigation.returnTo);
    const require = createRequire(import.meta.url);
    const { NextRequest, NextResponse } = require("next/server.js");
    const { createNextAuth } = await import("@gauts/idauth-js/next");
    const next = createNextAuth({ renewUrl: input.renewUrl });
    const request = new NextRequest("https://example.org", {
        headers: { cookie: `__ses=${token}`, "User-Agent": client.agent },
    });
    const result = await next.renew({ request, response: NextResponse.next() });
    assert.equal(result.status, 204);
    const forwarded = result.response.headers.getSetCookie();
    assert.ok(forwarded.some((value) => value.startsWith(`__ses=${token};`)));
    assert.ok(forwarded.some((value) => value.startsWith("__ctx=")));
    send({ id: cached.session.id, verifier: tx.verifier });
} else {
    const created = await auth.session.create({ account_id: account.id, client });
    const ctx = context.create({ resolved: created, token: created.token });
    const social = createOAuthState({ secret, provider, navigation, intent: "login" });
    send({
        argonHash: await auth.password.hash(password),
        bcryptHash: await bcrypt.hash(password),
        account,
        row,
        token: created.token,
        cookie: ctx.value,
        state: social.state,
        social: social.value,
        challenge: social.codeChallenge,
    });
}
