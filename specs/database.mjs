import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createAuth } from "@gauts/idauth-js";
import { createDrizzleAdapter } from "@gauts/idauth-js/drizzle";
import {
    accountSessions,
    userAccounts,
    users,
} from "../dist/adapters/drizzle/schema.js";

const require = createRequire(import.meta.url);
const { drizzle } = require("drizzle-orm/mysql2");
const { createConnection } = require("mysql2/promise");
const { connection, account, token, client } = JSON.parse(readFileSync(0, "utf8"));
const sql = await createConnection({ ...connection, timezone: "Z" });
try {
    const db = createDrizzleAdapter({
        client: drizzle(sql),
        models: {
            accounts: { table: userAccounts },
            sessions: { table: accountSessions },
            users: { table: users },
        },
    });
    const { session } = createAuth({ db });
    const value = await session.renew({ token, client });
    assert.equal(value?.account.id, account);
    assert.ok(value.renewed);
    assert.equal((await session.revokeToken(token)).length, 1);
    const created = await session.create({ account_id: account, client });
    process.stdout.write(JSON.stringify({ token: created.token, id: created.session.id }));
} finally {
    await sql.end();
}
