async function hashCode(code) {
  const clean = code.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const data = new TextEncoder().encode(clean);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

async function ensureTable(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS activation_codes (
    code_hash TEXT PRIMARY KEY,
    device_id TEXT,
    created_at INTEGER,
    activated_at INTEGER,
    expires_at INTEGER,
    revoked INTEGER DEFAULT 0
  )`).run();
}

function makeCode() {
  const chars = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const part = () => Array.from(crypto.getRandomValues(new Uint8Array(4)))
    .map(n => chars[n % chars.length]).join("");
  return `DENT-${part()}-${part()}-${part()}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }
    await ensureTable(env);
    const body = request.method === "POST" ? await request.json().catch(() => ({})) : {};

    if (url.pathname === "/api/admin/generate") {
      if (!env.ADMIN_SECRET || request.headers.get("x-admin-secret") !== env.ADMIN_SECRET) {
        return json({ ok: false, error: "unauthorized" }, 401);
      }
      const code = makeCode();
      await env.DB.prepare(
        "INSERT INTO activation_codes (code_hash, created_at) VALUES (?, ?)"
      ).bind(await hashCode(code), Date.now()).run();
      return json({ ok: true, code });
    }

    if (url.pathname === "/api/admin/revoke") {
      if (!env.ADMIN_SECRET || request.headers.get("x-admin-secret") !== env.ADMIN_SECRET) {
        return json({ ok: false, error: "unauthorized" }, 401);
      }
      await env.DB.prepare(
        "UPDATE activation_codes SET revoked = 1 WHERE code_hash = ?"
      ).bind(await hashCode(body.code || "")).run();
      return json({ ok: true });
    }

    if (url.pathname === "/api/activate" || url.pathname === "/api/verify") {
      const code = (body.code || "").trim();
      const deviceId = (body.device_id || "").trim();
      if (!code || !deviceId) return json({ ok: false, error: "missing" }, 400);

      const row = await env.DB.prepare(
        "SELECT * FROM activation_codes WHERE code_hash = ?"
      ).bind(await hashCode(code)).first();

      if (!row) return json({ ok: false, error: "invalid_code" }, 404);
      if (row.revoked) return json({ ok: false, error: "revoked" }, 403);

      if (!row.device_id) {
        if (url.pathname === "/api/verify") return json({ ok: false, error: "not_activated" }, 403);
        const expires = new Date();
        expires.setMonth(expires.getMonth() + 7);
        await env.DB.prepare(
          "UPDATE activation_codes SET device_id = ?, activated_at = ?, expires_at = ? WHERE code_hash = ?"
        ).bind(deviceId, Date.now(), expires.getTime(), row.code_hash).run();
        return json({ ok: true, expires_at: expires.getTime() });
      }

      if (row.device_id !== deviceId) return json({ ok: false, error: "used_on_other_device" }, 403);
      if (Date.now() > row.expires_at) return json({ ok: false, error: "expired" }, 403);
      return json({ ok: true, expires_at: row.expires_at });
    }

    return json({ ok: false, error: "not_found" }, 404);
  }
};
