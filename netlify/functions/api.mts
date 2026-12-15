import crypto from "node:crypto";
import { getDatabase } from "@netlify/database";

const db = getDatabase();
let schemaSiap: Promise<void> | null = null;

function pastikanTabel() {
  if (!schemaSiap) {
    schemaSiap = (async () => {
      await db.sql`CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        nama TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        saldo INTEGER NOT NULL DEFAULT 0,
        total_topup INTEGER NOT NULL DEFAULT 0,
        role TEXT NOT NULL DEFAULT 'user',
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`;
      await db.sql`CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`;
      await db.sql`CREATE TABLE IF NOT EXISTS topups (
        invoice TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id),
        amount INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING',
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`;
      await db.sql`CREATE TABLE IF NOT EXISTS pemakaian (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id),
        jenis TEXT NOT NULL,
        biaya INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`;
    })().catch((err) => {
      schemaSiap = null; // coba lagi di request berikutnya jika gagal
      throw err;
    });
  }
  return schemaSiap;
}
const FREE_LIMIT = 10;       // gratis per akun: 10x proses dan 10x unduh
const HARGA_UNDUH = 500;     // Rp per unduh setelah kuota gratis habis
const MIN_TOPUP = 5000;      // minimal top up Rp 5.000

const DOKU_BASE = process.env.DOKU_BASE || "https://api-sandbox.doku.com";
const DOKU_CLIENT_ID = process.env.DOKU_CLIENT_ID || "";
const DOKU_SECRET = process.env.DOKU_SECRET_KEY || "";

// Superuser dibaca dari environment variable, tidak ditulis di kode
const SU_USERNAME = process.env.SUPERUSER_USERNAME || "";
const SU_PASS = process.env.SUPERUSER_PASSWORD || "";

export const config = { path: "/api/*" };

// ---------- helper umum ----------
const json = (data: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });

const sha = (teks: string) => crypto.createHash("sha256").update(teks).digest("hex");

function hashPassword(pw: string) {
  const salt = crypto.randomBytes(16).toString("hex");
  return salt + ":" + crypto.scryptSync(pw, salt, 64).toString("hex");
}

function cekPassword(pw: string, tersimpan: string) {
  const [salt, h] = tersimpan.split(":");
  const hitung = crypto.scryptSync(pw, salt, 64);
  return crypto.timingSafeEqual(hitung, Buffer.from(h, "hex"));
}

function tokenDariCookie(req: Request) {
  const m = (req.headers.get("cookie") || "").match(/(?:^|;\s*)sid=([^;]+)/);
  return m ? m[1] : null;
}

function cookieSesi(token: string) {
  return `sid=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`;
}

async function userDariRequest(req: Request) {
  const token = tokenDariCookie(req);
  if (!token) return null;
  const rows = await db.sql`
    SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ${sha(token)}`;
  return rows[0] || null;
}

async function buatSesi(userId: number) {
  const token = crypto.randomBytes(32).toString("hex");
  await db.sql`INSERT INTO sessions (token_hash, user_id) VALUES (${sha(token)}, ${userId})`;
  return cookieSesi(token);
}

async function hitungPemakaian(userId: number) {
  const rows = await db.sql`
    SELECT
      (count(*) FILTER (WHERE jenis = 'proses'))::int AS proses,
      (count(*) FILTER (WHERE jenis = 'unduh' AND biaya = 0))::int AS unduh_gratis
    FROM pemakaian WHERE user_id = ${userId}`;
  return rows[0];
}

async function profil(u: any) {
  const p = await hitungPemakaian(u.id);
  const superuser = u.role === "superuser";
  const sisaUnduhGratis = Math.max(0, FREE_LIMIT - p.unduh_gratis);
  return {
    nama: u.nama,
    email: u.email,
    saldo: u.saldo,
    superuser,
    status: superuser ? "Superuser" : u.total_topup > 0 ? "Berbayar" : "Free",
    sisaUnduhGratis,
    biayaUnduh: superuser || sisaUnduhGratis > 0 ? 0 : HARGA_UNDUH,
    estimasiUnduh: sisaUnduhGratis + Math.floor(u.saldo / HARGA_UNDUH),
  };
}

// ---------- signature DOKU (skema header non-SNAP) ----------
// Cocokkan komponen signature dengan dokumentasi DOKU sebelum produksi.
function dokuSig(clientId: string, requestId: string, ts: string, target: string, body: string) {
  const digest = crypto.createHash("sha256").update(body).digest("base64");
  const komponen =
    `Client-Id:${clientId}\n` +
    `Request-Id:${requestId}\n` +
    `Request-Timestamp:${ts}\n` +
    `Request-Target:${target}\n` +
    `Digest:${digest}`;
  return crypto.createHmac("sha256", DOKU_SECRET).update(komponen).digest("base64");
}

function samaAman(a: string, b: string) {
  return a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

async function buatCheckoutDoku(p: { invoice: string; amount: number; nama: string; email: string }) {
  const target = "/checkout/v1/payment";
  const body = JSON.stringify({
    order: { invoice_number: p.invoice, amount: p.amount, currency: "IDR" },
    payment: { payment_due_date: 60 },
    customer: { name: p.nama, email: p.email },
  });
  const requestId = crypto.randomUUID();
  const ts = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const res = await fetch(DOKU_BASE + target, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Client-Id": DOKU_CLIENT_ID,
      "Request-Id": requestId,
      "Request-Timestamp": ts,
      "Signature": "HMACSHA256=" + dokuSig(DOKU_CLIENT_ID, requestId, ts, target, body),
    },
    body,
  });
  const data: any = await res.json();
  const url = data?.response?.payment?.url;
  if (!res.ok || !url) throw new Error("DOKU menolak: " + JSON.stringify(data));
  return url as string;
}

// ---------- handler ----------
export default async (req: Request) => {
  const p = new URL(req.url).pathname;
  try {    await pastikanTabel();
    // Webhook DOKU: tanpa login, tetapi wajib lolos verifikasi signature
    if (req.method === "POST" && p === "/api/doku/notify") {
      const body = await req.text();
      const hitung = "HMACSHA256=" + dokuSig(
        req.headers.get("client-id") || "",
        req.headers.get("request-id") || "",
        req.headers.get("request-timestamp") || "",
        p,
        body
      );
      if (!samaAman(req.headers.get("signature") || "", hitung)) {
        return json({ error: "signature tidak valid" }, 401);
      }
      const data: any = JSON.parse(body);
      // Sesuaikan nama field dengan format notifikasi DOKU yang sebenarnya
      if (data?.transaction?.status === "SUCCESS") {
        // Satu statement: status diubah dan saldo ditambah sekaligus, hanya sekali
        await db.sql`
          WITH t AS (
            UPDATE topups SET status = 'SUCCESS'
            WHERE invoice = ${data?.order?.invoice_number} AND status <> 'SUCCESS'
            RETURNING user_id, amount
          )
          UPDATE users SET saldo = users.saldo + t.amount,
                           total_topup = users.total_topup + t.amount
          FROM t WHERE users.id = t.user_id`;
      }
      return json({ ok: true });
    }

    if (req.method === "POST" && p === "/api/register") {
      const { nama, email, password } = await req.json();
      const em = String(email || "").trim().toLowerCase();
      if (!nama || !em || String(password || "").length < 6) {
        return json({ error: "Isi nama, email, dan password (minimal 6 karakter)" }, 400);
      }
      if (SU_USERNAME && em === SU_USERNAME.toLowerCase()) return json({ error: "Email sudah terdaftar" }, 409);
      const ada = await db.sql`SELECT 1 FROM users WHERE email = ${em}`;
      if (ada.length) return json({ error: "Email sudah terdaftar" }, 409);
      const [user] = await db.sql`
        INSERT INTO users (nama, email, password_hash)
        VALUES (${nama}, ${em}, ${hashPassword(password)}) RETURNING *`;
      const cookie = await buatSesi(user.id);
      return json(await profil(user), 201, { "Set-Cookie": cookie });
    }

    if (req.method === "POST" && p === "/api/login") {
      const { email, password } = await req.json();
      const ident = String(email || "").trim().toLowerCase();
      const pw = String(password || "");

      if (SU_USERNAME && ident === SU_USERNAME.toLowerCase()) {
  const cocok = SU_PASS && pw.length === SU_PASS.length &&
    crypto.timingSafeEqual(Buffer.from(pw), Buffer.from(SU_PASS));
  if (!cocok) return json({ error: "Username atau password salah" }, 401);
  const [su] = await db.sql`
    INSERT INTO users (nama, email, password_hash, role)
    VALUES (${SU_USERNAME}, ${ident}, 'superuser', 'superuser')
    ON CONFLICT (email) DO UPDATE SET role = 'superuser'
    RETURNING *`;
  const cookie = await buatSesi(su.id);
  return json(await profil(su), 200, { "Set-Cookie": cookie });
}
      const rows = await db.sql`SELECT * FROM users WHERE email = ${ident}`;
      const user = rows[0];
      if (!user || !cekPassword(String(password || ""), user.password_hash)) {
        return json({ error: "Email atau password salah" }, 401);
      }
      const cookie = await buatSesi(user.id);
      return json(await profil(user), 200, { "Set-Cookie": cookie });
    }

    if (req.method === "POST" && p === "/api/logout") {
      const token = tokenDariCookie(req);
      if (token) await db.sql`DELETE FROM sessions WHERE token_hash = ${sha(token)}`;
      return json({ ok: true }, 200, { "Set-Cookie": "sid=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" });
    }

    // Semua route di bawah ini wajib login
    const u = await userDariRequest(req);
    if (!u) return json({ error: "Belum login" }, 401);

    if (req.method === "GET" && p === "/api/me") {
      return json(await profil(u));
    }

    if (req.method === "POST" && p === "/api/proses") {
      // Proses gratis dan tidak dibatasi; hanya dicatat untuk statistik
      await db.sql`INSERT INTO pemakaian (user_id, jenis, biaya) VALUES (${u.id}, 'proses', 0)`;
      return json({ ok: true, ...(await profil(u)) });
    }

    if (req.method === "POST" && p === "/api/unduh") {
      const pakai = await hitungPemakaian(u.id);
      if (u.role === "superuser" || pakai.unduh_gratis < FREE_LIMIT) {
        await db.sql`INSERT INTO pemakaian (user_id, jenis, biaya) VALUES (${u.id}, 'unduh', 0)`;
      } else {
        // Potong saldo hanya jika saldo cukup, dalam satu statement
        const rows = await db.sql`
          UPDATE users SET saldo = saldo - ${HARGA_UNDUH}
          WHERE id = ${u.id} AND saldo >= ${HARGA_UNDUH}
          RETURNING saldo`;
        if (!rows.length) {
          return json({ error: `Saldo tidak cukup (Rp ${HARGA_UNDUH} per unduh). Isi saldo dulu.` }, 402);
        }
        await db.sql`INSERT INTO pemakaian (user_id, jenis, biaya) VALUES (${u.id}, 'unduh', ${HARGA_UNDUH})`;
      }
      const [fresh] = await db.sql`SELECT * FROM users WHERE id = ${u.id}`;
      return json({ ok: true, ...(await profil(fresh)) });
    }

    if (req.method === "POST" && p === "/api/topup") {
      const { amount } = await req.json();
      const nominal = Number(amount);
      if (!Number.isInteger(nominal) || nominal < MIN_TOPUP) {
        return json({ error: "Minimal top up Rp 5.000" }, 400);
      }
      const invoice = `TOP-${u.id}-${Date.now()}`;
      const paymentUrl = await buatCheckoutDoku({ invoice, amount: nominal, nama: u.nama, email: u.email });
      await db.sql`INSERT INTO topups (invoice, user_id, amount) VALUES (${invoice}, ${u.id}, ${nominal})`;
      return json({ invoice, paymentUrl }, 201);
    }

    return json({ error: "Tidak ditemukan" }, 404);
  } catch (err) {
    console.error(err);
    return json({ error: "Terjadi kesalahan di server" }, 500);
  }
};
