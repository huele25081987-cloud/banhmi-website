
const express = require("express");
const crypto = require("crypto");
const path = require("path");
const nodemailer = require("nodemailer");
const { Pool } = require("pg");

const app = express();
app.use(express.json({ limit: "100kb" }));

app.get("/", (_req, res) =>
  res.sendFile(path.join(__dirname, "index.html"))
);

const PORT = process.env.PORT || 3000;
const BOT_TOKEN = process.env.BOT_TOKEN;
const CHAT_ID = process.env.TELEGRAM_CHAT_ID || "-5530401819";
const ADMIN_ID = process.env.ADMIN_TELEGRAM_ID || "";
const DATABASE_URL = process.env.DATABASE_URL;
const WEBHOOK_SETUP_KEY = process.env.WEBHOOK_SETUP_KEY;
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;

const EMAIL_USER = process.env.EMAIL_USER;
const EMAIL_PASS = process.env.EMAIL_PASS;
const EMAIL_FROM = process.env.EMAIL_FROM || EMAIL_USER;

const COMMISSION = 1000;
const OTP_MINUTES = 10;
const SESSION_DAYS = 30;

if (!BOT_TOKEN || !DATABASE_URL || !WEBHOOK_SETUP_KEY || !WEBHOOK_SECRET) {
  console.error("Missing required environment variables.");
  process.exit(1);
}

if (!/^[A-Za-z0-9_-]{16,128}$/.test(WEBHOOK_SECRET)) {
  console.error("Invalid WEBHOOK_SECRET format.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: false }
});

const mailer = EMAIL_USER && EMAIL_PASS
  ? nodemailer.createTransport({
      service: "gmail",
      auth: {
        user: EMAIL_USER,
        pass: EMAIL_PASS
      }
    })
  : null;

const REGULAR = [
  "Bánh mì thịt",
  "Bánh mì trứng",
  "Bánh mì chả",
  "Bánh mì nem nướng"
];

const BREAKFAST = [
  "Xôi ngọt",
  "Xôi mặn",
  "Bánh mì thịt (ăn sáng)",
  "Bánh mì trứng (ăn sáng)",
  "Bánh mì chả (ăn sáng)",
  "Bánh mì xúc xích (ăn sáng)"
];

function breakfastOpen() {
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Ho_Chi_Minh",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23"
  }).formatToParts(new Date());

  const hour = Number(parts.find(p => p.type === "hour").value);
  const minute = Number(parts.find(p => p.type === "minute").value);
  const time = hour * 60 + minute;

  return time >= 300 && time <= 370;
}

function cleanText(value, max = 80) {
  return String(value || "")
    .replace(/[<>]/g, "")
    .trim()
    .slice(0, max);
}

function hash(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function makeReferralCode() {
  return crypto.randomBytes(5).toString("hex").toUpperCase();
}

function makeOtp(email, otp) {
  return hash(`${email}:${otp}:${WEBHOOK_SECRET}`);
}

function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) &&
    value.length <= 254;
}

function validPassword(value) {
  return typeof value === "string" &&
    value.length >= 8 &&
    value.length <= 100;
}

function makePasswordHash(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function checkPassword(password, stored) {
  try {
    const [salt, saved] = stored.split(":");
    const actual = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(saved, "hex");

    return actual.length === expected.length &&
      crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

async function createSession(accountId) {
  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = hash(token);

  await pool.query(
    `INSERT INTO affiliate_sessions(token_hash, account_id, expires_at)
     VALUES($1, $2, NOW() + INTERVAL '${SESSION_DAYS} days')`,
    [tokenHash, accountId]
  );

  return token;
}

async function getAffiliate(req) {
  const header = req.get("Authorization") || "";
  const match = header.match(/^Bearer ([a-f0-9]{64})$/i);
  if (!match) return null;

  const result = await pool.query(
    `SELECT a.id, a.email, a.referral_code
     FROM affiliate_sessions s
     JOIN affiliate_accounts a ON a.id = s.account_id
     WHERE s.token_hash = $1 AND s.expires_at > NOW()`,
    [hash(match[1])]
  );

  return result.rows[0] || null;
}

async function telegram(method, body) {
  const r = await fetch(
    `https://api.telegram.org/bot${BOT_TOKEN}/${method}`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body)
    }
  );

  const data = await r.json();
  if (!data.ok) throw new Error(data.description || "Telegram API error");
  return data.result;
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY,
      order_code TEXT NOT NULL UNIQUE,
      items JSONB NOT NULL,
      total INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      telegram_message_id BIGINT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS school_room TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS phone TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS admin_note TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS referral_code TEXT,
    ADD COLUMN IF NOT EXISTS referral_account_id BIGINT
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS affiliate_accounts (
      id BIGSERIAL PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      referral_code TEXT NOT NULL UNIQUE,
      balance INTEGER NOT NULL DEFAULT 0,
      total_earned INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS affiliate_otps (
      email TEXT PRIMARY KEY,
      otp_hash TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      last_sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS affiliate_sessions (
      token_hash TEXT PRIMARY KEY,
      account_id BIGINT NOT NULL REFERENCES affiliate_accounts(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS referral_visits (
      id BIGSERIAL PRIMARY KEY,
      referral_code TEXT NOT NULL,
      visitor_id TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(referral_code, visitor_id)
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS referral_commissions (
      id BIGSERIAL PRIMARY KEY,
      order_id BIGINT NOT NULL UNIQUE REFERENCES orders(id),
      affiliate_account_id BIGINT NOT NULL REFERENCES affiliate_accounts(id),
      amount INTEGER NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS orders_referral_account_idx
    ON orders(referral_account_id)
  `);
}

function calculateItems(input) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 30) {
    throw new Error("Giỏ hàng không hợp lệ.");
  }

  const result = [];
  let total = 0;

  for (const item of input) {
    const name = cleanText(item.name);
    const qty = Number(item.qty);
    const kind = String(item.kind || "");

    if (!name || !Number.isInteger(qty) || qty < 1 || qty > 20) {
      throw new Error("Tên món hoặc số lượng không hợp lệ.");
    }

    let unitPrice;
    let lineTotal;

    if (kind === "regular" && REGULAR.includes(name)) {
      unitPrice = 20000;
      lineTotal = 20000 + Math.max(0, qty - 1) * 18500;
    } else if (kind === "breakfast" && BREAKFAST.includes(name)) {
      if (!breakfastOpen()) {
        throw new Error("Menu ăn sáng chỉ nhận đơn từ 05:00 đến 06:10.");
      }
      unitPrice = 16000;
      lineTotal = qty * unitPrice;
    } else if (kind === "custom_bread") {
      unitPrice = 14500;
      lineTotal = qty * unitPrice;
    } else if (kind === "custom_drink") {
      unitPrice = 13500;
      lineTotal = qty * unitPrice;
    } else {
      throw new Error("Có món không hợp lệ trong đơn hàng.");
    }

    result.push({ name, kind, qty, unitPrice, lineTotal });
    total += lineTotal;
  }

  if (total < 1 || total > 10000000) {
    throw new Error("Tổng tiền không hợp lệ.");
  }

  return { items: result, total };
}

function formatOrder(order) {
  const lines = order.items.map(item =>
    `• ${item.name} × ${item.qty}: ${item.lineTotal.toLocaleString("vi-VN")}đ`
  );

  return [
    `🥖 BÁNH MÌ DY - ĐƠN HÀNG MỚI #${order.order_code}`,
    "",
    ...lines,
    "",
    `💰 Tổng cộng: ${order.total.toLocaleString("vi-VN")}đ`,
    `🏫 Phòng học: ${order.school_room}`,
    `📞 Số điện thoại: ${order.phone}`,
    `📝 Ghi chú: ${order.admin_note || "Không có"}`,
    `🔗 Mã giới thiệu: ${order.referral_code || "Không có"}`,
    "",
    "⏳ Trạng thái: Chờ xác nhận"
  ].join("\n");
}

// Yêu cầu gửi mã OTP
app.post("/api/affiliate/request-otp", async (req, res) => {
  try {
    if (!mailer) {
      return res.status(503).json({
        error: "Chưa cấu hình Gmail gửi mã xác nhận."
      });
    }

    const email = String(req.body.email || "").trim().toLowerCase();

    if (!validEmail(email)) {
      return res.status(400).json({ error: "Email chưa hợp lệ." });
    }

    const existing = await pool.query(
      "SELECT last_sent_at FROM affiliate_otps WHERE email=$1",
      [email]
    );

    if (existing.rowCount) {
      const elapsed = Date.now() - new Date(existing.rows[0].last_sent_at).getTime();
      if (elapsed < 60 * 1000) {
        return res.status(429).json({
          error: "Vui lòng chờ 60 giây trước khi gửi mã mới."
        });
      }
    }

    const account = await pool.query(
      "SELECT id FROM affiliate_accounts WHERE email=$1",
      [email]
    );

    if (account.rowCount) {
      return res.status(409).json({
        error: "Email này đã có tài khoản. Hãy đăng nhập."
      });
    }

    const otp = String(crypto.randomInt(100000, 1000000));
    const otpHash = makeOtp(email, otp);

    await pool.query(
      `INSERT INTO affiliate_otps(email, otp_hash, expires_at, attempts, last_sent_at)
       VALUES($1, $2, NOW() + INTERVAL '${OTP_MINUTES} minutes', 0, NOW())
       ON CONFLICT(email) DO UPDATE SET
         otp_hash=EXCLUDED.otp_hash,
         expires_at=EXCLUDED.expires_at,
         attempts=0,
         last_sent_at=NOW()`,
      [email, otpHash]
    );

    await mailer.sendMail({
      from: EMAIL_FROM,
      to: email,
      subject: "Mã xác nhận tài khoản hoa hồng - Bánh Mì Dy",
      text: `Mã xác nhận của bạn là: ${otp}\nMã có hiệu lực trong ${OTP_MINUTES} phút. Không chia sẻ mã này với người khác.`,
      html: `
        <div style="font-family:Arial,sans-serif;max-width:480px;margin:auto">
          <h2 style="color:#a8441b">Bánh Mì Dy</h2>
          <p>Mã xác nhận tài khoản hoa hồng của bạn:</p>
          <h1 style="letter-spacing:8px;color:#a8441b">${otp}</h1>
          <p>Mã có hiệu lực trong ${OTP_MINUTES} phút.</p>
          <p>Không chia sẻ mã này với người khác.</p>
        </div>`
    });

    res.json({ message: "Đã gửi mã xác nhận. Vui lòng kiểm tra email." });
  } catch (e) {
    console.error("Send OTP error:", e.message);
    res.status(500).json({
      error: "Không gửi được email. Hãy thử lại sau."
    });
  }
});

// Đăng ký tài khoản hoa hồng
app.post("/api/affiliate/register", async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const otp = String(req.body.otp || "").trim();
  const password = String(req.body.password || "");

  if (!validEmail(email) || !/^\d{6}$/.test(otp) || !validPassword(password)) {
    return res.status(400).json({
      error: "Email, mã OTP hoặc mật khẩu chưa hợp lệ. Mật khẩu cần ít nhất 8 ký tự."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const otpResult = await client.query(
      `SELECT otp_hash, expires_at, attempts
       FROM affiliate_otps WHERE email=$1 FOR UPDATE`,
      [email]
    );

    if (!otpResult.rowCount) {
      throw new Error("Bạn cần yêu cầu mã xác nhận trước.");
    }

    const record = otpResult.rows[0];

    if (new Date(record.expires_at) < new Date()) {
      throw new Error("Mã xác nhận đã hết hạn. Hãy yêu cầu mã mới.");
    }

    if (record.attempts >= 5) {
      throw new Error("Bạn đã nhập sai quá số lần cho phép. Hãy yêu cầu mã mới.");
    }

    const submittedHash = makeOtp(email, otp);
    const a = Buffer.from(submittedHash, "hex");
    const b = Buffer.from(record.otp_hash, "hex");
    const correct = a.length === b.length && crypto.timingSafeEqual(a, b);

    if (!correct) {
      await client.query(
        "UPDATE affiliate_otps SET attempts=attempts+1 WHERE email=$1",
        [email]
      );
      throw new Error("Mã xác nhận không đúng.");
    }

    const passwordHash = makePasswordHash(password);
    let account;
    let created = false;

    for (let i = 0; i < 5; i++) {
      const code = makeReferralCode();

      try {
        const result = await client.query(
          `INSERT INTO affiliate_accounts(email, password_hash, referral_code)
           VALUES($1, $2, $3)
           RETURNING id, email, referral_code`,
          [email, passwordHash, code]
        );
        account = result.rows[0];
        created = true;
        break;
      } catch (e) {
        if (e.code !== "23505") throw e;
      }
    }

    if (!created) throw new Error("Không tạo được mã giới thiệu. Vui lòng thử lại.");

    await client.query("DELETE FROM affiliate_otps WHERE email=$1", [email]);
    await client.query("COMMIT");

    const token = await createSession(account.id);

    res.json({
      message: "Tạo tài khoản thành công.",
      token,
      account: {
        email: account.email,
        referralCode: account.referral_code
      }
    });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: e.message || "Không đăng ký được." });
  } finally {
    client.release();
  }
});

// Đăng nhập tài khoản hoa hồng
app.post("/api/affiliate/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    const result = await pool.query(
      "SELECT id, email, password_hash, referral_code FROM affiliate_accounts WHERE email=$1",
      [email]
    );

    if (!result.rowCount || !checkPassword(password, result.rows[0].password_hash)) {
      return res.status(401).json({
        error: "Email hoặc mật khẩu không đúng."
      });
    }

    const account = result.rows[0];
    const token = await createSession(account.id);

    res.json({
      token,
      account: {
        email: account.email,
        referralCode: account.referral_code
      }
    });
  } catch (e) {
    res.status(500).json({ error: "Không đăng nhập được." });
  }
});

// Thông tin và thống kê tài khoản hoa hồng
app.get("/api/affiliate/me", async (req, res) => {
  try {
    const account = await getAffiliate(req);
    if (!account) {
      return res.status(401).json({ error: "Phiên đăng nhập đã hết hạn." });
    }

    const result = await pool.query(
      `SELECT
        a.email,
        a.referral_code,
        a.balance,
        a.total_earned,
        (SELECT COUNT(*) FROM referral_visits v
         WHERE v.referral_code=a.referral_code) AS visits,
        (SELECT COUNT(*) FROM orders o
         WHERE o.referral_account_id=a.id) AS referred_orders,
        (SELECT COUNT(*) FROM orders o
         WHERE o.referral_account_id=a.id AND o.status='confirmed') AS confirmed_orders,
        (SELECT COUNT(*) FROM referral_commissions c
         WHERE c.affiliate_account_id=a.id) AS commission_orders
       FROM affiliate_accounts a WHERE a.id=$1`,
      [account.id]
    );

    const history = await pool.query(
      `SELECT c.amount, c.created_at, o.order_code
       FROM referral_commissions c
       JOIN orders o ON o.id=c.order_id
       WHERE c.affiliate_account_id=$1
       ORDER BY c.created_at DESC LIMIT 30`,
      [account.id]
    );

    res.set("Cache-Control", "no-store");
    res.json({
      ...result.rows[0],
      history: history.rows
    });
  } catch (e) {
    res.status(500).json({ error: "Không tải được thống kê." });
  }
});

// Đăng xuất
app.post("/api/affiliate/logout", async (req, res) => {
  const header = req.get("Authorization") || "";
  const match = header.match(/^Bearer ([a-f0-9]{64})$/i);

  if (match) {
    await pool.query(
      "DELETE FROM affiliate_sessions WHERE token_hash=$1",
      [hash(match[1])]
    );
  }

  res.json({ ok: true });
});

// Ghi nhận lượt truy cập link giới thiệu
app.post("/api/referral/visit", async (req, res) => {
  try {
    const code = cleanText(req.body.referralCode, 20).toUpperCase();
    const visitorId = cleanText(req.body.visitorId, 80);

    if (!code || !/^[A-F0-9]{10}$/.test(code) || !/^[A-Za-z0-9_-]{10,80}$/.test(visitorId)) {
      return res.status(400).json({ error: "Thông tin giới thiệu không hợp lệ." });
    }

    const account = await pool.query(
      "SELECT id FROM affiliate_accounts WHERE referral_code=$1",
      [code]
    );

    if (!account.rowCount) {
      return res.status(404).json({ error: "Không tìm thấy mã giới thiệu." });
    }

    await pool.query(
      `INSERT INTO referral_visits(referral_code, visitor_id)
       VALUES($1, $2) ON CONFLICT(referral_code, visitor_id) DO NOTHING`,
      [code, visitorId]
    );

    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: "Không ghi nhận được lượt truy cập." });
  }
});

// Nhận đơn hàng
app.post("/api/orders", async (req, res) => {
  try {
    const schoolRoom = cleanText(req.body.schoolRoom, 40);
    const phone = cleanText(req.body.phone, 20);
    const adminNote = cleanText(req.body.adminNote, 500);

    if (!schoolRoom) {
      return res.status(400).json({ error: "Vui lòng nhập số phòng học." });
    }

    if (!/^[0-9+(). -]{8,20}$/.test(phone)) {
      return res.status(400).json({ error: "Số điện thoại chưa hợp lệ." });
    }

    const { items, total } = calculateItems(req.body.items);

    let referralCode = cleanText(req.body.referralCode, 20).toUpperCase();
    let referralAccountId = null;

    if (/^[A-F0-9]{10}$/.test(referralCode)) {
      const ref = await pool.query(
        "SELECT id FROM affiliate_accounts WHERE referral_code=$1",
        [referralCode]
      );

      if (ref.rowCount) referralAccountId = ref.rows[0].id;
      else referralCode = "";
    } else {
      referralCode = "";
    }

    const orderingAffiliate = await getAffiliate(req);

    // Không tự nhận hoa hồng từ đơn hàng của chính tài khoản đang đăng nhập.
    if (orderingAffiliate && referralAccountId &&
        String(orderingAffiliate.id) === String(referralAccountId)) {
      referralAccountId = null;
      referralCode = "";
    }

    const orderCode = crypto.randomBytes(4).toString("hex").toUpperCase();

    const inserted = await pool.query(
      `INSERT INTO orders(
        order_code, items, total, school_room, phone,
        admin_note, referral_code, referral_account_id
      )
      VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
      [
        orderCode,
        JSON.stringify(items),
        total,
        schoolRoom,
        phone,
        adminNote,
        referralCode || null,
        referralAccountId
      ]
    );

    const order = {
      id: inserted.rows[0].id,
      order_code: orderCode,
      items,
      total,
      school_room: schoolRoom,
      phone,
      admin_note: adminNote,
      referral_code: referralCode
    };

    try {
      const msg = await telegram("sendMessage", {
        chat_id: CHAT_ID,
        text: formatOrder(order),
        reply_markup: {
          inline_keyboard: [[
            {
              text: "✅ XÁC NHẬN ĐƠN",
              callback_data: `confirm:${order.id}`
            }
          ]]
        }
      });

      await telegram("answerCallbackQuery", {
        callback_query_id: cb.id,
        text: "Đơn này đã được xử lý hoặc không tồn tại."
      });
    }
  } catch (e) {
    console.error("Webhook callback error:", e.message);
  }
});

// Thiết lập webhook
app.get("/setup-webhook", async (req, res) => {
  if (!req.query.key || req.query.key !== WEBHOOK_SETUP_KEY) {
    return res.status(403).send("Forbidden");
  }

  try {
    const base = `https://${req.get("host")}`;

    await telegram("setWebhook", {
      url: `${base}/telegram/webhook/${WEBHOOK_SECRET}`,
      secret_token: WEBHOOK_SECRET,
      allowed_updates: ["callback_query"]
    });

    res.send("Đã kết nối webhook Telegram thành công. Bạn có thể đóng trang này.");
  } catch (e) {
    res.status(500).send("Thiết lập webhook thất bại: " + e.message);
  }
});

app.get("/health", (_req, res) => res.json({ ok: true }));

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Banh Mi Dy website listening on ${PORT}`);
    });
  })
  .catch(e => {
    console.error("Database initialization failed:", e.message);
    process.exit(1);
  });
