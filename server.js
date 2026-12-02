const express = require("express");
const crypto = require("crypto");
const path = require("path");
const { Pool } = require("pg");

const app = express();

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(express.json({ limit: "100kb" }));

const PORT = process.env.PORT || 3000;

const BOT_TOKEN = process.env.BOT_TOKEN;
const TELEGRAM_CHAT_ID = process.env.TELEGRAM_CHAT_ID;
const ADMIN_TELEGRAM_ID = process.env.ADMIN_TELEGRAM_ID;
const DATABASE_URL = process.env.DATABASE_URL;
const WEBHOOK_SETUP_KEY = process.env.WEBHOOK_SETUP_KEY;
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;

if (!DATABASE_URL) {
  throw new Error("Thiếu DATABASE_URL");
}

if (!BOT_TOKEN || !TELEGRAM_CHAT_ID || !ADMIN_TELEGRAM_ID) {
  throw new Error("Thiếu cấu hình Telegram trong Environment");
}

if (!/^\d+$/.test(ADMIN_TELEGRAM_ID)) {
  throw new Error("ADMIN_TELEGRAM_ID phải là số");
}

if (
  !WEBHOOK_SECRET ||
  !/^[A-Za-z0-9_-]{16,128}$/.test(WEBHOOK_SECRET)
) {
  throw new Error("WEBHOOK_SECRET phải dài 16-128 ký tự");
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: true },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const sessions = new Map();
const rateLimits = new Map();

const SESSION_COOKIE = "bmdy_session";
const SESSION_MAX_AGE = 7 * 24 * 60 * 60 * 1000;

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("hex");
}

function sha256(value) {
  return crypto
    .createHash("sha256")
    .update(String(value))
    .digest("hex");
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ""));
  const right = Buffer.from(String(b || ""));

  return (
    left.length === right.length &&
    crypto.timingSafeEqual(left, right)
  );
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  const cookies = {};

  for (const part of header.split(";")) {
    const index = part.indexOf("=");

    if (index < 0) continue;

    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();

    try {
      cookies[key] = decodeURIComponent(value);
    } catch {
      cookies[key] = "";
    }
  }

  return cookies;
}

function setSessionCookie(res, token) {
  res.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${Math.floor(SESSION_MAX_AGE / 1000)}`
  );
}

function clearSessionCookie(res) {
  res.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
  );
}

function createSession(userId) {
  const token = randomToken();
  const tokenHash = sha256(token);

  sessions.set(tokenHash, {
    userId,
    expiresAt: Date.now() + SESSION_MAX_AGE
  });

  return token;
}

function getSession(req) {
  const token = parseCookies(req)[SESSION_COOKIE];

  if (!token) return null;

  const tokenHash = sha256(token);
  const session = sessions.get(tokenHash);

  if (!session) return null;

  if (session.expiresAt < Date.now()) {
    sessions.delete(tokenHash);
    return null;
  }

  return {
    userId: session.userId,
    tokenHash
  };
}

function destroySession(req) {
  const token = parseCookies(req)[SESSION_COOKIE];

  if (token) {
    sessions.delete(sha256(token));
  }
}

function rateLimit(key, max = 10, windowMs = 60000) {
  const now = Date.now();
  const current = rateLimits.get(key);

  if (!current || now > current.resetAt) {
    rateLimits.set(key, {
      count: 1,
      resetAt: now + windowMs
    });

    return true;
  }

  current.count++;

  return current.count <= max;
}

function clientIp(req) {
  return req.ip || req.socket.remoteAddress || "unknown";
}

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader(
    "Referrer-Policy",
    "strict-origin-when-cross-origin"
  );
  res.setHeader(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=()"
  );
  res.setHeader("Cache-Control", "no-store");

  if (
    req.method === "POST" &&
    req.path.startsWith("/api/")
  ) {
    const origin = req.headers.origin;

    if (origin) {
      try {
        if (new URL(origin).host !== req.headers.host) {
          return res.status(403).json({
            error: "Origin không hợp lệ"
          });
        }
      } catch {
        return res.status(403).json({
          error: "Origin không hợp lệ"
        });
      }
    }
  }

  next();
});

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: "Banh Mi Dy"
  });
});

function hashPassword(password) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16).toString("hex");

    crypto.scrypt(password, salt, 64, (error, derivedKey) => {
      if (error) return reject(error);

      resolve(
        `${salt}:${derivedKey.toString("hex")}`
      );
    });
  });
}

function verifyPassword(password, storedHash) {
  return new Promise((resolve, reject) => {
    const [salt, originalHash] =
      String(storedHash || "").split(":");

    if (!salt || !originalHash) {
      return resolve(false);
    }

    crypto.scrypt(password, salt, 64, (error, derivedKey) => {
      if (error) return reject(error);

      resolve(
        safeEqual(
          derivedKey.toString("hex"),
          originalHash
        )
      );
    });
  });
}

function validUsername(username) {
  return /^[a-zA-Z0-9_]{4,30}$/.test(username);
}

function validRoom(room, area) {
  if (area === "A") return /^A[1-6]\.[1-9]$/.test(room);
  if (area === "B") return /^B[1-5]\.1$/.test(room);
  if (area === "C") return /^C[1-3]\.1$/.test(room);

  return false;
}

function validReferralCode(code) {
  return /^[A-F0-9]{10}(?:[A-F0-9]{6})?$/.test(
    String(code || "").toUpperCase()
  );
}

function calculateOrderTotal(items, area) {
  let total = 0;
  let customCount = 0;

  for (const item of items) {
    const qty = Number(item.qty);

    if (!Number.isInteger(qty) || qty < 1 || qty > 20) {
      throw new Error("Số lượng món không hợp lệ");
    }

    if (
      typeof item.name !== "string" ||
      !item.name.trim() ||
      item.name.length > 60
    ) {
      throw new Error("Tên món không hợp lệ");
    }

    if (item.kind === "regular") {
      total += qty * 19000;
    } else if (item.kind === "breakfast") {
      total += qty * 16000;
    } else if (
      item.kind === "customBread" ||
      item.kind === "customDrink"
    ) {
      customCount += qty;

      const basePrice =
        item.kind === "customBread"
          ? (
              area === "A"
                ? 12000
                : area === "B"
                  ? 14000
                  : 14500
            )
          : (
              area === "A"
                ? 15000
                : area === "B"
                  ? 13000
                  : 13500
            );

      total += qty * basePrice;
    } else {
      throw new Error("Loại món không hợp lệ");
    }
  }

  if (customCount > 0 && area !== "C") {
    total += customCount * (
      customCount === 1 ? 1000 : 500
    );
  }

  if (total % 1000 === 500) {
    total -= 500;
  }

  return total;
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY,
      order_code TEXT UNIQUE NOT NULL,
      items JSONB NOT NULL,
      total INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      telegram_message_id BIGINT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      school_room TEXT,
      phone TEXT
    )
  `);

  await pool.query(`
    ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS school_room TEXT
  `);

  await pool.query(`
    ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS phone TEXT
  `);

  await pool.query(`
    ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS referral_code TEXT
  `);

  await pool.query(`
    ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS admin_note TEXT
  `);

  await pool.query(`
    ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS area TEXT
  `);

  await pool.query(`
    ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS status_token_hash TEXT
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS affiliates (
      id BIGSERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      referral_code TEXT UNIQUE NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      note TEXT,
      balance INTEGER NOT NULL DEFAULT 0,
      total_earned INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS referral_visits (
      id BIGSERIAL PRIMARY KEY,
      referral_code TEXT NOT NULL,
      visitor_hash TEXT NOT NULL,
      visit_date DATE NOT NULL DEFAULT CURRENT_DATE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(referral_code, visitor_hash, visit_date)
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS affiliate_commissions (
      id BIGSERIAL PRIMARY KEY,
      affiliate_id BIGINT NOT NULL REFERENCES affiliates(id),
      order_id BIGINT NOT NULL UNIQUE REFERENCES orders(id),
      amount INTEGER NOT NULL DEFAULT 1000,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS affiliate_history (
      id BIGSERIAL PRIMARY KEY,
      affiliate_id BIGINT NOT NULL REFERENCES affiliates(id),
      amount INTEGER NOT NULL,
      description TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
}

async function telegram(method, body) {
  const response = await fetch(
    `https://api.telegram.org/bot${BOT_TOKEN}/${method}`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(body)
    }
  );

  const data = await response.json();

  if (!data.ok) {
    throw new Error(
      data.description || "Telegram API error"
    );
  }

  return data.result;
}

function escapeTelegram(value) {
  return String(value || "").replace(/[&<>]/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;"
  })[char]);
}

function vietnamTimeParts() {
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Ho_Chi_Minh",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23"
  }).formatToParts(new Date());

  const get = type =>
    Number(parts.find(part => part.type === type).value);

  return {
    hour: get("hour"),
    minute: get("minute"),
    second: get("second")
  };
}

// Đồ ăn sáng chỉ bị khóa từ 06:10 đến trước 16:30.
// Ngoài khung giờ này, đồ ăn sáng được đặt bình thường.
function breakfastOrderingAllowed() {
  const { hour, minute } = vietnamTimeParts();
  const time = hour * 60 + minute;

  return time < 370 || time >= 990;
}

// Bánh mì luôn được đặt 24/7.
function breadOrderingAllowed() {
  return true;
}

// Trả trạng thái giờ từ máy chủ để giao diện đồng bộ.
app.get("/api/ordering-status", (req, res) => {
  const { hour, minute, second } = vietnamTimeParts();

  res.setHeader("Cache-Control", "no-store");

  res.json({
    allowed: true,
    breadAllowed: breadOrderingAllowed(),
    breakfastAllowed: breakfastOrderingAllowed(),
    hour,
    minute,
    second,
    time:
      `${String(hour).padStart(2, "0")}:` +
      `${String(minute).padStart(2, "0")}:` +
      `${String(second).padStart(2, "0")}`
  });
});

function requireAffiliate(req, res, next) {
  const session = getSession(req);

  if (!session) {
    return res.status(401).json({
      error: "Vui lòng đăng nhập lại"
    });
  }

  req.affiliateUserId = session.userId;
  next();
}

app.post("/api/affiliate/register", async (req, res) => {
  try {
    if (!rateLimit(`register:${clientIp(req)}`, 5, 10 * 60 * 1000)) {
      return res.status(429).json({
        error: "Bạn đăng ký quá nhiều lần. Hãy thử lại sau."
      });
    }

    const {
      username,
      password,
      confirmPassword,
      note
    } = req.body || {};

    if (!validUsername(username)) {
      return res.status(400).json({
        error: "Tên đăng nhập phải dài 4-30 ký tự, chỉ gồm chữ, số và dấu gạch dưới."
      });
    }

    if (
      typeof password !== "string" ||
      password.length < 8 ||
      password.length > 128
    ) {
      return res.status(400).json({
        error: "Mật khẩu phải có ít nhất 8 ký tự."
      });
    }

    if (password !== confirmPassword) {
      return res.status(400).json({
        error: "Mật khẩu nhập lại không khớp."
      });
    }

    const passwordHash = await hashPassword(password);
    const referralCode = randomToken(8).toUpperCase();

    await pool.query(
      `INSERT INTO affiliates
       (username, password_hash, referral_code, note)
       VALUES ($1, $2, $3, $4)`,
      [
        username,
        passwordHash,
        referralCode,
        typeof note === "string" ? note.slice(0, 300) : ""
      ]
    );

    await telegram("sendMessage", {
      chat_id: ADMIN_TELEGRAM_ID,
      text:
        `🌟 <b>YÊU CẦU ĐĂNG KÝ HOA HỒNG</b>\n\n` +
        `Tên tài khoản: <b>${escapeTelegram(username)}</b>\n` +
        `Ghi chú: ${escapeTelegram(note || "Không có")}`,
      parse_mode: "HTML",
      reply_markup: {
        inline_keyboard: [[
          {
            text: "✅ Duyệt",
            callback_data: `approve_aff_${referralCode}`
          },
          {
            text: "❌ Từ chối",
            callback_data: `reject_aff_${referralCode}`
          }
        ]]
      }
    });

    res.json({
      ok: true,
      message: "Đã gửi yêu cầu đăng ký. Vui lòng chờ admin duyệt."
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "Tên đăng nhập đã tồn tại."
      });
    }

    console.error("Register error:", error);

    res.status(500).json({
      error: "Không thể đăng ký lúc này."
    });
  }
});

app.post("/api/affiliate/login", async (req, res) => {
  try {
    if (!rateLimit(`login:${clientIp(req)}`, 8, 5 * 60 * 1000)) {
      return res.status(429).json({
        error: "Bạn đăng nhập quá nhiều lần. Thử lại sau."
      });
    }

    const { username, password } = req.body || {};

    if (
      typeof username !== "string" ||
      typeof password !== "string"
    ) {
      return res.status(400).json({
        error: "Thông tin đăng nhập không hợp lệ."
      });
    }

    const result = await pool.query(
      `SELECT id, username, password_hash, referral_code, status
       FROM affiliates
       WHERE username = $1`,
      [username]
    );

    const account = result.rows[0];

    if (
      !account ||
      !(await verifyPassword(password, account.password_hash))
    ) {
      return res.status(401).json({
        error: "Tên đăng nhập hoặc mật khẩu không đúng."
      });
    }

    if (account.status !== "approved") {
      return res.status(403).json({
        error: "Tài khoản chưa được admin duyệt."
      });
    }

    const token = createSession(account.id);
    setSessionCookie(res, token);

    res.json({
      ok: true,
      account: {
        username: account.username,
        referralCode: account.referral_code
      }
    });
  } catch (error) {
    console.error("Login error:", error);

    res.status(500).json({
      error: "Không thể đăng nhập lúc này."
    });
  }
});

app.get(
  "/api/affiliate/me",
  requireAffiliate,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, username, referral_code, balance, total_earned
         FROM affiliates
         WHERE id = $1 AND status = 'approved'`,
        [req.affiliateUserId]
      );

      const account = result.rows[0];

      if (!account) {
        return res.status(401).json({
          error: "Tài khoản không còn hoạt động."
        });
      }

      const visits = await pool.query(
        `SELECT COUNT(*)::int AS count
         FROM referral_visits
         WHERE referral_code = $1`,
        [account.referral_code]
      );

      const referred = await pool.query(
        `SELECT COUNT(*)::int AS count
         FROM orders
         WHERE referral_code = $1`,
        [account.referral_code]
      );

      const confirmed = await pool.query(
        `SELECT COUNT(*)::int AS count
         FROM affiliate_commissions
         WHERE affiliate_id = $1`,
        [account.id]
      );

      const history = await pool.query(
        `SELECT amount, description, created_at
         FROM affiliate_history
         WHERE affiliate_id = $1
         ORDER BY id DESC
         LIMIT 30`,
        [account.id]
      );

      res.json({
        username: account.username,
        referral_code: account.referral_code,
        balance: account.balance,
        total_earned: account.total_earned,
        visits: visits.rows[0].count,
        referred_orders: referred.rows[0].count,
        confirmed_orders: confirmed.rows[0].count,
        history: history.rows
      });
    } catch (error) {
      console.error("Affiliate profile error:", error);

      res.status(500).json({
        error: "Không tải được tài khoản."
      });
    }
  }
);

app.post("/api/affiliate/logout", (req, res) => {
  destroySession(req);
  clearSessionCookie(res);

  res.json({ ok: true });
});

app.post("/api/referral/visit", async (req, res) => {
  try {
    const code = String(
      req.body?.referralCode || ""
    ).toUpperCase();

    if (!validReferralCode(code)) {
      return res.status(400).json({
        error: "Mã giới thiệu không hợp lệ."
      });
    }

    const account = await pool.query(
      `SELECT id
       FROM affiliates
       WHERE referral_code = $1 AND status = 'approved'`,
      [code]
    );

    if (!account.rows.length) {
      return res.status(404).json({
        error: "Không tìm thấy mã giới thiệu."
      });
    }

    const visitorHash = sha256(`${clientIp(req)}:${code}`);

    await pool.query(
      `INSERT INTO referral_visits
       (referral_code, visitor_hash)
       VALUES ($1, $2)
       ON CONFLICT DO NOTHING`,
      [code, visitorHash]
    );

    res.json({ ok: true });
  } catch (error) {
    console.error("Referral visit error:", error);

    res.status(500).json({
      error: "Không ghi nhận được lượt truy cập."
    });
  }
});app.post("/api/orders", async (req, res) => {
  try {
    // Bánh mì không bị giới hạn thời gian.
    // Chỉ kiểm tra giờ nếu đơn có món ăn sáng.

    if (!rateLimit(`order:${clientIp(req)}`, 10, 5 * 60 * 1000)) {
      return res.status(429).json({
        error: "Bạn đặt quá nhiều đơn. Vui lòng thử lại sau."
      });
    }

    const {
      items,
      area,
      schoolRoom,
      phone,
      adminNote,
      referralCode
    } = req.body || {};

    if (!["A", "B", "C"].includes(area)) {
      return res.status(400).json({
        error: "Khu vực không hợp lệ."
      });
    }

    if (
      !validRoom(
        String(schoolRoom || "").toUpperCase(),
        area
      )
    ) {
      return res.status(400).json({
        error: "Phòng học không hợp lệ."
      });
    }

    if (!/^(0|\+84)[0-9]{9,10}$/.test(String(phone || ""))) {
      return res.status(400).json({
        error: "Số điện thoại không hợp lệ."
      });
    }

    if (
      !Array.isArray(items) ||
      items.length === 0 ||
      items.length > 30
    ) {
      return res.status(400).json({
        error: "Giỏ hàng không hợp lệ."
      });
    }

    const totalQty = items.reduce(
      (sum, item) => sum + Number(item.qty || 0),
      0
    );

    if (totalQty > 20) {
      return res.status(400).json({
        error: "Mỗi đơn chỉ được tối đa 20 món."
      });
    }

    // Chỉ khóa đơn có đồ ăn sáng.
    // Bánh mì vẫn nhận đơn 24/7.
    if (
      items.some(item => item.kind === "breakfast") &&
      !breakfastOrderingAllowed()
    ) {
      return res.status(403).json({
        error: "Đồ ăn sáng chỉ nhận đặt ngoài khung giờ 06:10 đến 16:30."
      });
    }

    const cleanItems = items.map(item => ({
      name: String(item.name || "").trim().slice(0, 60),
      kind: String(item.kind || ""),
      qty: Number(item.qty)
    }));

    const total = calculateOrderTotal(cleanItems, area);

    const orderCode =
      "DY" + Date.now().toString().slice(-8);

    const statusToken = randomToken();
    const statusTokenHash = sha256(statusToken);

    let validCode = null;

    if (validReferralCode(referralCode)) {
      const affiliate = await pool.query(
        `SELECT id
         FROM affiliates
         WHERE referral_code = $1 AND status = 'approved'`,
        [String(referralCode).toUpperCase()]
      );

      if (affiliate.rows.length) {
        validCode = String(referralCode).toUpperCase();
      }
    }

    const inserted = await pool.query(
      `INSERT INTO orders
       (
         order_code,
         items,
         total,
         status,
         school_room,
         phone,
         admin_note,
         area,
         status_token_hash,
         referral_code
       )
       VALUES ($1, $2, $3, 'pending', $4, $5, $6, $7, $8, $9)
       RETURNING id`,
      [
        orderCode,
        JSON.stringify(cleanItems),
        total,
        String(schoolRoom).toUpperCase(),
        String(phone),
        String(adminNote || "").slice(0, 500),
        area,
        statusTokenHash,
        validCode
      ]
    );

    const orderId = inserted.rows[0].id;

    const itemText = cleanItems.map(item =>
      `• ${escapeTelegram(item.name)} x${item.qty}`
    ).join("\n");

    const message =
      `🛒 <b>ĐƠN HÀNG MỚI</b>\n\n` +
      `Mã đơn: <b>${orderCode}</b>\n` +
      `Khu: ${area}\n` +
      `Phòng: ${escapeTelegram(schoolRoom)}\n` +
      `SĐT: ${escapeTelegram(phone)}\n\n` +
      `${itemText}\n\n` +
      `Ghi chú: ${escapeTelegram(adminNote || "Không có")}\n` +
      `Tổng tiền: <b>${total.toLocaleString("vi-VN")}đ</b>`;

    let notificationSent = true;

    try {
      const sent = await telegram("sendMessage", {
        chat_id: TELEGRAM_CHAT_ID,
        text: message,
        parse_mode: "HTML",
        reply_markup: {
          inline_keyboard: [[
            {
              text: "✅ Xác nhận đơn",
              callback_data: `confirm_order_${orderId}`
            }
          ]]
        }
      });

      await pool.query(
        `UPDATE orders
         SET telegram_message_id = $1
         WHERE id = $2`,
        [sent.message_id, orderId]
      );
    } catch (telegramError) {
      notificationSent = false;

      console.error(
        "Telegram order notification error:",
        telegramError
      );

      await pool.query(
        `UPDATE orders
         SET status = 'notification_failed'
         WHERE id = $1`,
        [orderId]
      );
    }

    res.json({
      ok: true,
      orderId,
      orderCode,
      total,
      statusToken,
      notificationSent,
      message: notificationSent
        ? "Đặt hàng thành công."
        : "Đơn đã lưu nhưng thông báo cửa hàng gặp lỗi."
    });
  } catch (error) {
    console.error("Create order error:", error);

    res.status(400).json({
      error: error.message || "Không thể tạo đơn hàng."
    });
  }
});

app.get("/api/orders/:id/status", async (req, res) => {
  try {
    const token = req.headers["x-order-token"];

    if (!token || typeof token !== "string") {
      return res.status(401).json({
        error: "Thiếu mã kiểm tra đơn hàng."
      });
    }

    const result = await pool.query(
      `SELECT status, status_token_hash
       FROM orders
       WHERE id = $1`,
      [req.params.id]
    );

    const order = result.rows[0];

    if (
      !order ||
      !safeEqual(
        sha256(token),
        order.status_token_hash || ""
      )
    ) {
      return res.status(404).json({
        error: "Không tìm thấy đơn hàng."
      });
    }

    res.setHeader("Cache-Control", "no-store");

    res.json({
      status: order.status,
      message: order.status === "confirmed"
        ? "Cảm ơn quý khách nhìu ❤️"
        : "Đơn hàng đang được xử lý."
    });
  } catch (error) {
    console.error("Order status error:", error);

    res.status(500).json({
      error: "Không kiểm tra được trạng thái đơn."
    });
  }
});

async function confirmOrder(orderId) {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const result = await client.query(
      `SELECT id, status, referral_code
       FROM orders
       WHERE id = $1
       FOR UPDATE`,
      [orderId]
    );

    const order = result.rows[0];

    if (!order) {
      await client.query("ROLLBACK");
      return false;
    }

    if (order.status === "confirmed") {
      await client.query("COMMIT");
      return true;
    }

    await client.query(
      `UPDATE orders
       SET status = 'confirmed'
       WHERE id = $1`,
      [orderId]
    );

    if (order.referral_code) {
      const affiliateResult = await client.query(
        `SELECT id
         FROM affiliates
         WHERE referral_code = $1
           AND status = 'approved'
         FOR UPDATE`,
        [order.referral_code]
      );

      if (affiliateResult.rows.length) {
        const affiliateId = affiliateResult.rows[0].id;

        const commission = await client.query(
          `INSERT INTO affiliate_commissions
           (affiliate_id, order_id, amount)
           VALUES ($1, $2, 1000)
           ON CONFLICT (order_id) DO NOTHING
           RETURNING id`,
          [affiliateId, orderId]
        );

        if (commission.rows.length) {
          await client.query(
            `UPDATE affiliates
             SET balance = balance + 1000,
                 total_earned = total_earned + 1000
             WHERE id = $1`,
            [affiliateId]
          );

          await client.query(
            `INSERT INTO affiliate_history
             (affiliate_id, amount, description)
             VALUES ($1, 1000, $2)`,
            [
              affiliateId,
              `Hoa hồng đơn hàng #${orderId}`
            ]
          );
        }
      }
    }

    await client.query("COMMIT");
    return true;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

app.post("/telegram/webhook", async (req, res) => {
  try {
    const secret = req.headers[
      "x-telegram-bot-api-secret-token"
    ];

    if (!safeEqual(secret, WEBHOOK_SECRET)) {
      return res.sendStatus(403);
    }

    const callback = req.body?.callback_query;

    if (!callback) {
      return res.sendStatus(200);
    }

    const adminId = String(callback.from?.id || "");

    if (adminId !== ADMIN_TELEGRAM_ID) {
      await telegram("answerCallbackQuery", {
        callback_query_id: callback.id,
        text: "Bạn không có quyền thực hiện thao tác này.",
        show_alert: true
      });

      return res.sendStatus(200);
    }

    const action = String(callback.data || "");

    if (action.startsWith("confirm_order_")) {
      const orderId = action.slice(
        "confirm_order_".length
      );

      if (!/^\d+$/.test(orderId)) {
        return res.sendStatus(200);
      }

      const confirmed = await confirmOrder(orderId);

      await telegram("answerCallbackQuery", {
        callback_query_id: callback.id,
        text: confirmed
          ? "Đã xác nhận đơn hàng."
          : "Không tìm thấy đơn."
      });

      if (confirmed) {
        try {
          await telegram("editMessageReplyMarkup", {
            chat_id: callback.message.chat.id,
            message_id: callback.message.message_id,
            reply_markup: {
              inline_keyboard: []
            }
          });
        } catch (error) {
          console.error(
            "Không cập nhật được nút Telegram:",
            error
          );
        }
      }

      return res.sendStatus(200);
    }

    if (
      action.startsWith("approve_aff_") ||
      action.startsWith("reject_aff_")
    ) {
      const approve = action.startsWith("approve_aff_");

      const code = action.replace(
        approve ? "approve_aff_" : "reject_aff_",
        ""
      );

      if (!validReferralCode(code)) {
        return res.sendStatus(200);
      }

      const status = approve ? "approved" : "rejected";

      const updated = await pool.query(
        `UPDATE affiliates
         SET status = $1
         WHERE referral_code = $2
           AND status = 'pending'
         RETURNING username`,
        [status, code]
      );

      await telegram("answerCallbackQuery", {
        callback_query_id: callback.id,
        text: updated.rows.length
          ? (
              approve
                ? "Đã duyệt tài khoản."
                : "Đã từ chối tài khoản."
            )
          : "Tài khoản không còn ở trạng thái chờ duyệt."
      });

      if (updated.rows.length) {
        try {
          await telegram("editMessageReplyMarkup", {
            chat_id: callback.message.chat.id,
            message_id: callback.message.message_id,
            reply_markup: {
              inline_keyboard: []
            }
          });
        } catch (error) {
          console.error(error);
        }
      }

      return res.sendStatus(200);
    }

    await telegram("answerCallbackQuery", {
      callback_query_id: callback.id
    });

    res.sendStatus(200);
  } catch (error) {
    console.error("Telegram webhook error:", error);
    res.sendStatus(200);
  }
});

app.get("/setup-webhook", async (req, res) => {
  try {
    if (
      !WEBHOOK_SETUP_KEY ||
      !safeEqual(req.query.key, WEBHOOK_SETUP_KEY)
    ) {
      return res.status(403).send("Không có quyền.");
    }

    const baseUrl = `${req.protocol}://${req.get("host")}`;

    const result = await telegram("setWebhook", {
      url: `${baseUrl}/telegram/webhook`,
      secret_token: WEBHOOK_SECRET,
      allowed_updates: ["callback_query"]
    });

    res.json({
      ok: true,
      webhook: result
    });
  } catch (error) {
    console.error("Webhook setup error:", error);

    res.status(500).json({
      error: "Không cài được webhook."
    });
  }
});

async function start() {
  await initDb();

  app.listen(PORT, () => {
    console.log(
      `Bánh Mì Dy đang chạy tại cổng ${PORT}`
    );
  });
}

start().catch(error => {
  console.error("Không khởi động được server:", error);
  process.exit(1);
});