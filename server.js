const express = require("express");
const crypto = require("crypto");
const path = require("path");
const { Pool } = require("pg");

const app = express();
app.use(express.json({ limit: "100kb" }));

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

const PORT = process.env.PORT || 3000;
const BOT_TOKEN = process.env.BOT_TOKEN;
const CHAT_ID = process.env.TELEGRAM_CHAT_ID || "-5530401819";
const ADMIN_ID = process.env.ADMIN_TELEGRAM_ID || "";
const DATABASE_URL = process.env.DATABASE_URL;
const WEBHOOK_SETUP_KEY = process.env.WEBHOOK_SETUP_KEY;
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;

const COMMISSION = 1000;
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

function validPassword(value) {
  return typeof value === "string" &&
    value.length >= 8 &&
    value.length <= 100;
}

function validUsername(value) {
  return /^[A-Za-z0-9_]{4,20}$/.test(value);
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

  await pool.query(
    `INSERT INTO affiliate_sessions(token_hash, account_id, expires_at)
     VALUES($1, $2, NOW() + INTERVAL '${SESSION_DAYS} days')`,
    [hash(token), accountId]
  );

  return token;
}

async function getAffiliate(req) {
  const header = req.get("Authorization") || "";
  const match = header.match(/^Bearer ([a-f0-9]{64})$/i);

  if (!match) return null;

  const result = await pool.query(
    `SELECT a.id, a.username, a.referral_code
     FROM affiliate_sessions s
     JOIN affiliate_accounts a ON a.id = s.account_id
     WHERE s.token_hash = $1
       AND s.expires_at > NOW()
       AND a.approved = TRUE`,
    [hash(match[1])]
  );

  return result.rows[0] || null;
}

async function telegram(method, body) {
  const response = await fetch(
    `https://api.telegram.org/bot${BOT_TOKEN}/${method}`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body)
    }
  );

  const data = await response.json();

  if (!data.ok) {
    throw new Error(data.description || "Telegram API error");
  }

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
    ADD COLUMN IF NOT EXISTS referral_account_id BIGINT,
    ADD COLUMN IF NOT EXISTS location_area TEXT NOT NULL DEFAULT 'Khu A'
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS affiliate_accounts (
      id BIGSERIAL PRIMARY KEY,
      username TEXT UNIQUE,
      email TEXT UNIQUE,
      password_hash TEXT NOT NULL,
      referral_code TEXT NOT NULL UNIQUE,
      balance INTEGER NOT NULL DEFAULT 0,
      total_earned INTEGER NOT NULL DEFAULT 0,
      approved BOOLEAN NOT NULL DEFAULT FALSE,
      admin_note TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    ALTER TABLE affiliate_accounts
    ADD COLUMN IF NOT EXISTS username TEXT,
    ADD COLUMN IF NOT EXISTS approved BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS admin_note TEXT NOT NULL DEFAULT ''
  `);

  // Cho phép tài khoản cũ có email NULL khi chuyển sang đăng nhập bằng username.
  await pool.query(`
    ALTER TABLE affiliate_accounts
    ALTER COLUMN email DROP NOT NULL
  `).catch(() => {});

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS affiliate_username_unique
    ON affiliate_accounts(username)
    WHERE username IS NOT NULL
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS affiliate_sessions (
      token_hash TEXT PRIMARY KEY,
      account_id BIGINT NOT NULL
        REFERENCES affiliate_accounts(id) ON DELETE CASCADE,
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
      affiliate_account_id BIGINT NOT NULL
        REFERENCES affiliate_accounts(id),
      amount INTEGER NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS orders_referral_account_idx
    ON orders(referral_account_id)
  `);
}

// TÍNH GIÁ ĐƠN HÀNG
function calculateItems(input, area) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 30) {
    throw new Error("Giỏ hàng không hợp lệ.");
  }

  if (!["Khu A", "Khu B", "Khu C"].includes(area)) {
    throw new Error("Khu vực nhận hàng không hợp lệ.");
  }

  let customCount = 0;
  let breadCount = 0;

  for (const item of input) {
    const qty = Number(item.qty);
    const kind = String(item.kind || "");

    if (!Number.isInteger(qty) || qty < 1 || qty > 20) {
      throw new Error("Số lượng món không hợp lệ.");
    }

    if (kind === "custom_bread" || kind === "custom_drink") {
      customCount += qty;
    }

    if (
      kind === "regular" ||
      kind === "custom_bread" ||
      (kind === "breakfast" && String(item.name || "").includes("Bánh mì"))
    ) {
      breadCount += qty;
    }
  }

  if (breadCount > 20) {
    throw new Error("Mỗi đơn chỉ được đặt tối đa 20 ổ bánh mì.");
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
      if (area === "Khu B") {
        unitPrice = 18000;
        lineTotal = qty * unitPrice;
      } else {
        unitPrice = 20000;
        lineTotal = 20000 + Math.max(0, qty - 1) * 18500;
      }
    } else if (kind === "breakfast" && BREAKFAST.includes(name)) {
      if (!breakfastOpen()) {
        throw new Error("Menu ăn sáng chỉ nhận đơn từ 05:00 đến 06:10.");
      }

      unitPrice = 16000;
      lineTotal = qty * unitPrice;
    } else if (kind === "custom_bread") {
      let basePrice;

      if (area === "Khu A") basePrice = 12000;
      else if (area === "Khu B") basePrice = 14000;
      else basePrice = 14500;

      const extra = customCount === 1 ? 1000 : 500;
      unitPrice = basePrice + extra;
      lineTotal = qty * unitPrice;
    } else if (kind === "custom_drink") {
      let basePrice;

      if (area === "Khu A") basePrice = 15000;
      else if (area === "Khu B") basePrice = 13000;
      else basePrice = 13500;

      const extra = customCount === 1 ? 1000 : 500;
      unitPrice = basePrice + extra;
      lineTotal = qty * unitPrice;
    } else {
      throw new Error("Có món không hợp lệ trong đơn hàng.");
    }

    result.push({ name, kind, qty, unitPrice, lineTotal });
    total += lineTotal;
  }

  // Nếu tổng có đuôi 500đ thì bỏ 500đ.
  if (total % 1000 === 500) {
    total -= 500;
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
    `📍 Khu vực: ${order.location_area}`,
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

// ĐĂNG KÝ TÀI KHOẢN HOA HỒNG
app.post("/api/affiliate/register", async (req, res) => {
  const username = cleanText(req.body.username, 20);
  const password = String(req.body.password || "");
  const confirmPassword = String(req.body.confirmPassword || "");
  const note = cleanText(req.body.note, 300);

  if (!validUsername(username)) {
    return res.status(400).json({
      error: "Tên đăng nhập cần 4–20 ký tự, chỉ gồm chữ, số và dấu gạch dưới."
    });
  }

  if (!validPassword(password)) {
    return res.status(400).json({
      error: "Mật khẩu cần từ 8 đến 100 ký tự."
    });
  }

  if (password !== confirmPassword) {
    return res.status(400).json({
      error: "Mật khẩu xác nhận không khớp."
    });
  }

  try {
    const passwordHash = makePasswordHash(password);
    let account = null;

    for (let i = 0; i < 5; i++) {
      const code = makeReferralCode();

      try {
        const result = await pool.query(
          `INSERT INTO affiliate_accounts
           (username, password_hash, referral_code, admin_note, approved)
           VALUES($1, $2, $3, $4, FALSE)
           RETURNING id, username`,
          [username, passwordHash, code, note]
        );

        account = result.rows[0];
        break;
      } catch (e) {
        if (e.code === "23505") {
          const exists = await pool.query(
            "SELECT id FROM affiliate_accounts WHERE username=$1",
            [username]
          );

          if (exists.rowCount) {
            return res.status(409).json({
              error: "Tên đăng nhập đã được sử dụng."
            });
          }
        } else {
          throw e;
        }
      }
    }

    if (!account) {
      throw new Error("Không tạo được tài khoản. Vui lòng thử lại.");
    }

    let notificationSent = false;

    try {
      await telegram("sendMessage", {
        chat_id: CHAT_ID,
        text: [
          "🆕 YÊU CẦU ĐĂNG KÝ HOA HỒNG",
          "",
          `👤 Tên đăng nhập: ${username}`,
          `📝 Ghi chú: ${note || "Không có"}`,
          "",
          "Hãy chọn xác nhận hoặc từ chối."
        ].join("\n"),
        reply_markup: {
          inline_keyboard: [[
            {
              text: "✅ XÁC NHẬN",
              callback_data: `affiliate_approve:${account.id}`
            },
            {
              text: "❌ TỪ CHỐI",
              callback_data: `affiliate_reject:${account.id}`
            }
          ]]
        }
      });

      notificationSent = true;
    } catch (e) {
      console.error("Affiliate notification error:", e.message);
    }

    res.status(201).json({
      ok: true,
      pending: true,
      notificationSent,
      message: notificationSent
        ? "Đăng ký thành công. Vui lòng chờ admin duyệt tài khoản."
        : "Đã lưu đăng ký nhưng chưa gửi được thông báo cho admin."
    });
  } catch (e) {
    console.error("Affiliate registration error:", e.message);
    res.status(500).json({
      error: e.message || "Không đăng ký được tài khoản."
    });
  }
});

// ĐĂNG NHẬP HOA HỒNG
app.post("/api/affiliate/login", async (req, res) => {
  try {
    const username = cleanText(req.body.username, 20);
    const password = String(req.body.password || "");

    const result = await pool.query(
      `SELECT id, username, password_hash, referral_code, approved
       FROM affiliate_accounts
       WHERE username=$1`,
      [username]
    );

    if (!result.rowCount ||
        !checkPassword(password, result.rows[0].password_hash)) {
      return res.status(401).json({
        error: "Tên đăng nhập hoặc mật khẩu không đúng."
      });
    }

    const account = result.rows[0];

    if (!account.approved) {
      return res.status(403).json({
        error: "Tài khoản đang chờ admin duyệt."
      });
    }

    const token = await createSession(account.id);

    res.json({
      token,
      account: {
        username: account.username,
        referralCode: account.referral_code
      }
    });
  } catch (e) {
    console.error("Affiliate login error:", e.message);
    res.status(500).json({
      error: "Không đăng nhập được."
    });
  }
});

// THỐNG KÊ HOA HỒNG
app.get("/api/affiliate/me", async (req, res) => {
  try {
    const account = await getAffiliate(req);

    if (!account) {
      return res.status(401).json({
        error: "Phiên đăng nhập đã hết hạn hoặc tài khoản chưa được duyệt."
      });
    }

    const result = await pool.query(
      `SELECT
        a.username,
        a.referral_code,
        a.balance,
        a.total_earned,
        (SELECT COUNT(*) FROM referral_visits v
         WHERE v.referral_code=a.referral_code) AS visits,
        (SELECT COUNT(*) FROM orders o
         WHERE o.referral_account_id=a.id) AS referred_orders,
        (SELECT COUNT(*) FROM orders o
         WHERE o.referral_account_id=a.id
           AND o.status='confirmed') AS confirmed_orders
       FROM affiliate_accounts a
       WHERE a.id=$1`,
      [account.id]
    );

    const history = await pool.query(
      `SELECT c.amount, c.created_at, o.order_code
       FROM referral_commissions c
       JOIN orders o ON o.id=c.order_id
       WHERE c.affiliate_account_id=$1
       ORDER BY c.created_at DESC
       LIMIT 30`,
      [account.id]
    );

    res.set("Cache-Control", "no-store");

    res.json({
      ...result.rows[0],
      history: history.rows
    });
  } catch (e) {
    console.error("Affiliate stats error:", e.message);
    res.status(500).json({
      error: "Không tải được thống kê."
    });
  }
});

// ĐĂNG XUẤT
app.post("/api/affiliate/logout", async (req, res) => {
  try {
    const header = req.get("Authorization") || "";
    const match = header.match(/^Bearer ([a-f0-9]{64})$/i);

    if (match) {
      await pool.query(
        "DELETE FROM affiliate_sessions WHERE token_hash=$1",
        [hash(match[1])]
      );
    }

    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({
      error: "Không đăng xuất được."
    });
  }
});

// GHI NHẬN LƯỢT TRUY CẬP LINK GIỚI THIỆU
app.post("/api/referral/visit", async (req, res) => {
  try {
    const code = cleanText(req.body.referralCode, 20).toUpperCase();
    const visitorId = cleanText(req.body.visitorId, 80);

    if (
      !/^[A-F0-9]{10}$/.test(code) ||
      !/^[A-Za-z0-9_-]{10,80}$/.test(visitorId)
    ) {
      return res.status(400).json({
        error: "Thông tin giới thiệu không hợp lệ."
      });
    }

    const account = await pool.query(
      `SELECT id FROM affiliate_accounts
       WHERE referral_code=$1 AND approved=TRUE`,
      [code]
    );

    if (!account.rowCount) {
      return res.status(404).json({
        error: "Không tìm thấy mã giới thiệu."
      });
    }

    await pool.query(
      `INSERT INTO referral_visits(referral_code, visitor_id)
       VALUES($1, $2)
       ON CONFLICT(referral_code, visitor_id) DO NOTHING`,
      [code, visitorId]
    );

    res.json({ ok: true });
  } catch (e) {
    console.error("Referral visit error:", e.message);
    res.status(500).json({
      error: "Không ghi nhận được lượt truy cập."
    });
  }
});

// NHẬN ĐƠN HÀNG
app.post("/api/orders", async (req, res) => {
  try {
    const area = cleanText(req.body.area, 20);
    const schoolRoom = cleanText(req.body.schoolRoom, 40);
    const phone = cleanText(req.body.phone, 20);
    const adminNote = cleanText(req.body.adminNote, 500);

    if (!["Khu A", "Khu B", "Khu C"].includes(area)) {
      return res.status(400).json({
        error: "Vui lòng chọn khu vực nhận hàng."
      });
    }

    if (!schoolRoom) {
      return res.status(400).json({
        error: "Vui lòng nhập số phòng học."
      });
    }

    if (!/^[0-9+(). -]{8,20}$/.test(phone)) {
      return res.status(400).json({
        error: "Số điện thoại chưa hợp lệ."
      });
    }

    const { items, total } = calculateItems(req.body.items, area);

    let referralCode = cleanText(req.body.referralCode, 20).toUpperCase();
    let referralAccountId = null;

    if (/^[A-F0-9]{10}$/.test(referralCode)) {
      const ref = await pool.query(
        `SELECT id FROM affiliate_accounts
         WHERE referral_code=$1 AND approved=TRUE`,
        [referralCode]
      );

      if (ref.rowCount) {
        referralAccountId = ref.rows[0].id;
      } else {
        referralCode = "";
      }
    } else {
      referralCode = "";
    }

    const orderingAffiliate = await getAffiliate(req);

    if (
      orderingAffiliate &&
      referralAccountId &&
      String(orderingAffiliate.id) === String(referralAccountId)
    ) {
      referralAccountId = null;
      referralCode = "";
    }

    const orderCode = crypto.randomBytes(4).toString("hex").toUpperCase();

    const inserted = await pool.query(
      `INSERT INTO orders(
        order_code, items, total, school_room, phone,
        admin_note, referral_code, referral_account_id, location_area
      )
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
      RETURNING id`,
      [
        orderCode,
        JSON.stringify(items),
        total,
        schoolRoom,
        phone,
        adminNote,
        referralCode || null,
        referralAccountId,
        area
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
      referral_code: referralCode,
      location_area: area
    };

    let notificationSent = false;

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

      await pool.query(
        "UPDATE orders SET telegram_message_id=$1 WHERE id=$2",
        [msg.message_id, order.id]
      );

      notificationSent = true;
    } catch (e) {
      console.error("Telegram notification error:", e.message);

      await pool.query(
        "UPDATE orders SET status='notification_failed' WHERE id=$1",
        [order.id]
      );
    }

    res.status(201).json({
      ok: true,
      orderId: order.id,
      orderCode,
      total,
      notificationSent,
      message: notificationSent
        ? "Đặt hàng thành công."
        : "Đơn đã được lưu nhưng chưa gửi được thông báo."
    });
  } catch (e) {
    console.error("Create order error:", e.message);
    res.status(400).json({
      error: e.message || "Không đặt được hàng."
    });
  }
});// KIỂM TRA TRẠNG THÁI ĐƠN
app.get("/api/orders/:id/status", async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isSafeInteger(id) || id < 1) {
      return res.status(400).json({
        error: "Mã đơn không hợp lệ."
      });
    }

    const result = await pool.query(
      "SELECT order_code, status FROM orders WHERE id=$1",
      [id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "Không tìm thấy đơn hàng."
      });
    }

    res.set("Cache-Control", "no-store");

    res.json({
      orderCode: result.rows[0].order_code,
      status: result.rows[0].status,
      message: result.rows[0].status === "confirmed"
        ? "cảm ơn quý khách nhìu❤️"
        : "Đơn hàng đang chờ xác nhận."
    });
  } catch (e) {
    console.error("Order status error:", e.message);
    res.status(500).json({
      error: "Không kiểm tra được trạng thái."
    });
  }
});

// WEBHOOK TELEGRAM
// DUYỆT TÀI KHOẢN VÀ XÁC NHẬN ĐƠN
app.post("/telegram/webhook/:secret", async (req, res) => {
  const headerSecret =
    req.get("X-Telegram-Bot-Api-Secret-Token") || "";

  if (
    req.params.secret !== WEBHOOK_SECRET ||
    headerSecret !== WEBHOOK_SECRET
  ) {
    return res.sendStatus(403);
  }

  // Telegram nhận phản hồi ngay để tránh gửi lại webhook.
  res.sendStatus(200);

  try {
    const cb = req.body.callback_query;
    if (!cb) return;

    // Chỉ admin được thao tác.
    if (!ADMIN_ID || String(cb.from.id) !== String(ADMIN_ID)) {
      await telegram("answerCallbackQuery", {
        callback_query_id: cb.id,
        text: "Bạn không có quyền thực hiện thao tác này.",
        show_alert: true
      });
      return;
    }

    const data = String(cb.data || "");

    // ADMIN DUYỆT TÀI KHOẢN HOA HỒNG
    const approveMatch = data.match(/^affiliate_approve:(\d+)$/);
    const rejectMatch = data.match(/^affiliate_reject:(\d+)$/);

    if (approveMatch || rejectMatch) {
      const accountId = Number(
        (approveMatch || rejectMatch)[1]
      );

      if (approveMatch) {
        const result = await pool.query(
          `UPDATE affiliate_accounts
           SET approved=TRUE
           WHERE id=$1 AND approved=FALSE
           RETURNING username`,
          [accountId]
        );

        if (!result.rowCount) {
          await telegram("answerCallbackQuery", {
            callback_query_id: cb.id,
            text: "Tài khoản không tồn tại hoặc đã được xử lý."
          });
          return;
        }

        await telegram("answerCallbackQuery", {
          callback_query_id: cb.id,
          text: "Đã duyệt tài khoản!"
        });

        if (cb.message) {
          await telegram("editMessageText", {
            chat_id: cb.message.chat.id,
            message_id: cb.message.message_id,
            text: [
              "✅ ĐÃ DUYỆT TÀI KHOẢN HOA HỒNG",
              "",
              `👤 Tên đăng nhập: ${result.rows[0].username}`
            ].join("\n")
          });
        }
      } else {
        const result = await pool.query(
          `DELETE FROM affiliate_accounts
           WHERE id=$1 AND approved=FALSE
           RETURNING username`,
          [accountId]
        );

        if (!result.rowCount) {
          await telegram("answerCallbackQuery", {
            callback_query_id: cb.id,
            text: "Tài khoản không tồn tại hoặc đã được xử lý."
          });
          return;
        }

        await telegram("answerCallbackQuery", {
          callback_query_id: cb.id,
          text: "Đã từ chối đăng ký."
        });

        if (cb.message) {
          await telegram("editMessageText", {
            chat_id: cb.message.chat.id,
            message_id: cb.message.message_id,
            text: [
              "❌ ĐÃ TỪ CHỐI TÀI KHOẢN HOA HỒNG",
              "",
              `👤 Tên đăng nhập: ${result.rows[0].username}`
            ].join("\n")
          });
        }
      }

      return;
    }

    // ADMIN XÁC NHẬN ĐƠN HÀNG
    const match = data.match(/^confirm:(\d+)$/);

    if (!match) {
      await telegram("answerCallbackQuery", {
        callback_query_id: cb.id,
        text: "Yêu cầu không hợp lệ."
      });
      return;
    }

    const orderId = Number(match[1]);
    const client = await pool.connect();

    let order = null;
    let confirmed = false;

    try {
      await client.query("BEGIN");

      const result = await client.query(
        `SELECT id, order_code, status, referral_account_id
         FROM orders
         WHERE id=$1
         FOR UPDATE`,
        [orderId]
      );

      if (result.rowCount) {
        order = result.rows[0];

        if (order.status === "pending") {
          await client.query(
            "UPDATE orders SET status='confirmed' WHERE id=$1",
            [orderId]
          );

          if (order.referral_account_id) {
            const commission = await client.query(
              `INSERT INTO referral_commissions(
                order_id, affiliate_account_id, amount
              )
              VALUES($1,$2,$3)
              ON CONFLICT(order_id) DO NOTHING
              RETURNING id`,
              [
                orderId,
                order.referral_account_id,
                COMMISSION
              ]
            );

            // Chỉ cộng tiền khi hoa hồng vừa được tạo.
            if (commission.rowCount) {
              await client.query(
                `UPDATE affiliate_accounts
                 SET balance=balance+$1,
                     total_earned=total_earned+$1
                 WHERE id=$2`,
                [COMMISSION, order.referral_account_id]
              );
            }
          }

          confirmed = true;
        }
      }

      await client.query("COMMIT");
    } catch (e) {
      await client.query("ROLLBACK");
      throw e;
    } finally {
      client.release();
    }

    if (!order) {
      await telegram("answerCallbackQuery", {
        callback_query_id: cb.id,
        text: "Không tìm thấy đơn hàng."
      });
      return;
    }

    if (!confirmed) {
      await telegram("answerCallbackQuery", {
        callback_query_id: cb.id,
        text: "Đơn này đã được xử lý hoặc không tồn tại."
      });
      return;
    }

    await telegram("answerCallbackQuery", {
      callback_query_id: cb.id,
      text: "Đã xác nhận đơn hàng thành công!"
    });

    if (cb.message) {
      await telegram("editMessageReplyMarkup", {
        chat_id: cb.message.chat.id,
        message_id: cb.message.message_id,
        reply_markup: {
          inline_keyboard: []
        }
      });

      await telegram("sendMessage", {
        chat_id: cb.message.chat.id,
        text: `✅ ĐƠN HÀNG #${order.order_code} ĐÃ ĐƯỢC XÁC NHẬN!`
      });
    }
  } catch (e) {
    console.error("Webhook callback error:", e.message);
  }
});

// THIẾT LẬP WEBHOOK
app.get("/setup-webhook", async (req, res) => {
  if (
    !req.query.key ||
    req.query.key !== WEBHOOK_SETUP_KEY
  ) {
    return res.status(403).send("Forbidden");
  }

  try {
    const base = `https://${req.get("host")}`;

    await telegram("setWebhook", {
      url: `${base}/telegram/webhook/${WEBHOOK_SECRET}`,
      secret_token: WEBHOOK_SECRET,
      allowed_updates: ["callback_query"]
    });

    res.send(
      "Đã kết nối webhook Telegram thành công. Bạn có thể đóng trang này."
    );
  } catch (e) {
    console.error("Setup webhook error:", e.message);
    res.status(500).send(
      "Thiết lập webhook thất bại: " + e.message
    );
  }
});

// KIỂM TRA SERVER
app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

// KHỞI ĐỘNG SERVER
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