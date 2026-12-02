
const express = require("express");
const crypto = require("crypto");
const path = require("path");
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
    ADD COLUMN IF NOT EXISTS phone TEXT NOT NULL DEFAULT ''
  `);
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

function cleanText(value, max = 80) {
  return String(value || "")
    .replace(/[<>]/g, "")
    .trim()
    .slice(0, max);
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

    result.push({
      name,
      kind,
      qty,
      unitPrice,
      lineTotal
    });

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
    "",
    "⏳ Trạng thái: Chờ xác nhận"
  ].join("\n");
}

// Telegram webhook
app.post(`/telegram/webhook/${WEBHOOK_SECRET}`, async (req, res) => {
  if (req.get("X-Telegram-Bot-Api-Secret-Token") !== WEBHOOK_SECRET) {
    return res.sendStatus(403);
  }

  res.sendStatus(200);

  try {
    const cb = req.body && req.body.callback_query;
    if (!cb || !cb.data || !cb.data.startsWith("confirm:")) return;

    if (ADMIN_ID && String(cb.from.id) !== String(ADMIN_ID)) {
      await telegram("answerCallbackQuery", {
        callback_query_id: cb.id,
        text: "Bạn không có quyền xác nhận đơn này."
      });
      return;
    }

    const id = Number(cb.data.split(":")[1]);
    if (!Number.isSafeInteger(id)) return;

    const result = await pool.query(
      "UPDATE orders SET status='confirmed' WHERE id=$1 AND status='pending' RETURNING order_code",
      [id]
    );

    if (result.rowCount) {
      await telegram("answerCallbackQuery", {
        callback_query_id: cb.id,
        text: "Đã xác nhận đơn hàng!"
      });

      await telegram("editMessageReplyMarkup", {
        chat_id: cb.message.chat.id,
        message_id: cb.message.message_id,
        reply_markup: { inline_keyboard: [] }
      });

      await telegram("sendMessage", {
        chat_id: cb.message.chat.id,
        text: `✅ Đã xác nhận đơn #${result.rows[0].order_code}. Khách sẽ thấy thông báo trên website.`
      });
    } else {
      await telegram("answerCallbackQuery", {
        callback_query_id: cb.id,
        text: "Đơn này đã được xử lý hoặc không tồn tại."
      });
    }
  } catch (e) {
    console.error("Webhook callback error:", e.message);
  }
});

// Nhận đơn hàng
app.post("/api/orders", async (req, res) => {
  try {
    const schoolRoom = cleanText(req.body.schoolRoom, 40);
    const phone = cleanText(req.body.phone, 20);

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

    const { items, total } = calculateItems(req.body.items);
    const orderCode = crypto.randomBytes(3).toString("hex").toUpperCase();

    const inserted = await pool.query(
      `INSERT INTO orders(order_code, items, total, school_room, phone)
       VALUES($1, $2, $3, $4, $5) RETURNING id`,
      [orderCode, JSON.stringify(items), total, schoolRoom, phone]
    );

    const order = {
      id: inserted.rows[0].id,
      order_code: orderCode,
      items,
      total,
      school_room: schoolRoom,
      phone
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

      await pool.query(
        "UPDATE orders SET telegram_message_id=$1 WHERE id=$2",
        [msg.message_id, order.id]
      );
    } catch (e) {
      await pool.query(
        "UPDATE orders SET status='notification_failed' WHERE id=$1",
        [order.id]
      );

      console.error("Telegram send failed:", e.message);
      return res.status(502).json({
        error: "Chưa gửi được thông báo đơn hàng. Vui lòng thử lại."
      });
    }

    res.json({
      orderId: order.id,
      orderCode,
      status: "pending",
      total
    });
  } catch (e) {
    console.error("Create order error:", e.message);
    res.status(400).json({
      error: e.message || "Không tạo được đơn hàng."
    });
  }
});

// Kiểm tra trạng thái đơn
app.get("/api/orders/:id/status", async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isSafeInteger(id)) {
    return res.status(400).json({
      error: "Mã đơn không hợp lệ."
    });
  }

  try {
    const r = await pool.query(
      "SELECT order_code, status FROM orders WHERE id=$1",
      [id]
    );

    if (!r.rowCount) {
      return res.status(404).json({
        error: "Không tìm thấy đơn."
      });
    }

    res.set("Cache-Control", "no-store");
    res.json({
      orderCode: r.rows[0].order_code,
      status: r.rows[0].status
    });
  } catch (e) {
    res.status(500).json({
      error: "Lỗi kiểm tra trạng thái."
    });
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
