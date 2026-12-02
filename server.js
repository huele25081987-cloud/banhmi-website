const express = require("express");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
app.use(express.json({ limit: "100kb" }));
app.get("/", (_req, res) => res.sendFile(require("path").join(__dirname, "index.html")));

const PORT = process.env.PORT || 3000;
const BOT_TOKEN = process.env.BOT_TOKEN;
const CHAT_ID = process.env.TELEGRAM_CHAT_ID || "-5530401819";
const ADMIN_ID = process.env.ADMIN_TELEGRAM_ID || "";
const DATABASE_URL = process.env.DATABASE_URL;
const WEBHOOK_SETUP_KEY = process.env.WEBHOOK_SETUP_KEY;
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;

if (!BOT_TOKEN || !DATABASE_URL || !WEBHOOK_SETUP_KEY || !WEBHOOK_SECRET) {
  console.error("Missing required environment variables: BOT_TOKEN, DATABASE_URL, WEBHOOK_SETUP_KEY, WEBHOOK_SECRET");
  process.exit(1);
}
if (!/^[A-Za-z0-9_-]{16,128}$/.test(WEBHOOK_SECRET)) {
  console.error("WEBHOOK_SECRET must be 16-128 characters: letters, numbers, _ or -");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false }
});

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
}

async function telegram(method, body) {
  const r = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body)
  });
  const data = await r.json();
  if (!data.ok) throw new Error(data.description || "Telegram API error");
  return data.result;
}

function formatOrder(order) {
  const lines = order.items.map(x => `• ${x.name} × ${x.qty}: ${(x.lineTotal).toLocaleString("vi-VN")}đ`);
  return [
    `🛎 ĐƠN HÀNG MỚI #${order.order_code}`,
    ...lines,
    `Tổng cộng: ${order.total.toLocaleString("vi-VN")}đ`,
    `Trạng thái: Chờ xác nhận`
  ].join("\n");
}

app.post(`/telegram/webhook/${WEBHOOK_SECRET}`, async (req, res) => {
  // Acknowledge Telegram quickly; process the callback below.
  res.sendStatus(200);
  try {
    const cb = req.body && req.body.callback_query;
    if (!cb || !cb.data || !cb.data.startsWith("confirm:")) return;
    if (ADMIN_ID && String(cb.from.id) !== String(ADMIN_ID)) {
      await telegram("answerCallbackQuery", { callback_query_id: cb.id, text: "Bạn không có quyền xác nhận đơn này." });
      return;
    }
    const id = Number(cb.data.split(":")[1]);
    if (!Number.isSafeInteger(id)) return;
    const result = await pool.query(
      "UPDATE orders SET status='confirmed' WHERE id=$1 AND status='pending' RETURNING order_code",
      [id]
    );
    if (result.rowCount) {
      await telegram("answerCallbackQuery", { callback_query_id: cb.id, text: "Đã xác nhận đơn hàng!" });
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
      await telegram("answerCallbackQuery", { callback_query_id: cb.id, text: "Đơn này đã được xử lý hoặc không tồn tại." });
    }
  } catch (e) {
    console.error("Webhook callback error:", e.message);
  }
});

app.post("/api/orders", async (req, res) => {
  try {
    const items = req.body && req.body.items;
    if (!Array.isArray(items) || items.length < 1 || items.length > 20) {
      return res.status(400).json({ error: "Giỏ hàng không hợp lệ." });
    }
    let total = 0;
    const clean = [];
    for (const item of items) {
      const qty = Number(item.qty);
      const name = String(item.name || "").slice(0, 80);
      const unitPrice = Number(item.unitPrice);
      const lineTotal = Number(item.lineTotal);
      if (!name || !Number.isInteger(qty) || qty < 1 || qty > 20 ||
          !Number.isInteger(unitPrice) || unitPrice < 0 ||
          !Number.isInteger(lineTotal) || lineTotal < 0) {
        return res.status(400).json({ error: "Thông tin món không hợp lệ." });
      }
      clean.push({ name, qty, unitPrice, lineTotal });
      total += lineTotal;
    }
    if (total < 1 || total > 10000000) return res.status(400).json({ error: "Tổng tiền không hợp lệ." });

    const orderCode = crypto.randomBytes(3).toString("hex").toUpperCase();
    const inserted = await pool.query(
      "INSERT INTO orders(order_code,items,total) VALUES($1,$2,$3) RETURNING id",
      [orderCode, JSON.stringify(clean), total]
    );
    const order = { id: inserted.rows[0].id, order_code: orderCode, items: clean, total };
    try {
      const msg = await telegram("sendMessage", {
        chat_id: CHAT_ID,
        text: formatOrder(order),
        reply_markup: { inline_keyboard: [[{ text: "✅ XÁC NHẬN ĐƠN", callback_data: `confirm:${order.id}` }]] }
      });
      await pool.query("UPDATE orders SET telegram_message_id=$1 WHERE id=$2", [msg.message_id, order.id]);
    } catch (e) {
      await pool.query("UPDATE orders SET status='notification_failed' WHERE id=$1", [order.id]);
      console.error("Telegram send failed:", e.message);
      return res.status(502).json({ error: "Chưa gửi được thông báo đơn hàng. Vui lòng thử lại sau." });
    }
    res.json({ orderId: order.id, orderCode, status: "pending" });
  } catch (e) {
    console.error("Create order error:", e.message);
    res.status(500).json({ error: "Không tạo được đơn hàng. Vui lòng thử lại." });
  }
});

app.get("/api/orders/:id/status", async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id)) return res.status(400).json({ error: "Mã đơn không hợp lệ." });
  try {
    const r = await pool.query("SELECT order_code,status FROM orders WHERE id=$1", [id]);
    if (!r.rowCount) return res.status(404).json({ error: "Không tìm thấy đơn." });
    res.set("Cache-Control", "no-store");
    res.json({ orderCode: r.rows[0].order_code, status: r.rows[0].status });
  } catch (e) {
    res.status(500).json({ error: "Lỗi kiểm tra trạng thái." });
  }
});

app.get("/setup-webhook", async (req, res) => {
  if (!req.query.key || req.query.key !== WEBHOOK_SETUP_KEY) return res.status(403).send("Forbidden");
  try {
    const base = `${req.protocol}://${req.get("host")}`;
    const result = await telegram("setWebhook", {
      url: `${base}/telegram/webhook/${WEBHOOK_SECRET}`,
      secret_token: WEBHOOK_SECRET,
      allowed_updates: ["callback_query"]
    });
    res.send(result ? "Đã kết nối webhook Telegram thành công. Bạn có thể đóng trang này." : "Không thiết lập được webhook.");
  } catch (e) {
    res.status(500).send("Thiết lập webhook thất bại: " + e.message);
  }
});

app.get("/health", (_req, res) => res.json({ ok: true }));

initDb().then(() => {
  app.listen(PORT, () => console.log(`Banhmi website listening on ${PORT}`));
}).catch(e => {
  console.error("Database initialization failed:", e.message);
  process.exit(1);
});
