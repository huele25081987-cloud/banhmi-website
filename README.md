# Website đặt bánh mì

## Cấu trúc
- `server.js`: máy chủ Node.js, lưu đơn vào PostgreSQL, gửi thông báo Telegram và nhận nút xác nhận.
- `public/index.html`: giao diện đặt món.
- `package.json`: cấu hình cài đặt.

## Triển khai Render
- Runtime: Node
- Build Command: `npm install`
- Start Command: `npm start`
- Environment variables cần khai báo riêng trong Render:
  - `BOT_TOKEN`: token lấy từ BotFather (không đưa vào GitHub)
  - `TELEGRAM_CHAT_ID`: `-5530401819`
  - `ADMIN_TELEGRAM_ID`: ID Telegram của người được phép xác nhận; kiểm tra lại trước khi dùng
  - `DATABASE_URL`: URL PostgreSQL từ Neon
  - `WEBHOOK_SETUP_KEY`: chuỗi bí mật tự tạo
  - `WEBHOOK_SECRET`: chuỗi 16-128 ký tự gồm chữ, số, dấu gạch dưới hoặc gạch ngang

Sau khi deploy thành công, mở:
`https://TEN-MIEN-RENDER/setup-webhook?key=WEBHOOK_SETUP_KEY`
Thay tên miền và key bằng giá trị thật. Không chia sẻ URL này.

## Lưu ý
- Cần PostgreSQL bên ngoài vì ổ đĩa của dịch vụ miễn phí có thể không lưu dữ liệu lâu dài.
- Đăng nhập phía khách là tiện ích giao diện, không phải lớp bảo mật cho dữ liệu riêng.
- Thử đơn giả trước khi công khai website.
