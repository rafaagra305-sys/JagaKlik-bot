import os
import asyncio
from dotenv import load_dotenv
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler

load_dotenv()

from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.error import TimedOut, NetworkError, BadRequest
from telegram.ext import (
    ApplicationBuilder,
    CommandHandler,
    MessageHandler,
    CallbackQueryHandler,
    ContextTypes,
    filters,
)
from scanner import extract_urls, check_virustotal, check_whois
from analyzer import analyze_message


def get_action_keyboard() -> InlineKeyboardMarkup:
    keyboard = [
        [
            InlineKeyboardButton(
                "🛡️ Cara Blokir & Lapor Penipu", callback_data="tips_lapor"
            ),
            InlineKeyboardButton(
                "📌 Tips Cek Link Mandiri", callback_data="tips_mandiri"
            ),
        ]
    ]
    return InlineKeyboardMarkup(keyboard)


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    welcome_text = (
        "👋 Halo! Selamat datang di <b>JagaKlik</b>.\n\n"
        "Saya membantu mengecek apakah pesan atau tautan (link) yang Anda terima aman atau terindikasi penipuan (phishing).\n\n"
        "📌 <b>Cara Menggunakan:</b>\n"
        "Cukup <b>teruskan (Forward)</b> pesan mencurigakan atau kirimkan tautan ke chat ini.\n\n"
        "🔒 <i>Catatan Privasi: Demi keamanan Anda, mohon jangan meneruskan pesan yang berisi kode OTP, PIN, atau kata sandi pribadi.</i>"
    )
    await update.message.reply_text(welcome_text, parse_mode="HTML")


async def button_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()

    if query.data == "tips_lapor":
        text = (
            "🛡️ <b>Langkah Jika Menerima Pesan Penipuan:</b>\n\n"
            "1. <b>Jangan klik tautan</b> atau mengunduh file berakhiran <code>.apk</code>.\n"
            "2. <b>Blokir & Laporkan nomor pengirim</b> langsung lewat menu profil di WhatsApp/Telegram.\n"
            "3. <b>Laporkan nomor rekening/link penipu</b> ke situs resmi pemerintah di <b>cekrekening.id</b> atau <b>aduannomor.id</b>.\n"
            "4. Jika terlanjur mengisi data bank/PIN, segera hubungi call center resmi bank Anda untuk pemblokiran sementara."
        )
        await query.message.reply_text(
            text, parse_mode="HTML", disable_web_page_preview=True
        )

    elif query.data == "tips_mandiri":
        text = (
            "📌 <b>3 Tanda Utama Link Penipuan:</b>\n\n"
            "1. <b>Akhiran domain aneh:</b> Instansi resmi memakai <code>.go.id</code>, <code>.ac.id</code>, atau <code>.co.id</code>—bukan <code>.xyz</code>, <code>.top</code>, atau <code>.site</code>.\n"
            "2. <b>Membuat panik atau terburu-buru:</b> Ancaman rekening diblokir dalam 24 jam atau paket gagal kirim.\n"
            "3. <b>Meminta kode OTP / PIN:</b> Pihak bank, kurir, maupun pemerintah tidak pernah meminta kode OTP lewat link."
        )
        await query.message.reply_text(
            text, parse_mode="HTML", disable_web_page_preview=True
        )


async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_text = update.message.text or update.message.caption
    if not user_text:
        await update.message.reply_text(
            "Silakan kirim atau teruskan pesan teks yang berisi tautan untuk saya periksa."
        )
        return

    greetings = {
        "hi", "hai", "halo", "hello", "p", "ping", "tes", "test",
        "assalamualaikum", "pagi", "siang", "sore", "malam"
    }
    cleaned_text = user_text.strip().lower().rstrip("!.?,")
    if cleaned_text in greetings or len(cleaned_text) <= 3:
        await update.message.reply_text(
            "👋 Halo! Saya <b>JagaKlik</b>, asisten pengecek keamanan tautan dan pesan mencurigakan.\n\n"
            "⚠️ <b>Perhatian:</b> Saya hanya dirancang untuk memeriksa isi pesan atau tautan (link) yang berpotensi penipuan, bukan untuk obrolan umum.\n\n"
            "📌 <b>Cara Pakai:</b>\n"
            "Silakan <b>teruskan (Forward)</b> pesan mencurigakan atau tempelkan tautan yang ingin Anda periksa ke chat ini.",
            parse_mode="HTML",
        )
        return

    status_msg = await update.message.reply_text(
        "🔍 Sedang memindai tautan dan menganalisis pola pesan..."
    )

    urls = extract_urls(user_text)
    technical_reports = []

    for url in urls[:2]:
        vt_task = asyncio.to_thread(check_virustotal, url)
        whois_task = asyncio.wait_for(asyncio.to_thread(check_whois, url), timeout=5.0)

        vt_res, whois_res = await asyncio.gather(
            vt_task, whois_task, return_exceptions=True
        )

        if isinstance(vt_res, Exception):
            vt_info = f"Gagal cek VirusTotal ({type(vt_res).__name__})"
        else:
            vt_info = vt_res["info"]

        if isinstance(whois_res, asyncio.TimeoutError):
            whois_info = "Data WHOIS dilewati (server domain > 5 detik)"
        elif isinstance(whois_res, Exception):
            whois_info = "Data WHOIS tidak tersedia"
        else:
            whois_info = whois_res["info"]

        report = (
            f"- URL diperiksa: {url}\n"
            f"  * VirusTotal: {vt_info}\n"
            f"  * WHOIS Domain: {whois_info}"
        )
        technical_reports.append(report)

    final_result = await asyncio.to_thread(analyze_message, user_text, technical_reports)
    reply_markup = get_action_keyboard()

    try:
        await status_msg.edit_text(
            final_result,
            parse_mode="HTML",
            disable_web_page_preview=True,
            reply_markup=reply_markup,
        )
    except BadRequest:
        await status_msg.edit_text(
            final_result,
            disable_web_page_preview=True,
            reply_markup=reply_markup,
        )
    except (TimedOut, NetworkError):
        await update.message.reply_text(
            final_result,
            parse_mode="HTML",
            disable_web_page_preview=True,
            reply_markup=reply_markup,
        )


def main():
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    if not token:
        raise ValueError("TELEGRAM_BOT_TOKEN belum diisi di file .env")

    app = (
        ApplicationBuilder()
        .token(token)
        .connect_timeout(30.0)
        .read_timeout(30.0)
        .write_timeout(30.0)
        .build()
    )

    app.add_handler(CommandHandler("start", start_command))
    app.add_handler(CallbackQueryHandler(button_callback))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))

    threading.Thread(target=run_health_server, daemon=True).start()
    print("Bot JagaKlik berjalan...")
    class HealthCheckHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"JagaKlik Bot is running!")

    def run_health_server():
    port = int(os.environ.get("PORT", 10000))
    server = HTTPServer(("0.0.0.0", port), HealthCheckHandler)
    server.serve_forever()

    app.run_polling(timeout=30)


if __name__ == "__main__":
    main()