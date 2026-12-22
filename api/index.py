import os
import sys
import asyncio
from fastapi import FastAPI, Request
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import Application, CommandHandler, MessageHandler, CallbackQueryHandler, filters, ContextTypes

# Supaya Python bisa membaca scanner.py dan analyzer.py di folder luar
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner import extract_urls, check_whois, check_virustotal
from analyzer import analyze_message

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")

app = FastAPI()
ptb_app = Application.builder().token(TELEGRAM_BOT_TOKEN).build()

def build_technical_reports(text: str) -> list[str]:
    urls = extract_urls(text)
    reports = []
    for url in urls:
        w = check_whois(url)
        vt = check_virustotal(url)
        reports.append(
            f"URL: {url}\n"
            f"- WHOIS ({w.get('domain', '-')}): {w.get('info', '-')}\n"
            f"- VirusTotal: {vt.get('info', '-')}"
        )
    return reports

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "Halo! Saya <b>JagaKlik</b>, asisten pengecek keamanan tautan dan pesan mencurigakan.\n\n"
        "Silakan teruskan (<i>Forward</i>) pesan atau tempelkan link yang ingin Anda periksa ke chat ini.",
        parse_mode="HTML"
    )

async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = update.message.text or ""
    status_msg = await update.message.reply_text("🔍 Sedang memindai tautan dan menganalisis pesan...")
    try:
        reports = await asyncio.to_thread(build_technical_reports, text)
        analysis = await asyncio.to_thread(analyze_message, text, reports)

        keyboard = [
            [
                InlineKeyboardButton("🛡️ Cara Blokir & Lapor Penipu", callback_data="lapor"),
                InlineKeyboardButton("📌 Tips Cek Link Mandiri", callback_data="tips"),
            ]
        ]
        reply_markup = InlineKeyboardMarkup(keyboard)
        await status_msg.edit_text(analysis, reply_markup=reply_markup, parse_mode="HTML")
    except Exception:
        await status_msg.edit_text("Maaf, terjadi kendala saat memindai pesan. Silakan coba lagi sebentar lagi.")

async def button_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    if query.data == "lapor":
        await query.message.reply_text(
            "🛡️ <b>Cara Blokir & Lapor Penipu:</b>\n"
            "1. Jangan klik link atau instal file .apk apa pun.\n"
            "2. Blokir nomor pengirim di WhatsApp/Telegram.\n"
            "3. Laporkan nomor rekening penipu ke cekrekening.id atau tautan ke aduankonten.id.",
            parse_mode="HTML"
        )
    elif query.data == "tips":
        await query.message.reply_text(
            "📌 <b>Tips Cek Link Mandiri:</b>\n"
            "1. Perhatikan ejaan nama domain (misal: bca-id.xyz bukan bca.co.id).\n"
            "2. Waspadai pesan yang mendesak waktu atau meminta kode OTP.",
            parse_mode="HTML"
        )

ptb_app.add_handler(CommandHandler("start", start))
ptb_app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))
ptb_app.add_handler(CallbackQueryHandler(button_callback))

@app.get("/")
async def home():
    return {"status": "JagaKlik Bot Webhook is running on Vercel!"}

@app.post("/api/webhook")
async def webhook(request: Request):
    data = await request.json()
    update = Update.de_json(data, ptb_app.bot)
    async with ptb_app:
        await ptb_app.process_update(update)
    return {"ok": True}

@app.post("/{full_path:path}")
async def catch_all_webhook(full_path: str, request: Request):
    data = await request.json()
    update = Update.de_json(data, ptb_app.bot)
    async with ptb_app:
        await ptb_app.process_update(update)
    return {"ok": True}