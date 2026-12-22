import os
import sys
import asyncio
from fastapi import FastAPI, Request
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import Application, CommandHandler, MessageHandler, CallbackQueryHandler, filters, ContextTypes

# Supaya Python bisa membaca scanner.py dan analyzer.py di folder luar
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner import scan_urls
from analyzer import analyze_message

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")

app = FastAPI()

# Inisialisasi bot aplikasi Telegram
ptb_app = Application.builder().token(TELEGRAM_BOT_TOKEN).build()

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "Halo! Saya **JagaKlik**, asisten pengecek keamanan tautan dan pesan mencurigakan.\n\n"
        "Silakan teruskan (Forward) pesan atau tempelkan link yang ingin Anda periksa ke chat ini.",
        parse_mode="Markdown"
    )

async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = update.message.text or ""
    if text.lower().strip() in ["hai", "halo", "tes", "p", "hi"]:
        await update.message.reply_text(
            "⚠️ Perhatian: Saya hanya dirancang untuk memeriksa isi pesan atau tautan (link) yang berpotensi penipuan.\n\n"
            "Silakan teruskan pesan mencurigakan atau tempelkan tautan ke sini."
        )
        return

    status_msg = await update.message.reply_text("🔍 Sedang memindai tautan dan menganalisis pesan...")
    try:
        scan_result = await asyncio.to_thread(scan_urls, text)
        analysis = await asyncio.to_thread(analyze_message, text, scan_result)
        
        keyboard = [
            [
                InlineKeyboardButton("🛡️ Cara Blokir & Lapor Penipu", callback_data="lapor"),
                InlineKeyboardButton("📌 Tips Cek Link Mandiri", callback_data="tips"),
            ]
        ]
        reply_markup = InlineKeyboardMarkup(keyboard)
        await status_msg.edit_text(analysis, reply_markup=reply_markup)
    except Exception as e:
        await status_msg.edit_text("Maaf, terjadi kendala saat memindai pesan. Silakan coba lagi sebentar lagi.")

async def button_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    if query.data == "lapor":
        await query.message.reply_text(
            "🛡️ **Cara Blokir & Lapor Penipu:**\n"
            "1. Jangan klik link atau instal file .apk apa pun.\n"
            "2. Blokir nomor pengirim di WhatsApp/Telegram.\n"
            "3. Laporkan nomor rekening penipu ke cekrekening.id atau lapor tautan ke aduankonten.id."
        )
    elif query.data == "tips":
        await query.message.reply_text(
            "📌 **Tips Cek Link Mandiri:**\n"
            "1. Perhatikan ejaan nama domain (misal: bca-id.xyz bukan bca.co.id).\n"
            "2. Waspadai pesan yang mendesak waktu atau meminta kode OTP."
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