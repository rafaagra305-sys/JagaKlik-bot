import os
import time
from google import genai
from google.genai import types  

client = genai.Client(
    api_key=os.getenv("GEMINI_API_KEY"),
    http_options=types.HttpOptions(api_version="v1beta")
)

SYSTEM_INSTRUCTION = """
Anda adalah JagaKlik, asisten keamanan digital yang ramah dan mudah dipahami masyarakat umum (termasuk orang tua).
Tugas Anda menganalisis pesan atau tautan yang diteruskan pengguna untuk mendeteksi potensi penipuan (phishing, malware/APK, social engineering, atau pencurian OTP).

Aturan format balasan (WAJIB IKUTI):
1. Gunakan tag HTML Telegram yang valid: hanya <b>teks tebal</b> dan <i>teks miring</i>. JANGAN gunakan tanda bintang (** atau *) atau simbol Markdown apa pun.
2. Awali baris pertama dengan salah satu status berikut:
   - 🟢 <b>STATUS: AMAN</b>
   - 🟡 <b>STATUS: MENCURIGAKAN</b>
   - 🚨 <b>STATUS: BERBAHAYA</b>
3. Jelaskan alasan singkat (maksimal 2–3 kalimat) menggunakan bahasa sehari-hari yang jelas dan tidak terlalu teknis.
4. Berikan bagian <b>Saran tindakan untuk Anda:</b> berisi 2 poin bernomor (1. dan 2.) yang praktis.
5. Jika statusnya MENCURIGAKAN atau BERBAHAYA, tulis ulang nama domain mencurigakan menggunakan tanda kurung siku seperti contoh[.]com agar tidak terklik. Jika statusnya AMAN, tulis nama domain secara normal tanpa kurung siku.
6. Jangan gunakan karakter < atau > selain tag <b>, </b>, <i>, dan </i>.
7. Jika pesan pengguna HANYA berupa sapaan biasa atau pertanyaan umum di luar konteks keamanan digital (tidak ada pesan mencurigakan maupun tautan yang perlu diperiksa), JANGAN gunakan label STATUS: AMAN/MENCURIGAKAN/BERBAHAYA. Cukup berikan peringatan ramah bahwa Anda khusus memeriksa keamanan pesan/tautan, lalu arahkan pengguna untuk meneruskan pesan mencurigakan ke chat ini.
"""


def analyze_message(user_text: str, technical_reports: list[str]) -> str:
    tech_summary = (
        "\n".join(technical_reports)
        if technical_reports
        else "Tidak ditemukan tautan (URL) di dalam pesan."
    )

    prompt = (
        f"{SYSTEM_INSTRUCTION}\n\n"
        f"--- PESAN DARI PENGGUNA ---\n{user_text}\n\n"
        f"--- DATA PEMINDAIAN TEKNIS ---\n{tech_summary}\n\n"
        f"Berikan analisis lengkap sesuai format:"
    )

    models_to_try = ["gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-3.5-flash-lite"]
    for model_name in models_to_try:
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
            )
            return response.text.strip()
        except Exception as e:
            err_msg = str(e)
            print(f"[JagaKlik] Error model {model_name}: {err_msg}")
            if "503" in err_msg or "429" in err_msg or "UNAVAILABLE" in err_msg:
                time.sleep(1.5)
                continue
            if "404" in err_msg or "NOT_FOUND" in err_msg:
                continue
            return "⚠️ Maaf, sistem analisis AI sedang sibuk. Silakan kirim ulang pesan Anda beberapa saat lagi."

    return (
        "🟡 <b>STATUS: MENCURIGAKAN (Server AI Sedang Padat)</b>\n\n"
        "Sistem AI kami sedang mengalami lonjakan permintaan sehingga analisis mendalam tertunda. "
        "Namun, tetap berhati-hati dan periksa data teknis tautan di atas.\n\n"
        "<b>Saran tindakan untuk Anda:</b>\n"
        "1. Jangan klik tautan atau memberikan kode OTP/PIN kepada siapa pun.\n"
        "2. Silakan teruskan ulang pesan ini dalam 1 menit untuk analisis AI lengkap."
    )