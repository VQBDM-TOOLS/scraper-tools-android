SCRAPER TOOLS ANDROID - PAKET BUILD AWAL

PENTING:
APK yang dihasilkan saat ini adalah PREVIEW Android berupa WebView yang membuka
https://cco-work-agent.bantusaku.id/. Ini BELUM memindahkan seluruh fungsi Chrome
Extension V4.2 ke Android. Side panel, content script, tabs, webRequest, downloads,
dan sebagian API chrome.* belum diimplementasikan di aplikasi Android.
Folder reference-extension berisi sumber V4.2 sebagai bahan adaptasi lanjutan.

CARA BUILD TANPA LAPTOP (MELALUI HP):
1. Ekstrak ZIP ini di HP.
2. Buka repository GitHub Anda:
   https://github.com/VQBDM-TOOLS/scraper-tools-android
3. Pilih Add file > Upload files.
4. Pilih SEMUA ISI folder hasil ekstrak (termasuk folder tersembunyi .github).
   Pastikan .github/workflows/build-apk.yml ikut terunggah.
5. Commit changes ke branch main.
6. Buka tab Actions di repository.
7. Pilih workflow 'Build Android APK', lalu Run workflow jika belum berjalan otomatis.
8. Setelah selesai, buka run terbaru, cari bagian Artifacts, unduh
   ScraperTools-Android-preview, lalu ekstrak APK di HP.

Jika pemilih file Android tidak menampilkan folder .github, buat file workflow
secara manual di GitHub: Add file > Create new file, nama file:
.github/workflows/build-apk.yml
Lalu salin isi file build-apk.yml dari ZIP ini.

JANGAN unggah file rahasia, password, token pemilik, atau kredensial server.
Jangan pernah membagikan password/OTP GitHub.

Persyaratan build: GitHub Actions, Java 17, Gradle 8.9, Android Gradle Plugin 8.6.1.
