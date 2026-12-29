package id.bantusaku.scraperbrowser

import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.app.Dialog
import android.app.DownloadManager
import android.content.Context
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.Window
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.SslErrorHandler
import android.webkit.URLUtil
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.webkit.WebViewAssetLoader
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap
import android.provider.MediaStore
import android.content.ContentValues
import android.util.Base64

class MainActivity : Activity() {
    private data class BrowserTab(val id: Int, var title: String, var url: String, val webView: WebView)

    private val ui = Handler(Looper.getMainLooper())
    private val tabs = mutableListOf<BrowserTab>()
    private var nextTabId = 1
    private var activeTabId = -1
    private lateinit var root: LinearLayout
    private lateinit var address: EditText
    private lateinit var webContainer: FrameLayout
    private lateinit var tabButton: Button
    private var scraperDialog: Dialog? = null
    private var scraperWebView: WebView? = null
    private val authByTab = ConcurrentHashMap<Int, MutableMap<String, String>>()
    private val injectedTabs = ConcurrentHashMap.newKeySet<Int>()
    private val assetLoader by lazy {
        WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()
    }

    private val activeTab: BrowserTab?
        get() = tabs.firstOrNull { it.id == activeTabId }

    // Resolve the actual native CCO WebView. The tools panel is a separate
    // WebView and its cached tab id may be stale after navigation/tab changes.
    private fun resolveCcoTab(preferredId: Int = -1): BrowserTab? {
        // The browser has a single active WebView in the normal workflow.
        // Prefer the requested native tab, then the active tab, then the first
        // existing browser WebView. Host validation is performed by callers
        // before any scraper message is dispatched.
        tabs.firstOrNull { it.id == preferredId }?.let { return it }
        activeTab?.let { return it }
        return tabs.firstOrNull()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.rgb(16, 24, 39)
        window.navigationBarColor = Color.rgb(16, 24, 39)
        buildUi()
        CookieManager.getInstance().setAcceptCookie(true)
        createTab("https://cco-work-agent.bantusaku.id/")
    }

    private fun buildUi() {
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.rgb(245, 247, 250))
        }
        val top = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(8), dp(8), dp(8), dp(8))
            setBackgroundColor(Color.rgb(16, 24, 39))
        }
        address = EditText(this).apply {
            setSingleLine(true)
            textSize = 14f
            hint = "Masukkan alamat website"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.LTGRAY)
            setPadding(dp(12), 0, dp(8), 0)
            setBackgroundColor(Color.rgb(43, 55, 74))
            imeOptions = android.view.inputmethod.EditorInfo.IME_ACTION_GO
            setOnEditorActionListener { _, action, _ ->
                if (action == android.view.inputmethod.EditorInfo.IME_ACTION_GO) { navigate(address.text.toString()); true } else false
            }
        }
        top.addView(address, LinearLayout.LayoutParams(0, dp(44), 1f))
        val go = button("Buka") { navigate(address.text.toString()) }
        top.addView(go, LinearLayout.LayoutParams(dp(58), dp(44)))
        val tools = button("Tools") { openScraper() }
        top.addView(tools, LinearLayout.LayoutParams(dp(64), dp(44)))
        root.addView(top)

        webContainer = FrameLayout(this)
        root.addView(webContainer, LinearLayout.LayoutParams(-1, 0, 1f))

        val bottom = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(4), dp(4), dp(4), dp(4))
            setBackgroundColor(Color.rgb(16, 24, 39))
        }
        bottom.addView(button("‹") { activeTab?.webView?.goBack() }, weightParams())
        bottom.addView(button("›") { activeTab?.webView?.goForward() }, weightParams())
        bottom.addView(button("↻") { activeTab?.webView?.reload() }, weightParams())
        bottom.addView(button("Home") { navigate("https://cco-work-agent.bantusaku.id/") }, weightParams())
        tabButton = button("Tab 1") { showTabs() }
        bottom.addView(tabButton, weightParams())
        root.addView(bottom)
        setContentView(root)
    }

    private fun weightParams() = LinearLayout.LayoutParams(0, dp(46), 1f)

    private fun button(label: String, action: () -> Unit): Button = Button(this).apply {
        text = label
        textSize = 12f
        isAllCaps = false
        setTextColor(Color.WHITE)
        setBackgroundColor(Color.rgb(38, 53, 75))
        setOnClickListener { action() }
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    @SuppressLint("SetJavaScriptEnabled")
    private fun createTab(url: String) {
        val id = nextTabId++
        val wv = WebView(this)
        wv.settings.javaScriptEnabled = true
        wv.settings.domStorageEnabled = true
        wv.settings.databaseEnabled = true
        wv.settings.loadsImagesAutomatically = true
        wv.settings.javaScriptCanOpenWindowsAutomatically = false
        wv.settings.allowFileAccess = false
        wv.settings.allowContentAccess = true
        wv.settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
        wv.webChromeClient = WebChromeClient()
        wv.addJavascriptInterface(AndroidBridge(id, false), "AndroidBridge")
        wv.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val scheme = request.url.scheme?.lowercase()
                if (scheme != "http" && scheme != "https") return true
                return false
            }

            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest) = run {
                captureAuth(id, request.url.toString(), request.requestHeaders)
                super.shouldInterceptRequest(view, request)
            }

            override fun onPageStarted(view: WebView, url: String, favicon: android.graphics.Bitmap?) {
                super.onPageStarted(view, url, favicon)
                injectedTabs.remove(id)
                if (id == activeTabId) address.setText(url)
            }

            override fun onPageFinished(view: WebView, url: String) {
                super.onPageFinished(view, url)
                val tab = tabs.firstOrNull { it.id == id }
                if (tab != null) {
                    tab.url = url
                    tab.title = view.title ?: url
                    if (id == activeTabId) address.setText(url)
                }
                if (isCcoUrl(url)) injectScraperContent(view, id)
            }

            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: android.net.http.SslError) {
                handler.cancel()
            }
        }
        wv.setDownloadListener { downloadUrl, userAgent, contentDisposition, mimeType, _ ->
            try {
                val request = DownloadManager.Request(Uri.parse(downloadUrl))
                    .setMimeType(mimeType)
                    .addRequestHeader("User-Agent", userAgent ?: wv.settings.userAgentString)
                    .setTitle(URLUtil.guessFileName(downloadUrl, contentDisposition, mimeType))
                    .setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
                    .setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, URLUtil.guessFileName(downloadUrl, contentDisposition, mimeType))
                (getSystemService(DOWNLOAD_SERVICE) as DownloadManager).enqueue(request)
            } catch (e: Exception) { toast("Unduhan gagal: ${e.message}") }
        }
        val tab = BrowserTab(id, "Tab $id", url, wv)
        tabs.add(tab)
        webContainer.addView(wv, FrameLayout.LayoutParams(-1, -1))
        switchTab(id)
        wv.loadUrl(url)
    }

    private fun switchTab(id: Int) {
        activeTabId = id
        tabs.forEach { it.webView.visibility = if (it.id == id) View.VISIBLE else View.GONE }
        activeTab?.let {
            address.setText(it.webView.url ?: it.url)
            tabButton.text = "Tab ${tabs.indexOf(it) + 1}/${tabs.size}"
        }
    }

    private fun showTabs() {
        val labels = tabs.map { it.title }.toTypedArray()
        val items = labels.toMutableList().apply { add("+ Buka tab baru") }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Tab browser")
            .setItems(items) { _, which ->
                if (which == tabs.size) createTab("https://cco-work-agent.bantusaku.id/")
                else if (which < tabs.size) switchTab(tabs[which].id)
            }
            .setNegativeButton("Tutup tab aktif") { _, _ -> closeActiveTab() }
            .setNeutralButton("Batal", null)
            .show()
    }

    private fun closeActiveTab() {
        val tab = activeTab ?: return
        if (tabs.size == 1) { tab.webView.loadUrl("https://cco-work-agent.bantusaku.id/"); return }
        tabs.remove(tab)
        authByTab.remove(tab.id)
        webContainer.removeView(tab.webView)
        tab.webView.destroy()
        switchTab(tabs.last().id)
    }

    private fun navigate(raw: String) {
        var value = raw.trim()
        if (value.isEmpty()) return
        if (!value.contains("://")) value = if (value.contains(".") && !value.contains(" ")) "https://$value" else "https://www.google.com/search?q=${Uri.encode(value)}"
        activeTab?.webView?.loadUrl(value)
    }

    private fun isCcoUrl(url: String): Boolean = try {
        val host = Uri.parse(url).host?.lowercase().orEmpty()
        host == "cco-work-agent.bantusaku.id" || host.endsWith(".cco-work-agent.bantusaku.id") ||
            host == "cco-agent.bantusaku.id" || host.endsWith(".cco-agent.bantusaku.id")
    } catch (_: Exception) { false }

    private fun captureAuth(tabId: Int, url: String, headers: Map<String, String>) {
        val requestUri = try { Uri.parse(url) } catch (_: Exception) { return }
        if (!isCcoUrl(url) || !requestUri.path.orEmpty().startsWith("/api/")) return
        val allowed = setOf("authorization", "x-access-token", "x-auth-token", "x-csrf-token", "x-xsrf-token")
        val result = authByTab.getOrPut(tabId) { ConcurrentHashMap() }
        headers.forEach { (k, v) -> if (k.lowercase() in allowed && v.isNotBlank()) result[k] = v }
    }

    private fun injectScraperContent(view: WebView, tabId: Int) {
        try {
            val shim = assets.open("site-shim.js").bufferedReader().use { it.readText() }
            val content = assets.open("scraper/content.js").bufferedReader().use { it.readText() }
            view.evaluateJavascript(shim + "\n" + content) { result ->
                ui.post {
                    if (tabs.any { it.id == tabId && it.webView === view }) injectedTabs.add(tabId)
                }
            }
        } catch (e: Exception) { injectedTabs.remove(tabId); toast("Gagal memuat mesin scraper: ${e.message}") }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun openScraper() {
        if (scraperDialog?.isShowing == true) return
        val dialog = Dialog(this)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        val wrap = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setBackgroundColor(Color.WHITE) }
        val bar = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; setBackgroundColor(Color.rgb(16,24,39)); setPadding(dp(8), dp(4), dp(8), dp(4)) }
        val title = TextView(this).apply { text = "SCRAPER TOOLS V5.2 · ANDROID"; setTextColor(Color.WHITE); textSize = 14f; setPadding(dp(8), dp(8), dp(8), dp(8)) }
        bar.addView(title, LinearLayout.LayoutParams(0, dp(44), 1f))
        bar.addView(button("Tutup") { dialog.dismiss() }, LinearLayout.LayoutParams(dp(72), dp(44)))
        val toolView = WebView(this)
        scraperWebView = toolView
        toolView.settings.javaScriptEnabled = true
        toolView.settings.domStorageEnabled = true
        toolView.settings.allowFileAccess = false
        toolView.settings.allowContentAccess = false
        toolView.addJavascriptInterface(AndroidBridge(activeTabId, true), "AndroidBridge")
        toolView.webChromeClient = WebChromeClient()
        toolView.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest) = assetLoader.shouldInterceptRequest(request.url) ?: super.shouldInterceptRequest(view, request)
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean = true
        }
        wrap.addView(bar)
        wrap.addView(toolView, LinearLayout.LayoutParams(-1, 0, 1f))
        dialog.setContentView(wrap)
        dialog.window?.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT)
        dialog.setOnDismissListener { toolView.destroy(); scraperWebView = null; scraperDialog = null }
        scraperDialog = dialog
        dialog.show()
        dialog.window?.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT)
        toolView.loadUrl("https://appassets.androidplatform.net/assets/scraper/sidepanel.html")
    }

    private inner class AndroidBridge(private val tabId: Int, private val workspace: Boolean) {
        @JavascriptInterface fun postFromSite(raw: String): String {
            if (workspace || !isCcoUrl(tabs.firstOrNull { it.id == tabId }?.webView?.url ?: "")) return "{}"
            val msg = parse(raw) ?: return "{}"
            when (msg.optString("type")) {
                "GET_AUTH_HEADERS" -> return authResponse(tabId)
                "DOWNLOAD_BINARY" -> return saveDownload(msg.optString("filename"), msg.optString("mime", "application/octet-stream"), msg.optString("base64"))
                "DOWNLOAD_TEXT" -> return saveBytes(msg.optString("filename", "scraper-export.txt"), msg.optString("mime", "text/plain"), msg.optString("text").toByteArray(Charsets.UTF_8))
            }
            ui.post { dispatchToWorkspace(msg) }
            return "{\"ok\":true}"
        }

        @JavascriptInterface fun postFromWorkspace(raw: String): String {
            if (!workspace) return "{\"ok\":false,\"error\":\"Workspace only\"}"
            val msg = parse(raw) ?: return "{}"
            return when (msg.optString("type")) {
                "GET_AUTH_HEADERS", "GET_BEST_AUTH" -> {
                    val requested = msg.optInt("tabId", activeTabId)
                    authResponse(resolveCcoTab(requested)?.id ?: activeTabId)
                }
                 "GET_CCO_TABS" -> {
                    val arr = JSONArray()
                    val candidate = resolveCcoTab(msg.optInt("preferredTabId", activeTabId))
                    listOfNotNull(candidate).forEach { t ->
                        val url = t.webView.url ?: t.url
                        val auth = authResponseObject(t.id)
                        arr.put(JSONObject().put("id", t.id).put("url", url).put("title", t.title)
                            .put("isCco", isCcoUrl(url))
                            .put("hasAuth", !authByTab[t.id].isNullOrEmpty() || auth.optBoolean("session")))
                    }
                    JSONObject().put("ok", true).put("tabs", arr).toString()
                }
                "GET_ACTIVE_TAB" -> {
                    val t = resolveCcoTab(msg.optInt("preferredTabId", activeTabId)) ?: activeTab
                    JSONObject().put("ok", true).put("tab", t?.let { JSONObject().put("id", it.id).put("url", it.webView.url ?: it.url).put("title", it.title) } ?: JSONObject.NULL).toString()
                }
                "SET_AUTH_HEADERS" -> {
                    val h = msg.optJSONObject("headers") ?: JSONObject()
                    val requested = msg.optInt("tabId", activeTabId)
                    val targetId = resolveCcoTab(requested)?.id ?: activeTabId
                    val map = authByTab.getOrPut(targetId) { ConcurrentHashMap() }
                    h.keys().forEach { k -> map[k] = h.optString(k) }
                    authResponse(targetId)
                }
                "CLEAR_AUTH_HEADERS" -> { authByTab.remove(msg.optInt("tabId", activeTabId)); "{\"ok\":true}" }
                "DOWNLOAD_BINARY" -> saveDownload(msg.optString("filename"), msg.optString("mime", "application/octet-stream"), msg.optString("base64"))
                "DOWNLOAD_TEXT" -> {
                    val bytes = msg.optString("text").toByteArray(Charsets.UTF_8)
                    saveBytes(msg.optString("filename", "scraper-export.txt"), msg.optString("mime", "text/plain"), bytes)
                }
                else -> "{\"ok\":true}"
            }
        }

        @JavascriptInterface fun sendToSite(raw: String): String {
            if (!workspace) return "{\"ok\":false,\"error\":\"Workspace only\"}"
            val msg = parse(raw) ?: return "{\"ok\":false,\"error\":\"Pesan tidak valid\"}"
            val requestedId = msg.optInt("tabId", activeTabId)
            val targetId = if (requestedId > 0) requestedId else activeTabId
            val targetTab = resolveCcoTab(targetId)
                ?: return "{\"ok\":false,\"error\":\"WebView CCO tidak ditemukan. Pastikan halaman CCO sudah terbuka di browser aplikasi.\"}"
            val resolvedId = targetTab.id
            val target = targetTab.webView
            val currentUrl = target.url ?: targetTab.url
            if (!isCcoUrl(currentUrl)) return "{\"ok\":false,\"error\":\"Halaman aktif bukan domain CCO: ${Uri.parse(currentUrl).host ?: "unknown"}\"}"
            if (!injectedTabs.contains(resolvedId)) return "{\"ok\":false,\"error\":\"Mesin scraper belum terpasang pada halaman CCO. Muat ulang halaman dan tunggu selesai.\"}"
            val payload = JSONObject.quote(msg.toString())
            ui.post { target.evaluateJavascript("window.__scraperRuntimeDispatch && window.__scraperRuntimeDispatch(JSON.parse($payload));", null) }
            return "{\"ok\":true,\"queued\":true}"
        }

        @JavascriptInterface fun updateAuthHeaders(raw: String) {
            if (workspace || !isCcoUrl(tabs.firstOrNull { it.id == tabId }?.webView?.url ?: "")) return
            val obj = parse(raw) ?: return
            val allowed = setOf("authorization", "x-access-token", "x-auth-token", "x-csrf-token", "x-xsrf-token")
            val map = authByTab.getOrPut(tabId) { ConcurrentHashMap() }
            obj.keys().forEach { key -> if (key.lowercase() in allowed) obj.optString(key).takeIf { it.isNotBlank() }?.let { map[key] = it } }
        }

        @JavascriptInterface fun reloadSite(targetId: Int): String {
            if (!workspace) return "{\"ok\":false}"
            val targetTab = resolveCcoTab(if (targetId > 0) targetId else activeTabId)
                ?: return "{\"ok\":false,\"error\":\"WebView CCO tidak ditemukan. Pastikan halaman CCO sudah terbuka di browser aplikasi.\"}"
            ui.post { targetTab.webView.reload() }
            return "{\"ok\":true}"
        }
    }

    private fun dispatchToWorkspace(msg: JSONObject) {
        val target = scraperWebView ?: return
        val payload = JSONObject.quote(msg.toString())
        target.evaluateJavascript("window.__scraperWorkspaceDispatch && window.__scraperWorkspaceDispatch(JSON.parse($payload));", null)
    }

    private fun authResponseObject(id: Int): JSONObject {
        val headers = JSONObject()
        authByTab[id]?.forEach { (k, v) -> headers.put(k, v) }
        val url = tabs.firstOrNull { it.id == id }?.webView?.url ?: "https://cco-work-agent.bantusaku.id/"
        val cookie = CookieManager.getInstance().getCookie(url).orEmpty()
        val cookieNames = JSONArray()
        val parsedCookieNames = cookie.split(";").map { it.substringBefore("=").trim() }
            .filter { it.isNotBlank() }.distinct()
        parsedCookieNames.forEach { cookieNames.put(it) }
        val hasSessionCookie = parsedCookieNames.any { name ->
            name.contains("token", true) || name.contains("session", true) ||
                name.contains("auth", true) || name.equals("sid", true) ||
                name.contains("sso", true) || name.equals("jsessionid", true) ||
                name.equals("connect.sid", true)
        }
        val headerNames = JSONArray()
        headers.keys().forEach { headerNames.put(it) }
        val page = tabs.firstOrNull { it.id == id }?.webView
        return JSONObject().put("ok", true).put("headers", headers).put("session", hasSessionCookie)
            .put("cookieNames", cookieNames).put("headerNames", headerNames)
            .put("host", Uri.parse(url).host.orEmpty())
            .put("injected", injectedTabs.contains(id))
            .put("pageReady", page != null && page.progress >= 100)
    }

    private fun authResponse(id: Int): String = authResponseObject(id).toString()

    private fun parse(raw: String): JSONObject? = try { JSONObject(raw) } catch (_: Exception) { null }

    private fun saveDownload(name: String, mime: String, base64: String): String = try {
        if (base64.isBlank() || base64.length > 45_000_000) throw IllegalArgumentException("Data unduhan kosong atau terlalu besar")
        val bytes = Base64.decode(base64, Base64.DEFAULT)
        saveBytes(name, mime, bytes)
    } catch (e: Exception) { JSONObject().put("ok", false).put("error", e.message ?: "Unduhan gagal").toString() }

    private fun saveBytes(rawName: String, mime: String, bytes: ByteArray): String = try {
        val name = rawName.replace(Regex("[<>:\"/\\\\|?*\\u0000-\\u001F]"), "_").trim().ifBlank { "scraper-export.bin" }
        if (Build.VERSION.SDK_INT >= 29) {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, name)
                put(MediaStore.Downloads.MIME_TYPE, mime)
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/ScraperBrowser")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: throw IllegalStateException("Tidak bisa membuat file unduhan")
            contentResolver.openOutputStream(uri)?.use { it.write(bytes) } ?: throw IllegalStateException("Tidak bisa menulis file")
            values.clear(); values.put(MediaStore.Downloads.IS_PENDING, 0); contentResolver.update(uri, values, null, null)
        } else {
            val dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: filesDir
            dir.mkdirs(); FileOutputStream(File(dir, name)).use { it.write(bytes) }
        }
        toast("Tersimpan di Download/ScraperBrowser/$name")
        JSONObject().put("ok", true).put("filename", name).toString()
    } catch (e: Exception) { JSONObject().put("ok", false).put("error", e.message ?: "Unduhan gagal").toString() }

    private fun toast(message: String) { ui.post { Toast.makeText(this, message, Toast.LENGTH_SHORT).show() } }

    override fun onBackPressed() {
        if (scraperDialog?.isShowing == true) { scraperDialog?.dismiss(); return }
        val tab = activeTab
        if (tab?.webView?.canGoBack() == true) tab.webView.goBack() else super.onBackPressed()
    }

    override fun onDestroy() {
        scraperDialog?.dismiss()
        tabs.forEach { it.webView.stopLoading(); it.webView.destroy() }
        tabs.clear()
        super.onDestroy()
    }
}
