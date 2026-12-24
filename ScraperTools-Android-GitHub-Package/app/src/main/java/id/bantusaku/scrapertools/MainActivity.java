package id.bantusaku.scrapertools;

import android.app.Activity;
import android.os.Bundle;
import android.webkit.CookieManager;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.view.View;
import android.graphics.Color;
import android.view.Gravity;
import android.widget.TextView;

/** Mobile UI preview. CCO authentication remains in the same WebView cookie store. */
public class MainActivity extends Activity {
    private static final String HOME = "https://cco-work-agent.bantusaku.id/";
    private WebView web;
    private LinearLayout root;
    private Button switchButton;
    private boolean dashboard = false;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        buildShell();
        web = new WebView(this);
        web.setOverScrollMode(View.OVER_SCROLL_NEVER);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setLoadsImagesAutomatically(true);
        s.setJavaScriptCanOpenWindowsAutomatically(false);
        s.setSupportMultipleWindows(false);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(true);
        cm.setAcceptThirdPartyCookies(web, true);
        web.setWebViewClient(new WebViewClient());
        web.setWebChromeClient(new WebChromeClient());
        root.addView(web, new LinearLayout.LayoutParams(-1, 0, 1));
        if (state != null) {
            web.restoreState(state);
            dashboard = state.getBoolean("dashboard", false);
            if (dashboard) showDashboard();
        } else {
            web.loadUrl(HOME);
        }
    }

    private void buildShell() {
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.rgb(245,247,252));
        LinearLayout bar = new LinearLayout(this);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(16, 10, 16, 10);
        bar.setBackgroundColor(Color.rgb(16,27,45));
        TextView title = new TextView(this);
        title.setText("SCRAPER TOOLS  V4.2");
        title.setTextColor(Color.WHITE);
        title.setTextSize(15);
        title.setTypeface(null, 1);
        bar.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
        switchButton = new Button(this);
        switchButton.setText("Buka Scraper");
        switchButton.setOnClickListener(v -> {
            if (!dashboard) showDashboard(); else showCco();
        });
        bar.addView(switchButton);
        root.addView(bar);
        setContentView(root);
    }

    private void showDashboard() {
        dashboard = true;
        switchButton.setText("Buka CCO");
        web.loadUrl("file:///android_asset/dashboard.html");
    }

    private void showCco() {
        dashboard = false;
        switchButton.setText("Buka Scraper");
        web.loadUrl(HOME);
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        if (web != null) web.saveState(out);
        out.putBoolean("dashboard", dashboard);
        super.onSaveInstanceState(out);
    }

    @Override public void onBackPressed() {
        if (dashboard) { showCco(); return; }
        if (web != null && web.canGoBack()) web.goBack(); else super.onBackPressed();
    }

    @Override protected void onDestroy() {
        if (web != null) { web.stopLoading(); web.destroy(); web = null; }
        super.onDestroy();
    }
}
