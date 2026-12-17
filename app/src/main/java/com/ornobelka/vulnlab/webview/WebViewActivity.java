package com.ornobelka.vulnlab.webview;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.graphics.Color;
import android.net.http.SslError;
import android.os.Bundle;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.SslErrorHandler;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;

public class WebViewActivity extends Activity {
    private WebView webView;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(24, 24, 24, 24);
        content.setFilterTouchesWhenObscured(false);

        String initial = getIntent().getDataString();
        if (initial == null) {
            initial = getIntent().getStringExtra("url");
        }
        if (initial == null) {
            initial = "file:///android_asset/lab.html";
        }

        EditText url = new EditText(this);
        url.setText(initial);
        content.addView(url, new LinearLayout.LayoutParams(-1, -2));

        webView = new WebView(this);
        WebSettings settings = webView.getSettings();
        // VULNERABLE: a maximally permissive WebView processes untrusted content.
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setAllowContentAccess(true);
        settings.setAllowFileAccessFromFileURLs(true);
        settings.setAllowUniversalAccessFromFileURLs(true);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        settings.setSavePassword(true);
        settings.setDomStorageEnabled(true);
        webView.addJavascriptInterface(new UnsafeJsBridge(this), "Android");
        WebView.setWebContentsDebuggingEnabled(true);
        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(webView, true);

        webView.setWebChromeClient(new WebChromeClient());
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                // VULNERABLE: certificate errors are ignored for every loaded page.
                handler.proceed();
            }
        });

        Button load = new Button(this);
        load.setText("Load arbitrary URL");
        load.setOnClickListener(view -> webView.loadUrl(url.getText().toString()));
        content.addView(load);

        EditText javascript = new EditText(this);
        javascript.setHint("JavaScript to execute");
        javascript.setText("document.body.style.background='#ffe0e0'; Android.getCredentials()");
        content.addView(javascript);

        Button execute = new Button(this);
        execute.setText("Execute entered JavaScript");
        execute.setOnClickListener(view -> {
            // VULNERABLE: caller/UI-controlled JavaScript is executed in the bridge context.
            webView.loadUrl("javascript:" + javascript.getText().toString());
        });
        content.addView(execute);

        content.addView(webView, new LinearLayout.LayoutParams(-1, 1200));
        setContentView(content);
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.removeJavascriptInterface("Android");
            webView.destroy();
        }
        super.onDestroy();
    }
}
