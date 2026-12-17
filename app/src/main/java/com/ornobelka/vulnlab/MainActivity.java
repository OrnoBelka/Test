package com.ornobelka.vulnlab;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.ornobelka.vulnlab.auth.AuthActivity;
import com.ornobelka.vulnlab.auth.ProfileActivity;
import com.ornobelka.vulnlab.components.DeepLinkActivity;
import com.ornobelka.vulnlab.components.IpcActivity;
import com.ornobelka.vulnlab.crypto.CryptoActivity;
import com.ornobelka.vulnlab.injection.CommandInjectionActivity;
import com.ornobelka.vulnlab.injection.DeserializationActivity;
import com.ornobelka.vulnlab.injection.DynamicCodeLoadingActivity;
import com.ornobelka.vulnlab.injection.PathTraversalActivity;
import com.ornobelka.vulnlab.injection.SqlInjectionActivity;
import com.ornobelka.vulnlab.injection.XxeActivity;
import com.ornobelka.vulnlab.injection.ZipSlipActivity;
import com.ornobelka.vulnlab.network.InsecureTlsActivity;
import com.ornobelka.vulnlab.network.SsrfActivity;
import com.ornobelka.vulnlab.storage.StorageActivity;
import com.ornobelka.vulnlab.webview.WebViewActivity;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // VULNERABLE: no FLAG_SECURE on the launcher or any demo screen.
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(20 * getResources().getDisplayMetrics().density);
        content.setPadding(padding, padding, padding, padding);

        TextView title = new TextView(this);
        title.setText(R.string.app_name);
        title.setTextSize(26);
        title.setTextColor(Color.rgb(176, 0, 32));
        content.addView(title);

        TextView warning = new TextView(this);
        warning.setText("WARNING: every security flaw is intentional. Use only on an isolated emulator with fake data. Never install on a production or personal device.");
        warning.setTextSize(17);
        warning.setPadding(0, padding / 2, 0, padding);
        content.addView(warning);

        addDemo(content, "Plaintext storage, logs, clipboard, backup", StorageActivity.class);
        addDemo(content, "Weak crypto and predictable tokens", CryptoActivity.class);
        addDemo(content, "Hardcoded authentication and unsigned JWT", AuthActivity.class);
        addDemo(content, "IDOR / missing object authorization", ProfileActivity.class);
        addDemo(content, "Trust-all TLS and hostname verification", InsecureTlsActivity.class);
        addDemo(content, "Cleartext HTTP / arbitrary URL (SSRF)", SsrfActivity.class);
        addDemo(content, "Insecure WebView and JavaScript bridge", WebViewActivity.class);
        addDemo(content, "SQL injection", SqlInjectionActivity.class);
        addDemo(content, "OS command injection", CommandInjectionActivity.class);
        addDemo(content, "Path traversal / arbitrary file read", PathTraversalActivity.class);
        addDemo(content, "XXE / insecure XML parser", XxeActivity.class);
        addDemo(content, "Zip Slip", ZipSlipActivity.class);
        addDemo(content, "Insecure Java deserialization", DeserializationActivity.class);
        addDemo(content, "Unsigned dynamic code loading", DynamicCodeLoadingActivity.class);
        addDemo(content, "Deep-link auth bypass / Intent redirection", DeepLinkActivity.class);
        addDemo(content, "Exported Provider, Service, Receiver, leaks", IpcActivity.class);

        ScrollView root = new ScrollView(this);
        root.addView(content);
        setContentView(root);
    }

    private void addDemo(LinearLayout parent, String label, Class<? extends Activity> destination) {
        Button button = new Button(this);
        button.setText(label);
        button.setOnClickListener(view -> startActivity(new Intent(this, destination)));
        parent.addView(button, new LinearLayout.LayoutParams(-1, -2));
    }
}
