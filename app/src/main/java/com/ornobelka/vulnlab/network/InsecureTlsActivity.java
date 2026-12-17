package com.ornobelka.vulnlab.network;

import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;

import java.io.InputStream;
import java.net.URL;

import javax.net.ssl.HttpsURLConnection;

public class InsecureTlsActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Trust-all TLS";
    }

    @Override
    protected String demoDescription() {
        return "Disables certificate-chain and hostname validation for one connection. Use only a controlled local TLS endpoint; nothing is requested until the button is pressed.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText url = addInput(content, "Controlled HTTPS URL", extra("url", "https://10.0.2.2:8443/"));
        TextView output = addOutput(content);
        addButton(content, "Connect without TLS validation", view ->
                runAsync(output, () -> fetch(url.getText().toString())));
    }

    private String fetch(String value) throws Exception {
        HttpsURLConnection connection = (HttpsURLConnection) new URL(value).openConnection();
        TrustAll.applyTo(connection);
        connection.setConnectTimeout(5000);
        connection.setReadTimeout(5000);
        try {
            int status = connection.getResponseCode();
            InputStream stream = status >= 400 ? connection.getErrorStream() : connection.getInputStream();
            String body = stream == null ? "" : readFully(stream);
            return "HTTP " + status + "\nTLS checks intentionally bypassed\n" + body;
        } finally {
            connection.disconnect();
        }
    }
}
