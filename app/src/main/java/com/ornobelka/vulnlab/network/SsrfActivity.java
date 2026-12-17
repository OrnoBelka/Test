package com.ornobelka.vulnlab.network;

import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;
import com.ornobelka.vulnlab.FakeData;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;

public class SsrfActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Cleartext HTTP / SSRF";
    }

    @Override
    protected String demoDescription() {
        return "Accepts arbitrary schemes, hosts, ports and redirects without an allowlist. Defaults to the emulator host loopback address; no request runs automatically.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText url = addInput(content, "URL", extra("url", "http://10.0.2.2:8080/"));
        TextView output = addOutput(content);
        addButton(content, "Fetch arbitrary URL", view ->
                runAsync(output, () -> get(url.getText().toString())));
        addButton(content, "POST fake credentials over cleartext HTTP", view ->
                runAsync(output, () -> postCredentials(url.getText().toString())));
    }

    private String get(String value) throws Exception {
        // VULNERABLE: no scheme, destination-IP, port or redirect validation (SSRF).
        URLConnection connection = new URL(value).openConnection();
        connection.setConnectTimeout(5000);
        connection.setReadTimeout(5000);
        if (connection instanceof HttpURLConnection) {
            ((HttpURLConnection) connection).setFollowRedirects(true);
        }
        try (InputStream input = connection.getInputStream()) {
            return "Final URL: " + connection.getURL() + "\n" + readFully(input);
        }
    }

    private String postCredentials(String value) throws Exception {
        // VULNERABLE: credentials are sent in cleartext to a caller-selected endpoint.
        HttpURLConnection connection = (HttpURLConnection) new URL(value).openConnection();
        connection.setRequestMethod("POST");
        connection.setDoOutput(true);
        connection.setConnectTimeout(5000);
        connection.setReadTimeout(5000);
        byte[] body = ("username=" + FakeData.USERNAME + "&password=" + FakeData.PASSWORD
                + "&session_token=" + FakeData.SESSION_TOKEN).getBytes(StandardCharsets.UTF_8);
        connection.setFixedLengthStreamingMode(body.length);
        try {
            try (OutputStream output = connection.getOutputStream()) {
                output.write(body);
            }
            int status = connection.getResponseCode();
            InputStream response = status >= 400 ? connection.getErrorStream() : connection.getInputStream();
            return "HTTP " + status + "\n" + (response == null ? "" : readFully(response));
        } finally {
            connection.disconnect();
        }
    }
}
