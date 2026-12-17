package com.ornobelka.vulnlab.webview;

import android.content.Context;
import android.webkit.JavascriptInterface;

import com.ornobelka.vulnlab.FakeData;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;

public class UnsafeJsBridge {
    private final Context context;

    public UnsafeJsBridge(Context context) {
        this.context = context.getApplicationContext();
    }

    @JavascriptInterface
    public String getCredentials() {
        // VULNERABLE: every loaded frame can retrieve fake credentials and tokens.
        return "{\"username\":\"" + FakeData.USERNAME + "\",\"password\":\""
                + FakeData.PASSWORD + "\",\"token\":\"" + FakeData.SESSION_TOKEN + "\"}";
    }

    @JavascriptInterface
    public String readFile(String path) {
        // VULNERABLE: JavaScript can traverse out of files/ without a canonical check.
        try {
            File requested = new File(context.getFilesDir(), path);
            try (FileInputStream input = new FileInputStream(requested);
                 ByteArrayOutputStream output = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[4096];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    output.write(buffer, 0, count);
                }
                return new String(output.toByteArray(), StandardCharsets.UTF_8);
            }
        } catch (Exception error) {
            return error.toString();
        }
    }
}
