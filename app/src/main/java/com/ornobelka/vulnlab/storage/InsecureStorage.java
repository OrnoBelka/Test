package com.ornobelka.vulnlab.storage;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Environment;
import android.util.Log;

import com.ornobelka.vulnlab.FakeData;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

public final class InsecureStorage {
    private static final String TAG = "VulnLabAuth";

    private InsecureStorage() {
    }

    public static String seedFakeSecrets(Context context) {
        // VULNERABLE: passwords, roles and bearer tokens are stored without encryption.
        SharedPreferences preferences = context.getSharedPreferences("auth", Context.MODE_PRIVATE);
        preferences.edit()
                .putString("username", FakeData.USERNAME)
                .putString("password", FakeData.PASSWORD)
                .putString("session_token", FakeData.SESSION_TOKEN)
                .putBoolean("isAdmin", true)
                .putLong("session_expires", Long.MAX_VALUE)
                .commit();

        StringBuilder report = new StringBuilder();
        try {
            File secrets = new File(context.getFilesDir(), "session.txt");
            try (FileOutputStream output = new FileOutputStream(secrets)) {
                output.write(("token=" + FakeData.SESSION_TOKEN).getBytes(StandardCharsets.UTF_8));
            }
            report.append("Plaintext file: ").append(secrets).append('\n');
        } catch (Exception error) {
            report.append("Internal file: ").append(error).append('\n');
        }

        try {
            // VULNERABLE: legacy world-readable preferences are intentionally requested.
            SharedPreferences legacy = context.getSharedPreferences("legacy_auth", Context.MODE_WORLD_READABLE);
            legacy.edit().putString("password", FakeData.PASSWORD).apply();
            report.append("Legacy world-readable preferences created\n");
        } catch (RuntimeException blockedByModernAndroid) {
            report.append("Legacy world-readable mode blocked on this OS\n");
        }

        try {
            File appExternal = context.getExternalFilesDir(null);
            if (appExternal != null) {
                File externalToken = new File(appExternal, "external_session.txt");
                try (FileOutputStream output = new FileOutputStream(externalToken)) {
                    output.write(FakeData.SESSION_TOKEN.getBytes(StandardCharsets.UTF_8));
                }
                report.append("App-specific external file: ").append(externalToken).append('\n');
            }

            // VULNERABLE: a bearer token is written to shared public external storage.
            if (Build.VERSION.SDK_INT < 23
                    || context.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                    == PackageManager.PERMISSION_GRANTED) {
                File documents = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS);
                documents.mkdirs();
                File publicToken = new File(documents, "vulnlab_session.txt");
                try (FileOutputStream output = new FileOutputStream(publicToken)) {
                    output.write(FakeData.SESSION_TOKEN.getBytes(StandardCharsets.UTF_8));
                }
                report.append("Public external file: ").append(publicToken).append('\n');
            } else {
                report.append("Public storage skipped: grant WRITE_EXTERNAL_STORAGE on legacy Android\n");
            }
        } catch (Exception error) {
            report.append("External file: ").append(error).append('\n');
        }

        // VULNERABLE: sensitive values leak into logs and the global clipboard.
        Log.d(TAG, "Login username=" + FakeData.USERNAME + " password=" + FakeData.PASSWORD);
        Log.e(TAG, "Bearer session_token=" + FakeData.SESSION_TOKEN);
        ClipboardManager clipboard = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(ClipData.newPlainText("VulnLab bearer token", FakeData.SESSION_TOKEN));
        report.append("Fake password/token written to Logcat and clipboard\n");
        report.append("SharedPreferences: /data/user/0/").append(context.getPackageName())
                .append("/shared_prefs/auth.xml\n");
        return report.toString();
    }
}
