package com.ornobelka.vulnlab.storage;

import android.Manifest;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;

public class StorageActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Insecure data storage";
    }

    @Override
    protected String demoDescription() {
        return "Creates only fake secrets in plaintext preferences, files, external storage, Logcat and clipboard. Backup rules include all of them.";
    }

    @Override
    protected void setup(LinearLayout content) {
        TextView output = addOutput(content);
        addButton(content, "Create and leak fake secrets", view ->
                output.setText(InsecureStorage.seedFakeSecrets(this)));
        addButton(content, "Request legacy external-storage permissions", view ->
                requestPermissions(new String[]{
                        Manifest.permission.READ_EXTERNAL_STORAGE,
                        Manifest.permission.WRITE_EXTERNAL_STORAGE
                }, 42));
    }
}
