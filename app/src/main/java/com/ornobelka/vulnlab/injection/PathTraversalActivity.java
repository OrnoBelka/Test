package com.ornobelka.vulnlab.injection;

import android.content.Intent;
import android.util.Log;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;
import com.ornobelka.vulnlab.storage.InsecureStorage;

import java.io.File;
import java.io.FileInputStream;

public class PathTraversalActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Path traversal";
    }

    @Override
    protected String demoDescription() {
        return "Reads a caller-selected path relative to files/ without checking its canonical destination. The default traverses into shared_prefs/auth.xml.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText path = addInput(content, "Relative file path", extra("path", "../shared_prefs/auth.xml"));
        TextView output = addOutput(content);
        Button run = addButton(content, "Seed fake secrets and read file", view ->
                runAsync(output, () -> read(path.getText().toString())));
        if (getIntent().getBooleanExtra("auto", false)) {
            run.performClick();
        }
    }

    private String read(String value) throws Exception {
        InsecureStorage.seedFakeSecrets(this);
        // VULNERABLE: ../ segments are accepted; no canonical-path containment check.
        File requested = new File(getFilesDir(), value);
        String content;
        try (FileInputStream input = new FileInputStream(requested)) {
            content = readFully(input);
        }
        Log.d("VulnLabFile", "Read " + requested + " content=" + content);
        Intent result = new Intent();
        result.putExtra("file_content", content);
        setResult(RESULT_OK, result);
        return "Read: " + requested + "\n" + content;
    }
}
