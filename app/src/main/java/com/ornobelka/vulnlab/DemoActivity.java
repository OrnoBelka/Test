package com.ornobelka.vulnlab;

import android.app.Activity;
import android.graphics.Color;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/** Shared, deliberately simple UI for the vulnerability demonstrations. */
public abstract class DemoActivity extends Activity {
    protected abstract String demoTitle();
    protected abstract String demoDescription();
    protected abstract void setup(LinearLayout content);

    @Override
    protected final void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // VULNERABLE: sensitive demo data remains visible in screenshots and recents.
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(20), dp(20), dp(40));
        // VULNERABLE: tapjacking protection is explicitly disabled.
        content.setFilterTouchesWhenObscured(false);

        TextView title = new TextView(this);
        title.setText(demoTitle());
        title.setTextSize(24);
        title.setTextColor(Color.rgb(176, 0, 32));
        title.setGravity(Gravity.CENTER_HORIZONTAL);
        content.addView(title, new LinearLayout.LayoutParams(-1, -2));

        TextView description = new TextView(this);
        description.setText(demoDescription());
        description.setTextSize(16);
        description.setPadding(0, dp(12), 0, dp(16));
        content.addView(description, new LinearLayout.LayoutParams(-1, -2));

        setup(content);

        ScrollView scrollView = new ScrollView(this);
        scrollView.addView(content);
        setContentView(scrollView);
    }

    protected EditText addInput(LinearLayout parent, String hint, String initialValue) {
        EditText input = new EditText(this);
        input.setHint(hint);
        input.setText(initialValue);
        input.setTextSize(16);
        input.setSingleLine(false);
        parent.addView(input, new LinearLayout.LayoutParams(-1, -2));
        return input;
    }

    protected Button addButton(LinearLayout parent, String label, View.OnClickListener listener) {
        Button button = new Button(this);
        button.setText(label);
        button.setOnClickListener(listener);
        parent.addView(button, new LinearLayout.LayoutParams(-1, -2));
        return button;
    }

    protected TextView addOutput(LinearLayout parent) {
        TextView output = new TextView(this);
        output.setTextIsSelectable(true);
        output.setTypeface(android.graphics.Typeface.MONOSPACE);
        output.setTextSize(14);
        output.setPadding(0, dp(12), 0, dp(12));
        parent.addView(output, new LinearLayout.LayoutParams(-1, -2));
        return output;
    }

    protected String extra(String name, String fallback) {
        String value = getIntent().getStringExtra(name);
        return value == null ? fallback : value;
    }

    protected void runAsync(TextView output, IoTask task) {
        output.setText("Running…");
        new Thread(() -> {
            String result;
            try {
                result = task.run();
            } catch (Throwable error) {
                result = error.getClass().getSimpleName() + ": " + error.getMessage();
            }
            String finalResult = result;
            runOnUiThread(() -> output.setText(finalResult));
        }, "vulnlab-demo").start();
    }

    protected static String readFully(InputStream stream) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int total = 0;
        int count;
        while ((count = stream.read(buffer)) != -1) {
            output.write(buffer, 0, count);
            total += count;
            if (total > 128 * 1024) {
                output.write("\n[truncated]".getBytes(StandardCharsets.UTF_8));
                break;
            }
        }
        return new String(output.toByteArray(), StandardCharsets.UTF_8);
    }

    protected int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    protected interface IoTask {
        String run() throws Exception;
    }
}
