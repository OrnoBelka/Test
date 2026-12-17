package com.ornobelka.vulnlab.injection;

import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;

import java.io.InputStream;

public class CommandInjectionActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "OS command injection";
    }

    @Override
    protected String demoDescription() {
        return "Passes untrusted text to /system/bin/sh -c. Commands run only with this test app's sandbox UID. The harmless default is id; do not run destructive commands.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText command = addInput(content, "Shell command", extra("command", "id"));
        TextView output = addOutput(content);
        Button run = addButton(content, "Execute injected command", view ->
                runAsync(output, () -> execute(command.getText().toString())));
        if (getIntent().getBooleanExtra("auto", false)) {
            run.performClick();
        }
    }

    private String execute(String input) throws Exception {
        // VULNERABLE: untrusted input reaches a shell without quoting or validation.
        Process process = Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", input});
        String stdout;
        String stderr;
        try (InputStream stream = process.getInputStream()) {
            stdout = readFully(stream);
        }
        try (InputStream stream = process.getErrorStream()) {
            stderr = readFully(stream);
        }
        int exit = process.waitFor();
        return "Sandbox command completed, exit=" + exit + "\nstdout:\n" + stdout + "\nstderr:\n" + stderr;
    }
}
