package com.ornobelka.vulnlab.injection;

import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class ZipSlipActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Zip Slip";
    }

    @Override
    protected String demoDescription() {
        return "Extracts entry names without canonical-path containment. Supply only a controlled local test archive. No archive is bundled or processed automatically.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText path = addInput(content, "Local ZIP path", extra("path", "/sdcard/Download/lab.zip"));
        TextView output = addOutput(content);
        addButton(content, "Extract untrusted ZIP", view ->
                runAsync(output, () -> extract(path.getText().toString())));
    }

    private String extract(String path) throws Exception {
        StringBuilder report = new StringBuilder();
        int written = 0;
        try (ZipFile archive = new ZipFile(path)) {
            Enumeration<? extends ZipEntry> entries = archive.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                // VULNERABLE: entry names containing ../ escape the intended directory.
                File destination = new File(getFilesDir(), entry.getName());
                if (entry.isDirectory()) {
                    destination.mkdirs();
                    continue;
                }
                destination.getParentFile().mkdirs();
                try (InputStream input = archive.getInputStream(entry);
                     FileOutputStream output = new FileOutputStream(destination)) {
                    byte[] buffer = new byte[4096];
                    int count;
                    while ((count = input.read(buffer)) != -1) {
                        output.write(buffer, 0, count);
                        written += count;
                        if (written > 128 * 1024) {
                            throw new IllegalStateException("Demo extraction limit reached");
                        }
                    }
                }
                report.append("Wrote: ").append(destination).append('\n');
            }
        }
        return report.toString();
    }
}
