package com.ornobelka.vulnlab.injection;

import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;

import dalvik.system.DexClassLoader;

public class DynamicCodeLoadingActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Unsigned dynamic code loading";
    }

    @Override
    protected String demoDescription() {
        return "Loads a caller-selected DEX/APK and reflectively invokes run() without a signature or hash check. Supply only a harmless local test plugin; none is bundled.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText path = addInput(content, "Plugin DEX/APK path", extra("path", "/sdcard/Download/vulnlab-plugin.apk"));
        EditText className = addInput(content, "Public class with public String run()",
                extra("className", "com.example.Plugin"));
        TextView output = addOutput(content);
        Button run = addButton(content, "Load and execute unverified plugin", view ->
                runAsync(output, () -> load(path.getText().toString(), className.getText().toString())));
        if (getIntent().getBooleanExtra("auto", false)) {
            run.performClick();
        }
    }

    private String load(String path, String className) throws Exception {
        // VULNERABLE: untrusted code is loaded without integrity or signature validation.
        DexClassLoader loader = new DexClassLoader(
                path, getCodeCacheDir().getAbsolutePath(), null, getClassLoader());
        Class<?> pluginClass = loader.loadClass(className);
        Object plugin = pluginClass.getDeclaredConstructor().newInstance();
        Object result = pluginClass.getMethod("run").invoke(plugin);
        return "Executed " + className + " from " + path + "\nResult: " + result;
    }
}
