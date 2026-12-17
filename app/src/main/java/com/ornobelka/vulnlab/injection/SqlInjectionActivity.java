package com.ornobelka.vulnlab.injection;

import android.database.Cursor;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;
import com.ornobelka.vulnlab.storage.VulnDatabase;

public class SqlInjectionActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "SQL injection";
    }

    @Override
    protected String demoDescription() {
        return "Both login fields are concatenated into rawQuery. The default username bypasses the password check and returns all fake records.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText username = addInput(content, "Username", extra("username", "' OR '1'='1' -- "));
        EditText password = addInput(content, "Password", extra("password", "wrong-password"));
        TextView output = addOutput(content);
        Button run = addButton(content, "Run injectable login", view -> {
            VulnDatabase database = new VulnDatabase(this);
            try (Cursor cursor = database.injectableLogin(
                    username.getText().toString(), password.getText().toString())) {
                StringBuilder result = new StringBuilder();
                while (cursor.moveToNext()) {
                    result.append("AUTH BYPASSED\nid=").append(cursor.getString(0))
                            .append("\nusername=").append(cursor.getString(1))
                            .append("\npassword=").append(cursor.getString(2))
                            .append("\nrole=").append(cursor.getString(3))
                            .append("\nsession_token=").append(cursor.getString(4)).append("\n\n");
                }
                output.setText(result.length() == 0 ? "No record / login failed" : result.toString());
            } catch (Exception error) {
                output.setText(error.toString());
            }
        });
        if (getIntent().getBooleanExtra("auto", false)) {
            run.performClick();
        }
    }
}
