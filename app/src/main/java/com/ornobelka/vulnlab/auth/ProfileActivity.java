package com.ornobelka.vulnlab.auth;

import android.database.Cursor;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;
import com.ornobelka.vulnlab.storage.VulnDatabase;

public class ProfileActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "IDOR / missing authorization";
    }

    @Override
    protected String demoDescription() {
        return "This exported activity returns any fake user's password, role and token for the requested ID. It never checks the caller or session ownership.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText id = addInput(content, "User ID", extra("userId", "2"));
        TextView output = addOutput(content);
        addButton(content, "Read arbitrary profile", view -> {
            // VULNERABLE: caller-controlled object ID with no ownership authorization.
            try (Cursor cursor = new VulnDatabase(this).userById(id.getText().toString())) {
                StringBuilder result = new StringBuilder();
                while (cursor.moveToNext()) {
                    result.append("id=").append(cursor.getString(0))
                            .append("\nusername=").append(cursor.getString(1))
                            .append("\npassword=").append(cursor.getString(2))
                            .append("\nrole=").append(cursor.getString(3))
                            .append("\nsession_token=").append(cursor.getString(4)).append('\n');
                }
                output.setText(result.length() == 0 ? "No record" : result.toString());
            }
        });
    }
}
