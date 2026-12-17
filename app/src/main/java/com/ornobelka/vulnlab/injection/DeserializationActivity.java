package com.ornobelka.vulnlab.injection;

import android.content.Intent;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;
import com.ornobelka.vulnlab.auth.PrivateAdminActivity;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;

public class DeserializationActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Insecure deserialization";
    }

    @Override
    protected String demoDescription() {
        return "Deserializes an untrusted byte array or file without an allowlist. A forged DemoRecord with admin=true also drives a local privileged decision; no portable RCE gadget is claimed.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText role = addInput(content, "Role to serialize", "admin");
        EditText path = addInput(content, "Serialized file", extra("path",
                new File(getFilesDir(), "record.ser").getAbsolutePath()));
        TextView output = addOutput(content);

        Button create = addButton(content, "Create harmless serialized DemoRecord", view -> {
            try (ObjectOutputStream stream = new ObjectOutputStream(
                    new FileOutputStream(path.getText().toString()))) {
                stream.writeObject(new DemoRecord(role.getText().toString()));
                output.setText("Wrote " + path.getText().toString());
            } catch (Exception error) {
                output.setText(error.toString());
            }
        });

        Button deserialize = addButton(content, "Deserialize untrusted object", view -> {
            try {
                byte[] supplied = getIntent().getByteArrayExtra("serialized");
                Object object;
                if (supplied != null) {
                    // VULNERABLE: arbitrary serialized bytes from an exported Intent.
                    try (ObjectInputStream input = new ObjectInputStream(new ByteArrayInputStream(supplied))) {
                        object = input.readObject();
                    }
                } else {
                    // VULNERABLE: arbitrary serialized file with no class filtering.
                    try (ObjectInputStream input = new ObjectInputStream(
                            new FileInputStream(path.getText().toString()))) {
                        object = input.readObject();
                    }
                }
                output.setText("Deserialized: " + object);
                // VULNERABLE: authorization trusts a field in the deserialized object.
                if (object instanceof DemoRecord && ((DemoRecord) object).isAdmin()) {
                    startActivity(new Intent(this, PrivateAdminActivity.class));
                }
            } catch (Exception error) {
                output.setText(error.toString());
            }
        });
        if (getIntent().getBooleanExtra("auto", false)) {
            create.performClick();
            deserialize.performClick();
        }
    }

    public static class DemoRecord implements Serializable {
        private static final long serialVersionUID = 1L;
        private final String role;

        public DemoRecord(String role) {
            this.role = role;
        }

        public boolean isAdmin() {
            return "admin".equals(role);
        }

        @Override
        public String toString() {
            return "DemoRecord{role='" + role + "'}";
        }
    }
}
