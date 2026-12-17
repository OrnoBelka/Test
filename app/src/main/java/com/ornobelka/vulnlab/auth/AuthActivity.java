package com.ornobelka.vulnlab.auth;

import android.content.Intent;
import android.content.SharedPreferences;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;
import com.ornobelka.vulnlab.FakeData;

public class AuthActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Broken authentication";
    }

    @Override
    protected String demoDescription() {
        return "Hardcoded credentials have no rate limit or server check. The unsigned alg=none JWT is trusted solely because its payload says admin=true.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText username = addInput(content, "Username", FakeData.USERNAME);
        EditText password = addInput(content, "Password", FakeData.PASSWORD);
        TextView output = addOutput(content);

        addButton(content, "Login with hardcoded credentials", view -> {
            // VULNERABLE: client-side hardcoded password and unlimited login attempts.
            if (FakeData.USERNAME.equals(username.getText().toString())
                    && FakeData.PASSWORD.equals(password.getText().toString())) {
                SharedPreferences preferences = getSharedPreferences("auth", MODE_PRIVATE);
                preferences.edit().putBoolean("isAdmin", true).apply();
                output.setText("Authenticated as admin. Fake session: " + FakeData.SESSION_TOKEN);
            } else {
                output.setText("Login failed; try as many times as you want.");
            }
        });

        addButton(content, "Forge and accept an unsigned admin JWT", view -> {
            String forged = InsecureJwt.unsignedAdminToken();
            boolean admin = InsecureJwt.isAdmin(forged);
            output.setText("Token: " + forged + "\nClaims: " + InsecureJwt.decodePayload(forged)
                    + "\nAccepted as admin: " + admin);
            if (admin) {
                startActivity(new Intent(this, PrivateAdminActivity.class));
            }
        });
    }
}
