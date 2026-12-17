package com.ornobelka.vulnlab.auth;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

import com.ornobelka.vulnlab.FakeData;

/** Non-exported target used to demonstrate confused-deputy Intent redirection. */
public class PrivateAdminActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView view = new TextView(this);
        view.setText("PRIVATE ADMIN SCREEN\nFake privileged token: " + FakeData.SESSION_TOKEN
                + "\nReached without a server-side authorization decision.");
        view.setTextSize(20);
        view.setPadding(48, 48, 48, 48);
        setContentView(view);
    }
}
