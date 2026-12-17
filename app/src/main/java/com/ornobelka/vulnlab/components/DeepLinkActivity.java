package com.ornobelka.vulnlab.components;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;
import com.ornobelka.vulnlab.auth.PrivateAdminActivity;

public class DeepLinkActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Deep link / Intent redirection";
    }

    @Override
    protected String demoDescription() {
        return "vulnlab://admin?admin=true grants fake admin access. A nested next_intent is also launched without validation, using this app's identity.";
    }

    @Override
    protected void setup(LinearLayout content) {
        Uri uri = getIntent().getData();
        boolean admin = getIntent().getBooleanExtra("admin", false)
                || (uri != null && "true".equals(uri.getQueryParameter("admin")));
        TextView output = addOutput(content);
        output.setText("URI: " + uri + "\nadmin=" + admin);

        // VULNERABLE: a public query parameter is the entire authorization decision.
        if (admin) {
            startActivity(new Intent(this, PrivateAdminActivity.class));
        }

        addButton(content, "Launch unvalidated nested Intent", view -> {
            // VULNERABLE: the exported activity launches a caller-supplied Intent as itself.
            Intent next = getIntent().getParcelableExtra("next_intent");
            if (next == null) {
                output.setText("Provide a Parcelable next_intent from a local test harness.");
                return;
            }
            try {
                if (Build.VERSION.SDK_INT >= 36) {
                    // Deliberately opt out of Android 16 protection for this isolated lab.
                    next.removeLaunchSecurityProtection();
                }
                startActivity(next);
            } catch (ActivityNotFoundException | SecurityException error) {
                output.setText(error.toString());
            }
        });

        addButton(content, "Follow arbitrary redirect parameter", view -> {
            // VULNERABLE: an unvalidated deep-link parameter chooses an external destination.
            if (uri == null || uri.getQueryParameter("redirect") == null) {
                output.setText("Add ?redirect=https://example.test to the deep link.");
                return;
            }
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(uri.getQueryParameter("redirect"))));
        });
    }
}
