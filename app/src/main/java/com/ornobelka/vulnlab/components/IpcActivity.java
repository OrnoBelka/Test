package com.ornobelka.vulnlab.components;

import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;

public class IpcActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Unprotected IPC and data leaks";
    }

    @Override
    protected String demoDescription() {
        return "The exported Provider, Service and Receiver require no permission. They expose fake tokens, accept modifications, concatenate SQL and send implicit sensitive broadcasts.";
    }

    @Override
    protected void setup(LinearLayout content) {
        TextView output = addOutput(content);
        addButton(content, "Query all users through exported Provider", view -> {
            Uri uri = Uri.parse("content://com.ornobelka.vulnlab.provider/users");
            try (Cursor cursor = getContentResolver().query(uri, null, "1=1", null, null)) {
                StringBuilder result = new StringBuilder();
                while (cursor != null && cursor.moveToNext()) {
                    result.append("id=").append(cursor.getString(0))
                            .append(" username=").append(cursor.getString(1))
                            .append(" password=").append(cursor.getString(2))
                            .append(" role=").append(cursor.getString(3))
                            .append(" token=").append(cursor.getString(4)).append('\n');
                }
                output.setText(result);
            } catch (Exception error) {
                output.setText(error.toString());
            }
        });

        addButton(content, "Read token through Provider.call", view -> {
            Bundle result = getContentResolver().call(
                    Uri.parse("content://com.ornobelka.vulnlab.provider"), "getToken", null, null);
            output.setText(result == null ? "No result" : result.toString());
        });

        addButton(content, "Start exported leaky Service", view -> {
            startService(new Intent(this, VulnerableService.class));
            output.setText("Service started; inspect Logcat and implicit broadcast test receivers.");
        });

        addButton(content, "Invoke exported Receiver", view -> {
            Intent intent = new Intent(this, VulnerableReceiver.class);
            intent.putExtra("message", "fake caller message");
            sendBroadcast(intent);
            output.setText("Receiver invoked; token was logged and forwarded implicitly.");
        });
    }
}
