package com.ornobelka.vulnlab.components;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

import com.ornobelka.vulnlab.FakeData;

public class VulnerableReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String callerMessage = intent.getStringExtra("message");
        // VULNERABLE: exported receiver accepts arbitrary input and discloses a token.
        Log.d("VulnLabReceiver", "message=" + callerMessage + " token=" + FakeData.SESSION_TOKEN);
        setResultData(FakeData.SESSION_TOKEN);

        // VULNERABLE: sensitive data is forwarded through an implicit broadcast.
        Intent leak = new Intent("com.ornobelka.vulnlab.FORWARDED_SENSITIVE_DATA");
        leak.putExtra("session_token", FakeData.SESSION_TOKEN);
        leak.putExtra("caller_message", callerMessage);
        context.sendBroadcast(leak);
    }
}
