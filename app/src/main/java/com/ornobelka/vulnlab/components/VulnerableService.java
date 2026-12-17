package com.ornobelka.vulnlab.components;

import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.util.Log;

import com.ornobelka.vulnlab.FakeData;

public class VulnerableService extends Service {
    private final IBinder binder = new TokenBinder();

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        // VULNERABLE: any caller can make the service disclose a fake token.
        Log.d("VulnLabService", "Exported service leaked token=" + FakeData.SESSION_TOKEN);

        // VULNERABLE: implicit broadcasts carrying sensitive data can be intercepted.
        Intent leak = new Intent("com.ornobelka.vulnlab.SENSITIVE_DATA");
        leak.putExtra("session_token", FakeData.SESSION_TOKEN);
        sendBroadcast(leak);

        // VULNERABLE: implicit mutable PendingIntent can be hijacked or modified.
        Intent mutableBase = new Intent("com.ornobelka.vulnlab.MUTABLE_PENDING_INTENT");
        PendingIntent pendingIntent = PendingIntent.getBroadcast(this, 0, mutableBase,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
        try {
            pendingIntent.send();
        } catch (PendingIntent.CanceledException ignored) {
            // No receiver is required for the source-level demonstration.
        }
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }

    public class TokenBinder extends Binder {
        public String getToken() {
            // VULNERABLE: unauthenticated binding exposes a fake bearer token.
            return FakeData.SESSION_TOKEN;
        }
    }
}
