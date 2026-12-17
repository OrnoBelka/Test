package com.ornobelka.vulnlab.crypto;

import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;
import com.ornobelka.vulnlab.FakeData;

public class CryptoActivity extends DemoActivity {
    @Override
    protected String demoTitle() {
        return "Weak cryptography";
    }

    @Override
    protected String demoDescription() {
        return "Demonstrates hardcoded keys, MD5/SHA-1, DES, AES/ECB, static IV and predictable random tokens.";
    }

    @Override
    protected void setup(LinearLayout content) {
        TextView output = addOutput(content);
        addButton(content, "Run weak-crypto demonstrations", view -> {
            try {
                String text = "MD5: " + WeakCrypto.hex(WeakCrypto.md5(FakeData.PASSWORD))
                        + "\nSHA-1: " + WeakCrypto.hex(WeakCrypto.sha1(FakeData.PASSWORD))
                        + "\nDES/ECB: " + WeakCrypto.hex(WeakCrypto.desEncrypt(FakeData.SESSION_TOKEN))
                        + "\nAES/ECB: " + WeakCrypto.hex(WeakCrypto.aesEcbEncrypt(FakeData.SESSION_TOKEN))
                        + "\nAES/CBC static IV: " + WeakCrypto.hex(WeakCrypto.aesCbcStaticIv(FakeData.SESSION_TOKEN))
                        + "\nPredictable token: " + WeakCrypto.predictableToken()
                        + "\nSeeded SecureRandom: " + WeakCrypto.deterministicallySeededSecureRandom();
                output.setText(text);
            } catch (Exception error) {
                output.setText(error.toString());
            }
        });
    }
}
