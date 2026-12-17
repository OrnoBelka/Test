package com.ornobelka.vulnlab.auth;

import android.util.Base64;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;

public final class InsecureJwt {
    private InsecureJwt() {
    }

    public static String unsignedAdminToken() {
        String header = encode("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        String payload = encode("{\"sub\":\"admin\",\"admin\":true,\"exp\":4102444800}");
        return header + "." + payload + ".";
    }

    public static boolean isAdmin(String token) {
        try {
            // VULNERABLE: no issuer, audience, expiry or signature verification occurs.
            JSONObject claims = new JSONObject(decodePayload(token));
            return claims.optBoolean("admin", false);
        } catch (Exception error) {
            return false;
        }
    }

    public static String decodePayload(String token) {
        String[] pieces = token.split("\\.");
        if (pieces.length < 2) {
            throw new IllegalArgumentException("Not a JWT");
        }
        byte[] decoded = Base64.decode(pieces[1], Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        return new String(decoded, StandardCharsets.UTF_8);
    }

    private static String encode(String value) {
        return Base64.encodeToString(value.getBytes(StandardCharsets.UTF_8),
                Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    }
}
