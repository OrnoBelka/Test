package com.ornobelka.vulnlab.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Deliberately broken cryptography. Never reuse these helpers in a real app. */
public final class WeakCrypto {
    public static final String HARDCODED_AES_KEY = "0123456789abcdef";
    public static final String HARDCODED_DES_KEY = "12345678";
    private static final byte[] STATIC_IV = new byte[16];

    private WeakCrypto() {
    }

    public static byte[] md5(String value) throws Exception {
        // VULNERABLE: MD5 is unsuitable for passwords and integrity protection.
        return MessageDigest.getInstance("MD5").digest(value.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] sha1(String value) throws Exception {
        // VULNERABLE: SHA-1 is collision-prone and used here for a password.
        return MessageDigest.getInstance("SHA-1").digest(value.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] desEncrypt(String value) throws Exception {
        // VULNERABLE: DES with a hardcoded key and default ECB mode.
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(
                HARDCODED_DES_KEY.getBytes(StandardCharsets.UTF_8), "DES"));
        return cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] aesEcbEncrypt(String value) throws Exception {
        // VULNERABLE: deterministic AES/ECB with an embedded key.
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(
                HARDCODED_AES_KEY.getBytes(StandardCharsets.UTF_8), "AES"));
        return cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] aesCbcStaticIv(String value) throws Exception {
        // VULNERABLE: constant all-zero IV makes CBC deterministic.
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(
                HARDCODED_AES_KEY.getBytes(StandardCharsets.UTF_8), "AES"), new IvParameterSpec(STATIC_IV));
        return cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
    }

    public static String predictableToken() {
        // VULNERABLE: seeded java.util.Random is not suitable for session tokens.
        Random random = new Random(1234L);
        StringBuilder token = new StringBuilder();
        for (int i = 0; i < 6; i++) {
            token.append(String.format("%08x", random.nextInt()));
        }
        return token.toString();
    }

    public static String deterministicallySeededSecureRandom() {
        // VULNERABLE: explicitly seeding SecureRandom destroys unpredictability in this demo.
        SecureRandom random = new SecureRandom();
        random.setSeed(1234L);
        return Integer.toHexString(random.nextInt());
    }

    public static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte value : bytes) {
            result.append(String.format("%02x", value & 0xff));
        }
        return result.toString();
    }
}
