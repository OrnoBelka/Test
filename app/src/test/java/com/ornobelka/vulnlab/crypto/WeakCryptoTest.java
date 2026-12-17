package com.ornobelka.vulnlab.crypto;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;

import org.junit.Test;

import java.util.Arrays;

public class WeakCryptoTest {
    @Test
    public void md5MatchesKnownPasswordDigest() throws Exception {
        assertEquals("5f4dcc3b5aa765d61d8327deb882cf99",
                WeakCrypto.hex(WeakCrypto.md5("password")));
    }

    @Test
    public void sha1MatchesKnownPasswordDigest() throws Exception {
        assertEquals("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
                WeakCrypto.hex(WeakCrypto.sha1("password")));
    }

    @Test
    public void ecbEncryptsIdenticalBlocksToIdenticalCiphertext() throws Exception {
        byte[] encrypted = WeakCrypto.aesEcbEncrypt("0123456789abcdef0123456789abcdef");
        assertArrayEquals(Arrays.copyOfRange(encrypted, 0, 16),
                Arrays.copyOfRange(encrypted, 16, 32));
    }

    @Test
    public void cbcStaticIvIsDeterministic() throws Exception {
        assertArrayEquals(WeakCrypto.aesCbcStaticIv("same-demo-plaintext"),
                WeakCrypto.aesCbcStaticIv("same-demo-plaintext"));
    }

    @Test
    public void desAndAesProduceDifferentCiphertextForDifferentPlaintext() throws Exception {
        assertNotEquals(WeakCrypto.hex(WeakCrypto.desEncrypt("first-demo")),
                WeakCrypto.hex(WeakCrypto.desEncrypt("other-demo")));
        assertNotEquals(WeakCrypto.hex(WeakCrypto.aesEcbEncrypt("first-demo")),
                WeakCrypto.hex(WeakCrypto.aesEcbEncrypt("other-demo")));
    }

    @Test
    public void predictableTokenRepeatsForEveryInstance() {
        assertEquals(WeakCrypto.predictableToken(), WeakCrypto.predictableToken());
        assertEquals(48, WeakCrypto.predictableToken().length());
    }
}
