package example;

import java.security.*;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.net.ssl.SSLContext;

public class CryptoService {
    // KeyPairGenerator.getInstance("RSA") in a comment must not match.

    public void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // EXPECT: java-keypairgen-classical
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        Signature s = Signature.getInstance("SHA256withECDSA"); // EXPECT: java-signature-classical
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // EXPECT: java-cipher-rsa
        KeyAgreement ka = KeyAgreement.getInstance("X25519"); // EXPECT: java-keyagreement-classical
        SSLContext ctx = SSLContext.getInstance("TLSv1.2"); // EXPECT: java-sslcontext-tls12

        // ML-KEM (JDK 24+) is quantum-safe: no finding.
        KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-KEM-768");
    }
}
