package fixtures;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.*;
import javax.crypto.spec.IvParameterSpec;
import javax.net.ssl.SSLContext;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

class JcaPositive {
    static final int RSA_BITS = 1024;
    static final String TRANSFORM = "AES/ECB/PKCS5Padding";

    void run(Key key) throws Exception {
        Cipher ecb = Cipher.getInstance(TRANSFORM);  // rsashift-expect: RS-JAVA-JCA-CIPHER
        Cipher cbc = Cipher.getInstance("AES/CBC/PKCS5Padding");  // rsashift-expect: RS-JAVA-JCA-CIPHER
        cbc.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(new byte[16]));
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");  // rsashift-expect: RS-JAVA-JCA-KEYPAIRGENERATOR
        kpg.initialize(RSA_BITS);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");  // rsashift-expect: RS-JAVA-JCA-KEYPAIRGENERATOR
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        KeyGenerator kg = KeyGenerator.getInstance("DES");  // rsashift-expect: RS-JAVA-JCA-KEYGENERATOR
        MessageDigest md = MessageDigest.getInstance("MD5");  // rsashift-expect: RS-JAVA-JCA-MESSAGEDIGEST
        Signature sig = Signature.getInstance("SHA1withRSA");  // rsashift-expect: RS-JAVA-JCA-SIGNATURE
        KeyAgreement ka = KeyAgreement.getInstance("DH");  // rsashift-expect: RS-JAVA-JCA-KEYAGREEMENT
        Mac mac = Mac.getInstance("HmacSHA256");  // rsashift-expect: RS-JAVA-JCA-MAC
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");  // rsashift-expect: RS-JAVA-JCA-SECRETKEYFACTORY
        SSLContext tls = SSLContext.getInstance("TLSv1");  // rsashift-expect: RS-JAVA-JSSE-SSLCONTEXT
        SecureRandom sr = new SecureRandom();  // rsashift-expect: RS-JAVA-SECURERANDOM
        java.util.Random weak = new java.util.Random();  // rsashift-expect: RS-JAVA-UTIL-RANDOM
        Security.addProvider(new BouncyCastleProvider());  // rsashift-expect: RS-JAVA-BOUNCYCASTLE-PROVIDER
    }
}
