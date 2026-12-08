package fixtures;

import com.example.crypto.Cipher;
import com.example.security.*;

class JcaNegative {
    // Look-alike APIs from other packages must not match.
    void run() throws Exception {
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        KeyPairGenerator.getInstance("RSA");
        MessageDigest.getInstance("MD5");
        Signature.getInstance("SHA1withRSA");
        SecureRandom r = new SecureRandom();
        String s = "javax.crypto.Cipher.getInstance(\"DES\")";
        String unknown = javax.crypto.Cipher.class.getName();
    }
}
