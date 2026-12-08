package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    byte[] seal(Key k, byte[] m) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, k, new IvParameterSpec("fedcba9876543210".getBytes()));
        return c.doFinal(m);
    }
}
