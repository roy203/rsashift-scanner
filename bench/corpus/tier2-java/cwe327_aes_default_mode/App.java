package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    byte[] seal(Key k, byte[] m) throws Exception {
        // A bare "AES" uses the provider default transformation, AES/ECB/PKCS5Padding.
        Cipher c = Cipher.getInstance("AES");
        c.init(Cipher.ENCRYPT_MODE, k);
        return c.doFinal(m);
    }
}
