package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    Cipher make(boolean legacy) throws Exception {
        String t = "AES/GCM/NoPadding";
        if (legacy) {
            t = "AES/ECB/PKCS5Padding";
        }
        return Cipher.getInstance(t);
    }
}
