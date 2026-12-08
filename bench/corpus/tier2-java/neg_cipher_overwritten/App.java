package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    Cipher open() throws Exception {
        String t = "AES/ECB/PKCS5Padding";
        t = "AES/GCM/NoPadding";
        return Cipher.getInstance(t);
    }
}
