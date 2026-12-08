package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    Cipher open(boolean compat) throws Exception {
        return Cipher.getInstance(compat ? "DES/ECB/PKCS5Padding" : "AES/GCM/NoPadding");
    }
}
