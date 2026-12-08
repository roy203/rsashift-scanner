package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    static final String ALG = "SHA-1";

    byte[] digest(byte[] m) throws Exception {
        MessageDigest md = MessageDigest.getInstance(ALG);
        return md.digest(m);
    }
}
