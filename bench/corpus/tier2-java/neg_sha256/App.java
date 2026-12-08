package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    byte[] digest(byte[] m) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(m);
    }
}
