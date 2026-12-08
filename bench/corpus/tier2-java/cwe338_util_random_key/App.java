package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    byte[] key() {
        byte[] k = new byte[32];
        new java.util.Random().nextBytes(k);
        return k;
    }
}
