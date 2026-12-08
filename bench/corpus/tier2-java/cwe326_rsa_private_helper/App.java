package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    KeyPair server() throws Exception {
        return generate(1024);
    }

    KeyPair client() throws Exception {
        return generate(1024);
    }

    private KeyPair generate(int bits) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(bits);
        return kpg.generateKeyPair();
    }
}
