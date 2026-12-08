package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    private static final String MODE = "ECB";
    private static final String TRANSFORMATION = "AES/" + MODE + "/NoPadding";

    Cipher make() throws Exception {
        return Cipher.getInstance(TRANSFORMATION);
    }
}
