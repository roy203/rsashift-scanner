package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    Cipher make() throws Exception {
        return Cipher.getInstance("DESede/ECB/PKCS5Padding");
    }
}
