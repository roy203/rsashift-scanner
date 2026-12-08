package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    byte[] tag(Key k, byte[] m) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(k);
        return mac.doFinal(m);
    }
}
