package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    SSLContext ctx() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }
}
