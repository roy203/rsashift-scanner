package bench;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.net.ssl.SSLContext;

public class App {
    static final String FAMILY = "SSL";

    SSLContext ctx() throws Exception {
        return SSLContext.getInstance(FAMILY + "v3");
    }
}
