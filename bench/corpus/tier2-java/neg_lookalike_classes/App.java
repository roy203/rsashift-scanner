package bench;

import com.example.legacy.Cipher;
import com.example.legacy.MessageDigest;

public class App {
    // Same simple names as JCA classes, different packages: not JCA calls.
    Object run() throws Exception {
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        return MessageDigest.getInstance("MD5");
    }
}
