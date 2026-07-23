import java.io.*;
import java.security.*;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

public class AESKeystoreTool {

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            printUsage();
            return;
        }

        String command = args[0].toLowerCase();

        // Register BCFIPS provider automatically when using BCFKS
        if (args.length > 1 && "BCFKS".equalsIgnoreCase(args[args.length - 1])) {
            try {
                Security.addProvider(new org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider());
            } catch (Exception ignored) {}
        }

        try {
            switch (command) {
                case "import":
                    importKey(args);
                    break;
                case "export":
                    exportKeyJson(args);
                    break;
                default:
                    printUsage();
            }
        } catch (Exception e) {
            System.out.printf("{\"status\":\"ERROR\",\"message\":\"%s\"}%n", e.getMessage().replace("\"", "\\\""));
        }
    }

    private static void importKey(String[] args) throws Exception {
        if (args.length < 7) {
            System.out.println("{\"status\":\"ERROR\",\"message\":\"Usage: import <keystore> <storepass> <keypass> <alias> <keyhex> <storetype>\"}");
            return;
        }

        String keystoreFile = args[1];
        char[] storePass = args[2].toCharArray();
        char[] keyPass   = args[3].toCharArray();
        String alias     = args[4];
        String keyHex    = args[5];
        String storeType = args[6];

        byte[] keyBytes = hexToBytes(keyHex);

        if (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32) {
            System.out.println("{\"status\":\"ERROR\",\"message\":\"AES key must be 16, 24, or 32 bytes\"}");
            return;
        }

        KeyStore ks = KeyStore.getInstance(storeType);
        File file = new File(keystoreFile);

        if (file.exists()) {
            ks.load(new FileInputStream(file), storePass);
        } else {
            ks.load(null, null);
        }

        SecretKeySpec secretKey = new SecretKeySpec(keyBytes, "AES");
        ks.setKeyEntry(alias, secretKey, keyPass, null);

        try (FileOutputStream fos = new FileOutputStream(file)) {
            ks.store(fos, storePass);
        }

        System.out.printf("{\"status\":\"✅ Key imported successfully\",\"alias\":\"%s\",\"length\":\"%d bits\",\"storetype\":\"%s\"}%n",
                alias, keyBytes.length * 8, storeType);
    }

    private static void exportKeyJson(String[] args) throws Exception {
        if (args.length < 6) {
            System.out.println("{\"status\":\"ERROR\",\"message\":\"Usage: export <keystore> <storepass> <keypass> <alias> <storetype>\"}");
            return;
        }

        String keystoreFile = args[1];
        char[] storePass = args[2].toCharArray();
        char[] keyPass   = args[3].toCharArray();
        String alias     = args[4];
        String storeType = args[5];

        KeyStore ks = KeyStore.getInstance(storeType);
        ks.load(new FileInputStream(keystoreFile), storePass);

        Key key = ks.getKey(alias, keyPass);
        if (key == null) {
            System.out.println("{\"status\":\"ERROR\",\"message\":\"Key not found or incorrect password\"}");
            return;
        }

        byte[] raw = key.getEncoded();
        String hex = bytesToHex(raw);
        String base64 = Base64.getEncoder().encodeToString(raw);

        System.out.printf("{\"status\":\"✅ Key exported successfully\",\"alias\":\"%s\",\"algorithm\":\"%s\",\"length\":\"%d bits\",\"hex\":\"%s\",\"base64\":\"%s\"}%n",
                alias, key.getAlgorithm(), raw.length * 8, hex, base64);
    }

    private static void printUsage() {
        System.out.println("{\"status\":\"INFO\",\"message\":\"Usage: AESKeystoreTool <import|export> ...\"}");
        System.out.println("{\"status\":\"INFO\",\"message\":\"import <keystore> <storepass> <keypass> <alias> <keyhex> <storetype>\"}");
        System.out.println("{\"status\":\"INFO\",\"message\":\"export <keystore> <storepass> <keypass> <alias> <storetype>\"}");
    }

    private static byte[] hexToBytes(String hex) {
        hex = hex.replaceAll("\\s+", "");
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                                + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }
}
