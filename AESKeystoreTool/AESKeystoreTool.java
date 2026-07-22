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

        // Auto-register BCFIPS provider when using BCFKS
        if (args.length > 4 && "BCFKS".equalsIgnoreCase(args[args.length-1])) {
            try {
                Security.addProvider(new org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider());
                System.out.println("[+] BCFIPS provider registered successfully.");
            } catch (Exception e) {
                System.out.println("[!] Warning: Could not register BCFIPS provider: " + e.getMessage());
            }
        }

        try {
            switch (command) {
                case "import":
                    importKey(args);
                    break;
                case "export":
                    exportKey(args);
                    break;
                default:
                    printUsage();
            }
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static void importKey(String[] args) throws Exception {
        if (args.length < 6) {
            System.out.println("Usage: java AESKeystoreTool import <keystore> <storepass> <alias> <keyhex> <storetype>");
            return;
        }

        String keystoreFile = args[1];
        char[] storePass = args[2].toCharArray();
        String alias = args[3];
        String keyHex = args[4];
        String storeType = args[5];

        byte[] keyBytes = hexToBytes(keyHex);

        if (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32) {
            System.err.println("Error: AES key must be 16, 24, or 32 bytes long. Got: " + keyBytes.length);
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
        ks.setKeyEntry(alias, secretKey, storePass, null);

        try (FileOutputStream fos = new FileOutputStream(file)) {
            ks.store(fos, storePass);
        }

        System.out.println("✅ Successfully imported AES-" + (keyBytes.length * 8) + " key");
        System.out.println("   Alias : " + alias);
        System.out.println("   Type  : " + storeType);
        System.out.println("   File  : " + keystoreFile);
    }

    private static void exportKey(String[] args) throws Exception {
        if (args.length < 5) {
            System.out.println("Usage: java AESKeystoreTool export <keystore> <storepass> <alias> <storetype>");
            return;
        }

        String keystoreFile = args[1];
        char[] storePass = args[2].toCharArray();
        String alias = args[3];
        String storeType = args[4];

        KeyStore ks = KeyStore.getInstance(storeType);
        ks.load(new FileInputStream(keystoreFile), storePass);

        Key key = ks.getKey(alias, storePass);

        if (key == null) {
            System.err.println("Error: Key with alias '" + alias + "' not found.");
            return;
        }

        byte[] raw = key.getEncoded();

        System.out.println("✅ AES Key exported successfully");
        System.out.println("   Alias     : " + alias);
        System.out.println("   Algorithm : " + key.getAlgorithm());
        System.out.println("   Length    : " + raw.length * 8 + " bits");
        System.out.println("   Hex       : " + bytesToHex(raw));
        System.out.println("   Base64    : " + Base64.getEncoder().encodeToString(raw));
    }

    private static void printUsage() {
        System.out.println("AES Keystore Tool");
        System.out.println("Commands:");
        System.out.println("  import <keystore> <storepass> <alias> <keyhex> <storetype>");
        System.out.println("  export <keystore> <storepass> <alias> <storetype>");
        System.out.println("\nExample:");
        System.out.println("  java AESKeystoreTool export mykeystore.bcfks changeit myaeskey BCFKS");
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
