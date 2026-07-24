How to test this code

## Generate test keystores

### Generating PKCS12 keystore
keytool -genseckey   -alias myaeskey   -keyalg AES   -keysize 256   -storetype PKCS12   -keystore mykeystore.p12   -storepass changeit

### Generating BCFKS keystore
keytool -genseckey   -alias myaeskey   -keyalg AES   -keysize 256   -keystore mykeystore.bcfks   -storetype BCFKS   -providerclass org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider  -providerpath bc-fips-2.1.2.jar   -storepass changeit

## Compile the program code
javac -cp "bc-fips-2.1.2.jar" AESKeystoreTool.java

## Testing Export Functionality
### Exporting from BCFKS
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.bcfks changeit changeit myaeskey BCFKS
### Exporting from PKCS12
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.p12 changeit changeit myaeskey PKCS12

## Testing import functionality
### Generate AES 256 bit compatible Hex key for import
openssl rand -hex 32 > import-key.txt

### Import into BCFKS
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool import mykeystore.bcfks changeit changeit testimportkey   7a5e4645e7d86f399b5ba230f0e22fe72ace233c30ee2d3c418358b3cf1e9f23 BCFKS
### Export the imported key
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.bcfks changeit changeit testimportkey BCFKS

### Import into PKCS12
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool import mykeystore.p12 changeit changeit testimportkey   7a5e4645e7d86f399b5ba230f0e22fe72ace233c30ee2d3c418358b3cf1e9f23 PKCS12
### Export the imported key
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.p12 changeit changeit testimportkey PKCS12

## Example Output
```
BCFKS
vagrant@jumpbox:~/identity-platform/secret-agent/AESKeystoreTool$ keytool -genseckey -alias myaeskey -keyalg AES -keysize 256 -keystore mykeystore.bcfks -storetype BCFKS -providerclass org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider -providerpath bc-fips-2.1.2.jar -storepass changeit
Enter key password for <myaeskey>
        (RETURN if same as keystore password):
vagrant@jumpbox:~/identity-platform/secret-agent/AESKeystoreTool$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.bcfks changeit changeit myaeskey BCFKS
{"status":"✅ Key exported successfully","alias":"myaeskey","algorithm":"AES","length":"256 bits","hex":"22D8309150CEA8E6E26E07C59D4763BE75070C6D1990B21958267A5959D3A633","base64":"ItgwkVDOqObibgfFnUdjvnUHDG0ZkLIZWCZ6WVnTpjM="}
vagrant@jumpbox:~/identity-platform/secret-agent/AESKeystoreTool$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool import mykeystore.bcfks changeit changeit testimportkey 7a5e4645e7d86f399b5ba230f0e22fe72ace233c30ee2d3c418358b3cf1e9f23 BCFKS
{"status":"✅ Key imported successfully","alias":"testimportkey","length":"256 bits","storetype":"BCFKS"}
vagrant@jumpbox:~/identity-platform/secret-agent/AESKeystoreTool$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.bcfks changeit changeit testimportkey BCFKS
{"status":"✅ Key exported successfully","alias":"testimportkey","algorithm":"AES","length":"256 bits","hex":"7A5E4645E7D86F399B5BA230F0E22FE72ACE233C30EE2D3C418358B3CF1E9F23","base64":"el5GRefYbzmbW6Iw8OIv5yrOIzww7i08QYNYs88enyM="}

PKCS12
vagrant@jumpbox:~/identity-platform/secret-agent/AESKeystoreTool$ keytool -genseckey -alias myaeskey -keyalg AES -keysize 256 -storetype PKCS12 -keystore mykeystore.p12 -storepass changeit
vagrant@jumpbox:~/identity-platform/secret-agent/AESKeystoreTool$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.p12 changeit myaeskey PKCS12
{"status":"ERROR","message":"Usage: export <keystore> <storepass> <keypass> <alias> <storetype>"}
vagrant@jumpbox:~/identity-platform/secret-agent/AESKeystoreTool$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.p12 changeit changeit myaeskey PKCS12
{"status":"✅ Key exported successfully","alias":"myaeskey","algorithm":"AES","length":"256 bits","hex":"5DE61A1BDC2F465127248005C4DD8343EC6988218483A1828ADDCD9530CD353F","base64":"XeYaG9wvRlEnJIAFxN2DQ+xpiCGEg6GCit3NlTDNNT8="}
vagrant@jumpbox:~/identity-platform/secret-agent/AESKeystoreTool$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool import mykeystore.p12 changeit changeit testimportkey 7a5e4645e7d86f399b5ba230f0e22fe72ace233c30ee2d3c418358b3cf1e9f23 PKCS12
{"status":"✅ Key imported successfully","alias":"testimportkey","length":"256 bits","storetype":"PKCS12"}
vagrant@jumpbox:~/identity-platform/secret-agent/AESKeystoreTool$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.p12 changeit changeit testimportkey PKCS12
{"status":"✅ Key exported successfully","alias":"testimportkey","algorithm":"AES","length":"256 bits","hex":"7A5E4645E7D86F399B5BA230F0E22FE72ACE233C30EE2D3C418358B3CF1E9F23","base64":"el5GRefYbzmbW6Iw8OIv5yrOIzww7i08QYNYs88enyM="}

```
