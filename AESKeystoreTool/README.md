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
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.bcfks changeit myaeskey BCFKS
### Exporting from PKCS12
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.p12 changeit myaeskey PKCS12

## Testing import functionality
### Generate AES 256 bit compatible Hex key for import
openssl rand -hex 32 > import-key.txt

### Import into BCFKS
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool import mykeystore.bcfks changeit testimportkey   7a5e4645e7d86f399b5ba230f0e22fe72ace233c30ee2d3c418358b3cf1e9f23 BCFKS
### Export the imported key
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.bcfks changeit testimportkey BCFKS

### Import into PKCS12
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool import mykeystore.p12 changeit testimportkey   7a5e4645e7d86f399b5ba230f0e22fe72ace233c30ee2d3c418358b3cf1e9f23 PKCS12
### Export the imported key
java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.p12 changeit testimportkey PKCS12

## Example Output
```
vagrant@jumpbox:~/keystore-testing$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool import mykeystore.bcfks changeit testimportkey \
>   7a5e4645e7d86f399b5ba230f0e22fe72ace233c30ee2d3c418358b3cf1e9f23 BCFKS
[+] BCFIPS provider registered successfully.
✅ Successfully imported AES-256 key
   Alias : testimportkey
   Type  : BCFKS
   File  : mykeystore.bcfks
vagrant@jumpbox:~/keystore-testing$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.bcfks changeit testimportkey BCFKS
[+] BCFIPS provider registered successfully.
✅ AES Key exported successfully
   Alias     : testimportkey
   Algorithm : AES
   Length    : 256 bits
   Hex       : 7A5E4645E7D86F399B5BA230F0E22FE72ACE233C30EE2D3C418358B3CF1E9F23
   Base64    : el5GRefYbzmbW6Iw8OIv5yrOIzww7i08QYNYs88enyM=
vagrant@jumpbox:~/keystore-testing$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool import mykeystore.p12 changeit testimportkey   7a5e4645e7d86f399b5ba230f0e22fe72ace233c30ee2d3c418358b3cf1e9f23 PKCS12
✅ Successfully imported AES-256 key
   Alias : testimportkey
   Type  : PKCS12
   File  : mykeystore.p12
vagrant@jumpbox:~/keystore-testing$ java -cp ".:bc-fips-2.1.2.jar" AESKeystoreTool export mykeystore.p12 changeit testimportkey PKCS12
✅ AES Key exported successfully
   Alias     : testimportkey
   Algorithm : AES
   Length    : 256 bits
   Hex       : 7A5E4645E7D86F399B5BA230F0E22FE72ACE233C30EE2D3C418358B3CF1E9F23
   Base64    : el5GRefYbzmbW6Iw8OIv5yrOIzww7i08QYNYs88enyM=
```
