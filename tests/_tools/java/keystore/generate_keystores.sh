#!/usr/bin/env bash
#
# Generate the keystores for tests/java/keystore/test_keystore.py.
#
# Every keystore has the same root certificate, and most of them also the same private key, with a certificate chain of
# three certificates. They are created by the keytool of the JDKs in the eclipse-temurin Docker images, by OpenSSL and by
# Hadoop:
#
#   keystore.jks        JDK 8. The private key has a password of its own.
#   converted.jceks     JDK 8. The same keystore, converted to JCEKS. This doesn't change the encryption of the key.
#   legacy.p12          JDK 8. Encrypted with RC2 and Triple DES, and a MAC with SHA-1.
#   keystore.jceks      JDK 27. Also has a secret key and a password.
#   keystore.p12        JDK 27. The same entries, encrypted with PBES2, and with a MAC of PBMAC1.
#   passwordless.p12    JDK 27. Has no encryption and no MAC, like the cacerts file of the JDK since version 18.
#   openssl.p12         OpenSSL. Encrypted with RC4 and DES. The key has no alias, and there is another certificate with
#                       the same name as the intermediate certificate.
#   hadoop.jceks        Hadoop. Only has a secret key, and the metadata of that key as an object of a class of Hadoop.
#
# Finally, Java prints the keys and certificates that it reads from the keystores, which are the expected values of the
# tests.
#
# Requires Docker, e.g.:
#
#     tests/_tools/java/keystore/generate_keystores.sh
#
# By default the keystores are written to tests/_data/java/keystore/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${SCRIPT_DIR}/../../../_data/java/keystore}"

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

# Usage: run IMAGE
run() {
    docker run --rm --interactive --user "$(id -u):$(id -g)" --env LC_ALL=C.UTF-8 --volume "${OUT_DIR}:/out" "$1" sh -eu
}

run eclipse-temurin:8-jdk <<'SCRIPT'
cd "$(mktemp -d)"

# A certificate authority, with an intermediate certificate
ca="-keystore ca.jks -storetype JKS -storepass changeit"
for name in "root:Dissect Root CA" "intermediate:Dissect Intermediate CA" "server:localhost"; do
    keytool -genkeypair -alias "${name%%:*}" -dname "CN=${name#*:}" -keyalg RSA -keysize 2048 -validity 36500 \
        -ext bc:c=ca:true -keypass changeit ${ca}
done
keytool -exportcert -rfc -alias root ${ca} >root.pem
keytool -certreq -alias intermediate ${ca} |
    keytool -gencert -rfc -alias root -validity 36500 -ext bc:c=ca:true,pathlen:0 ${ca} >intermediate.pem
keytool -certreq -alias server ${ca} |
    keytool -gencert -rfc -alias intermediate -validity 36500 -ext san=dns:localhost ${ca} >server.pem
keytool -importcert -noprompt -alias intermediate -file intermediate.pem ${ca}
keytool -importcert -noprompt -alias server -file server.pem ${ca}

# Usage: create TYPE OUTPUT KEY_PASSWORD
create() {
    keytool -importkeystore -noprompt -srckeystore ca.jks -srcstoretype JKS -srcstorepass changeit -srcalias server \
        -destkeystore "$2" -deststoretype "$1" -deststorepass changeit -destkeypass "$3"
    keytool -importcert -noprompt -alias "root 🔑" -file root.pem -keystore "$2" -storetype "$1" -storepass changeit
}

create JKS /out/keystore.jks pässwörd
create PKCS12 /out/legacy.p12 changeit

# This also writes the keystore in the format of the store type
cp /out/keystore.jks /out/converted.jceks
keytool -storepasswd -keystore /out/converted.jceks -storetype JCEKS -storepass changeit -new changeit2
SCRIPT

# Hadoop needs the user of the image, which may not have access to the output directory
docker run --rm --interactive --platform linux/amd64 --env HADOOP_KEYSTORE_PASSWORD=changeit --entrypoint sh \
    apache/hadoop:3.4.1 -eu >"${OUT_DIR}/hadoop.jceks" <<'SCRIPT'
hadoop key create hadoop -size 256 -provider jceks://file/tmp/hadoop.jceks >&2
cat /tmp/hadoop.jceks
SCRIPT

run eclipse-temurin:27-jdk <<'SCRIPT'
cd "$(mktemp -d)"
source="-srckeystore /out/keystore.jks -srcstoretype JKS -srcstorepass changeit"

jceks="-keystore /out/keystore.jceks -storetype JCEKS -storepass pässwörd"
keytool -importkeystore -noprompt ${source} -srcalias server -srckeypass pässwörd \
    -destkeystore /out/keystore.jceks -deststoretype JCEKS -deststorepass pässwörd -destkeypass pässwörd
keytool -exportcert -rfc -alias "root 🔑" -keystore /out/keystore.jks -storepass changeit >root.pem
keytool -importcert -noprompt -alias "root 🔑" -file root.pem ${jceks}
keytool -genseckey -alias aes -keyalg AES -keysize 256 -keypass pässwörd ${jceks}
printf 'correct horse\ncorrect horse\n' | keytool -importpass -alias password -keypass pässwörd ${jceks}

# JDK 28 uses PBMAC1 by default
keytool -J-Dkeystore.pkcs12.macAlgorithm=PBEWithHmacSHA256 -importkeystore -noprompt \
    -srckeystore /out/keystore.jceks -srcstoretype JCEKS -srcstorepass pässwörd \
    -destkeystore /out/keystore.p12 -deststoretype PKCS12 -deststorepass pässwörd

keytool -J-Dkeystore.pkcs12.certProtectionAlgorithm=NONE -J-Dkeystore.pkcs12.macAlgorithm=NONE \
    -importcert -noprompt -alias "root 🔑" -file root.pem \
    -keystore /out/passwordless.p12 -storetype PKCS12 -storepass changeit

keytool -importkeystore -noprompt ${source} -srcalias server -srckeypass pässwörd \
    -destkeystore server.p12 -deststoretype PKCS12 -deststorepass changeit
openssl pkcs12 -in server.p12 -passin pass:changeit -noenc -out server.pem
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -keyout other.key -out other.pem \
    -subj "/CN=Dissect Intermediate CA" -days 36500
cat other.pem server.pem >openssl.pem
openssl pkcs12 -export -in openssl.pem -caname other -passout pass:changeit -out /out/openssl.p12 \
    -provider default -provider legacy -certpbe PBE-MD5-DES -keypbe PBE-SHA1-RC4-128

cat >Dump.java <<'JAVA'
import java.io.File;
import java.security.Key;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.HexFormat;

public class Dump {
    static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    // Usage: Dump (FILE PASSWORD KEY_PASSWORD)...
    public static void main(String[] args) throws Exception {
        for (int i = 0; i < args.length; i += 3) {
            KeyStore store = KeyStore.getInstance(new File(args[i]), args[i + 1].toCharArray());
            System.out.printf("%n%s (%s)%n", args[i], store.getType());

            for (String alias : Collections.list(store.aliases())) {
                // This is the current time if the entry has no date
                System.out.printf("  %s, %s%n", alias, store.getCreationDate(alias).toInstant());

                try {
                    Key key = store.getKey(alias, args[i + 2].toCharArray());
                    if (key != null) {
                        System.out.printf("    %s key %s%n", key.getAlgorithm(), sha256(key.getEncoded()));
                    }
                } catch (UnrecoverableKeyException e) {
                    // Java only reads objects of its own classes
                    System.out.printf("    %s%n", e.getMessage());
                }

                Certificate[] certificates = {store.getCertificate(alias)};
                if (store.getCertificateChain(alias) != null) {
                    certificates = store.getCertificateChain(alias);
                }
                for (Certificate certificate : certificates) {
                    if (certificate != null) {
                        System.out.printf("    certificate %s%n", sha256(certificate.getEncoded()));
                    }
                }
            }
        }
    }
}
JAVA
java Dump.java \
    /out/keystore.jks changeit pässwörd \
    /out/converted.jceks changeit2 pässwörd \
    /out/legacy.p12 changeit changeit \
    /out/keystore.jceks pässwörd pässwörd \
    /out/keystore.p12 pässwörd pässwörd \
    /out/passwordless.p12 changeit changeit \
    /out/openssl.p12 changeit changeit \
    /out/hadoop.jceks changeit changeit
# Java ignores this certificate
openssl x509 -in other.pem -outform DER | sha256sum

gzip --best --no-name --force /out/*.jks /out/*.jceks /out/*.p12
SCRIPT
