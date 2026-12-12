import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import org.bedplate.crypto.BedplateCrypto;

class Smoke {
    static void require(boolean good) {
        if (!good) throw new AssertionError("Bedplate SDK check failed");
    }

    static void run(String cli, Path cwd, String... args) throws Exception {
        var command = new ArrayList<String>();
        command.add(cli);
        command.addAll(Arrays.asList(args));
        var process = new ProcessBuilder(command).directory(cwd.toFile()).inheritIO().start();
        require(process.waitFor() == 0);
    }

    public static void main(String[] args) throws Exception {
        try (var keys = BedplateCrypto.generateKemKeyPair()) {
            var encapsulation = BedplateCrypto.encapsulate(keys.publicKey());
            try (var a = encapsulation.sharedSecret(); var b = keys.decapsulate(encapsulation.ciphertext())) {
                var one = a.export();
                var two = b.export();
                require(MessageDigest.isEqual(one, two));
                Arrays.fill(one, (byte) 0);
                Arrays.fill(two, (byte) 0);
            }
        }

        try (var signing = BedplateCrypto.generateSigningKeyPair()) {
            var message = "Rust and JVM".getBytes(StandardCharsets.UTF_8);
            var signature = signing.sign(message);
            require(BedplateCrypto.verify(signing.publicKey(), message, signature));
            require(!BedplateCrypto.verify(signing.publicKey(), new byte[0], signature));

            var cli = System.getenv("BPCRYPTO_BIN");
            if (cli != null) {
                var dir = Files.createTempDirectory("bedplate-java-");
                try {
                    Files.write(dir.resolve("message"), message);
                    Files.write(dir.resolve("java.raw"), signing.publicKey());
                    Files.write(dir.resolve("java.sig"), signature);
                    run(cli, dir, "verify", "message", "--key", "java.raw", "--signature", "java.sig");
                    run(cli, dir, "key", "generate", "--algorithm", "ml-dsa-65",
                        "--public-out", "rust.raw", "--secret-out", "rust.der");
                    run(cli, dir, "sign", "message", "--key", "rust.der", "--output", "rust.sig");
                    require(BedplateCrypto.verify(Files.readAllBytes(dir.resolve("rust.raw")),
                        message, Files.readAllBytes(dir.resolve("rust.sig"))));
                } finally {
                    try (var files = Files.list(dir)) {
                        for (var file : files.toList()) Files.delete(file);
                    }
                    Files.delete(dir);
                }
            }
        }
        System.out.println("Bedplate JVM JNI tests passed.");
    }
}
