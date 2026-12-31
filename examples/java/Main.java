// java Main.java DIR cbom.json    (qrpscan on the PATH: cargo install qrpscan)
import java.nio.file.Files;
import java.nio.file.Path;

public class Main {
    public static void main(String[] args) throws Exception {
        Process scan = new ProcessBuilder("qrpscan", "cbom", args[0], "--out", args[1]).inheritIO().start();
        if (scan.waitFor() != 0) {   // anything but 0: there is no result
            System.err.println("qrpscan did not finish");
            System.exit(2);
        }
        // A CycloneDX 1.6 document: read it with cyclonedx-core-java or any JSON library.
        System.out.println("wrote " + args[1] + ", " + Files.size(Path.of(args[1])) + " bytes");
    }
}
