class Quiet {
    // Signature.getInstance("SHA256withRSA") was here until version 3.
    String greeting() {
        return "The desserts are served at eight";
    }

    java.security.MessageDigest digest() throws Exception {
        return java.security.MessageDigest.getInstance("SHA-256");
    }
}
