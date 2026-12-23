class Main {
  void f() throws Exception {
    Signature s = Signature.getInstance(System.getenv("SIG_ALG"));
    String a = System.getenv().getOrDefault("KEY_ALG", "RSA");
    TimeStampRequestGenerator gen = new TimeStampRequestGenerator();
    TimeStampRequest req = gen.generate(TSPAlgorithms.SHA256, digest);
    g.initialize(Integer.parseInt(System.getenv("KEY_BITS")));
  }
}
