package client
import ("crypto/tls"; "crypto/x509"; "os")
func dial() {
	pem, _ := os.ReadFile("certs/server.pem")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	tls.Dial("tcp", "x:443", cfg)
}
