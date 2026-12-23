package main
//go:debug tlsmlkem=0
import "os"
const envScheme = "KEM_SCHEME"
func main() {
	scheme := os.Getenv(envScheme)
	curve := os.Getenv("TLS_CURVES")
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SIGN_ALG=") {
		}
	}
}
