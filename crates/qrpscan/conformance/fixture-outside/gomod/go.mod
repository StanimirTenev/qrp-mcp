module x
go 1.24
godebug tlsrsakex=1
godebug (
	rsa1024min=0
	http2client=0
)
