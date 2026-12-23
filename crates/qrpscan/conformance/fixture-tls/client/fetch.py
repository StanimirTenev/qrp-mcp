import ssl
ctx = ssl.create_default_context(cafile="certs/server.pem")
ctx.set_ecdh_curve("prime256v1")
ctx.load_verify_locations("/etc/ssl/ca.pem")
s = ctx.wrap_socket(sock, server_hostname="x")
