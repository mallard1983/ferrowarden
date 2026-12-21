# The configuration of the test stack's KV server (docker-compose.test.yml,
# kv-server). Server mode, not dev mode: storage on a volume, TLS with the
# internal CA's certificate (the same one Vaultwarden serves), and a real init
# and unseal, which kv-setup does. The same file configures OpenBao and
# HashiCorp Vault.
#
# The storage is the integrated one (`raft`, a single node): OpenBao 2.7 no
# longer has the `file` backend, and raft keeps its data in files on the
# volume just the same. `disable_mlock` is needed by Vault with raft; OpenBao
# warns that it does not know it, and carries on. Test stack only.

ui            = false
disable_mlock = true

storage "raft" {
  path    = "/kv/data"
  node_id = "kv-server"
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  # vaultwarden.pem (the vaultwarden-tls volume) holds the certificate, then
  # its key: the one file is both.
  tls_cert_file = "/tls/vaultwarden.pem"
  tls_key_file  = "/tls/vaultwarden.pem"
}

api_addr     = "https://kv-server:8200"
cluster_addr = "https://kv-server:8201"
