# tests/deploy-check/openbao.hcl
#
# The throwaway store of the deploy check's kv stage (openbao.yml). Server
# mode, not dev mode: raft storage on a volume (one node), TLS, and a real init
# and unseal.

ui            = false
disable_mlock = true

storage "raft" {
  path    = "/kv/data"
  node_id = "openbao"
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/kv/etc/server.crt"
  tls_key_file  = "/kv/etc/server.key"
}

api_addr     = "https://openbao:8200"
cluster_addr = "https://openbao:8201"
