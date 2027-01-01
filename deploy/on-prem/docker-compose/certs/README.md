# Certificate bundle

Only needed when DingoDocs has to trust your own certificate authority, for example for an internal identity provider or mail relay.

1. Put the full PEM bundle here as `ca-bundle.pem`: the usual public authorities and your own.
2. Make it readable for everyone (`chmod 644`), because the container does not run as root.
3. Set `DINGODOCS_SSL_CERT_FILE=/certs/ca-bundle.pem` in `.env` and run `docker compose -f compose.yaml up -d`.

Never put private keys in this folder.
