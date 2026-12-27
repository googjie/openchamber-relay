#!/bin/sh
# Run on a trusted computer. Never copy the whole output to a device.
set -eu
umask 077
host=${1:?usage: provision.sh HOST [NEW_DIRECTORY] [PORT]}
out=${2:-private}
port=${3:-443}
case "$host" in *[!a-z0-9.-]*|.*|*..*|*.) echo "Use a lowercase DNS name or IPv4 address" >&2; exit 1;; esac
case "$port" in ''|0*|*[!0-9]*) exit 1;; esac
test "$port" -le 65535
case "$host" in
 *[!0-9.]*) san=DNS:$host;;
 *) san=IP:$host;;
esac
mkdir "$out"
cd "$out"
mkdir router wsl android offline
cat > offline/ca.cnf <<'END'
[req]
distinguished_name=dn
x509_extensions=ca
[dn]
[ca]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
END
keygen(){
 openssl ecparam -name prime256v1 -genkey -noout -out "$1"
}
keygen offline/ca.key
openssl req -config offline/ca.cnf -new -x509 -sha256 -days 3650 -key offline/ca.key -subj "/CN=OC Relay $(openssl rand -hex 8)" -out router/ca.crt
issue(){
 name=$1
 file=$2
 usage=$3
 keygen "$file.key"
 openssl req -new -key "$file.key" -subj "/CN=$name" -out offline/request.csr
 {
  echo "basicConstraints=critical,CA:FALSE"
  echo "keyUsage=critical,digitalSignature"
  echo "extendedKeyUsage=$usage"
  if [ "$usage" = serverAuth ]; then echo "subjectAltName=$san"; fi
 } > offline/extensions
 openssl x509 -req -sha256 -days 365 -CA router/ca.crt -CAkey offline/ca.key -set_serial "0x$(openssl rand -hex 16)" -in offline/request.csr -extfile offline/extensions -out "$file.crt"
}
issue "$host" router/server serverAuth
issue WSL wsl/host clientAuth
issue OpenChamber-Android offline/phone clientAuth
cp offline/phone.crt router/phone.crt
cp wsl/host.crt router/
cp router/ca.crt wsl/
printf 'wss://%s:%s/ws\n' "$host" "$port" > wsl/relay.url
printf '{"host":"%s","port":%s,"ca":"%s","phone":"%s"}\n' "$host" "$port" \
 "$(openssl x509 -in router/ca.crt -outform der | openssl base64 -A)" \
 "$(openssl x509 -in router/phone.crt -outform der | openssl base64 -A)" > android/relay.json
openssl rand -hex 16 > offline/import-password.txt
echo "Android import password saved in offline/import-password.txt"
openssl pkcs12 -export -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 -inkey offline/phone.key -in router/phone.crt -name OpenChamber -passout file:offline/import-password.txt -out android/phone.p12
