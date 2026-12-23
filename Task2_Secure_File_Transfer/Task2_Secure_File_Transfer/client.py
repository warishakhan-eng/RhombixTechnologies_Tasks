"""Client: all encryption and decryption happens here, never on the server."""
import argparse, base64, getpass, hashlib, json, os, sys
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

URL = "https://127.0.0.1:5000"
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode

def call(method, path, **kw):
    r = requests.request(method, URL + path, verify="cert.pem", timeout=30, **kw)
    if not r.ok:
        sys.exit(f"Error {r.status_code}: {r.json().get('error') if 'json' in r.headers.get('content-type', '') else r.text}")
    return r.json()

def private_key(user, pw):
    with open(f"keys/{user}.pem", "rb") as f:
        return serialization.load_pem_private_key(f.read(), pw.encode())

def public_key(user, auth):
    pem = call("GET", f"/key/{user}", auth=auth)["public_key"].encode()
    print(f"{user} key fingerprint: {hashlib.sha256(pem).hexdigest()[:32]}")
    return serialization.load_pem_public_key(pem)

def signed_bytes(m):
    return json.dumps([m[k] for k in ("sender", "recipient", "name", "key", "nonce", "data")]).encode()

def main():
    p = argparse.ArgumentParser()
    p.add_argument("command", choices=["register", "send", "inbox", "get"])
    p.add_argument("user")
    p.add_argument("args", nargs="*", help="send: FILE RECIPIENT | get: FILE_ID")
    a = p.parse_args()
    need = {"register": 0, "send": 2, "inbox": 0, "get": 1}[a.command]
    if len(a.args) != need:
        p.error(f"{a.command} needs {need} extra argument(s)")
    pw = os.environ.get("SFT_PASSWORD") or getpass.getpass()
    auth = (a.user, pw)

    if a.command == "register":
        os.makedirs("keys", exist_ok=True)
        path = f"keys/{a.user}.pem"
        if os.path.exists(path):
            sys.exit("key already exists for this user")
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
        call("POST", "/register", json=dict(username=a.user, password=pw, public_key=pub.decode()))
        with open(path, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.BestAvailableEncryption(pw.encode())))
        print("Registered. Private key saved in", path)

    elif a.command == "send":
        file, to = a.args
        me = private_key(a.user, pw)
        aes, nonce = AESGCM.generate_key(256), os.urandom(12)
        with open(file, "rb") as f:
            plain = f.read()
        name = os.path.basename(file)
        aad = json.dumps([a.user, to, name]).encode()
        m = dict(sender=a.user, recipient=to, name=name, nonce=b64(nonce),
                 data=b64(AESGCM(aes).encrypt(nonce, plain, aad)),
                 key=b64(public_key(to, auth).encrypt(aes, OAEP)))
        m["signature"] = b64(me.sign(signed_bytes(m), PSS, hashes.SHA256()))
        print("Sent. File ID:", call("POST", "/files", json=m, auth=auth)["id"])

    elif a.command == "inbox":
        for f in call("GET", "/files", auth=auth):
            print(f["id"], f["sender"], f["name"])

    else:
        m = call("GET", f"/files/{a.args[0]}", auth=auth)
        public_key(m["sender"], auth).verify(unb64(m["signature"]), signed_bytes(m), PSS, hashes.SHA256())
        aes = private_key(a.user, pw).decrypt(unb64(m["key"]), OAEP)
        aad = json.dumps([m["sender"], a.user, m["name"]]).encode()
        plain = AESGCM(aes).decrypt(unb64(m["nonce"]), unb64(m["data"]), aad)
        out = "received_" + os.path.basename(m["name"])
        with open(out, "xb") as f:
            f.write(plain)
        print("Signature verified, file decrypted:", out)

if __name__ == "__main__":
    main()
