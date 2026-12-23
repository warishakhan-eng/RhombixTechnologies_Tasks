# Secure File Transfer (with SOC monitoring)

End-to-end encrypted file transfer: AES-256-GCM for files, RSA-3072-OAEP for key wrapping,
RSA-PSS signatures, TLS, hashed passwords, per-recipient access control, JSON audit logs.

## Run
    pip install -r requirements.txt
    python server.py                      # terminal 1
    python client.py register alice       # terminal 2 (run from the same folder)
    python client.py register bob
    python client.py send alice secret.txt bob
    python client.py inbox bob
    python client.py get bob FILE_ID

## Detection rules (logs/alerts.log)
| Rule | Trigger | Severity |
|---|---|---|
| BRUTE_FORCE | 5 failed logins in 5 minutes (then blocked) | high |
| UNAUTHORIZED_ACCESS | request for a file that is not yours or does not exist | medium |
| MASS_DOWNLOAD | more than 10 downloads in 1 minute | medium |

## Demo
1. Send a file from alice to bob, then open data/*.json: the content is ciphertext.
2. As alice, run `get alice FILE_ID`: access is denied and an alert is logged.
3. Enter a wrong password 5 times: BRUTE_FORCE alert.

## Limitations
- Local learning project using Flask's development server and a self-signed certificate.
- Public keys come from the server: compare fingerprints with the other user directly.
- File names and sender/recipient are visible to the server.
- Failed-login counters reset when the server restarts.
