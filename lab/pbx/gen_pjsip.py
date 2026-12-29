"""Génère pjsip.conf : 20 extensions de test.

Mots de passe internes au laboratoire isolé (réseau Docker sans accès externe).
L'extension 1019 a un mot de passe volontairement faible, pour tester la détection
de force brute par l'IDS — jamais une credential réelle.
"""

print("[transport-udp]\ntype=transport\nprotocol=udp\nbind=0.0.0.0:5060\n")
for ext in range(1001, 1021):
    secret = "1234" if ext == 1019 else f"lab-{ext}-secret"
    print(f"""[{ext}]
type=endpoint
context=internal
disallow=all
allow=ulaw
allow=alaw
auth={ext}-auth
aors={ext}
rtp_symmetric=yes
[{ext}-auth]
type=auth
auth_type=userpass
username={ext}
password={secret}
[{ext}]
type=aor
max_contacts=2
remove_existing=yes
""")
