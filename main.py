import gostcrypto
from asn1crypto import cms
from pprint import pprint
import binascii
from pygost import gost3410

hash_obj = gostcrypto.gosthash.new('streebog256')

with open("Свидетельство Купсик К.Г. ГИП И.pdf.pdf", "rb") as f:
    data = f.read()

hash_obj.update(data)

result = hash_obj.hexdigest()

print("хэш:", result)

with open("Свидетельство Купсик К.Г. ГИП И.pdfSGN1.sig", "rb") as f:
    data = f.read()
    
con_inf = cms.ContentInfo.load(data)
sig = con_inf['content']

pprint(sig['digest_algorithms'][0]['algorithm'].dotted)

raw = sig['certificates'][0].chosen.dump()

with open('raw.der', 'wb') as f:
    f.write(raw)

podpis = sig['signer_infos'][0]["signature"].native
print('подпись:', podpis.hex())

with open("raw.der", "rb") as f:
    data = f.read()

hex_data = binascii.hexlify(data).decode()

pos = hex_data.find("034200")
if pos == -1:
    pos = hex_data.find("034300")

if pos != -1:
    start = pos + 6  
    key = bytes.fromhex(hex_data[start:start + 130])  

    if key[0] == 0x04:
        x = key[1:33]
        y = key[33:]
        print("x:", x.hex())
        print("y:", y.hex())

digest = binascii.unhexlify("c529b5a58024163aac641ba9d1752880edaac6b4096bd18bac27bb10dc9a4825")
sig = binascii.unhexlify("4eb648784095e1708864f14a03439f5df2659b1eb6f15dbf8fad69903ff8733cedf0c2e8301ed00177dfe313b753b6e67235f8c57ba04c13b119a256f4960856")
x = binascii.unhexlify("40c1ad4bc8dfd4d9c018c0979538a6f080cf99a76e3e30c7fb1fa38fda53f59f")
y = binascii.unhexlify("99c6ce7bc39f266a39b51a0a350f5ddebcadaecbac56367c57111740b03880e0")

curve = gost3410.CURVES["id-tc26-gost-3410-2012-256-paramSetA"]

pub_key = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))

valid = gost3410.verify(curve, pub_key, digest, sig)
print("подпись корректна" if valid else "подпись не корректна")