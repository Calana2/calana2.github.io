from sys import argv
from uuid import UUID
from hashlib import pbkdf2_hmac
from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import unpad
from zlib import decompress
from struct import unpack

def read_7bit_int(buf, idx):
    # LEB128
    result = 0
    shift = 0
    while True:
        b = buf[idx]; idx += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, idx
        shift += 7

def u32(b): return int.from_bytes(b, 'little')

class GUID():
    def __init__(self, guid: str):
        self._guid = guid

        u = UUID(guid)
        self._bytes = (u.fields[0].to_bytes(4, 'little') +
                       u.fields[1].to_bytes(2, 'little') +
                       u.fields[2].to_bytes(2, 'little') +   
                       u.bytes[8:16])
    def __bytes__(self):
        return self._bytes
    
GStruct2 = {"byte_0": 0, "byte_1": 0}

def load_rsc(filepath: str):
    with open(filepath, "rb") as f:
        idx = 0
        data = f.read()
        size = u32(data[:4]); idx += 4

        # 1. PBKDF2
        guid = GUID("4d571a93-b1fd-4d47-a9a0-e54b089fa1b3")
        derived_bytes = pbkdf2_hmac(hash_name="sha1", password=bytes(guid),
                                salt=bytes(guid), iterations=8, dklen=32)

        # 2. AES-128-CBC
        IV = derived_bytes[:16]
        KEY = derived_bytes[16:]
        cipher = AES.new(KEY, AES.MODE_CBC, IV)
        aes_output = unpad(cipher.decrypt(data[idx:idx+size]), AES.block_size)
        idx += size

        # 3. DES
        KEY = IV = aes_output
        print(f"DES key: {aes_output.hex()}")
        cipher = DES.new(KEY, DES.MODE_CBC, IV)
        size = u32(data[idx:idx+4]); idx += 4
        des_output = unpad(cipher.decrypt(data[idx:idx+size]), DES.block_size)
        final_output = des_output

        # 4. Decompress if needed
        if des_output[0] != 0:
            size = u32(des_output[1:5])
            final_output = decompress(des_output[5:], wbits=-15)
            assert len(final_output) == size
            idx = 0
        else:
            idx = 1

        # 5. Update GStruct2, update GUID if needed
        GStruct2["byte_0"] = final_output[idx]; idx += 1
        GStruct2["byte_1"] = final_output[idx]; idx += 1
        if final_output[idx] != 0:
            # ? I dont think I need this
            idx += 16
        idx += 1

        # 6. Parse tag:value
        serial = final_output[idx:]
        fsize = len(serial)
        idx = 0
        list_0 = []
        while idx != fsize:
            t = serial[idx]; idx += 1

            if t == 0:
                list_0.append(serial[idx] != 0); idx += 1

            elif t == 1:
                list_0.append(serial[idx]); idx += 1

            elif t == 2:
                size = unpack('<i', serial[idx:idx+4])[0]; idx += 4
                list_0.append(serial[idx:idx+size]); idx += size

            elif t == 3:
                b0 = serial[idx]; idx += 1
                ch = ''
                if b0 < 0x80:
                    ch = chr(b0)
                elif b0 & 0xE0 == 0xC0:
                    ch = serial[idx:idx+1].decode('utf-8'); idx += 1
                elif b0 & 0xF0 == 0xE0:
                    ch = serial[idx:idx+2].decode('utf-8'); idx += 2
                elif b0 & 0xF8 == 0xF0:
                    ch = serial[idx:idx+3].decode('utf-8'); idx += 3
                list_0.append(ch)

            elif t == 4:
                n, idx = read_7bit_int(serial, idx)
                s = serial[idx:idx+n].decode('utf-8', errors='replace'); idx += n
                list_0.append(list(s))

            elif t == 5:
                list_0.append(serial[idx:idx+16]); idx += 16

            elif t == 6:
                list_0.append(unpack('<d', serial[idx:idx+8])[0]); idx += 8

            elif t == 7:
                list_0.append(unpack('<i', serial[idx:idx+4])[0]); idx += 4

            elif t == 8:
                list_0.append(unpack('<q', serial[idx:idx+8])[0]); idx += 8

            elif t == 9:
                list_0.append(unpack('<b', serial[idx:idx+1])[0]); idx += 1

            elif t == 10:
                list_0.append(unpack('<h', serial[idx:idx+2])[0]); idx += 2

            elif t == 11:
                list_0.append(unpack('<f', serial[idx:idx+4])[0]); idx += 4

            elif t == 12:
                n, idx = read_7bit_int(serial, idx)
                list_0.append(serial[idx:idx+n].decode('utf-8', errors='replace')); idx += n

            elif t == 13:
                list_0.append(unpack('<I', serial[idx:idx+4])[0]); idx += 4

            elif t == 14:
                list_0.append(unpack('<Q', serial[idx:idx+8])[0]); idx += 8

            elif t == 15:
                list_0.append(unpack('<H', serial[idx:idx+2])[0]); idx += 2

            elif t == 16:
                # Thanks to Deepseek for these .NET to Python conversions 
                raw = unpack('<q', serial[idx:idx+8])[0]; idx += 8
                ticks = raw & 0x3FFFFFFFFFFFFFFF
                kind  = (raw >> 62) & 0x3
                # Ticks -> datetime: 1 tick = 100 ns; epoch .NET -> Unix = 62135596800 s
                secs  = ticks // 10_000_000 - 62135596800
                frac  = (ticks % 10_000_000) / 10_000_000
                from datetime import datetime, timezone
                dt = datetime.fromtimestamp(secs + frac, tz=timezone.utc)
                if kind != 1:                    # 0=Unspecified, 2=Local → naive
                    dt = dt.replace(tzinfo=None)
                list_0.append(dt)

            elif t == 17:
                n = u32(serial[idx:idx+4]); idx += 4
                arr = []
                for _ in range(n):
                    ln, idx = read_7bit_int(serial, idx)
                    arr.append(serial[idx:idx+ln].decode('utf-8', errors='replace'))
                    idx += ln
                list_0.append(arr)

            elif t == 18:
                raw = serial[idx:idx+16]; idx += 16
                # mixed-endian .NET → canonical
                b = raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:16]
                list_0.append(str(UUID(bytes=b)))

            elif t == 19:
                w = unpack('<i', serial[idx:idx+4])[0]; idx += 4
                h = unpack('<i', serial[idx:idx+4])[0]; idx += 4
                list_0.append((w, h))

            elif t == 20:
                x = unpack('<i', serial[idx:idx+4])[0]; idx += 4
                y = unpack('<i', serial[idx:idx+4])[0]; idx += 4
                w = unpack('<i', serial[idx:idx+4])[0]; idx += 4
                h = unpack('<i', serial[idx:idx+4])[0]; idx += 4
                list_0.append((x, y, w, h))

            elif t == 21:
                ln, idx = read_7bit_int(serial, idx)
                s = serial[idx:idx+ln].decode('utf-8', errors='replace'); idx += ln
                parts = tuple(int(p) for p in s.split('.'))
                list_0.append(parts) # (major, minor[, build[, revision]])
            else:
                print(f"Invalid tag {t} at offset {idx-1}")
                break

    # 7. Create dictionaries
    idx = 0
    array4 = []
    array5 = []

    n = list_0[0]
    for i in range(1, n + 1):
        array4.append(list_0[i])
    idx += n + 1

    n = list_0[idx]; idx += 1
    for i in range(idx, idx + n):
        array5.append(list_0[i])

    config = {}
    for i in range(0, len(array5), 2):
        config[array5[i]] = array5[i+1]

    # print configs (dictionary_0)
    print("===== CONFIG =====")
    for key, val in config.items():
        print("{}: {}".format(key , val))

    # print plugins (dictionary_0) and save the blobs
    print("\n\n===== PLUGINS =====")

    print(f"ClientPlugin DateTime: {array4[0]}")
    open(f"ClientPlugin.dll", "wb").write(array4[1]);

    i = 2
    n = 0
    while i + 3 < len(array4):
        n += 1
        print(f"Register {n}: id={array4[i]} | date={array4[i+1]} | name={array4[i+2]}")
        open(f"{array4[i+2]}.dll", "wb").write(array4[i+3])
        i += 4


if __name__ == "__main__":
    if len(argv) != 2:
        print(f"Usage: {argv[0]} resource.rsc")
        exit(0)
    load_rsc(argv[1])
