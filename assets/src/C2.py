#!/usr/bin/env python3
# fake_c2.py
# Falso C2 para NanoCore. Escucha en 0.0.0.0:54985, descifra/deserializa
# los paquetes entrantes y permite enviar paquetes construidos o bytes crudos.
#
# Uso: python fake_c2.py [--port 54985] [--host 0.0.0.0]
#
# Consola:
#   list                          → lista clientes conectados
#   use <id>                      → selecciona cliente
#   build <cmd> <sub> [args...]   → serializa+cifra+envía un paquete
#   <hex>                         → envía bytes crudos (ya cifrados) al cliente actual
#
# Args para build (cada prefijo fuerza su tag de serialización):
#   i:123  (int32,  tag 7)   b:1   (byte,    tag 1)   l:123  (int64/long, tag 8)
#   d:1.5  (double,tag 6)   f:1.5 (float,   tag 11)  bool:1/0  (bool, tag 0)
#   guid:<uuid> (tag 18)    dt:<iso8601> (tag 16)   bytes:<hex> (tag 2)
#   s:<texto> (string,tag 12)   arr:s1,s2,s3 (string[], tag 17)
#
# Los paquetes entrantes sin args (heartbeat cmd=6 subtipo=0, etc.) se IGNORAN.
#
# FIX: parse_arg ahora devuelve los bytes YA SERIALIZADOS con el tag correcto
# según el prefijo, en vez de devolver un valor Python suelto. Antes, l:99 se
# serializaba como byte (tag 1) porque 99 cabía en 0..255 y serialize_arg
# re-infería el tipo desde el valor, ignorando el prefijo "l:". Eso hacía que
# el cliente C# esperara un long (8 bytes) y recibiera un byte (1 byte),
# reventando el cast/deserialización en NanoCore.
 
import socket
import threading
import sys
from uuid import UUID
from struct import pack, unpack
from datetime import datetime, timezone
from zlib import compress, decompress
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
 
# ===== CONFIG =====
HOST = "0.0.0.0"
PORT = 54985
DES_KEY = bytes.fromhex("722018788c294897")   # key=IV
# ==================
 
 
# -------------------------
# Deserialización (tag 0..21)
# -------------------------
def read_7bit_int(buf, idx):
    result = 0; shift = 0
    while True:
        b = buf[idx]; idx += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, idx
        shift += 7
 
 
def u32(b): return int.from_bytes(b, 'little')
 
 
def deserialize(serial: bytes) -> list:
    list_0 = []; idx = 0; fsize = len(serial)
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
            if b0 < 0x80:
                ch = chr(b0)
            elif b0 & 0xE0 == 0xC0:
                ch = serial[idx:idx+1].decode('utf-8'); idx += 1
            elif b0 & 0xF0 == 0xE0:
                ch = serial[idx:idx+2].decode('utf-8'); idx += 2
            elif b0 & 0xF8 == 0xF0:
                ch = serial[idx:idx+3].decode('utf-8'); idx += 3
            else:
                ch = chr(b0)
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
            raw = unpack('<q', serial[idx:idx+8])[0]; idx += 8
            ticks = raw & 0x3FFFFFFFFFFFFFFF
            kind = (raw >> 62) & 0x3
            secs = ticks // 10_000_000 - 62135596800
            frac = (ticks % 10_000_000) / 10_000_000
            dt = datetime.fromtimestamp(secs + frac, tz=timezone.utc)
            if kind != 1:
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
            b = raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:16]
            list_0.append(UUID(bytes=b))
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
            list_0.append(tuple(int(p) for p in s.split('.')))
        else:
            raise ValueError(f"Invalid tag {t} at offset {idx-1}")
    return list_0
 
 
# -------------------------
# Serialización
# -------------------------
def write_7bit_int(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)
 
 
def _guid_bytes(v: UUID) -> bytes:
    # NanoCore serializa el Guid como little-endian en los 3 primeros campos
    # y big-endian en los 2 últimos (igual que .NET BinaryFormatter / su formato).
    return (v.fields[0].to_bytes(4, 'little') +
            v.fields[1].to_bytes(2, 'little') +
            v.fields[2].to_bytes(2, 'little') + v.bytes[8:16])
 
 
def _dt_bytes(v: datetime) -> bytes:
    dt = v.astimezone(timezone.utc)
    ticks = int((dt.timestamp() + 62135596800) * 10_000_000)
    raw = ticks & 0x3FFFFFFFFFFFFFFF
    raw |= (1 << 62)  # DateTimeKind.Utc
    return pack('<q', raw)
 
 
def _str_bytes(s: str) -> bytes:
    b = s.encode('utf-8')
    return write_7bit_int(len(b)) + b
 
 
# -------------------------
# parse_arg: token -> bytes YA serializados con el tag correcto
# -------------------------
def parse_arg(tok: str) -> bytes:
    # bool (tag 0)
    if tok.startswith("bool:"):
        return bytes([0, 1 if tok[5:] not in ("0", "false", "False") else 0])
    # byte (tag 1)
    if tok.startswith("b:"):
        return bytes([1, int(tok[2:]) & 0xFF])
    # bytes[] (tag 2): <i32 len><data>
    if tok.startswith("bytes:"):
        b = bytes.fromhex(tok[6:])
        return bytes([2]) + pack('<i', len(b)) + b
    # double (tag 6)
    if tok.startswith("d:"):
        return bytes([6]) + pack('<d', float(tok[2:]))
    # int32 (tag 7)
    if tok.startswith("i:"):
        return bytes([7]) + pack('<i', int(tok[2:]))
    # int64 / long (tag 8)
    if tok.startswith("l:"):
        return bytes([8]) + pack('<q', int(tok[2:]))
    # float (tag 11)
    if tok.startswith("f:"):
        return bytes([11]) + pack('<f', float(tok[2:]))
    # string (tag 12): <7bit len><utf8>
    if tok.startswith("s:"):
        return bytes([12]) + _str_bytes(tok[2:])
    # datetime (tag 16)
    if tok.startswith("dt:"):
        return bytes([16]) + _dt_bytes(datetime.fromisoformat(tok[3:]))
    # string[] (tag 17): <i32 count><7bit len><utf8>*
    if tok.startswith("arr:"):
        items = [x for x in tok[4:].split(",") if x != ""]
        out = bytes([17]) + pack('<i', len(items))
        for s in items:
            out += _str_bytes(s)
        return out
    # guid (tag 18)
    if tok.startswith("guid:"):
        return bytes([18]) + _guid_bytes(UUID(tok[5:]))
    # por defecto: string (tag 12)
    return bytes([12]) + _str_bytes(tok)
 
 
# -------------------------
# Armado de paquete
# -------------------------
def build_packet(cmd: int, subtipo: int, args: list,
                 guid: UUID = None, compress_flag: bool = False) -> bytes:
    # args es una lista de bytes ya serializados (cada uno con su tag).
    payload = bytearray()
    payload.append(1 if compress_flag else 0)
    payload.append(cmd & 0xFF)
    payload.append(subtipo & 0xFF)
    if guid:
        payload.append(1)
        payload += _guid_bytes(guid)
    else:
        payload.append(0)
    payload += b"".join(args)
 
    if compress_flag and len(payload) >= 860:
        body = compress(bytes(payload[1:]), level=9, wbits=-15)
        payload = bytearray([1]) + pack('<i', len(bytes(payload[1:]))) + body
    else:
        payload[0] = 0
    return bytes(payload)
 
 
def encrypt_packet(plain: bytes) -> bytes:
    cipher = DES.new(DES_KEY, DES.MODE_CBC, DES_KEY)
    return cipher.encrypt(pad(plain, DES.block_size))
 
 
def frame_packet(encrypted: bytes) -> bytes:
    return pack('<I', len(encrypted)) + encrypted
 
 
def make_packet(cmd: int, subtipo: int, args: list,
                guid: UUID = None, compress_flag: bool = False) -> bytes:
    plain = build_packet(cmd, subtipo, args, guid=guid, compress_flag=compress_flag)
    return frame_packet(encrypt_packet(plain))
 
 
def decrypt_packet(blob: bytes) -> bytes:
    cipher = DES.new(DES_KEY, DES.MODE_CBC, DES_KEY)
    plain = unpad(cipher.decrypt(blob), DES.block_size)
    if plain[0] != 0:
        size = u32(plain[1:5])
        plain = decompress(plain[5:], wbits=-15)
        assert len(plain) == size
    else:
        plain = plain[1:]
    return plain
 
 
def parse_packet(plain: bytes):
    if len(plain) < 2:
        return None
    comprimido = plain[0] != 0
    cmd_type = plain[1]
    subtipo = plain[2] if len(plain) > 2 else 0
    tiene_guid = plain[3] != 0 if len(plain) > 3 else False
    off = 4 if len(plain) > 3 else len(plain)
    guid = None
    if tiene_guid and off + 16 <= len(plain):
        raw = plain[off:off+16]; off += 16
        b = raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:16]
        guid = UUID(bytes=b)
    try:
        args = deserialize(plain[off:]) if off < len(plain) else []
    except Exception:
        return None
    return {
        "comprimido": comprimido,
        "cmd": cmd_type,
        "subtipo": subtipo,
        "guid": guid,
        "args": args,
    }
 
 
# -------------------------
# Servidor
# -------------------------
class Client:
    _next_id = 1
    def __init__(self, sock, addr):
        self.id = Client._next_id; Client._next_id += 1
        self.sock = sock
        self.addr = addr
        self.alive = True
        self.lock = threading.Lock()
 
    def send_raw(self, blob: bytes):
        with self.lock:
            self.sock.sendall(blob)
 
    def send_packet(self, cmd, subtipo, args, guid=None, compress_flag=False):
        blob = make_packet(cmd, subtipo, args, guid=guid, compress_flag=compress_flag)
        self.send_raw(blob)
        return blob
 
    def recv_loop(self):
        try:
            while self.alive:
                hdr = self._recv_exact(4)
                if not hdr:
                    break
                size = u32(hdr)
                if size == 0 or size > 10 * 1024 * 1024:
                    break
                blob = self._recv_exact(size)
                if blob is None:
                    break
                try:
                    plain = decrypt_packet(blob)
                except Exception:
                    continue
                pkt = parse_packet(plain)
                if pkt is None:
                    continue
                if not pkt["args"]:
                    continue  # heartbeat / sin args: ignorar
                self._log_packet(pkt)
        except Exception:
            pass
        finally:
            self.alive = False
            try: self.sock.close()
            except: pass
            SERVER.clients.pop(self.id, None)
            print(f"\n[!] C{self.id} desconectado ({self.addr[0]}:{self.addr[1]})")
 
    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf
 
    def _log_packet(self, pkt):
        print(f"\n[C{self.id}] <<< cmd={pkt['cmd']} subtipo={pkt['subtipo']} "
              f"comprimido={pkt['comprimido']} guid={pkt['guid']}")
        for i, v in enumerate(pkt['args']):
            if isinstance(v, bytes):
                print(f"    [{i:02d}] bytes({len(v)}): {v.hex()}")
            else:
                print(f"    [{i:02d}] {type(v).__name__}: {v!r}")
 
 
class Server:
    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.clients = {}
        self.current = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(5)
 
    def start(self):
        print(f"[+] Falso C2 escuchando en {self.host}:{self.port}")
        print(f"[+] DES key/IV: {DES_KEY.hex()}")
        threading.Thread(target=self._accept_loop, daemon=True).start()
 
    def _accept_loop(self):
        while True:
            try:
                s, addr = self.sock.accept()
                c = Client(s, addr)
                self.clients[c.id] = c
                if self.current is None:
                    self.current = c.id
                print(f"\n[+] C{c.id} conectado desde {addr[0]}:{addr[1]}")
                threading.Thread(target=c.recv_loop, daemon=True).start()
            except Exception as e:
                print(f"[!] accept error: {e}")
 
 
def main():
    global SERVER
    host, port = HOST, PORT
    if "--port" in sys.argv:
        port = int(sys.argv[sys.argv.index("--port")+1])
    if "--host" in sys.argv:
        host = sys.argv[sys.argv.index("--host")+1]
 
    SERVER = Server(host, port)
    SERVER.start()
 
    print("\nComandos: list | use <id> | build <cmd> <sub> [args...] | <hex> (crudo)")
    try:
        while True:
            line = input("c2> ").strip()
            if not line:
                continue
            parts = line.split()
            cmd = parts[0].lower()
 
            if cmd == "list":
                if not SERVER.clients:
                    print("(sin clientes)")
                for cid, c in SERVER.clients.items():
                    mark = "*" if cid == SERVER.current else " "
                    print(f" {mark} C{cid} {c.addr[0]}:{c.addr[1]} alive={c.alive}")
                continue
 
            if cmd == "use":
                if len(parts) < 2:
                    print("Uso: use <id>")
                    continue
                cid = int(parts[1])
                if cid in SERVER.clients:
                    SERVER.current = cid
                    print(f"[+] Cliente actual: C{cid}")
                else:
                    print(f"[!] No existe C{cid}")
                continue
 
            if cmd == "build":
                if SERVER.current is None or SERVER.current not in SERVER.clients:
                    print("[!] No hay cliente seleccionado (use <id>)")
                    continue
                if len(parts) < 3:
                    print("Uso: build <cmd> <subtipo> [args...]")
                    continue
                c = SERVER.clients[SERVER.current]
                try:
                    cmd_t = int(parts[1])
                    sub = int(parts[2])
                    args = [parse_arg(t) for t in parts[3:]]
                    blob = c.send_packet(cmd_t, sub, args)
                    print(f"[+] Enviado cmd={cmd_t} sub={sub} "
                          f"args_wire={[a.hex() for a in args]} ({len(blob)} B)")
                except Exception as e:
                    print(f"[!] Error: {e}")
                continue
 
            # cualquier otra línea: hex a enviar tal cual
            if SERVER.current is None or SERVER.current not in SERVER.clients:
                print("[!] No hay cliente seleccionado (use <id>)")
                continue
            c = SERVER.clients[SERVER.current]
            try:
                blob = bytes.fromhex(line)
            except ValueError:
                print("[!] Hex inválido")
                continue
            try:
                c.send_raw(blob)
                print(f"[+] Enviados {len(blob)} bytes a C{c.id}")
            except Exception as e:
                print(f"[!] Error: {e}")
    except KeyboardInterrupt:
        pass
    finally:
        print("\n[+] Cerrando...")
        for c in list(SERVER.clients.values()):
            try: c.sock.close()
            except: pass
        SERVER.sock.close()
 
 
if __name__ == "__main__":
    main()
