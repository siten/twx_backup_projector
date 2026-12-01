# Synthetic pre-4.0 backup and one RMFH file. User names and the passphrase are fake.
import hashlib
import hmac
import os
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

from Crypto.Cipher import AES

PASSPHRASE = "0123456789abcdef-fixture"
SELF = "self_user"
FRIEND = "friend_user"
ROOM = "room@chatroom"
PAGE = 4096
RESERVE = 48


def varint(value):
    out = bytearray()
    while True:
        piece = value & 0x7F
        value >>= 7
        if value:
            out.append(piece | 0x80)
        else:
            out.append(piece)
            return bytes(out)


def field_varint(number, value):
    return varint((number << 3) | 0) + varint(value)


def field_bytes(number, payload):
    return varint((number << 3) | 2) + varint(len(payload)) + payload


def q26(text):
    return field_bytes(1, text.encode())


def insert_config(connection, account):
    if not account:
        return
    connection.execute(
        "INSERT INTO Config(Key, Reserved0, Buf) VALUES ('100001', 0, ?)",
        (field_bytes(1, account.encode()),),
    )


def message_td(item):
    body = field_varint(1, item["type"])
    body += field_bytes(3, q26(item["from"]))
    body += field_bytes(4, q26(item["to"]))
    body += field_bytes(5, q26(item["content"]))
    body += field_varint(6, item.get("status", 2))
    body += field_varint(7, item["ms"] // 1000)
    body += field_varint(16, item["svr"])
    body += field_varint(17, item.get("seq", 1))
    body += field_varint(18, item["ms"])
    for media_id, media_type in item.get("media", []):
        body += field_bytes(11, q26(media_id))
        body += field_bytes(12, field_varint(1, media_type))
    return body


def text_segment(items):
    body = field_varint(1, len(items))
    for item in items:
        body += field_bytes(2, message_td(item))
    return body


def pkcs7(data):
    pad = 16 - (len(data) % 16)
    if pad == 0:
        pad = 16
    return data + bytes([pad]) * pad


def read_varint(page, pos):
    value = 0
    for _ in range(8):
        byte = page[pos]
        pos += 1
        value = (value << 7) | (byte & 0x7F)
        if byte < 0x80:
            return value, pos
    byte = page[pos]
    pos += 1
    return (value << 8) | byte, pos


def btree_cell_size(page, offset, kind):
    if kind == 0x05:
        _, pos = read_varint(page, offset + 4)
        return pos - offset
    pos = offset + 4 if kind == 0x02 else offset
    payload, pos = read_varint(page, pos)
    if kind == 0x0D:
        _, pos = read_varint(page, pos)
    usable = 4096
    max_local = usable - 35
    if payload > max_local:
        raise SystemExit("fixture row spilled to an overflow page")
    return (pos - offset) + payload


def apply_reserve(path):
    data = bytearray(path.read_bytes())
    if len(data) % PAGE:
        raise SystemExit("fixture db page size is not 4096")
    for page_index in range(len(data) // PAGE):
        page = bytearray(data[page_index * PAGE : (page_index + 1) * PAGE])
        header = 100 if page_index == 0 else 0
        kind = page[header]
        if kind not in (0x02, 0x05, 0x0A, 0x0D):
            raise SystemExit(f"unexpected sqlite page type {kind:#x}")
        header_size = 12 if kind in (0x02, 0x05) else 8
        count = int.from_bytes(page[header + 3 : header + 5], "big")
        array = header + header_size
        cells = []
        for index in range(count):
            pointer = int.from_bytes(page[array + 2 * index : array + 2 * index + 2], "big")
            size = btree_cell_size(page, pointer, kind)
            cells.append(bytes(page[pointer : pointer + size]))
        usable = PAGE - RESERVE
        cursor = usable
        pointers = []
        for cell in cells:
            cursor -= len(cell)
            if cursor < array + 2 * count:
                raise SystemExit("fixture page has no room for reserved space")
            page[cursor : cursor + len(cell)] = cell
            pointers.append(cursor)
        page[header + 1 : header + 3] = b"\x00\x00"
        page[header + 3 : header + 5] = count.to_bytes(2, "big")
        page[header + 5 : header + 7] = cursor.to_bytes(2, "big")
        page[header + 7] = 0
        for index, pointer in enumerate(pointers):
            page[array + 2 * index : array + 2 * index + 2] = pointer.to_bytes(2, "big")
        gap = array + 2 * count
        page[gap:cursor] = b"\x00" * (cursor - gap)
        page[usable:] = b"\x00" * RESERVE
        data[page_index * PAGE : (page_index + 1) * PAGE] = page
    data[20] = RESERVE
    path.write_bytes(data)


def encrypt_sqlcipher3(plain_path, out_path, passphrase):
    plain = plain_path.read_bytes()
    salt = os.urandom(16)
    enc_key = hashlib.pbkdf2_hmac("sha1", passphrase.encode(), salt, 64000, 32)
    hmac_salt = bytes(byte ^ 0x3A for byte in salt)
    mac_key = hashlib.pbkdf2_hmac("sha1", enc_key, hmac_salt, 2, 32)
    out = bytearray()
    for index in range(len(plain) // PAGE):
        page = plain[index * PAGE : (index + 1) * PAGE]
        start = 16 if index == 0 else 0
        body = page[start : PAGE - RESERVE]
        iv = os.urandom(16)
        cipher = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(body)
        chunk = (salt + cipher) if index == 0 else cipher
        mac_input = chunk[start:] + iv + struct.pack("<I", index + 1)
        digest = hmac.new(mac_key, mac_input, hashlib.sha1).digest()
        out += chunk + iv + digest + bytes(12)
    out_path.write_bytes(out)


def decrypt_sqlcipher3(source, passphrase):
    file = source.read_bytes()
    salt = file[:16]
    enc_key = hashlib.pbkdf2_hmac("sha1", passphrase.encode(), salt, 64000, 32)
    hmac_salt = bytes(byte ^ 0x3A for byte in salt)
    mac_key = hashlib.pbkdf2_hmac("sha1", enc_key, hmac_salt, 2, 32)
    out = bytearray()
    for index in range(len(file) // PAGE):
        page = file[index * PAGE : (index + 1) * PAGE]
        start = 16 if index == 0 else 0
        iv_at = PAGE - RESERVE
        mac_input = page[start : iv_at + 16] + struct.pack("<I", index + 1)
        expect = page[iv_at + 16 : iv_at + 36]
        digest = hmac.new(mac_key, mac_input, hashlib.sha1).digest()
        if digest != expect:
            raise SystemExit(f"python HMAC failed on page {index + 1}")
        body = AES.new(enc_key, AES.MODE_CBC, page[iv_at : iv_at + 16]).decrypt(page[start:iv_at])
        plain = bytearray(PAGE)
        if index == 0:
            plain[:16] = b"SQLite format 3\x00"
            plain[16 : 16 + len(body)] = body
        else:
            plain[: len(body)] = body
        out += plain
    return bytes(out)


def c1_of(item):
    body = field_varint(1, item["type"])
    body += field_bytes(2, item["from"].encode())
    body += field_bytes(3, item["to"].encode())
    body += field_bytes(4, item["content"].encode())
    body += field_varint(5, item["ms"])
    body += field_varint(7, item["svr"])
    body += field_varint(8, item.get("seq", 1))
    for media_id, media_type in item.get("media", []):
        body += field_bytes(9, media_id.encode())
        body += field_varint(10, media_type)
    return body


def chat_package(items):
    listing = b"".join(field_bytes(1, c1_of(item)) for item in items)
    extras = b"".join(field_bytes(2, field_varint(1, item["svr"])) for item in items)
    return field_bytes(1, listing) + extras


def build_rmfh(plain, key, key_id):
    iv = os.urandom(12)
    cipher, tag = AES.new(key, AES.MODE_GCM, nonce=iv).encrypt_and_digest(plain)
    header = bytearray(128)
    header[0:8] = bytes.fromhex("524d4648cc9d3d60")
    header[8:10] = (1).to_bytes(2, "little")
    header[10] = 1
    header[11:19] = key_id.to_bytes(8, "little")
    header[19:31] = iv
    tail = bytearray(128)
    tail[0:8] = bytes.fromhex("524d4654a726b733")
    tail[8:10] = (1).to_bytes(2, "little")
    tail[10:26] = tag
    return bytes(header) + cipher + bytes(tail)


def make_legacy(root):
    friend_items = [
        {"type": 1, "from": SELF, "to": FRIEND, "content": "hello-from-self", "svr": 1001, "ms": 1_700_000_000_000},
        {"type": 1, "from": FRIEND, "to": SELF, "content": "hello-from-friend", "svr": 1002, "ms": 1_700_000_001_000},
        {
            "type": 3,
            "from": FRIEND,
            "to": SELF,
            "content": "",
            "svr": 1004,
            "ms": 1_700_000_003_000,
            "media": [("media-img-m", 2), ("media-img-s", 1)],
        },
        {
            "type": 34,
            "from": SELF,
            "to": FRIEND,
            "content": '<msg><voicemsg voicelength="320" /></msg>',
            "svr": 1005,
            "ms": 1_700_000_004_000,
            "media": [("media-voice", 9)],
        },
        {
            "type": 49,
            "from": FRIEND,
            "to": SELF,
            "content": "<msg><appmsg><title>../note.pdf</title><type>6</type><appattach><fileext>pdf</fileext><attachid>att-1</attachid></appattach></appmsg></msg>",
            "svr": 1006,
            "ms": 1_700_000_005_000,
            "media": [("media-file", 7)],
        },
        {
            "type": 49,
            "from": FRIEND,
            "to": SELF,
            "content": notice_xml(),
            "svr": 1008,
            "ms": 1_700_000_005_500,
            "media": [("notice_fav.0", 7)],
        },
        {
            "type": 43,
            "from": FRIEND,
            "to": SELF,
            "content": "<msg><videomsg length=\"4\" playlength=\"1\" /></msg>",
            "svr": 1007,
            "ms": 1_700_000_006_000,
            "media": [("media-video", 10), ("media-video-origin", 17)],
        },
        {
            "type": 47,
            "from": FRIEND,
            "to": SELF,
            "content": (
                '<msg><emoji fromusername="alice" md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" type="1"/>'
                "<extcommoninfo><refermsg>"
                "<svrid>12</svrid>"
                "<signature>drop<inner/>a:b &amp; c</signature>"
                "<strid>  null  </strid>"
                "<createtime>+0</createtime>"
                "<partialtext><start>x]]&gt;y:z</start><end></end><startindex>+0</startindex><quotemd5></quotemd5></partialtext>"
                "</refermsg>"
                "<media_expire_at>+7</media_expire_at>"
                "<groupinfo><id>g1</id><count>2</count><type>0</type></groupinfo>"
                "<interact_options><button><label>hi there</label></button><button></button></interact_options>"
                "<commontail><biztype>3</biztype><wording><item><lang>zh</lang><value>n:m</value></item></wording></commontail>"
                "</extcommoninfo></msg>"
            ),
            "svr": 1009,
            "ms": 1_700_000_005_700,
        },
        {
            "type": 47,
            "from": FRIEND,
            "to": SELF,
            "content": (
                '<msg><emoji fromusername="bob" md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" type="2"/>'
                "<extcommoninfo><groupinfo><id>g2</id></groupinfo></extcommoninfo></msg>"
            ),
            "svr": 1010,
            "ms": 1_700_000_005_800,
        },
        {
            "type": 47,
            "from": FRIEND,
            "to": SELF,
            "content": (
                '<msg><emoji fromusername="carol" md5="cccccccccccccccccccccccccccccccc" type="1"/>'
                "<extcommoninfo><refermsg/></extcommoninfo></msg>"
            ),
            "svr": 1011,
            "ms": 1_700_000_005_900,
        },
    ]
    room_items = [
        {"type": 1, "from": SELF, "to": ROOM, "content": "hello-room", "svr": 1003, "ms": 1_700_000_002_000},
    ]
    jpeg = b"\xff\xd8\xff\xd9"
    thumb = b"\xff\xd8\xff\xd9THUMB"
    voice = b"#!AMR\n\x02#!VOICEBODY"
    pdf = b"%PDF-1.1\n" + b"A" * 20
    payloads = [
        ("media-img-m", 2, FRIEND, pkcs7(jpeg)),
        ("media-img-s", 1, FRIEND, pkcs7(thumb)),
        ("media-voice", 9, FRIEND, pkcs7(voice)),
        ("media-file", 7, FRIEND, pkcs7(pdf)),
        ("notice_fav.0", 7, FRIEND, pkcs7(b"NOTICE-BYTES")),
        ("media-video", 10, FRIEND, pkcs7(b"VIDEO")),
        ("media-video-origin", 17, FRIEND, pkcs7(b"ORIGIN")),
    ]
    media = bytearray()
    slices = []
    for index, (media_id, _media_type, talker, payload) in enumerate(payloads, start=1):
        slices.append((str(index), 0, len(payload), len(payload), len(media), "BAK_0_MEDIA", media_id, talker))
        if media_id == "media-file":
            slices[-1] = None
            half = len(payload) // 2
            slices.append((str(index), 0, half, len(payload), len(media), "BAK_0_MEDIA", media_id, talker))
            slices.append((str(index), half, len(payload) - half, len(payload), len(media) + half, "BAK_0_MEDIA", media_id, talker))
        media += payload
    slices = [item for item in slices if item is not None]

    friend_body = pkcs7(text_segment(friend_items))
    room_body = pkcs7(text_segment(room_items))
    text = friend_body + room_body
    (root / "BAK_0_TEXT").write_bytes(text)
    (root / "BAK_0_MEDIA").write_bytes(media)

    db_path = root / "Backup.db"
    connection = sqlite3.connect(db_path)
    connection.execute("PRAGMA page_size=4096")
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.executescript(
        """
        CREATE TABLE Config(Key TEXT PRIMARY KEY, Reserved0 INT, Buf BLOB, Reserved1 INT, Reserved2 TEXT);
        CREATE TABLE Name2ID (UsrName TEXT PRIMARY KEY);
        CREATE TABLE Session (talker TEXT PRIMARY KEY, NickName TEXT);
        CREATE TABLE MsgSegments (
          talkerId INTEGER, StartTime INTEGER, EndTime INTEGER, OffSet INTEGER, Length INTEGER,
          UsrName TEXT, Status INTEGER, Reserved1 INTEGER, FilePath TEXT, SegmentId INTEGER,
          PRIMARY KEY (talkerId, SegmentId)
        );
        CREATE TABLE MsgMedia (
          talkerId INTEGER, MediaId INTEGER, MsgSegmentId INTEGER, SvrId INTEGER, MD5 TEXT,
          talker TEXT, MediaIdStr TEXT, Reserved0 INTEGER
        );
        CREATE TABLE MsgFileSegment (
          MapKey TEXT, InnerOffSet INTEGER, Length INTEGER, TotalLen INTEGER, OffSet INTEGER,
          Reserved1 INTEGER, FileName TEXT
        );
        """
    )
    insert_config(connection, SELF)
    connection.executemany("INSERT INTO Name2ID VALUES (?)", [(SELF,), (FRIEND,), (ROOM,)])
    connection.executemany("INSERT INTO Session VALUES (?, ?)", [(FRIEND, "Friend"), (ROOM, "Room")])
    connection.execute(
        "INSERT INTO MsgSegments VALUES (1,0,0,?,?,?,0,0,?,1)",
        (0, len(friend_body), FRIEND, "BAK_0_TEXT"),
    )
    connection.execute(
        "INSERT INTO MsgSegments VALUES (2,0,0,?,?,?,0,0,?,2)",
        (len(friend_body), len(room_body), ROOM, "BAK_0_TEXT"),
    )
    for map_key, inner, length, total, offset, filename, media_id, talker in slices:
        connection.execute(
            "INSERT INTO MsgMedia (talkerId, MediaId, MsgSegmentId, SvrId, MD5, talker, MediaIdStr, Reserved0) "
            "SELECT 1, ?, 1, 0, '', ?, ?, 0 WHERE NOT EXISTS (SELECT 1 FROM MsgMedia WHERE MediaId=?)",
            (int(map_key), talker, media_id, int(map_key)),
        )
        connection.execute(
            "INSERT INTO MsgFileSegment VALUES (?,?,?,?,?,0,?)",
            (map_key, inner, length, total, offset, filename),
        )
    connection.commit()
    connection.close()
    for suffix in ("-journal", "-wal", "-shm"):
        extra = Path(str(db_path) + suffix)
        if extra.exists():
            extra.unlink()
    apply_reserve(db_path)
    check = sqlite3.connect(db_path)
    status = check.execute("PRAGMA integrity_check").fetchone()[0]
    check.close()
    if status != "ok":
        raise SystemExit("reserved sqlite integrity failed: " + status)
    return {"jpeg": jpeg, "thumb": thumb, "voice": b"\x02#!VOICEBODY", "pdf": pdf}


def run(exe, args, expect):
    completed = subprocess.run([str(exe), *args], capture_output=True)
    blob = completed.stdout + completed.stderr
    if completed.returncode != expect:
        sys.stdout.buffer.write(blob)
        raise SystemExit(f"exit {completed.returncode}, expected {expect}: {args[0]}")
    return blob


def contains(blob, text):
    return text.encode() in blob or text.encode("utf-16le") in blob


def notice_xml():
    inner = (
        "<group_notice_item><datalist count='1'><dataitem datatype='8' dataid='short'>"
        "<datatitle>note.bin</datatitle><datafmt>bin</datafmt><cdn_dataurl>u</cdn_dataurl>"
        "</dataitem></datalist></group_notice_item>"
    )
    escaped = (
        inner.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("'", "&apos;").replace('"', "&quot;")
    )
    # A leading blank plus a literal CDATA wrapper. The blank and the CDATA are separate nodes.
    wrapped = " &lt;![CDATA[" + escaped + "]]&gt;"
    decoy = (
        "<refermsg><announcement><![CDATA["
        "<group_notice_item><datalist count='1'><dataitem datatype='8' dataid='decoy'>"
        "<datatitle>decoy.bin</datatitle></dataitem></datalist></group_notice_item>"
        "]]></announcement></refermsg>"
    )
    return "<msg><appmsg><type>87</type>" + decoy + "<announcement>" + wrapped + "</announcement></appmsg></msg>"


def pinned_notice_id():
    return hashlib.md5(b"short\n8\nnote.bin\nbin\n\nu\n0").hexdigest()


def java_hash(text):
    value = 0
    for unit in text:
        value = (value * 31 + ord(unit)) & 0xFFFFFFFF
    return value


def legacy_voice_name(user, now_ms):
    moment = datetime.fromtimestamp(now_ms / 1000)
    date = moment.strftime("%S%H%M%m%d%y")
    middle = "fffffff" if len(user) <= 1 else hashlib.md5(user.encode()).hexdigest()[:7]
    return "amr_" + date + middle + f"{now_ms % 65535:04x}" + str((now_ms % 7) + 100)


def voice_name_matches(name, user):
    now_ms = int(time.time() * 1000)
    return any(legacy_voice_name(user, now_ms + delta) == name for delta in range(-30000, 2000))


def check_store(output, expected):
    db_path = output / "phone_store.db"
    if db_path.read_bytes()[:16] != b"SQLite format 3\x00":
        raise SystemExit("phone db is not plaintext sqlite")
    connection = sqlite3.connect(db_path)
    integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
    if integrity != "ok":
        raise SystemExit("phone db integrity failed")
    columns = [row[1] for row in connection.execute("PRAGMA table_info(message)")]
    if "fromUsername" in columns or "toUsername" in columns:
        raise SystemExit("message still stores fromUsername or toUsername")
    rows = connection.execute(
        "SELECT msgId, msgSvrId, type, status, isSend, talker, content, imgPath, lvbuffer FROM message ORDER BY msgId"
    ).fetchall()
    if [row[1] for row in rows] != [1001, 1002, 1004, 1005, 1006, 1008, 1007, 1009, 1010, 1011, 1003]:
        raise SystemExit(f"unexpected svr ids: {[row[1] for row in rows]}")
    by_svr = {row[1]: row for row in rows}
    for row in rows:
        if row[1] == 1004:
            blob = row[8]
            if not isinstance(blob, bytes) or len(blob) != 74 or blob[0] != 0x7B or blob[-1] != 0x7D:
                raise SystemExit("image lvbuffer was not the 74-byte record")
            if blob[9:17] != b"\x00" * 8:
                raise SystemExit("failed thumb size was not stored as zero")
        elif row[1] == 1008:
            blob = row[8]
            if not isinstance(blob, bytes) or len(blob) != 74 or blob[0] != 0x7B or blob[-1] != 0x7D:
                raise SystemExit("notice lvbuffer was not the empty 74-byte record")
        elif row[8] is not None:
            raise SystemExit("lvbuffer was invented")
    if by_svr[1001][4] != 1 or by_svr[1001][3] != 2 or by_svr[1001][5] != FRIEND or by_svr[1001][6] != "hello-from-self":
        raise SystemExit("sent text was not placed on the friend")
    if by_svr[1002][4] != 0 or by_svr[1002][3] != 4 or by_svr[1002][6] != "hello-from-friend":
        raise SystemExit("received text status was not rewritten")
    if by_svr[1003][5] != ROOM or by_svr[1003][4] != 1 or by_svr[1003][6] != "hello-room":
        raise SystemExit("group text was not placed on the room")
    if by_svr[1001][7] is not None or by_svr[1002][7] is not None or by_svr[1003][7] is not None:
        raise SystemExit("text imgPath was invented")
    if by_svr[1004][2] != 3 or by_svr[1004][7] != "":
        raise SystemExit("failed image thumb did not leave an empty imgPath")
    if by_svr[1005][6] != "null:320:1\n" or not voice_name_matches(by_svr[1005][7], SELF):
        raise SystemExit("voice content or imgPath was not rewritten")
    if by_svr[1006][2] != 1090519089 or by_svr[1006][7] is not None or not str(by_svr[1006][6]).startswith("<msg>"):
        raise SystemExit("file message was not stored as the app type")
    if by_svr[1007][2] != 43 or by_svr[1007][6] != ":0:0\n" or not re.fullmatch(r"\d{16}", by_svr[1007][7] or ""):
        raise SystemExit("video content or short name was not rewritten")
    emoji_slot = (
        "<extcommoninfo><refermsg><svrid>12</svrid>"
        "<signature>a*#*b&#x20;&amp;&#x20;c</signature>"
        "<partialtext><start><![CDATA[x]]]]><![CDATA[>y*#*z]]></start>"
        "<end><![CDATA[]]></end><startindex>0</startindex><endindex>0</endindex>"
        "<quotemd5></quotemd5></partialtext></refermsg>"
        "<media_expire_at>7</media_expire_at>"
        "<groupinfo><id>g1</id><count>2</count></groupinfo>"
        "<interact_options><button><label>hi&#x20;there</label></button><button></button></interact_options>"
        "<commontail><biztype>3</biztype><wording><item><lang>zh</lang><value>n*#*m</value></item></wording></commontail>"
        "</extcommoninfo>"
    )
    emoji_1009 = "alice:0:1:" + ("a" * 32) + ":" + emoji_slot + ":0\n"
    if by_svr[1009][2] != 47 or by_svr[1009][6] != emoji_1009:
        raise SystemExit(f"emoji refermsg content was not rewritten: {by_svr[1009][6]!r}")
    if by_svr[1010][2] != 47 or by_svr[1010][6] != "bob:0:0:" + ("b" * 32) + "::0\n":
        raise SystemExit(f"emoji without refermsg wrote a content slot: {by_svr[1010][6]!r}")
    if by_svr[1011][2] != 47 or by_svr[1011][6] != "carol:0:1:" + ("c" * 32) + ":<extcommoninfo></extcommoninfo>:0\n":
        raise SystemExit(f"empty refermsg did not keep the extcommoninfo wrapper: {by_svr[1011][6]!r}")
    image = connection.execute(
        'SELECT msgSvrId, "offset", totalLen, bigImgPath, thumbImgPath, compressType, midImgPath, reserved3, '
        "iscomplete, msglocalid, createtime FROM ImgInfo2"
    ).fetchone()
    thumb = "THUMBNAIL_DIRPATH://th_" + hashlib.md5(b"SERVERID://1004").hexdigest()
    if image[0] != 1004 or image[1] != 4 or image[2] != 4 or image[4] != thumb or image[5] != 0:
        raise SystemExit(f"ImgInfo2 mismatch: {image}")
    if image[6] is not None or image[7] is not None or image[8] != 1 or image[9] is not None:
        raise SystemExit(f"ImgInfo2 wrote a default column: {image}")
    if not re.fullmatch(r"[0-9a-f]{32}\.jpg", image[3] or "") or abs(image[10] - time.time()) > 300:
        raise SystemExit(f"ImgInfo2 path or createtime mismatch: {image}")
    if connection.execute("SELECT COUNT(*) FROM voiceinfo").fetchone()[0] != 0:
        raise SystemExit("voiceinfo was invented")
    attached = connection.execute(
        'SELECT mediaSvrId, type, status, fileFullPath, "offset", totalLen, fullXml, sdkVer, isUpload, isUseCdn, '
        "netTimes, msgInfoTalker, msgInfoId, createTime FROM appattach"
    ).fetchone()
    if attached[0] != "att-1" or attached[1] != 0 or attached[2] != 101 or attached[3] != "wcf://attachment/note.pdf":
        raise SystemExit(f"appattach mismatch: {attached}")
    if attached[4] != len(expected["pdf"]) or attached[5] != len(expected["pdf"]) or attached[6] is not None:
        raise SystemExit(f"appattach length mismatch: {attached}")
    if attached[7] != 0 or attached[8] != 0 or attached[9] != 0 or attached[10] != 0:
        raise SystemExit(f"appattach defaults mismatch: {attached}")
    if attached[11] != FRIEND or attached[12] != by_svr[1006][0] or abs(attached[13] - time.time()) > 300:
        raise SystemExit(f"appattach link mismatch: {attached}")
    videos = connection.execute(
        "SELECT filename, msgsvrid, totallen, status, createtime, lastmodifytime, videolength, msglocalid, user, "
        "human, reserved4, masssendlist, videomd5, statextstr, streamvideo, mmsightextinfo, origin_file_name, "
        "msg_talker, clientid, forward_msg_local_id, forward_msg_talker FROM videoinfo2 ORDER BY rowid"
    ).fetchall()
    short = by_svr[1007][7]
    video_xml = '<msg><videomsg length="4" playlength="1" /></msg>'
    if len(videos) != 2:
        raise SystemExit(f"video row count: {len(videos)}")
    main, origin = videos
    if main[0] != short or main[1] != 1007 or main[2] != 4 or main[3] != 199 or main[4] != 1_700_000_006_000:
        raise SystemExit(f"video row mismatch: {main}")
    if abs(main[5] - time.time()) > 300 or main[6] != 1 or main[7] != by_svr[1007][0] or main[8] != FRIEND:
        raise SystemExit(f"video identity mismatch: {main}")
    if main[9] != "" or main[10] != video_xml or main[11] != "" or main[12] != "" or main[13] != "":
        raise SystemExit(f"video text mismatch: {main}")
    if main[14] != b"" or main[15] != b"" or main[16] != short + "origin" or main[17] != FRIEND or main[18] != "":
        raise SystemExit(f"video blob mismatch: {main}")
    if main[19] != 0 or main[20] != "":
        raise SystemExit(f"video forward mismatch: {main}")
    if origin[0] != short + "origin" or origin[1] != 0 or origin[2] != 4 or origin[3] != 199 or origin[4] != main[4]:
        raise SystemExit(f"origin video row mismatch: {origin}")
    if origin[6] != 1 or origin[7] != 0 or origin[8] != "" or origin[9] != "" or origin[10] != "" or origin[17] != "":
        raise SystemExit(f"origin video identity mismatch: {origin}")
    if origin[16] is not None or abs(origin[5] - time.time()) > 300:
        raise SystemExit(f"origin video extras mismatch: {origin}")
    indexes = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    for name in (
        "messageTalkerSvrIdIndex",
        "messagemessageTalkerFlagMsgSeqIndex",
        "serverImgInfoIndex",
        "voiceinfouniqueindex",
        "videoinfo2_MediaIdIndex",
    ):
        if name not in indexes:
            raise SystemExit("missing index " + name)
    names = dict(connection.execute("SELECT username, nickname FROM rcontact"))
    if names.get(FRIEND) != "Friend" or names.get(ROOM) != "Room" or SELF not in names:
        raise SystemExit("contacts were not filled from Name2ID and Session")
    conversations = {
        row[0]: row
        for row in connection.execute(
            "SELECT username, msgCount, unReadCount, conversationTime, content, msgType, isSend, digest, flag, status "
            "FROM rconversation"
        )
    }
    friend = conversations.get(FRIEND)
    room = conversations.get(ROOM)
    if friend is None or friend[1] != 0 or friend[2] != 0 or friend[3] != 1_700_000_006_000:
        raise SystemExit(f"friend conversation mismatch: {friend}")
    if (
        friend[4] != ":0:0\n"
        or friend[5] != "43"
        or friend[6] != 0
        or friend[7] != ""
        or friend[8] != 1_700_000_006_000
        or friend[9] != 4
    ):
        raise SystemExit(f"friend conversation text mismatch: {friend}")
    if room is None or room[1] != 0 or room[2] != 0 or room[3] != 1_700_000_002_000 or room[4] != "hello-room":
        raise SystemExit(f"room conversation mismatch: {room}")
    if room[5] != "1" or room[6] != 1 or room[7] != "" or room[8] != 1_700_000_002_000 or room[9] != 2:
        raise SystemExit(f"room conversation text mismatch: {room}")
    notice = by_svr[1008]
    pinned = pinned_notice_id()
    notice_text = notice[6] or ""
    if notice[2] != 1107296305:
        raise SystemExit(f"notice type mismatch: {notice[2]}")
    if f'dataid="{pinned}"' not in notice_text and f"dataid='{pinned}'" not in notice_text:
        raise SystemExit("pinned dataid was not written")
    if 'dataid="short"' in notice_text or "dataid='short'" in notice_text:
        raise SystemExit("short dataid was left in the announcement")
    if "dataid='decoy'" not in notice_text and 'dataid="decoy"' not in notice_text:
        raise SystemExit("nested announcement was rewritten")
    if "&lt;dataitem" not in notice_text:
        raise SystemExit("announcement inner XML was not escaped by the writer")
    index = connection.execute(
        "SELECT dataId, dataPath, thumbPath FROM ChatroomNoticeAttachIndex WHERE msgId = ?",
        (notice[0],),
    ).fetchone()
    if (
        index is None
        or index[0] != pinned
        or not str(index[1]).endswith("note.bin")
        or not str(index[2]).endswith(pinned + "_t")
    ):
        raise SystemExit(f"notice index mismatch: {index}")
    connection.close()

    leaf = image[3]
    image_mid = output / "image2" / leaf[:2] / leaf[2:4] / leaf
    thumb_digest = hashlib.md5(b"SERVERID://1004").hexdigest()
    image_thumb = output / "image2" / thumb_digest[:2] / thumb_digest[2:4] / f"th_{thumb_digest}"
    voice_digest = hashlib.md5(by_svr[1005][7].encode()).hexdigest()
    voice_path = output / "voice2" / voice_digest[:2] / voice_digest[2:4] / f"msg_{by_svr[1005][7]}.amr"
    file_path = output / "attachment" / "note.pdf"
    video_path = output / "video" / f"{short}.mp4"
    origin_path = output / "video" / f"{short}origin.mp4"
    if image_mid.read_bytes() != expected["jpeg"]:
        raise SystemExit("image bytes mismatch")
    if image_thumb.exists():
        raise SystemExit("failed thumb file was written")
    if voice_path.read_bytes() != expected["voice"] or file_path.read_bytes() != expected["pdf"]:
        raise SystemExit("voice or file bytes mismatch")
    if video_path.read_bytes() != b"VIDEO" or origin_path.read_bytes() != b"ORIGIN":
        raise SystemExit("video bytes mismatch")
    if (output / "video" / f"{short}.jpg").exists() or (output / "c2c").exists():
        raise SystemExit("unexpected attachment directory")
    notice_path = output / "chatroom_notice" / str(java_hash(pinned_notice_id()) & 255) / "note.bin"
    if notice_path.read_bytes() != b"NOTICE-BYTES":
        raise SystemExit("notice bytes mismatch")
    if (output / "MicroMsg").exists():
        raise SystemExit("notice path still uses MicroMsg")


# 8x8 baseline JPEG. chat_thumbnail scales a square image to 120x120.
PIXEL_JPEG = bytes.fromhex(
    "ffd8ffe000104a46494600010101006000600000ffdb00430003020203020203"
    "03030304030304050805050404050a070706080c0a0c0c0b0a0b0b0d0e12100d"
    "0e110e0b0b1016101113141515150c0f171816141812141514ffdb0043010304"
    "0405040509050509140d0b0d1414141414141414141414141414141414141414"
    "141414141414141414141414141414141414141414141414141414141414ffc0"
    "0011080008000803012200021101031101ffc4001f0000010501010101010100"
    "000000000000000102030405060708090a0bffc400b510000201030302040305"
    "0504040000017d01020300041105122131410613516107227114328191a10823"
    "42b1c11552d1f02433627282090a161718191a25262728292a3435363738393a"
    "434445464748494a535455565758595a636465666768696a737475767778797a"
    "838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7"
    "b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1"
    "f2f3f4f5f6f7f8f9faffc4001f01000301010101010101010100000000000001"
    "02030405060708090a0bffc400b5110002010204040304070504040001027700"
    "0102031104052131061241510761711322328108144291a1b1c109233352f015"
    "6272d10a162434e125f11718191a262728292a35363738393a43444546474849"
    "4a535455565758595a636465666768696a737475767778797a82838485868788"
    "898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4"
    "c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9"
    "faffda000c03010002110311003f00f82a8a28afa33e7cffd9"
)
SQUARE_THUMB = bytes.fromhex("0000007800000078")


def write_plain_backup(root, items, payloads, account=SELF):
    media = bytearray()
    slices = []
    for index, (media_id, talker, payload) in enumerate(payloads, start=1):
        padded = pkcs7(payload)
        slices.append((str(index), 0, len(padded), len(padded), len(media), "BAK_0_MEDIA", media_id, talker))
        media += padded
    body = pkcs7(text_segment(items))
    (root / "BAK_0_TEXT").write_bytes(body)
    (root / "BAK_0_MEDIA").write_bytes(media)
    db_path = root / "Backup.db"
    connection = sqlite3.connect(db_path)
    connection.execute("PRAGMA page_size=4096")
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.executescript(
        """
        CREATE TABLE Config(Key TEXT PRIMARY KEY, Reserved0 INT, Buf BLOB, Reserved1 INT, Reserved2 TEXT);
        CREATE TABLE Name2ID (UsrName TEXT PRIMARY KEY);
        CREATE TABLE Session (talker TEXT PRIMARY KEY, NickName TEXT);
        CREATE TABLE MsgSegments (
          talkerId INTEGER, StartTime INTEGER, EndTime INTEGER, OffSet INTEGER, Length INTEGER,
          UsrName TEXT, Status INTEGER, Reserved1 INTEGER, FilePath TEXT, SegmentId INTEGER,
          PRIMARY KEY (talkerId, SegmentId)
        );
        CREATE TABLE MsgMedia (
          talkerId INTEGER, MediaId INTEGER, MsgSegmentId INTEGER, SvrId INTEGER, MD5 TEXT,
          talker TEXT, MediaIdStr TEXT, Reserved0 INTEGER
        );
        CREATE TABLE MsgFileSegment (
          MapKey TEXT, InnerOffSet INTEGER, Length INTEGER, TotalLen INTEGER, OffSet INTEGER,
          Reserved1 INTEGER, FileName TEXT
        );
        """
    )
    insert_config(connection, account)
    connection.executemany("INSERT INTO Name2ID VALUES (?)", [(SELF,), (FRIEND,)])
    connection.execute("INSERT INTO Session VALUES (?, ?)", (FRIEND, "Friend"))
    connection.execute(
        "INSERT INTO MsgSegments VALUES (1,0,0,?,?,?,0,0,?,1)",
        (0, len(body), FRIEND, "BAK_0_TEXT"),
    )
    for map_key, inner, length, total, offset, filename, media_id, talker in slices:
        connection.execute(
            "INSERT INTO MsgMedia (talkerId, MediaId, MsgSegmentId, SvrId, MD5, talker, MediaIdStr, Reserved0) "
            "SELECT 1, ?, 1, 0, '', ?, ?, 0 WHERE NOT EXISTS (SELECT 1 FROM MsgMedia WHERE MediaId=?)",
            (int(map_key), talker, media_id, int(map_key)),
        )
        connection.execute(
            "INSERT INTO MsgFileSegment VALUES (?,?,?,?,?,0,?)",
            (map_key, inner, length, total, offset, filename),
        )
    connection.commit()
    connection.close()
    for suffix in ("-journal", "-wal", "-shm"):
        extra = Path(str(db_path) + suffix)
        if extra.exists():
            extra.unlink()
    apply_reserve(db_path)


def make_image_cases(root):
    jpeg = PIXEL_JPEG
    png = b"\x89PNG\r\n\x1a\nnot-a-jpeg"
    bad = b"\xff\xd8\xff\xd9THUMB"
    mid_mark = jpeg + b"MID"
    hd_mark = jpeg + b"HD"
    items = [
        {"type": 3, "from": FRIEND, "to": SELF, "content": "", "svr": 3001, "ms": 1_700_000_010_000,
         "media": [("img-mid", 2)]},
        {"type": 3, "from": FRIEND, "to": SELF, "content": "", "svr": 3002, "ms": 1_700_000_011_000,
         "media": [("img-hd", 3)]},
        {"type": 3, "from": FRIEND, "to": SELF, "content": "", "svr": 3003, "ms": 1_700_000_012_000},
        {"type": 3, "from": FRIEND, "to": SELF, "content": "", "svr": 3004, "ms": 1_700_000_013_000,
         "media": [("img-bad", 1), ("img-mid-good", 2)]},
        {"type": 3, "from": FRIEND, "to": SELF, "content": "", "svr": 3005, "ms": 1_700_000_014_000,
         "media": [("img-png", 2)]},
        {"type": 3, "from": FRIEND, "to": SELF, "content": "", "svr": 3006, "ms": 1_700_000_015_000,
         "media": [("img-thumb", 1), ("img-mid-mark", 2), ("img-hd-mark", 3)]},
        {"type": 3, "from": FRIEND, "to": SELF, "content": "", "svr": 3007, "ms": 1_700_000_016_000,
         "media": [("img-thumb-only", 1)]},
    ]
    payloads = [
        ("img-mid", FRIEND, jpeg),
        ("img-hd", FRIEND, jpeg),
        ("img-bad", FRIEND, bad),
        ("img-mid-good", FRIEND, jpeg),
        ("img-png", FRIEND, png),
        ("img-thumb", FRIEND, jpeg),
        ("img-mid-mark", FRIEND, mid_mark),
        ("img-hd-mark", FRIEND, hd_mark),
        ("img-thumb-only", FRIEND, jpeg),
    ]
    write_plain_backup(root, items, payloads)
    return {"jpeg": jpeg, "png": png, "mid_mark": mid_mark, "hd_mark": hd_mark}


def thumb_names(svr):
    digest = hashlib.md5(f"SERVERID://{svr}".encode()).hexdigest()
    return "THUMBNAIL_DIRPATH://th_" + digest, digest


def image_file(output, leaf):
    return output / "image2" / leaf[:2] / leaf[2:4] / leaf


def thumb_file(output, digest):
    return output / "image2" / digest[:2] / digest[2:4] / f"th_{digest}"


def check_image_cases(output, expected):
    connection = sqlite3.connect(output / "phone_store.db")
    messages = connection.execute(
        "SELECT msgSvrId, type, imgPath, lvbuffer FROM message ORDER BY msgId"
    ).fetchall()
    if [row[0] for row in messages] != [3001, 3002, 3003, 3004, 3005, 3006, 3007]:
        raise SystemExit(f"image cases were not all stored: {[row[0] for row in messages]}")
    by_svr = {}
    for row in messages:
        if row[1] != 3:
            raise SystemExit(f"image case {row[0]} was not type 3")
        by_svr[row[0]] = row
    images = connection.execute(
        'SELECT rowid, msgSvrId, "offset", totalLen, bigImgPath, thumbImgPath, compressType, reserved1 '
        "FROM ImgInfo2 ORDER BY rowid"
    ).fetchall()
    connection.close()
    grouped = {}
    for image in images:
        grouped.setdefault(image[5], []).append(image)
    if len(images) != 9:
        raise SystemExit(f"ImgInfo2 row count {len(images)}")

    def rows_for(svr):
        column, _digest = thumb_names(svr)
        found = grouped.get(column)
        if not found:
            raise SystemExit(f"ImgInfo2 missing for {svr}")
        return column, found

    def expect_bubble(svr, made):
        column, digest = thumb_names(svr)
        message = by_svr[svr]
        size = message[3][9:17] if isinstance(message[3], bytes) else None
        path = thumb_file(output, digest)
        if made:
            if message[2] != column or size != SQUARE_THUMB or not path.is_file() or path.read_bytes()[:3] != b"\xff\xd8\xff":
                raise SystemExit(f"bubble thumb was not made for {svr}")
        else:
            if message[2] != "" or size != b"\x00" * 8 or path.exists():
                raise SystemExit(f"bubble thumb was not left empty for {svr}")
        return column

    def expect_file(leaf, payload, present):
        path = image_file(output, leaf)
        if present:
            if path.read_bytes() != payload:
                raise SystemExit(f"image bytes mismatch for {leaf}")
        elif path.exists():
            raise SystemExit(f"missing image was written: {leaf}")

    column, rows = rows_for(3001)
    expect_bubble(3001, True)
    if len(rows) != 1 or rows[0][1] != 3001 or rows[0][2] != len(expected["jpeg"]) or rows[0][6] != 0:
        raise SystemExit(f"mid-only image row mismatch: {rows}")
    expect_file(rows[0][4], expected["jpeg"], True)

    column, rows = rows_for(3002)
    expect_bubble(3002, True)
    if len(rows) != 2 or rows[0][1] is not None or rows[0][6] != 1 or rows[1][1] != 3002 or rows[1][6] != 0:
        raise SystemExit(f"hd-only image rows mismatch: {rows}")
    if rows[0][4] != rows[1][4] or rows[1][7] != rows[0][0]:
        raise SystemExit(f"hd-only image did not share one file: {rows}")
    if rows[0][2] != len(expected["jpeg"]) or rows[1][2] != len(expected["jpeg"]):
        raise SystemExit(f"hd-only length mismatch: {rows}")
    expect_file(rows[0][4], expected["jpeg"], True)

    _column, rows = rows_for(3003)
    expect_bubble(3003, False)
    if len(rows) != 1 or rows[0][1] != 3003 or rows[0][2] != 0 or rows[0][3] != 0:
        raise SystemExit(f"empty image row mismatch: {rows}")
    expect_file(rows[0][4], b"", False)

    _column, rows = rows_for(3004)
    expect_bubble(3004, False)
    if len(rows) != 1 or rows[0][2] != len(expected["jpeg"]):
        raise SystemExit(f"bad thumb still dropped the mid image: {rows}")
    expect_file(rows[0][4], expected["jpeg"], True)

    _column, rows = rows_for(3005)
    expect_bubble(3005, False)
    if len(rows) != 1 or rows[0][2] != len(expected["png"]):
        raise SystemExit(f"png mid row mismatch: {rows}")
    expect_file(rows[0][4], expected["png"], True)

    _column, rows = rows_for(3006)
    expect_bubble(3006, True)
    if len(rows) != 2 or rows[0][6] != 1 or rows[1][6] != 0 or rows[1][7] != rows[0][0] or rows[0][4] == rows[1][4]:
        raise SystemExit(f"three-size image rows mismatch: {rows}")
    if rows[0][2] != len(expected["hd_mark"]) or rows[1][2] != len(expected["mid_mark"]):
        raise SystemExit(f"three-size length mismatch: {rows}")
    expect_file(rows[0][4], expected["hd_mark"], True)
    expect_file(rows[1][4], expected["mid_mark"], True)

    _column, rows = rows_for(3007)
    expect_bubble(3007, True)
    if len(rows) != 1 or rows[0][2] != 0 or rows[0][3] != 0:
        raise SystemExit(f"thumb-only image row mismatch: {rows}")
    expect_file(rows[0][4], b"", False)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_fixture.py <twx_backup_projector.exe>")
    exe = Path(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="twx_backup_projector_") as temp_name:
        temp = Path(temp_name)
        plain = temp / "plain"
        plain.mkdir()
        expected = make_legacy(plain)
        encrypted_db = decrypt_sqlcipher3_roundtrip(plain / "Backup.db")
        if encrypted_db != (plain / "Backup.db").read_bytes():
            raise SystemExit("python SQLCipher roundtrip diverged")

        def encrypt_legacy_dir(src_dir: Path, dst_dir: Path):
            dst_dir.mkdir()
            encrypt_sqlcipher3(src_dir / "Backup.db", dst_dir / "Backup.db", PASSPHRASE)
            aes_key = PASSPHRASE[:16].encode()
            for name in ("BAK_0_TEXT", "BAK_0_MEDIA"):
                src_file = src_dir / name
                if src_file.is_file():
                    (dst_dir / name).write_bytes(AES.new(aes_key, AES.MODE_ECB).encrypt(src_file.read_bytes()))

        encrypted = temp / "encrypted"
        encrypt_legacy_dir(plain, encrypted)
        (temp / "pass.txt").write_text(PASSPHRASE + "\n", encoding="utf-8")
        (temp / "bad-pass.txt").write_text("ffffffffffffffff-wrong\n", encoding="utf-8")

        prefixed = run(exe, ["legacy", "\\\\?\\" + str(encrypted), str(temp / "pass.txt"), str(encrypted / "nested-out")], 1)
        if not contains(prefixed, "output directory must not overlap with backup directory") or (encrypted / "nested-out").exists():
            raise SystemExit("prefixed backup path skipped the overlap check")

        run(exe, ["legacy-plain", str(plain), str(temp / "out-removed-plain")], 1)
        run(exe, ["legacy-plain-analyze", str(plain), str(temp / "out-removed-plain-analyze")], 1)

        enc_out = temp / "out-enc"
        run(exe, ["legacy", str(encrypted), str(temp / "pass.txt"), str(enc_out)], 0)
        check_store(enc_out, expected)

        limited = run(exe, ["legacy", str(encrypted), str(temp / "pass.txt"), str(temp / "out-limit"), "--limit", "2"], 1)
        if not contains(limited, "unrecognized argument") or (temp / "out-limit").exists():
            raise SystemExit("legacy still accepts --limit")

        missing = run(exe, ["legacy", str(encrypted), str(temp / "pass.txt"), str(temp / "out-self"), "--self", "nobody"], 1)
        if not contains(missing, "unrecognized argument") or contains(missing, SELF) or (temp / "out-self").exists():
            raise SystemExit("legacy still accepts --self")

        bare = temp / "no-config"
        bare.mkdir()
        write_plain_backup(
            bare,
            [{"type": 1, "from": SELF, "to": FRIEND, "content": "should-not-import", "svr": 1, "ms": 1_700_000_000_000}],
            [],
            account="",
        )
        bare_enc = temp / "no-config-enc"
        encrypt_legacy_dir(bare, bare_enc)
        missing_config = run(exe, ["legacy", str(bare_enc), str(temp / "pass.txt"), str(temp / "out-no-config")], 1)
        if (
            not contains(missing_config, "Config is missing self username")
            or contains(missing_config, SELF)
            or (temp / "out-no-config").exists()
        ):
            raise SystemExit("empty Config did not fail closed")

        bad = run(exe, ["legacy", str(encrypted), str(temp / "bad-pass.txt"), str(temp / "out-bad")], 1)
        if not contains(bad, "HMAC") or (temp / "out-bad").exists():
            raise SystemExit("bad passphrase was not rejected before creating output")

        roam = temp / "roam"
        package_dir = roam / SELF / "ChatPackage"
        package_dir.mkdir(parents=True)
        good_key = bytes.fromhex("00112233445566778899aabbccddeeff")
        direct = {
            "type": 1,
            "from": SELF,
            "to": FRIEND,
            "content": "roam-hello",
            "svr": 9001,
            "ms": 1_700_000_100_000,
            "seq": 9,
            "media": [("loose-hd", 3), ("loose-mid", 2)],
        }
        room = {
            "type": 1,
            "from": FRIEND,
            "to": ROOM,
            "content": "roam-room",
            "svr": 9002,
            "ms": 1_700_000_101_000,
            "seq": 10,
            "media": [("loose-missing", 3)],
        }
        duplicate = {
            "type": 1,
            "from": SELF,
            "to": FRIEND,
            "content": "roam-dup",
            "svr": 9001,
            "ms": 1_700_000_102_000,
        }
        ghost = {
            "type": 1,
            "from": SELF,
            "to": FRIEND,
            "content": "roam-ghost",
            "svr": 9003,
            "ms": 1_700_000_103_000,
        }
        (roam / "note.txt").write_text("not a container", encoding="utf-8")
        loose_hd = b"loose-hd-bytes"
        loose_mid = b"loose-mid-bytes"
        media_dir = roam / SELF / "Media"
        media_dir.mkdir()
        (media_dir / "loose-hd").write_bytes(build_rmfh(loose_hd, good_key, 7))
        (media_dir / "loose-mid_m").write_bytes(build_rmfh(loose_mid, good_key, 7))
        (media_dir / "loose-missing").write_bytes(build_rmfh(b"loose-missing-bytes", good_key, 99))
        (media_dir / "loose-unused").write_bytes(build_rmfh(b"loose-unused-bytes", good_key, 7))
        (package_dir / "1000-2000").write_bytes(build_rmfh(chat_package([direct, room]), good_key, 7))
        (package_dir / "1500-2500").write_bytes(build_rmfh(chat_package([duplicate]), good_key, 7))
        (package_dir / "2000-3000").write_bytes(build_rmfh(field_bytes(1, field_bytes(1, c1_of(ghost))), good_key, 7))
        (package_dir / "3000-4000").write_bytes(build_rmfh(b"skip-me", good_key, 99))
        (temp / "keys.txt").write_text("7 00112233445566778899aabbccddeeff\n", encoding="utf-8")
        (temp / "bad-keys.txt").write_text("7 ff112233445566778899aabbccddeeff\n", encoding="utf-8")
        wrong = run(exe, ["roam", str(roam), str(temp / "bad-keys.txt"), str(temp / "out-roam-bad")], 1)
        if not contains(wrong, "GCM") or (temp / "out-roam-bad").exists():
            raise SystemExit("bad roam key was not reported as GCM")
        rejected = run(exe, ["roam", str(roam), str(temp / "keys.txt"), str(temp / "out-roam-limit"), "--limit", "1"], 1)
        if not contains(rejected, "unrecognized argument") or (temp / "out-roam-limit").exists():
            raise SystemExit("roam still accepts --limit")
        roam_out = temp / "out-roam"
        roam_log = run(exe, ["roam", str(roam), str(temp / "keys.txt"), str(roam_out)], 0)
        if not contains(roam_log, "done: 2 messages,") or not contains(roam_log, "missing key") or not contains(roam_log, "message count does not match attachment count"):
            raise SystemExit("roam restore summary mismatch")
        if contains(roam_log, "roam-hello"):
            raise SystemExit("roam log leaked a message")
        connection = sqlite3.connect(roam_out / "phone_store.db")
        roam_rows = connection.execute(
            "SELECT msgSvrId, type, status, isSend, talker, content, createTime FROM message ORDER BY msgId"
        ).fetchall()
        connection.close()
        expect_rows = [
            (9001, 1, 2, 1, FRIEND, "roam-hello", 1_700_000_100_000),
            (9002, 1, 4, 0, ROOM, "roam-room", 1_700_000_101_000),
        ]
        if roam_rows != expect_rows:
            raise SystemExit(f"roam rows mismatch: {roam_rows}")

        image_src = temp / "image-src"
        image_src.mkdir()
        image_expected = make_image_cases(image_src)
        image_enc = temp / "image-enc"
        encrypt_legacy_dir(image_src, image_enc)
        image_out = temp / "image-out"
        image_log = run(exe, ["legacy", str(image_enc), str(temp / "pass.txt"), str(image_out)], 0)
        if not contains(image_log, "done:") or contains(image_log, "rejected message"):
            raise SystemExit("image restore dropped a message")
        check_image_cases(image_out, image_expected)

        analyze = temp / "out-analyze"
        analyze_log = run(exe, ["legacy-analyze", str(encrypted) + "\\", str(temp / "pass.txt"), str(analyze)], 0)
        if not contains(analyze_log, "done:") or contains(analyze_log, "hello-from-self") or contains(analyze_log, PASSPHRASE):
            raise SystemExit("legacy analyze summary leaked or did not finish")
        if (analyze / "native").exists() or not (analyze / "catalog.sqlite").is_file():
            raise SystemExit("legacy analyze wrote native by default or missed the catalog")
        if b'"has_native_export": false' not in (analyze / "manifest.json").read_bytes():
            raise SystemExit("legacy analyze manifest did not record native off")
        if b'"schema_version": 1' not in (analyze / "manifest.json").read_bytes():
            raise SystemExit("legacy analyze manifest schema version mismatch")
        if b'"backup_name": "encrypted"' not in (analyze / "manifest.json").read_bytes():
            raise SystemExit("legacy analyze manifest dropped the backup directory name")
        connection = sqlite3.connect(analyze / "catalog.sqlite")
        if connection.execute("PRAGMA user_version").fetchone()[0] != 1:
            raise SystemExit("catalog schema version mismatch")
        auth = connection.execute(
            "SELECT relative_path, auth_ok, decrypt_ok, structure_ok FROM backup_file ORDER BY relative_path"
        ).fetchall()
        by_path = {row[0]: row[1:] for row in auth}
        if by_path.get("Backup.db") != (1, 1, 1) or by_path.get("BAK_0_TEXT") != (None, 1, 1):
            raise SystemExit(f"legacy check flags mismatch: {auth}")
        if by_path.get("BAK_0_MEDIA")[:2] != (None, 1) or by_path["BAK_0_MEDIA"][2] is not None:
            raise SystemExit(f"legacy media was marked authenticated or structured: {auth}")
        friend = connection.execute(
            "SELECT display_name, conversation_kind FROM conversation WHERE conversation_key = ?", (FRIEND,)
        ).fetchone()
        room = connection.execute(
            "SELECT display_name, conversation_kind FROM conversation WHERE conversation_key = ?", (ROOM,)
        ).fetchone()
        if friend != ("Friend", "direct") or room != ("Room", "group"):
            raise SystemExit(f"conversation rows mismatch: {friend} {room}")
        members = connection.execute(
            "SELECT username FROM conversation_member ORDER BY username"
        ).fetchall()
        if (SELF,) not in members:
            raise SystemExit(f"group sender missing: {members}")
        kept = connection.execute(
            "SELECT msg_svr_id, is_send FROM message WHERE msg_svr_id IN (1001, 1002) ORDER BY msg_svr_id"
        ).fetchall()
        if kept != [(1001, 1), (1002, 0)]:
            raise SystemExit(f"analyze messages mismatch: {kept}")
        roles = connection.execute(
            "SELECT media_type, attachment_kind, role FROM attachment a JOIN message_attachment e ON e.attachment_id = a.id "
            "WHERE a.media_id IN ('media-img-m', 'media-img-s', 'media-file', 'media-voice') ORDER BY a.media_type"
        ).fetchall()
        if roles != [
            (1, "image", "thumb"),
            (2, "image", "main"),
            (7, "file", "main"),
            (9, "voice", "main"),
        ]:
            raise SystemExit(f"attachment roles mismatch: {roles}")
        if connection.execute(
            "SELECT COUNT(*) FROM message_attachment e JOIN backup_file f ON f.id = e.source_file_id "
            "WHERE f.file_kind = 'bak_media' AND e.source_locator IS NOT NULL"
        ).fetchone()[0] <= 0:
            raise SystemExit("legacy attachment edge did not record bak_media source")
        names = {row[0]: row[1] for row in connection.execute("SELECT media_id, display_file_name FROM attachment")}
        if names.get("media-file") != "note.pdf" or names.get("notice_fav.0") != "note.bin":
            raise SystemExit(f"file display name mismatch: {names.get('media-file')} {names.get('notice_fav.0')}")
        for media_id in ("media-img-m", "media-img-s", "media-voice", "media-video", "media-video-origin"):
            if names.get(media_id) is not None:
                raise SystemExit(f"display name was invented for {media_id}")
        connection.execute("INSERT INTO message_fts(message_fts) VALUES('rebuild')")
        if connection.execute("SELECT count(*) FROM message_fts").fetchone()[0] <= 0:
            raise SystemExit("message fts rebuild produced no rows")
        connection.close()
        native_out = temp / "out-analyze-native"
        run(exe, ["legacy-analyze", str(encrypted), str(temp / "pass.txt"), str(native_out), "native"], 0)
        native_db = native_out / "native" / "Backup.db"
        if not native_db.is_file() or native_db.read_bytes()[:15] != b"SQLite format 3":
            raise SystemExit("native Backup.db was not the decrypted database")
        if not any((native_out / "native" / "BAK_0_TEXT").glob("*")):
            raise SystemExit("native text slices were not written")
        rejected = run(
            exe,
            ["legacy-analyze", str(encrypted), str(temp / "pass.txt"), str(temp / "out-analyze-extra"), "blobs"],
            1,
        )
        if not contains(rejected, "unrecognized argument") or (temp / "out-analyze-extra").exists():
            raise SystemExit("analyze accepted an unknown trailing argument")

        roam_analyze = temp / "out-roam-analyze"
        roam_analyze_log = run(exe, ["roam-analyze", str(roam), str(temp / "keys.txt"), str(roam_analyze)], 0)
        if (
            not contains(roam_analyze_log, "done: 2 messages,")
            or not contains(roam_analyze_log, "missing key")
            or contains(roam_analyze_log, "roam-hello")
            or (roam_analyze / "native").exists()
        ):
            raise SystemExit("roam analyze summary mismatch")
        connection = sqlite3.connect(roam_analyze / "catalog.sqlite")
        roam_messages = connection.execute(
            "SELECT msg_svr_id, msg_type, status, flag, is_send FROM message ORDER BY msg_svr_id"
        ).fetchall()
        if roam_messages != [(9001, 1, None, None, 1), (9002, 1, None, None, 0)]:
            raise SystemExit(f"roam analyze rows mismatch: {roam_messages}")
        sources = connection.execute(
            "SELECT COUNT(*) FROM message_source_file WHERE message_id = (SELECT id FROM message WHERE msg_svr_id = 9001)"
        ).fetchone()[0]
        if sources != 2:
            raise SystemExit(f"reliable id did not keep both sources: {sources}")
        if connection.execute("SELECT COUNT(*) FROM unparsed_file WHERE item_kind = 'container'").fetchone()[0] != 1:
            raise SystemExit("structure failure was not kept as an unparsed record")
        broken = connection.execute(
            "SELECT auth_ok, decrypt_ok, structure_ok FROM backup_file WHERE relative_path LIKE '%2000-3000'"
        ).fetchone()
        missing_key = connection.execute(
            "SELECT auth_ok, decrypt_ok, structure_ok FROM backup_file WHERE relative_path LIKE '%3000-4000'"
        ).fetchone()
        if broken != (1, 1, 0) or missing_key != (None, 0, None):
            raise SystemExit(f"roam check flags mismatch: {broken} {missing_key}")
        loose_rows = connection.execute(
            "SELECT replace(relative_path, char(92), '/'), auth_ok, decrypt_ok, plain_byte_size "
            "FROM backup_file WHERE file_kind = 'media_file' ORDER BY 1"
        ).fetchall()
        if loose_rows != [
            (f"{SELF}/Media/loose-hd", 1, 1, len(loose_hd)),
            (f"{SELF}/Media/loose-mid_m", 1, 1, len(loose_mid)),
            (f"{SELF}/Media/loose-missing", None, 0, None),
        ]:
            raise SystemExit(f"loose media sources mismatch: {loose_rows}")
        if connection.execute(
            "SELECT COUNT(*) FROM backup_file WHERE relative_path LIKE '%loose-unused%'"
        ).fetchone()[0] != 0:
            raise SystemExit("unreferenced loose file was opened")
        for media_id, payload in (("loose-hd", loose_hd), ("loose-mid", loose_mid)):
            row = connection.execute(
                "SELECT byte_size, blob_sha256, display_file_name FROM attachment WHERE media_id = ?", (media_id,)
            ).fetchone()
            digest = hashlib.sha256(payload).hexdigest()
            if row != (len(payload), digest, None):
                raise SystemExit(f"loose blob mismatch for {media_id}: {row}")
            stored = (roam_analyze / "blobs" / digest[:2] / digest[2:4] / digest).read_bytes()
            if stored != payload:
                raise SystemExit(f"loose blob was not plaintext for {media_id}")
        links = connection.execute(
            """
            SELECT a.media_id, replace(f.relative_path, char(92), '/')
            FROM message m
            JOIN message_attachment e ON e.message_id = m.id
            JOIN attachment a ON a.id = e.attachment_id
            JOIN backup_file f ON f.id = e.source_file_id
            WHERE m.msg_svr_id = 9001
            ORDER BY a.media_id
            """
        ).fetchall()
        if links != [
            ("loose-hd", f"{SELF}/Media/loose-hd"),
            ("loose-mid", f"{SELF}/Media/loose-mid_m"),
        ]:
            raise SystemExit(f"loose source link mismatch: {links}")
        if connection.execute(
            """
            SELECT COUNT(*) FROM message_attachment e
            JOIN backup_file f ON f.id = e.source_file_id
            WHERE f.relative_path LIKE '%loose-missing%'
            """
        ).fetchone()[0] != 0:
            raise SystemExit("missing-key loose file was linked to a message")
        connection.close()
        bad_roam = run(exe, ["roam-analyze", str(roam), str(temp / "bad-keys.txt"), str(temp / "out-roam-analyze-bad")], 1)
        if not contains(bad_roam, "GCM") or (temp / "out-roam-analyze-bad").exists():
            raise SystemExit("roam analyze kept output after a GCM failure")
    print("fixture ok")


def decrypt_sqlcipher3_roundtrip(plain_path):
    scratch = plain_path.with_suffix(".enc-check")
    restored = plain_path.with_suffix(".dec-check")
    encrypt_sqlcipher3(plain_path, scratch, PASSPHRASE)
    restored.write_bytes(decrypt_sqlcipher3(scratch, PASSPHRASE))
    data = restored.read_bytes()
    scratch.unlink()
    restored.unlink()
    return data


if __name__ == "__main__":
    main()
