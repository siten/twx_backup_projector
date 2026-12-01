# twx_backup_projector

Offline projector for encrypted twx PC backups. It projects pre-4.0 (`legacy`) and 4.0 (`roam`) backups into either:

1. **Plaintext Android 8.0.80 (`0x28005032`) phone store**: `phone_store.db` plus `image2/`, `voice2/`, `video/`, `attachment/`, `emoji/`, `record/record2/`, and `chatroom_notice/`.
2. **Analysis catalog**: `catalog.sqlite` (FTS5 enabled), content-addressed `blobs/`, `manifest.json`, and optional `native/`.

The tool never modifies the source backup or the live Windows twx database.

## Commands

```text
twx_backup_projector legacy <backup_dir> <passphrase_file> <output_dir>
twx_backup_projector roam <backup_dir> <key_file> <output_dir>
twx_backup_projector legacy-analyze <backup_dir> <passphrase_file> <output_dir> [native]
twx_backup_projector roam-analyze <backup_dir> <key_file> <output_dir> [native]
```

- **Pre-4.0 (`legacy`)**: Decrypts SQLCipher 3 `Backup.db` (page 4096, PBKDF2-HMAC-SHA1 64000 rounds) and AES-128-ECB `BAK_*` slices (using the first 16 bytes of the passphrase). Self username is read from `Config.Buf`.
- **4.0 (`roam`)**: Decrypts RMFH/RMFT AES-128/256-GCM `ChatPackage` and `Media` files (`.tar.enc` and referenced loose files). Key file format: `<key_id> <hex_key>` per line (`#` comments supported). Self username is the single account subdirectory under `<backup_dir>`.
- **Output rules**: `<output_dir>` must be empty and must not overlap with `<backup_dir>`. Both stores commit in batches of 1000 messages and publish atomically on completion.

## Analysis Catalog

`catalog.sqlite` (`PRAGMA user_version = 1`) records:

- `backup_file`: Every inspected backup file (`file_kind`: `chat_package`, `media_tar`, `media_file`, `backup_db`, `bak_text`, `bak_media`) with `auth_ok`, `decrypt_ok`, `structure_ok`, and `plain_byte_size`.
- `identity`, `conversation`, `conversation_member`: Identities (accounts/chatrooms), direct/group chats, and observed group senders.
- `message`, `message_source_file`, `message_fts`: Deduplicated messages (by non-zero `msg_svr_id` per conversation), source file provenance (`backup_file`), and FTS5 index on `body`.
- `attachment`, `message_attachment`: Content-addressed attachments (`blobs/<sha256[0:2]>/<sha256[2:4]>/<sha256>`), `display_file_name`, `role` (`main`, `thumb`, `hd`), `source_file_id`, and `source_locator`.
- `unparsed_file`: Raw payloads (`item_kind`, `locator`, `error_reason`) that failed structural validation.

## Modules

- `main`: CLI parsing and entry point.
- `common`: Path helpers, filename sanitization, temp file pool, MD5, and directory checks.
- `crypto`: SQLCipher 3, BAK AES-128-ECB, RMFH AES-GCM, and SHA-256.
- `proto_reader`: Wire-format protobuf reader.
- `backup_message`: Shared `BackupMessage` model and conversation routing.
- `twx_xml`: Java-compatible parsing/escaping, AppMsg type mapping, XML rewriting, and `chat_file_name`.
- `jpeg_thumb`: Chat bubble JPEG thumbnail decoding, cropping/scaling, and encoding.
- `legacy_backup` / `roam_backup`: Pre-4.0 and 4.0 backup readers.
- `phone_row` / `phone_store`: Android 8.0.80 row projection, schema DDL, and database writer.
- `catalog_store`: Analysis catalog, `blobs/`, and `manifest.json` writer.

## Build & Test

Requires Visual Studio 2026, `vcpkg`, and the `x64-windows-static` triplet:

```text
cmake -S . -B build -G "Visual Studio 18 2026" -A x64 ^
  -DCMAKE_TOOLCHAIN_FILE=D:/vcpkg/scripts/buildsystems/vcpkg.cmake ^
  -DVCPKG_TARGET_TRIPLET=x64-windows-static
cmake --build build --config Release
python tests/check_fixture.py build\Release\twx_backup_projector.exe
```

## Known Limitations

- Numeric `uin` is not derived (the hashed account folder layer is omitted; `<output_dir>` represents the account directory directly).
- Localized conversation digest strings from `resources.arsc` are not synthesized (`rconversation.content` keeps raw message text).
