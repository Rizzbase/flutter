# Rizzbase for Flutter

**Build without limits. Own what you build.**

The database that never phones home.

Your database. Your device. Your keys.

Simple Flutter and Dart SDK for Rizzbase. One encrypted `.rizz`
file on the device. No server. No account. Records stay sealed on
the device and open only with the passphrase. Built for offline
first apps where the records are money records: sales, stock,
savings and field data that must survive bad network.

## Status

Version 0.1.0. The core is pure Dart and fully tested with
`dart test`, including the V1 conformance vector byte exact, cross
opening a file with the Ruby SDK, and sealed mirror write, verify
and restore. It has not run inside a Flutter app on a device yet.
Android device proof comes first, then iOS proof, the same order
as the React Native SDK.

## Install

Not on pub.dev yet. Install from GitHub:

```yaml
dependencies:
  rizzbase:
    git:
      url: https://github.com/Rizzbase/flutter.git
  path_provider: ^2.1.0
  cryptography_flutter: ^2.3.0
```

Add `cryptography_flutter` and call `FlutterCryptography.enable()`
once at startup. Without it the pure Dart PBKDF2 fallback takes
seconds per unlock. With it the platform cryptography runs the
same format much faster. See `example/flutter_app/main.dart`.

## Use

Offline sales records, one shop, one device file, sales saved with
no signal, reopened with the passphrase.

```dart
import 'package:path_provider/path_provider.dart';
import 'package:rizzbase/rizzbase.dart';

final documents = await getApplicationDocumentsDirectory();
final path = '${documents.path}/shop.rizz';

// First run. Create the sealed shop file.
final db = await Rizzbase.create(
  path,
  passphrase: userPassphrase,
  name: 'Shop',
);
final sales = await db.createLobby('sales');
await db.insert(sales, 'sale-1', {
  'total': 2500,
  'currency': 'NGN',
  'items': [
    {'name': 'Rice 5kg', 'qty': 1},
  ],
  'soldAt': DateTime.now().toUtc().toIso8601String(),
});
await db.save();

// Later runs. Open the same file with the same passphrase.
final reopened = await Rizzbase.open(path, passphrase: userPassphrase);
final lobbies = await reopened.listLobbies();
final allSales = await reopened.list(lobbies.first.id);
```

Get the passphrase from your own secure input flow. Never hardcode
it in a shipped app, log it, or commit it.

## Encrypted mirror

Phase 0 for teams moving module by module: your main backend stays
the source of truth, Rizzbase holds an encrypted mirror.

```dart
final manifest = await db.writeMirror(mirrorPath);
final ok = await Database.verifyMirror(mirrorPath, manifest);
```

The mirror copy is ciphertext in the same V1 format, so it opens
with `Rizzbase.open` and the same passphrase. The manifest beside
it carries size, SHA 256 hash and record counts only, so a backup
can be checked without the passphrase. `exportSealedBytes` and
`Database.importSealedBytes` move the same sealed bytes through
your own transport when a file path is not the right shape.

## API

- `Rizzbase.create(path, passphrase: ..., name: ...)` creates a new project file. It fails if the file exists.
- `Rizzbase.open(path, passphrase: ...)` opens an existing project file.
- `db.createLobby(name)` creates a named collection and returns its id.
- `db.listLobbies()` and `db.deleteLobby(id)`.
- `db.insert(lobby, id, data)` inserts a JSON document. It fails if the id exists.
- `db.put(lobby, id, data)` inserts or replaces a document.
- `db.get(lobby, id)`, `db.list(lobby)`, `db.delete(lobby, id)`.
- `db.save()` writes the encrypted file back to storage.
- `db.writeMirror(path)`, `Database.verifyMirror(path, manifest)`, `Database.readMirrorManifest(path)`.
- `db.exportSealedBytes()`, `Database.importSealedBytes(bytes, path)`.

Changes live in memory until `save`. Save writes a temporary file
in the same folder and renames it over the project file, so a
crash mid save leaves the previous sealed file in place.

## Format

Format V1 exactly as the Go engine and the Rust, Ruby and React
Native SDKs. Brainrot text encoding of an AES 256 GCM envelope,
PBKDF2 HMAC SHA256 with 600000 iterations, 36 byte header as
additional data, 64 MiB file limit. A file written here opens in
the other SDKs and the other way round. Projects carrying a sync
extension are rejected plainly rather than read halfway.

## Honest limits

- No independent security audit is claimed.
- A weak passphrase cannot be saved by any file format. There is
  no passphrase recovery. Lose the passphrase, lose the file.
- Plaintext exists in memory after unlock, like every local
  database that can show you your own records.
- Whole file write on every save. Right for small offline records,
  wrong for large or write heavy data. Chunked large objects are
  a named gap, not a hidden one.
- No SQL, no joins, no server query. The server, where one is
  used at all, holds ciphertext only.
- Not device tested yet. Pure Dart proof first, device proof next.

## Licence

MIT. See LICENSE.
