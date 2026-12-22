// Rizzbase for Flutter and Dart.
//
// One encrypted .rizz file on the device. No server, no account.
// Format V1 exactly as the Go engine and the Rust, Ruby and React
// Native SDKs: Brainrot text encoding of an AES 256 GCM envelope,
// PBKDF2 HMAC SHA256 with 600000 iterations, 36 byte header as
// additional data.
//
// The core is pure Dart, so the same package runs in a Flutter app,
// a Dart server, a command line tool and plain `dart test`.

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

/// Base type for every error this package throws on purpose.
class RizzbaseError implements Exception {
  RizzbaseError(this.message);
  final String message;
  @override
  String toString() => '$runtimeType: $message';
}

class InvalidArgument extends RizzbaseError {
  InvalidArgument(super.message);
}

class NotFound extends RizzbaseError {
  NotFound(super.message);
}

class AlreadyExists extends RizzbaseError {
  AlreadyExists(super.message);
}

class AuthenticationFailed extends RizzbaseError {
  AuthenticationFailed(super.message);
}

class InvalidFormat extends RizzbaseError {
  InvalidFormat(super.message);
}

class UnsupportedSync extends RizzbaseError {
  UnsupportedSync(super.message);
}

/// One document inside a lobby. [data] is any JSON value.
class Document {
  Document(this.id, this.data);
  final String id;
  final Object? data;
}

/// A lobby is a named collection of documents.
class Lobby {
  Lobby({
    required this.id,
    required this.name,
    required this.createdAt,
    required this.yaps,
  });
  final String id;
  final String name;
  final String createdAt;
  final Map<String, Object?> yaps;

  Map<String, Object?> toJson() => {
        'id': id,
        'name': name,
        'createdAt': createdAt,
        'yaps': yaps,
      };
}

/// Proof record written beside a sealed mirror copy. It carries no
/// plaintext and no key material, only size, hash and counts, so a
/// backup can be checked without the passphrase.
class MirrorManifest {
  MirrorManifest({
    required this.projectName,
    required this.createdAt,
    required this.fileBytes,
    required this.sha256Hex,
    required this.lobbyCount,
    required this.documentCount,
  });

  final String projectName;
  final String createdAt;
  final int fileBytes;
  final String sha256Hex;
  final int lobbyCount;
  final int documentCount;

  Map<String, Object?> toJson() => {
        'format': 'rizzbase-mirror-manifest',
        'version': 1,
        'projectName': projectName,
        'createdAt': createdAt,
        'fileBytes': fileBytes,
        'sha256Hex': sha256Hex,
        'lobbyCount': lobbyCount,
        'documentCount': documentCount,
      };

  factory MirrorManifest.fromJson(Map<String, Object?> json) {
    if (json['format'] != 'rizzbase-mirror-manifest' || json['version'] != 1) {
      throw InvalidFormat('not a rizzbase mirror manifest');
    }
    return MirrorManifest(
      projectName: json['projectName'] as String,
      createdAt: json['createdAt'] as String,
      fileBytes: json['fileBytes'] as int,
      sha256Hex: json['sha256Hex'] as String,
      lobbyCount: json['lobbyCount'] as int,
      documentCount: json['documentCount'] as int,
    );
  }
}

const List<String> _words = [
  'rizz',
  'skibidi',
  'gyatt',
  'sigma',
  'ohio',
  'aura',
  'delulu',
  'bussin',
  'yeet',
  'sus',
  'based',
  'slay',
  'drip',
  'mewing',
  'goated',
  'bet',
];
const int _headerSize = 36;

/// PBKDF2 iterations fixed by format V1.
const int rizzbaseIterations = 600000;

/// Largest .rizz file this SDK will read or write.
const int rizzbaseMaxFileSize = 64 << 20;

const List<String> _projectFields = [
  'version',
  'projectId',
  'name',
  'createdAt',
  'lobbies',
  'events',
  'sync',
];

final Random _secureRandom = Random.secure();

Uint8List _randomBytes(int length) => Uint8List.fromList(
    List.generate(length, (_) => _secureRandom.nextInt(256)));

String _nowUtc() {
  final now = DateTime.now().toUtc();
  final base = now.toIso8601String().split('.').first;
  return '${base}Z';
}

void _checkPathPass(String path, String passphrase) {
  if (!path.endsWith('.rizz')) {
    throw InvalidArgument('project path must end in .rizz');
  }
  if (passphrase.isEmpty) {
    throw InvalidArgument('passphrase must not be empty');
  }
}

/// Brainrot text encoding of raw bytes. Exported for conformance tests.
String encodeBrainrot(List<int> data) {
  final buffer = StringBuffer();
  for (var i = 0; i < data.length; i++) {
    if (i > 0) buffer.write(' ');
    buffer
      ..write(_words[data[i] >> 4])
      ..write(' ')
      ..write(_words[data[i] & 0x0f]);
  }
  buffer.write('\n');
  return buffer.toString();
}

/// Inverse of [encodeBrainrot]. Exported for conformance tests.
Uint8List decodeBrainrot(String text) {
  final tokens = text.split(RegExp(r'\s+')).where((t) => t.isNotEmpty).toList();
  if (tokens.length.isOdd) throw InvalidFormat('expected pairs of words');
  final bytes = Uint8List(tokens.length ~/ 2);
  for (var i = 0; i < bytes.length; i++) {
    final hi = _words.indexOf(tokens[i * 2]);
    final lo = _words.indexOf(tokens[i * 2 + 1]);
    if (hi < 0) throw InvalidFormat('invalid word at token ${i * 2}');
    if (lo < 0) throw InvalidFormat('invalid word at token ${i * 2 + 1}');
    bytes[i] = (hi << 4) | lo;
  }
  return bytes;
}

Future<SecretKey> _deriveKey(String passphrase, List<int> salt) {
  final pbkdf2 = Pbkdf2(
    macAlgorithm: Hmac.sha256(),
    iterations: rizzbaseIterations,
    bits: 256,
  );
  return pbkdf2.deriveKey(
    secretKey: SecretKey(utf8.encode(passphrase)),
    nonce: salt,
  );
}

/// Seal [plaintext] into a V1 envelope with fixed salt and nonce.
/// Exported for conformance tests. Production code uses random values.
Future<Uint8List> sealWith(
  List<int> plaintext,
  String passphrase,
  List<int> salt,
  List<int> nonce,
) async {
  final header = Uint8List(_headerSize);
  header
      .setRange(0, 8, [0x52, 0x49, 0x5a, 0x5a, 1, 1, 0, 0]); // RIZZ, v1, kdf 1
  header.setRange(8, 24, salt);
  header.setRange(24, 36, nonce);
  final key = await _deriveKey(passphrase, salt);
  final box = await AesGcm.with256bits().encrypt(
    plaintext,
    secretKey: key,
    nonce: nonce,
    aad: header,
  );
  final out =
      Uint8List(_headerSize + box.cipherText.length + box.mac.bytes.length);
  out.setRange(0, _headerSize, header);
  out.setRange(
      _headerSize, _headerSize + box.cipherText.length, box.cipherText);
  out.setRange(_headerSize + box.cipherText.length, out.length, box.mac.bytes);
  return out;
}

Future<Uint8List> _seal(List<int> plaintext, String passphrase) =>
    sealWith(plaintext, passphrase, _randomBytes(16), _randomBytes(12));

/// Open a V1 envelope. Exported for conformance tests.
Future<Uint8List> openEnvelope(List<int> envelope, String passphrase) async {
  if (envelope.length < _headerSize + 16) {
    throw InvalidFormat('file is truncated');
  }
  if (String.fromCharCodes(envelope.sublist(0, 4)) != 'RIZZ') {
    throw InvalidFormat('missing RIZZ header');
  }
  if (envelope[4] != 1) {
    throw InvalidFormat('unsupported format version ${envelope[4]}');
  }
  if (envelope[5] != 1) {
    throw InvalidFormat('unsupported key derivation ${envelope[5]}');
  }
  if (envelope[6] != 0 || envelope[7] != 0) {
    throw InvalidFormat('reserved bytes are not zero');
  }
  final header = envelope.sublist(0, _headerSize);
  final salt = header.sublist(8, 24);
  final nonce = header.sublist(24, 36);
  final body = envelope.sublist(_headerSize);
  final key = await _deriveKey(passphrase, salt);
  try {
    final clear = await AesGcm.with256bits().decrypt(
      SecretBox(
        body.sublist(0, body.length - 16),
        nonce: nonce,
        mac: Mac(body.sublist(body.length - 16)),
      ),
      secretKey: key,
      aad: header,
    );
    return Uint8List.fromList(clear);
  } on SecretBoxAuthenticationError {
    throw AuthenticationFailed(
      'authentication failed: wrong passphrase or damaged file',
    );
  }
}

class _Project {
  _Project(
      {required this.name, required this.createdAt, required this.lobbies});
  String name;
  String createdAt;
  Map<String, Lobby> lobbies;

  Map<String, Object?> toJson() => {
        'version': 1,
        'name': name,
        'createdAt': createdAt,
        'lobbies': {
          for (final entry in lobbies.entries) entry.key: entry.value.toJson(),
        },
      };
}

_Project _parseProject(String plaintext) {
  Object? decoded;
  try {
    decoded = jsonDecode(plaintext);
  } on FormatException catch (e) {
    throw InvalidFormat('project document is not valid JSON: ${e.message}');
  }
  if (decoded is! Map<String, Object?>) {
    throw InvalidFormat('project document is not an object');
  }
  final project = decoded;
  for (final key in project.keys) {
    if (!_projectFields.contains(key)) {
      throw InvalidFormat('unknown field $key');
    }
  }
  if (project['sync'] != null) {
    throw UnsupportedSync(
      'project contains a sync extension, which this simple SDK does not support',
    );
  }
  if (project['version'] != 1) {
    throw InvalidFormat('unsupported project version');
  }
  if (project['name'] is! String) {
    throw InvalidFormat('project name must be a string');
  }
  if (project['createdAt'] is! String) {
    throw InvalidFormat('project createdAt must be a string');
  }
  final rawLobbies = project['lobbies'] ?? <String, Object?>{};
  if (rawLobbies is! Map<String, Object?>) {
    throw InvalidFormat('lobbies must be an object');
  }
  final lobbies = <String, Lobby>{};
  for (final entry in rawLobbies.entries) {
    final raw = entry.value;
    if (raw is! Map<String, Object?>) {
      throw InvalidFormat('lobby must be an object');
    }
    for (final key in raw.keys) {
      if (!['id', 'name', 'createdAt', 'yaps'].contains(key)) {
        throw InvalidFormat('unknown lobby field $key');
      }
    }
    if (raw['id'] != entry.key) throw InvalidFormat('lobby id mismatch');
    if (raw['name'] is! String) {
      throw InvalidFormat('lobby name must be a string');
    }
    if (raw['createdAt'] is! String) {
      throw InvalidFormat('lobby createdAt must be a string');
    }
    final rawYaps = raw['yaps'] ?? <String, Object?>{};
    if (rawYaps is! Map<String, Object?>) {
      throw InvalidFormat('lobby yaps must be an object');
    }
    lobbies[entry.key] = Lobby(
      id: entry.key,
      name: raw['name'] as String,
      createdAt: raw['createdAt'] as String,
      yaps: Map<String, Object?>.from(rawYaps),
    );
  }
  return _Project(
    name: project['name'] as String,
    createdAt: project['createdAt'] as String,
    lobbies: lobbies,
  );
}

Object? _jsonCopy(Object? data) {
  try {
    return jsonDecode(jsonEncode(data));
  } catch (e) {
    throw InvalidArgument('document data must be a JSON value: $e');
  }
}

String _hex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// One open project file. Changes live in memory until you call [save].
class Database {
  Database._(this._path, this._passphrase, this._project);

  final String _path;
  final String _passphrase;
  final _Project _project;

  /// Create a new project file. Fails if the file already exists.
  static Future<Database> create(
    String path, {
    required String passphrase,
    required String name,
  }) async {
    _checkPathPass(path, passphrase);
    if (name.trim().isEmpty || name.length > 256) {
      throw InvalidArgument('invalid project name');
    }
    if (await File(path).exists()) throw AlreadyExists(path);
    final db = Database._(
      path,
      passphrase,
      _Project(name: name, createdAt: _nowUtc(), lobbies: {}),
    );
    await db.save();
    return db;
  }

  /// Open an existing project file.
  static Future<Database> open(
    String path, {
    required String passphrase,
  }) async {
    _checkPathPass(path, passphrase);
    final file = File(path);
    if (!await file.exists()) throw NotFound('file not found: $path');
    final text = await file.readAsString();
    if (utf8.encode(text).length > rizzbaseMaxFileSize) {
      throw InvalidFormat('file exceeds 64 MiB limit');
    }
    final envelope = decodeBrainrot(text);
    final plaintext = await openEnvelope(envelope, passphrase);
    final project = _parseProject(utf8.decode(plaintext));
    return Database._(path, passphrase, project);
  }

  String get projectName => _project.name;
  String get path => _path;

  /// Write the project back to storage, atomically where the platform
  /// allows: write a temporary file in the same folder, then rename.
  Future<Database> save() async {
    final plaintext = utf8.encode(jsonEncode(_project.toJson()));
    final envelope = await _seal(plaintext, _passphrase);
    final text = encodeBrainrot(envelope);
    if (utf8.encode(text).length > rizzbaseMaxFileSize) {
      throw InvalidFormat('file exceeds 64 MiB limit');
    }
    final temp = File('$_path.tmp-${_hex(_randomBytes(6))}');
    // Exclusive create: never write through a pre planted temp symlink.
    await temp.create(exclusive: true);
    await temp.writeAsString(text, flush: true);
    await temp.rename(_path);
    return this;
  }

  /// Create a lobby, a named collection. Returns its id.
  Future<String> createLobby(String name) async {
    if (name.trim().isEmpty || name.length > 256) {
      throw InvalidArgument('invalid lobby name');
    }
    var id = _hex(_randomBytes(8));
    while (_project.lobbies.containsKey(id)) {
      id = _hex(_randomBytes(8));
    }
    _project.lobbies[id] = Lobby(
      id: id,
      name: name,
      createdAt: _nowUtc(),
      yaps: {},
    );
    return id;
  }

  Future<List<Lobby>> listLobbies() async => _project.lobbies.values
      .map(
        (l) => Lobby(
          id: l.id,
          name: l.name,
          createdAt: l.createdAt,
          yaps: _jsonCopy(l.yaps) as Map<String, Object?>,
        ),
      )
      .toList();

  Future<Database> deleteLobby(String lobbyId) async {
    if (_project.lobbies.remove(lobbyId) == null) {
      throw NotFound('lobby $lobbyId');
    }
    return this;
  }

  /// Insert a document. Fails if the id already exists in the lobby.
  Future<Database> insert(String lobbyId, String id, Object? data) async {
    _checkId(id);
    final lobby = _fetchLobby(lobbyId);
    if (lobby.yaps.containsKey(id)) throw AlreadyExists('document $id');
    lobby.yaps[id] = _jsonCopy(data);
    return this;
  }

  /// Insert or replace a document.
  Future<Database> put(String lobbyId, String id, Object? data) async {
    _checkId(id);
    _fetchLobby(lobbyId).yaps[id] = _jsonCopy(data);
    return this;
  }

  Future<Document> get(String lobbyId, String id) async {
    final yaps = _fetchLobby(lobbyId).yaps;
    if (!yaps.containsKey(id)) throw NotFound('document $id');
    return Document(id, _jsonCopy(yaps[id]));
  }

  /// List every document in a lobby, ordered by id.
  Future<List<Document>> list(String lobbyId) async {
    final yaps = _fetchLobby(lobbyId).yaps;
    final ids = yaps.keys.toList()..sort();
    return [for (final id in ids) Document(id, _jsonCopy(yaps[id]))];
  }

  Future<Database> delete(String lobbyId, String id) async {
    final yaps = _fetchLobby(lobbyId).yaps;
    if (!yaps.containsKey(id)) throw NotFound('document $id');
    yaps.remove(id);
    return this;
  }

  /// The current sealed file bytes, after saving. Hand these to your
  /// own transport for an encrypted mirror or backup. The bytes open
  /// only with the passphrase, so the receiving side stores ciphertext.
  Future<Uint8List> exportSealedBytes() async {
    await save();
    return File(_path).readAsBytes();
  }

  /// Write sealed bytes received from a mirror or backup to [path].
  /// The envelope shape is checked without the passphrase. Opening the
  /// file still needs the passphrase, exactly like a local file.
  static Future<void> importSealedBytes(List<int> bytes, String path) async {
    if (!path.endsWith('.rizz')) {
      throw InvalidArgument('project path must end in .rizz');
    }
    if (bytes.length > rizzbaseMaxFileSize) {
      throw InvalidFormat('file exceeds 64 MiB limit');
    }
    final envelope = decodeBrainrot(utf8.decode(bytes));
    if (envelope.length < _headerSize + 16 ||
        String.fromCharCodes(envelope.sublist(0, 4)) != 'RIZZ') {
      throw InvalidFormat('missing RIZZ header');
    }
    final temp = File('$path.tmp-${_hex(_randomBytes(6))}');
    await temp.create(exclusive: true);
    await temp.writeAsBytes(bytes, flush: true);
    await temp.rename(path);
  }

  /// Save, then copy the sealed file to [destinationPath] and write a
  /// manifest beside it at `destinationPath.manifest.json`. This is
  /// the encrypted mirror step: the copy is ciphertext, and the
  /// manifest proves size and hash without opening the file.
  Future<MirrorManifest> writeMirror(String destinationPath) async {
    final bytes = await exportSealedBytes();
    await Database.importSealedBytes(bytes, destinationPath);
    final hash = await Sha256().hash(bytes);
    final manifest = MirrorManifest(
      projectName: _project.name,
      createdAt: _nowUtc(),
      fileBytes: bytes.length,
      sha256Hex: _hex(hash.bytes),
      lobbyCount: _project.lobbies.length,
      documentCount: _project.lobbies.values
          .fold(0, (sum, lobby) => sum + lobby.yaps.length),
    );
    await File('$destinationPath.manifest.json').writeAsString(
      '${jsonEncode(manifest.toJson())}\n',
      flush: true,
    );
    return manifest;
  }

  /// Check a mirror copy against its manifest without the passphrase.
  /// Returns true only when size and SHA 256 hash both match.
  static Future<bool> verifyMirror(
    String mirrorPath,
    MirrorManifest manifest,
  ) async {
    final file = File(mirrorPath);
    if (!await file.exists()) return false;
    // Bound the read before loading a mirror into memory.
    if (await file.length() > rizzbaseMaxFileSize) return false;
    final bytes = await file.readAsBytes();
    if (bytes.length != manifest.fileBytes) return false;
    final hash = await Sha256().hash(bytes);
    return _hex(hash.bytes) == manifest.sha256Hex;
  }

  /// Read a manifest written by [writeMirror].
  static Future<MirrorManifest> readMirrorManifest(String mirrorPath) async {
    final text = await File('$mirrorPath.manifest.json').readAsString();
    return MirrorManifest.fromJson(
      jsonDecode(text) as Map<String, Object?>,
    );
  }

  Lobby _fetchLobby(String lobbyId) {
    final lobby = _project.lobbies[lobbyId];
    if (lobby == null) throw NotFound('lobby $lobbyId');
    return lobby;
  }

  void _checkId(String id) {
    if (id.trim().isEmpty || id.length > 128) {
      throw InvalidArgument('invalid document id');
    }
  }
}

/// Entry point mirroring the other Rizzbase SDKs.
abstract final class Rizzbase {
  static Future<Database> create(
    String path, {
    required String passphrase,
    required String name,
  }) =>
      Database.create(path, passphrase: passphrase, name: name);

  static Future<Database> open(
    String path, {
    required String passphrase,
  }) =>
      Database.open(path, passphrase: passphrase);
}
