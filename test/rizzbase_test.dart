import 'dart:convert';
import 'dart:io';

import 'package:rizzbase/rizzbase.dart';
import 'package:test/test.dart';

const passphrase = 'a strong passphrase';

Future<String> tempPath(String name) async {
  final dir = await Directory.systemTemp.createTemp('rizzbase-dart-');
  addTearDown(() => dir.delete(recursive: true));
  return '${dir.path}/$name';
}

void main() {
  test('brainrot round trip', () {
    final data = List.generate(256, (i) => i);
    expect(decodeBrainrot(encodeBrainrot(data)), data);
  });

  test('format vector byte exact', () async {
    // conformance/format-v1.json from the main repo. Same vector the
    // Rust, Ruby and React Native SDK tests cover, byte exact.
    const plaintext =
        '{"version":1,"name":"Format vector","createdAt":"2025-01-02T03:04:05Z","lobbies":{}}';
    final salt = List.generate(16, (i) => i);
    final nonce = List.generate(12, (i) => i + 16);
    final envelope = await sealWith(
      utf8.encode(plaintext),
      'format-conformance-only',
      salt,
      nonce,
    );
    const expected =
        '52495a5a01010000000102030405060708090a0b0c0d0e0f101112131415161718191a1b'
        'e386cd7e89c42923bf7145dd602c6d45f4543919e95a142a2ba12a88ba2aa0cf74977e1'
        'cd3b78decbcede9b0d8f84b62fcbdbfb4270ac015086bcb7cc18c85e98f03434ff7fef3'
        'e27f390cdba17fb3626c92ccdf8111943ad683ad99b1fe14822db9345d';
    final hex = envelope.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    expect(hex, expected);
    final opened = await openEnvelope(envelope, 'format-conformance-only');
    expect(utf8.decode(opened), plaintext);
  });

  test('create insert save reopen get list delete', () async {
    final path = await tempPath('notes.rizz');
    final db = await Rizzbase.create(
      path,
      passphrase: passphrase,
      name: 'Notes',
    );
    final lobby = await db.createLobby('general');
    await db.insert(lobby, 'welcome', {'message': 'hello'});
    await db.insert(lobby, 'count', 3);
    await db.save();

    final reopened = await Rizzbase.open(path, passphrase: passphrase);
    expect(reopened.projectName, 'Notes');
    final lobbies = await reopened.listLobbies();
    expect(lobbies, hasLength(1));
    expect(lobbies.first.name, 'general');
    expect((await reopened.get(lobby, 'welcome')).data, {'message': 'hello'});
    expect(
      (await reopened.list(lobby)).map((d) => d.id),
      ['count', 'welcome'],
    );

    await reopened.put(lobby, 'count', 4);
    expect((await reopened.get(lobby, 'count')).data, 4);
    await reopened.delete(lobby, 'count');
    await expectLater(
      reopened.get(lobby, 'count'),
      throwsA(isA<NotFound>()),
    );
    await reopened.deleteLobby(lobby);
    expect(await reopened.listLobbies(), isEmpty);
  });

  test('duplicate insert and duplicate create rejected', () async {
    final path = await tempPath('notes.rizz');
    final db = await Rizzbase.create(
      path,
      passphrase: passphrase,
      name: 'Notes',
    );
    final lobby = await db.createLobby('general');
    await db.insert(lobby, 'welcome', {'message': 'hello'});
    await expectLater(
      db.insert(lobby, 'welcome', {}),
      throwsA(isA<AlreadyExists>()),
    );
    await expectLater(
      Rizzbase.create(path, passphrase: passphrase, name: 'Notes'),
      throwsA(isA<AlreadyExists>()),
    );
  });

  test('wrong passphrase rejected', () async {
    final path = await tempPath('notes.rizz');
    await Rizzbase.create(path, passphrase: passphrase, name: 'Notes');
    await expectLater(
      Rizzbase.open(path, passphrase: 'wrong passphrase'),
      throwsA(isA<AuthenticationFailed>()),
    );
  });

  test('tamper detected', () async {
    final path = await tempPath('notes.rizz');
    final db = await Rizzbase.create(
      path,
      passphrase: passphrase,
      name: 'Notes',
    );
    final lobby = await db.createLobby('general');
    await db.insert(lobby, 'welcome', {'message': 'hello'});
    await db.save();
    final words = (await File(path).readAsString())
        .split(RegExp(r'\s+'))
        .where((w) => w.isNotEmpty)
        .toList();
    words[words.length - 1] = words.last == 'rizz' ? 'bet' : 'rizz';
    await File(path).writeAsString('${words.join(' ')}\n');
    await expectLater(
      Rizzbase.open(path, passphrase: passphrase),
      throwsA(isA<AuthenticationFailed>()),
    );
  });

  test('validation and missing file', () async {
    final path = await tempPath('notes.rizz');
    await expectLater(
      Rizzbase.open(path, passphrase: passphrase),
      throwsA(isA<NotFound>()),
    );
    await expectLater(
      Rizzbase.create(
        path.replaceAll('.rizz', '.txt'),
        passphrase: passphrase,
        name: 'Notes',
      ),
      throwsA(isA<InvalidArgument>()),
    );
    await expectLater(
      Rizzbase.create(path, passphrase: '', name: 'Notes'),
      throwsA(isA<InvalidArgument>()),
    );
  });

  test('returned data is a copy', () async {
    final path = await tempPath('notes.rizz');
    final db = await Rizzbase.create(
      path,
      passphrase: passphrase,
      name: 'Notes',
    );
    final lobby = await db.createLobby('general');
    await db.insert(lobby, 'welcome', {'message': 'hello'});
    final data = (await db.get(lobby, 'welcome')).data as Map;
    data['message'] = 'changed';
    final again = (await db.get(lobby, 'welcome')).data as Map;
    expect(again['message'], 'hello');
  });

  test('sealed mirror writes, verifies and restores', () async {
    final path = await tempPath('shop.rizz');
    final mirrorPath = await tempPath('shop-mirror.rizz');
    final db = await Rizzbase.create(
      path,
      passphrase: passphrase,
      name: 'Shop',
    );
    final sales = await db.createLobby('sales');
    await db.insert(sales, 'sale-1', {'total': 2500, 'currency': 'NGN'});
    await db.insert(sales, 'sale-2', {'total': 900, 'currency': 'NGN'});

    final manifest = await db.writeMirror(mirrorPath);
    expect(manifest.projectName, 'Shop');
    expect(manifest.lobbyCount, 1);
    expect(manifest.documentCount, 2);
    expect(manifest.fileBytes, await File(mirrorPath).length());
    expect(await Database.verifyMirror(mirrorPath, manifest), isTrue);

    final readBack = await Database.readMirrorManifest(mirrorPath);
    expect(readBack.sha256Hex, manifest.sha256Hex);

    // The mirror is the same sealed format, so it opens directly.
    final restored = await Rizzbase.open(mirrorPath, passphrase: passphrase);
    final lobbies = await restored.listLobbies();
    expect((await restored.get(lobbies.first.id, 'sale-1')).data,
        {'total': 2500, 'currency': 'NGN'});

    // A changed mirror fails verification without any passphrase.
    final bytes = await File(mirrorPath).readAsBytes();
    await File(mirrorPath).writeAsBytes([...bytes, 0x20]);
    expect(await Database.verifyMirror(mirrorPath, manifest), isFalse);
  });

  test('sealed bytes export and import round trip', () async {
    final path = await tempPath('shop.rizz');
    final copyPath = await tempPath('shop-copy.rizz');
    final db = await Rizzbase.create(
      path,
      passphrase: passphrase,
      name: 'Shop',
    );
    final sales = await db.createLobby('sales');
    await db.insert(sales, 'sale-1', {'total': 2500});

    final bytes = await db.exportSealedBytes();
    await Database.importSealedBytes(bytes, copyPath);
    final copy = await Rizzbase.open(copyPath, passphrase: passphrase);
    final lobbies = await copy.listLobbies();
    expect((await copy.get(lobbies.first.id, 'sale-1')).data, {'total': 2500});

    await expectLater(
      Database.importSealedBytes(utf8.encode('rizz rizz\n'), copyPath),
      throwsA(isA<InvalidFormat>()),
    );
  });

  test('cross compatibility with Ruby SDK file', () async {
    final path = await tempPath('keypos.rizz');
    final db = await Rizzbase.create(
      path,
      passphrase: passphrase,
      name: 'Key POS',
    );
    final lobby = await db.createLobby('sales');
    await db.insert(lobby, 'sale-1', {'total': 2500, 'currency': 'TZS'});
    await db.save();

    // Ruby SDK opens the file this package wrote.
    final rubyLib = '${Directory.current.path}/../rizzbase_ruby_sdk/lib';
    if (!await Directory(rubyLib).exists()) return;
    final script = [
      'require "rizzbase"',
      'db = Rizzbase.open(ARGV[0], passphrase: ARGV[1])',
      'lobby = db.list_lobbies.first',
      'puts db.project_name',
      'puts lobby.name',
      'puts db.get(lobby.id, "sale-1").data["total"]',
    ].join('\n');
    ProcessResult result;
    try {
      result = await Process.run(
        'ruby',
        ['-I', rubyLib, '-e', script, path, passphrase],
      );
    } on ProcessException {
      return; // ruby absent, vector test still proves format
    }
    expect(result.exitCode, 0, reason: '${result.stderr}');
    expect(
      (result.stdout as String).trim().split('\n'),
      ['Key POS', 'sales', '2500'],
    );
  });
}
