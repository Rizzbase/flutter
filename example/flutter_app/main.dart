// Offline shop records with a sealed mirror, the phase 0 shape:
// Supabase or any main backend stays the source of truth, Rizzbase
// holds an encrypted mirror that opens only with the passphrase.
//
// Run with: dart run example/main.dart
// The passphrase here is a demo value. In a real app, take it from
// your own secure input flow and never hardcode or log it.

import 'dart:io';

import 'package:rizzbase/rizzbase.dart';

Future<void> main() async {
  final dir = await Directory.systemTemp.createTemp('rizzbase-example-');
  final path = '${dir.path}/shop.rizz';
  const passphrase = 'demo passphrase change me';

  // First run. Create the sealed shop file.
  final db = await Rizzbase.create(
    path,
    passphrase: passphrase,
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

  // Encrypted mirror. The copy is ciphertext. The manifest proves
  // size and hash without opening the file.
  final mirrorPath = '${dir.path}/shop-mirror.rizz';
  final manifest = await db.writeMirror(mirrorPath);
  final verified = await Database.verifyMirror(mirrorPath, manifest);
  print('mirror documents: ${manifest.documentCount}');
  print('mirror verified: $verified');

  // Later runs. Open the same file with the same passphrase.
  final reopened = await Rizzbase.open(path, passphrase: passphrase);
  final lobbies = await reopened.listLobbies();
  final allSales = await reopened.list(lobbies.first.id);
  print('project: ${reopened.projectName}');
  print('sales: ${allSales.map((d) => d.id).toList()}');
}
