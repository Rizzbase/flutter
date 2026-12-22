/// Rizzbase for Flutter and Dart.
///
/// One encrypted `.rizz` file on the device. No server, no account.
/// The database that never phones home.
///
/// ```dart
/// import 'package:rizzbase/rizzbase.dart';
///
/// final db = await Rizzbase.create(path, passphrase: pass, name: 'Shop');
/// final sales = await db.createLobby('sales');
/// await db.insert(sales, 'sale-1', {'total': 2500});
/// await db.save();
/// ```
library;

export 'src/rizzbase_base.dart';
