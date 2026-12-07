import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:ghostroot_app/data/repositories/ghostroot_repository.dart';
import 'package:ghostroot_app/main.dart';
import 'package:ghostroot_app/ui/features/home/ghostroot_view_model.dart';

import 'ghostroot_repository_test.dart';

void main() {
  testWidgets('GhostRoot app renders Arabic dashboard, switches tabs, and toggles language', (WidgetTester tester) async {
    tester.view.physicalSize = const Size(360, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    final service = FakeGhostRootService();
    final vm = GhostRootViewModel(repository: GhostRootRepository(service: service));

    await tester.pumpWidget(GhostRootApp(viewModel: vm));
    await tester.pumpAndSettle();

    expect(find.text('GhostRoot'), findsOneWidget);
    expect(find.text('Pixel 7 Pro (cheetah)'), findsOneWidget);
    expect(find.text('تطبيق العزل الشامل الآن'), findsOneWidget);

    await tester.tap(find.text('التطبيقات'));
    await tester.pumpAndSettle();
    expect(find.text('MT Manager'), findsOneWidget);
    expect(find.text('WhatsApp'), findsOneWidget);

    await tester.tap(find.byType(Switch).first);
    await tester.pumpAndSettle();
    expect(service.allowlist.contains('bin.mt.plus'), isTrue);

    await tester.tap(find.text('الموديولات'));
    await tester.pumpAndSettle();
    expect(find.text('TrickyStoreOSS'), findsOneWidget);
    expect(find.text('تثبيت تلقائي'), findsOneWidget);

    await tester.tap(find.text('EN'));
    await tester.pumpAndSettle();
    expect(find.text('Auto Install'), findsOneWidget);

    await tester.tap(find.text('Audit'));
    await tester.pumpAndSettle();
    expect(find.text('Apply Pixel 7 (Daifuku)'), findsOneWidget);
  });
}
