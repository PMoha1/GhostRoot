import 'package:flutter/material.dart';
import 'data/repositories/ghostroot_repository.dart';
import 'data/services/ghostroot_platform_service.dart';
import 'ui/core/app_theme.dart';
import 'ui/features/home/ghostroot_shell.dart';
import 'ui/features/home/ghostroot_view_model.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final service = MethodChannelGhostRootService();
  final repo = GhostRootRepository(service: service);
  final viewModel = GhostRootViewModel(repository: repo);
  runApp(GhostRootApp(viewModel: viewModel));
}

class GhostRootApp extends StatelessWidget {
  const GhostRootApp({super.key, required this.viewModel});

  final GhostRootViewModel viewModel;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: viewModel,
      builder: (context, _) {
        return MaterialApp(
          title: 'GhostRoot',
          debugShowCheckedModeBanner: false,
          theme: GhostTheme.dark(),
          builder: (context, child) {
            return Directionality(
              textDirection: viewModel.isArabic ? TextDirection.rtl : TextDirection.ltr,
              child: child ?? const SizedBox.shrink(),
            );
          },
          home: GhostRootShell(viewModel: viewModel),
        );
      },
    );
  }
}
