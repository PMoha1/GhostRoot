import 'package:flutter/material.dart';
import '../../core/app_strings.dart';
import '../../core/app_theme.dart';
import '../apps/apps_tab.dart';
import '../dashboard/dashboard_tab.dart';
import '../diagnostics/diagnostics_tab.dart';
import '../modules/modules_tab.dart';
import 'ghostroot_view_model.dart';

class GhostRootShell extends StatefulWidget {
  const GhostRootShell({super.key, required this.viewModel});

  final GhostRootViewModel viewModel;

  @override
  State<GhostRootShell> createState() => _GhostRootShellState();
}

class _GhostRootShellState extends State<GhostRootShell> {
  int _index = 0;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) widget.viewModel.loadDashboard();
    });
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.viewModel,
      builder: (context, _) {
        final vm = widget.viewModel;
        final s = GhostStrings(vm.isArabic);

        return Directionality(
          textDirection: vm.isArabic ? TextDirection.rtl : TextDirection.ltr,
          child: Scaffold(
            appBar: AppBar(
              title: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(s.appTitle, style: const TextStyle(fontWeight: FontWeight.w800, letterSpacing: 0.4)),
                  Text(s.subtitle, style: const TextStyle(fontSize: 11, color: GhostColors.textMuted)),
                ],
              ),
              actions: [
                TextButton(
                  onPressed: vm.toggleLanguage,
                  child: Text(
                    vm.isArabic ? 'EN' : 'عربي',
                    style: const TextStyle(color: GhostColors.cyan, fontWeight: FontWeight.w700),
                  ),
                ),
                IconButton(
                  tooltip: s.t('تحديث', 'Refresh'),
                  onPressed: vm.isLoading ? null : () => vm.loadDashboard(),
                  icon: vm.isLoading
                      ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                      : const Icon(Icons.refresh_rounded),
                ),
              ],
            ),
            body: Column(
              children: [
                if (vm.errorMessage != null)
                  Container(
                    width: double.infinity,
                    color: GhostColors.red.withValues(alpha: 0.16),
                    padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
                    child: Text(
                      vm.errorMessage!,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(color: GhostColors.red, fontSize: 12),
                    ),
                  ),
                Expanded(
                  child: IndexedStack(
                    index: _index,
                    children: [
                      DashboardTab(
                        vm: vm,
                        s: s,
                        onNavigateTab: (idx, {AppFilter? filter}) {
                          if (filter != null) vm.setFilter(filter);
                          setState(() => _index = idx);
                        },
                      ),
                      AppsTab(vm: vm, s: s),
                      ModulesTab(vm: vm, s: s),
                      DiagnosticsTab(vm: vm, s: s),
                    ],
                  ),
                ),
              ],
            ),
            bottomNavigationBar: NavigationBar(
              selectedIndex: _index,
              onDestinationSelected: (idx) => setState(() => _index = idx),
              destinations: [
                NavigationDestination(
                  icon: const Icon(Icons.shield_outlined),
                  selectedIcon: const Icon(Icons.shield_rounded),
                  label: s.navDashboard,
                ),
                NavigationDestination(
                  icon: const Icon(Icons.apps_outlined),
                  selectedIcon: const Icon(Icons.apps_rounded),
                  label: s.navApps,
                ),
                NavigationDestination(
                  icon: const Icon(Icons.extension_outlined),
                  selectedIcon: const Icon(Icons.extension_rounded),
                  label: s.navModules,
                ),
                NavigationDestination(
                  icon: const Icon(Icons.biotech_outlined),
                  selectedIcon: const Icon(Icons.biotech_rounded),
                  label: s.navDiagnostics,
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}
