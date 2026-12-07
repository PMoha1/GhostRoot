import 'dart:io';
import 'package:flutter/material.dart';
import '../../../domain/models/managed_app.dart';
import '../../core/app_strings.dart';
import '../../core/app_theme.dart';
import '../../core/status_badge.dart';
import '../home/ghostroot_view_model.dart';

class AppsTab extends StatelessWidget {
  const AppsTab({
    super.key,
    required this.vm,
    required this.s,
  });

  final GhostRootViewModel vm;
  final GhostStrings s;

  @override
  Widget build(BuildContext context) {
    final apps = vm.filteredApps;
    final snap = vm.snapshot;

    if (snap == null || !snap.rootGranted) {
      return Center(child: Text(s.noRootTitle));
    }

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 10, 16, 8),
          child: Row(
            children: [
              Expanded(
                child: TextField(
                  onChanged: vm.setSearchQuery,
                  decoration: InputDecoration(
                    hintText: s.searchApps,
                    prefixIcon: const Icon(Icons.search_rounded),
                    isDense: true,
                    contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton.tonalIcon(
                onPressed: vm.isLoading ? null : () => vm.loadDashboard(deepDex: true),
                icon: const Icon(Icons.troubleshoot_rounded, size: 18),
                label: Text(s.deepScan),
              ),
            ],
          ),
        ),
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          padding: const EdgeInsets.symmetric(horizontal: 16),
          child: Row(
            children: [
              _chip(AppFilter.all, s.filterAll),
              _chip(AppFilter.candidates, '${s.filterCandidates} (${snap.rootCandidatesCount})'),
              _chip(AppFilter.allowed, '${s.filterAllowed} (${snap.allowedAppsCount})'),
              _chip(AppFilter.shizuku, s.filterShizuku),
              _chip(AppFilter.isolated, s.filterIsolated),
            ],
          ),
        ),
        const SizedBox(height: 6),
        Expanded(
          child: ListView.separated(
            padding: const EdgeInsets.fromLTRB(16, 4, 16, 24),
            itemCount: apps.length,
            separatorBuilder: (_, __) => const SizedBox(height: 8),
            itemBuilder: (context, idx) {
              final app = apps[idx];
              return _AppCard(
                app: app,
                busy: vm.busyAction == 'app:${app.packageName}',
                s: s,
                onToggle: (val) async {
                  final notice = await vm.toggleAppRoot(app, val);
                  if (notice != null && context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text(notice)),
                    );
                  }
                },
              );
            },
          ),
        ),
      ],
    );
  }

  Widget _chip(AppFilter filter, String label) {
    final selected = vm.activeFilter == filter;
    return Padding(
      padding: const EdgeInsetsDirectional.only(end: 8),
      child: FilterChip(
        selected: selected,
        label: Text(label),
        onSelected: (_) => vm.setFilter(filter),
      ),
    );
  }
}

class _AppCard extends StatelessWidget {
  const _AppCard({
    required this.app,
    required this.busy,
    required this.s,
    required this.onToggle,
  });

  final ManagedApp app;
  final bool busy;
  final GhostStrings s;
  final ValueChanged<bool> onToggle;

  @override
  Widget build(BuildContext context) {
    final (badgeLabel, badgeColor) = switch (app.category) {
      AppCategory.allowlisted => (s.t('صلاحية روت كاملة', 'Root Allowed'), GhostColors.cyan),
      AppCategory.rootCandidate => (s.t('يحتاج روت', 'Needs Root'), GhostColors.amber),
      AppCategory.shizuku => ('Shizuku', GhostColors.textMuted),
      AppCategory.xposed => ('LSPosed', GhostColors.amber),
      AppCategory.stealth => (s.t('معزول بالكامل', 'Stealth Isolated'), GhostColors.emerald),
    };

    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        child: Row(
          children: [
            _buildIcon(),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    app.label,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 4),
                  StatusBadge(label: badgeLabel, color: badgeColor),
                  const SizedBox(height: 2),
                  Text(
                    '${app.packageName} • UID ${app.uid}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 12, color: GhostColors.textMuted),
                  ),
                  if (app.reasons.isNotEmpty) ...[
                    const SizedBox(height: 4),
                    Text(
                      app.reasons.join(' • '),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 11, color: GhostColors.textMuted),
                    ),
                  ],
                ],
              ),
            ),
            const SizedBox(width: 8),
            busy
                ? const SizedBox(width: 24, height: 24, child: CircularProgressIndicator(strokeWidth: 2))
                : Semantics(
                    label: s.t('تبديل صلاحية الروت لتطبيق ${app.label}', 'Toggle root access for ${app.label}'),
                    child: Switch(
                      value: app.hasRootExposure,
                      activeColor: GhostColors.cyan,
                      onChanged: onToggle,
                    ),
                  ),
          ],
        ),
      ),
    );
  }

  Widget _buildIcon() {
    if (app.iconPath.isNotEmpty && File(app.iconPath).existsSync()) {
      return ClipRRect(
        borderRadius: BorderRadius.circular(10),
        child: Image.file(
          File(app.iconPath),
          width: 42,
          height: 42,
          fit: BoxFit.cover,
        ),
      );
    }
    return Container(
      width: 42,
      height: 42,
      decoration: BoxDecoration(
        color: GhostColors.surfaceHigh,
        borderRadius: BorderRadius.circular(10),
      ),
      child: const Icon(Icons.android_rounded, color: GhostColors.textMuted),
    );
  }
}
