import 'package:flutter/material.dart';
import '../../../domain/models/root_environment.dart';
import '../../core/app_strings.dart';
import '../../core/app_theme.dart';
import '../../core/status_badge.dart';
import '../home/ghostroot_view_model.dart';

class ModulesTab extends StatelessWidget {
  const ModulesTab({
    super.key,
    required this.vm,
    required this.s,
  });

  final GhostRootViewModel vm;
  final GhostStrings s;

  @override
  Widget build(BuildContext context) {
    final snap = vm.snapshot;
    if (snap == null || !snap.rootGranted) {
      return Center(child: Text(s.noRootTitle));
    }

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 24),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Row(
              children: [
                Icon(
                  snap.hasZygiskRuntime ? Icons.check_circle_rounded : Icons.warning_amber_rounded,
                  color: snap.hasZygiskRuntime ? GhostColors.emerald : GhostColors.amber,
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        s.t('بيئة Zygisk على ${snap.providerDisplay}', 'Zygisk Runtime (${snap.providerDisplay})'),
                        style: const TextStyle(fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        snap.hasZygiskRuntime
                            ? s.t('محرك Zygisk متاح لتشغيل Zygisk Assistant وPIF', 'Zygisk runtime ready for Assistant & PIF')
                            : s.t('فعّل Zygisk من Magisk أو ثبّت ReZygisk لـ KernelSU/APatch', 'Enable Magisk Zygisk or install ReZygisk below'),
                        style: const TextStyle(fontSize: 12, color: GhostColors.textMuted),
                      ),
                    ],
                  ),
                ),
                if (snap.provider == RootProviderKind.magisk)
                  Switch(
                    value: snap.magiskZygisk,
                    onChanged: vm.busyAction == 'zygisk' ? null : (v) => vm.toggleZygisk(v),
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        ...snap.modules.map((mod) {
          final isBusy = vm.busyAction == 'mod:${mod.key}';
          return Padding(
            padding: const EdgeInsets.only(bottom: 10),
            child: Card(
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(mod.displayName, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
                              Text(mod.repoSlug, style: const TextStyle(fontSize: 11, color: GhostColors.textMuted)),
                            ],
                          ),
                        ),
                        StatusBadge(
                          label: mod.enabled
                              ? '${s.installedOk} ${mod.version}'.trim()
                              : (mod.installed ? s.t('معطّل', 'Disabled') : s.t('غير مثبّت', 'Missing')),
                          color: mod.enabled
                              ? GhostColors.emerald
                              : (mod.requiredForStealth ? GhostColors.red : GhostColors.textMuted),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    Text(
                      s.isArabic ? mod.roleAr : mod.roleEn,
                      style: const TextStyle(fontSize: 13, color: GhostColors.textMuted),
                    ),
                    const SizedBox(height: 12),
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton.tonalIcon(
                        onPressed: isBusy
                            ? null
                            : () async {
                                final outcome = await vm.installModule(mod.key);
                                if (outcome != null && context.mounted) {
                                  ScaffoldMessenger.of(context).showSnackBar(
                                    SnackBar(
                                      content: Text(
                                        outcome.success
                                            ? '${mod.displayName} ${outcome.version} installed! Reboot to activate.'
                                            : 'Install failed: ${outcome.log}',
                                      ),
                                    ),
                                  );
                                }
                              },
                        icon: isBusy
                            ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                            : Icon(mod.enabled ? Icons.system_update_alt_rounded : Icons.download_rounded),
                        label: Text(
                          mod.enabled
                              ? s.t('تحديث لأحدث إصدار', 'Update Latest Release')
                              : s.installAuto,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          );
        }),
      ],
    );
  }
}
