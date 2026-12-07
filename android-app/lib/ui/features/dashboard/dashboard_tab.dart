import 'package:flutter/material.dart';
import '../../../domain/models/root_environment.dart';
import '../../core/app_strings.dart';
import '../../core/app_theme.dart';
import '../../core/status_badge.dart';
import '../home/ghostroot_view_model.dart';

class DashboardTab extends StatelessWidget {
  const DashboardTab({
    super.key,
    required this.vm,
    required this.s,
    required this.onNavigateTab,
  });

  final GhostRootViewModel vm;
  final GhostStrings s;
  final void Function(int index, {AppFilter? filter}) onNavigateTab;

  @override
  Widget build(BuildContext context) {
    final snap = vm.snapshot;
    if (snap == null) {
      return const Center(child: CircularProgressIndicator());
    }

    if (!snap.rootGranted) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Card(
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(Icons.gpp_bad_rounded, color: GhostColors.red, size: 52),
                  const SizedBox(height: 12),
                  Text(
                    s.noRootTitle,
                    style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: 8),
                  Text(
                    s.noRootBody,
                    style: const TextStyle(color: GhostColors.textMuted, height: 1.4),
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: 16),
                  FilledButton.icon(
                    onPressed: () => vm.loadDashboard(),
                    icon: const Icon(Icons.refresh_rounded),
                    label: Text(s.retryRoot),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
    }

    return RefreshIndicator(
      onRefresh: () => vm.loadDashboard(),
      child: ListView(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 28),
        children: [
          _buildDeviceBanner(snap),
          if (vm.rebootBanner) ...[
            const SizedBox(height: 12),
            _buildRebootAlert(context),
          ],
          const SizedBox(height: 14),
          Row(
            children: [
              Expanded(
                child: MetricTile(
                  title: s.isolatedApps,
                  value: '${snap.isolatedAppsCount}',
                  icon: Icons.verified_user_rounded,
                  accent: GhostColors.emerald,
                  onTap: () => onNavigateTab(1, filter: AppFilter.isolated),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: MetricTile(
                  title: s.allowedApps,
                  value: '${snap.allowedAppsCount}',
                  icon: Icons.terminal_rounded,
                  accent: GhostColors.cyan,
                  onTap: () => onNavigateTab(1, filter: AppFilter.allowed),
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                child: MetricTile(
                  title: s.candidates,
                  value: '${snap.rootCandidatesCount}',
                  icon: Icons.manage_search_rounded,
                  accent: snap.rootCandidatesCount > 0 ? GhostColors.amber : GhostColors.textMuted,
                  onTap: () => onNavigateTab(1, filter: AppFilter.candidates),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: MetricTile(
                  title: s.missingModules,
                  value: '${snap.missingRequiredModulesCount}',
                  icon: Icons.extension_rounded,
                  accent: snap.missingRequiredModulesCount > 0 ? GhostColors.red : GhostColors.emerald,
                  onTap: () => onNavigateTab(2),
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          _buildPrimaryLockCard(context),
          const SizedBox(height: 12),
          _buildGuardCard(snap),
          const SizedBox(height: 12),
          _buildQuickVerifyRow(context),
        ],
      ),
    );
  }

  Widget _buildDeviceBanner(DashboardSnapshot snap) {
    final pifOk = snap.pif.healthy;
    final keyboxOk = snap.keybox.valid;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: GhostColors.emerald.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const Icon(Icons.security_rounded, color: GhostColors.emerald, size: 26),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '${snap.model} (${snap.device})',
                        style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '${snap.providerDisplay} ${snap.providerVersion} • Android ${snap.androidRelease} • SELinux ${snap.selinux}',
                        style: const TextStyle(fontSize: 12, color: GhostColors.textMuted),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                StatusBadge(
                  label: snap.bootHashSynced ? 'boot_hash OK' : 'boot_hash Desynced',
                  color: snap.bootHashSynced ? GhostColors.emerald : GhostColors.amber,
                  icon: Icons.fingerprint_rounded,
                ),
                StatusBadge(
                  label: keyboxOk ? 'Keybox Valid' : 'Keybox Check',
                  color: keyboxOk ? GhostColors.emerald : GhostColors.red,
                  icon: Icons.key_rounded,
                ),
                StatusBadge(
                  label: pifOk ? 'PIF ${snap.pif.product}' : 'PIF Warning',
                  color: pifOk ? GhostColors.emerald : GhostColors.amber,
                  icon: Icons.verified_rounded,
                ),
                if (snap.provider == RootProviderKind.magisk)
                  StatusBadge(
                    label: snap.magiskDenylistEnforced ? 'Enforce DenyList ON!' : 'Zygisk Assistant Mode',
                    color: snap.magiskDenylistEnforced ? GhostColors.red : GhostColors.cyan,
                    icon: Icons.visibility_off_rounded,
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildRebootAlert(BuildContext context) {
    return Card(
      color: GhostColors.amber.withValues(alpha: 0.12),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        child: Row(
          children: [
            const Icon(Icons.restart_alt_rounded, color: GhostColors.amber),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                s.t('تم تحديث وحدة/إعداد يتطلب إعادة تشغيل الهاتف للتفعيل.', 'A module or Zygisk setting changed. Reboot to activate.'),
                style: const TextStyle(fontSize: 13),
              ),
            ),
            TextButton(
              onPressed: () async {
                final ok = await _confirmReboot(context);
                if (ok == true) await vm.rebootDevice();
              },
              child: Text(s.rebootNow, style: const TextStyle(color: GhostColors.amber, fontWeight: FontWeight.w700)),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildPrimaryLockCard(BuildContext context) {
    final busy = vm.busyAction == 'lock';
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(s.lockAllTitle, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
            const SizedBox(height: 6),
            Text(s.lockAllDesc, style: const TextStyle(fontSize: 13, color: GhostColors.textMuted)),
            const SizedBox(height: 14),
            ConstrainedBox(
              constraints: const BoxConstraints(minWidth: double.infinity, minHeight: 48),
              child: FilledButton.icon(
                onPressed: busy
                    ? null
                    : () async {
                        await vm.lockSystemStealth(pruneSuPolicies: true);
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              content: Text(
                                s.t('تم تطبيق العزل الشامل على جميع التطبيقات وحزم Google Play', 'Zero-Trust stealth applied across all apps & Play Services'),
                              ),
                            ),
                          );
                        }
                      },
                icon: busy
                    ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Icon(Icons.shield_rounded),
                label: Text(
                  s.t('تطبيق العزل الشامل الآن', 'Apply Global Stealth Now'),
                  style: const TextStyle(fontWeight: FontWeight.w700),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildGuardCard(DashboardSnapshot snap) {
    return Card(
      child: SwitchListTile(
        value: snap.guardEnabled,
        onChanged: vm.busyAction == 'guard' ? null : (v) => vm.toggleBootGuard(v),
        secondary: const Icon(Icons.security_update_good_rounded, color: GhostColors.cyan),
        title: Text(s.bootGuard, style: const TextStyle(fontWeight: FontWeight.w600)),
        subtitle: Text(s.bootGuardDesc, style: const TextStyle(fontSize: 12, color: GhostColors.textMuted)),
      ),
    );
  }

  Widget _buildQuickVerifyRow(BuildContext context) {
    final quickApps = [
      ('Play Integrity', 'gr.nikolasspyr.integritycheck', Icons.verified_user_outlined),
      ('KeyAttestation', 'io.github.vvb2060.keyattestation', Icons.key_outlined),
      ('WhatsApp', 'com.whatsapp', Icons.chat_bubble_outline_rounded),
      ('Termux', 'com.termux', Icons.terminal_rounded),
    ];

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              s.t('اختبار سريع على الهاتف', 'Quick On-Device Launchers'),
              style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: quickApps.map((item) {
                return OutlinedButton.icon(
                  onPressed: () async {
                    final launched = await vm.launchPackage(item.$2);
                    if (!launched && context.mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(content: Text('${item.$1} not installed')),
                      );
                    }
                  },
                  icon: Icon(item.$3, size: 17),
                  label: Text(item.$1),
                );
              }).toList(),
            ),
          ],
        ),
      ),
    );
  }

  Future<bool?> _confirmReboot(BuildContext context) {
    return showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(s.rebootNow),
        content: Text(s.t('سيتم إعادة تشغيل الجهاز لتفعيل الموديولات.', 'Device will reboot to activate flashed modules.')),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(s.t('إلغاء', 'Cancel'))),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(s.rebootNow)),
        ],
      ),
    );
  }
}
