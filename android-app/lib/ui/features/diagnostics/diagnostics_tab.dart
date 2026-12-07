import 'package:flutter/material.dart';
import '../../core/app_strings.dart';
import '../../core/app_theme.dart';
import '../../core/status_badge.dart';
import '../home/ghostroot_view_model.dart';

class DiagnosticsTab extends StatelessWidget {
  const DiagnosticsTab({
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

    final kb = vm.liveKeyboxCrl ?? snap.keybox;
    final pif = snap.pif;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 28),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    const Icon(Icons.key_rounded, color: GhostColors.cyan),
                    const SizedBox(width: 8),
                    const Expanded(
                      child: Text('Keybox & Google Attestation CRL', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                    ),
                    StatusBadge(
                      label: kb.valid ? 'VALID' : 'INVALID',
                      color: kb.valid ? GhostColors.emerald : GhostColors.red,
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                if (kb.present) ...[
                  Text(
                    'Serial: ${kb.leafSerial} • Algs: ${kb.algorithms.join(", ")}',
                    style: const TextStyle(fontSize: 12, color: GhostColors.textMuted),
                  ),
                  Text(
                    'Expired: ${kb.expired} • Revoked: ${kb.revoked} • Hours Left: ${kb.minHoursLeft} • CRL Checked: ${kb.crlChecked}',
                    style: const TextStyle(fontSize: 12, color: GhostColors.textMuted),
                  ),
                ] else
                  Text(kb.error, style: const TextStyle(fontSize: 12, color: GhostColors.red)),
                const SizedBox(height: 10),
                FilledButton.tonalIcon(
                  onPressed: vm.busyAction == 'crl' ? null : () => vm.checkKeyboxWithCrl(),
                  icon: vm.busyAction == 'crl'
                      ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                      : const Icon(Icons.cloud_sync_rounded),
                  label: Text(s.checkCrl),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    const Icon(Icons.verified_rounded, color: GhostColors.emerald),
                    const SizedBox(width: 8),
                    const Expanded(
                      child: Text('PlayIntegrityFix Fingerprint', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                    ),
                    StatusBadge(
                      label: pif.healthy ? 'HEALTHY' : 'WARN',
                      color: pif.healthy ? GhostColors.emerald : GhostColors.amber,
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  pif.present
                      ? '${pif.model} (${pif.product}) • INIT_SDK=${pif.initSdk} • Patch=${pif.securityPatch}'
                      : 'PIF prop missing',
                  style: const TextStyle(fontSize: 12, color: GhostColors.textMuted),
                ),
                for (final issue in pif.issues)
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text('• $issue', style: const TextStyle(fontSize: 12, color: GhostColors.amber)),
                  ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton.tonalIcon(
                      onPressed: vm.busyAction == 'pif' ? null : () => vm.applyCleanPif('panther', track: 'auto'),
                      icon: const Icon(Icons.auto_fix_high_rounded, size: 17),
                      label: Text(s.applyDaifuku),
                    ),
                    OutlinedButton.icon(
                      onPressed: vm.busyAction == 'pif' ? null : () => vm.applyCleanPif('bluejay', track: 'canary'),
                      icon: const Icon(Icons.bolt_rounded, size: 17),
                      label: Text(s.applyBluejay),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Runtime /proc/<pid> Audit', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                const SizedBox(height: 10),
                FilledButton.tonalIcon(
                  onPressed: vm.busyAction == 'leaks' ? null : () => vm.scanRuntimeLeaks(),
                  icon: vm.busyAction == 'leaks'
                      ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                      : const Icon(Icons.radar_rounded, size: 18),
                  label: Text(s.scanProcs),
                ),
                const SizedBox(height: 8),
                if (vm.runtimeLeaks.isEmpty)
                  Text(
                    s.t('اضغط الفحص لمتابعة ذاكرة ونقاط تحميل واتساب ومتجر Play', 'Tap scan to inspect live WhatsApp, Play Store & GMS processes'),
                    style: const TextStyle(fontSize: 12, color: GhostColors.textMuted),
                  )
                else
                  ...vm.runtimeLeaks.map((proc) {
                    return ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      leading: Icon(
                        !proc.running
                            ? Icons.pause_circle_outline_rounded
                            : (proc.clean ? Icons.check_circle_rounded : Icons.warning_rounded),
                        color: !proc.running
                            ? GhostColors.textMuted
                            : (proc.clean ? GhostColors.emerald : GhostColors.red),
                      ),
                      title: Text(proc.process, style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                      subtitle: Text(
                        !proc.running
                            ? 'Not running'
                            : (proc.clean
                                ? 'PID ${proc.pid} • CLEAN (0 map leaks, 0 mount leaks)'
                                : 'PID ${proc.pid} • Leaks detected!'),
                        style: const TextStyle(fontSize: 11, color: GhostColors.textMuted),
                      ),
                    );
                  }),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(s.t('سجل العمليات المباشر', 'Live Engine Console'), style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700)),
                const SizedBox(height: 8),
                if (vm.consoleLogs.isEmpty)
                  const Text('—', style: TextStyle(color: GhostColors.textMuted))
                else
                  ...vm.consoleLogs.take(15).map(
                        (l) => Padding(
                          padding: const EdgeInsets.only(bottom: 3),
                          child: Text(l, style: const TextStyle(fontFamily: 'monospace', fontSize: 11, color: GhostColors.textMuted)),
                        ),
                      ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}
