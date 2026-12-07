import 'package:flutter/material.dart';

class GhostColors {
  static const bg = Color(0xFF0A0F14);
  static const surface = Color(0xFF121922);
  static const surfaceHigh = Color(0xFF1A232E);
  static const border = Color(0xFF334155);
  static const inputBorder = Color(0xFF5B7089);
  static const emerald = Color(0xFF10B981);
  static const cyan = Color(0xFF06B6D4);
  static const amber = Color(0xFFF59E0B);
  static const red = Color(0xFFEF4444);
  static const textPrimary = Color(0xFFF1F5F9);
  static const textMuted = Color(0xFF94A3B8);
}

class GhostTheme {
  static ThemeData dark() {
    const scheme = ColorScheme.dark(
      primary: GhostColors.emerald,
      secondary: GhostColors.cyan,
      surface: GhostColors.surface,
      error: GhostColors.red,
      onPrimary: Color(0xFF031A12),
      onSecondary: Color(0xFF041A21),
      secondaryContainer: GhostColors.surfaceHigh,
      onSecondaryContainer: GhostColors.emerald,
      onSurface: GhostColors.textPrimary,
    );

    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: scheme,
      scaffoldBackgroundColor: GhostColors.bg,
      cardTheme: CardThemeData(
        color: GhostColors.surface,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: const BorderSide(color: GhostColors.border, width: 1),
        ),
      ),
      appBarTheme: const AppBarTheme(
        backgroundColor: GhostColors.bg,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        centerTitle: false,
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: GhostColors.surface,
        indicatorColor: GhostColors.surfaceHigh,
        iconTheme: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return IconThemeData(
            color: selected ? GhostColors.emerald : GhostColors.textMuted,
          );
        }),
        labelTextStyle: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return TextStyle(
            fontSize: 12,
            fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
            color: selected ? GhostColors.emerald : GhostColors.textMuted,
          );
        }),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: GhostColors.surfaceHigh,
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: const BorderSide(color: GhostColors.inputBorder),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: const BorderSide(color: GhostColors.inputBorder),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: const BorderSide(color: GhostColors.emerald, width: 1.5),
        ),
      ),
      switchTheme: SwitchThemeData(
        thumbColor: WidgetStateProperty.resolveWith(
          (states) => states.contains(WidgetState.selected) ? GhostColors.cyan : GhostColors.textMuted,
        ),
      ),
    );
  }
}
