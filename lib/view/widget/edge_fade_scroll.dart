import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

/// A horizontal scroll view that fades whichever end still has content behind
/// it.
///
/// A row that ends at its viewport's edge reads as a row that ends. Both bars
/// that float over a page — the settings tabs and a server's function buttons —
/// are as wide as what is on them until they are not, and the moment they are
/// not is exactly when nothing says so.
///
/// The mask is alpha rather than a colour. Where these are used the thing
/// behind the fade is either the page itself or the bar's own surface, and a
/// colour picked for one is wrong over the other.
///
/// The scroll view is built rather than passed, because it has to take the
/// controller this reads its position from, and a controller owned out here
/// would be one more thing for every caller to dispose.
class EdgeFadeScroll extends StatefulWidget {
  const EdgeFadeScroll({
    super.key,
    required this.builder,
    this.fade = 32,
    this.fadeColor,
  });

  final Widget Function(BuildContext context, ScrollController controller)
  builder;

  /// How much of an end the fade covers when a row runs off it.
  ///
  /// Wide enough that what is fading reads as something continuing, narrow
  /// enough that it is not mistaken for the row being dim.
  final double fade;

  /// When non-null, draws solid-to-transparent edge overlays instead of a
  /// `ShaderMask(BlendMode.dstIn)` so scrolling bars over an opaque card avoid
  /// allocating an offscreen `saveLayer`.
  final Color? fadeColor;

  @override
  State<EdgeFadeScroll> createState() => _EdgeFadeScrollState();
}

class _EdgeFadeScrollState extends State<EdgeFadeScroll> {
  /// Read for how much is off each end, not to scroll anything.
  final _controller = ScrollController();
  Shader? _cachedShader;
  Rect? _cachedRect;
  double _cachedLeading = -1;
  double _cachedTrailing = -1;
  bool _cachedRtl = false;

  @override
  void initState() {
    super.initState();
    // There is no position to measure until the first layout, and nothing
    // notifies when one arrives. Without this the far end of a row too wide
    // for its window is cut off square until the first drag.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  /// The fade is as wide as what is hidden, up to [EdgeFadeScroll.fade]: a row
  /// one pixel from its end is a row at its end, and a mask that ignored that
  /// would leave the last item permanently half faded.
  Shader _edgeFade(Rect rect, double before, double after, {required bool rtl}) {
    if (rect.width <= 0) {
      return const LinearGradient(
        colors: [Colors.black, Colors.black],
      ).createShader(rect);
    }
    final fade = widget.fade;
    // Quantize stops to ~1px increments so subpixel scroll ticks reuse the
    // cached shader instead of allocating a new LinearGradient shader per frame.
    final startExtent = rtl ? after : before;
    final endExtent = rtl ? before : after;
    final leading = (math.min(startExtent.roundToDouble(), fade) / rect.width)
        .clamp(0.0, 1.0);
    final trailing = math.max(
      leading,
      1 -
          (math.min(endExtent.roundToDouble(), fade) / rect.width).clamp(
            0.0,
            1.0,
          ),
    );
    final cached = _cachedShader;
    if (cached != null &&
        _cachedRect == rect &&
        _cachedLeading == leading &&
        _cachedTrailing == trailing &&
        _cachedRtl == rtl) {
      return cached;
    }
    final shader = LinearGradient(
      begin: Alignment.centerLeft,
      end: Alignment.centerRight,
      colors: const [
        Colors.transparent,
        Colors.black,
        Colors.black,
        Colors.transparent,
      ],
      stops: [0, leading, trailing, 1],
    ).createShader(rect);
    _cachedShader = shader;
    _cachedRect = rect;
    _cachedLeading = leading;
    _cachedTrailing = trailing;
    _cachedRtl = rtl;
    return shader;
  }

  double _lastBefore = 0;
  double _lastAfter = 0;
  bool _metricsCheckScheduled = false;

  void _scheduleMetricsCheck() {
    if (_metricsCheckScheduled) return;
    _metricsCheckScheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _metricsCheckScheduled = false;
      if (!mounted) return;
      final position = _controller.positions.length == 1
          ? _controller.position
          : null;
      final before = position?.extentBefore ?? 0;
      final after = position?.extentAfter ?? 0;
      final hadMask = _lastBefore >= 0.5 || _lastAfter >= 0.5;
      final hasMask = before >= 0.5 || after >= 0.5;
      if (hadMask != hasMask ||
          (hasMask &&
              ((before - _lastBefore).abs() >= 0.5 ||
                  (after - _lastAfter).abs() >= 0.5))) {
        _lastBefore = before;
        _lastAfter = after;
        setState(() {});
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final fadeColor = widget.fadeColor;
    // Rebuilt on scroll through the controller, and on a change of metrics
    // that no scroll caused — these rows grow and shrink with what is on
    // them, which is what decides whether there is anything off the end.
    return NotificationListener<ScrollMetricsNotification>(
      onNotification: (_) {
        _scheduleMetricsCheck();
        return false;
      },
      child: AnimatedBuilder(
        animation: _controller,
        child: widget.builder(context, _controller),
        builder: (context, child) {
          final position = _controller.positions.length == 1
              ? _controller.position
              : null;
          final before = position?.extentBefore ?? 0;
          final after = position?.extentAfter ?? 0;
          _lastBefore = before;
          _lastAfter = after;
          // Nothing off either end: no mask at all rather than one that does
          // nothing, because the mask is a `saveLayer`.
          if (before < 0.5 && after < 0.5) return child!;
          // An overlay gradient only masks cleanly when the background color is
          // opaque; fall back to `ShaderMask` for transparent/translucent themes.
          if (fadeColor != null && fadeColor.a >= 1.0) {
            final fade = widget.fade;
            final transparent = fadeColor.withValues(alpha: 0);
            final leadingW = math.min(before, fade);
            final trailingW = math.min(after, fade);
            return Stack(
              children: [
                child!,
                if (leadingW >= 0.5)
                  PositionedDirectional(
                    start: 0,
                    top: 0,
                    bottom: 0,
                    width: leadingW,
                    child: IgnorePointer(
                      child: DecoratedBox(
                        decoration: BoxDecoration(
                          gradient: LinearGradient(
                            begin: AlignmentDirectional.centerStart,
                            end: AlignmentDirectional.centerEnd,
                            colors: [fadeColor, transparent],
                          ),
                        ),
                      ),
                    ),
                  ),
                if (trailingW >= 0.5)
                  PositionedDirectional(
                    end: 0,
                    top: 0,
                    bottom: 0,
                    width: trailingW,
                    child: IgnorePointer(
                      child: DecoratedBox(
                        decoration: BoxDecoration(
                          gradient: LinearGradient(
                            begin: AlignmentDirectional.centerStart,
                            end: AlignmentDirectional.centerEnd,
                            colors: [transparent, fadeColor],
                          ),
                        ),
                      ),
                    ),
                  ),
              ],
            );
          }
          final rtl = Directionality.of(context) == TextDirection.rtl;
          return ShaderMask(
            blendMode: BlendMode.dstIn,
            shaderCallback: (rect) => _edgeFade(rect, before, after, rtl: rtl),
            child: child,
          );
        },
      ),
    );
  }
}
