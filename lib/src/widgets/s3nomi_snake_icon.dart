import 'package:flutter/widgets.dart';

/// Canonical SVG markup for the S3nomi 'S' snake brand mark with its pink forked tongue.
/// Keep in sync with `s3nomi_site/public/favicon.svg`, `s3nomi_site/public/s3nomi_snake_icon.svg`,
/// and `S3nomiSnakeIcon` in `s3nomi_site/src/app.rs`.
const String kS3nomiSnakeIconSvg =
    '<svg id="s3nomi-snake-icon" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="9" fill="#0b6b5f"/>'
    '<path class="snake-tongue" d="M20.8 10.5L22.8 12.3L24.8 12.0M22.8 12.3L23.1 14.3" fill="none" stroke="#ff6b9d" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>'
    '<path class="snake-body" d="M10 21c1.2 1.4 3 2 5.4 2 3 0 4.7-1.1 4.7-2.9 0-4.1-9.6-1.9-9.6-7 0-2.5 2.2-4.2 5.4-4.2 2 0 3.7.5 4.9 1.6" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round"/>'
    '</svg>';

typedef S3nomiBrandMark = S3nomiSnakeIcon;

/// S3nomi 'S' snake brand mark icon with a pink forked tongue, used in the main view's app bar.
/// Naming and vector geometry are aligned with `S3nomiSnakeIcon` in `s3nomi_site`.
class S3nomiSnakeIcon extends StatelessWidget {
  final double size;
  final Color backgroundColor;
  final Color snakeColor;
  final Color tongueColor;

  const S3nomiSnakeIcon({
    super.key,
    this.size = 26.0,
    this.backgroundColor = const Color(0xFF0B6B5F),
    this.snakeColor = const Color(0xFFFFFFFF),
    this.tongueColor = const Color(0xFFFF6B9D),
  });

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: size,
      height: size,
      child: CustomPaint(
        painter: _S3nomiSnakeIconPainter(
          backgroundColor: backgroundColor,
          snakeColor: snakeColor,
          tongueColor: tongueColor,
        ),
      ),
    );
  }
}

class _S3nomiSnakeIconPainter extends CustomPainter {
  final Color backgroundColor;
  final Color snakeColor;
  final Color tongueColor;

  const _S3nomiSnakeIconPainter({
    required this.backgroundColor,
    required this.snakeColor,
    required this.tongueColor,
  });

  @override
  void paint(Canvas canvas, Size size) {
    final double scaleX = size.width / 32.0;
    final double scaleY = size.height / 32.0;
    final double scale = (scaleX + scaleY) * 0.5;

    canvas.save();
    canvas.scale(scaleX, scaleY);

    // Rounded square background: <rect width="32" height="32" rx="9" fill="#0b6b5f"/>
    final Paint bgPaint = Paint()
      ..color = backgroundColor
      ..style = PaintingStyle.fill
      ..isAntiAlias = true;
    canvas.drawRRect(
      RRect.fromRectAndRadius(
        const Rect.fromLTWH(0, 0, 32, 32),
        const Radius.circular(9),
      ),
      bgPaint,
    );

    // Pink forked tongue: <path class="snake-tongue" d="M20.8 10.5L22.8 12.3L24.8 12.0M22.8 12.3L23.1 14.3" .../>
    final Path tonguePath = Path()
      ..moveTo(20.8, 10.5)
      ..lineTo(22.8, 12.3)
      ..lineTo(24.8, 12.0)
      ..moveTo(22.8, 12.3)
      ..lineTo(23.1, 14.3);

    final Paint tonguePaint = Paint()
      ..color = tongueColor
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.35 * (scale / scaleX)
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round
      ..isAntiAlias = true;
    canvas.drawPath(tonguePath, tonguePaint);

    // Snake 'S' body: <path class="snake-body" d="M10 21c1.2 1.4 3 2 5.4 2 3 0 4.7-1.1 4.7-2.9 0-4.1-9.6-1.9-9.6-7 0-2.5 2.2-4.2 5.4-4.2 2 0 3.7.5 4.9 1.6" .../>
    final Path snakeBodyPath = Path()
      ..moveTo(10.0, 21.0)
      ..relativeCubicTo(1.2, 1.4, 3.0, 2.0, 5.4, 2.0)
      ..relativeCubicTo(3.0, 0.0, 4.7, -1.1, 4.7, -2.9)
      ..relativeCubicTo(0.0, -4.1, -9.6, -1.9, -9.6, -7.0)
      ..relativeCubicTo(0.0, -2.5, 2.2, -4.2, 5.4, -4.2)
      ..relativeCubicTo(2.0, 0.0, 3.7, 0.5, 4.9, 1.6);

    final Paint snakePaint = Paint()
      ..color = snakeColor
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2.4 * (scale / scaleX)
      ..strokeCap = StrokeCap.round
      ..isAntiAlias = true;
    canvas.drawPath(snakeBodyPath, snakePaint);

    canvas.restore();
  }

  @override
  bool shouldRepaint(covariant _S3nomiSnakeIconPainter oldDelegate) {
    return oldDelegate.backgroundColor != backgroundColor ||
        oldDelegate.snakeColor != snakeColor ||
        oldDelegate.tongueColor != tongueColor;
  }
}
