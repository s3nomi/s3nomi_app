{{flutter_js}}
{{flutter_build_config}}

// Disable runtime remote font-fallback CDN fetches in CanvasKit so `app.s3nomi.net`
// never leaks visitor IPs/locales even when rendering glyphs outside bundled fonts.
_flutter.loader.load({
  config: {
    fontFallbackBaseUrl: "assets/fonts/fallback/",
  },
});
