#
# To learn more about a Podspec see http://guides.cocoapods.org/syntax/podspec.html.
# Run `pod lib lint rust_lib_s3nomi_app.podspec` to validate before publishing.
#
Pod::Spec.new do |s|
  s.name             = 'rust_lib_s3nomi_app'
  s.version          = '0.1.0'
  s.summary          = 'Pure-Rust zero-knowledge cryptography and S3nomi transport bridge for S3nomi.'
  s.description      = <<-DESC
Pure-Rust FFI library providing Argon2id key derivation, v3 STREAM ChaCha20-Poly1305 AEAD,
AWS SigV4 transport, and DRM viewport rendering for the S3nomi macOS application.
                       DESC
  s.homepage         = 'https://s3nomi.net'
  s.license          = { :file => '../cargokit/LICENSE' }
  s.author           = { 'S3nomi Contributors' => 'info@s3nomi.net' }

  # This will ensure the source files in Classes/ are included in the native
  # builds of apps using this FFI plugin. Podspec does not support relative
  # paths, so Classes contains a forwarder C file that relatively imports
  # `../src/*` so that the C sources can be shared among all target platforms.
  s.source           = { :path => '.' }
  s.source_files     = 'Classes/**/*'
  s.dependency 'FlutterMacOS'

  s.platform = :osx, '12.0'
  s.swift_version = '5.0'
  s.frameworks = 'CoreFoundation', 'IOKit', 'Security', 'SystemConfiguration'
  s.libraries = 'objc'

  s.script_phase = {
    :name => 'Build Rust library',
    # First argument is relative path to the `rust` folder, second is name of rust library
    :script => 'sh "$PODS_TARGET_SRCROOT/../cargokit/build_pod.sh" ../../rust rust_lib_s3nomi_app',
    :execution_position => :before_compile,
    :input_files => ['${BUILT_PRODUCTS_DIR}/cargokit_phony'],
    # Let Xcode know that the static library referenced in -force_load below is
    # created by this build step.
    :output_files => ["${BUILT_PRODUCTS_DIR}/librust_lib_s3nomi_app.a"],
  }
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'OTHER_LDFLAGS' => '-force_load "${BUILT_PRODUCTS_DIR}/librust_lib_s3nomi_app.a" -framework CoreFoundation -framework IOKit -framework Security -framework SystemConfiguration -lobjc',
  }
end
