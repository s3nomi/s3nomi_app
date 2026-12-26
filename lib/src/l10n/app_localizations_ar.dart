// ignore_for_file: deprecated_member_use

// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Arabic (`ar`).
class AppLocalizationsAr extends AppLocalizations {
  AppLocalizationsAr([String locale = 'ar']) : super(locale);

  @override
  String get appTitle => 'عميل s3nomi عديم المعرفة';

  @override
  String get appBarTitle => 's3nomi';

  @override
  String get componentDisplayNoticeTitle => 'تنبيه عرض المكوّن';

  @override
  String get componentErrorSemanticLabel =>
      'حدث خطأ في التطبيق. استعاد المكوّن حالته بأمان.';

  @override
  String get devnetStatusSemantic => 'حالة شبكة Autonomi التجريبية: نشطة';

  @override
  String get devnetActiveBadge => 'شبكة Autonomi التجريبية نشطة';

  @override
  String get devnetActiveShortBadge => 'الشبكة نشطة';

  @override
  String get settingsTooltip => 'الإعدادات والمظهر';

  @override
  String get desktopNavRailSemantic => 'شريط التنقل الجانبي لسطح المكتب';

  @override
  String get navConnectionShort => 'الاتصال';

  @override
  String get navConnectionVault => 'الاتصال والخزنة';

  @override
  String get navVaultShort => 'الخزنة';

  @override
  String get navBucketsShort => 'الحاويات';

  @override
  String get navStorageShort => 'التخزين';

  @override
  String get navStorageExplorer => 'مستكشف التخزين';

  @override
  String navigatedToAnnouncement(String destination) {
    return 'تم الانتقال إلى $destination';
  }

  @override
  String switchedToBucketAnnouncement(String bucket) {
    return 'تم التبديل إلى الحاوية $bucket';
  }

  @override
  String get addNewBucketTooltip => 'إضافة حاوية جديدة';

  @override
  String deleteBucketTooltip(String bucket) {
    return 'حذف الحاوية $bucket';
  }

  @override
  String get addStorageBucketTitle => 'إضافة حاوية تخزين';

  @override
  String get lazyBucketProvisioningHint =>
      'يتم تهيئة الحاويات تلقائياً على s3nomi عند رفع أول كائن.';

  @override
  String get bucketNameLabel => 'اسم الحاوية';

  @override
  String get bucketNameHint => 'مثال: archive-vault';

  @override
  String get cancelUpper => 'إلغاء';

  @override
  String get addUpper => 'إضافة';

  @override
  String get deleteUpper => 'حذف';

  @override
  String bucketAlreadyExistsError(String bucket) {
    return 'الحاوية \"$bucket\" موجودة بالفعل';
  }

  @override
  String bucketAddedSnackbar(String bucket) {
    return 'تمت إضافة الحاوية \"$bucket\"';
  }

  @override
  String bucketAddedAnnouncement(String bucket) {
    return 'تمت إضافة الحاوية $bucket';
  }

  @override
  String deleteBucketTitle(String bucket) {
    return 'حذف الحاوية $bucket؟';
  }

  @override
  String deleteBucketConfirmMessage(String bucket) {
    return 'هل تريد بالتأكيد حذف الحاوية \"$bucket\" وجميع كائناتها؟';
  }

  @override
  String bucketDeletedSnackbar(String bucket) {
    return 'تم حذف الحاوية \"$bucket\"';
  }

  @override
  String bucketDeletedAnnouncement(String bucket) {
    return 'تم حذف الحاوية $bucket';
  }

  @override
  String bucketDeleteGatewayFailedSnackbar(String bucket) {
    return 'تعذر حذف الحاوية \"$bucket\" على البوابة';
  }

  @override
  String bucketDeleteGatewayFailedAnnouncement(String bucket) {
    return 'تعذر حذف الحاوية $bucket على البوابة';
  }

  @override
  String bucketDeleteFailedWithReasonSnackbar(String bucket, String error) {
    return 'تعذر حذف الحاوية \"$bucket\": $error';
  }

  @override
  String bucketDeleteFailedWithReasonAnnouncement(String bucket, String error) {
    return 'تعذر حذف الحاوية $bucket: $error';
  }

  @override
  String get dismissSettingsBarrierLabel => 'إغلاق الإعدادات';

  @override
  String get settingsAndAppearanceTitle => 'الإعدادات والمظهر';

  @override
  String get startingLocalServerAnnouncement =>
      'جارٍ تشغيل خادم s3nomi المحلي وإعداد المستخدم والخزنة...';

  @override
  String localServerSetupSuccessStatus(
    String message,
    String tenant,
    String bucket,
  ) {
    return '$message. اكتمل إعداد المستخدم \"$tenant\" والخزنة \"$bucket\". تم ملء البيانات تلقائياً.';
  }

  @override
  String localServerSetupSuccessAnnouncement(
    String tenant,
    String bucket,
    String endpoint,
  ) {
    return 'تم إعداد المستخدم $tenant والخزنة $bucket على $endpoint. تم ملء تفاصيل النموذج تلقائياً.';
  }

  @override
  String startLocalServerFailed(String error) {
    return 'تعذر تشغيل خادم s3nomi المحلي: $error';
  }

  @override
  String invalidEndpointConfig(String error) {
    return 'إعداد نقطة النهاية غير صالح: $error';
  }

  @override
  String invalidBucketConfig(String error) {
    return 'إعداد الحاوية غير صالح: $error';
  }

  @override
  String invalidTenantConfig(String error) {
    return 'إعداد المستأجر غير صالح: $error';
  }

  @override
  String get missingAwsCredentialsError =>
      'فشل الاتصال: مطلوب معرّف مفتاح الوصول ومفتاح الوصول السري لـ AWS.';

  @override
  String get missingPassphraseError =>
      'مطلوب عبارة مرور الخزنة للتعمية وفك التعمية عديمي المعرفة.';

  @override
  String connectingToGatewayAnnouncement(String endpoint) {
    return 'جارٍ الاتصال ببوابة s3nomi على $endpoint...';
  }

  @override
  String gatewayErrorStatus(String message) {
    return 'خطأ في البوابة: $message';
  }

  @override
  String connectionFailedStatus(String error) {
    return 'فشل الاتصال: $error';
  }

  @override
  String get zeroKnowledgeShieldIconSemantic =>
      'أيقونة درع التعمية عديمة المعرفة';

  @override
  String get connectionHeaderTitle => 'خزنة s3nomi عديمة المعرفة';

  @override
  String get connectionHeaderSubtitle =>
      'عميل بوابة Autonomi اللامركزية والتعمية من جانب العميل';

  @override
  String get endpointUrlSemantic => 'حقل عنوان URL لنقطة نهاية بوابة s3nomi';

  @override
  String get endpointUrlLabel => 'عنوان URL لبوابة s3nomi';

  @override
  String get insecureEndpointWarning =>
      'تم حظر نقطة نهاية HTTP البعيدة غير المعمّاة. استخدم HTTPS (أو العنوان المحلي http://127.0.0.1 أو http://[::1] أو http://localhost) لحماية بيانات الاعتماد.';

  @override
  String get insecureEndpointRejectedError =>
      'تم حظر الاتصال: نقطة نهاية البوابة غير آمنة (يلزم HTTPS أو عنوان استرجاع محلي لمنع كشف بيانات الاعتماد كنص صريح).';

  @override
  String get tenantIdSemantic => 'حقل إدخال معرّف المستأجر';

  @override
  String get tenantIdLabel => 'معرّف المستأجر';

  @override
  String get defaultBucketSemantic => 'حقل إدخال اسم الحاوية الافتراضية';

  @override
  String get defaultBucketLabel => 'الحاوية الافتراضية';

  @override
  String get awsAccessKeySemantic => 'حقل معرّف مفتاح الوصول لـ AWS';

  @override
  String get awsAccessKeyLabel => 'معرّف مفتاح الوصول لـ AWS';

  @override
  String get awsSecretKeySemantic => 'حقل مفتاح الوصول السري لـ AWS';

  @override
  String get awsSecretKeyLabel => 'مفتاح الوصول السري لـ AWS';

  @override
  String get masterPassphraseSemantic =>
      'حقل عبارة المرور الرئيسية للتعمية عديمة المعرفة من جانب العميل';

  @override
  String get masterPassphraseLabel =>
      'عبارة المرور الرئيسية للعميل (عديمة المعرفة)';

  @override
  String get masterPassphraseHelper =>
      'تُستخدم للتعمية في الذاكرة بخوارزمية ChaCha20-Poly1305 قبل الرفع';

  @override
  String get passphraseStrengthWeak => 'عبارة مرور ضعيفة';

  @override
  String get passphraseStrengthFair => 'حماية متوسطة';

  @override
  String get passphraseStrengthGood => 'حماية جيدة';

  @override
  String get passphraseStrengthStrong => 'خزنة قوية عديمة المعرفة';

  @override
  String get startingLocalServerSemantic =>
      'جارٍ تشغيل خادم s3nomi المحلي وإعداد المستخدم';

  @override
  String get startLocalServerSemantic =>
      'تشغيل خادم s3nomi المحلي وإعداد المستخدم والخزنة وملء النموذج تلقائياً';

  @override
  String get startingLocalServerButton =>
      'جارٍ إعداد المستخدم وتشغيل بيئة التطوير...';

  @override
  String get startLocalServerButton => 'تشغيل خادم s3nomi المحلي (بيئة تطوير)';

  @override
  String get connectingToGatewaySemantic => 'جارٍ الاتصال بالبوابة';

  @override
  String get connectToGatewaySemantic => 'الاتصال ببوابة s3nomi';

  @override
  String get connectToGatewayButton => 'الاتصال بالبوابة';

  @override
  String gatewayConnectionStatusSemantic(String message) {
    return 'حالة الاتصال بالبوابة: $message';
  }

  @override
  String switchedDesignSystemAnnouncement(String system, String activeShell) {
    return 'تم تبديل نظام التصميم إلى $system (الواجهة النشطة: $activeShell)';
  }

  @override
  String themeModeChangedAnnouncement(String mode) {
    return 'تم تغيير وضع المظهر إلى $mode';
  }

  @override
  String appliedPresetThemeAnnouncement(String name, String wcagRating) {
    return 'تم تطبيق السمة $name. مستوى التوافق: $wcagRating';
  }

  @override
  String screenLayoutUpdatedAnnouncement(String pref) {
    return 'تم تحديث تفضيل تخطيط الشاشة إلى $pref';
  }

  @override
  String get closeSettingsSemantic => 'إغلاق الإعدادات';

  @override
  String get settingsSubtitle =>
      'تخصيص أنظمة التصميم، وسمات الألوان عالية التباين، والوضع الداكن، وتخطيط الشاشة واللغة.';

  @override
  String detectedPlatformBanner(String platform, String activeShell) {
    return 'المنصة المكتشفة: $platform | الواجهة النشطة: $activeShell';
  }

  @override
  String get themeBrightnessModeTitle => 'وضع سطوع المظهر';

  @override
  String get themeModeSystem => 'النظام (تلقائي)';

  @override
  String get themeModeLight => 'الوضع الفاتح';

  @override
  String get themeModeDark => 'الوضع الداكن';

  @override
  String get accessibleColorPresetsTitle => 'سمات ألوان ميسّرة (WCAG AAA)';

  @override
  String get screenLayoutModeTitle => 'وضع تخطيط الشاشة';

  @override
  String get layoutPrefAutoTitle => 'تجاوب تلقائي (عتبة التكيّف 800 نقطة)';

  @override
  String get layoutPrefAutoSubtitle =>
      'يبدّل تلقائياً بين الشريط الجانبي وشريط التنقل المدمج';

  @override
  String get layoutPrefDesktopTitle => 'وضع سطح المكتب / الجهاز اللوحي الكامل';

  @override
  String get layoutPrefDesktopSubtitle =>
      'شريط تنقل جانبي واسع وعروض بيانات مقسمة';

  @override
  String get layoutPrefCompactTitle => 'وضع الشاشة المدمجة (نافذة / هاتف)';

  @override
  String get layoutPrefCompactSubtitle =>
      'شريط تنقل سفلي مريح لليد وبطاقات في عمود واحد';

  @override
  String get designSystemShellTitle => 'واجهة نظام التصميم';

  @override
  String get designSystemAutoTitle => 'افتراضي النظام (تلقائي)';

  @override
  String designSystemAutoSubtitle(String osName, String resolvedName) {
    return 'يطابق نظام التشغيل المضيف ($osName -> $resolvedName)';
  }

  @override
  String get designSystemMaterialTitle => 'Material 3 (Android / Linux / BSD)';

  @override
  String get designSystemMaterialSubtitle =>
      'نظام تصميم Google Material 3 بمكونات متكيّفة';

  @override
  String get designSystemCupertinoTitle => 'Cupertino (macOS / iOS)';

  @override
  String get designSystemCupertinoSubtitle =>
      'تصميم وتنقل وفق إرشادات واجهة المستخدم من Apple';

  @override
  String get designSystemFluentTitle => 'Fluent UI (Windows)';

  @override
  String get designSystemFluentSubtitle =>
      'تصميم Microsoft Windows 11 Fluent مع تأثيرات الميكا';

  @override
  String get selectedState => 'محدّد';

  @override
  String get notSelectedState => 'غير محدّد';

  @override
  String themeModeOptionSemantic(String label, String selectionState) {
    return 'وضع المظهر $label. $selectionState';
  }

  @override
  String presetOptionSemantic(
    String name,
    String description,
    String wcagRating,
    String selectionState,
  ) {
    return '$name. $description. التوافق: $wcagRating. $selectionState';
  }

  @override
  String optionWithSubtitleSemantic(
    String title,
    String subtitle,
    String selectionState,
  ) {
    return '$title. $subtitle. $selectionState';
  }

  @override
  String get defaultTenantName => 'المستأجر الافتراضي';

  @override
  String monthlyQuotaSemanticsPart(String used, String total) {
    return '، الحصة الشهرية المستهلكة $used من أصل $total';
  }

  @override
  String pendingUploadsSemanticsPart(String count) {
    return '، $count عمليات رفع معلقة في التخزين المؤقت';
  }

  @override
  String tenantQuotaFullSemantics(
    String tenantName,
    String used,
    String total,
    String percent,
    String monthlyPart,
    String pendingPart,
  ) {
    return 'حصة تخزين المستأجر $tenantName: تم استخدام $used من أصل $total ($percent بالمئة)$monthlyPart$pendingPart';
  }

  @override
  String tenantStorageQuotaTitle(String tenantName) {
    return 'حصة تخزين المستأجر ($tenantName)';
  }

  @override
  String get storageQuotaProgressBarSemantic => 'شريط تقدم استهلاك حصة التخزين';

  @override
  String monthlyQuotaLabel(String used, String total) {
    return 'الشهري: $used / $total';
  }

  @override
  String pendingSpoolUploadsLabel(String count) {
    return 'عمليات الرفع المعلقة في Spool: $count';
  }

  @override
  String get returningToBucketExplorerAnnouncement =>
      'العودة إلى مستكشف الحاوية';

  @override
  String get backToBucketExplorerSemantic => 'العودة إلى عرض مستكشف الحاوية';

  @override
  String get backToBucketExplorerTooltip => 'العودة إلى مستكشف الحاوية';

  @override
  String get durabilityInspectorTitle => 'فاحص المتانة';

  @override
  String get noObjectSelectedCardSemantic =>
      'بطاقة عدم تحديد أي كائن لفحص المتانة';

  @override
  String get noObjectSelectedTitle => 'لم يتم تحديد أي كائن';

  @override
  String get noObjectSelectedDescription =>
      'اختر كائناً معمّى من مستكشف التخزين لفحص إحداثياته اللامركزية الحية على شبكة Autonomi وعنوان خريطة البيانات وإزاحات القطع.';

  @override
  String get returnToStorageExplorerButton => 'العودة إلى مستكشف التخزين';

  @override
  String get datamapPendingSpooled =>
      'قيد الانتظار (مخزّن مؤقتاً في البوابة المحلية)';

  @override
  String get datamapPendingIngestion => 'بانتظار استيعاب القطع';

  @override
  String durabilityInspectorObjectTitle(String key) {
    return 'فاحص المتانة: $key';
  }

  @override
  String durabilityCoordinatesCardSemantic(String key) {
    return 'بطاقة إحداثيات Autonomi اللامركزية والتحقق من المتانة للكائن $key';
  }

  @override
  String get autonomiCoordinatesHeader => 'إحداثيات Autonomi اللامركزية';

  @override
  String get datamapRootHashLabel =>
      'تجزئة جذر خريطة البيانات (x-amz-meta-datamap):';

  @override
  String get spoolBatchOffsetLabel =>
      'إزاحة دفعة التخزين المؤقت (x-amz-meta-batch-offset):';

  @override
  String get constituentFileLengthLabel =>
      'طول الملف الأصلي (x-amz-meta-file-length):';

  @override
  String bytesCountValue(String count) {
    return '$count بايت';
  }

  @override
  String get swarmVerifiedSemantic =>
      'حالة التحقق: تم توزيع قطع الكائن عبر سرب Autonomi الند للند مع التحقق من 25 عقدة.';

  @override
  String get swarmVerifiedBanner =>
      'تم توزيع قطع الكائن عبر سرب Autonomi الند للند (تم التحقق من 25 عقدة).';

  @override
  String get swarmPendingSemantic =>
      'حالة التحقق: الكائن مخزّن مؤقتاً في البوابة المحلية بانتظار الاعتماد على سرب Autonomi.';

  @override
  String get swarmPendingBanner =>
      'الكائن مخزّن مؤقتاً في البوابة المحلية — بانتظار الاعتماد على سرب Autonomi.';

  @override
  String get randomPayloadPlaceholder =>
      '[تدفق ثنائي عشوائي آمن CSPRNG بحجم 4096 بايت]';

  @override
  String get generatedRandomPayloadAnnouncement =>
      'تم توليد تدفق ثنائي عشوائي CSPRNG بحجم 4096 بايت وختمه بغلاف S3N v3. جاهز للرفع.';

  @override
  String failedGenerateRandomBytesError(String error) {
    return 'تعذر توليد بايتات عشوائية: $error';
  }

  @override
  String fileNotFoundError(String filePath) {
    return 'الملف غير موجود: $filePath';
  }

  @override
  String zeroCopyFileLoadedPlaceholder(int len, String fileName) {
    return '[تم تحميل الملف بدون نسخ: $len بايت من $fileName]';
  }

  @override
  String loadedFileAnnouncement(String fileName, int len, String hashPrefix) {
    return 'تم تحميل الملف $fileName بحجم $len بايت. تجزئة BLAKE3: $hashPrefix';
  }

  @override
  String loadedFileSnackbar(String fileName, int len) {
    return 'تم تحميل $fileName ($len بايت) عبر مقبض عديم النسخ';
  }

  @override
  String errorReadingFile(String error) {
    return 'خطأ في قراءة الملف: $error';
  }

  @override
  String get payloadEncryptedAnnouncement =>
      'تم تعمية الحمولة بغلاف ChaCha20-Poly1305 S3N v3 باستخدام رقم عشوائي جديد. جاهزة للرفع.';

  @override
  String encryptionErrorSnackbar(String error) {
    return 'خطأ في التعمية: $error';
  }

  @override
  String createdOpaqueChunkInfo(String prefix) {
    return 'تم إنشاء قطعة معتمة بحجم 256 بايت (BLAKE3: $prefix...)';
  }

  @override
  String chunkSlicingError(String error) {
    return 'خطأ في تقطيع البيانات: $error';
  }

  @override
  String invalidObjectKeySnackbar(String error) {
    return 'مفتاح الكائن غير صالح: $error';
  }

  @override
  String uploadPreparationFailedSnackbar(String error) {
    return 'فشل تحضير الرفع: $error';
  }

  @override
  String uploadObjectToBucketTitle(String bucket) {
    return 'رفع كائن إلى $bucket';
  }

  @override
  String get closeUploadDialogSemantic => 'إغلاق نافذة الرفع';

  @override
  String get closeDialogTooltip => 'إغلاق النافذة';

  @override
  String get objectKeyNameSemantic => 'حقل اسم مفتاح كائن S3';

  @override
  String get objectKeyNameLabel => 'اسم مفتاح كائن S3';

  @override
  String get objectKeyMetadataWarningHelper =>
      'مفاتيح/مسارات الكائنات (أسماء الملفات) وأسماء الحاويات مرئية كنص صريح لبوابة S3 — تجنب بيانات PII/PHI الحساسة في أسماء الملفات.';

  @override
  String get payloadStudioSamplePlaintext =>
      'هذه بيانات شركة نصية صريحة يجب ألا تُرسل أبداً دون تعمية.';

  @override
  String get payloadDataSemantic => 'حقل بيانات الحمولة والنص';

  @override
  String get payloadDataLabel => 'بيانات الحمولة / النص';

  @override
  String get clearExternalPayloadTooltip => 'مسح الحمولة المحمّلة وتحرير النص';

  @override
  String get loadLocalFileSemantic => 'تحميل ملف محلي من مسار القرص';

  @override
  String get loadLocalFileActionSemantic =>
      'تحميل الملف من المسار المحلي المكتوب';

  @override
  String get localFilePathLabel => 'مسار الملف المحلي (اختياري)';

  @override
  String get localFilePathHint => '/path/to/local/file.bin';

  @override
  String get loadFileButton => 'تحميل الملف';

  @override
  String get browseFileButton => 'استعراض ملف...';

  @override
  String get browseLocalFileSemantic =>
      'استعراض ملفات الجهاز لتحميلها في استوديو الحمولة';

  @override
  String get browseLocalFileDialogTitle =>
      'اختر ملفاً لاستوديو الحمولة (الحد الأقصى 64 ميجابايت)';

  @override
  String payloadStudioFileTooLargeError(
    String fileName,
    int sizeMb,
    int maxMb,
  ) {
    return 'يتجاوز الملف \"$fileName\" ($sizeMb ميجابايت) حد الذاكرة البالغ $maxMb ميجابايت في استوديو الحمولة. استخدم \"رفع ملفات\" في مستكشف التخزين للرفع المتدفق حتى 80 جيجابايت.';
  }

  @override
  String get encryptInRustSemantic =>
      'تعمية الحمولة في Rust باستخدام ChaCha20-Poly1305';

  @override
  String get encryptInRustButton => 'تعمية في Rust (ChaCha20-Poly1305)';

  @override
  String get generateRandomBinarySemantic =>
      'توليد تدفق ثنائي عشوائي CSPRNG بحجم 4096 بايت';

  @override
  String get generateRandomBinaryButton => 'توليد 4 كيلوبايت ثنائي';

  @override
  String get sliceOpaqueChunkSemantic =>
      'تقطيع شريحة معتمة بحجم 256 بايت في ذاكرة Rust الخطية';

  @override
  String get sliceOpaqueChunkButton => 'تقطيع شريحة معتمة';

  @override
  String payloadBlake3HashSemantic(String hash) {
    return 'تجزئة BLAKE3 للحمولة: $hash';
  }

  @override
  String blake3HashLabel(String hash) {
    return 'تجزئة BLAKE3: $hash';
  }

  @override
  String get cancelUploadSemantic => 'إلغاء الرفع';

  @override
  String get cancelButton => 'إلغاء';

  @override
  String get commitUploadSemantic => 'اعتماد الرفع إلى بوابة s3nomi';

  @override
  String get commitUploadButton => 'اعتماد الرفع إلى s3nomi';

  @override
  String get upToParentFolderTooltip => 'الصعود إلى المجلد الأب';

  @override
  String get navigateToParentFolderSemantic => 'الانتقال إلى المجلد الأب';

  @override
  String get newFolderButton => 'مجلد جديد';

  @override
  String get createNewFolderSemantic => 'إنشاء مجلد جديد داخل المسار الحالي';

  @override
  String get rootCrumbLabel => 'الجذر';

  @override
  String get deleteButton => 'حذف';

  @override
  String get deleteFolderTitle => 'حذف المجلد';

  @override
  String deleteFolderConfirmMessage(String folder) {
    return 'هل تريد بالتأكيد حذف المجلد \"$folder\" وجميع محتوياته؟ لا يمكن التراجع عن هذا الإجراء.';
  }

  @override
  String get deleteFileTitle => 'حذف الملف';

  @override
  String deleteFileConfirmMessage(String fileKey) {
    return 'هل تريد بالتأكيد حذف الملف \"$fileKey\"؟ لا يمكن التراجع عن هذا الإجراء.';
  }

  @override
  String invalidFolderNameSnackbar(String error) {
    return 'اسم المجلد غير صالح: $error';
  }

  @override
  String get createNewS3FolderTitle => 'إنشاء مجلد S3 جديد';

  @override
  String get folderNamePlaceholder => 'اسم المجلد (مثال: documents)';

  @override
  String get folderNameInputSemantic => 'حقل إدخال اسم المجلد';

  @override
  String get folderNameLabel => 'اسم المجلد';

  @override
  String get folderNameHint => 'مثال: documents أو archives';

  @override
  String get createFolderButton => 'إنشاء مجلد';

  @override
  String scanningFolderSemantic(String folderName) {
    return 'جارٍ فحص وتحضير المجلد $folderName للرفع';
  }

  @override
  String get scanningDirectorySubtitle => 'جارٍ فحص بنية الدليل في الخلفية...';

  @override
  String get scanningBadge => 'جارٍ الفحص...';

  @override
  String filesConfirmedProgress(int completed, int total, int percent) {
    return 'تم تأكيد $completed من $total ملفات ($percent%)';
  }

  @override
  String syncingFolderSemantic(String displayName, String statusText) {
    return 'مزامنة المجلد $displayName مع شبكة Autonomi. $statusText. اضغط لفتح المجلد.';
  }

  @override
  String datamapLabel(String datamap) {
    return 'خريطة البيانات: $datamap';
  }

  @override
  String uploadingFileLabel(String fileName) {
    return 'جارٍ رفع: $fileName';
  }

  @override
  String get preparingDownloadStatus => 'جارٍ تحضير التنزيل...';

  @override
  String filesDownloadedProgress(int completed, int total, int percent) {
    return 'تم تنزيل $completed من $total ملفات ($percent%)';
  }

  @override
  String get defaultDownloadDestinationDisk => 'القرص';

  @override
  String downloadingFolderSemantic(
    String displayName,
    String destination,
    String statusText,
  ) {
    return 'تنزيل المجلد $displayName إلى $destination. $statusText.';
  }

  @override
  String downloadingFileLabel(String fileName) {
    return 'جارٍ تنزيل: $fileName';
  }

  @override
  String get preparingDeletionStatus => 'جارٍ تحضير الحذف...';

  @override
  String itemsDeletedProgress(int deleted, int total, int percent) {
    return 'تم حذف $deleted من $total عناصر ($percent%)';
  }

  @override
  String deletingFolderSemantic(String displayName, String statusText) {
    return 'حذف المجلد $displayName. $statusText.';
  }

  @override
  String deletingFileLabel(String fileName) {
    return 'جارٍ حذف: $fileName';
  }

  @override
  String autonomiConfirmedDatamapsSnackbar(int count) {
    return 'أكّدت Autonomi تحديث $count من خرائط البيانات';
  }

  @override
  String updatedDatamapsAnnouncement(int count) {
    return 'تم تحديث $count من خرائط البيانات من شبكة Autonomi';
  }

  @override
  String gatewaySyncFailedMessage(String error) {
    return 'فشلت مزامنة البوابة: $error';
  }

  @override
  String navigatedIntoFolderAnnouncement(String folder) {
    return 'تم الدخول إلى المجلد $folder';
  }

  @override
  String get navigatedUpToRootAnnouncement => 'تم الصعود إلى الجذر';

  @override
  String navigatedUpToPrefixAnnouncement(String prefix) {
    return 'تم الصعود إلى $prefix';
  }

  @override
  String get navigatedToBucketRootAnnouncement => 'تم الانتقال إلى جذر الحاوية';

  @override
  String navigatedToPrefixAnnouncement(String prefix) {
    return 'تم الانتقال إلى $prefix';
  }

  @override
  String get folderAlreadyExistsSnackbar =>
      'المجلد موجود بالفعل أو قيد المزامنة.';

  @override
  String get folderSpooledStatus =>
      'تم تخزين المجلد مؤقتاً على القرص (تثبيت Autonomi في الخلفية)';

  @override
  String datamapConfirmedStatus(String dataMap) {
    return 'تم تأكيد خريطة البيانات: $dataMap';
  }

  @override
  String folderSpooledAnnouncement(String path) {
    return 'تم تخزين المجلد $path مؤقتاً في البوابة وجارٍ تثبيته على Autonomi في الخلفية';
  }

  @override
  String folderCreatedWithDatamapAnnouncement(String path, String dataMap) {
    return 'تم إنشاء المجلد $path بخريطة بيانات مؤكدة $dataMap';
  }

  @override
  String failedToSyncFolderMessage(String error) {
    return 'فشلت مزامنة المجلد: $error';
  }

  @override
  String folderAndItemsDeletedAnnouncement(String folderPrefix, int count) {
    return 'تم حذف المجلد $folderPrefix و$count من العناصر';
  }

  @override
  String folderDeletedSnackbar(String folderPrefix, int count) {
    return 'تم حذف المجلد $folderPrefix (أُزيل $count من العناصر)';
  }

  @override
  String deleteFolderFailedMessage(String error) {
    return 'فشل حذف المجلد: $error';
  }

  @override
  String objectUploadedToBucketAnnouncement(String key, String bucket) {
    return 'تم رفع الكائن $key إلى الحاوية $bucket';
  }

  @override
  String errorAddingObjectSnackbar(String error) {
    return 'خطأ في إضافة الكائن: $error';
  }

  @override
  String scanningAndIndexingFolderAnnouncement(String baseDirName) {
    return 'جارٍ فحص وفهرسة المجلد $baseDirName';
  }

  @override
  String get dismissUpper => 'تجاهل';

  @override
  String get retryUpper => 'إعادة المحاولة';

  @override
  String uploadPickerTitle(String target) {
    return 'الرفع إلى $target';
  }

  @override
  String get uploadPickerMessage =>
      'اختر عناصر للرفع أو افتح استوديو الحمولة التعموية';

  @override
  String get uploadFilesOptionTitle => 'رفع ملفات';

  @override
  String get uploadFilesOptionSubtitle =>
      'اختر ملفاً واحداً أو أكثر من جهازك للرفع';

  @override
  String get uploadFolderOptionTitle => 'رفع مجلد';

  @override
  String get uploadFolderOptionSubtitle =>
      'اختر مجلداً كاملاً لرفعه مع محتوياته الفرعية';

  @override
  String get payloadStudioOptionTitle => 'استوديو الحمولة التعموية';

  @override
  String get payloadStudioOptionSubtitle =>
      'تعمية S3N v3 ChaCha20-Poly1305 وتجزئة BLAKE3 والتقطيع';

  @override
  String downloadedObjectSnackbar(String key, String savedPath) {
    return 'تم تنزيل $key إلى $savedPath';
  }

  @override
  String downloadedObjectAnnouncement(String key, String savedPath) {
    return 'تم تنزيل $key بنجاح إلى مجلد التنزيلات في $savedPath';
  }

  @override
  String downloadFailedSnackbar(String error) {
    return 'فشل التنزيل: $error';
  }

  @override
  String downloadFailedForObjectAnnouncement(String key, String error) {
    return 'فشل تنزيل $key: $error';
  }

  @override
  String get overwriteExistingFilesTitle => 'استبدال الملفات الموجودة؟';

  @override
  String overwriteExistingFilesMessage(int count, String path) {
    return 'يوجد $count من الملفات مسبقاً في $path وسيتم استبدالها. هل أنت متأكد؟';
  }

  @override
  String get overwriteButton => 'استبدال';

  @override
  String get openFolderMenu => 'فتح المجلد';

  @override
  String get downloadFolderMenu => 'تنزيل المجلد';

  @override
  String get deleteFolderMenu => 'حذف المجلد';

  @override
  String get downloadFileMenu => 'تنزيل الملف';

  @override
  String get inspectCoordinatesMenu => 'فحص الإحداثيات';

  @override
  String get deleteObjectMenu => 'حذف الكائن';

  @override
  String get storageObjectsRefreshedAnnouncement =>
      'تم تحديث قائمة كائنات التخزين';

  @override
  String objectRemovedFromBucketAnnouncement(String key, String bucket) {
    return 'تمت إزالة الكائن $key من الحاوية $bucket';
  }

  @override
  String get objectRemovedFromBucketSnackbar => 'تمت إزالة الكائن من الحاوية.';

  @override
  String failedToRemoveObjectAnnouncement(String key) {
    return 'تعذرت إزالة الكائن $key';
  }

  @override
  String failedToRemoveObjectKeySnackbar(String key) {
    return 'تعذرت إزالة الكائن \"$key\".';
  }

  @override
  String failedToRemoveObjectError(String error) {
    return 'تعذرت إزالة الكائن: $error';
  }

  @override
  String get folderOptionsTooltip => 'خيارات المجلد';

  @override
  String folderTileSemantic(String displayName) {
    return 'المجلد $displayName. اضغط لفتح المجلد. انقر بزر الفأرة الأيمن للخيارات.';
  }

  @override
  String folderTileSubtitle(String folder) {
    return 'مجلد • بادئة مسار S3 ($folder)';
  }

  @override
  String optionsForFolderSemantic(String displayName) {
    return 'خيارات المجلد $displayName';
  }

  @override
  String get optionsTooltip => 'خيارات';

  @override
  String objectTileSemantic(String displayName, String key, String kbSize) {
    return 'الكائن $displayName، المفتاح $key، الحجم $kbSize كيلوبايت، معمّى بانعدام المعرفة. انقر بزر الفأرة الأيمن للخيارات.';
  }

  @override
  String objectTileSubtitle(String kbSize, String key) {
    return '$kbSize كيلوبايت • معمّى عبر Autonomi • $key';
  }

  @override
  String get spooledBadgeTooltip => 'على القرص (مؤقت) • بانتظار تثبيت Autonomi';

  @override
  String get spooledBadgeLabel => 'على القرص (مؤقت)';

  @override
  String confirmedOnAutonomiTooltip(String dataMap) {
    return 'مؤكّد على Autonomi: $dataMap';
  }

  @override
  String optionsForObjectSemantic(String displayName) {
    return 'خيارات $displayName';
  }

  @override
  String get fastModeActiveSemantic =>
      'الوضع السريع نشط. اضغط للتبديل إلى وضع المزامنة';

  @override
  String get syncModeActiveSemantic =>
      'وضع المزامنة نشط. اضغط للتبديل إلى الوضع السريع';

  @override
  String get fastModeTooltip =>
      'الوضع السريع: تُحفظ عمليات الرفع مؤقتاً على القرص فوراً (1-2 مللي ثانية) وتُثبّت على Autonomi في الخلفية.';

  @override
  String get syncModeTooltip =>
      'وضع المزامنة: تنتظر عمليات الرفع اكتمال التثبيت اللامركزي على Autonomi قبل العودة.';

  @override
  String get fastModeEnabledAnnouncement =>
      'تم تفعيل الوضع السريع: تُحفظ عمليات الرفع فوراً على القرص وتُثبّت بشكل غير متزامن';

  @override
  String get syncModeEnabledAnnouncement =>
      'تم تفعيل وضع المزامنة: تنتظر عمليات الرفع التثبيت اللامركزي على Autonomi';

  @override
  String get fastModeLabel => 'الوضع السريع';

  @override
  String get syncModeLabel => 'وضع المزامنة';

  @override
  String get refreshObjectsSemantic => 'تحديث قائمة كائنات التخزين';

  @override
  String get refreshObjectsTooltip => 'تحديث قائمة الكائنات';

  @override
  String get uploadButton => 'رفع';

  @override
  String uploadToBucketTooltip(String bucket) {
    return 'الرفع إلى الحاوية $bucket';
  }

  @override
  String dropToUploadBanner(String target) {
    return 'أفلت هنا للرفع إلى $target';
  }

  @override
  String rootContentsHeader(int folderCount, int fileCount) {
    return '$folderCount مجلدات، $fileCount ملفات';
  }

  @override
  String prefixContentsHeader(
    String bucket,
    String prefix,
    int folderCount,
    int fileCount,
  ) {
    return 'المحتويات في $bucket/$prefix ($folderCount مجلدات، $fileCount ملفات)';
  }

  @override
  String get dismissGatewaySyncErrorTooltip => 'إخفاء خطأ مزامنة البوابة';

  @override
  String get emptyFolderMessage =>
      'هذا المجلد فارغ. اسحب الملفات أو المجلدات وأفلتها هنا أو استخدم زر الرفع أدناه.';

  @override
  String uploadedFilesToDiskStatus(int count) {
    return 'تم رفع $count من الملفات إلى القرص (تثبيت Autonomi في الخلفية)';
  }

  @override
  String uploadedFilesIntoFolderStatus(int count, String folder) {
    return 'تم رفع $count من الملفات إلى $folder';
  }

  @override
  String partialFolderUploadWarningSnackbar(
    int uploaded,
    int total,
    int errorCount,
    String lastError,
  ) {
    return 'تم رفع $uploaded من أصل $total ملفات ($errorCount أخطاء؛ آخر خطأ: $lastError)';
  }

  @override
  String uploadedFilesIntoPrefixSnackbar(int count, String prefix) {
    return 'تم رفع $count من الملفات إلى \"$prefix\"';
  }

  @override
  String uploadedFilesIntoCurrentDirAnnouncement(int count) {
    return 'تم رفع $count من الملفات إلى المجلد الحالي';
  }

  @override
  String filePickerUploadErrorSnackbar(String error) {
    return 'خطأ رفع منتقي الملفات: $error';
  }

  @override
  String uploadedFolderIntoPrefixSnackbar(
    String folder,
    int count,
    String prefix,
  ) {
    return 'تم رفع المجلد \"$folder\" ($count ملفات) إلى \"$prefix\"';
  }

  @override
  String uploadedFolderAnnouncement(String folder, int count) {
    return 'تم رفع المجلد $folder متضمناً $count ملفات';
  }

  @override
  String folderPickerUploadErrorSnackbar(String error) {
    return 'خطأ رفع منتقي المجلدات: $error';
  }

  @override
  String downloadedFolderSingleFileSnackbar(String folder, String path) {
    return 'تم تنزيل المجلد \"$folder\" (ملف واحد) إلى $path';
  }

  @override
  String downloadedFolderMultipleFilesSnackbar(
    String folder,
    int count,
    String path,
  ) {
    return 'تم تنزيل المجلد \"$folder\" ($count ملفات) إلى $path';
  }

  @override
  String downloadedFolderSuccessAnnouncement(
    String folder,
    int count,
    String path,
  ) {
    return 'تم تنزيل المجلد $folder ($count ملفات) بنجاح إلى $path';
  }

  @override
  String downloadedFolderWarningSnackbar(
    int downloaded,
    String path,
    int failed,
    String error,
  ) {
    return 'تم تنزيل $downloaded من الملفات إلى $path (فشل $failed: $error)';
  }

  @override
  String downloadedFolderWarningAnnouncement(
    int downloaded,
    int failed,
    String path,
  ) {
    return 'تم تنزيل $downloaded ملفات مع فشل $failed إلى $path';
  }

  @override
  String failedToDownloadFolderSnackbar(String folder, String error) {
    return 'فشل تنزيل المجلد \"$folder\": $error';
  }

  @override
  String failedToDownloadFolderAnnouncement(String folder, String error) {
    return 'فشل تنزيل المجلد $folder: $error';
  }

  @override
  String downloadedEmptyFolderSnackbar(String folder, String path) {
    return 'تم تنزيل المجلد الفارغ \"$folder\" إلى $path';
  }

  @override
  String downloadedEmptyFolderAnnouncement(String folder, String path) {
    return 'تم تنزيل المجلد الفارغ $folder إلى $path';
  }

  @override
  String downloadFolderFailedSnackbar(String error) {
    return 'فشل تنزيل المجلد: $error';
  }

  @override
  String dropUploadFailedSnackbar(String error) {
    return 'فشل الرفع: $error';
  }

  @override
  String dropUploadSuccessSnackbar(int count, String target) {
    return 'تم رفع $count من العناصر مباشرة إلى \"$target\"!';
  }

  @override
  String dropUploadSuccessAnnouncement(int count, String target) {
    return 'تم رفع $count من العناصر عبر السحب والإفلات إلى $target';
  }

  @override
  String get passphraseFeedbackEmpty =>
      'عبارة المرور فارغة. تتطلب التعمية عديمة المعرفة عبارة مرور قوية.';

  @override
  String get passphraseFeedbackWeak =>
      'ضعيفة: يجب أن تتكون عبارة المرور من 12 حرفاً على الأقل بمزيج من الأحرف والأرقام والرموز.';

  @override
  String get passphraseFeedbackFair =>
      'متوسطة: حماية معتدلة. يُنصح بـ 12 حرفاً أو أكثر مع رموز.';

  @override
  String get passphraseFeedbackGood => 'جيدة: حماية قوية عديمة المعرفة لخزنتك.';

  @override
  String get passphraseFeedbackStrong =>
      'قوية: عبارة مرور تعموية ممتازة عالية الإنتروبيا.';

  @override
  String get presetOceanBlueName => 'أزرق المحيط (افتراضي Autonomi)';

  @override
  String get presetOceanBlueDesc =>
      'الأزرق العميق والسماوي المميز لـ s3nomi بوضوح قراءة عالٍ';

  @override
  String get presetForestEmeraldName => 'زمرد الغابة';

  @override
  String get presetForestEmeraldDesc => 'أخضر غابات داكن بتباين مريح وعالٍ';

  @override
  String get presetNordicSlateName => 'أردوازي شمالي';

  @override
  String get presetNordicSlateDesc => 'رمادي أردوازي معماري محايد وفولاذي بارد';

  @override
  String get presetSunsetAmberName => 'كهرمان الغروب';

  @override
  String get presetSunsetAmberDesc => 'برونزي وكهرماني غني بتباين عالٍ';

  @override
  String get presetRoyalPurpleName => 'أرجواني ملكي';

  @override
  String get presetRoyalPurpleDesc => 'بنفسجي داكن ملكي مع لمسات خزامى';

  @override
  String get presetHighContrastMonoName => 'أحادي اللون فائق التباين';

  @override
  String get presetHighContrastMonoDesc =>
      'أقصى تباين بين الأبيض والأسود لإمكانية وصول قصوى';

  @override
  String bucketSelectorSemantic(String bucket) {
    return 'حاوية التخزين النشطة: $bucket';
  }

  @override
  String get synchronizingWithAutonomiStatus => 'جارٍ المزامنة مع Autonomi...';

  @override
  String uploadingFolderFileError(String fileName, String error) {
    return 'خطأ في $fileName: $error';
  }

  @override
  String get downloadedEmptyFolderStatus => 'تم تنزيل مجلد فارغ (100%)';

  @override
  String downloadedWithFailuresStatus(int downloaded, int failed) {
    return 'تم تنزيل $downloaded، وفشل $failed';
  }

  @override
  String get passphraseVaultKeyReady => 'مفتاح الخزنة جاهز';

  @override
  String get passphraseFeedbackKeychainReady =>
      'مفتاح الخزنة Argon2id بطول 256 بت مفتوح في الذاكرة. أدخل عبارة مرور فقط لاستبداله.';

  @override
  String get credentialPersistenceSectionTitle =>
      'سلسلة مفاتيح النظام وقفل الخزنة';

  @override
  String get lockVaultButton => 'قفل الخزنة';

  @override
  String get lockVaultSemantic =>
      'قفل الخزنة ومسح مفتاح التعمية من الذاكرة وسلسلة المفاتيح';

  @override
  String get vaultLockedAnnouncement =>
      'تم قفل الخزنة ومسح مفتاح التعمية من الذاكرة.';

  @override
  String get credentialsForgottenAnnouncement =>
      'تمت إزالة بيانات الاعتماد المحفوظة من سلسلة مفاتيح النظام والذاكرة.';

  @override
  String get defaultUploadDurabilityTitle => 'وضع متانة الرفع الافتراضي';

  @override
  String get defaultUploadDurabilitySubtitle =>
      'اختر ما إذا كانت عمليات الرفع الجديدة تُحفظ مؤقتاً أولاً أم تنتظر تثبيت Autonomi المتزامن';

  @override
  String get showSecretKeyTooltip => 'إظهار المفتاح السري';

  @override
  String get hideSecretKeyTooltip => 'إخفاء المفتاح السري';

  @override
  String get showSecretKeySemantic => 'إظهار مفتاح الوصول السري لـ AWS';

  @override
  String get hideSecretKeySemantic => 'إخفاء مفتاح الوصول السري لـ AWS';

  @override
  String get secretKeyVisibleAnnouncement =>
      'تم إظهار مفتاح الوصول السري لـ AWS';

  @override
  String get secretKeyHiddenAnnouncement =>
      'تم إخفاء مفتاح الوصول السري لـ AWS';

  @override
  String get showPassphraseTooltip => 'إظهار عبارة المرور';

  @override
  String get hidePassphraseTooltip => 'إخفاء عبارة المرور';

  @override
  String get showPassphraseSemantic => 'إظهار عبارة المرور الرئيسية';

  @override
  String get hidePassphraseSemantic => 'إخفاء عبارة المرور الرئيسية';

  @override
  String get passphraseVisibleAnnouncement => 'تم إظهار عبارة المرور الرئيسية';

  @override
  String get passphraseHiddenAnnouncement => 'تم إخفاء عبارة المرور الرئيسية';

  @override
  String get confirmMasterPassphraseLabel =>
      'تأكيد عبارة المرور الرئيسية (خزنة جديدة)';

  @override
  String get confirmMasterPassphraseSemantic =>
      'حقل تأكيد عبارة المرور الرئيسية لتهيئة خزنة جديدة عديمة المعرفة';

  @override
  String get confirmMasterPassphraseHelper =>
      'أعد إدخال عبارة المرور للتحقق من عدم وجود أخطاء مطبعية قبل تهيئة هذه الخزنة';

  @override
  String get showConfirmPassphraseSemantic => 'إظهار عبارة مرور التأكيد';

  @override
  String get hideConfirmPassphraseSemantic => 'إخفاء عبارة مرور التأكيد';

  @override
  String get confirmPassphraseVisibleAnnouncement =>
      'تم إظهار عبارة مرور التأكيد';

  @override
  String get confirmPassphraseHiddenAnnouncement =>
      'تم إخفاء عبارة مرور التأكيد';

  @override
  String get defaultVaultLabel => 'الافتراضية';

  @override
  String newVaultConfirmPassphrasePrompt(String bucket) {
    return 'تم اكتشاف خزنة جديدة للحاوية \"$bucket\". أعد إدخال عبارة المرور الرئيسية أدناه للتأكيد وتهيئة رمز التحقق للخزنة.';
  }

  @override
  String get passphraseConfirmationMismatchError =>
      'عبارتا المرور غير متطابقتين. أعد إدخال نفس عبارة المرور الرئيسية تماماً لتهيئة هذه الخزنة.';

  @override
  String get passphrasesMatchBadge => 'عبارتا المرور متطابقتان';

  @override
  String get passphrasesMismatchBadge => 'عبارتا المرور غير متطابقتين';

  @override
  String get confirmPassphrasePendingBadge => 'التأكيد مطلوب';

  @override
  String get confirmAndInitializeVaultButton => 'تأكيد وتهيئة الخزنة';

  @override
  String get confirmAndInitializeVaultSemantic =>
      'تأكيد عبارة المرور وتهيئة الخزنة عديمة المعرفة';

  @override
  String get diagnosticsSectionTitle => 'التشخيص المحلي (صفر قياس عن بُعد)';

  @override
  String get diagnosticsSectionSubtitle =>
      'يتم تنقية الأخطاء غير المعالجة محلياً في الذاكرة (إخفاء جميع بيانات الاعتماد والمفاتيح والرموز) ولا تُرسل أبداً عبر الشبكة.';

  @override
  String diagnosticsCountBadge(int count) {
    return '$count أحداث مسجلة';
  }

  @override
  String get diagnosticsEmptyMessage =>
      'لم يتم تسجيل أي أخطاء غير معالجة في هذه الجلسة.';

  @override
  String get copyDiagnosticReportButton => 'نسخ التقرير';

  @override
  String get copyDiagnosticReportSemantic =>
      'نسخ تقرير التشخيص المحلي المنقّى إلى الحافظة';

  @override
  String get clearDiagnosticLogsButton => 'مسح السجل';

  @override
  String get clearDiagnosticLogsSemantic =>
      'مسح إدخالات سجل التشخيص المحلي من الذاكرة';

  @override
  String get diagnosticReportCopiedSnackbar =>
      'تم نسخ تقرير التشخيص المنقّى إلى الحافظة.';

  @override
  String get diagnosticReportCopiedAnnouncement =>
      'تم نسخ تقرير التشخيص المنقّى إلى الحافظة.';

  @override
  String get diagnosticLogsClearedAnnouncement => 'تم مسح سجل التشخيص المحلي.';

  @override
  String diagnosticEntrySemantic(
    String id,
    String source,
    String timestamp,
    String summary,
  ) {
    return 'حدث تشخيصي $id من $source في $timestamp: $summary';
  }

  @override
  String get devServerSandboxSectionTitle =>
      'بيئة المطور المعزولة (--devnet محلي)';

  @override
  String get devServerSandboxNotice =>
      'بيئة تطوير محلية خاصة بالمطورين (s3nomi_srv_<port> في المجلد المؤقت للنظام). إغلاق التطبيق يوقف الخادم الخلفي مع الحفاظ على s3nomi.db وspool/ عبر مرات التشغيل حتى تنظيف النظام أو إعادة التعيين اليدوية.';

  @override
  String get resetLocalDevSandboxButton => 'إعادة تعيين قاعدة التطوير';

  @override
  String get resetLocalDevSandboxSemantic =>
      'إيقاف خادم التطوير المحلي وحذف قاعدة بياناته المؤقتة s3nomi.db ومجلد spool نهائياً';

  @override
  String get resetLocalDevSandboxDialogTitle =>
      'إعادة تعيين بيئة التطوير المحلية؟';

  @override
  String resetLocalDevSandboxDialogBody(int port) {
    return 'سيؤدي هذا إلى إيقاف خادم s3nomi المحلي على المنفذ $port وحذف قاعدة بيانات Fjall المؤقتة (s3nomi.db) ومجلد spool نهائياً.';
  }

  @override
  String get resetLocalDevSandboxConfirmButton => 'حذف قاعدة التطوير';

  @override
  String localDevSandboxResetSuccessStatus(int port) {
    return 'تم إيقاف بيئة التطوير المحلية على المنفذ $port وإعادة تعيينها.';
  }

  @override
  String get errorCancelled => 'تم إلغاء النقل';

  @override
  String get errorRateLimited =>
      'تم بلوغ حد المعدل في بوابة S3؛ يرجى المحاولة بعد قليل';

  @override
  String get errorNotFound => 'الحاوية أو الكائن المطلوب غير موجود';

  @override
  String get errorAlreadyExists => 'الملف أو الحاوية المستهدفة موجودة بالفعل';

  @override
  String get errorObjectTooLargeForBuffer =>
      'يتجاوز الكائن حد الذاكرة المؤقتة؛ استخدم النقل المتدفق بدلاً من ذلك';

  @override
  String get errorStreamInterrupted => 'انقطع تدفق الشبكة قبل الاكتمال';

  @override
  String get errorAeadDecryptionFailed =>
      'فشل توثيق AEAD عديم المعرفة؛ تحقق من عبارة مرور الخزنة ومعرّف المستأجر';

  @override
  String get errorVaultPassphraseMismatch =>
      'عبارة مرور الخزنة لا تطابق هذه الحاوية المعمّاة';

  @override
  String get errorVaultTenantMismatch =>
      'معرّف مستأجر الخزنة لا يطابق هذه الحاوية المعمّاة';

  @override
  String get errorTenantIdMismatch =>
      'معرّف المستأجر المُعدّ لا يطابق بيانات اعتماد بوابة S3 هذه';

  @override
  String get errorTenantIdCaseMismatch =>
      'حالة أحرف معرّف المستأجر لا تطابق بيانات اعتماد بوابة S3 هذه';

  @override
  String get errorInsecureEndpoint =>
      'تم حظر نقطة نهاية HTTP البعيدة غير المعمّاة؛ يلزم HTTPS أو عنوان محلي';

  @override
  String get errorInvalidEndpoint => 'عنوان URL لنقطة نهاية بوابة S3 غير صالح';

  @override
  String get errorInvalidBucketName => 'اسم حاوية S3 غير صالح';

  @override
  String get errorInvalidObjectKey => 'مفتاح كائن S3 غير صالح';

  @override
  String get errorInvalidTenantName => 'معرّف المستأجر غير صالح';

  @override
  String get errorMissingVaultKey =>
      'عبارة مرور الخزنة مطلوبة للتعمية وفك التعمية عديمي المعرفة';

  @override
  String get errorAuthFailed => 'فشلت المصادقة أو التفويض في بوابة S3';

  @override
  String get errorClockSkewed =>
      'يفترق وقت النظام عن بوابة S3 بأكثر من 15 دقيقة. أعد مزامنة ساعة جهازك (NTP) وحاول مرة أخرى — بيانات اعتماد S3 الخاصة بك صالحة.';

  @override
  String get errorCorsHeaderMissing =>
      'ترويسات استجابة CORS المطلوبة لـ s3nomi غير مكشوفة من الخادم الوكيل العكسي';

  @override
  String get errorFilesystemSecurity =>
      'رفضت سياسة أمان نظام الملفات المحلي المسار المستهدف';

  @override
  String get errorLocalDaemon => 'فشلت عملية الخادم المحلي s3nomi';

  @override
  String get errorOutOfBandNotCommitted =>
      'لا يزال الكائن قيد التخزين المؤقت في بوابة s3nomi وليس له DataMap مؤكد على Autonomi بعد';

  @override
  String get errorOutOfBandUdpBlocked =>
      'تعذّر الوصول إلى اتصال Autonomi P2P المباشر عبر UDP/WebRTC على هذه الشبكة';

  @override
  String get errorOutOfBandP2pFailed =>
      'فشل تنزيل أجزاء Autonomi P2P المباشر خارج النطاق';

  @override
  String get errorOutOfBandCoordinateInvalid =>
      'إحداثيات DataMap الخاصة بـ Autonomi أو نطاق الدفعة للكائن غير صالحة أو خارج الحدود';

  @override
  String get errorNonV3BespokeCiphertext =>
      'يستخدم الكائن تعمية مسبقة خارجية مخصصة بدلاً من مغلف خزنة s3nomi v3؛ استخدم تنزيل النص المعمّى الخام لحفظ الملف المعمّى كما هو';

  @override
  String get errorInternal => 'خطأ غير متوقع في عملية s3nomi';

  @override
  String get languageSectionTitle => 'اللغة';

  @override
  String get languagePrefSystemTitle => 'النظام (تلقائي)';

  @override
  String languagePrefSystemSubtitle(String resolvedLanguage) {
    return 'اتباع تفضيلات لغة نظام التشغيل (النشطة: $resolvedLanguage)';
  }

  @override
  String get languagePrefEnglishTitle => 'English';

  @override
  String get languagePrefEnglishSubtitle => 'الإنجليزية (الدولية)';

  @override
  String get languagePrefSpanishTitle => 'Español';

  @override
  String get languagePrefSpanishSubtitle => 'الإسبانية';

  @override
  String get languagePrefArabicTitle => 'العربية';

  @override
  String get languagePrefArabicSubtitle => 'العربية (من اليمين إلى اليسار)';

  @override
  String get languagePrefMandarinTitle => '中文';

  @override
  String get languagePrefMandarinSubtitle => 'الصينية الماندرين';

  @override
  String get languagePrefRussianTitle => 'Русский';

  @override
  String get languagePrefRussianSubtitle => 'الروسية';

  @override
  String get languagePrefHindiTitle => 'हिन्दी';

  @override
  String get languagePrefHindiSubtitle => 'الهندية';

  @override
  String languageChangedAnnouncement(String language) {
    return 'تم تغيير لغة العرض إلى $language';
  }

  @override
  String get wcagAaaRating => 'WCAG AAA';

  @override
  String get wcagAaaMaximumRating => 'WCAG AAA (الأقصى)';

  @override
  String get gatewayConnectedSpoolActiveStatus =>
      'تم الاتصال ببوابة s3nomi! ذاكرة التخزين المؤقت نشطة.';

  @override
  String get gatewayConnectedCredentialsVerifiedStatus =>
      'تم الاتصال ببوابة s3nomi! تم التحقق من بيانات اعتماد S3.';

  @override
  String get gatewayConnectedMetricsRestrictedStatus =>
      'تم الاتصال ببوابة s3nomi! تم التحقق من بيانات اعتماد S3 (مقاييس البوابة مقيدة).';

  @override
  String gatewayHttpErrorStatusDetail(String statusCode) {
    return 'أرجعت البوابة حالة خطأ HTTP: $statusCode';
  }

  @override
  String get gatewayMetricsNotConfirmedDetail =>
      'تم الاتصال بالمضيف، لكن لم يتم تأكيد مقاييس s3nomi.';

  @override
  String localServerAlreadyActiveDetail(String port) {
    return 'خادم s3nomi نشط بالفعل على المنفذ $port';
  }

  @override
  String localServerDaemonActiveDetail(String port, String pid) {
    return 'خادم s3nomi الخلفي نشط على المنفذ $port (معرّف العملية $pid)';
  }

  @override
  String get downloadRawCiphertextAction => 'تنزيل النص المشفّر الخام';

  @override
  String get forceRawCiphertextDialogTitle =>
      'تم اكتشاف نص مشفّر خارجي غير متوافق مع v3';

  @override
  String forceRawCiphertextDialogBody(String targetName) {
    return 'لا يحتوي «$targetName» على غلاف تشفير S3N v3 Vault AEAD (مثل تشفير مسبق عبر .age أو .gpg أو rclone أو restic). هل تريد تنزيل البايتات المشفّرة الخام مباشرة من شبكة Autonomi لفك تشفيرها خارجياً؟';
  }

  @override
  String get forceRawCiphertextConfirmButton => 'فرض تنزيل النص المشفّر الخام';

  @override
  String rawCiphertextDownloadedSnackbar(String target) {
    return 'تم حفظ النص المشفّر الخام: $target';
  }

  @override
  String get readOnlyOobRecoveryBadgeLabel => 'استرداد OOB للقراءة فقط';

  @override
  String get readOnlyOobRecoveryBannerTitle =>
      'استرداد Autonomi خارج النطاق للقراءة فقط';

  @override
  String get readOnlyOobRecoveryBannerBody =>
      'وضع الاسترداد دون بوابة نشط — تم تعطيل الرفع والحذف؛ تُبث الملفات مباشرة من شبكة Autonomi الند للند.';

  @override
  String get readOnlyOobRecoveryRawModeBannerNote =>
      'تم التثبيت في وضع النص المشفّر الخام بدون عبارة مرور — تحفظ التنزيلات بايتات كائن S3 كما هي.';

  @override
  String get exitOfflineRecoveryButton => 'إنهاء الاسترداد';

  @override
  String get offlineRecoveryExitedAnnouncement =>
      'تم الخروج من جلسة استرداد Autonomi خارج النطاق للقراءة فقط';

  @override
  String get oobTelemetrySectionTitle =>
      'توجيه القراءة خارج النطاق عبر Autonomi';

  @override
  String get oobReadsCompletedLabel => 'قراءات P2P خارج النطاق';

  @override
  String get gatewaySpooledFallbacksLabel =>
      'عمليات الرجوع للبوابة بسبب التخزين المؤقت';

  @override
  String get gatewayUdpBlockedFallbacksLabel =>
      'عمليات الرجوع للبوابة بسبب حظر UDP';

  @override
  String get recoveryManifestSectionTitle =>
      'بيان الاسترداد السيادي ونقاط تمهيد Autonomi';

  @override
  String get recoveryManifestSectionHelper =>
      'احفظ إحداثيات DataMap المؤكدة على Autonomi لاسترداد ملفاتك مباشرة من الشبكة حتى في حال توقف بوابة S3.';

  @override
  String get exportSealedManifestButton =>
      'تصدير بيان مختوم (.s3nomi-manifest.v3)';

  @override
  String get exportNdjsonManifestButton => 'تصدير بيان نصي (.ndjson)';

  @override
  String recoveryManifestExportedSnackbar(int count, String target) {
    return 'تم تصدير $count من الكائنات المؤكدة إلى $target';
  }

  @override
  String get customOobBootstrapFieldLabel =>
      'عناوين تمهيد Autonomi المخصصة (اختياري)';

  @override
  String get customOobBootstrapFieldHint =>
      'عنوان multiaddr واحد لبروتوكول QUIC أو WebRTC Direct في كل سطر (اتركه فارغاً لاستخدام العقد المدمجة)';

  @override
  String customOobBootstrapSavedSnackbar(int count) {
    return 'تم حفظ $count من عناوين تمهيد Autonomi المخصصة';
  }

  @override
  String get offlineOobRecoveryCardTitle =>
      'استرداد Autonomi خارج النطاق دون اتصال بالبوابة';

  @override
  String get offlineOobRecoveryCardSubtitle =>
      'هل البوابة غير متاحة؟ استورد ملف .s3nomi-manifest.v3 أو .ndjson لفتح فهرس للقراءة فقط والتنزيل مباشرة من Autonomi.';

  @override
  String get openOfflineOobRecoveryButton => 'تثبيت بيان الاسترداد';

  @override
  String get selectRecoveryManifestButton =>
      'اختيار ملف البيان (.s3nomi-manifest.v3 / .ndjson / .json)';

  @override
  String selectedRecoveryManifestLabel(String fileName) {
    return 'الملف المحدد: $fileName';
  }

  @override
  String get offlineRecoveryRawOnlyToggleTitle => 'وضع النص المشفر';

  @override
  String get offlineRecoveryRawOnlyToggleSubtitle =>
      'لحاويات S3 المشفّرة مسبقاً بأدوات خارجية (.age، .gpg، rclone، restic) دون عبارة مرور خزنة S3N v3.';

  @override
  String offlineRecoveryMountedAnnouncement(String bucket, int count) {
    return 'تم تثبيت فهرس الاسترداد للقراءة فقط للحاوية $bucket ($count عنصر)';
  }

  @override
  String get errorShareRequiresStandaloneCommit =>
      'تتطلب المشاركة عبر رابط أن يكون الكائن مرفوعاً مع تفعيل خيار السماح بمشاركة الرابط (إيداع مستقل)';

  @override
  String get errorShareLinkExpiredOrRevoked =>
      'انتهت صلاحية رابط المشاركة هذا أو بلغ حد الفتح المسموح أو تم إلغاؤه';

  @override
  String get errorShareCapsuleInvalid =>
      'كبسولة المشاركة S3S\\x01 أو مفتاح الرابط غير صالح أو تالف أو تعذّر التحقق منه';

  @override
  String get allowLinkSharingToggleTitle =>
      'السماح بمشاركة الرابط (إيداع مستقل متزامن)';

  @override
  String get allowLinkSharingToggleSubtitle =>
      'يتجاوز التجميع السريع __batch__ ويودع خريطة Autonomi مستقلة لكائن واحد (يفرض المزامنة والإيداع المستقل).';

  @override
  String get allowLinkSharingLockedSyncBadge => 'مقفل: متزامن + إيداع مستقل';

  @override
  String get allowLinkSharingEnabledAnnouncement =>
      'تم تفعيل السماح بمشاركة الرابط: الرفع مقفل على الإيداع المستقل المتزامن';

  @override
  String get allowLinkSharingDisabledAnnouncement =>
      'تم تعطيل السماح بمشاركة الرابط: يستخدم الرفع الوضع الخاص القياسي';

  @override
  String get uploadShareOptionsMenuTitle => 'الرفع مع خيارات مشاركة الرابط…';

  @override
  String get uploadShareOptionsMenuSubtitle =>
      'اختر ملفات أو مجلداً وفعّل مشاركة الرابط المستقل اختيارياً';

  @override
  String get uploadShareOptionsDialogTitle => 'خيارات الرفع ومشاركة الرابط';

  @override
  String get uploadShareOptionsFilesButton => 'اختيار ملفات';

  @override
  String get uploadShareOptionsFolderButton => 'اختيار مجلد';

  @override
  String get shareLinkMenu => 'مشاركة الرابط';

  @override
  String get shareLinkButton => 'مشاركة الرابط';

  @override
  String shareLinkDialogTitle(String key) {
    return 'مشاركة الرابط: $key';
  }

  @override
  String get closeShareDialogSemantic => 'إغلاق نافذة مشاركة الرابط';

  @override
  String get shareOpsecCalloutTitle => 'تنبيه خصوصية عنوان IP في P2P والاحتفاظ';

  @override
  String get shareOpsecCalloutBody =>
      'التشفير عديم المعرفة يُخفي محتوى الملفات وأسماءها، لكنه لا يُخفي حزم IP عبر P2P UDP. لإخفاء الهوية استخدم VPN أو Tor وافتح الروابط بتطبيق s3nomi الأصلي. كما أن مشاركة هذا الرابط تضع مفتاح فك تشفير هذا الملف في الجزء # من الرابط، لذا فإن أي شخص يحفظ هذا الرابط ويحصل على خريطة تخزين Autonomi (datamap) الخاصة بالملف سيتمكن من فك تشفيره إلى الأبد، حتى بعد انتهاء صلاحية الرابط أو إلغائه.';

  @override
  String get shareIncludeFilenameTitle =>
      'تضمين اسم الملف داخل الكبسولة المشفرة';

  @override
  String get shareIncludeFilenameSubtitle =>
      'يختم الاسم الأساسي المنقّى فقط داخل الكبسولة المشفرة لدى العميل (ولا يُخزن بنص صريح على البوابة).';

  @override
  String get shareExpirationLabel => 'انتهاء الصلاحية (مدة العميل + البوابة)';

  @override
  String get shareTtlNone => 'دون انتهاء';

  @override
  String get shareTtl1Hour => 'ساعة واحدة';

  @override
  String get shareTtl24Hours => '24 ساعة';

  @override
  String get shareTtl7Days => '7 أيام';

  @override
  String get shareTtl30Days => '30 يوماً';

  @override
  String get shareMaxOpensLabel => 'الحد الأقصى للفتح';

  @override
  String get shareMaxOpensUnlimited => 'غير محدود';

  @override
  String get shareMaxOpensBurnAfterReading => '1 (تدمير بعد القراءة)';

  @override
  String shareMaxOpensCountValue(int count) {
    return '$count مرات فتح';
  }

  @override
  String get shareMaxOpensCustomLabel => 'حد مخصص للفتح (اختياري)';

  @override
  String get shareMaxOpensCustomHint =>
      'اتركه فارغاً لعدد غير محدود أو أدخل مثلاً 10';

  @override
  String get createShareLinkButton => 'إنشاء رابط مشاركة';

  @override
  String get creatingShareLinkStatus => 'جارٍ ختم الكبسولة المشفرة…';

  @override
  String get shareLinkCreatedAnnouncement =>
      'تم إنشاء رابط مشاركة عديم المعرفة';

  @override
  String get copyShareLinkButton => 'نسخ الرابط';

  @override
  String get shareLinkCopiedAnnouncement => 'تم نسخ رابط المشاركة إلى الحافظة';

  @override
  String get shareRawCiphertextBadge => 'رابط نص مشفر خام';

  @override
  String get rawCiphertextShareDialogTitle => 'رابط نص مشفر خام';

  @override
  String rawCiphertextShareDialogBody(String targetName) {
    return 'يفتقر «$targetName» إلى غلاف خزنة S3N v3 (تشفير خارجي مسبق). إنشاء رابط نص مشفر خام يتيح للمستلمين تنزيل البايتات المشفرة مباشرة من Autonomi لفك تشفيرها خارجياً. هل تريد المتابعة؟';
  }

  @override
  String get rawCiphertextShareConfirmButton => 'إنشاء رابط مشفر خام';

  @override
  String get activeShareLinksHeading => 'روابط المشاركة النشطة';

  @override
  String get noActiveShareLinksText =>
      'لا توجد روابط مشاركة نشطة لهذا الكائن بعد.';

  @override
  String shareOpenCountLabel(int opens, String limit) {
    return 'مرات الفتح: $opens / $limit';
  }

  @override
  String get shareAdminDisabledBadge => 'AdminDisabled';

  @override
  String get revokeShareLinkButton => 'إلغاء الرابط';

  @override
  String shareLinkRevokedAnnouncement(String shareId) {
    return 'تم إلغاء رابط المشاركة $shareId';
  }

  @override
  String get openSharedLinkCardTitle => 'فتح رابط مشاركة (P2P دون متصفح)';

  @override
  String get openSharedLinkCardSubtitle =>
      'ألصق رابط https://.../s/ أو s3nomi://share/ لجلب الكبسولة المختومة وفك ختمها محلياً والبث مباشرة عبر Autonomi QUIC الأصلي (دون JS/WASM أو GetObject).';

  @override
  String get openSharedLinkButton => 'فتح رابط مشاركة (P2P دون متصفح)';

  @override
  String get openSharedLinkDialogTitle => 'فتح رابط مشاركة (P2P دون متصفح)';

  @override
  String get openShareUrlLabel => 'عنوان رابط المشاركة';

  @override
  String get openShareUrlHint =>
      'https://s3nomi.link/s/sh_...#... أو s3nomi://share/sh_...#...';

  @override
  String get pasteShareUrlButton => 'لصق';

  @override
  String get openShareOriginLabel =>
      'أصل البوابة (مطلوب لروابط s3nomi:// العميقة)';

  @override
  String get openShareOriginHint =>
      'https://gateway.example (اختياري لروابط https://)';

  @override
  String get fetchShareCapsuleButton => 'التحقق وفك ختم الرابط';

  @override
  String get openShareDownloadP2pButton => 'تنزيل عبر Autonomi P2P';

  @override
  String get openShareSaveAsButton => 'حفظ باسم…';

  @override
  String get openShareVerifiedV3ModeBadge =>
      'مفكوك التشفير (مفتاح فرعي S3N v3)';

  @override
  String get openShareRawModeWarningBadge => 'نص مشفر خام (تشفير مسبق خارجي)';

  @override
  String get openShareBlake3VerifiedBadge => 'تم التحقق من وسم BLAKE3 ETag';

  @override
  String get openShareHttp451Notice =>
      'HTTP 451 غير متاح لأسباب قانونية — تم تعطيل هذا الرابط من قبل إدارة البوابة.';

  @override
  String openShareDownloadedAnnouncement(String savedPath) {
    return 'تم حفظ الملف المشترك عبر Autonomi P2P في $savedPath';
  }

  @override
  String openShareSizeLabel(String size) {
    return 'الحجم: $size';
  }

  @override
  String openShareExpiresLabel(String expires) {
    return 'ينتهي في: $expires';
  }

  @override
  String errorTlsPostQuantumDowngraded(String details) {
    return 'فشل التحقق من TLS 1.3 ما بعد الكمي (X25519MLKEM768) أو WebPKI ($details). قد يقوم وكيل شبكة أو جدار حماية أو شهادة جذر مؤسسية غير موثوقة باعتراض أو خفض مستوى TLS.';
  }

  @override
  String get enterpriseOsRootsSectionTitle => 'أمان النقل وجذور TLS المؤسسية';

  @override
  String get allowEnterpriseOsRootsTitle =>
      'الوثوق بشهادات الجذر المؤسسية للنظام (خيار وكيل الشركات / MDM)';

  @override
  String get allowEnterpriseOsRootsSubtitle =>
      'معطل افتراضياً: يفرض s3nomi.net نقل WebPKI + TLS 1.3 X25519MLKEM768 الصارم لما بعد الكم. فعّله فقط خلف وكيل فحص TLS مؤسسي مصرح به.';

  @override
  String get tlsInspectionActiveWarningBadge =>
      'فحص TLS نشط — النقل ما بعد الكمي ليس من طرف إلى طرف.';

  @override
  String get enterpriseOsRootsEnabledAnnouncement =>
      'تم تفعيل شهادات الجذر المؤسسية للنظام. تحذير فحص TLS نشط.';

  @override
  String get enterpriseOsRootsDisabledAnnouncement =>
      'تمت استعادة نقل WebPKI الصارم لما بعد الكم.';

  @override
  String get generateQuantumSafePassphraseButton =>
      'توليد عبارة مرور آمنة كمياً بطول 256 بت';

  @override
  String get generateQuantumSafePassphraseSemantic =>
      'توليد عبارة مرور عشوائية مشفرة بطول 256 بت مقاومة للحوسبة الكمية';

  @override
  String get quantumSafePassphraseGeneratedAnnouncement =>
      'تم توليد عبارة مرور آمنة كمياً بطول 256 بت (هامش Grover بمقدار 128 بت). احفظ نسخة احتياطية قبل الاتصال.';

  @override
  String pqMarginBelowThresholdLabel(int pqBits) {
    return 'هامش ما بعد الكم: ~$pqBits بت Grover (< 80 بت — عرضة للبحث الكمي؛ استخدم مولد 256 بت)';
  }

  @override
  String pqMarginModerateLabel(int pqBits) {
    return 'هامش ما بعد الكم: ~$pqBits بت Grover (هامش متوسط 80–127 بت؛ يُوصى بـ >= 128 بت)';
  }

  @override
  String pqMarginQuantumSafeLabel(int pqBits) {
    return 'هامش ما بعد الكم: >= $pqBits بت Grover (أمان كمي 128+ بت)';
  }

  @override
  String errorServerObjectSwapDetected(String details) {
    return 'تنبيه أمني: تم اكتشاف تبديل كائنات من الخادم ($details). أعادت البوابة نصاً مشفراً مرتبطاً بحاوية أو مفتاح آخر. تم إيقاف التنزيل.';
  }

  @override
  String errorServerFakeCommitDetected(String details) {
    return 'تنبيه أمني: تم اكتشاف تثبيت Autonomi مزيف أو غير موثق ($details). فشل التحقق عبر P2P خارج النطاق.';
  }

  @override
  String errorServerRollbackDetected(String details) {
    return 'تنبيه أمني: تم اكتشاف تراجع في حالة الخادم ($details). تراجعت حقبة الحاوية عن آخر حالة موثقة لديك.';
  }

  @override
  String errorSubscriptionLapsedNaturalExpiry(String details) {
    return 'انتهى الاشتراك ($details). تم إيقاف الكتابة والقراءة عبر البوابة مؤقتاً، لكن حصة إنقاذ البيان السيادي البالغة 64 MiB لا تزال متاحة للاسترداد المجاني عبر Autonomi P2P.';
  }

  @override
  String get privacyProxyReadSectionTitle => 'توجيه التنزيلات وخصوصية عنوان IP';

  @override
  String get privacyProxyReadToggleTitle =>
      'قراءة عبر وكيل الخصوصية (توجيه تنزيلاتي عبر HTTPS للبوابة بدلاً من P2P المباشر)';

  @override
  String get privacyProxyReadToggleSubtitle =>
      'مفعّل افتراضياً في خزنة الويب ومعطّل على سطح المكتب والجوال (قراءة Autonomi P2P مباشرة بلا استهلاك نقل). يوجّه التنزيلات عبر HTTPS للبوابة لإخفاء عنوان IP عن أقران P2P؛ يُحتسب ضمن حد النقل السنوي 10x ولا ينطبق أبداً على روابط /s/ العامة.';

  @override
  String get privacyProxyReadActiveBadge =>
      'مثبّت (تم تخطي فحص P2P — وكيل الخصوصية نشط)';

  @override
  String get privacyProxyReadEnabledAnnouncement =>
      'تم تفعيل القراءة عبر وكيل الخصوصية. تمر التنزيلات عبر HTTPS للبوابة.';

  @override
  String get privacyProxyReadDisabledAnnouncement =>
      'تمت استعادة القراءة المباشرة عبر Autonomi P2P.';

  @override
  String get commitUnverifiedNoUdpLabel =>
      'مثبّت (غير متحقق منه — اتصال UDP P2P الصادر غير متاح)';

  @override
  String get bucketVersioningSectionTitle =>
      'إصدارات الحاوية والحماية من فدية التشفير';

  @override
  String get versioningModeUnversionedTitle => 'بدون إصدارات';

  @override
  String get versioningModeEconomicCoalescedTitle =>
      'إصدارات ما بعد التثبيت (EconomicCoalesced — تدمج الكتابات المتقاربة خلال نافذة الانتظار 15د–6س لتوفير الحصة)';

  @override
  String get versioningModeStrictS3Title =>
      'إصدارات فورية مقاومة لبرامج الفدية (StrictS3 — تحفظ كل كتابة مؤقتة ومثبتة فوراً)';

  @override
  String bucketVersioningUpdatedAnnouncement(String mode) {
    return 'تم تحديث وضع إصدارات الحاوية إلى $mode.';
  }

  @override
  String pendingAccountNoticesBannerText(int count) {
    return 'لديك $count إشعار(ات) قانونية أو خاصة بالحساب غير مقروءة.';
  }

  @override
  String get viewAccountNoticesButton => 'مراجعة الإشعارات';

  @override
  String get accountNoticesDialogTitle =>
      'إشعارات الحساب والإشعارات القانونية بدون بريد إلكتروني';

  @override
  String get dmcaCounterNoticeOpsecWarning =>
      'تحذير أمني (OpSec): تقديم إشعار مضاد بموجب 17 U.S.C. § 512(g)(3) يتطلب قانونياً الكشف عن اسمك القانوني الحقيقي وعنوانك الفعلي والموافقة على اختصاص المحاكم الفيدرالية. لا تقدّم إشعاراً مضاداً إذا كان إخفاء الهوية ضرورياً لسلامتك.';

  @override
  String get acknowledgeNoticeButton => 'تأكيد استلام الإشعار';

  @override
  String noticeAcknowledgedAnnouncement(String noticeId) {
    return 'تم تأكيد الإشعار $noticeId.';
  }

  @override
  String get subscriptionLapsedRescueBannerText =>
      'انتهت صلاحية الاشتراك — لا تزال بياناتك سليمة على شبكة Autonomi P2P. صدّر بيان الإحداثيات السيادي ضمن حصة الإنقاذ البالغة 64 MiB لتركيب استرداد P2P مجاني للقراءة فقط.';

  @override
  String get subscriptionLapsedRescueActionButton =>
      'انتهى الاشتراك — صدّر ملف .s3nomi-manifest.v3 السيادي وركّب استرداد P2P المجاني للقراءة فقط';

  @override
  String get dismissErrorTooltip => 'تجاهل';

  @override
  String get errorUpdateRollbackRejected =>
      'تنبيه أمني: تم رفض تحديث البرنامج لأن رقمه التسلسلي تراجع دون الحد الموثّق لجهازك.';

  @override
  String get errorUpdateSignatureInvalid =>
      'تنبيه أمني: فشل التحقق الإلزامي 2 من 2 لتوقيعي Ed25519 + FIPS 204 ML-DSA-65 على بيان تحديث البرنامج.';

  @override
  String get errorUpdateWitnessMismatch =>
      'تنبيه أمني: شاهد Autonomi ML-DSA-65 Pointer غير متطابق أو متشعب مقارنة ببيان HTTPS (احتمال تلاعب CDN).';

  @override
  String get errorUpdateArchiveTampered =>
      'تنبيه أمني: فشل أرشيف التحديث المؤقت أو الملف التنفيذي المستخرج في فحوصات التكامل أو المسارات الآمنة أو الروابط.';

  @override
  String get softwareUpdatesSectionTitle =>
      'تحديثات البرنامج وتوثيق الإصدار ما بعد الكمي';

  @override
  String compiledReleaseVersionSeqLabel(String version, String seq) {
    return 'الإصدار المترجم: v$version (التسلسل $seq)';
  }

  @override
  String releaseRootFingerprintLabel(String fingerprint) {
    return 'بصمة الجذر غير المتصل BLAKE3: $fingerprint';
  }

  @override
  String get updatesRequireUserConfirmationNote =>
      'موثّق بمفتاح جذر غير متصل 2 من 2 Ed25519 + FIPS 204 ML-DSA-65؛ لا يتم تثبيت أي تحديث تلقائياً دون تأكيدك الصريح.';

  @override
  String webOriginAttestedUpdateNotice(String version) {
    return 'يتم توثيق إصدارات المتصفح Web/WASM عند المصدر (v$version). راجع الأصول المنشورة عبر s3nomi-cli audit-web؛ التحديثات الثنائية الأصلية غير مستخدمة على الويب.';
  }

  @override
  String storeManagedUpdateNotice(String version) {
    return 'تُدار تحديثات التطبيق عبر متجر التطبيقات على جهازك (الإصدار المثبّت v$version). التحديثات الثنائية داخل التطبيق معطّلة في نسخ المتجر.';
  }

  @override
  String get checkForUpdatesButton => 'التحقق من التحديثات';

  @override
  String get checkingForUpdatesButton => 'جارٍ التحقق من التحديثات...';

  @override
  String updateUpToDateTitle(String version) {
    return 'محدّث بالكامل (v$version)';
  }

  @override
  String updateAvailableTitle(String version) {
    return 'يتوفر تحديث موثّق: v$version';
  }

  @override
  String updateManifestSeqLabel(String seq, String minSeq) {
    return 'تسلسل البيان: $seq (الحد الأدنى المسموح: $minSeq)';
  }

  @override
  String updateTargetBlake3Label(String targetName, String digest) {
    return 'بصمة الهدف $targetName BLAKE3: $digest';
  }

  @override
  String get updateWitnessVerifiedP2pBadge =>
      'شاهد Autonomi ML-DSA-65 Pointer: تم التحقق عبر P2P';

  @override
  String get updateWitnessUnverifiedNoUdpBadge =>
      'شاهد Autonomi ML-DSA-65 Pointer: غير متحقق (UDP P2P الصادر غير متاح)';

  @override
  String get updateWitnessSkippedPrivacyProxyBadge =>
      'شاهد Autonomi ML-DSA-65 Pointer: تم التخطي (وكيل الخصوصية نشط)';

  @override
  String get updateCurrentEpochRevokedBanner =>
      'تنبيه أمني: تم إلغاء حقبة هذا الإصدار المترجم في البيان الموقّع. قم بالترقية فوراً عبر مرآة موثّقة.';

  @override
  String updateManifestStaleWarningBanner(String mirrorUrl) {
    return 'بيان التحديث قديم (>90 يوماً) — تحقق من Codeberg ($mirrorUrl) ومرايا Autonomi خارج النطاق.';
  }

  @override
  String get updateManualConfirmInstallNote =>
      'راجع الإصدار الموثّق وبصمة BLAKE3 أعلاه قبل التثبيت يدوياً. لا يثبّت s3nomi التحديثات بصمت أبداً.';

  @override
  String get errorGuardianShareCorrupt =>
      'فشلت مصادقة MAC أو فك تشفير كبسولة S3G\\x01 لمشاركة الاسترداد الخاصة بالوصي.';

  @override
  String get errorGuardianSetMismatch =>
      'تنتمي مشاركات استرداد الأوصياء إلى مجموعات استرداد مختلفة أو تحتوي على معلمات غير متطابقة.';

  @override
  String get errorGuardianDuplicateShare =>
      'تم تقديم فهرس مكرر لمشاركة استرداد الوصي؛ يجب أن تكون كل بطاقة مشاركة فريدة.';

  @override
  String get errorGuardianInsufficientShares =>
      'لا توجد مشاركات استرداد أوصياء صالحة كافية للوصول إلى حد الاسترداد المطلوب.';

  @override
  String get errorProfileSecurityEpochDowngrade =>
      'تم إنشاء ملف تعريف الخزنة المحلي المختوم هذا بواسطة حقبة أمان أحدث من s3nomi. تم رفض الفتح على ملف تنفيذي أقدم لمنع هجمات الرجوع لإصدار أقدم — حدّث s3nomi لفتح القفل.';

  @override
  String get errorConnKitCanaryAlreadyExists =>
      'حاوية الخزنة هذه مهيأة بالفعل بمفتاح تشفير، ولا يحتوي ملف الإعداد المخصص للاتصال فقط (\"conn\") على مفتاح خزنة. افتحها باستخدام عبارة مرور الخزنة أو حزمة الاسترداد الكاملة أو بطاقات الأوصياء (2 من 3).';

  @override
  String get errorRecoveryKitBackupRequired =>
      'تم قفل عمليات الرفع حتى تحفظ وتؤكد حزمة الاسترداد الكاملة لمفتاح الخزنة الجديد هذا.';

  @override
  String get errorWeakLocalProfilePassphrase =>
      'عبارة فتح القفل المحلية ضعيفة جدًا (تُكسر أرقام PIN وكلمات المرور القصيرة بسرعة دون اتصال). أدخل 12 حرفًا على الأقل بإنتروبيا قوية أو أنشئ عبارة مرور متعددة الكلمات.';

  @override
  String get vaultPostureSectionTitle =>
      'وضع أمان الخزنة المحلي (دون سلسلة مفاتيح النظام)';

  @override
  String get vaultPostureSealedProfileTitle =>
      'ملف تعريف محلي مختوم (.s3nomi-profile.v3)';

  @override
  String get vaultPostureEphemeralTitle => 'مؤقت';

  @override
  String get localUnlockPassphraseLabel => 'عبارة فتح القفل المحلية';

  @override
  String get localUnlockPassphraseHint =>
      '12 حرفًا على الأقل (تجنب أرقام PIN من 4–6 أرقام)';

  @override
  String get saveSealedLocalProfileButton => 'ختم وحفظ الملف المحلي';

  @override
  String get unlockSealedLocalProfileButton => 'فتح الملف المختوم';

  @override
  String get deleteSealedLocalProfileButton => 'مسح الملف المحلي المختوم';

  @override
  String get importColdRecoveryKitButton => 'استيراد رمز الإعداد أو الحزمة';

  @override
  String get webSealedProfileOptInDisclosure =>
      'تحذير تخزين المتصفح: حفظ ملف تعريف مختوم في تخزين المتصفح يحمي الأسرار باستخدام Argon2id بسعة 64 MiB، لكن أي شخص ينسخ ملف تعريف المتصفح المحلي يمكنه محاولة كسر عبارة المرور دون اتصال. استخدم عبارة فتح قفل محلية عالية الإنتروبيا.';

  @override
  String get lowEntropyTabletPinWarning =>
      'تحذير السرقة المادية: يمكن كسر أرقام PIN المحلية منخفضة الإنتروبيا دون اتصال إذا سُرق هذا الجهاز اللوحي. أبقِ تدوير المفاتيح بنقرة واحدة للأجهزة المسروقة جاهزًا.';

  @override
  String get saveCompleteRecoveryKitGateTitle =>
      'احفظ حزمة الاسترداد الكاملة قبل الرفع';

  @override
  String get saveCompleteRecoveryKitGateBody =>
      'لم يحتوي ملف الاتصال المستورد (\"conn\") على مفتاح تشفير، لذلك أنشأ s3nomi مفتاح خزنة جديدًا بمقاس 256 بت في الذاكرة. قم بتنزيل حزمة الاسترداد الكاملة الآن — ستظل عمليات الرفع مقفلة حتى التأكيد.';

  @override
  String get downloadCompleteRecoveryKitButton => 'تنزيل .s3nomi-kit الكامل';

  @override
  String get confirmRecoveryKitSavedCheckbox =>
      'لقد حفظت حزمة الاسترداد الكاملة دون اتصال بالإنترنت';

  @override
  String get confirmAndUnlockUploadsButton =>
      'تأكيد النسخة الاحتياطية وفتح الرفع';

  @override
  String get offlineRecoveryUnlockMethodLabel => 'مصدر المفتاح دون اتصال';

  @override
  String get offlineRecoveryMethodPassphrase => 'عبارة المرور الرئيسية';

  @override
  String get offlineRecoveryMethodKit => 'حزمة الاسترداد أو رمز الإعداد';

  @override
  String get offlineRecoveryMethodSealedProfile =>
      'ملف مختوم (.s3nomi-profile.v3)';

  @override
  String get offlineRecoveryMethodGuardian => 'بطاقات وصي العائلة 2 من 3';

  @override
  String get pickColdRecoveryKitFileButton => 'اختيار ملف .s3nomi-kit';

  @override
  String get allowLowEntropyTabletPinSwitchLabel =>
      'السماح برمز PIN قصير لجهاز لوحي مخصص (مقاومة أقل للسرقة دون اتصال)';

  @override
  String get webSealedProfileOptInSwitchLabel =>
      'أقبل مخاطر سرقة ملف تعريف المتصفح — تفعيل الملف المحلي المختوم';

  @override
  String get postureGuardianSharesSectionTitle =>
      'بطاقات وصي العائلة 2 من 3 (.s3nomi-guardian)';

  @override
  String get pickColdGuardianSharesButton =>
      'اختيار ملفات حصص الوصي (.s3nomi-guardian)';

  @override
  String get coldGuardianSharesInputLabel =>
      'روابط URI لحصص الوصي أو حزمة JSON';

  @override
  String get coldGuardianSharesInputHint =>
      'الصق رمزي QR أو أكثر بصيغة A-Z2-7 (تُقبل الأوراق القديمة)';

  @override
  String get unlockWithGuardianSharesButton => 'فتح القفل بحصص الوصي';

  @override
  String get keylessOnboardingCardTitle =>
      'إعداد الخزينة السريع بدون مفاتيح وتدوير المفاتيح';

  @override
  String get keylessOnboardingCardSubtitle =>
      'اطلب خزينة جديدة، أو اقرن هذا الجهاز برمز ما بعد الكم من 12 حرفًا، أو طبّق مفتاح S3 مدوَّرًا دون كتابة 6 حقول يدويًا.';

  @override
  String get onboardingOptionScanQrTitle => 'مسح رمز QR للإقران';

  @override
  String get onboardingOptionImportKitTitle =>
      'لصق رمز الإعداد أو استيراد الحزمة';

  @override
  String get onboardingOptionPairCodeTitle => 'الإقران عبر رمز من 12 حرفًا';

  @override
  String get onboardingPickQrFileButton => 'تحميل ملف / SVG لرمز QR';

  @override
  String get pasteSetupTokenAndClearClipboardButton =>
      'لصق رمز الإعداد ومسح الحافظة';

  @override
  String get clipboardClearedAfterPasteNotice =>
      'تم استيراد رمز الإعداد إلى ذاكرة RAM ومسحه من حافظة النظام.';

  @override
  String get pairingRelayOriginLabel => 'أصل مرحّل الإقران';

  @override
  String get pairingRelayOriginHint => 'https://s3nomi.net';

  @override
  String get startPairingCodeButton => 'إنشاء رمز إقران من 12 حرفًا';

  @override
  String get cancelPairingCodeButton => 'إلغاء رمز الإقران';

  @override
  String pairingCodeInstructions(int seconds) {
    return 'أدخل رمز SLOT4-SAS4-PIN4 المكوّن من 12 حرفًا على شاشة s3nomi.net /welcome أو تدوير المفاتيح خلال $seconds ثانية. لا يغادر رمز PIN4 المحلي هذا الجهاز أبدًا.';
  }

  @override
  String pairingCodeCountdownLabel(int seconds) {
    return 'تنتهي الصلاحية خلال $seconds ث — بانتظار ختم X-Wing الهجين…';
  }

  @override
  String get checkPairingCodeNowButton => 'التحقق من حالة الإقران الآن';

  @override
  String visualVaultFingerprintLabel(String words) {
    return 'بصمة الخزينة والبناء: $words';
  }

  @override
  String get objectPathEncryptionModeTitle =>
      'وضع خصوصية مسارات الكائنات وأسماء الملفات';

  @override
  String get objectPathModeEncryptedSivLabel =>
      'مسارات مشفرة (SIV يحافظ على البادئة — الافتراضي)';

  @override
  String get objectPathModeEncryptedSivSubtitle =>
      'يشفّر أسماء المجلدات والملفات بشكل حتمي (base64url بدون امتدادات) مع الحفاظ على المجلدات الافتراضية و--require-opaque-keys.';

  @override
  String get objectPathModeCleartextLabel =>
      'مسارات بنص واضح (توافق مع أدوات S3 CLI الخارجية)';

  @override
  String get objectPathModeCleartextSubtitle =>
      'يبقي مفاتيح كائنات S3 قابلة للقراءة بواسطة أدوات AWS/rclone الخارجية (استخدم نمط المسار: addressing_style = path، force_path_style = true، -o s3.bucket-lookup=path). لا تضع أبدًا بيانات PII أو ePHI في أسماء الملفات النصية الواضحة.';

  @override
  String get rotationAppliedResealPrompt =>
      'تم تدوير بيانات اعتماد S3 مع الحفاظ على مفتاح الخزينة. أدخل عبارة فتح القفل المحلية لإعادة ختم .s3nomi-profile.v3 ذريًا.';

  @override
  String get resealProfileAfterRotationButton =>
      'إعادة ختم الملف الشخصي بالمفتاح المدوّر';

  @override
  String get errorPairingCodeInvalid =>
      'رمز الإقران المكوّن من 12 حرفًا غير صالح. أدخل المجموعات الثلاث المكوّنة من 4 أحرف لكل منها (مثال: K7M4-9R2W-T8X3).';

  @override
  String get errorPairingSasMismatch =>
      'فشل التحقق من الإقران (عدم تطابق SAS/PIN أو تلاعب بنص المرحّل المشفر). ألغِ وأنشئ رمزًا جديدًا من 12 حرفًا.';

  @override
  String get errorPairingSlotExpired =>
      'انتهت صلاحية رمز الإقران أو تم استهلاكه بالفعل (حد 120 ثانية). أنشئ رمزًا جديدًا من 12 حرفًا.';

  @override
  String get scanOnboardingQrCameraButton => 'مسح رمز QR بالكاميرا';

  @override
  String get errorCameraPermissionDenied =>
      'تم رفض الوصول إلى الكاميرا. فعّل إذن الكاميرا في إعدادات النظام، أو حمّل ملف صورة/SVG لرمز QR، أو الصق رمز الإعداد، أو أقرن عبر رمز مكوّن من 12 حرفًا.';

  @override
  String get errorCameraUnavailable =>
      'لا تتوفر كاميرا على هذا الجهاز أو أن سياسة المتصفح تمنع التقاط الكاميرا. حمّل ملف QR، أو الصق رمز الإعداد، أو أقرن عبر رمز مكوّن من 12 حرفًا.';

  @override
  String get recoverVaultWithFamilyButton => 'استرداد الخزينة مع العائلة';

  @override
  String get helpFamilyMemberRecoverButton =>
      'مساعدة أحد أفراد العائلة على الاسترداد';

  @override
  String get guardianRecoverySheetTitle => 'استرداد الخزينة عبر وصي العائلة';

  @override
  String get guardianRecoverySheetSubtitle =>
      'استعد الوصول عبر مكالمة هاتفية عن بُعد مع مساعدي العائلة (دون سفر ودون كشف المفاتيح على أجهزة المساعدين) أو امسح بطاقتي أمان دون اتصال.';

  @override
  String get guardianWorkflowPhoneCallTab => 'مكالمة مع العائلة';

  @override
  String get guardianWorkflowOfflineScanTab => 'مسح بطاقتي أمان';

  @override
  String get guardianWorkflowHelperSendTab => 'مساعدة فرد من العائلة';

  @override
  String get guardianPhoneCallStep1Helper =>
      'اختياري: امسح أو حمّل بطاقة أمان الثلاجة المطبوعة رقم #1 أولًا حتى لا تحتاج إلا لمساعد عائلي واحد على الهاتف.';

  @override
  String guardianQuorumProgressReadyBadge(
    int collected,
    int required,
    String setCode,
  ) {
    return '$collected من $required حصص جاهزة ✓ (المجموعة $setCode)';
  }

  @override
  String guardianSecondRescueCodePrompt(
    int collected,
    int required,
    String setCode,
  ) {
    return 'تم استلام $collected من $required حصص ✓ (المجموعة $setCode) — اقرأ رمز الإنقاذ التالي للمساعد التالي:';
  }

  @override
  String get guardianScanSafetyCardCameraButton => 'مسح بطاقة الأمان بالكاميرا';

  @override
  String get guardianLoadSafetyCardFileButton =>
      'تحميل ملف بطاقة الأمان (.s3nomi-guardian / SVG)';

  @override
  String get guardianManualShareUriLabel => 'أو الصق رابط URI لبطاقة الأمان';

  @override
  String get guardianManualShareUriHint =>
      'ABCD2345... (تُقبل روابط URI القديمة)';

  @override
  String get guardianStageShareButton => 'إضافة بطاقة أمان';

  @override
  String get guardianClearStagedSharesButton => 'إعادة ضبط البطاقات الممسوحة';

  @override
  String get guardianGetRescueCodeButton => 'الحصول على رمز إنقاذ من 12 حرفًا';

  @override
  String guardianPhoneCallCodeInstructions(int seconds) {
    return 'اقرأ هذا الرمز المكوّن من 12 حرفًا لمساعد العائلة خلال $seconds ثانية. يرسل جهازه حصته المشفرة فقط — لا يدخل مفتاح خزينتك ذاكرة جهازه أبدًا.';
  }

  @override
  String guardianOfflineScanInstructions(int threshold) {
    return 'إنقاذ دون اتصال بنسبة 100%: امسح أو اختر $threshold بطاقات أمان من نفس المجموعة (#XXXX) لإعادة بناء خزينتك في ذاكرة RAM المحلية.';
  }

  @override
  String get guardianOfflineManifestToggleTitle =>
      'إنقاذ بيان P2P من Autonomi دون اتصال (البوابة غير متصلة)';

  @override
  String get guardianOfflineManifestToggleSubtitle =>
      'ركّب ملف .s3nomi-manifest.v3 مرفقًا ومختومًا بمفتاح K_rec مباشرة في الاسترداد P2P خارج النطاق للقراءة فقط دون الاتصال ببوابة s3nomi.';

  @override
  String get guardianHelperSelectHeldShareLabel => 'اختر حصة عائلية محفوظة';

  @override
  String get guardianHelperNoHeldSharesHint =>
      'لا توجد حصص عائلية محفوظة بعد — اختر ملف .s3nomi-guardian أدناه أو أضف حصصًا في الإعدادات ← الحصص العائلية المحفوظة.';

  @override
  String get guardianHelperPickOneOffShareButton =>
      'اختيار ملف .s3nomi-guardian';

  @override
  String get guardianHelperPairingCodeLabel =>
      'رمز الإنقاذ المكوّن من 12 حرفًا لفرد العائلة';

  @override
  String get guardianHelperPairingCodeHint => 'K7M4-9R2W-T8X3';

  @override
  String get guardianHelperSendShareButton =>
      'التحقق من SAS وإرسال الحصة المشفرة';

  @override
  String get guardianHelperShareSentSuccess =>
      'تم ختم حصة الوصي المشفرة عبر X-Wing وإرسالها! لم تلمس أي مفاتيح خزينة عائلية هذا الجهاز.';

  @override
  String get stolenDeviceRotationBannerTitle => 'هل سُرق جهازك القديم؟';

  @override
  String get stolenDeviceRotationBannerBody =>
      'عطّل بيانات اعتماد S3 لجهازك القديم على البوابة بنقرة واحدة مع إبقاء مفتاح الخزينة سليمًا، ثم أنشئ شبكة أمان عائلية جديدة 2 من 3 لإبطال أي بطاقة ثلاجة مسروقة.';

  @override
  String get deactivateStolenDeviceButton => 'تعطيل وصول الجهاز القديم';

  @override
  String get stolenDeviceRotatedSupersedePrompt =>
      'تم تعطيل وصول S3 للجهاز القديم! أعد ختم ملفك المحلي إذا طُلب منك، وأنشئ شبكة أمان عائلية جديدة 2 من 3 الآن لإبطال بطاقاتك القديمة.';

  @override
  String get mintSupersedingGuardianSetButton => 'إنشاء شبكة أمان جديدة 2 من 3';

  @override
  String get familySafetyNetSectionTitle =>
      'شبكة الأمان العائلية (استرداد Shamir بدون وصاية)';

  @override
  String get familySafetyNetSectionSubtitle =>
      'قسّم كبسولة استرداد مشفرة عبر 2 من 3 (إعداد الأجداد) أو حتى 5 بطاقات. لا تكشف أي بطاقة بمفردها اسم حسابك أو الحاوية أو المفاتيح.';

  @override
  String get setUpFamilySafetyNetButton =>
      'إعداد شبكة الأمان العائلية (2 من 3)';

  @override
  String get guardianWizardTitle => 'إعداد شبكة الأمان العائلية';

  @override
  String get guardianQuorumPresetLabel =>
      'نصاب الاسترداد (البطاقات المطلوبة من الإجمالي)';

  @override
  String get guardianQuorumPresetGrandparent2of3 =>
      '2 من 3 بطاقات — إعداد الأجداد (موصى به)';

  @override
  String guardianQuorumPresetOption(int threshold, int total) {
    return '$threshold من $total بطاقات';
  }

  @override
  String get guardianIncludeManifestToggleTitle =>
      'إرفاق لقطة بيان P2P مشفرة (.s3nomi-guardian-kit)';

  @override
  String get guardianIncludeManifestToggleSubtitle =>
      'يختم إحداثيات DataMap الحالية على Autonomi برقم غير مكرر جديد تحت K_rec حتى تتمكن العائلة من استرداد الملفات مباشرة من Autonomi حتى لو كانت البوابة غير متصلة.';

  @override
  String get guardianMintCardsButton => 'إنشاء بطاقات الأمان العائلية';

  @override
  String guardianMintedSetHeader(String setBadge, int threshold, int total) {
    return 'شبكة الأمان العائلية جاهزة — المجموعة $setBadge ($threshold من $total)';
  }

  @override
  String get guardianShare1FridgeRoleTitle =>
      'البطاقة #1 — بطاقة أمان الثلاجة / الملف (SVG قابلة للطباعة 21:1)';

  @override
  String get guardianShare1FridgeRoleSubtitle =>
      'اطبعها واحفظها في المنزل. لا تحتوي على أي أسماء حسابات أو حاويات أو مفاتيح مقروءة — آمنة أمام الزوار العابرين.';

  @override
  String get guardianShare2PrimaryHelperTitle =>
      'البطاقة #2 — المساعد العائلي الرئيسي (حفيد / قريب)';

  @override
  String get guardianShare3BackupHelperTitle =>
      'البطاقة #3 — المساعد الاحتياطي / وثائق التركة';

  @override
  String guardianShareExtraHelperTitle(int index) {
    return 'البطاقة #$index — مساعد عائلي إضافي';
  }

  @override
  String get guardianExportPrintableFridgeSvgButton =>
      'حفظ ورقة أمان الثلاجة القابلة للطباعة (.svg)';

  @override
  String get guardianPlainMatrixToggleTitle =>
      'لوحة جدارية / مصفوفة بسيطة (.svg)';

  @override
  String get guardianPlainMatrixToggleSubtitle =>
      'تصدّر ورقة مصفوفة QR غير موسومة بالأسود على الأبيض دون عناوين أو تسميات أو معرّفات للتطبيق (وتظل قابلة للمسح داخل التطبيق).';

  @override
  String get guardianExportPlainMatrixSvgButton =>
      'حفظ ورقة QR بالمصفوفة البسيطة (.svg)';

  @override
  String guardianExportHelperShareFileButton(int index) {
    return 'تصدير ملف البطاقة #$index';
  }

  @override
  String guardianPreviewShareQrButton(int index) {
    return 'عرض رمز QR للبطاقة #$index';
  }

  @override
  String get familySharesHeldSectionTitle => 'حصص عائلية محفوظة للأقارب';

  @override
  String get familySharesHeldSectionSubtitle =>
      'احفظ بطاقات .s3nomi-guardian المبهمة لأفراد العائلة في تخزين محلي بصلاحية 0600 موسومة باللقب والمجموعة #XXXX فقط.';

  @override
  String get heldGuardianNicknameLabel => 'لقب القريب (مثل الجدة روز)';

  @override
  String get importHeldGuardianShareButton =>
      'حفظ بطاقة .s3nomi-guardian للقريب';

  @override
  String heldGuardianShareCardSubtitle(
    String setBadge,
    int shareIndex,
    int total,
    int threshold,
  ) {
    return 'المجموعة $setBadge • البطاقة #$shareIndex من $total ($threshold من $total)';
  }

  @override
  String get nonPersistentAclVolumeWarning =>
      'تم الحفظ على وحدة تخزين FAT32/exFAT لا تطبق أذونات مستخدمي نظام التشغيل (ACL). احتفظ بوسيط التخزين القابل للإزالة في مكان آمن مادياً.';

  @override
  String get settingsCategoryAppearance => 'المظهر';

  @override
  String get settingsCategoryStorage => 'التخزين';

  @override
  String get settingsCategorySecurity => 'الأمان';

  @override
  String get settingsCategoryRecovery => 'الاسترداد';

  @override
  String get settingsCategoryDiagnostics => 'التشخيص';

  @override
  String get connectionTabSignIn => 'تسجيل الدخول';

  @override
  String get connectionTabAdvanced => 'متقدم';

  @override
  String get connectionTabRecovery => 'الاسترداد';

  @override
  String get connectionTabSharedLink => 'رابط مشترك';

  @override
  String get advancedGatewayCredentialsTitle => 'البوابة وبيانات الاعتماد';

  @override
  String get advancedVaultPassphraseTitle => 'عبارة مرور الخزنة والتشفير';

  @override
  String get importGuardianClaimButton => 'استيراد مطالبة الحارس';

  @override
  String get shareableUploadPromptTitle =>
      'هل تريد جعل هذا الرفع قابلاً للمشاركة؟';

  @override
  String get shareableUploadPromptMessage =>
      'يتم تثبيت عمليات الرفع القابلة للمشاركة الفورية بشكل مستقل بالحد الأدنى لحصة المزامنة البالغ 18 ميجابايت لكل ملف صغير. يجمع الرفع السريع القياسي الملفات كالمعتاد، ويمكن إعادة رفع أي ملف للمشاركة لاحقاً من قائمته.';

  @override
  String get shareableUploadRememberChoiceLabel => 'تذكر اختياري';

  @override
  String get shareableUploadMakeShareableButton => 'اجعله قابلاً للمشاركة';

  @override
  String get shareableUploadStandardFastButton => 'رفع قياسي';

  @override
  String get shareableUploadPreferenceSectionTitle =>
      'تفضيل الرفع القابل للمشاركة';

  @override
  String get shareableUploadPreferenceSectionSubtitle =>
      'اختر كيف يتعامل الوضع السريع مع الملفات الأصغر من 18 ميجابايت عند تفعيل مشاركة الروابط لحسابك. وضع المزامنة والملفات الأكبر من 18 ميجابايت تُرفع دائماً قابلة للمشاركة.';

  @override
  String get shareableUploadPrefAskLabel => 'اسأل في كل مرة';

  @override
  String get shareableUploadPrefAlwaysLabel => 'اجعلها دائماً قابلة للمشاركة';

  @override
  String get shareableUploadPrefNeverLabel => 'رفع سريع قياسي';

  @override
  String get reuploadForShareDialogTitle => 'إعادة رفع الملف للمشاركة؟';

  @override
  String reuploadForShareDialogMessage(String fileName, String estimatedSize) {
    return 'تم رفع $fileName في وضع مجمّع أو مؤقت ويجب إعادة رفعه ككائن مستقل مثبت قبل إنشاء رابط مشاركة. ستستهلك إعادة الرفع من حصة الرفع (يُقدّر بـ $estimatedSize على الأقل).';
  }

  @override
  String get reuploadForShareConfirmButton => 'إعادة الرفع والمشاركة';

  @override
  String reuploadForShareProgressTitle(String fileName) {
    return 'جارٍ إعادة رفع $fileName بشكل مستقل…';
  }

  @override
  String reuploadForShareFailedSnackbar(String error) {
    return 'فشلت إعادة رفع الملف للمشاركة: $error';
  }

  @override
  String get initialProfileSealPromptTitle =>
      'احفظ الملف المحلي المشفّر قبل المتابعة';

  @override
  String get initialProfileSealPromptDescription =>
      'عيّن عبارة فتح محلية لختم بيانات الاعتماد المستوردة في .s3nomi-profile.v3 على هذا الجهاز حتى لا تُمحى عند إغلاق s3nomi.';

  @override
  String get initialProfileSealConfirmButton => 'ختم الملف المحلي والمتابعة';

  @override
  String get initialProfileSealSkipButton =>
      'المتابعة دون حفظ (في الذاكرة فقط)';

  @override
  String get installVerifiedApkUpdateButton =>
      'تنزيل وتثبيت APK المُتحقَّق منه';

  @override
  String get installingVerifiedApkUpdateButton =>
      'جارٍ التحقّق من APK وتجهيزه…';

  @override
  String get apkUpdatePermissionRequiredNotice =>
      'فعِّل خيار \"تثبيت التطبيقات غير المعروفة\" لتطبيق s3nomi في إعدادات Android لتثبيت التحديثات المُتحقَّق منها مباشرةً.';

  @override
  String apkUpdatePromptLaunchedNotice(String version) {
    return 'تم تجهيز التحديث المُتحقَّق منه $version. أكِّد نافذة نظام Android لإكمال التحديث.';
  }

  @override
  String get apkUpdateInstallCancelledNotice => 'تم إلغاء تثبيت تحديث Android.';

  @override
  String apkUpdateInstallFailedBanner(String details) {
    return 'فشل مثبّت تحديثات Android: $details';
  }

  @override
  String get onboardingTokenInputHint => 'الصق رمز الإعداد أو بيانات الاسترداد';

  @override
  String get recoveryKitPlaintextKeyNotice =>
      'يخزن ملف حزمة الاسترداد هذا مفتاح الخزنة غير المشفر مباشرةً على القرص. يمكن لأي شخص يملك هذا الملف فتح خزنتك دون عبارة مرور — احتفظ به دون اتصال أو مشفرًا، ولا تخلطه مع إعداد عبارة المرور على الخزنة نفسها.';

  @override
  String get connVaultPassphraseSetupTitle => 'أدخل عبارة مرور الخزنة';

  @override
  String get connVaultPassphraseSetupNewTitle => 'أنشئ عبارة مرور للخزنة';

  @override
  String connVaultPassphraseSetupBody(String bucket, String endpoint) {
    return 'تم استيراد تفاصيل الاتصال للحاوية $bucket ($endpoint). أدخل عبارة مرور الخزنة لفتح هذه الخزنة الموجودة.';
  }

  @override
  String connVaultPassphraseSetupNewBody(String bucket, String endpoint) {
    return 'تم استيراد تفاصيل الاتصال للحاوية $bucket ($endpoint). هذه الخزنة فارغة — اختر عبارة مرور قوية وأكدها لتهيئة خزنتك.';
  }

  @override
  String get connVaultPassphraseProbingLabel =>
      'جارٍ التحقق مما إذا كانت هذه الخزنة جديدة أم مهيأة مسبقًا...';

  @override
  String get connVaultPassphraseProbeOfflineNotice =>
      'تعذر التحقق من حالة الخزنة الآن. أدخل عبارة المرور وسنتحقق عند الاتصال.';

  @override
  String get connVaultInitializeSubmitButton => 'تهيئة الخزنة وفتحها';

  @override
  String get connVaultUnlockSubmitButton => 'فتح الخزنة';

  @override
  String get connVaultCancelButton => 'إلغاء / تغيير الحساب';

  @override
  String get wipeSealedProfileDialogTitle =>
      'هل تريد مسح الملف المحلي المختوم؟';

  @override
  String get wipeSealedProfileDialogBody =>
      'يؤدي هذا إلى الكتابة فوق الملف المحلي المختوم (.s3nomi-profile.v3) وحذفه نهائيًا من هذا الجهاز. تبقى بيانات خزنتك البعيدة دون مساس، لكنك ستحتاج إلى عبارة مرور الخزنة وتفاصيل اتصال S3 (أو حزمة الاسترداد الكاملة / بطاقات الأوصياء 2 من 3) لتسجيل الدخول مجددًا.';

  @override
  String get wipeSealedProfileCancelButton => 'إلغاء';

  @override
  String get wipeSealedProfileConfirmButton => 'مسح الملف المحلي';

  @override
  String get wipeSealedProfileSuccessMessage =>
      'تم مسح الملف المحلي المختوم (.s3nomi-profile.v3) وإزالته بأمان من هذا الجهاز.';

  @override
  String get wipeSealedProfileAlreadyCleanMessage =>
      'لم يكن هناك أي ملف محلي مختوم على هذا الجهاز — التخزين المحلي نظيف بالفعل.';

  @override
  String wipeSealedProfileFailedMessage(String details) {
    return 'تعذر مسح الملف المحلي المختوم: $details';
  }

  @override
  String get offlineCiphertextModeDialogTitle =>
      'هل تريد تفعيل وضع النص المشفر؟';

  @override
  String get offlineCiphertextModeDialogBody =>
      'يتخطى وضع النص المشفر عملية فك التشفير وسيجعل ملفات الخزنة المشفرة غير قابلة للقراءة داخل التطبيق. لا يمكن تنزيل الملفات إلا كنص مشفر خام، ولا يمكن فتح بيانات .s3nomi-manifest.v3 المشفرة دون مفاتيح فك القفل — تعمل فقط ملفات الإحداثيات .ndjson غير المشفرة في وضع النص المشفر.';

  @override
  String get offlineCiphertextModeCancelButton => 'إبقاء فك التشفير مفعلاً';

  @override
  String get offlineCiphertextModeConfirmButton => 'تفعيل وضع النص المشفر';

  @override
  String get offlineAutodetectedCardBadge =>
      'تم العثور على ملفات استرداد محفوظة على هذا الجهاز';

  @override
  String get offlineAutodetectedTitle => 'تم اكتشاف ملفات استرداد محفوظة';

  @override
  String get offlineAutodetectedBody =>
      'عثرنا على ملف أو أكثر للاسترداد محفوظ على هذا الجهاز. استخدمه للاسترداد السريع دون اتصال، أو انتقل إلى الاسترداد المتقدم لاختيار الملفات يدويًا.';

  @override
  String get offlineAutodetectedManifestSection => 'ملف البيان المكتشف';

  @override
  String get offlineAutodetectedCredentialSection => 'مفتاح الفتح المكتشف';

  @override
  String get offlineAutodetectedSealedProfileLabel =>
      'الملف المحلي المختوم (.s3nomi-profile.v3)';

  @override
  String get offlineAutodetectedUseFilesButton => 'استخدام الملفات المكتشفة';

  @override
  String get offlineAutodetectedAdvancedButton => 'الاسترداد المتقدم';

  @override
  String get offlineAutodetectedBackButton =>
      'استخدام الملفات المحلية المكتشفة';

  @override
  String get qrScannerAlignPrompt => 'وجّه رمز QR داخل الإطار';

  @override
  String get qrScannerCancelSemantic => 'إلغاء مسح رمز QR';

  @override
  String get qrScannerFlashOffLabel => 'إيقاف الفلاش';

  @override
  String get qrScannerFlashOnLabel => 'تشغيل الفلاش';

  @override
  String get qrScannerTurnFlashOnSemantic => 'تشغيل ضوء الفلاش';

  @override
  String get qrScannerTurnFlashOffSemantic => 'إيقاف ضوء الفلاش';

  @override
  String get connSaveProfileSwitchTitle => 'حفظ الملف الشخصي';

  @override
  String get connSaveProfileSwitchSubtitle =>
      'يُشفّر ويحفظ ملفًا محليًا مختومًا (.s3nomi-profile.v3) على هذا الجهاز باستخدام عبارة مرور الخزنة.';

  @override
  String get connEphemeralModeActiveSubtitle =>
      'مؤقت (RAM فقط): لا يُحفظ أي ملف محلي. تُمسح المفاتيح وبيانات الاعتماد عند القفل أو الإغلاق.';

  @override
  String get connEphemeralWarnDialogTitle => 'التبديل إلى الوضع المؤقت؟';

  @override
  String get connEphemeralWarnDialogBody =>
      'لن يُحفظ أي ملف محلي على هذا الجهاز. ستبقى بيانات الاعتماد ومفتاح الخزنة في الذاكرة المؤقتة (RAM) فقط وتُمسح عند قفل التطبيق أو إغلاقه. في المرة القادمة ستحتاج إلى رمز QR أو رمز الإعداد (أو بيانات اعتماد S3) وعبارة مرور الخزنة لتسجيل الدخول مجددًا.';

  @override
  String get connEphemeralWarnCancelButton => 'إبقاء حفظ الملف الشخصي';

  @override
  String get connEphemeralWarnConfirmButton => 'استخدام الوضع المؤقت';

  @override
  String get activeVaultSessionTitle => 'جلسة خزنة نشطة';

  @override
  String get activeManifestRecoverySessionSubtitle =>
      'استرداد البيان دون اتصال نشط الآن. يمكنك ختم ملف محلي لفتح أسرع مستقبلاً أو الخروج من الاسترداد.';

  @override
  String get scheduledMaintenanceBannerTitle => 'صيانة مجدولة';

  @override
  String scheduledMaintenanceWindowRange(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return 'الفترة المجدولة (UTC/Zulu): $startsAtZulu – $endsAtZulu';
  }

  @override
  String get scheduledMaintenanceBackupReminder =>
      'احتفظ بنسخة احتياطية من بيانات إحداثيات الحزمة (‎.s3nomi-manifest.v3 / .ndjson) في مكان آمن دون اتصال لتبقى ملفاتك قابلة للاسترداد من Autonomi P2P أثناء توقف البوابة.';

  @override
  String get scheduledMaintenancePersistentNote =>
      'يبقى هذا الإشعار ظاهرًا حتى يؤكد الخادم انتهاء الصيانة.';

  @override
  String get scheduledMaintenanceBackupManifestButton => 'نسخ البيان احتياطيًا';

  @override
  String scheduledMaintenanceBannerSemanticLabel(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return 'تنبيه صيانة مجدولة، من $startsAtZulu إلى $endsAtZulu بتوقيت UTC/Zulu. انسخ بيانات الحزمة احتياطيًا في مكان آمن دون اتصال. نشط حتى يؤكد الخادم انتهاء الصيانة.';
  }

  @override
  String get datamapEncryptionSectionTitle => 'تشفير DataMap للحاوية';

  @override
  String get datamapEncryptionTenantSealedTitle =>
      'مختوم لدى العميل بتشفير هجين لما بعد الكم (s3dm1:)';

  @override
  String get datamapEncryptionTenantSealedSubtitle =>
      'تُختم خرائط DataMap محليًا بمفتاح المستأجر X25519 + ML-KEM-768. لا تستطيع البوابة قراءة الخرائط المؤكدة أثناء التخزين أو عند القراءة عبر الوكيل.';

  @override
  String datamapEncryptionFingerprintLabel(String fingerprint) {
    return 'بصمة مفتاح DataMap: $fingerprint';
  }

  @override
  String get datamapEncryptionGatewayInteropTitle =>
      'وضع توافق البوابة (غير مختوم)';

  @override
  String get datamapEncryptionGatewayInteropSubtitle =>
      'تبقى خرائط DataMap غير مختومة على البوابة حتى تتمكن عملاء S3 الخارجية (rclone وrestic وkopia) من قراءة الكائنات المؤكدة عبر GetObject. تبقى بيانات الملفات مشفرة لدى العميل.';

  @override
  String get datamapEncryptionUnconfiguredSubtitle =>
      'لم تتم مزامنة سياسة DataMap للحاوية بعد. تقوم عمليات الرفع بالمفتاح بتسجيل الختم الهجين تلقائيًا (s3dm1:).';

  @override
  String get datamapEncryptionUnkeyedSubtitle =>
      'افتح عبارة مرور الخزنة أو حزمة الاسترداد لتفعيل خرائط DataMap المختومة لدى العميل (s3dm1:).';
}
