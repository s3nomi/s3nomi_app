// ignore_for_file: deprecated_member_use

// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Hindi (`hi`).
class AppLocalizationsHi extends AppLocalizations {
  AppLocalizationsHi([String locale = 'hi']) : super(locale);

  @override
  String get appTitle => 's3nomi शून्य-ज्ञान क्लाइंट';

  @override
  String get appBarTitle => 's3nomi';

  @override
  String get componentDisplayNoticeTitle => 'घटक प्रदर्शन सूचना';

  @override
  String get componentErrorSemanticLabel =>
      'एप्लिकेशन में त्रुटि हुई। घटक सुरक्षित रूप से पुनर्स्थापित हो गया है।';

  @override
  String get devnetStatusSemantic => 'Autonomi डेवनेट स्थिति: सक्रिय';

  @override
  String get devnetActiveBadge => 'Autonomi डेवनेट सक्रिय';

  @override
  String get devnetActiveShortBadge => 'डेवनेट सक्रिय';

  @override
  String get settingsTooltip => 'सेटिंग्स और रूप-रंग';

  @override
  String get desktopNavRailSemantic => 'डेस्कटॉप नेविगेशन रेल';

  @override
  String get navConnectionShort => 'कनेक्शन';

  @override
  String get navConnectionVault => 'कनेक्शन और वॉल्ट';

  @override
  String get navVaultShort => 'वॉल्ट';

  @override
  String get navBucketsShort => 'बकेट';

  @override
  String get navStorageShort => 'स्टोरेज';

  @override
  String get navStorageExplorer => 'स्टोरेज एक्सप्लोरर';

  @override
  String navigatedToAnnouncement(String destination) {
    return '$destination पर पहुँचे';
  }

  @override
  String switchedToBucketAnnouncement(String bucket) {
    return 'बकेट $bucket पर स्विच किया गया';
  }

  @override
  String get addNewBucketTooltip => 'नया बकेट जोड़ें';

  @override
  String deleteBucketTooltip(String bucket) {
    return 'बकेट $bucket हटाएँ';
  }

  @override
  String get addStorageBucketTitle => 'स्टोरेज बकेट जोड़ें';

  @override
  String get lazyBucketProvisioningHint =>
      'पहला ऑब्जेक्ट अपलोड होने पर s3nomi पर बकेट स्वतः तैयार हो जाते हैं।';

  @override
  String get bucketNameLabel => 'बकेट का नाम';

  @override
  String get bucketNameHint => 'उदा. archive-vault';

  @override
  String get cancelUpper => 'रद्द करें';

  @override
  String get addUpper => 'जोड़ें';

  @override
  String get deleteUpper => 'हटाएँ';

  @override
  String bucketAlreadyExistsError(String bucket) {
    return 'बकेट \"$bucket\" पहले से मौजूद है';
  }

  @override
  String bucketAddedSnackbar(String bucket) {
    return 'बकेट \"$bucket\" जोड़ा गया';
  }

  @override
  String bucketAddedAnnouncement(String bucket) {
    return 'बकेट $bucket जोड़ा गया';
  }

  @override
  String deleteBucketTitle(String bucket) {
    return 'बकेट $bucket हटाएँ?';
  }

  @override
  String deleteBucketConfirmMessage(String bucket) {
    return 'क्या आप वाकई बकेट \"$bucket\" और उसके सभी ऑब्जेक्ट हटाना चाहते हैं?';
  }

  @override
  String bucketDeletedSnackbar(String bucket) {
    return 'बकेट \"$bucket\" हटा दिया गया';
  }

  @override
  String bucketDeletedAnnouncement(String bucket) {
    return 'बकेट $bucket हटा दिया गया';
  }

  @override
  String bucketDeleteGatewayFailedSnackbar(String bucket) {
    return 'गेटवे पर बकेट \"$bucket\" हटाने में विफल';
  }

  @override
  String bucketDeleteGatewayFailedAnnouncement(String bucket) {
    return 'गेटवे पर बकेट $bucket हटाने में विफल';
  }

  @override
  String bucketDeleteFailedWithReasonSnackbar(String bucket, String error) {
    return 'बकेट \"$bucket\" हटाने में विफल: $error';
  }

  @override
  String bucketDeleteFailedWithReasonAnnouncement(String bucket, String error) {
    return 'बकेट $bucket हटाने में विफल: $error';
  }

  @override
  String get dismissSettingsBarrierLabel => 'सेटिंग्स बंद करें';

  @override
  String get settingsAndAppearanceTitle => 'सेटिंग्स और रूप-रंग';

  @override
  String get startingLocalServerAnnouncement =>
      'स्थानीय s3nomi डेमन शुरू किया जा रहा है, उपयोगकर्ता और वॉल्ट सेट हो रहे हैं...';

  @override
  String localServerSetupSuccessStatus(
    String message,
    String tenant,
    String bucket,
  ) {
    return '$message। उपयोगकर्ता \"$tenant\" और वॉल्ट \"$bucket\" का सेटअप पूर्ण हुआ। विवरण स्वतः भर दिए गए हैं।';
  }

  @override
  String localServerSetupSuccessAnnouncement(
    String tenant,
    String bucket,
    String endpoint,
  ) {
    return '$endpoint पर उपयोगकर्ता $tenant और वॉल्ट $bucket तैयार किए गए। फ़ॉर्म विवरण स्वतः भर दिए गए हैं।';
  }

  @override
  String startLocalServerFailed(String error) {
    return 'स्थानीय s3nomi सर्वर शुरू करने में विफल: $error';
  }

  @override
  String invalidEndpointConfig(String error) {
    return 'अमान्य एंडपॉइंट कॉन्फ़िगरेशन: $error';
  }

  @override
  String invalidBucketConfig(String error) {
    return 'अमान्य बकेट कॉन्फ़िगरेशन: $error';
  }

  @override
  String invalidTenantConfig(String error) {
    return 'अमान्य टेनेंट कॉन्फ़िगरेशन: $error';
  }

  @override
  String get missingAwsCredentialsError =>
      'कनेक्शन विफल: AWS एक्सेस कुंजी आईडी और गुप्त एक्सेस कुंजी आवश्यक हैं।';

  @override
  String get missingPassphraseError =>
      'शून्य-ज्ञान एन्क्रिप्शन और डिक्रिप्शन के लिए वॉल्ट पासफ़्रेज़ आवश्यक है।';

  @override
  String connectingToGatewayAnnouncement(String endpoint) {
    return '$endpoint पर s3nomi गेटवे से कनेक्ट हो रहा है...';
  }

  @override
  String gatewayErrorStatus(String message) {
    return 'गेटवे त्रुटि: $message';
  }

  @override
  String connectionFailedStatus(String error) {
    return 'कनेक्शन विफल: $error';
  }

  @override
  String get zeroKnowledgeShieldIconSemantic =>
      'शून्य-ज्ञान सुरक्षा शील्ड आइकन';

  @override
  String get connectionHeaderTitle => 's3nomi शून्य-ज्ञान वॉल्ट';

  @override
  String get connectionHeaderSubtitle =>
      'विकेंद्रीकृत Autonomi गेटवे क्लाइंट और क्लाइंट-साइड एन्क्रिप्शन';

  @override
  String get endpointUrlSemantic => 's3nomi गेटवे एंडपॉइंट URL इनपुट';

  @override
  String get endpointUrlLabel => 's3nomi गेटवे एंडपॉइंट URL';

  @override
  String get insecureEndpointWarning =>
      'रिमोट असुरक्षित HTTP एंडपॉइंट अवरुद्ध किया गया। क्रेडेंशियल सुरक्षित रखने के लिए HTTPS (या लूपबैक http://127.0.0.1, http://[::1], या http://localhost) का उपयोग करें।';

  @override
  String get insecureEndpointRejectedError =>
      'कनेक्शन अवरुद्ध: गेटवे एंडपॉइंट सुरक्षित नहीं है (खुले टेक्स्ट में क्रेडेंशियल रिसाव रोकने के लिए HTTPS या लूपबैक आवश्यक है)।';

  @override
  String get tenantIdSemantic => 'टेनेंट पहचानकर्ता इनपुट';

  @override
  String get tenantIdLabel => 'टेनेंट आईडी';

  @override
  String get defaultBucketSemantic => 'डिफ़ॉल्ट बकेट नाम इनपुट';

  @override
  String get defaultBucketLabel => 'डिफ़ॉल्ट बकेट';

  @override
  String get awsAccessKeySemantic => 'AWS एक्सेस कुंजी आईडी इनपुट';

  @override
  String get awsAccessKeyLabel => 'AWS एक्सेस कुंजी आईडी';

  @override
  String get awsSecretKeySemantic => 'AWS गुप्त एक्सेस कुंजी इनपुट';

  @override
  String get awsSecretKeyLabel => 'AWS गुप्त एक्सेस कुंजी';

  @override
  String get masterPassphraseSemantic =>
      'शून्य-ज्ञान एन्क्रिप्शन के लिए क्लाइंट-साइड मास्टर पासफ़्रेज़ इनपुट';

  @override
  String get masterPassphraseLabel =>
      'क्लाइंट-साइड मास्टर पासफ़्रेज़ (शून्य-ज्ञान)';

  @override
  String get masterPassphraseHelper =>
      'अपलोड से पहले मेमोरी में ChaCha20-Poly1305 एन्क्रिप्शन हेतु उपयोग किया जाता है';

  @override
  String get passphraseStrengthWeak => 'कमज़ोर पासफ़्रेज़';

  @override
  String get passphraseStrengthFair => 'सामान्य सुरक्षा';

  @override
  String get passphraseStrengthGood => 'अच्छी सुरक्षा';

  @override
  String get passphraseStrengthStrong => 'मज़बूत शून्य-ज्ञान वॉल्ट';

  @override
  String get startingLocalServerSemantic =>
      'स्थानीय s3nomi सर्वर शुरू हो रहा है और उपयोगकर्ता सेटअप प्रगति पर है';

  @override
  String get startLocalServerSemantic =>
      'स्थानीय s3nomi सर्वर शुरू करें, उपयोगकर्ता और वॉल्ट सेट करें और फ़ॉर्म स्वतः भरें';

  @override
  String get startingLocalServerButton =>
      'उपयोगकर्ता सेटअप और डेव सैंडबॉक्स शुरू हो रहा है...';

  @override
  String get startLocalServerButton =>
      'स्थानीय s3nomi सर्वर शुरू करें (डेव सैंडबॉक्स)';

  @override
  String get connectingToGatewaySemantic => 'गेटवे से कनेक्शन प्रगति पर है';

  @override
  String get connectToGatewaySemantic => 's3nomi गेटवे से कनेक्ट करें';

  @override
  String get connectToGatewayButton => 'गेटवे से कनेक्ट करें';

  @override
  String gatewayConnectionStatusSemantic(String message) {
    return 'गेटवे कनेक्शन स्थिति: $message';
  }

  @override
  String switchedDesignSystemAnnouncement(String system, String activeShell) {
    return 'डिज़ाइन सिस्टम $system पर बदला गया (सक्रिय शेल: $activeShell)';
  }

  @override
  String themeModeChangedAnnouncement(String mode) {
    return 'थीम मोड $mode में बदला गया';
  }

  @override
  String appliedPresetThemeAnnouncement(String name, String wcagRating) {
    return 'प्रीसेट थीम $name लागू की गई। अनुपालन: $wcagRating';
  }

  @override
  String screenLayoutUpdatedAnnouncement(String pref) {
    return 'स्क्रीन लेआउट प्राथमिकता $pref पर अपडेट की गई';
  }

  @override
  String get closeSettingsSemantic => 'सेटिंग्स बंद करें';

  @override
  String get settingsSubtitle =>
      'डिज़ाइन सिस्टम, सुगम उच्च-कंट्रास्ट थीम, डार्क मोड, रिस्पॉन्सिव लेआउट और भाषा अनुकूलित करें।';

  @override
  String detectedPlatformBanner(String platform, String activeShell) {
    return 'पहचाना गया प्लेटफ़ॉर्म: $platform | सक्रिय शेल: $activeShell';
  }

  @override
  String get themeBrightnessModeTitle => 'थीम चमक मोड';

  @override
  String get themeModeSystem => 'सिस्टम (स्वतः)';

  @override
  String get themeModeLight => 'लाइट मोड';

  @override
  String get themeModeDark => 'डार्क मोड';

  @override
  String get accessibleColorPresetsTitle => 'सुगम रंग प्रीसेट (WCAG AAA)';

  @override
  String get screenLayoutModeTitle => 'स्क्रीन लेआउट मोड';

  @override
  String get layoutPrefAutoTitle => 'स्वतः रिस्पॉन्सिव (अनुकूली सीमा 800 dp)';

  @override
  String get layoutPrefAutoSubtitle =>
      'नेविगेशन रेल और कॉम्पैक्ट नेविगेशन के बीच स्वतः बदलता है';

  @override
  String get layoutPrefDesktopTitle =>
      'समर्पित डेस्कटॉप / टैबलेट पूर्ण-स्क्रीन मोड';

  @override
  String get layoutPrefDesktopSubtitle =>
      'विस्तृत साइड नेविगेशन रेल और विभाजित डेटा दृश्य';

  @override
  String get layoutPrefCompactTitle =>
      'कॉम्पैक्ट छोटी स्क्रीन (विंडो / फ़ोन) मोड';

  @override
  String get layoutPrefCompactSubtitle =>
      'अंगूठे के अनुकूल निचला नेविगेशन बार और एकल-स्तंभ कार्ड';

  @override
  String get designSystemShellTitle => 'डिज़ाइन सिस्टम शेल';

  @override
  String get designSystemAutoTitle => 'सिस्टम डिफ़ॉल्ट (स्वतः)';

  @override
  String designSystemAutoSubtitle(String osName, String resolvedName) {
    return 'होस्ट ऑपरेटिंग सिस्टम से मेल खाता है ($osName -> $resolvedName)';
  }

  @override
  String get designSystemMaterialTitle => 'Material 3 (Android / Linux / BSD)';

  @override
  String get designSystemMaterialSubtitle =>
      'अनुकूली घटकों के साथ Google Material Design 3 प्रणाली';

  @override
  String get designSystemCupertinoTitle => 'Cupertino (macOS / iOS)';

  @override
  String get designSystemCupertinoSubtitle =>
      'Apple ह्यूमन इंटरफ़ेस दिशानिर्देश शैली और नेविगेशन';

  @override
  String get designSystemFluentTitle => 'Fluent UI (Windows)';

  @override
  String get designSystemFluentSubtitle =>
      'माइका प्रभावों के साथ Microsoft Windows 11 Fluent डिज़ाइन शैली';

  @override
  String get selectedState => 'चयनित';

  @override
  String get notSelectedState => 'अचयनित';

  @override
  String themeModeOptionSemantic(String label, String selectionState) {
    return '$label थीम मोड। $selectionState';
  }

  @override
  String presetOptionSemantic(
    String name,
    String description,
    String wcagRating,
    String selectionState,
  ) {
    return '$name। $description। अनुपालन: $wcagRating। $selectionState';
  }

  @override
  String optionWithSubtitleSemantic(
    String title,
    String subtitle,
    String selectionState,
  ) {
    return '$title। $subtitle। $selectionState';
  }

  @override
  String get defaultTenantName => 'डिफ़ॉल्ट टेनेंट';

  @override
  String monthlyQuotaSemanticsPart(String used, String total) {
    return ', मासिक कोटा $total में से $used उपयोग किया गया';
  }

  @override
  String pendingUploadsSemanticsPart(String count) {
    return ', $count स्पूल अपलोड लंबित';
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
    return 'टेनेंट $tenantName स्टोरेज कोटा: $total में से $used उपयोग ($percent प्रतिशत)$monthlyPart$pendingPart';
  }

  @override
  String tenantStorageQuotaTitle(String tenantName) {
    return 'टेनेंट स्टोरेज कोटा ($tenantName)';
  }

  @override
  String get storageQuotaProgressBarSemantic =>
      'स्टोरेज कोटा उपयोग प्रगति पट्टी';

  @override
  String monthlyQuotaLabel(String used, String total) {
    return 'मासिक: $used / $total';
  }

  @override
  String pendingSpoolUploadsLabel(String count) {
    return 'लंबित स्पूल अपलोड: $count';
  }

  @override
  String get returningToBucketExplorerAnnouncement =>
      'बकेट एक्सप्लोरर पर लौट रहे हैं';

  @override
  String get backToBucketExplorerSemantic =>
      'बकेट एक्सप्लोरर दृश्य पर वापस जाएँ';

  @override
  String get backToBucketExplorerTooltip => 'बकेट एक्सप्लोरर पर वापस जाएँ';

  @override
  String get durabilityInspectorTitle => 'स्थायित्व निरीक्षक';

  @override
  String get noObjectSelectedCardSemantic =>
      'स्थायित्व निरीक्षण कार्ड के लिए कोई ऑब्जेक्ट चयनित नहीं है';

  @override
  String get noObjectSelectedTitle => 'कोई ऑब्जेक्ट चयनित नहीं';

  @override
  String get noObjectSelectedDescription =>
      'लाइव Autonomi विकेंद्रीकृत निर्देशांक, डेटा-मैप पता और चंक ऑफ़सेट जांचने के लिए स्टोरेज एक्सप्लोरर से किसी एन्क्रिप्टेड ऑब्जेक्ट का चयन करें।';

  @override
  String get returnToStorageExplorerButton => 'स्टोरेज एक्सप्लोरर पर लौटें';

  @override
  String get datamapPendingSpooled =>
      'लंबित (स्थानीय गेटवे में स्पूल किया गया)';

  @override
  String get datamapPendingIngestion => 'चंक संग्रहण लंबित';

  @override
  String durabilityInspectorObjectTitle(String key) {
    return 'स्थायित्व निरीक्षक: $key';
  }

  @override
  String durabilityCoordinatesCardSemantic(String key) {
    return 'ऑब्जेक्ट $key के लिए Autonomi विकेंद्रीकृत निर्देशांक और स्थायित्व सत्यापन कार्ड';
  }

  @override
  String get autonomiCoordinatesHeader => 'Autonomi विकेंद्रीकृत निर्देशांक';

  @override
  String get datamapRootHashLabel => 'DataMap रूट हैश (x-amz-meta-datamap):';

  @override
  String get spoolBatchOffsetLabel =>
      'स्पूल बैच ऑफ़सेट (x-amz-meta-batch-offset):';

  @override
  String get constituentFileLengthLabel =>
      'मूल फ़ाइल लंबाई (x-amz-meta-file-length):';

  @override
  String bytesCountValue(String count) {
    return '$count बाइट';
  }

  @override
  String get swarmVerifiedSemantic =>
      'सत्यापन स्थिति: ऑब्जेक्ट के चंक Autonomi P2P स्वॉर्म में 25 सत्यापित नोड्स पर वितरित हैं।';

  @override
  String get swarmVerifiedBanner =>
      'ऑब्जेक्ट चंक Autonomi P2P स्वॉर्म में वितरित हैं (25 नोड्स सत्यापित)।';

  @override
  String get swarmPendingSemantic =>
      'सत्यापन स्थिति: ऑब्जेक्ट स्थानीय गेटवे कैश में स्पूल है और Autonomi P2P स्वॉर्म कमिट की प्रतीक्षा कर रहा है।';

  @override
  String get swarmPendingBanner =>
      'ऑब्जेक्ट स्थानीय गेटवे कैश में स्पूल है — Autonomi P2P स्वॉर्म कमिट की प्रतीक्षा में।';

  @override
  String get randomPayloadPlaceholder =>
      '[4096 बाइट छद्म-यादृच्छिक CSPRNG बाइनरी स्ट्रीम]';

  @override
  String get generatedRandomPayloadAnnouncement =>
      '4096 बाइट CSPRNG बाइनरी स्ट्रीम तैयार की गई और S3N v3 एन्वलप में सील की गई। अपलोड के लिए तैयार।';

  @override
  String failedGenerateRandomBytesError(String error) {
    return 'यादृच्छिक बाइट बनाने में विफल: $error';
  }

  @override
  String fileNotFoundError(String filePath) {
    return 'फ़ाइल नहीं मिली: $filePath';
  }

  @override
  String zeroCopyFileLoadedPlaceholder(int len, String fileName) {
    return '[ज़ीरो-कॉपी फ़ाइल लोड हुई: $fileName से $len बाइट]';
  }

  @override
  String loadedFileAnnouncement(String fileName, int len, String hashPrefix) {
    return 'फ़ाइल $fileName ($len बाइट) लोड हुई। BLAKE3: $hashPrefix';
  }

  @override
  String loadedFileSnackbar(String fileName, int len) {
    return 'ज़ीरो-कॉपी हैंडल द्वारा $fileName ($len बाइट) लोड की गई';
  }

  @override
  String errorReadingFile(String error) {
    return 'फ़ाइल पढ़ने में त्रुटि: $error';
  }

  @override
  String get payloadEncryptedAnnouncement =>
      'पेलोड को नए CSPRNG नॉन्स के साथ ChaCha20-Poly1305 S3N v3 एन्वलप में एन्क्रिप्ट किया गया। अपलोड के लिए तैयार।';

  @override
  String encryptionErrorSnackbar(String error) {
    return 'एन्क्रिप्शन त्रुटि: $error';
  }

  @override
  String createdOpaqueChunkInfo(String prefix) {
    return '256B अपारदर्शी चंक बनाया गया (BLAKE3: $prefix...)';
  }

  @override
  String chunkSlicingError(String error) {
    return 'चंक विभाजन त्रुटि: $error';
  }

  @override
  String invalidObjectKeySnackbar(String error) {
    return 'अमान्य ऑब्जेक्ट कुंजी: $error';
  }

  @override
  String uploadPreparationFailedSnackbar(String error) {
    return 'अपलोड तैयारी विफल: $error';
  }

  @override
  String uploadObjectToBucketTitle(String bucket) {
    return '$bucket में ऑब्जेक्ट अपलोड करें';
  }

  @override
  String get closeUploadDialogSemantic => 'अपलोड संवाद बंद करें';

  @override
  String get closeDialogTooltip => 'संवाद बंद करें';

  @override
  String get objectKeyNameSemantic => 'S3 ऑब्जेक्ट कुंजी नाम इनपुट';

  @override
  String get objectKeyNameLabel => 'S3 ऑब्जेक्ट कुंजी नाम';

  @override
  String get objectKeyMetadataWarningHelper =>
      'ऑब्जेक्ट कुंजियाँ/पथ (फ़ाइल नाम) और बकेट नाम S3 गेटवे को सादे टेक्स्ट में दिखते हैं — फ़ाइल नामों में संवेदनशील PII/PHI से बचें।';

  @override
  String get payloadStudioSamplePlaintext =>
      'यह कंपनी का सादा गोपनीय डेटा है जिसे कभी भी बिना एन्क्रिप्शन के नहीं भेजा जाना चाहिए।';

  @override
  String get payloadDataSemantic => 'पेलोड डेटा और टेक्स्ट इनपुट';

  @override
  String get payloadDataLabel => 'पेलोड डेटा / टेक्स्ट';

  @override
  String get clearExternalPayloadTooltip =>
      'लोड किया गया पेलोड हटाएँ और टेक्स्ट संपादित करें';

  @override
  String get loadLocalFileSemantic => 'डिस्क पथ से स्थानीय फ़ाइल लोड करें';

  @override
  String get loadLocalFileActionSemantic =>
      'दर्ज किए गए स्थानीय पथ से फ़ाइल लोड करें';

  @override
  String get localFilePathLabel => 'स्थानीय फ़ाइल पथ (वैकल्पिक)';

  @override
  String get localFilePathHint => '/path/to/local/file.bin';

  @override
  String get loadFileButton => 'फ़ाइल लोड करें';

  @override
  String get browseFileButton => 'फ़ाइल चुनें...';

  @override
  String get browseLocalFileSemantic =>
      'पेलोड स्टूडियो में लोड करने हेतु डिवाइस की फ़ाइलें ब्राउज़ करें';

  @override
  String get browseLocalFileDialogTitle =>
      'पेलोड स्टूडियो के लिए फ़ाइल चुनें (अधिकतम 64 MB)';

  @override
  String payloadStudioFileTooLargeError(
    String fileName,
    int sizeMb,
    int maxMb,
  ) {
    return 'फ़ाइल \"$fileName\" ($sizeMb MB) पेलोड स्टूडियो की $maxMb MB मेमोरी सीमा से बड़ी है। 80 GB तक स्ट्रीमिंग अपलोड के लिए स्टोरेज एक्सप्लोरर में \"फ़ाइलें अपलोड करें\" का उपयोग करें।';
  }

  @override
  String get encryptInRustSemantic =>
      'ChaCha20-Poly1305 का उपयोग कर Rust में पेलोड एन्क्रिप्ट करें';

  @override
  String get encryptInRustButton =>
      'Rust में एन्क्रिप्ट करें (ChaCha20-Poly1305)';

  @override
  String get generateRandomBinarySemantic =>
      '4096 बाइट छद्म-यादृच्छिक CSPRNG बाइनरी स्ट्रीम बनाएँ';

  @override
  String get generateRandomBinaryButton => '4KB बाइनरी बनाएँ';

  @override
  String get sliceOpaqueChunkSemantic =>
      'Rust रैखिक मेमोरी में 256-बाइट अपारदर्शी चंक काटें';

  @override
  String get sliceOpaqueChunkButton => 'अपारदर्शी चंक काटें';

  @override
  String payloadBlake3HashSemantic(String hash) {
    return 'पेलोड BLAKE3 हैश: $hash';
  }

  @override
  String blake3HashLabel(String hash) {
    return 'BLAKE3 हैश: $hash';
  }

  @override
  String get cancelUploadSemantic => 'अपलोड रद्द करें';

  @override
  String get cancelButton => 'रद्द करें';

  @override
  String get commitUploadSemantic => 's3nomi गेटवे पर अपलोड कमिट करें';

  @override
  String get commitUploadButton => 's3nomi पर अपलोड करें';

  @override
  String get upToParentFolderTooltip => 'मूल फ़ोल्डर में ऊपर जाएँ';

  @override
  String get navigateToParentFolderSemantic => 'मूल फ़ोल्डर पर जाएँ';

  @override
  String get newFolderButton => 'नया फ़ोल्डर';

  @override
  String get createNewFolderSemantic => 'वर्तमान उपसर्ग में नया फ़ोल्डर बनाएँ';

  @override
  String get rootCrumbLabel => 'रूट';

  @override
  String get deleteButton => 'हटाएँ';

  @override
  String get deleteFolderTitle => 'फ़ोल्डर हटाएँ';

  @override
  String deleteFolderConfirmMessage(String folder) {
    return 'क्या आप वाकई फ़ोल्डर \"$folder\" और उसकी सभी सामग्री हटाना चाहते हैं? यह क्रिया पूर्ववत नहीं की जा सकती।';
  }

  @override
  String get deleteFileTitle => 'फ़ाइल हटाएँ';

  @override
  String deleteFileConfirmMessage(String fileKey) {
    return 'क्या आप वाकई फ़ाइल \"$fileKey\" हटाना चाहते हैं? यह क्रिया पूर्ववत नहीं की जा सकती।';
  }

  @override
  String invalidFolderNameSnackbar(String error) {
    return 'अमान्य फ़ोल्डर नाम: $error';
  }

  @override
  String get createNewS3FolderTitle => 'नया S3 फ़ोल्डर बनाएँ';

  @override
  String get folderNamePlaceholder => 'फ़ोल्डर नाम (उदा. documents)';

  @override
  String get folderNameInputSemantic => 'फ़ोल्डर नाम इनपुट';

  @override
  String get folderNameLabel => 'फ़ोल्डर का नाम';

  @override
  String get folderNameHint => 'उदा. documents या archives';

  @override
  String get createFolderButton => 'फ़ोल्डर बनाएँ';

  @override
  String scanningFolderSemantic(String folderName) {
    return 'अपलोड के लिए फ़ोल्डर $folderName को स्कैन और तैयार किया जा रहा है';
  }

  @override
  String get scanningDirectorySubtitle =>
      'पृष्ठभूमि थ्रेड पर निर्देशिका संरचना स्कैन हो रही है...';

  @override
  String get scanningBadge => 'स्कैन हो रहा है...';

  @override
  String filesConfirmedProgress(int completed, int total, int percent) {
    return '$total में से $completed फ़ाइलें पुष्ट ($percent%)';
  }

  @override
  String syncingFolderSemantic(String displayName, String statusText) {
    return 'फ़ोल्डर $displayName को Autonomi नेटवर्क के साथ सिंक किया जा रहा है। $statusText। फ़ोल्डर खोलने के लिए टैप करें।';
  }

  @override
  String datamapLabel(String datamap) {
    return 'डेटा-मैप: $datamap';
  }

  @override
  String uploadingFileLabel(String fileName) {
    return 'अपलोड हो रहा है: $fileName';
  }

  @override
  String get preparingDownloadStatus => 'डाउनलोड तैयार हो रहा है...';

  @override
  String filesDownloadedProgress(int completed, int total, int percent) {
    return '$total में से $completed फ़ाइलें डाउनलोड हुईं ($percent%)';
  }

  @override
  String get defaultDownloadDestinationDisk => 'डिस्क';

  @override
  String downloadingFolderSemantic(
    String displayName,
    String destination,
    String statusText,
  ) {
    return 'फ़ोल्डर $displayName को $destination में डाउनलोड किया जा रहा है। $statusText।';
  }

  @override
  String downloadingFileLabel(String fileName) {
    return 'डाउनलोड हो रहा है: $fileName';
  }

  @override
  String get preparingDeletionStatus => 'हटाने की तैयारी हो रही है...';

  @override
  String itemsDeletedProgress(int deleted, int total, int percent) {
    return '$total में से $deleted आइटम हटाए गए ($percent%)';
  }

  @override
  String deletingFolderSemantic(String displayName, String statusText) {
    return 'फ़ोल्डर $displayName हटाया जा रहा है। $statusText।';
  }

  @override
  String deletingFileLabel(String fileName) {
    return 'हटाया जा रहा है: $fileName';
  }

  @override
  String autonomiConfirmedDatamapsSnackbar(int count) {
    return 'Autonomi द्वारा पुष्टि: $count डेटा-मैप अपडेट किए गए';
  }

  @override
  String updatedDatamapsAnnouncement(int count) {
    return 'Autonomi नेटवर्क से $count डेटा-मैप अपडेट किए गए';
  }

  @override
  String gatewaySyncFailedMessage(String error) {
    return 'गेटवे सिंक विफल: $error';
  }

  @override
  String navigatedIntoFolderAnnouncement(String folder) {
    return 'फ़ोल्डर $folder में प्रवेश किया';
  }

  @override
  String get navigatedUpToRootAnnouncement => 'रूट पर वापस ऊपर गए';

  @override
  String navigatedUpToPrefixAnnouncement(String prefix) {
    return '$prefix पर ऊपर गए';
  }

  @override
  String get navigatedToBucketRootAnnouncement => 'बकेट रूट पर पहुँचे';

  @override
  String navigatedToPrefixAnnouncement(String prefix) {
    return '$prefix पर पहुँचे';
  }

  @override
  String get folderAlreadyExistsSnackbar =>
      'फ़ोल्डर पहले से मौजूद है या सिंक हो रहा है।';

  @override
  String get folderSpooledStatus =>
      'फ़ोल्डर डिस्क पर स्पूल हुआ (पृष्ठभूमि में Autonomi कमिट जारी)';

  @override
  String datamapConfirmedStatus(String dataMap) {
    return 'डेटा-मैप पुष्ट हुआ: $dataMap';
  }

  @override
  String folderSpooledAnnouncement(String path) {
    return 'फ़ोल्डर $path गेटवे पर स्पूल किया गया और पृष्ठभूमि में Autonomi पर कमिट हो रहा है';
  }

  @override
  String folderCreatedWithDatamapAnnouncement(String path, String dataMap) {
    return 'पुष्ट डेटा-मैप $dataMap के साथ फ़ोल्डर $path बनाया गया';
  }

  @override
  String failedToSyncFolderMessage(String error) {
    return 'फ़ोल्डर सिंक करने में विफल: $error';
  }

  @override
  String folderAndItemsDeletedAnnouncement(String folderPrefix, int count) {
    return 'फ़ोल्डर $folderPrefix और $count आइटम हटाए गए';
  }

  @override
  String folderDeletedSnackbar(String folderPrefix, int count) {
    return 'फ़ोल्डर $folderPrefix हटाया गया ($count आइटम निकाले गए)';
  }

  @override
  String deleteFolderFailedMessage(String error) {
    return 'फ़ोल्डर हटाना विफल रहा: $error';
  }

  @override
  String objectUploadedToBucketAnnouncement(String key, String bucket) {
    return 'ऑब्जेक्ट $key बकेट $bucket में अपलोड किया गया';
  }

  @override
  String errorAddingObjectSnackbar(String error) {
    return 'ऑब्जेक्ट जोड़ने में त्रुटि: $error';
  }

  @override
  String scanningAndIndexingFolderAnnouncement(String baseDirName) {
    return 'फ़ोल्डर $baseDirName को स्कैन और अनुक्रमित किया जा रहा है';
  }

  @override
  String get dismissUpper => 'अनदेखा करें';

  @override
  String get retryUpper => 'पुनः प्रयास';

  @override
  String uploadPickerTitle(String target) {
    return '$target में अपलोड करें';
  }

  @override
  String get uploadPickerMessage =>
      'अपलोड करने के लिए आइटम चुनें या क्रिप्टोग्राफ़िक पेलोड स्टूडियो खोलें';

  @override
  String get uploadFilesOptionTitle => 'फ़ाइलें अपलोड करें';

  @override
  String get uploadFilesOptionSubtitle =>
      'अपलोड करने हेतु अपने डिवाइस से एक या अधिक फ़ाइलें चुनें';

  @override
  String get uploadFolderOptionTitle => 'फ़ोल्डर अपलोड करें';

  @override
  String get uploadFolderOptionSubtitle =>
      'पूरी निर्देशिका को उप-फ़ोल्डरों सहित अपलोड करने के लिए चुनें';

  @override
  String get payloadStudioOptionTitle => 'क्रिप्टोग्राफ़िक पेलोड स्टूडियो';

  @override
  String get payloadStudioOptionSubtitle =>
      'S3N v3 ChaCha20-Poly1305 एन्क्रिप्शन, BLAKE3 हैश और चंक विभाजन';

  @override
  String downloadedObjectSnackbar(String key, String savedPath) {
    return '$key को $savedPath में डाउनलोड किया गया';
  }

  @override
  String downloadedObjectAnnouncement(String key, String savedPath) {
    return '$key सफलतापूर्वक डाउनलोड निर्देशिका $savedPath में सहेजा गया';
  }

  @override
  String downloadFailedSnackbar(String error) {
    return 'डाउनलोड विफल: $error';
  }

  @override
  String downloadFailedForObjectAnnouncement(String key, String error) {
    return '$key का डाउनलोड विफल: $error';
  }

  @override
  String get overwriteExistingFilesTitle => 'मौजूदा फ़ाइलें बदलें?';

  @override
  String overwriteExistingFilesMessage(int count, String path) {
    return '$path में $count फ़ाइल(ें) पहले से मौजूद हैं और बदल दी जाएँगी। क्या आप सुनिश्चित हैं?';
  }

  @override
  String get overwriteButton => 'बदलें';

  @override
  String get openFolderMenu => 'फ़ोल्डर खोलें';

  @override
  String get downloadFolderMenu => 'फ़ोल्डर डाउनलोड करें';

  @override
  String get deleteFolderMenu => 'फ़ोल्डर हटाएँ';

  @override
  String get downloadFileMenu => 'फ़ाइल डाउनलोड करें';

  @override
  String get inspectCoordinatesMenu => 'निर्देशांक जाँचें';

  @override
  String get deleteObjectMenu => 'ऑब्जेक्ट हटाएँ';

  @override
  String get storageObjectsRefreshedAnnouncement =>
      'स्टोरेज ऑब्जेक्ट सूची ताज़ा की गई';

  @override
  String objectRemovedFromBucketAnnouncement(String key, String bucket) {
    return 'बकेट $bucket से ऑब्जेक्ट $key हटा दिया गया';
  }

  @override
  String get objectRemovedFromBucketSnackbar =>
      'बकेट से ऑब्जेक्ट हटा दिया गया।';

  @override
  String failedToRemoveObjectAnnouncement(String key) {
    return 'ऑब्जेक्ट $key हटाने में विफल';
  }

  @override
  String failedToRemoveObjectKeySnackbar(String key) {
    return 'ऑब्जेक्ट \"$key\" हटाने में विफल।';
  }

  @override
  String failedToRemoveObjectError(String error) {
    return 'ऑब्जेक्ट हटाने में विफल: $error';
  }

  @override
  String get folderOptionsTooltip => 'फ़ोल्डर विकल्प';

  @override
  String folderTileSemantic(String displayName) {
    return 'फ़ोल्डर $displayName। खोलने के लिए टैप करें। विकल्पों के लिए राइट-क्लिक करें।';
  }

  @override
  String folderTileSubtitle(String folder) {
    return 'फ़ोल्डर • S3 पथ उपसर्ग ($folder)';
  }

  @override
  String optionsForFolderSemantic(String displayName) {
    return 'फ़ोल्डर $displayName के विकल्प';
  }

  @override
  String get optionsTooltip => 'विकल्प';

  @override
  String objectTileSemantic(String displayName, String key, String kbSize) {
    return 'ऑब्जेक्ट $displayName, कुंजी $key, आकार $kbSize किलोबाइट, शून्य-ज्ञान एन्क्रिप्टेड। विकल्पों के लिए राइट-क्लिक करें।';
  }

  @override
  String objectTileSubtitle(String kbSize, String key) {
    return '$kbSize KB • Autonomi एन्क्रिप्टेड • $key';
  }

  @override
  String get spooledBadgeTooltip =>
      'डिस्क पर (स्पूल) • Autonomi कमिट की प्रतीक्षा में';

  @override
  String get spooledBadgeLabel => 'डिस्क पर (स्पूल)';

  @override
  String confirmedOnAutonomiTooltip(String dataMap) {
    return 'Autonomi पर पुष्ट: $dataMap';
  }

  @override
  String optionsForObjectSemantic(String displayName) {
    return '$displayName के विकल्प';
  }

  @override
  String get fastModeActiveSemantic =>
      'फ़ास्ट मोड सक्रिय है। सिंक मोड पर बदलने के लिए टैप करें';

  @override
  String get syncModeActiveSemantic =>
      'सिंक मोड सक्रिय है। फ़ास्ट मोड पर बदलने के लिए टैप करें';

  @override
  String get fastModeTooltip =>
      'फ़ास्ट मोड: अपलोड तुरंत डिस्क पर स्पूल होते हैं (1-2 मि.से.) और पृष्ठभूमि में Autonomi पर कमिट होते हैं।';

  @override
  String get syncModeTooltip =>
      'सिंक मोड: अपलोड लौटने से पहले विकेंद्रीकृत Autonomi कमिट की प्रतीक्षा करते हैं।';

  @override
  String get fastModeEnabledAnnouncement =>
      'फ़ास्ट मोड सक्षम: अपलोड तुरंत डिस्क पर स्पूल होते हैं और पृष्ठभूमि में कमिट होते हैं';

  @override
  String get syncModeEnabledAnnouncement =>
      'सिंक मोड सक्षम: अपलोड विकेंद्रीकृत Autonomi कमिट की प्रतीक्षा करते हैं';

  @override
  String get fastModeLabel => 'फ़ास्ट मोड';

  @override
  String get syncModeLabel => 'सिंक मोड';

  @override
  String get refreshObjectsSemantic => 'स्टोरेज ऑब्जेक्ट सूची ताज़ा करें';

  @override
  String get refreshObjectsTooltip => 'ऑब्जेक्ट सूची ताज़ा करें';

  @override
  String get uploadButton => 'अपलोड';

  @override
  String uploadToBucketTooltip(String bucket) {
    return 'बकेट $bucket में अपलोड करें';
  }

  @override
  String dropToUploadBanner(String target) {
    return '$target में अपलोड करने के लिए यहाँ छोड़ें';
  }

  @override
  String rootContentsHeader(int folderCount, int fileCount) {
    return '$folderCount फ़ोल्डर, $fileCount फ़ाइलें';
  }

  @override
  String prefixContentsHeader(
    String bucket,
    String prefix,
    int folderCount,
    int fileCount,
  ) {
    return '$bucket/$prefix में सामग्री ($folderCount फ़ोल्डर, $fileCount फ़ाइलें)';
  }

  @override
  String get dismissGatewaySyncErrorTooltip => 'गेटवे सिंक त्रुटि बंद करें';

  @override
  String get emptyFolderMessage =>
      'यह फ़ोल्डर खाली है। फ़ाइलें/फ़ोल्डर यहाँ ड्रैग-एंड-ड्रॉप करें या नीचे अपलोड बटन का उपयोग करें।';

  @override
  String uploadedFilesToDiskStatus(int count) {
    return '$count फ़ाइल(ें) डिस्क पर अपलोड हुईं (पृष्ठभूमि में Autonomi कमिट जारी)';
  }

  @override
  String uploadedFilesIntoFolderStatus(int count, String folder) {
    return '$folder में $count फ़ाइल(ें) अपलोड की गईं';
  }

  @override
  String partialFolderUploadWarningSnackbar(
    int uploaded,
    int total,
    int errorCount,
    String lastError,
  ) {
    return '$total में से $uploaded फ़ाइलें अपलोड हुईं ($errorCount त्रुटियाँ; अंतिम: $lastError)';
  }

  @override
  String uploadedFilesIntoPrefixSnackbar(int count, String prefix) {
    return '\"$prefix\" में $count फ़ाइल(ें) अपलोड हुईं';
  }

  @override
  String uploadedFilesIntoCurrentDirAnnouncement(int count) {
    return 'वर्तमान निर्देशिका में $count फ़ाइल(ें) अपलोड की गईं';
  }

  @override
  String filePickerUploadErrorSnackbar(String error) {
    return 'फ़ाइल चयनकर्ता अपलोड त्रुटि: $error';
  }

  @override
  String uploadedFolderIntoPrefixSnackbar(
    String folder,
    int count,
    String prefix,
  ) {
    return 'फ़ोल्डर \"$folder\" ($count फ़ाइलें) \"$prefix\" में अपलोड किया गया';
  }

  @override
  String uploadedFolderAnnouncement(String folder, int count) {
    return '$count फ़ाइलों सहित फ़ोल्डर $folder अपलोड किया गया';
  }

  @override
  String folderPickerUploadErrorSnackbar(String error) {
    return 'फ़ोल्डर चयनकर्ता अपलोड त्रुटि: $error';
  }

  @override
  String downloadedFolderSingleFileSnackbar(String folder, String path) {
    return 'फ़ोल्डर \"$folder\" (1 फ़ाइल) $path में डाउनलोड किया गया';
  }

  @override
  String downloadedFolderMultipleFilesSnackbar(
    String folder,
    int count,
    String path,
  ) {
    return 'फ़ोल्डर \"$folder\" ($count फ़ाइलें) $path में डाउनलोड किया गया';
  }

  @override
  String downloadedFolderSuccessAnnouncement(
    String folder,
    int count,
    String path,
  ) {
    return 'फ़ोल्डर $folder ($count फ़ाइलें) सफलतापूर्वक $path में डाउनलोड किया गया';
  }

  @override
  String downloadedFolderWarningSnackbar(
    int downloaded,
    String path,
    int failed,
    String error,
  ) {
    return '$path में $downloaded फ़ाइल(ें) डाउनलोड हुईं ($failed विफल: $error)';
  }

  @override
  String downloadedFolderWarningAnnouncement(
    int downloaded,
    int failed,
    String path,
  ) {
    return '$path में $downloaded फ़ाइलें डाउनलोड हुईं, $failed विफल रहीं';
  }

  @override
  String failedToDownloadFolderSnackbar(String folder, String error) {
    return 'फ़ोल्डर \"$folder\" डाउनलोड करने में विफल: $error';
  }

  @override
  String failedToDownloadFolderAnnouncement(String folder, String error) {
    return 'फ़ोल्डर $folder डाउनलोड करने में विफल: $error';
  }

  @override
  String downloadedEmptyFolderSnackbar(String folder, String path) {
    return 'खाली फ़ोल्डर \"$folder\" $path में डाउनलोड किया गया';
  }

  @override
  String downloadedEmptyFolderAnnouncement(String folder, String path) {
    return 'खाली फ़ोल्डर $folder $path में डाउनलोड किया गया';
  }

  @override
  String downloadFolderFailedSnackbar(String error) {
    return 'फ़ोल्डर डाउनलोड विफल: $error';
  }

  @override
  String dropUploadFailedSnackbar(String error) {
    return 'अपलोड विफल: $error';
  }

  @override
  String dropUploadSuccessSnackbar(int count, String target) {
    return '\"$target\" में सीधे $count आइटम अपलोड किए गए!';
  }

  @override
  String dropUploadSuccessAnnouncement(int count, String target) {
    return 'ड्रैग-एंड-ड्रॉप द्वारा $target में $count आइटम अपलोड किए गए';
  }

  @override
  String get passphraseFeedbackEmpty =>
      'पासफ़्रेज़ खाली है। शून्य-ज्ञान एन्क्रिप्शन के लिए मज़बूत पासफ़्रेज़ आवश्यक है।';

  @override
  String get passphraseFeedbackWeak =>
      'कमज़ोर: पासफ़्रेज़ कम से कम 12 अक्षरों का होना चाहिए जिसमें अक्षर, अंक और प्रतीक शामिल हों।';

  @override
  String get passphraseFeedbackFair =>
      'सामान्य: मध्यम सुरक्षा। अनुशंसित: प्रतीकों सहित 12+ अक्षर।';

  @override
  String get passphraseFeedbackGood =>
      'अच्छा: आपके वॉल्ट के लिए मज़बूत शून्य-ज्ञान सुरक्षा।';

  @override
  String get passphraseFeedbackStrong =>
      'मज़बूत: उत्कृष्ट उच्च-एन्ट्रॉपी क्रिप्टोग्राफ़िक पासफ़्रेज़।';

  @override
  String get presetOceanBlueName => 'ओशन ब्लू (Autonomi डिफ़ॉल्ट)';

  @override
  String get presetOceanBlueDesc =>
      'उच्च पठनीयता के साथ s3nomi का विशिष्ट गहरा नीला और सियान रंग';

  @override
  String get presetForestEmeraldName => 'फ़ॉरेस्ट एमराल्ड';

  @override
  String get presetForestEmeraldDesc =>
      'शांत उच्च कंट्रास्ट के साथ गहरा वन हरा रंग';

  @override
  String get presetNordicSlateName => 'नॉर्डिक स्लेट';

  @override
  String get presetNordicSlateDesc =>
      'तटस्थ वास्तुशिल्प स्लेट और कूल स्टील रंग';

  @override
  String get presetSunsetAmberName => 'सनसेट एम्बर';

  @override
  String get presetSunsetAmberDesc =>
      'उच्च कंट्रास्ट के साथ समृद्ध कांस्य और एम्बर रंग';

  @override
  String get presetRoyalPurpleName => 'रॉयल पर्पल';

  @override
  String get presetRoyalPurpleDesc => 'राजसी गहरा बैंगनी और लैवेंडर रंग';

  @override
  String get presetHighContrastMonoName => 'उच्च कंट्रास्ट मोनोक्रोम';

  @override
  String get presetHighContrastMonoDesc =>
      'अत्यधिक सुगम्यता के लिए अधिकतम श्वेत-श्याम कंट्रास्ट';

  @override
  String bucketSelectorSemantic(String bucket) {
    return 'सक्रिय स्टोरेज बकेट: $bucket';
  }

  @override
  String get synchronizingWithAutonomiStatus =>
      'Autonomi के साथ सिंक हो रहा है...';

  @override
  String uploadingFolderFileError(String fileName, String error) {
    return '$fileName पर त्रुटि: $error';
  }

  @override
  String get downloadedEmptyFolderStatus =>
      'खाली फ़ोल्डर डाउनलोड किया गया (100%)';

  @override
  String downloadedWithFailuresStatus(int downloaded, int failed) {
    return '$downloaded डाउनलोड हुए, $failed विफल';
  }

  @override
  String get passphraseVaultKeyReady => 'वॉल्ट कुंजी तैयार है';

  @override
  String get passphraseFeedbackKeychainReady =>
      '256-बिट Argon2id वॉल्ट कुंजी मेमोरी में अनलॉक है। केवल बदलने के लिए नया पासफ़्रेज़ दर्ज करें।';

  @override
  String get credentialPersistenceSectionTitle => 'OS कीचेन और वॉल्ट लॉक';

  @override
  String get lockVaultButton => 'वॉल्ट लॉक करें';

  @override
  String get lockVaultSemantic =>
      'वॉल्ट लॉक करें और मेमोरी व कीचेन से एन्क्रिप्शन कुंजी मिटाएँ';

  @override
  String get vaultLockedAnnouncement =>
      'वॉल्ट लॉक हो गया और मेमोरी से एन्क्रिप्शन कुंजी मिटा दी गई।';

  @override
  String get credentialsForgottenAnnouncement =>
      'सहेजे गए क्रेडेंशियल OS कीचेन और मेमोरी से हटा दिए गए।';

  @override
  String get defaultUploadDurabilityTitle => 'डिफ़ॉल्ट अपलोड स्थायित्व मोड';

  @override
  String get defaultUploadDurabilitySubtitle =>
      'चुनें कि नए अपलोड पहले स्थानीय रूप से स्पूल हों या समकालिक Autonomi कमिट की प्रतीक्षा करें';

  @override
  String get showSecretKeyTooltip => 'गुप्त कुंजी दिखाएँ';

  @override
  String get hideSecretKeyTooltip => 'गुप्त कुंजी छिपाएँ';

  @override
  String get showSecretKeySemantic => 'AWS गुप्त एक्सेस कुंजी दिखाएँ';

  @override
  String get hideSecretKeySemantic => 'AWS गुप्त एक्सेस कुंजी छिपाएँ';

  @override
  String get secretKeyVisibleAnnouncement => 'AWS गुप्त एक्सेस कुंजी दिखाई गई';

  @override
  String get secretKeyHiddenAnnouncement => 'AWS गुप्त एक्सेस कुंजी छिपाई गई';

  @override
  String get showPassphraseTooltip => 'पासफ़्रेज़ दिखाएँ';

  @override
  String get hidePassphraseTooltip => 'पासफ़्रेज़ छिपाएँ';

  @override
  String get showPassphraseSemantic => 'मास्टर पासफ़्रेज़ दिखाएँ';

  @override
  String get hidePassphraseSemantic => 'मास्टर पासफ़्रेज़ छिपाएँ';

  @override
  String get passphraseVisibleAnnouncement => 'मास्टर पासफ़्रेज़ दिखाया गया';

  @override
  String get passphraseHiddenAnnouncement => 'मास्टर पासफ़्रेज़ छिपाया गया';

  @override
  String get confirmMasterPassphraseLabel =>
      'मास्टर पासफ़्रेज़ की पुष्टि करें (नया वॉल्ट)';

  @override
  String get confirmMasterPassphraseSemantic =>
      'नए शून्य-ज्ञान वॉल्ट को प्रारंभ करने हेतु मास्टर पासफ़्रेज़ पुष्टि इनपुट';

  @override
  String get confirmMasterPassphraseHelper =>
      'इस वॉल्ट को प्रारंभ करने से पहले टाइपिंग त्रुटि न हो यह सुनिश्चित करने हेतु पासफ़्रेज़ दोबारा दर्ज करें';

  @override
  String get showConfirmPassphraseSemantic => 'पुष्टि पासफ़्रेज़ दिखाएँ';

  @override
  String get hideConfirmPassphraseSemantic => 'पुष्टि पासफ़्रेज़ छिपाएँ';

  @override
  String get confirmPassphraseVisibleAnnouncement =>
      'पुष्टि पासफ़्रेज़ दिखाया गया';

  @override
  String get confirmPassphraseHiddenAnnouncement =>
      'पुष्टि पासफ़्रेज़ छिपाया गया';

  @override
  String get defaultVaultLabel => 'डिफ़ॉल्ट';

  @override
  String newVaultConfirmPassphrasePrompt(String bucket) {
    return '\"$bucket\" के लिए नया वॉल्ट मिला। वॉल्ट कुंजी कैनरी की पुष्टि और प्रारंभ करने हेतु नीचे अपना मास्टर पासफ़्रेज़ दोबारा दर्ज करें।';
  }

  @override
  String get passphraseConfirmationMismatchError =>
      'पासफ़्रेज़ मेल नहीं खाते। इस वॉल्ट को प्रारंभ करने के लिए बिल्कुल समान मास्टर पासफ़्रेज़ दोबारा दर्ज करें।';

  @override
  String get passphrasesMatchBadge => 'पासफ़्रेज़ मेल खाते हैं';

  @override
  String get passphrasesMismatchBadge => 'पासफ़्रेज़ मेल नहीं खाते';

  @override
  String get confirmPassphrasePendingBadge => 'पुष्टि आवश्यक';

  @override
  String get confirmAndInitializeVaultButton => 'पुष्टि करें और वॉल्ट बनाएँ';

  @override
  String get confirmAndInitializeVaultSemantic =>
      'पासफ़्रेज़ की पुष्टि करें और शून्य-ज्ञान वॉल्ट प्रारंभ करें';

  @override
  String get diagnosticsSectionTitle => 'स्थानीय निदान (शून्य-टेलीमेट्री)';

  @override
  String get diagnosticsSectionSubtitle =>
      'अनहैंडल की गई त्रुटियों को स्थानीय मेमोरी में साफ़ किया जाता है (सभी क्रेडेंशियल, कुंजियाँ और टोकन छिपाए जाते हैं) और कभी नेटवर्क पर नहीं भेजा जाता।';

  @override
  String diagnosticsCountBadge(int count) {
    return '$count दर्ज घटनाएँ';
  }

  @override
  String get diagnosticsEmptyMessage =>
      'इस सत्र में कोई अनहैंडल फ़्रेमवर्क या एसिंक त्रुटि दर्ज नहीं हुई।';

  @override
  String get copyDiagnosticReportButton => 'रिपोर्ट कॉपी करें';

  @override
  String get copyDiagnosticReportSemantic =>
      'संशोधित स्थानीय निदान रिपोर्ट क्लिपबोर्ड पर कॉपी करें';

  @override
  String get clearDiagnosticLogsButton => 'लॉग साफ़ करें';

  @override
  String get clearDiagnosticLogsSemantic =>
      'मेमोरी से दर्ज स्थानीय निदान लॉग प्रविष्टियाँ साफ़ करें';

  @override
  String get diagnosticReportCopiedSnackbar =>
      'संशोधित निदान रिपोर्ट क्लिपबोर्ड पर कॉपी की गई।';

  @override
  String get diagnosticReportCopiedAnnouncement =>
      'संशोधित निदान रिपोर्ट क्लिपबोर्ड पर कॉपी की गई।';

  @override
  String get diagnosticLogsClearedAnnouncement =>
      'स्थानीय निदान लॉग साफ़ किया गया।';

  @override
  String diagnosticEntrySemantic(
    String id,
    String source,
    String timestamp,
    String summary,
  ) {
    return '$timestamp पर $source से निदान घटना $id: $summary';
  }

  @override
  String get devServerSandboxSectionTitle =>
      'डेवलपर सैंडबॉक्स (स्थानीय --devnet)';

  @override
  String get devServerSandboxNotice =>
      'केवल डेवलपर हेतु स्थानीय --devnet सैंडबॉक्स (OS अस्थायी निर्देशिका में s3nomi_srv_<port>)। ऐप बंद करने पर डेमन रुक जाता है और OS सफाई या सैंडबॉक्स रीसेट तक s3nomi.db व spool/ सुरक्षित रहते हैं।';

  @override
  String get resetLocalDevSandboxButton => 'डेव सैंडबॉक्स DB रीसेट करें';

  @override
  String get resetLocalDevSandboxSemantic =>
      'स्थानीय डेवलपर सर्वर रोकें और उसका अस्थायी s3nomi.db डेटाबेस व spool निर्देशिका स्थायी रूप से हटाएँ';

  @override
  String get resetLocalDevSandboxDialogTitle =>
      'स्थानीय डेवलपर सैंडबॉक्स रीसेट करें?';

  @override
  String resetLocalDevSandboxDialogBody(int port) {
    return 'यह पोर्ट $port पर स्थानीय s3nomi डेमन को रोक देगा और उसके अस्थायी Fjall डेटाबेस (s3nomi.db) व spool निर्देशिका को स्थायी रूप से हटा देगा।';
  }

  @override
  String get resetLocalDevSandboxConfirmButton => 'सैंडबॉक्स DB हटाएँ';

  @override
  String localDevSandboxResetSuccessStatus(int port) {
    return 'पोर्ट $port पर स्थानीय डेवलपर सैंडबॉक्स रोका और रीसेट किया गया।';
  }

  @override
  String get errorCancelled => 'स्थानांतरण रद्द किया गया';

  @override
  String get errorRateLimited =>
      'S3 गेटवे दर सीमा पूरी हुई; कृपया थोड़ी देर बाद पुनः प्रयास करें';

  @override
  String get errorNotFound => 'अनुरोधित बकेट या ऑब्जेक्ट नहीं मिला';

  @override
  String get errorAlreadyExists => 'लक्ष्य फ़ाइल या बकेट पहले से मौजूद है';

  @override
  String get errorObjectTooLargeForBuffer =>
      'ऑब्जेक्ट मेमोरी बफ़र सीमा से बड़ा है; इसके बजाय स्ट्रीमिंग स्थानांतरण का उपयोग करें';

  @override
  String get errorStreamInterrupted =>
      'पूरा होने से पहले नेटवर्क स्ट्रीम बाधित हो गई';

  @override
  String get errorAeadDecryptionFailed =>
      'शून्य-ज्ञान AEAD प्रमाणीकरण विफल; अपना वॉल्ट पासफ़्रेज़ और टेनेंट आईडी जाँचें';

  @override
  String get errorVaultPassphraseMismatch =>
      'वॉल्ट पासफ़्रेज़ इस एन्क्रिप्टेड बकेट से मेल नहीं खाता';

  @override
  String get errorVaultTenantMismatch =>
      'वॉल्ट टेनेंट आईडी इस एन्क्रिप्टेड बकेट से मेल नहीं खाती';

  @override
  String get errorTenantIdMismatch =>
      'कॉन्फ़िगर की गई टेनेंट आईडी इन S3 गेटवे क्रेडेंशियल्स से मेल नहीं खाती';

  @override
  String get errorTenantIdCaseMismatch =>
      'टेनेंट आईडी के बड़े/छोटे अक्षर इन S3 गेटवे क्रेडेंशियल्स से मेल नहीं खाते';

  @override
  String get errorInsecureEndpoint =>
      'रिमोट सादा HTTP एंडपॉइंट अवरुद्ध; HTTPS या लूपबैक आवश्यक है';

  @override
  String get errorInvalidEndpoint => 'अमान्य S3 गेटवे एंडपॉइंट URL';

  @override
  String get errorInvalidBucketName => 'अमान्य S3 बकेट नाम';

  @override
  String get errorInvalidObjectKey => 'अमान्य S3 ऑब्जेक्ट कुंजी';

  @override
  String get errorInvalidTenantName => 'अमान्य टेनेंट आईडी';

  @override
  String get errorMissingVaultKey =>
      'शून्य-ज्ञान एन्क्रिप्शन और डिक्रिप्शन के लिए वॉल्ट पासफ़्रेज़ आवश्यक है';

  @override
  String get errorAuthFailed => 'S3 गेटवे प्रमाणीकरण या प्राधिकरण विफल';

  @override
  String get errorClockSkewed =>
      'सिस्टम घड़ी S3 गेटवे से 15 मिनट से अधिक भिन्न है। अपने डिवाइस की घड़ी को पुनः सिंक करें (NTP) और पुनः प्रयास करें — आपकी S3 क्रेडेंशियल मान्य हैं।';

  @override
  String get errorCorsHeaderMissing =>
      'रिवर्स प्रॉक्सी द्वारा आवश्यक s3nomi CORS प्रतिक्रिया हेडर उजागर नहीं किए गए हैं';

  @override
  String get errorFilesystemSecurity =>
      'स्थानीय फ़ाइल-सिस्टम सुरक्षा नीति ने लक्ष्य पथ को अस्वीकार कर दिया';

  @override
  String get errorLocalDaemon => 'स्थानीय s3nomi डेमन संचालन विफल रहा';

  @override
  String get errorOutOfBandNotCommitted =>
      'ऑब्जेक्ट अभी भी s3nomi गेटवे स्पूल में है और इसका समर्पित Autonomi DataMap अभी उपलब्ध नहीं है';

  @override
  String get errorOutOfBandUdpBlocked =>
      'इस नेटवर्क पर सीधा Autonomi P2P UDP/WebRTC कनेक्शन उपलब्ध नहीं है';

  @override
  String get errorOutOfBandP2pFailed =>
      'सीधा आउट-ऑफ़-बैंड Autonomi P2P चंक डाउनलोड विफल रहा';

  @override
  String get errorOutOfBandCoordinateInvalid =>
      'ऑब्जेक्ट का Autonomi DataMap या बैच श्रेणी निर्देशांक अमान्य या सीमा से बाहर हैं';

  @override
  String get errorNonV3BespokeCiphertext =>
      'ऑब्जेक्ट s3nomi v3 वॉल्ट एनवलप के बजाय बाहरी पूर्व-एन्क्रिप्शन का उपयोग करता है; मूल एन्क्रिप्टेड फ़ाइल सहेजने के लिए रॉ साइफ़रटेक्स्ट डाउनलोड करें का उपयोग करें';

  @override
  String get errorInternal => 'अप्रत्याशित s3nomi संचालन त्रुटि';

  @override
  String get languageSectionTitle => 'भाषा';

  @override
  String get languagePrefSystemTitle => 'सिस्टम (स्वतः)';

  @override
  String languagePrefSystemSubtitle(String resolvedLanguage) {
    return 'प्लेटफ़ॉर्म सिस्टम भाषा प्राथमिकताओं का पालन करें (सक्रिय: $resolvedLanguage)';
  }

  @override
  String get languagePrefEnglishTitle => 'English';

  @override
  String get languagePrefEnglishSubtitle => 'अंग्रेज़ी (अंतरराष्ट्रीय)';

  @override
  String get languagePrefSpanishTitle => 'Español';

  @override
  String get languagePrefSpanishSubtitle => 'स्पेनिश';

  @override
  String get languagePrefArabicTitle => 'العربية';

  @override
  String get languagePrefArabicSubtitle => 'अरबी (दाएँ-से-बाएँ)';

  @override
  String get languagePrefMandarinTitle => '中文';

  @override
  String get languagePrefMandarinSubtitle => 'मैंडरिन चीनी';

  @override
  String get languagePrefRussianTitle => 'Русский';

  @override
  String get languagePrefRussianSubtitle => 'रूसी';

  @override
  String get languagePrefHindiTitle => 'हिन्दी';

  @override
  String get languagePrefHindiSubtitle => 'हिन्दी';

  @override
  String languageChangedAnnouncement(String language) {
    return 'प्रदर्शन भाषा बदलकर $language की गई';
  }

  @override
  String get wcagAaaRating => 'WCAG AAA';

  @override
  String get wcagAaaMaximumRating => 'WCAG AAA (अधिकतम)';

  @override
  String get gatewayConnectedSpoolActiveStatus =>
      's3nomi गेटवे से कनेक्ट हो गया! स्पूल कैश सक्रिय है।';

  @override
  String get gatewayConnectedCredentialsVerifiedStatus =>
      's3nomi गेटवे से कनेक्ट हो गया! S3 क्रेडेंशियल सत्यापित हुए।';

  @override
  String get gatewayConnectedMetricsRestrictedStatus =>
      's3nomi गेटवे से कनेक्ट हो गया! S3 क्रेडेंशियल सत्यापित (मेट्रिक्स टेलीमेट्री प्रतिबंधित)।';

  @override
  String gatewayHttpErrorStatusDetail(String statusCode) {
    return 'गेटवे ने HTTP त्रुटि स्थिति लौटाई: $statusCode';
  }

  @override
  String get gatewayMetricsNotConfirmedDetail =>
      'होस्ट से कनेक्ट हुआ, लेकिन s3nomi मेट्रिक्स की पुष्टि नहीं हुई।';

  @override
  String localServerAlreadyActiveDetail(String port) {
    return 'पोर्ट $port पर s3nomi सर्वर पहले से सक्रिय है';
  }

  @override
  String localServerDaemonActiveDetail(String port, String pid) {
    return 'पोर्ट $port पर s3nomi डेमन सक्रिय है (PID $pid)';
  }

  @override
  String get downloadRawCiphertextAction => 'कच्चा साइफ़रटेक्स्ट डाउनलोड करें';

  @override
  String get forceRawCiphertextDialogTitle => 'गैर-v3 बाहरी साइफ़रटेक्स्ट मिला';

  @override
  String forceRawCiphertextDialogBody(String targetName) {
    return '\"$targetName\" में S3N v3 Vault AEAD आवरण नहीं है (उदाहरण के लिए बाहरी .age, .gpg, rclone, restic या SDK पूर्व-एन्क्रिप्शन)। क्या आप बाहरी रूप से डिक्रिप्ट करने के लिए सीधे Autonomi से कच्चे एन्क्रिप्टेड बाइट्स डाउनलोड करना चाहते हैं?';
  }

  @override
  String get forceRawCiphertextConfirmButton =>
      'कच्चा साइफ़रटेक्स्ट बलपूर्वक डाउनलोड करें';

  @override
  String rawCiphertextDownloadedSnackbar(String target) {
    return 'कच्चा साइफ़रटेक्स्ट सहेजा गया: $target';
  }

  @override
  String get readOnlyOobRecoveryBadgeLabel => 'केवल-पठन OOB रिकवरी';

  @override
  String get readOnlyOobRecoveryBannerTitle =>
      'केवल-पठन आउट-ऑफ़-बैंड Autonomi रिकवरी';

  @override
  String get readOnlyOobRecoveryBannerBody =>
      'गेटवे ऑफ़लाइन रिकवरी सक्रिय — अपलोड और हटाना अक्षम हैं; फ़ाइलें सीधे Autonomi P2P से स्ट्रीम होती हैं।';

  @override
  String get readOnlyOobRecoveryRawModeBannerNote =>
      'पासफ़्रेज़-मुक्त कच्चे साइफ़रटेक्स्ट मोड में माउंट किया गया — डाउनलोड सीधे S3 ऑब्जेक्ट बाइट्स सहेजते हैं।';

  @override
  String get exitOfflineRecoveryButton => 'रिकवरी से बाहर निकलें';

  @override
  String get offlineRecoveryExitedAnnouncement =>
      'केवल-पठन आउट-ऑफ़-बैंड Autonomi रिकवरी सत्र समाप्त किया गया';

  @override
  String get oobTelemetrySectionTitle => 'आउट-ऑफ़-बैंड Autonomi पठन रूटिंग';

  @override
  String get oobReadsCompletedLabel => 'आउट-ऑफ़-बैंड P2P पठन';

  @override
  String get gatewaySpooledFallbacksLabel => 'गेटवे स्पूल फ़ॉलबैक';

  @override
  String get gatewayUdpBlockedFallbacksLabel => 'UDP अवरुद्ध गेटवे फ़ॉलबैक';

  @override
  String get recoveryManifestSectionTitle =>
      'संप्रभु रिकवरी मैनिफ़ेस्ट और Autonomi बूटस्ट्रैप';

  @override
  String get recoveryManifestSectionHelper =>
      'प्रतिबद्ध Autonomi DataMap निर्देशांक संग्रहीत करें ताकि S3 गेटवे ऑफ़लाइन होने पर भी आप सीधे Autonomi से फ़ाइलें पुनर्प्राप्त कर सकें।';

  @override
  String get exportSealedManifestButton =>
      'सीलबंद मैनिफ़ेस्ट निर्यात करें (.s3nomi-manifest.v3)';

  @override
  String get exportNdjsonManifestButton =>
      'सादा मैनिफ़ेस्ट निर्यात करें (.ndjson)';

  @override
  String recoveryManifestExportedSnackbar(int count, String target) {
    return '$target में $count प्रतिबद्ध ऑब्जेक्ट निर्यात किए गए';
  }

  @override
  String get customOobBootstrapFieldLabel =>
      'कस्टम Autonomi बूटस्ट्रैप Multiaddrs (वैकल्पिक)';

  @override
  String get customOobBootstrapFieldHint =>
      'प्रति पंक्ति एक QUIC या WebRTC Direct multiaddr (बंडल किए गए Autonomi पीयर्स के लिए खाली छोड़ें)';

  @override
  String customOobBootstrapSavedSnackbar(int count) {
    return '$count कस्टम Autonomi बूटस्ट्रैप multiaddrs सहेजे गए';
  }

  @override
  String get offlineOobRecoveryCardTitle =>
      'ऑफ़लाइन आउट-ऑफ़-बैंड Autonomi रिकवरी';

  @override
  String get offlineOobRecoveryCardSubtitle =>
      'गेटवे अनुपलब्ध है? केवल-पठन कैटलॉग माउंट करने और सीधे Autonomi से डाउनलोड करने के लिए .s3nomi-manifest.v3 या .ndjson संग्रह आयात करें।';

  @override
  String get openOfflineOobRecoveryButton => 'रिकवरी मैनिफ़ेस्ट माउंट करें';

  @override
  String get selectRecoveryManifestButton =>
      'मैनिफ़ेस्ट चुनें (.s3nomi-manifest.v3 / .ndjson / .json)';

  @override
  String selectedRecoveryManifestLabel(String fileName) {
    return 'चयनित संग्रह: $fileName';
  }

  @override
  String get offlineRecoveryRawOnlyToggleTitle => 'साइफ़रटेक्स्ट मोड';

  @override
  String get offlineRecoveryRawOnlyToggleSubtitle =>
      'बिना S3N v3 वॉल्ट पासफ़्रेज़ वाले बाहरी पूर्व-एन्क्रिप्टेड S3 बकेट (.age, .gpg, rclone, restic) के लिए।';

  @override
  String offlineRecoveryMountedAnnouncement(String bucket, int count) {
    return '$bucket के लिए केवल-पठन आउट-ऑफ़-बैंड रिकवरी कैटलॉग माउंट किया गया ($count ऑब्जेक्ट)';
  }

  @override
  String get errorShareRequiresStandaloneCommit =>
      'लिंक साझाकरण के लिए आवश्यक है कि ऑब्जेक्ट \'लिंक साझाकरण की अनुमति दें (स्टैंडअलोन कमिट)\' सक्षम करके अपलोड किया गया हो';

  @override
  String get errorShareLinkExpiredOrRevoked =>
      'यह साझा लिंक समाप्त हो गया है, अपनी ओपन सीमा तक पहुँच गया है, या रद्द कर दिया गया है';

  @override
  String get errorShareCapsuleInvalid =>
      'अमान्य, क्षतिग्रस्त या अप्रमाणित S3S\\x01 साझा कैप्सूल अथवा लिंक कुंजी';

  @override
  String get allowLinkSharingToggleTitle =>
      'लिंक साझाकरण की अनुमति दें (स्टैंडअलोन सिंक कमिट)';

  @override
  String get allowLinkSharingToggleSubtitle =>
      'तेज़ __batch__ पूलिंग को बायपास करता है और एक समर्पित 1-ऑब्जेक्ट Autonomi DataMap कमिट करता है (सिंक + स्टैंडअलोन कमिट लॉक)।';

  @override
  String get allowLinkSharingLockedSyncBadge =>
      'लॉक्ड: सिंक्रोनस + स्टैंडअलोन कमिट';

  @override
  String get allowLinkSharingEnabledAnnouncement =>
      'लिंक साझाकरण सक्षम: अपलोड सिंक्रोनस स्टैंडअलोन कमिट पर लॉक हो गया';

  @override
  String get allowLinkSharingDisabledAnnouncement =>
      'लिंक साझाकरण अक्षम: अपलोड मानक निजी वॉल्ट मोड का उपयोग करता है';

  @override
  String get uploadShareOptionsMenuTitle =>
      'लिंक-साझाकरण विकल्पों के साथ अपलोड करें…';

  @override
  String get uploadShareOptionsMenuSubtitle =>
      'फ़ाइलें या फ़ोल्डर चुनें और वैकल्पिक रूप से स्टैंडअलोन लिंक साझाकरण सक्षम करें';

  @override
  String get uploadShareOptionsDialogTitle => 'अपलोड और लिंक-साझाकरण विकल्प';

  @override
  String get uploadShareOptionsFilesButton => 'फ़ाइलें चुनें';

  @override
  String get uploadShareOptionsFolderButton => 'फ़ोल्डर चुनें';

  @override
  String get shareLinkMenu => 'लिंक साझा करें';

  @override
  String get shareLinkButton => 'लिंक साझा करें';

  @override
  String shareLinkDialogTitle(String key) {
    return 'लिंक साझा करें: $key';
  }

  @override
  String get closeShareDialogSemantic => 'लिंक साझा संवाद बंद करें';

  @override
  String get shareOpsecCalloutTitle => 'P2P IP गोपनीयता और स्थायित्व सूचना';

  @override
  String get shareOpsecCalloutBody =>
      'शून्य-ज्ञान एन्क्रिप्शन फ़ाइल सामग्री और नाम छिपाता है, P2P UDP IP पैकेट नहीं। IP गुमनामी के लिए VPN या Tor उपयोग करें और मूल s3nomi ऐप से लिंक खोलें। इस लिंक को साझा करने पर इस फ़ाइल की डिक्रिप्शन कुंजी लिंक के # भाग में भी चली जाती है—इसलिए जो कोई भी उस लिंक को सहेजता है और फ़ाइल का Autonomi स्टोरेज मैप (datamap) हासिल कर लेता है, वह लिंक की अवधि समाप्त होने या रद्द किए जाने के बाद भी इस फ़ाइल को हमेशा के लिए डिक्रिप्ट कर सकता है।';

  @override
  String get shareIncludeFilenameTitle =>
      'एन्क्रिप्टेड कैप्सूल में फ़ाइल नाम शामिल करें';

  @override
  String get shareIncludeFilenameSubtitle =>
      'केवल साफ़ किए गए मूल नाम को क्लाइंट-एन्क्रिप्टेड कैप्सूल के भीतर सील करता है (गेटवे पर कभी सादे पाठ में नहीं)।';

  @override
  String get shareExpirationLabel => 'समाप्ति (क्लाइंट + गेटवे TTL)';

  @override
  String get shareTtlNone => 'कोई समाप्ति नहीं';

  @override
  String get shareTtl1Hour => '1 घंटा';

  @override
  String get shareTtl24Hours => '24 घंटे';

  @override
  String get shareTtl7Days => '7 दिन';

  @override
  String get shareTtl30Days => '30 दिन';

  @override
  String get shareMaxOpensLabel => 'अधिकतम बार खोलें';

  @override
  String get shareMaxOpensUnlimited => 'असीमित';

  @override
  String get shareMaxOpensBurnAfterReading => '1 (पढ़ने के बाद नष्ट)';

  @override
  String shareMaxOpensCountValue(int count) {
    return '$count बार';
  }

  @override
  String get shareMaxOpensCustomLabel => 'कस्टम अधिकतम सीमा (वैकल्पिक)';

  @override
  String get shareMaxOpensCustomHint =>
      'असीमित के लिए खाली छोड़ें या जैसे 10 दर्ज करें';

  @override
  String get createShareLinkButton => 'साझा लिंक बनाएँ';

  @override
  String get creatingShareLinkStatus => 'एन्क्रिप्टेड कैप्सूल सील हो रहा है…';

  @override
  String get shareLinkCreatedAnnouncement => 'शून्य-ज्ञान साझा लिंक बनाया गया';

  @override
  String get copyShareLinkButton => 'लिंक कॉपी करें';

  @override
  String get shareLinkCopiedAnnouncement =>
      'साझा लिंक क्लिपबोर्ड पर कॉपी किया गया';

  @override
  String get shareRawCiphertextBadge => 'कच्चा साइफ़रटेक्स्ट साझा लिंक';

  @override
  String get rawCiphertextShareDialogTitle => 'कच्चा साइफ़रटेक्स्ट साझा लिंक';

  @override
  String rawCiphertextShareDialogBody(String targetName) {
    return '\"$targetName\" में S3N v3 वॉल्ट आवरण नहीं है (बाहरी पूर्व-एन्क्रिप्शन)। कच्चा साइफ़रटेक्स्ट साझा लिंक बनाने से प्राप्तकर्ता बाहरी डिक्रिप्शन के लिए सीधे Autonomi से कच्चे एन्क्रिप्टेड बाइट्स डाउनलोड कर सकते हैं। जारी रखें?';
  }

  @override
  String get rawCiphertextShareConfirmButton =>
      'कच्चा साइफ़रटेक्स्ट लिंक बनाएँ';

  @override
  String get activeShareLinksHeading => 'सक्रिय साझा लिंक';

  @override
  String get noActiveShareLinksText =>
      'इस ऑब्जेक्ट के लिए अभी कोई सक्रिय साझा लिंक नहीं है।';

  @override
  String shareOpenCountLabel(int opens, String limit) {
    return 'खोला गया: $opens / $limit';
  }

  @override
  String get shareAdminDisabledBadge => 'AdminDisabled';

  @override
  String get revokeShareLinkButton => 'लिंक रद्द करें';

  @override
  String shareLinkRevokedAnnouncement(String shareId) {
    return 'साझा लिंक $shareId रद्द किया गया';
  }

  @override
  String get openSharedLinkCardTitle => 'साझा लिंक खोलें (शून्य-ब्राउज़र P2P)';

  @override
  String get openSharedLinkCardSubtitle =>
      'सीलबंद कैप्सूल प्राप्त करने, स्थानीय रूप से अनसील करने और सीधे मूल Autonomi QUIC से स्ट्रीम करने के लिए https://.../s/ या s3nomi://share/ लिंक पेस्ट करें (कोई ब्राउज़र JS/WASM या गेटवे GetObject नहीं)।';

  @override
  String get openSharedLinkButton => 'साझा लिंक खोलें (शून्य-ब्राउज़र P2P)';

  @override
  String get openSharedLinkDialogTitle =>
      'साझा लिंक खोलें (शून्य-ब्राउज़र P2P)';

  @override
  String get openShareUrlLabel => 'साझा लिंक URL';

  @override
  String get openShareUrlHint =>
      'https://s3nomi.link/s/sh_...#... या s3nomi://share/sh_...#...';

  @override
  String get pasteShareUrlButton => 'पेस्ट करें';

  @override
  String get openShareOriginLabel =>
      'गेटवे मूल URL (s3nomi:// डीप लिंक के लिए आवश्यक)';

  @override
  String get openShareOriginHint =>
      'https://gateway.example (https:// लिंक के लिए वैकल्पिक)';

  @override
  String get fetchShareCapsuleButton => 'लिंक सत्यापित व अनसील करें';

  @override
  String get openShareDownloadP2pButton => 'Autonomi P2P से डाउनलोड करें';

  @override
  String get openShareSaveAsButton => 'इस रूप में सहेजें…';

  @override
  String get openShareVerifiedV3ModeBadge => 'डिक्रिप्टेड (S3N v3 उप-कुंजी)';

  @override
  String get openShareRawModeWarningBadge =>
      'कच्चा साइफ़रटेक्स्ट (बाहरी पूर्व-एन्क्रिप्टेड)';

  @override
  String get openShareBlake3VerifiedBadge => 'BLAKE3 ETag सत्यापित';

  @override
  String get openShareHttp451Notice =>
      'HTTP 451 कानूनी कारणों से अनुपलब्ध — यह साझा लिंक गेटवे प्रशासन द्वारा अक्षम कर दिया गया है।';

  @override
  String openShareDownloadedAnnouncement(String savedPath) {
    return 'साझा फ़ाइल Autonomi P2P द्वारा $savedPath में सहेजी गई';
  }

  @override
  String openShareSizeLabel(String size) {
    return 'आकार: $size';
  }

  @override
  String openShareExpiresLabel(String expires) {
    return 'समाप्ति: $expires';
  }

  @override
  String errorTlsPostQuantumDowngraded(String details) {
    return 'पोस्ट-क्वांटम TLS 1.3 (X25519MLKEM768) या WebPKI सत्यापन विफल रहा ($details)। कोई नेटवर्क प्रॉक्सी, फ़ायरवॉल या अविश्वसनीय एंटरप्राइज़ रूट CA TLS को इंटरसेप्ट या डाउनग्रेड कर सकता है।';
  }

  @override
  String get enterpriseOsRootsSectionTitle =>
      'ट्रांसपोर्ट सुरक्षा और एंटरप्राइज़ TLS रूट्स';

  @override
  String get allowEnterpriseOsRootsTitle =>
      'OS एंटरप्राइज़ रूट CA पर भरोसा करें (कॉर्पोरेट / MDM प्रॉक्सी विकल्प)';

  @override
  String get allowEnterpriseOsRootsSubtitle =>
      'डिफ़ॉल्ट बंद: s3nomi.net सख़्त WebPKI + TLS 1.3 X25519MLKEM768 पोस्ट-क्वांटम ट्रांसपोर्ट लागू करता है। केवल अधिकृत कॉर्पोरेट TLS-निरीक्षण प्रॉक्सी के पीछे सक्षम करें।';

  @override
  String get tlsInspectionActiveWarningBadge =>
      'TLS निरीक्षण सक्रिय — पोस्ट-क्वांटम ट्रांसपोर्ट एंड-टू-एंड नहीं है।';

  @override
  String get enterpriseOsRootsEnabledAnnouncement =>
      'OS एंटरप्राइज़ रूट CA सक्षम किए गए। TLS निरीक्षण चेतावनी सक्रिय है।';

  @override
  String get enterpriseOsRootsDisabledAnnouncement =>
      'सख़्त WebPKI पोस्ट-क्वांटम ट्रांसपोर्ट बहाल किया गया।';

  @override
  String get generateQuantumSafePassphraseButton =>
      '256-बिट क्वांटम-सुरक्षित पासफ़्रेज़ बनाएँ';

  @override
  String get generateQuantumSafePassphraseSemantic =>
      '256-बिट क्रिप्टोग्राफ़िक रूप से यादृच्छिक क्वांटम-सुरक्षित वॉल्ट पासफ़्रेज़ बनाएँ';

  @override
  String get quantumSafePassphraseGeneratedAnnouncement =>
      '256-बिट क्वांटम-सुरक्षित पासफ़्रेज़ बनाया गया (128-बिट ग्रोवर पोस्ट-क्वांटम मार्जिन)। कनेक्ट करने से पहले बैकअप सहेजें।';

  @override
  String pqMarginBelowThresholdLabel(int pqBits) {
    return 'पोस्ट-क्वांटम मार्जिन: ~$pqBits-बिट ग्रोवर (< 80-बिट — क्वांटम खोज के प्रति संवेदनशील; 256-बिट जनरेटर उपयोग करें)';
  }

  @override
  String pqMarginModerateLabel(int pqBits) {
    return 'पोस्ट-क्वांटम मार्जिन: ~$pqBits-बिट ग्रोवर (80–127-बिट मध्यम मार्जिन; >= 128-बिट अनुशंसित)';
  }

  @override
  String pqMarginQuantumSafeLabel(int pqBits) {
    return 'पोस्ट-क्वांटम मार्जिन: >= $pqBits-बिट ग्रोवर (क्वांटम-सुरक्षित 128-बिट+ सुरक्षा)';
  }

  @override
  String errorServerObjectSwapDetected(String details) {
    return 'सुरक्षा चेतावनी: सर्वर ऑब्जेक्ट-स्वैप का पता चला ($details)। गेटवे ने अन्य बकेट या कुंजी से बँधा साइफ़रटेक्स्ट लौटाया। डाउनलोड निरस्त किया गया।';
  }

  @override
  String errorServerFakeCommitDetected(String details) {
    return 'सुरक्षा चेतावनी: असत्यापित या नकली Autonomi कमिट का पता चला ($details)। आउट-ऑफ़-बैंड P2P चंक सत्यापन विफल रहा।';
  }

  @override
  String errorServerRollbackDetected(String details) {
    return 'सुरक्षा चेतावनी: सर्वर स्थिति रोलबैक का पता चला ($details)। बकेट युग आपकी पिछली सत्यापित स्थिति से पीछे चला गया।';
  }

  @override
  String errorSubscriptionLapsedNaturalExpiry(String details) {
    return 'सदस्यता समाप्त ($details)। लेखन और गेटवे पठन रुके हुए हैं, पर आपका 64 MiB संप्रभु मैनिफ़ेस्ट बचाव कोटा निःशुल्क Autonomi P2P रिकवरी के लिए उपलब्ध है।';
  }

  @override
  String get privacyProxyReadSectionTitle => 'डाउनलोड रूटिंग और IP गोपनीयता';

  @override
  String get privacyProxyReadToggleTitle =>
      'प्राइवेसी प्रॉक्सी रीड (सीधे P2P के बजाय गेटवे HTTPS से डाउनलोड रूट करें)';

  @override
  String get privacyProxyReadToggleSubtitle =>
      'Web Vault में डिफ़ॉल्ट रूप से चालू और डेस्कटॉप व मोबाइल पर बंद (0-ईग्रेस सीधा Autonomi P2P)। P2P नोड्स से अपना IP छिपाने के लिए गेटवे HTTPS से डाउनलोड रूट करता है; यह आपकी 10x वार्षिक ईग्रेस सीमा में गिना जाता है और सार्वजनिक /s/ लिंक पर लागू नहीं होता।';

  @override
  String get privacyProxyReadActiveBadge =>
      'कमिटेड (P2P स्पॉट-चेक छोड़ा गया — प्राइवेसी प्रॉक्सी सक्रिय)';

  @override
  String get privacyProxyReadEnabledAnnouncement =>
      'प्राइवेसी प्रॉक्सी रीड सक्षम। डाउनलोड गेटवे HTTPS से रूट होंगे।';

  @override
  String get privacyProxyReadDisabledAnnouncement =>
      'सीधा Autonomi P2P रीड बहाल किया गया।';

  @override
  String get commitUnverifiedNoUdpLabel =>
      'कमिटेड (असत्यापित — आउटबाउंड UDP P2P अनुपलब्ध)';

  @override
  String get bucketVersioningSectionTitle =>
      'बकेट वर्ज़निंग और रैनसमवेयर सुरक्षा';

  @override
  String get versioningModeUnversionedTitle => 'अवर्ज़नित';

  @override
  String get versioningModeEconomicCoalescedTitle =>
      'पोस्ट-कमिट वर्ज़निंग (EconomicCoalesced — कोटा बचाने हेतु 15मि–6घं स्पूल विंडो में त्वरित ओवरराइट संयोजित करता है)';

  @override
  String get versioningModeStrictS3Title =>
      'रैनसमवेयर-सुरक्षित तत्काल वर्ज़निंग (StrictS3 — प्रत्येक स्पूल व कमिट ओवरराइट को तुरंत सुरक्षित रखता है)';

  @override
  String bucketVersioningUpdatedAnnouncement(String mode) {
    return 'बकेट वर्ज़निंग मोड $mode पर अपडेट किया गया।';
  }

  @override
  String pendingAccountNoticesBannerText(int count) {
    return 'आपके पास $count अपठित वैधानिक या खाता सूचना(एँ) हैं।';
  }

  @override
  String get viewAccountNoticesButton => 'सूचनाएँ देखें';

  @override
  String get accountNoticesDialogTitle => 'शून्य-ईमेल खाता और वैधानिक सूचनाएँ';

  @override
  String get dmcaCounterNoticeOpsecWarning =>
      'OpSec चेतावनी: 17 U.S.C. § 512(g)(3) के अंतर्गत प्रति-सूचना दायर करने पर कानूनी रूप से आपका वास्तविक कानूनी नाम, भौतिक पता और अमेरिकी संघीय न्यायालय क्षेत्राधिकार की सहमति प्रकट करना अनिवार्य है। यदि आपकी सुरक्षा के लिए गुमनामी आवश्यक है तो प्रति-सूचना दायर न करें।';

  @override
  String get acknowledgeNoticeButton => 'सूचना स्वीकार करें';

  @override
  String noticeAcknowledgedAnnouncement(String noticeId) {
    return 'सूचना $noticeId स्वीकार की गई।';
  }

  @override
  String get subscriptionLapsedRescueBannerText =>
      'सदस्यता समाप्त — आपका डेटा Autonomi P2P पर सुरक्षित है। निःशुल्क रीड-ओनली P2P रिकवरी माउंट करने हेतु अपने 64 MiB बचाव कोटा में संप्रभु मैनिफ़ेस्ट निर्यात करें।';

  @override
  String get subscriptionLapsedRescueActionButton =>
      'सदस्यता समाप्त — अपना संप्रभु .s3nomi-manifest.v3 निर्यात करें और निःशुल्क P2P रीड-ओनली रिकवरी माउंट करें';

  @override
  String get dismissErrorTooltip => 'ख़ारिज करें';

  @override
  String get errorUpdateRollbackRejected =>
      'सुरक्षा चेतावनी: सॉफ़्टवेयर अपडेट अस्वीकार कर दिया गया क्योंकि इसकी अनुक्रम संख्या आपके डिवाइस के सत्यापित स्तर से नीचे चली गई है।';

  @override
  String get errorUpdateSignatureInvalid =>
      'सुरक्षा चेतावनी: सॉफ़्टवेयर अपडेट मैनिफ़ेस्ट अनिवार्य 2-of-2 Ed25519 + FIPS 204 ML-DSA-65 हस्ताक्षर सत्यापन में विफल रहा।';

  @override
  String get errorUpdateWitnessMismatch =>
      'सुरक्षा चेतावनी: Autonomi ML-DSA-65 Pointer साक्षी HTTPS रिलीज़ मैनिफ़ेस्ट से मेल नहीं खाता या विभाजित है (संभावित CDN धोखाधड़ी)।';

  @override
  String get errorUpdateArchiveTampered =>
      'सुरक्षा चेतावनी: स्टेज किए गए अपडेट संग्रह या निकाले गए बाइनरी की अखंडता डाइजेस्ट, पथ सुरक्षा या लिंक जाँच विफल रही।';

  @override
  String get softwareUpdatesSectionTitle =>
      'सॉफ़्टवेयर अपडेट और पोस्ट-क्वांटम रिलीज़ सत्यापन';

  @override
  String compiledReleaseVersionSeqLabel(String version, String seq) {
    return 'संकलित रिलीज़: v$version (अनुक्रम $seq)';
  }

  @override
  String releaseRootFingerprintLabel(String fingerprint) {
    return 'ऑफ़लाइन रूट BLAKE3: $fingerprint';
  }

  @override
  String get updatesRequireUserConfirmationNote =>
      '2-of-2 Ed25519 + FIPS 204 ML-DSA-65 ऑफ़लाइन रूट द्वारा सत्यापित; आपकी स्पष्ट पुष्टि के बिना अपडेट कभी स्वतः इंस्टॉल नहीं होते।';

  @override
  String webOriginAttestedUpdateNotice(String version) {
    return 'ब्राउज़र Web/WASM बिल्ड मूल स्थान पर सत्यापित होते हैं (v$version)। परिनियोजित फ़ाइलों का ऑडिट s3nomi-cli audit-web से करें; वेब पर नेटिव स्व-अपडेट उपयोग नहीं होता।';
  }

  @override
  String storeManagedUpdateNotice(String version) {
    return 'ऐप अपडेट आपके डिवाइस ऐप स्टोर द्वारा प्रबंधित होते हैं (इंस्टॉल संस्करण v$version)। स्टोर-वितरित बिल्ड में इन-ऐप बाइनरी स्व-अपडेट अक्षम हैं।';
  }

  @override
  String get checkForUpdatesButton => 'अपडेट की जाँच करें';

  @override
  String get checkingForUpdatesButton => 'अपडेट जाँचे जा रहे हैं...';

  @override
  String updateUpToDateTitle(String version) {
    return 'अप-टू-डेट (v$version)';
  }

  @override
  String updateAvailableTitle(String version) {
    return 'सत्यापित अपडेट उपलब्ध: v$version';
  }

  @override
  String updateManifestSeqLabel(String seq, String minSeq) {
    return 'मैनिफ़ेस्ट अनुक्रम: $seq (न्यूनतम अनुमत: $minSeq)';
  }

  @override
  String updateTargetBlake3Label(String targetName, String digest) {
    return 'लक्ष्य $targetName BLAKE3: $digest';
  }

  @override
  String get updateWitnessVerifiedP2pBadge =>
      'Autonomi ML-DSA-65 Pointer साक्षी: P2P द्वारा सत्यापित';

  @override
  String get updateWitnessUnverifiedNoUdpBadge =>
      'Autonomi ML-DSA-65 Pointer साक्षी: असत्यापित (आउटबाउंड UDP P2P अनुपलब्ध)';

  @override
  String get updateWitnessSkippedPrivacyProxyBadge =>
      'Autonomi ML-DSA-65 Pointer साक्षी: छोड़ा गया (प्राइवेसी प्रॉक्सी सक्रिय)';

  @override
  String get updateCurrentEpochRevokedBanner =>
      'सुरक्षा चेतावनी: हस्ताक्षरित मैनिफ़ेस्ट द्वारा इस संकलित रिलीज़ का युग निरस्त कर दिया गया है। सत्यापित मिरर से तुरंत अपग्रेड करें।';

  @override
  String updateManifestStaleWarningBanner(String mirrorUrl) {
    return 'अपडेट मैनिफ़ेस्ट पुराना (>90 दिन) — Codeberg ($mirrorUrl) / Autonomi आउट-ऑफ़-बैंड मिरर जाँचें।';
  }

  @override
  String get updateManualConfirmInstallNote =>
      'मैन्युअल रूप से इंस्टॉल करने से पहले ऊपर दिए गए सत्यापित संस्करण और BLAKE3 डाइजेस्ट की समीक्षा करें। s3nomi कभी भी चुपचाप अपडेट स्वतः इंस्टॉल नहीं करता।';

  @override
  String get errorGuardianShareCorrupt =>
      'संरक्षक रिकवरी शेयर MAC प्रमाणीकरण या S3G\\x01 कैप्सूल डिक्रिप्शन में विफल रहा।';

  @override
  String get errorGuardianSetMismatch =>
      'संरक्षक रिकवरी शेयर अलग-अलग रिकवरी सेट के हैं या उनके पैरामीटर मेल नहीं खाते।';

  @override
  String get errorGuardianDuplicateShare =>
      'डुप्लिकेट संरक्षक रिकवरी शेयर इंडेक्स दिया गया है; प्रत्येक शेयर कार्ड अद्वितीय होना चाहिए।';

  @override
  String get errorGuardianInsufficientShares =>
      'आवश्यक रिकवरी सीमा तक पहुँचने के लिए पर्याप्त वैध संरक्षक रिकवरी शेयर नहीं हैं।';

  @override
  String get errorProfileSecurityEpochDowngrade =>
      'यह सील की गई स्थानीय वॉल्ट प्रोफ़ाइल s3nomi के नए सुरक्षा युग द्वारा बनाई गई थी। डाउनग्रेड हमलों को रोकने के लिए पुराने बाइनरी पर खोलने से अस्वीकार किया जा रहा है—अनलॉक करने के लिए s3nomi अपडेट करें।';

  @override
  String get errorConnKitCanaryAlreadyExists =>
      'यह वॉल्ट बकेट पहले से ही एक एन्क्रिप्शन कुंजी के साथ प्रारंभ किया गया है, और केवल-कनेक्शन सेटअप फ़ाइल (\"conn\") में कोई वॉल्ट कुंजी नहीं होती। अपने वॉल्ट पासफ़्रेज़, पूरी रिकवरी किट, या 2-में-से-3 फैमिली गार्जियन कार्ड से अनलॉक करें।';

  @override
  String get errorRecoveryKitBackupRequired =>
      'इस नई बनाई गई वॉल्ट कुंजी के लिए अपनी पूरी रिकवरी किट सहेजने और पुष्टि करने तक अपलोड लॉक हैं।';

  @override
  String get errorWeakLocalProfilePassphrase =>
      'स्थानीय अनलॉक पासफ़्रेज़ बहुत कमज़ोर है (संख्यात्मक पिन और छोटे पासवर्ड ऑफ़लाइन तेज़ी से क्रैक हो जाते हैं)। उच्च एन्ट्रॉपी वाले कम से कम 12 अक्षर दर्ज करें या बहु-शब्द पासफ़्रेज़ जनरेट करें।';

  @override
  String get vaultPostureSectionTitle =>
      'स्थानीय वॉल्ट सुरक्षा मुद्रा (शून्य OS कीचेन)';

  @override
  String get vaultPostureSealedProfileTitle =>
      'सील की गई स्थानीय प्रोफ़ाइल (.s3nomi-profile.v3)';

  @override
  String get vaultPostureEphemeralTitle => 'अस्थायी';

  @override
  String get localUnlockPassphraseLabel => 'स्थानीय अनलॉक पासफ़्रेज़';

  @override
  String get localUnlockPassphraseHint =>
      'कम से कम 12 अक्षर (4–6 अंकों के पिन से बचें)';

  @override
  String get saveSealedLocalProfileButton =>
      'स्थानीय प्रोफ़ाइल सील करें और सहेजें';

  @override
  String get unlockSealedLocalProfileButton => 'सील की गई प्रोफ़ाइल अनलॉक करें';

  @override
  String get deleteSealedLocalProfileButton =>
      'सील की गई स्थानीय प्रोफ़ाइल मिटाएँ';

  @override
  String get importColdRecoveryKitButton => 'सेटअप टोकन या किट आयात करें';

  @override
  String get webSealedProfileOptInDisclosure =>
      'ब्राउज़र स्टोरेज चेतावनी: ब्राउज़र स्टोरेज में सील की गई प्रोफ़ाइल सहेजने से 64 MiB Argon2id से गुप्त डेटा सुरक्षित रहता है, लेकिन आपकी स्थानीय ब्राउज़र प्रोफ़ाइल कॉपी करने वाला कोई भी व्यक्ति ऑफ़लाइन पासफ़्रेज़ क्रैक करने का प्रयास कर सकता है। उच्च-एन्ट्रॉपी स्थानीय अनलॉक पासफ़्रेज़ का उपयोग करें।';

  @override
  String get lowEntropyTabletPinWarning =>
      'भौतिक चोरी चेतावनी: यदि यह टैबलेट चोरी हो जाता है, तो कम-एन्ट्रॉपी स्थानीय पिन ऑफ़लाइन क्रैक किए जा सकते हैं। चोरी-गए-डिवाइस के लिए 1-क्लिक कुंजी रोटेशन तैयार रखें।';

  @override
  String get saveCompleteRecoveryKitGateTitle =>
      'अपलोड करने से पहले अपनी पूर्ण रिकवरी किट सहेजें';

  @override
  String get saveCompleteRecoveryKitGateBody =>
      'आपकी आयातित कनेक्शन फ़ाइल (\"conn\") में कोई एन्क्रिप्शन कुंजी नहीं थी, इसलिए s3nomi ने RAM में एक नई 256-बिट वॉल्ट कुंजी बनाई। अभी अपनी पूरी रिकवरी किट डाउनलोड करें—पुष्टि होने तक अपलोड लॉक रहेंगे।';

  @override
  String get downloadCompleteRecoveryKitButton =>
      'पूर्ण .s3nomi-kit डाउनलोड करें';

  @override
  String get confirmRecoveryKitSavedCheckbox =>
      'मैंने अपनी पूरी रिकवरी किट ऑफ़लाइन सहेज ली है';

  @override
  String get confirmAndUnlockUploadsButton =>
      'बैकअप की पुष्टि करें और अपलोड अनलॉक करें';

  @override
  String get offlineRecoveryUnlockMethodLabel => 'ऑफ़लाइन कुंजी स्रोत';

  @override
  String get offlineRecoveryMethodPassphrase => 'मास्टर पासफ़्रेज़';

  @override
  String get offlineRecoveryMethodKit => 'रिकवरी किट या सेटअप टोकन';

  @override
  String get offlineRecoveryMethodSealedProfile =>
      'सील की गई प्रोफ़ाइल (.s3nomi-profile.v3)';

  @override
  String get offlineRecoveryMethodGuardian =>
      '2-में-से-3 फ़ैमिली गार्जियन कार्ड';

  @override
  String get pickColdRecoveryKitFileButton => '.s3nomi-kit फ़ाइल चुनें';

  @override
  String get allowLowEntropyTabletPinSwitchLabel =>
      'समर्पित टैबलेट के लिए छोटा PIN अनुमति दें (कम ऑफ़लाइन चोरी सुरक्षा)';

  @override
  String get webSealedProfileOptInSwitchLabel =>
      'मैं ब्राउज़र-प्रोफ़ाइल चोरी के जोखिम स्वीकार करता हूँ — स्थानीय सील की गई प्रोफ़ाइल सक्षम करें';

  @override
  String get postureGuardianSharesSectionTitle =>
      '2-में-से-3 फ़ैमिली गार्जियन कार्ड (.s3nomi-guardian)';

  @override
  String get pickColdGuardianSharesButton =>
      'गार्जियन शेयर फ़ाइलें चुनें (.s3nomi-guardian)';

  @override
  String get coldGuardianSharesInputLabel => 'गार्जियन शेयर URI या किट JSON';

  @override
  String get coldGuardianSharesInputHint =>
      '2 या अधिक A-Z2-7 QR कोड चिपकाएँ (पुरानी शीट स्वीकार्य)';

  @override
  String get unlockWithGuardianSharesButton => 'गार्जियन शेयर से अनलॉक करें';

  @override
  String get keylessOnboardingCardTitle =>
      'त्वरित बिना-कुंजी वॉल्ट सेटअप और कुंजी रोटेशन';

  @override
  String get keylessOnboardingCardSubtitle =>
      '6 मैनुअल फ़ील्ड टाइप किए बिना नया वॉल्ट क्लेम करें, इस डिवाइस को 12-अक्षर वाले पोस्ट-क्वांटम कोड से पेयर करें, या रोटेट की गई S3 कुंजी लागू करें।';

  @override
  String get onboardingOptionScanQrTitle => 'पेयरिंग QR स्कैन करें';

  @override
  String get onboardingOptionImportKitTitle =>
      'सेटअप टोकन पेस्ट करें या किट आयात करें';

  @override
  String get onboardingOptionPairCodeTitle => '12-अक्षर कोड से पेयर करें';

  @override
  String get onboardingPickQrFileButton => 'QR SVG / फ़ाइल लोड करें';

  @override
  String get pasteSetupTokenAndClearClipboardButton =>
      'सेटअप टोकन चिपकाएँ और क्लिपबोर्ड साफ़ करें';

  @override
  String get clipboardClearedAfterPasteNotice =>
      'सेटअप टोकन RAM में आयात हो गया और OS क्लिपबोर्ड से साफ़ कर दिया गया।';

  @override
  String get pairingRelayOriginLabel => 'पेयरिंग रिले ऑरिजिन';

  @override
  String get pairingRelayOriginHint => 'https://s3nomi.net';

  @override
  String get startPairingCodeButton => '12-अक्षर पेयरिंग कोड जनरेट करें';

  @override
  String get cancelPairingCodeButton => 'पेयरिंग कोड रद्द करें';

  @override
  String pairingCodeInstructions(int seconds) {
    return 'अपनी s3nomi.net /welcome या कुंजी रोटेशन स्क्रीन पर $seconds सेकंड के भीतर यह 12-अक्षर SLOT4-SAS4-PIN4 कोड दर्ज करें। आपका स्थानीय PIN4 कभी इस डिवाइस से बाहर नहीं जाता।';
  }

  @override
  String pairingCodeCountdownLabel(int seconds) {
    return '$seconds सेकंड में समाप्त — X-Wing हाइब्रिड सील की प्रतीक्षा…';
  }

  @override
  String get checkPairingCodeNowButton => 'अभी पेयरिंग स्थिति जाँचें';

  @override
  String visualVaultFingerprintLabel(String words) {
    return 'वॉल्ट और बिल्ड फ़िंगरप्रिंट: $words';
  }

  @override
  String get objectPathEncryptionModeTitle =>
      'ऑब्जेक्ट पथ और फ़ाइल नाम गोपनीयता मोड';

  @override
  String get objectPathModeEncryptedSivLabel =>
      'एन्क्रिप्टेड पथ (प्रिफ़िक्स-संरक्षी SIV — डिफ़ॉल्ट)';

  @override
  String get objectPathModeEncryptedSivSubtitle =>
      'वर्चुअल फ़ोल्डर और --require-opaque-keys को सुरक्षित रखते हुए फ़ोल्डर और फ़ाइल नामों को नियतात्मक रूप से एन्क्रिप्ट करता है (एक्सटेंशन के बिना base64url)।';

  @override
  String get objectPathModeCleartextLabel => 'सादा पथ (बाहरी S3 CLI इंटरऑप)';

  @override
  String get objectPathModeCleartextSubtitle =>
      'S3 ऑब्जेक्ट कुंजियों को बाहरी AWS/rclone CLI द्वारा पठनीय रखता है (path-style उपयोग करें: addressing_style = path, force_path_style = true, -o s3.bucket-lookup=path)। सादे फ़ाइल नामों में कभी PII या ePHI न रखें।';

  @override
  String get rotationAppliedResealPrompt =>
      'आपकी वॉल्ट कुंजी को सुरक्षित रखते हुए S3 क्रेडेंशियल रोटेट हो गए। .s3nomi-profile.v3 को परमाणु रूप से पुनः सील करने के लिए अपना स्थानीय अनलॉक पासफ़्रेज़ दर्ज करें।';

  @override
  String get resealProfileAfterRotationButton =>
      'रोटेट की गई कुंजी से प्रोफ़ाइल पुनः सील करें';

  @override
  String get errorPairingCodeInvalid =>
      'अमान्य 12-अक्षर पेयरिंग कोड। तीनों 4-अक्षर समूह दर्ज करें (उदा. K7M4-9R2W-T8X3)।';

  @override
  String get errorPairingSasMismatch =>
      'पेयरिंग सत्यापन विफल रहा (SAS/PIN असंगति या रिले सिफ़रटेक्स्ट से छेड़छाड़)। रद्द करें और नया 12-अक्षर कोड जनरेट करें।';

  @override
  String get errorPairingSlotExpired =>
      'पेयरिंग कोड की समय-सीमा समाप्त हो गई या पहले ही उपयोग हो चुका है (120-सेकंड सीमा)। नया 12-अक्षर कोड जनरेट करें।';

  @override
  String get scanOnboardingQrCameraButton => 'कैमरे से QR स्कैन करें';

  @override
  String get errorCameraPermissionDenied =>
      'कैमरा एक्सेस अस्वीकृत कर दिया गया। सिस्टम सेटिंग्स में कैमरा अनुमति सक्षम करें, या QR छवि/SVG फ़ाइल लोड करें, सेटअप टोकन चिपकाएँ, या 12-अक्षर कोड से पेयर करें।';

  @override
  String get errorCameraUnavailable =>
      'इस डिवाइस पर कोई कैमरा उपलब्ध नहीं है या ब्राउज़र नीति कैमरा कैप्चर को रोकती है। QR फ़ाइल लोड करें, सेटअप टोकन चिपकाएँ, या 12-अक्षर कोड से पेयर करें।';

  @override
  String get recoverVaultWithFamilyButton =>
      'परिवार के साथ वॉल्ट पुनर्प्राप्त करें';

  @override
  String get helpFamilyMemberRecoverButton =>
      'परिवार के सदस्य की पुनर्प्राप्ति में मदद करें';

  @override
  String get guardianRecoverySheetTitle => 'फ़ैमिली गार्जियन वॉल्ट रिकवरी';

  @override
  String get guardianRecoverySheetSubtitle =>
      'परिवार के मददगारों के साथ दूरस्थ फ़ोन कॉल से एक्सेस बहाल करें (शून्य यात्रा, मददगार डिवाइस पर शून्य कुंजी उजागर) या ऑफ़लाइन 2 सुरक्षा कार्ड स्कैन करें।';

  @override
  String get guardianWorkflowPhoneCallTab => 'परिवार से फ़ोन कॉल';

  @override
  String get guardianWorkflowOfflineScanTab => '2 सुरक्षा कार्ड स्कैन करें';

  @override
  String get guardianWorkflowHelperSendTab => 'परिवार की मदद करें';

  @override
  String get guardianPhoneCallStep1Helper =>
      'वैकल्पिक: पहले अपना मुद्रित शेयर #1 फ्रिज सुरक्षा कार्ड स्कैन या लोड करें ताकि फ़ोन पर केवल 1 पारिवारिक मददगार की आवश्यकता हो।';

  @override
  String guardianQuorumProgressReadyBadge(
    int collected,
    int required,
    String setCode,
  ) {
    return '$required में से $collected शेयर तैयार ✓ (सेट $setCode)';
  }

  @override
  String guardianSecondRescueCodePrompt(
    int collected,
    int required,
    String setCode,
  ) {
    return '$required में से $collected शेयर प्राप्त ✓ (सेट $setCode) — यह अगला रेस्क्यू कोड अपने अगले मददगार को पढ़कर सुनाएँ:';
  }

  @override
  String get guardianScanSafetyCardCameraButton =>
      'कैमरे से सुरक्षा कार्ड स्कैन करें';

  @override
  String get guardianLoadSafetyCardFileButton =>
      'सुरक्षा कार्ड फ़ाइल लोड करें (.s3nomi-guardian / SVG)';

  @override
  String get guardianManualShareUriLabel => 'या सुरक्षा कार्ड URI चिपकाएँ';

  @override
  String get guardianManualShareUriHint => 'ABCD2345... (पुराने URI स्वीकार्य)';

  @override
  String get guardianStageShareButton => 'सुरक्षा कार्ड जोड़ें';

  @override
  String get guardianClearStagedSharesButton => 'स्कैन किए गए कार्ड रीसेट करें';

  @override
  String get guardianGetRescueCodeButton =>
      '12-अक्षर रेस्क्यू कोड प्राप्त करें';

  @override
  String guardianPhoneCallCodeInstructions(int seconds) {
    return 'यह 12-अक्षर कोड $seconds सेकंड के भीतर अपने पारिवारिक मददगार को पढ़कर सुनाएँ। उनका डिवाइस केवल उनका एन्क्रिप्टेड शेयर आगे भेजता है — आपकी वॉल्ट कुंजी कभी उनकी डिवाइस मेमोरी में नहीं जाती।';
  }

  @override
  String guardianOfflineScanInstructions(int threshold) {
    return '100% ऑफ़लाइन बचाव: स्थानीय RAM में अपना वॉल्ट पुनर्निर्मित करने के लिए एक ही सेट (#XXXX) से $threshold सुरक्षा कार्ड स्कैन करें या चुनें।';
  }

  @override
  String get guardianOfflineManifestToggleTitle =>
      'ऑफ़लाइन Autonomi P2P मैनिफ़ेस्ट बचाव (गेटवे ऑफ़लाइन)';

  @override
  String get guardianOfflineManifestToggleSubtitle =>
      's3nomi गेटवे से संपर्क किए बिना संलग्न K_rec-सील्ड .s3nomi-manifest.v3 को सीधे रीड-ओनली आउट-ऑफ़-बैंड P2P रिकवरी में माउंट करें।';

  @override
  String get guardianHelperSelectHeldShareLabel =>
      'सहेजा गया पारिवारिक शेयर चुनें';

  @override
  String get guardianHelperNoHeldSharesHint =>
      'अभी तक कोई सहेजा गया पारिवारिक शेयर नहीं है — नीचे .s3nomi-guardian फ़ाइल चुनें या सेटिंग्स → सहेजे गए पारिवारिक शेयर में जोड़ें।';

  @override
  String get guardianHelperPickOneOffShareButton =>
      '.s3nomi-guardian फ़ाइल चुनें';

  @override
  String get guardianHelperPairingCodeLabel =>
      'परिवार के सदस्य का 12-अक्षर रेस्क्यू कोड';

  @override
  String get guardianHelperPairingCodeHint => 'K7M4-9R2W-T8X3';

  @override
  String get guardianHelperSendShareButton =>
      'SAS सत्यापित करें और एन्क्रिप्टेड शेयर भेजें';

  @override
  String get guardianHelperShareSentSuccess =>
      'X-Wing से सील किया गया एन्क्रिप्टेड गार्जियन शेयर भेजा गया! किसी भी पारिवारिक वॉल्ट कुंजी ने इस डिवाइस को नहीं छुआ।';

  @override
  String get stolenDeviceRotationBannerTitle =>
      'क्या आपका पुराना डिवाइस चोरी हो गया था?';

  @override
  String get stolenDeviceRotationBannerBody =>
      'अपनी वॉल्ट कुंजी सुरक्षित रखते हुए एक क्लिक में गेटवे पर अपने पुराने डिवाइस के S3 क्रेडेंशियल निष्क्रिय करें, फिर किसी भी चोरी हुए फ्रिज कार्ड को निरस्त करने के लिए एक नया 2-में-से-3 फ़ैमिली सेफ़्टी नेट बनाएँ।';

  @override
  String get deactivateStolenDeviceButton =>
      'पुराने डिवाइस की एक्सेस निष्क्रिय करें';

  @override
  String get stolenDeviceRotatedSupersedePrompt =>
      'पुराने डिवाइस की S3 एक्सेस निष्क्रिय हो गई! यदि कहा जाए तो अपनी स्थानीय प्रोफ़ाइल पुनः सील करें, और अपने पुराने कार्ड निरस्त करने के लिए अभी नया 2-में-से-3 फ़ैमिली सेफ़्टी नेट बनाएँ।';

  @override
  String get mintSupersedingGuardianSetButton =>
      'नया 2-में-से-3 सेफ़्टी नेट बनाएँ';

  @override
  String get familySafetyNetSectionTitle =>
      'फ़ैमिली सेफ़्टी नेट (शून्य-कस्टडी शमीर रिकवरी)';

  @override
  String get familySafetyNetSectionSubtitle =>
      'एक एन्क्रिप्टेड रिकवरी कैप्सूल को 2-में-से-3 (ग्रैंडपैरेंट प्रीसेट) या अधिकतम 5 कार्डों में विभाजित करें। कोई भी एकल कार्ड आपका खाता नाम, बकेट या कुंजियाँ उजागर नहीं करता।';

  @override
  String get setUpFamilySafetyNetButton =>
      'फ़ैमिली सेफ़्टी नेट सेट अप करें (2-में-से-3)';

  @override
  String get guardianWizardTitle => 'फ़ैमिली सेफ़्टी नेट सेट अप करें';

  @override
  String get guardianQuorumPresetLabel =>
      'रिकवरी कोरम (कुल कार्डों में से आवश्यक कार्ड)';

  @override
  String get guardianQuorumPresetGrandparent2of3 =>
      '2-में-से-3 कार्ड — ग्रैंडपैरेंट प्रीसेट (अनुशंसित)';

  @override
  String guardianQuorumPresetOption(int threshold, int total) {
    return '$total-में-से-$threshold कार्ड';
  }

  @override
  String get guardianIncludeManifestToggleTitle =>
      'एन्क्रिप्टेड P2P मैनिफ़ेस्ट स्नैपशॉट संलग्न करें (.s3nomi-guardian-kit)';

  @override
  String get guardianIncludeManifestToggleSubtitle =>
      'आपके वर्तमान Autonomi DataMap निर्देशांकों को K_rec के अंतर्गत एक नए नॉन्स के साथ सील करता है ताकि गेटवे ऑफ़लाइन होने पर भी परिवार सीधे Autonomi से फ़ाइलें पुनर्प्राप्त कर सके।';

  @override
  String get guardianMintCardsButton => 'पारिवारिक सुरक्षा कार्ड बनाएँ';

  @override
  String guardianMintedSetHeader(String setBadge, int threshold, int total) {
    return 'फ़ैमिली सेफ़्टी नेट तैयार — सेट $setBadge ($total-में-से-$threshold)';
  }

  @override
  String get guardianShare1FridgeRoleTitle =>
      'कार्ड #1 — फ्रिज / बाइंडर सुरक्षा कार्ड (प्रिंट करने योग्य 21:1 SVG)';

  @override
  String get guardianShare1FridgeRoleSubtitle =>
      'प्रिंट करें और घर पर रखें। इसमें कोई पठनीय खाता नाम, बकेट या कुंजी नहीं है — आकस्मिक आगंतुकों से सुरक्षित।';

  @override
  String get guardianShare2PrimaryHelperTitle =>
      'कार्ड #2 — प्राथमिक पारिवारिक मददगार (पोता-पोती / रिश्तेदार)';

  @override
  String get guardianShare3BackupHelperTitle =>
      'कार्ड #3 — बैकअप मददगार / एस्टेट दस्तावेज़';

  @override
  String guardianShareExtraHelperTitle(int index) {
    return 'कार्ड #$index — अतिरिक्त पारिवारिक मददगार';
  }

  @override
  String get guardianExportPrintableFridgeSvgButton =>
      'प्रिंट करने योग्य फ्रिज सुरक्षा शीट सहेजें (.svg)';

  @override
  String get guardianPlainMatrixToggleTitle =>
      'वॉल आर्ट / प्लेन मैट्रिक्स (.svg)';

  @override
  String get guardianPlainMatrixToggleSubtitle =>
      'बिना किसी शीर्षक, लेबल या ऐप पहचानकर्ता के अनब्रांडेड काले-सफ़ेद QR मैट्रिक्स शीट निर्यात करता है (ऐप के भीतर सामान्य रूप से स्कैन होता है)।';

  @override
  String get guardianExportPlainMatrixSvgButton =>
      'प्लेन मैट्रिक्स QR शीट सहेजें (.svg)';

  @override
  String guardianExportHelperShareFileButton(int index) {
    return 'कार्ड #$index फ़ाइल निर्यात करें';
  }

  @override
  String guardianPreviewShareQrButton(int index) {
    return 'कार्ड #$index QR दिखाएँ';
  }

  @override
  String get familySharesHeldSectionTitle =>
      'रिश्तेदारों के लिए सहेजे गए पारिवारिक शेयर';

  @override
  String get familySharesHeldSectionSubtitle =>
      'परिवार के सदस्यों के अपारदर्शी .s3nomi-guardian कार्ड 0600 स्थानीय स्टोरेज में केवल उपनाम और सेट #XXXX के लेबल के साथ सहेजें।';

  @override
  String get heldGuardianNicknameLabel => 'रिश्तेदार का उपनाम (उदा. दादी रोज़)';

  @override
  String get importHeldGuardianShareButton =>
      'रिश्तेदार का .s3nomi-guardian कार्ड सहेजें';

  @override
  String heldGuardianShareCardSubtitle(
    String setBadge,
    int shareIndex,
    int total,
    int threshold,
  ) {
    return 'सेट $setBadge • कार्ड #$shareIndex / $total ($total-में-से-$threshold)';
  }

  @override
  String get nonPersistentAclVolumeWarning =>
      'यह फ़ाइल FAT32/exFAT या गैर-ACL वॉल्यूम पर सहेजी गई है जो OS उपयोगकर्ता अनुमतियाँ लागू नहीं करता। इस रिमूवेबल ड्राइव को भौतिक रूप से सुरक्षित रखें।';

  @override
  String get settingsCategoryAppearance => 'रूप-रंग';

  @override
  String get settingsCategoryStorage => 'स्टोरेज';

  @override
  String get settingsCategorySecurity => 'सुरक्षा';

  @override
  String get settingsCategoryRecovery => 'रिकवरी';

  @override
  String get settingsCategoryDiagnostics => 'डायग्नोस्टिक्स';

  @override
  String get connectionTabSignIn => 'साइन इन';

  @override
  String get connectionTabAdvanced => 'उन्नत';

  @override
  String get connectionTabRecovery => 'रिकवरी';

  @override
  String get connectionTabSharedLink => 'साझा लिंक';

  @override
  String get advancedGatewayCredentialsTitle => 'गेटवे और क्रेडेंशियल्स';

  @override
  String get advancedVaultPassphraseTitle => 'वॉल्ट पासफ़्रेज़ और एन्क्रिप्शन';

  @override
  String get importGuardianClaimButton => 'गार्जियन क्लेम आयात करें';

  @override
  String get shareableUploadPromptTitle =>
      'क्या इस अपलोड को साझा करने योग्य बनाना है?';

  @override
  String get shareableUploadPromptMessage =>
      'तुरंत साझा करने योग्य अपलोड प्रति छोटी फ़ाइल 18 MB सिंक कोटा सीमा पर स्वतंत्र रूप से कमिट होते हैं। मानक तेज़ अपलोड सामान्य रूप से स्पूल और बैच करता है, और आप बाद में फ़ाइल मेनू से किसी भी फ़ाइल को फिर से अपलोड कर साझा कर सकते हैं।';

  @override
  String get shareableUploadRememberChoiceLabel => 'मेरी पसंद याद रखें';

  @override
  String get shareableUploadMakeShareableButton => 'साझा करने योग्य बनाएं';

  @override
  String get shareableUploadStandardFastButton => 'मानक अपलोड';

  @override
  String get shareableUploadPreferenceSectionTitle =>
      'साझा करने योग्य अपलोड प्राथमिकता';

  @override
  String get shareableUploadPreferenceSectionSubtitle =>
      'चुनें कि लिंक शेयरिंग सक्षम होने पर तेज़ मोड 18 MB से छोटी फ़ाइलों को कैसे संभालता है। सिंक मोड और 18 MB से बड़ी फ़ाइलें हमेशा साझा करने योग्य अपलोड होती हैं।';

  @override
  String get shareableUploadPrefAskLabel => 'हर बार पूछें';

  @override
  String get shareableUploadPrefAlwaysLabel => 'हमेशा साझा करने योग्य बनाएं';

  @override
  String get shareableUploadPrefNeverLabel => 'मानक तेज़ अपलोड';

  @override
  String get reuploadForShareDialogTitle =>
      'साझा करने के लिए फ़ाइल को फिर से अपलोड करें?';

  @override
  String reuploadForShareDialogMessage(String fileName, String estimatedSize) {
    return '$fileName को बैच या स्पूल मोड में अपलोड किया गया था और शेयर लिंक बनाने से पहले इसे स्वतंत्र कमिट ऑब्जेक्ट के रूप में फिर से अपलोड करना होगा। पुनः अपलोड करने से अपलोड कोटा खर्च होगा (अनुमानित कम से कम $estimatedSize)।';
  }

  @override
  String get reuploadForShareConfirmButton => 'पुनः अपलोड और साझा करें';

  @override
  String reuploadForShareProgressTitle(String fileName) {
    return '$fileName को स्वतंत्र रूप से पुनः अपलोड किया जा रहा है…';
  }

  @override
  String reuploadForShareFailedSnackbar(String error) {
    return 'साझा करने के लिए फ़ाइल पुनः अपलोड करने में विफल: $error';
  }

  @override
  String get initialProfileSealPromptTitle =>
      'आगे बढ़ने से पहले एन्क्रिप्टेड स्थानीय प्रोफ़ाइल सहेजें';

  @override
  String get initialProfileSealPromptDescription =>
      'अपने आयात किए गए क्रेडेंशियल को इस डिवाइस पर .s3nomi-profile.v3 में सील करने के लिए एक स्थानीय अनलॉक पासफ़्रेज़ सेट करें ताकि s3nomi बंद करने पर वे मिट न जाएँ।';

  @override
  String get initialProfileSealConfirmButton =>
      'स्थानीय प्रोफ़ाइल सील करें और आगे बढ़ें';

  @override
  String get initialProfileSealSkipButton => 'बिना सहेजे जारी रखें (केवल RAM)';

  @override
  String get installVerifiedApkUpdateButton =>
      'सत्यापित APK डाउनलोड और इंस्टॉल करें';

  @override
  String get installingVerifiedApkUpdateButton =>
      'APK सत्यापित और तैयार किया जा रहा है…';

  @override
  String get apkUpdatePermissionRequiredNotice =>
      'सत्यापित अपडेट सीधे इंस्टॉल करने के लिए Android सेटिंग्स में s3nomi के लिए \"अज्ञात ऐप्स इंस्टॉल करें\" सक्षम करें।';

  @override
  String apkUpdatePromptLaunchedNotice(String version) {
    return 'सत्यापित अपडेट $version तैयार है। अपडेट पूरा करने के लिए Android सिस्टम प्रॉम्प्ट की पुष्टि करें।';
  }

  @override
  String get apkUpdateInstallCancelledNotice =>
      'Android अपडेट इंस्टॉलेशन रद्द कर दिया गया।';

  @override
  String apkUpdateInstallFailedBanner(String details) {
    return 'Android अपडेट इंस्टॉलर विफल रहा: $details';
  }

  @override
  String get onboardingTokenInputHint =>
      'सेटअप टोकन या रिकवरी पेलोड पेस्ट करें';

  @override
  String get recoveryKitPlaintextKeyNotice =>
      'यह रिकवरी किट फ़ाइल आपकी अनएन्क्रिप्टेड वॉल्ट कुंजी को सीधे डिस्क पर सहेजती है। इस फ़ाइल वाला कोई भी व्यक्ति बिना पासफ़्रेज़ के आपका वॉल्ट अनलॉक कर सकता है—इसे ऑफ़लाइन या एन्क्रिप्टेड रखें, और उसी वॉल्ट पर पासफ़्रेज़ सेटअप के साथ न मिलाएँ।';

  @override
  String get connVaultPassphraseSetupTitle => 'वॉल्ट पासफ़्रेज़ दर्ज करें';

  @override
  String get connVaultPassphraseSetupNewTitle => 'वॉल्ट पासफ़्रेज़ बनाएँ';

  @override
  String connVaultPassphraseSetupBody(String bucket, String endpoint) {
    return '$bucket ($endpoint) के कनेक्शन विवरण आयात हो गए हैं। इस मौजूदा वॉल्ट को अनलॉक करने के लिए अपना वॉल्ट पासफ़्रेज़ दर्ज करें।';
  }

  @override
  String connVaultPassphraseSetupNewBody(String bucket, String endpoint) {
    return '$bucket ($endpoint) के कनेक्शन विवरण आयात हो गए हैं। यह वॉल्ट खाली है—इसे प्रारंभ करने के लिए एक मजबूत वॉल्ट पासफ़्रेज़ चुनें और पुष्टि करें।';
  }

  @override
  String get connVaultPassphraseProbingLabel =>
      'जाँच की जा रही है कि यह वॉल्ट नया है या पहले से प्रारंभ किया हुआ है...';

  @override
  String get connVaultPassphraseProbeOfflineNotice =>
      'अभी वॉल्ट की स्थिति जाँची नहीं जा सकी। अपना वॉल्ट पासफ़्रेज़ दर्ज करें, कनेक्ट करते समय जाँच की जाएगी।';

  @override
  String get connVaultInitializeSubmitButton => 'वॉल्ट प्रारंभ और अनलॉक करें';

  @override
  String get connVaultUnlockSubmitButton => 'वॉल्ट अनलॉक करें';

  @override
  String get connVaultCancelButton => 'रद्द करें / खाता बदलें';

  @override
  String get wipeSealedProfileDialogTitle => 'स्थानीय सीलबंद प्रोफ़ाइल मिटाएँ?';

  @override
  String get wipeSealedProfileDialogBody =>
      'यह इस डिवाइस से स्थानीय सीलबंद प्रोफ़ाइल (.s3nomi-profile.v3) को स्थायी रूप से ओवरराइट और हटा देगा। आपका रिमोट वॉल्ट डेटा सुरक्षित रहेगा, लेकिन दोबारा साइन इन करने के लिए आपको अपने वॉल्ट पासफ़्रेज़ और S3 कनेक्शन विवरण (या पूरी रिकवरी किट / 2-में-से-3 फैमिली गार्जियन कार्ड) की आवश्यकता होगी।';

  @override
  String get wipeSealedProfileCancelButton => 'रद्द करें';

  @override
  String get wipeSealedProfileConfirmButton => 'स्थानीय प्रोफ़ाइल मिटाएँ';

  @override
  String get wipeSealedProfileSuccessMessage =>
      'स्थानीय सीलबंद प्रोफ़ाइल (.s3nomi-profile.v3) को इस डिवाइस से सुरक्षित रूप से मिटा और हटा दिया गया है।';

  @override
  String get wipeSealedProfileAlreadyCleanMessage =>
      'इस डिवाइस पर कोई स्थानीय सीलबंद प्रोफ़ाइल मौजूद नहीं थी — स्थानीय स्टोरेज पहले से साफ़ है।';

  @override
  String wipeSealedProfileFailedMessage(String details) {
    return 'स्थानीय सीलबंद प्रोफ़ाइल मिटाने में विफल: $details';
  }

  @override
  String get offlineCiphertextModeDialogTitle =>
      'साइफ़रटेक्स्ट मोड सक्षम करें?';

  @override
  String get offlineCiphertextModeDialogBody =>
      'साइफ़रटेक्स्ट मोड डिक्रिप्शन को छोड़ देता है और इससे एन्क्रिप्टेड वॉल्ट फ़ाइलें ऐप के भीतर अपठनीय हो जाएँगी। फ़ाइलें केवल कच्चे एन्क्रिप्टेड साइफ़रटेक्स्ट के रूप में डाउनलोड की जा सकेंगी, और बिना कुंजी अनलॉक किए एन्क्रिप्टेड .s3nomi-manifest.v3 मैनिफ़ेस्ट नहीं खोले जा सकेंगे — इस मोड में केवल अनएन्क्रिप्टेड .ndjson कोऑर्डिनेट मैनिफ़ेस्ट ही काम करते हैं।';

  @override
  String get offlineCiphertextModeCancelButton => 'डिक्रिप्शन चालू रखें';

  @override
  String get offlineCiphertextModeConfirmButton =>
      'साइफ़रटेक्स्ट मोड सक्षम करें';

  @override
  String get offlineAutodetectedCardBadge =>
      'इस डिवाइस पर सहेजी गई रिकवरी फ़ाइलें मिलीं';

  @override
  String get offlineAutodetectedTitle => 'सहेजी गई रिकवरी फ़ाइलें मिलीं';

  @override
  String get offlineAutodetectedBody =>
      'हमें इस डिवाइस पर सहेजी गई रिकवरी फ़ाइलें मिली हैं। त्वरित ऑफ़लाइन रिकवरी के लिए उनका उपयोग करें, या फ़ाइलें मैन्युअल रूप से चुनने के लिए उन्नत रिकवरी पर स्विच करें।';

  @override
  String get offlineAutodetectedManifestSection => 'मिला हुआ मैनिफ़ेस्ट';

  @override
  String get offlineAutodetectedCredentialSection => 'मिली हुई अनलॉक कुंजी';

  @override
  String get offlineAutodetectedSealedProfileLabel =>
      'स्थानीय सीलबंद प्रोफ़ाइल (.s3nomi-profile.v3)';

  @override
  String get offlineAutodetectedUseFilesButton =>
      'मिली हुई फ़ाइलों का उपयोग करें';

  @override
  String get offlineAutodetectedAdvancedButton => 'उन्नत रिकवरी';

  @override
  String get offlineAutodetectedBackButton =>
      'मिली हुई स्थानीय फ़ाइलों पर लौटें';

  @override
  String get qrScannerAlignPrompt => 'QR कोड को फ़्रेम के भीतर रखें';

  @override
  String get qrScannerCancelSemantic => 'QR स्कैन रद्द करें';

  @override
  String get qrScannerFlashOffLabel => 'फ़्लैश बंद';

  @override
  String get qrScannerFlashOnLabel => 'फ़्लैश चालू';

  @override
  String get qrScannerTurnFlashOnSemantic => 'फ़्लैश चालू करें';

  @override
  String get qrScannerTurnFlashOffSemantic => 'फ़्लैश बंद करें';

  @override
  String get connSaveProfileSwitchTitle => 'प्रोफ़ाइल सहेजें';

  @override
  String get connSaveProfileSwitchSubtitle =>
      'आपके वॉल्ट पासफ़्रेज़ के तहत इस डिवाइस पर एक स्थानीय सीलबंद प्रोफ़ाइल (.s3nomi-profile.v3) एन्क्रिप्ट करके सहेजता है।';

  @override
  String get connEphemeralModeActiveSubtitle =>
      'अस्थायी (केवल RAM): कोई स्थानीय प्रोफ़ाइल नहीं सहेजी जाती। लॉक या बंद होने पर कुंजियाँ और क्रेडेंशियल मिटा दिए जाते हैं।';

  @override
  String get connEphemeralWarnDialogTitle => 'अस्थायी मोड में बदलें?';

  @override
  String get connEphemeralWarnDialogBody =>
      'इस डिवाइस पर कोई स्थानीय प्रोफ़ाइल नहीं सहेजी जाएगी। आपके क्रेडेंशियल और वॉल्ट कुंजी केवल RAM में रहते हैं और ऐप लॉक या बंद होने पर मिट जाते हैं। अगली बार साइन इन करने के लिए आपको अपना सेटअप QR या सेटअप टोकन (या S3 क्रेडेंशियल) और वॉल्ट पासफ़्रेज़ चाहिए होगा।';

  @override
  String get connEphemeralWarnCancelButton => 'प्रोफ़ाइल सहेजना जारी रखें';

  @override
  String get connEphemeralWarnConfirmButton => 'अस्थायी मोड का उपयोग करें';

  @override
  String get activeVaultSessionTitle => 'सक्रिय वॉल्ट सत्र';

  @override
  String get activeManifestRecoverySessionSubtitle =>
      'ऑफ़लाइन मैनिफ़ेस्ट रिकवरी सक्रिय है। तेज़ भविष्य के अनलॉक के लिए आप स्थानीय प्रोफ़ाइल सील कर सकते हैं या रिकवरी से बाहर निकल सकते हैं।';

  @override
  String get scheduledMaintenanceBannerTitle => 'निर्धारित रखरखाव';

  @override
  String scheduledMaintenanceWindowRange(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return 'निर्धारित अवधि (UTC/Zulu): $startsAtZulu – $endsAtZulu';
  }

  @override
  String get scheduledMaintenanceBackupReminder =>
      'अपने बकेट निर्देशांक मैनिफ़ेस्ट (.s3nomi-manifest.v3 / .ndjson) का सुरक्षित ऑफ़लाइन बैकअप रखें ताकि गेटवे ऑफ़लाइन रहने पर आपकी फ़ाइलें Autonomi P2P से पुनर्प्राप्त की जा सकें।';

  @override
  String get scheduledMaintenancePersistentNote =>
      'जब तक सर्वर पूर्ण समाप्ति की पुष्टि नहीं करता, यह सूचना दिखाई देती रहेगी।';

  @override
  String get scheduledMaintenanceBackupManifestButton => 'मैनिफ़ेस्ट बैकअप लें';

  @override
  String scheduledMaintenanceBannerSemanticLabel(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return 'निर्धारित रखरखाव चेतावनी, $startsAtZulu से $endsAtZulu UTC/Zulu। बकेट मैनिफ़ेस्ट का सुरक्षित ऑफ़लाइन बैकअप रखें। सर्वर की पुष्टि तक सक्रिय।';
  }

  @override
  String get datamapEncryptionSectionTitle => 'बकेट DataMap एन्क्रिप्शन';

  @override
  String get datamapEncryptionTenantSealedTitle =>
      'हाइब्रिड-PQ क्लाइंट-सीलबंद (s3dm1:)';

  @override
  String get datamapEncryptionTenantSealedSubtitle =>
      'ऑब्जेक्ट DataMap स्थानीय रूप से आपकी X25519 + ML-KEM-768 टेनेंट कुंजी से सील किए जाते हैं। गेटवे संग्रहण में या प्रॉक्सी रीड के दौरान पुष्ट किए गए DataMap नहीं पढ़ सकता।';

  @override
  String datamapEncryptionFingerprintLabel(String fingerprint) {
    return 'DataMap कुंजी फ़िंगरप्रिंट: $fingerprint';
  }

  @override
  String get datamapEncryptionGatewayInteropTitle =>
      'गेटवे इंटरऑप मोड (अनसीलबंद)';

  @override
  String get datamapEncryptionGatewayInteropSubtitle =>
      'DataMap गेटवे पर अनसीलबंद रहते हैं ताकि बाहरी S3 क्लाइंट (rclone, restic, kopia) GetObject के माध्यम से पुष्ट किए गए ऑब्जेक्ट पढ़ सकें। फ़ाइल डेटा क्लाइंट-साइड एन्क्रिप्टेड रहता है।';

  @override
  String get datamapEncryptionUnconfiguredSubtitle =>
      'बकेट DataMap नीति अभी सिंक नहीं हुई है। अनलॉक किए गए वॉल्ट अपलोड स्वचालित रूप से हाइब्रिड-PQ क्लाइंट सीलिंग (s3dm1:) पंजीकृत करते हैं।';

  @override
  String get datamapEncryptionUnkeyedSubtitle =>
      'हाइब्रिड-PQ क्लाइंट-सीलबंद DataMap (s3dm1:) सक्रिय करने के लिए अपना वॉल्ट पासफ़्रेज़ या रिकवरी किट अनलॉक करें।';
}
