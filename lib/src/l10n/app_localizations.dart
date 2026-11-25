// ignore_for_file: deprecated_member_use
import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'app_localizations_en.dart';
import 'app_localizations_es.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of AppLocalizations
/// returned by `AppLocalizations.of(context)`.
///
/// Applications need to include `AppLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/app_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: AppLocalizations.localizationsDelegates,
///   supportedLocales: AppLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the AppLocalizations.supportedLocales
/// property.
abstract class AppLocalizations {
  AppLocalizations(String locale)
    : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static AppLocalizations? of(BuildContext context) {
    return Localizations.of<AppLocalizations>(context, AppLocalizations);
  }

  static const LocalizationsDelegate<AppLocalizations> delegate =
      _AppLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegate, GlobalCupertinoLocalizations.delegate,
  /// and GlobalWidgetsLocalizations.delegate.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
        delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
      ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[
    Locale('en'),
    Locale('es'),
  ];

  /// No description provided for @appTitle.
  ///
  /// In en, this message translates to:
  /// **'S3nomi Zero-Knowledge Client'**
  String get appTitle;

  /// No description provided for @appBarTitle.
  ///
  /// In en, this message translates to:
  /// **'S3nomi Client'**
  String get appBarTitle;

  /// No description provided for @componentDisplayNoticeTitle.
  ///
  /// In en, this message translates to:
  /// **'Component Display Notice'**
  String get componentDisplayNoticeTitle;

  /// No description provided for @componentErrorSemanticLabel.
  ///
  /// In en, this message translates to:
  /// **'Application error encountered. The component recovered safely.'**
  String get componentErrorSemanticLabel;

  /// No description provided for @devnetStatusSemantic.
  ///
  /// In en, this message translates to:
  /// **'Autonomi Devnet status: Active'**
  String get devnetStatusSemantic;

  /// No description provided for @devnetActiveBadge.
  ///
  /// In en, this message translates to:
  /// **'Autonomi Devnet Active'**
  String get devnetActiveBadge;

  /// No description provided for @devnetActiveShortBadge.
  ///
  /// In en, this message translates to:
  /// **'Devnet Active'**
  String get devnetActiveShortBadge;

  /// No description provided for @settingsTooltip.
  ///
  /// In en, this message translates to:
  /// **'Settings & Appearance'**
  String get settingsTooltip;

  /// No description provided for @desktopNavRailSemantic.
  ///
  /// In en, this message translates to:
  /// **'Desktop navigation rail'**
  String get desktopNavRailSemantic;

  /// No description provided for @navConnectionShort.
  ///
  /// In en, this message translates to:
  /// **'Connection'**
  String get navConnectionShort;

  /// No description provided for @navConnectionVault.
  ///
  /// In en, this message translates to:
  /// **'Connection & Vault'**
  String get navConnectionVault;

  /// No description provided for @navVaultShort.
  ///
  /// In en, this message translates to:
  /// **'Vault'**
  String get navVaultShort;

  /// No description provided for @navBucketsShort.
  ///
  /// In en, this message translates to:
  /// **'Buckets'**
  String get navBucketsShort;

  /// No description provided for @navStorageShort.
  ///
  /// In en, this message translates to:
  /// **'Storage'**
  String get navStorageShort;

  /// No description provided for @navStorageExplorer.
  ///
  /// In en, this message translates to:
  /// **'Storage Explorer'**
  String get navStorageExplorer;

  /// No description provided for @navCodeVault.
  ///
  /// In en, this message translates to:
  /// **'Code Vault'**
  String get navCodeVault;

  /// No description provided for @navigatedToAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Navigated to {destination}'**
  String navigatedToAnnouncement(String destination);

  /// No description provided for @switchedToBucketAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Switched to bucket {bucket}'**
  String switchedToBucketAnnouncement(String bucket);

  /// No description provided for @addNewBucketTooltip.
  ///
  /// In en, this message translates to:
  /// **'Add new bucket'**
  String get addNewBucketTooltip;

  /// No description provided for @deleteBucketTooltip.
  ///
  /// In en, this message translates to:
  /// **'Delete bucket {bucket}'**
  String deleteBucketTooltip(String bucket);

  /// No description provided for @addStorageBucketTitle.
  ///
  /// In en, this message translates to:
  /// **'Add Storage Bucket'**
  String get addStorageBucketTitle;

  /// No description provided for @lazyBucketProvisioningHint.
  ///
  /// In en, this message translates to:
  /// **'Buckets are provisioned lazily on s3nomi upon the first object upload.'**
  String get lazyBucketProvisioningHint;

  /// No description provided for @bucketNameLabel.
  ///
  /// In en, this message translates to:
  /// **'Bucket Name'**
  String get bucketNameLabel;

  /// No description provided for @bucketNameHint.
  ///
  /// In en, this message translates to:
  /// **'e.g. archive-vault'**
  String get bucketNameHint;

  /// No description provided for @cancelUpper.
  ///
  /// In en, this message translates to:
  /// **'CANCEL'**
  String get cancelUpper;

  /// No description provided for @addUpper.
  ///
  /// In en, this message translates to:
  /// **'ADD'**
  String get addUpper;

  /// No description provided for @deleteUpper.
  ///
  /// In en, this message translates to:
  /// **'DELETE'**
  String get deleteUpper;

  /// No description provided for @bucketAlreadyExistsError.
  ///
  /// In en, this message translates to:
  /// **'Bucket \"{bucket}\" already exists'**
  String bucketAlreadyExistsError(String bucket);

  /// No description provided for @bucketAddedSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Bucket \"{bucket}\" added'**
  String bucketAddedSnackbar(String bucket);

  /// No description provided for @bucketAddedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Bucket {bucket} added'**
  String bucketAddedAnnouncement(String bucket);

  /// No description provided for @deleteBucketTitle.
  ///
  /// In en, this message translates to:
  /// **'Delete Bucket {bucket}?'**
  String deleteBucketTitle(String bucket);

  /// No description provided for @deleteBucketConfirmMessage.
  ///
  /// In en, this message translates to:
  /// **'Are you sure you want to delete bucket \"{bucket}\" and all its objects?'**
  String deleteBucketConfirmMessage(String bucket);

  /// No description provided for @bucketDeletedSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Bucket \"{bucket}\" deleted'**
  String bucketDeletedSnackbar(String bucket);

  /// No description provided for @bucketDeletedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Bucket {bucket} deleted'**
  String bucketDeletedAnnouncement(String bucket);

  /// No description provided for @bucketDeleteGatewayFailedSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Failed to delete bucket \"{bucket}\" on gateway'**
  String bucketDeleteGatewayFailedSnackbar(String bucket);

  /// No description provided for @bucketDeleteGatewayFailedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Failed to delete bucket {bucket} on gateway'**
  String bucketDeleteGatewayFailedAnnouncement(String bucket);

  /// No description provided for @bucketDeleteFailedWithReasonSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Failed to delete bucket \"{bucket}\": {error}'**
  String bucketDeleteFailedWithReasonSnackbar(String bucket, String error);

  /// No description provided for @bucketDeleteFailedWithReasonAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Failed to delete bucket {bucket}: {error}'**
  String bucketDeleteFailedWithReasonAnnouncement(String bucket, String error);

  /// No description provided for @dismissSettingsBarrierLabel.
  ///
  /// In en, this message translates to:
  /// **'Dismiss Settings'**
  String get dismissSettingsBarrierLabel;

  /// No description provided for @settingsAndAppearanceTitle.
  ///
  /// In en, this message translates to:
  /// **'Settings & Appearance'**
  String get settingsAndAppearanceTitle;

  /// No description provided for @doneButton.
  ///
  /// In en, this message translates to:
  /// **'Done'**
  String get doneButton;

  /// No description provided for @startingLocalServerAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Starting local S3nomi daemon, setting up user and vault...'**
  String get startingLocalServerAnnouncement;

  /// No description provided for @localServerSetupSuccessStatus.
  ///
  /// In en, this message translates to:
  /// **'{message}. User \"{tenant}\" and vault \"{bucket}\" setup complete. Live details prepopulated.'**
  String localServerSetupSuccessStatus(
    String message,
    String tenant,
    String bucket,
  );

  /// No description provided for @localServerSetupSuccessAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'User {tenant} and vault {bucket} set up on {endpoint}. Form details prepopulated.'**
  String localServerSetupSuccessAnnouncement(
    String tenant,
    String bucket,
    String endpoint,
  );

  /// No description provided for @startLocalServerFailed.
  ///
  /// In en, this message translates to:
  /// **'Failed to start local S3nomi server: {error}'**
  String startLocalServerFailed(String error);

  /// No description provided for @invalidEndpointConfig.
  ///
  /// In en, this message translates to:
  /// **'Invalid endpoint configuration: {error}'**
  String invalidEndpointConfig(String error);

  /// No description provided for @invalidBucketConfig.
  ///
  /// In en, this message translates to:
  /// **'Invalid bucket configuration: {error}'**
  String invalidBucketConfig(String error);

  /// No description provided for @invalidTenantConfig.
  ///
  /// In en, this message translates to:
  /// **'Invalid tenant configuration: {error}'**
  String invalidTenantConfig(String error);

  /// No description provided for @missingAwsCredentialsError.
  ///
  /// In en, this message translates to:
  /// **'Connection failed: AWS Access Key ID and Secret Access Key are required.'**
  String get missingAwsCredentialsError;

  /// No description provided for @missingPassphraseError.
  ///
  /// In en, this message translates to:
  /// **'Vault passphrase is required for zero-knowledge encryption/decryption.'**
  String get missingPassphraseError;

  /// No description provided for @connectingToGatewayAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Connecting to S3nomi gateway at {endpoint}...'**
  String connectingToGatewayAnnouncement(String endpoint);

  /// No description provided for @gatewayErrorStatus.
  ///
  /// In en, this message translates to:
  /// **'Gateway error: {message}'**
  String gatewayErrorStatus(String message);

  /// No description provided for @connectionFailedStatus.
  ///
  /// In en, this message translates to:
  /// **'Connection failed: {error}'**
  String connectionFailedStatus(String error);

  /// No description provided for @zeroKnowledgeShieldIconSemantic.
  ///
  /// In en, this message translates to:
  /// **'Zero-knowledge shield icon'**
  String get zeroKnowledgeShieldIconSemantic;

  /// No description provided for @connectionHeaderTitle.
  ///
  /// In en, this message translates to:
  /// **'S3nomi Zero-Knowledge Vault'**
  String get connectionHeaderTitle;

  /// No description provided for @connectionHeaderSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Decentralized Autonomi Gateway Client & Client-Side Encryption'**
  String get connectionHeaderSubtitle;

  /// No description provided for @endpointUrlSemantic.
  ///
  /// In en, this message translates to:
  /// **'S3nomi Gateway Endpoint URL input'**
  String get endpointUrlSemantic;

  /// No description provided for @endpointUrlLabel.
  ///
  /// In en, this message translates to:
  /// **'S3nomi Gateway Endpoint URL'**
  String get endpointUrlLabel;

  /// No description provided for @insecureEndpointWarning.
  ///
  /// In en, this message translates to:
  /// **'Remote cleartext HTTP endpoint blocked. Use HTTPS (or loopback http://127.0.0.1, http://[::1], or http://localhost) to protect credentials.'**
  String get insecureEndpointWarning;

  /// No description provided for @insecureEndpointRejectedError.
  ///
  /// In en, this message translates to:
  /// **'Connection blocked: Gateway endpoint is not secure (HTTPS or loopback required to prevent cleartext credential exposure).'**
  String get insecureEndpointRejectedError;

  /// No description provided for @tenantIdSemantic.
  ///
  /// In en, this message translates to:
  /// **'Tenant identifier input'**
  String get tenantIdSemantic;

  /// No description provided for @tenantIdLabel.
  ///
  /// In en, this message translates to:
  /// **'Tenant ID'**
  String get tenantIdLabel;

  /// No description provided for @defaultBucketSemantic.
  ///
  /// In en, this message translates to:
  /// **'Default bucket name input'**
  String get defaultBucketSemantic;

  /// No description provided for @defaultBucketLabel.
  ///
  /// In en, this message translates to:
  /// **'Default Bucket'**
  String get defaultBucketLabel;

  /// No description provided for @awsAccessKeySemantic.
  ///
  /// In en, this message translates to:
  /// **'AWS Access Key ID input'**
  String get awsAccessKeySemantic;

  /// No description provided for @awsAccessKeyLabel.
  ///
  /// In en, this message translates to:
  /// **'AWS Access Key ID'**
  String get awsAccessKeyLabel;

  /// No description provided for @awsSecretKeySemantic.
  ///
  /// In en, this message translates to:
  /// **'AWS Secret Access Key input'**
  String get awsSecretKeySemantic;

  /// No description provided for @awsSecretKeyLabel.
  ///
  /// In en, this message translates to:
  /// **'AWS Secret Access Key'**
  String get awsSecretKeyLabel;

  /// No description provided for @masterPassphraseSemantic.
  ///
  /// In en, this message translates to:
  /// **'Client-Side Master Passphrase input for zero-knowledge encryption'**
  String get masterPassphraseSemantic;

  /// No description provided for @masterPassphraseLabel.
  ///
  /// In en, this message translates to:
  /// **'Client-Side Master Passphrase (Zero-Knowledge)'**
  String get masterPassphraseLabel;

  /// No description provided for @masterPassphraseHelper.
  ///
  /// In en, this message translates to:
  /// **'Used for in-memory ChaCha20-Poly1305 encryption before upload'**
  String get masterPassphraseHelper;

  /// No description provided for @passphraseStrengthWeak.
  ///
  /// In en, this message translates to:
  /// **'Weak Passphrase'**
  String get passphraseStrengthWeak;

  /// No description provided for @passphraseStrengthFair.
  ///
  /// In en, this message translates to:
  /// **'Fair Protection'**
  String get passphraseStrengthFair;

  /// No description provided for @passphraseStrengthGood.
  ///
  /// In en, this message translates to:
  /// **'Good Protection'**
  String get passphraseStrengthGood;

  /// No description provided for @passphraseStrengthStrong.
  ///
  /// In en, this message translates to:
  /// **'Strong Zero-Knowledge Vault'**
  String get passphraseStrengthStrong;

  /// No description provided for @zeroKnowledgeNotice.
  ///
  /// In en, this message translates to:
  /// **'Zero-Knowledge Scope: File contents are encrypted locally; S3 bucket names, object keys/paths (filenames), tenant ID, timestamps, and sizes remain visible to the gateway (avoid sensitive PII/PHI in filenames). If lost, your vault passphrase cannot be recovered by anyone.'**
  String get zeroKnowledgeNotice;

  /// No description provided for @startingLocalServerSemantic.
  ///
  /// In en, this message translates to:
  /// **'Starting local S3nomi server and setting up user in progress'**
  String get startingLocalServerSemantic;

  /// No description provided for @startLocalServerSemantic.
  ///
  /// In en, this message translates to:
  /// **'Start Local S3nomi Server, setup user and vault, and prepopulate form'**
  String get startLocalServerSemantic;

  /// No description provided for @startingLocalServerButton.
  ///
  /// In en, this message translates to:
  /// **'Setting Up User & Starting Dev Sandbox...'**
  String get startingLocalServerButton;

  /// No description provided for @startLocalServerButton.
  ///
  /// In en, this message translates to:
  /// **'Start Local S3nomi Server (Dev Sandbox)'**
  String get startLocalServerButton;

  /// No description provided for @connectingToGatewaySemantic.
  ///
  /// In en, this message translates to:
  /// **'Connecting to gateway in progress'**
  String get connectingToGatewaySemantic;

  /// No description provided for @connectToGatewaySemantic.
  ///
  /// In en, this message translates to:
  /// **'Connect to S3nomi Gateway'**
  String get connectToGatewaySemantic;

  /// No description provided for @connectToGatewayButton.
  ///
  /// In en, this message translates to:
  /// **'Connect to Gateway'**
  String get connectToGatewayButton;

  /// No description provided for @gatewayConnectionStatusSemantic.
  ///
  /// In en, this message translates to:
  /// **'Gateway connection status: {message}'**
  String gatewayConnectionStatusSemantic(String message);

  /// No description provided for @switchedDesignSystemAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Switched design system to {system} (active shell: {activeShell})'**
  String switchedDesignSystemAnnouncement(String system, String activeShell);

  /// No description provided for @themeModeChangedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Theme mode changed to {mode}'**
  String themeModeChangedAnnouncement(String mode);

  /// No description provided for @appliedPresetThemeAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Applied preset theme {name}. Compliance: {wcagRating}'**
  String appliedPresetThemeAnnouncement(String name, String wcagRating);

  /// No description provided for @screenLayoutUpdatedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Screen layout preference updated to {pref}'**
  String screenLayoutUpdatedAnnouncement(String pref);

  /// No description provided for @closeSettingsSemantic.
  ///
  /// In en, this message translates to:
  /// **'Close settings'**
  String get closeSettingsSemantic;

  /// No description provided for @settingsSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Customize design systems, accessibility preset themes, dark mode, and responsive layout behavior.'**
  String get settingsSubtitle;

  /// No description provided for @detectedPlatformBanner.
  ///
  /// In en, this message translates to:
  /// **'Detected Platform: {platform} | Active Shell: {activeShell}'**
  String detectedPlatformBanner(String platform, String activeShell);

  /// No description provided for @themeBrightnessModeTitle.
  ///
  /// In en, this message translates to:
  /// **'Theme Brightness Mode'**
  String get themeBrightnessModeTitle;

  /// No description provided for @themeModeSystem.
  ///
  /// In en, this message translates to:
  /// **'System (Auto)'**
  String get themeModeSystem;

  /// No description provided for @themeModeLight.
  ///
  /// In en, this message translates to:
  /// **'Light Mode'**
  String get themeModeLight;

  /// No description provided for @themeModeDark.
  ///
  /// In en, this message translates to:
  /// **'Dark Mode'**
  String get themeModeDark;

  /// No description provided for @accessibleColorPresetsTitle.
  ///
  /// In en, this message translates to:
  /// **'Accessible Color Presets (WCAG AAA)'**
  String get accessibleColorPresetsTitle;

  /// No description provided for @screenLayoutModeTitle.
  ///
  /// In en, this message translates to:
  /// **'Screen Layout Mode'**
  String get screenLayoutModeTitle;

  /// No description provided for @layoutPrefAutoTitle.
  ///
  /// In en, this message translates to:
  /// **'Auto Responsive (Adaptive Breakpoint 800 dp)'**
  String get layoutPrefAutoTitle;

  /// No description provided for @layoutPrefAutoSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Switches between navigation rail and compact navigation automatically'**
  String get layoutPrefAutoSubtitle;

  /// No description provided for @layoutPrefDesktopTitle.
  ///
  /// In en, this message translates to:
  /// **'Dedicated Fullscreen Desktop / Tablet Mode'**
  String get layoutPrefDesktopTitle;

  /// No description provided for @layoutPrefDesktopSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Spacious side navigation rail and split data views'**
  String get layoutPrefDesktopSubtitle;

  /// No description provided for @layoutPrefCompactTitle.
  ///
  /// In en, this message translates to:
  /// **'Compact Small Screen (Window / Phone) Mode'**
  String get layoutPrefCompactTitle;

  /// No description provided for @layoutPrefCompactSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Thumb-friendly bottom navigation bar and single column cards'**
  String get layoutPrefCompactSubtitle;

  /// No description provided for @designSystemShellTitle.
  ///
  /// In en, this message translates to:
  /// **'Design System Shell'**
  String get designSystemShellTitle;

  /// No description provided for @designSystemAutoTitle.
  ///
  /// In en, this message translates to:
  /// **'System Default (Auto)'**
  String get designSystemAutoTitle;

  /// No description provided for @designSystemAutoSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Matches host OS ({osName} -> {resolvedName})'**
  String designSystemAutoSubtitle(String osName, String resolvedName);

  /// No description provided for @designSystemMaterialTitle.
  ///
  /// In en, this message translates to:
  /// **'Material 3 (Android / Linux / BSD)'**
  String get designSystemMaterialTitle;

  /// No description provided for @designSystemMaterialSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Google Material Design 3 design system with adaptive components'**
  String get designSystemMaterialSubtitle;

  /// No description provided for @designSystemCupertinoTitle.
  ///
  /// In en, this message translates to:
  /// **'Cupertino (macOS / iOS)'**
  String get designSystemCupertinoTitle;

  /// No description provided for @designSystemCupertinoSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Apple human interface guidelines styling and navigation'**
  String get designSystemCupertinoSubtitle;

  /// No description provided for @designSystemFluentTitle.
  ///
  /// In en, this message translates to:
  /// **'Fluent UI (Windows)'**
  String get designSystemFluentTitle;

  /// No description provided for @designSystemFluentSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Microsoft Windows 11 Fluent Design System styling and mica effects'**
  String get designSystemFluentSubtitle;

  /// No description provided for @selectedState.
  ///
  /// In en, this message translates to:
  /// **'Selected'**
  String get selectedState;

  /// No description provided for @notSelectedState.
  ///
  /// In en, this message translates to:
  /// **'Not selected'**
  String get notSelectedState;

  /// No description provided for @themeModeOptionSemantic.
  ///
  /// In en, this message translates to:
  /// **'{label} theme mode. {selectionState}'**
  String themeModeOptionSemantic(String label, String selectionState);

  /// No description provided for @presetOptionSemantic.
  ///
  /// In en, this message translates to:
  /// **'{name}. {description}. Compliance: {wcagRating}. {selectionState}'**
  String presetOptionSemantic(
    String name,
    String description,
    String wcagRating,
    String selectionState,
  );

  /// No description provided for @optionWithSubtitleSemantic.
  ///
  /// In en, this message translates to:
  /// **'{title}. {subtitle}. {selectionState}'**
  String optionWithSubtitleSemantic(
    String title,
    String subtitle,
    String selectionState,
  );

  /// No description provided for @defaultTenantName.
  ///
  /// In en, this message translates to:
  /// **'Default Tenant'**
  String get defaultTenantName;

  /// No description provided for @monthlyQuotaSemanticsPart.
  ///
  /// In en, this message translates to:
  /// **', monthly quota {used} used out of {total}'**
  String monthlyQuotaSemanticsPart(String used, String total);

  /// No description provided for @pendingUploadsSemanticsPart.
  ///
  /// In en, this message translates to:
  /// **', {count} pending spool uploads'**
  String pendingUploadsSemanticsPart(String count);

  /// No description provided for @tenantQuotaFullSemantics.
  ///
  /// In en, this message translates to:
  /// **'Tenant storage quota for {tenantName}: {used} used out of {total} ({percent} percent){monthlyPart}{pendingPart}'**
  String tenantQuotaFullSemantics(
    String tenantName,
    String used,
    String total,
    String percent,
    String monthlyPart,
    String pendingPart,
  );

  /// No description provided for @tenantStorageQuotaTitle.
  ///
  /// In en, this message translates to:
  /// **'Tenant Storage Quota ({tenantName})'**
  String tenantStorageQuotaTitle(String tenantName);

  /// No description provided for @storageQuotaProgressBarSemantic.
  ///
  /// In en, this message translates to:
  /// **'Storage quota usage progress bar'**
  String get storageQuotaProgressBarSemantic;

  /// No description provided for @monthlyQuotaLabel.
  ///
  /// In en, this message translates to:
  /// **'Monthly: {used} / {total}'**
  String monthlyQuotaLabel(String used, String total);

  /// No description provided for @pendingSpoolUploadsLabel.
  ///
  /// In en, this message translates to:
  /// **'Pending Spool Uploads: {count}'**
  String pendingSpoolUploadsLabel(String count);

  /// No description provided for @returningToBucketExplorerAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Returning to bucket explorer'**
  String get returningToBucketExplorerAnnouncement;

  /// No description provided for @backToBucketExplorerSemantic.
  ///
  /// In en, this message translates to:
  /// **'Back to bucket explorer view'**
  String get backToBucketExplorerSemantic;

  /// No description provided for @backToBucketExplorerTooltip.
  ///
  /// In en, this message translates to:
  /// **'Back to bucket explorer'**
  String get backToBucketExplorerTooltip;

  /// No description provided for @durabilityInspectorTitle.
  ///
  /// In en, this message translates to:
  /// **'Durability Inspector'**
  String get durabilityInspectorTitle;

  /// No description provided for @noObjectSelectedCardSemantic.
  ///
  /// In en, this message translates to:
  /// **'No object selected for durability inspection card'**
  String get noObjectSelectedCardSemantic;

  /// No description provided for @noObjectSelectedTitle.
  ///
  /// In en, this message translates to:
  /// **'No Object Selected'**
  String get noObjectSelectedTitle;

  /// No description provided for @noObjectSelectedDescription.
  ///
  /// In en, this message translates to:
  /// **'Select an encrypted object from the Storage Explorer to inspect its live Autonomi decentralized coordinates, datamap address, and chunk offsets.'**
  String get noObjectSelectedDescription;

  /// No description provided for @returnToStorageExplorerButton.
  ///
  /// In en, this message translates to:
  /// **'Return to Storage Explorer'**
  String get returnToStorageExplorerButton;

  /// No description provided for @datamapPendingSpooled.
  ///
  /// In en, this message translates to:
  /// **'Pending (Spooled in Local Gateway)'**
  String get datamapPendingSpooled;

  /// No description provided for @datamapPendingIngestion.
  ///
  /// In en, this message translates to:
  /// **'Pending chunk ingestion'**
  String get datamapPendingIngestion;

  /// No description provided for @durabilityInspectorObjectTitle.
  ///
  /// In en, this message translates to:
  /// **'Durability Inspector: {key}'**
  String durabilityInspectorObjectTitle(String key);

  /// No description provided for @durabilityCoordinatesCardSemantic.
  ///
  /// In en, this message translates to:
  /// **'Autonomi decentralized coordinates and durability verification card for object {key}'**
  String durabilityCoordinatesCardSemantic(String key);

  /// No description provided for @autonomiCoordinatesHeader.
  ///
  /// In en, this message translates to:
  /// **'Autonomi Decentralized Coordinates'**
  String get autonomiCoordinatesHeader;

  /// No description provided for @datamapRootHashLabel.
  ///
  /// In en, this message translates to:
  /// **'DataMap Root Hash (x-amz-meta-datamap):'**
  String get datamapRootHashLabel;

  /// No description provided for @spoolBatchOffsetLabel.
  ///
  /// In en, this message translates to:
  /// **'Spool Batch Offset (x-amz-meta-batch-offset):'**
  String get spoolBatchOffsetLabel;

  /// No description provided for @constituentFileLengthLabel.
  ///
  /// In en, this message translates to:
  /// **'Constituent File Length (x-amz-meta-file-length):'**
  String get constituentFileLengthLabel;

  /// No description provided for @bytesCountValue.
  ///
  /// In en, this message translates to:
  /// **'{count} bytes'**
  String bytesCountValue(String count);

  /// No description provided for @swarmVerifiedSemantic.
  ///
  /// In en, this message translates to:
  /// **'Verification status: Object chunks dispersed across Autonomi P2P Swarm with 25 nodes verified.'**
  String get swarmVerifiedSemantic;

  /// No description provided for @swarmVerifiedBanner.
  ///
  /// In en, this message translates to:
  /// **'Object chunks dispersed across Autonomi P2P Swarm (25 nodes verified).'**
  String get swarmVerifiedBanner;

  /// No description provided for @swarmPendingSemantic.
  ///
  /// In en, this message translates to:
  /// **'Verification status: Object spooled in local gateway cache awaiting Autonomi P2P Swarm commit.'**
  String get swarmPendingSemantic;

  /// No description provided for @swarmPendingBanner.
  ///
  /// In en, this message translates to:
  /// **'Object spooled in local gateway cache — awaiting Autonomi P2P Swarm commit.'**
  String get swarmPendingBanner;

  /// No description provided for @randomPayloadPlaceholder.
  ///
  /// In en, this message translates to:
  /// **'[4096 bytes pseudo-random CSPRNG binary stream]'**
  String get randomPayloadPlaceholder;

  /// No description provided for @generatedRandomPayloadAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Generated 4096 bytes pseudo-random CSPRNG binary stream. Shannon entropy is {entropy} bits per byte. Payload is compliant with S3nomi policy.'**
  String generatedRandomPayloadAnnouncement(String entropy);

  /// No description provided for @failedGenerateRandomBytesError.
  ///
  /// In en, this message translates to:
  /// **'Failed to generate random bytes: {error}'**
  String failedGenerateRandomBytesError(String error);

  /// No description provided for @fileNotFoundError.
  ///
  /// In en, this message translates to:
  /// **'File not found: {filePath}'**
  String fileNotFoundError(String filePath);

  /// No description provided for @zeroCopyFileLoadedPlaceholder.
  ///
  /// In en, this message translates to:
  /// **'[Zero-Copy File loaded: {len} bytes from {fileName}]'**
  String zeroCopyFileLoadedPlaceholder(int len, String fileName);

  /// No description provided for @loadedFileAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Loaded file {fileName} with {len} bytes. BLAKE3: {hashPrefix}'**
  String loadedFileAnnouncement(String fileName, int len, String hashPrefix);

  /// No description provided for @loadedFileSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Loaded {fileName} ({len} bytes) via Zero-Copy Handle'**
  String loadedFileSnackbar(String fileName, int len);

  /// No description provided for @errorReadingFile.
  ///
  /// In en, this message translates to:
  /// **'Error reading file: {error}'**
  String errorReadingFile(String error);

  /// No description provided for @payloadEncryptedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Payload encrypted with ChaCha20-Poly1305 using fresh CSPRNG nonce. Shannon entropy updated to {entropy} bits per byte. Zero-knowledge requirements satisfied.'**
  String payloadEncryptedAnnouncement(String entropy);

  /// No description provided for @encryptionErrorSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Encryption error: {error}'**
  String encryptionErrorSnackbar(String error);

  /// No description provided for @createdOpaqueChunkInfo.
  ///
  /// In en, this message translates to:
  /// **'Created 256B opaque chunk (BLAKE3: {prefix}...)'**
  String createdOpaqueChunkInfo(String prefix);

  /// No description provided for @chunkSlicingError.
  ///
  /// In en, this message translates to:
  /// **'Chunk slicing error: {error}'**
  String chunkSlicingError(String error);

  /// No description provided for @cannotUploadLowEntropySnackbar.
  ///
  /// In en, this message translates to:
  /// **'Cannot upload: S3nomi policy mandates Shannon entropy >= 7.9!'**
  String get cannotUploadLowEntropySnackbar;

  /// No description provided for @invalidObjectKeySnackbar.
  ///
  /// In en, this message translates to:
  /// **'Invalid object key: {error}'**
  String invalidObjectKeySnackbar(String error);

  /// No description provided for @uploadPreparationFailedSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Upload preparation failed: {error}'**
  String uploadPreparationFailedSnackbar(String error);

  /// No description provided for @uploadObjectToBucketTitle.
  ///
  /// In en, this message translates to:
  /// **'Upload Object to {bucket}'**
  String uploadObjectToBucketTitle(String bucket);

  /// No description provided for @closeUploadDialogSemantic.
  ///
  /// In en, this message translates to:
  /// **'Close upload dialog'**
  String get closeUploadDialogSemantic;

  /// No description provided for @closeDialogTooltip.
  ///
  /// In en, this message translates to:
  /// **'Close dialog'**
  String get closeDialogTooltip;

  /// No description provided for @objectKeyNameSemantic.
  ///
  /// In en, this message translates to:
  /// **'S3 object key name input'**
  String get objectKeyNameSemantic;

  /// No description provided for @objectKeyNameLabel.
  ///
  /// In en, this message translates to:
  /// **'S3 Object Key Name'**
  String get objectKeyNameLabel;

  /// No description provided for @objectKeyMetadataWarningHelper.
  ///
  /// In en, this message translates to:
  /// **'Object keys/paths (filenames) and bucket names are visible in cleartext to the S3 gateway — avoid sensitive PII/PHI in filenames.'**
  String get objectKeyMetadataWarningHelper;

  /// No description provided for @payloadDataSemantic.
  ///
  /// In en, this message translates to:
  /// **'Payload data and text input'**
  String get payloadDataSemantic;

  /// No description provided for @payloadDataLabel.
  ///
  /// In en, this message translates to:
  /// **'Payload Data / Text'**
  String get payloadDataLabel;

  /// No description provided for @clearExternalPayloadTooltip.
  ///
  /// In en, this message translates to:
  /// **'Clear loaded payload and edit text'**
  String get clearExternalPayloadTooltip;

  /// No description provided for @loadLocalFileSemantic.
  ///
  /// In en, this message translates to:
  /// **'Load local file from disk path'**
  String get loadLocalFileSemantic;

  /// No description provided for @loadLocalFileActionSemantic.
  ///
  /// In en, this message translates to:
  /// **'Load file from typed local path'**
  String get loadLocalFileActionSemantic;

  /// No description provided for @localFilePathLabel.
  ///
  /// In en, this message translates to:
  /// **'Local File Path (optional)'**
  String get localFilePathLabel;

  /// No description provided for @localFilePathHint.
  ///
  /// In en, this message translates to:
  /// **'/path/to/local/file.bin'**
  String get localFilePathHint;

  /// No description provided for @loadFileButton.
  ///
  /// In en, this message translates to:
  /// **'Load File'**
  String get loadFileButton;

  /// No description provided for @browseFileButton.
  ///
  /// In en, this message translates to:
  /// **'Browse File...'**
  String get browseFileButton;

  /// No description provided for @browseLocalFileSemantic.
  ///
  /// In en, this message translates to:
  /// **'Browse device files to load into Payload Studio'**
  String get browseLocalFileSemantic;

  /// No description provided for @browseLocalFileDialogTitle.
  ///
  /// In en, this message translates to:
  /// **'Select File for Payload Studio (max 64 MB)'**
  String get browseLocalFileDialogTitle;

  /// No description provided for @payloadStudioFileTooLargeError.
  ///
  /// In en, this message translates to:
  /// **'File \"{fileName}\" ({sizeMb} MB) exceeds the {maxMb} MB Payload Studio in-memory limit. Use Upload File(s) in Storage Explorer for streaming uploads up to 80 GB.'**
  String payloadStudioFileTooLargeError(String fileName, int sizeMb, int maxMb);

  /// No description provided for @entropyCompliantSemanticSuffix.
  ///
  /// In en, this message translates to:
  /// **'Payload is compliant with S3nomi zero-knowledge policy'**
  String get entropyCompliantSemanticSuffix;

  /// No description provided for @entropyWarningSemanticSuffix.
  ///
  /// In en, this message translates to:
  /// **'Warning: Entropy is below 7.9. S3nomi will reject this payload with HTTP 403 AccessDenied'**
  String get entropyWarningSemanticSuffix;

  /// No description provided for @entropyInspectionSemantic.
  ///
  /// In en, this message translates to:
  /// **'Shannon entropy inspection: {entropy} out of 8.0 bits per byte. {statusSuffix}'**
  String entropyInspectionSemantic(String entropy, String statusSuffix);

  /// No description provided for @shannonEntropyInspectionLabel.
  ///
  /// In en, this message translates to:
  /// **'Shannon Entropy Inspection:'**
  String get shannonEntropyInspectionLabel;

  /// No description provided for @entropyBitsPerByteValue.
  ///
  /// In en, this message translates to:
  /// **'{entropy} / 8.0000 bits/byte'**
  String entropyBitsPerByteValue(String entropy);

  /// No description provided for @entropyProgressMeterSemantic.
  ///
  /// In en, this message translates to:
  /// **'Shannon entropy progress meter'**
  String get entropyProgressMeterSemantic;

  /// No description provided for @entropyBelowThresholdWarning.
  ///
  /// In en, this message translates to:
  /// **'Entropy is below 7.9! S3nomi will reject this payload with HTTP 403 AccessDenied.'**
  String get entropyBelowThresholdWarning;

  /// No description provided for @entropyCompliantSuccess.
  ///
  /// In en, this message translates to:
  /// **'Compliant! Shannon entropy >= 7.9 bits/byte. Zero-knowledge requirements satisfied.'**
  String get entropyCompliantSuccess;

  /// No description provided for @encryptInRustSemantic.
  ///
  /// In en, this message translates to:
  /// **'Encrypt payload in Rust using ChaCha20-Poly1305'**
  String get encryptInRustSemantic;

  /// No description provided for @encryptInRustButton.
  ///
  /// In en, this message translates to:
  /// **'Encrypt in Rust (ChaCha20-Poly1305)'**
  String get encryptInRustButton;

  /// No description provided for @generateRandomBinarySemantic.
  ///
  /// In en, this message translates to:
  /// **'Generate 4096 bytes pseudo-random CSPRNG binary stream'**
  String get generateRandomBinarySemantic;

  /// No description provided for @generateRandomBinaryButton.
  ///
  /// In en, this message translates to:
  /// **'Generate 4KB Binary'**
  String get generateRandomBinaryButton;

  /// No description provided for @sliceOpaqueChunkSemantic.
  ///
  /// In en, this message translates to:
  /// **'Slice 256-byte opaque chunk in Rust linear memory'**
  String get sliceOpaqueChunkSemantic;

  /// No description provided for @sliceOpaqueChunkButton.
  ///
  /// In en, this message translates to:
  /// **'Slice Opaque Chunk'**
  String get sliceOpaqueChunkButton;

  /// No description provided for @payloadBlake3HashSemantic.
  ///
  /// In en, this message translates to:
  /// **'Payload BLAKE3 hash: {hash}'**
  String payloadBlake3HashSemantic(String hash);

  /// No description provided for @blake3HashLabel.
  ///
  /// In en, this message translates to:
  /// **'BLAKE3 Hash: {hash}'**
  String blake3HashLabel(String hash);

  /// No description provided for @cancelUploadSemantic.
  ///
  /// In en, this message translates to:
  /// **'Cancel upload'**
  String get cancelUploadSemantic;

  /// No description provided for @cancelButton.
  ///
  /// In en, this message translates to:
  /// **'Cancel'**
  String get cancelButton;

  /// No description provided for @commitUploadSemantic.
  ///
  /// In en, this message translates to:
  /// **'Commit upload to S3nomi gateway'**
  String get commitUploadSemantic;

  /// No description provided for @cannotUploadEntropyBelowThresholdSemantic.
  ///
  /// In en, this message translates to:
  /// **'Cannot upload: Shannon entropy below 7.9'**
  String get cannotUploadEntropyBelowThresholdSemantic;

  /// No description provided for @commitUploadButton.
  ///
  /// In en, this message translates to:
  /// **'Commit Upload to S3nomi'**
  String get commitUploadButton;

  /// No description provided for @failedToLoadVaultFilesError.
  ///
  /// In en, this message translates to:
  /// **'Failed to load vault files: {error}'**
  String failedToLoadVaultFilesError(String error);

  /// No description provided for @drmRenderingError.
  ///
  /// In en, this message translates to:
  /// **'DRM Rendering Error: {error}'**
  String drmRenderingError(String error);

  /// No description provided for @switchedToVaultedFileAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Switched to vaulted file {path}'**
  String switchedToVaultedFileAnnouncement(String path);

  /// No description provided for @backButton.
  ///
  /// In en, this message translates to:
  /// **'Back'**
  String get backButton;

  /// No description provided for @retryRenderButton.
  ///
  /// In en, this message translates to:
  /// **'Retry Render'**
  String get retryRenderButton;

  /// No description provided for @sourceVaultLabel.
  ///
  /// In en, this message translates to:
  /// **'Source Vault:'**
  String get sourceVaultLabel;

  /// No description provided for @drmLinePosition.
  ///
  /// In en, this message translates to:
  /// **'Line {currentLine} of {totalLines}'**
  String drmLinePosition(int currentLine, String totalLines);

  /// No description provided for @upToParentFolderTooltip.
  ///
  /// In en, this message translates to:
  /// **'Up to parent folder'**
  String get upToParentFolderTooltip;

  /// No description provided for @navigateToParentFolderSemantic.
  ///
  /// In en, this message translates to:
  /// **'Navigate to parent folder'**
  String get navigateToParentFolderSemantic;

  /// No description provided for @newFolderButton.
  ///
  /// In en, this message translates to:
  /// **'New Folder'**
  String get newFolderButton;

  /// No description provided for @createNewFolderSemantic.
  ///
  /// In en, this message translates to:
  /// **'Create new folder inside current prefix'**
  String get createNewFolderSemantic;

  /// No description provided for @rootCrumbLabel.
  ///
  /// In en, this message translates to:
  /// **'root'**
  String get rootCrumbLabel;

  /// No description provided for @deleteButton.
  ///
  /// In en, this message translates to:
  /// **'Delete'**
  String get deleteButton;

  /// No description provided for @deleteFolderTitle.
  ///
  /// In en, this message translates to:
  /// **'Delete Folder'**
  String get deleteFolderTitle;

  /// No description provided for @deleteFolderConfirmMessage.
  ///
  /// In en, this message translates to:
  /// **'Are you sure you want to delete folder \"{folder}\" and all its contents? This action cannot be undone.'**
  String deleteFolderConfirmMessage(String folder);

  /// No description provided for @deleteFileTitle.
  ///
  /// In en, this message translates to:
  /// **'Delete File'**
  String get deleteFileTitle;

  /// No description provided for @deleteFileConfirmMessage.
  ///
  /// In en, this message translates to:
  /// **'Are you sure you want to delete file \"{fileKey}\"? This action cannot be undone.'**
  String deleteFileConfirmMessage(String fileKey);

  /// No description provided for @invalidFolderNameSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Invalid folder name: {error}'**
  String invalidFolderNameSnackbar(String error);

  /// No description provided for @createNewS3FolderTitle.
  ///
  /// In en, this message translates to:
  /// **'Create New S3 Folder'**
  String get createNewS3FolderTitle;

  /// No description provided for @folderNamePlaceholder.
  ///
  /// In en, this message translates to:
  /// **'Folder Name (e.g. documents)'**
  String get folderNamePlaceholder;

  /// No description provided for @folderNameInputSemantic.
  ///
  /// In en, this message translates to:
  /// **'Folder name input'**
  String get folderNameInputSemantic;

  /// No description provided for @folderNameLabel.
  ///
  /// In en, this message translates to:
  /// **'Folder Name'**
  String get folderNameLabel;

  /// No description provided for @folderNameHint.
  ///
  /// In en, this message translates to:
  /// **'e.g. documents or archives'**
  String get folderNameHint;

  /// No description provided for @createFolderButton.
  ///
  /// In en, this message translates to:
  /// **'Create Folder'**
  String get createFolderButton;

  /// No description provided for @scanningFolderSemantic.
  ///
  /// In en, this message translates to:
  /// **'Scanning and preparing folder {folderName} for upload'**
  String scanningFolderSemantic(String folderName);

  /// No description provided for @scanningDirectorySubtitle.
  ///
  /// In en, this message translates to:
  /// **'Scanning directory structure off UI thread...'**
  String get scanningDirectorySubtitle;

  /// No description provided for @scanningBadge.
  ///
  /// In en, this message translates to:
  /// **'Scanning...'**
  String get scanningBadge;

  /// No description provided for @filesConfirmedProgress.
  ///
  /// In en, this message translates to:
  /// **'{completed} of {total} files confirmed ({percent}%)'**
  String filesConfirmedProgress(int completed, int total, int percent);

  /// No description provided for @syncingFolderSemantic.
  ///
  /// In en, this message translates to:
  /// **'Syncing folder {displayName} with Autonomi network. {statusText}. Tap to explore folder.'**
  String syncingFolderSemantic(String displayName, String statusText);

  /// No description provided for @datamapLabel.
  ///
  /// In en, this message translates to:
  /// **'Datamap: {datamap}'**
  String datamapLabel(String datamap);

  /// No description provided for @uploadingFileLabel.
  ///
  /// In en, this message translates to:
  /// **'Uploading: {fileName}'**
  String uploadingFileLabel(String fileName);

  /// No description provided for @filesDownloadedProgress.
  ///
  /// In en, this message translates to:
  /// **'{completed} of {total} files downloaded ({percent}%)'**
  String filesDownloadedProgress(int completed, int total, int percent);

  /// No description provided for @downloadingFolderSemantic.
  ///
  /// In en, this message translates to:
  /// **'Downloading folder {displayName} to {destination}. {statusText}.'**
  String downloadingFolderSemantic(
    String displayName,
    String destination,
    String statusText,
  );

  /// No description provided for @downloadingFileLabel.
  ///
  /// In en, this message translates to:
  /// **'Downloading: {fileName}'**
  String downloadingFileLabel(String fileName);

  /// No description provided for @itemsDeletedProgress.
  ///
  /// In en, this message translates to:
  /// **'{deleted} of {total} items deleted ({percent}%)'**
  String itemsDeletedProgress(int deleted, int total, int percent);

  /// No description provided for @deletingFolderSemantic.
  ///
  /// In en, this message translates to:
  /// **'Deleting folder {displayName}. {statusText}.'**
  String deletingFolderSemantic(String displayName, String statusText);

  /// No description provided for @deletingFileLabel.
  ///
  /// In en, this message translates to:
  /// **'Deleting: {fileName}'**
  String deletingFileLabel(String fileName);

  /// No description provided for @autonomiConfirmedDatamapsSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Autonomi confirmed: updated {count} datamap(s)'**
  String autonomiConfirmedDatamapsSnackbar(int count);

  /// No description provided for @updatedDatamapsAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Updated {count} datamaps from Autonomi network'**
  String updatedDatamapsAnnouncement(int count);

  /// No description provided for @gatewaySyncFailedMessage.
  ///
  /// In en, this message translates to:
  /// **'Gateway sync failed: {error}'**
  String gatewaySyncFailedMessage(String error);

  /// No description provided for @navigatedIntoFolderAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Navigated into folder {folder}'**
  String navigatedIntoFolderAnnouncement(String folder);

  /// No description provided for @navigatedUpToRootAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Navigated up to root'**
  String get navigatedUpToRootAnnouncement;

  /// No description provided for @navigatedUpToPrefixAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Navigated up to {prefix}'**
  String navigatedUpToPrefixAnnouncement(String prefix);

  /// No description provided for @navigatedToBucketRootAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Navigated to bucket root'**
  String get navigatedToBucketRootAnnouncement;

  /// No description provided for @navigatedToPrefixAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Navigated to {prefix}'**
  String navigatedToPrefixAnnouncement(String prefix);

  /// No description provided for @drmSecurePreviewTitle.
  ///
  /// In en, this message translates to:
  /// **'DRM Secure Preview: {key}'**
  String drmSecurePreviewTitle(String key);

  /// No description provided for @folderAlreadyExistsSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Folder already exists or is syncing.'**
  String get folderAlreadyExistsSnackbar;

  /// No description provided for @folderSpooledStatus.
  ///
  /// In en, this message translates to:
  /// **'Folder spooled on disk (Autonomi committing in background)'**
  String get folderSpooledStatus;

  /// No description provided for @datamapConfirmedStatus.
  ///
  /// In en, this message translates to:
  /// **'Datamap confirmed: {dataMap}'**
  String datamapConfirmedStatus(String dataMap);

  /// No description provided for @folderSpooledAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Folder {path} spooled to gateway and committing to Autonomi in background'**
  String folderSpooledAnnouncement(String path);

  /// No description provided for @folderCreatedWithDatamapAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Folder {path} created with confirmed datamap {dataMap}'**
  String folderCreatedWithDatamapAnnouncement(String path, String dataMap);

  /// No description provided for @failedToSyncFolderMessage.
  ///
  /// In en, this message translates to:
  /// **'Failed to sync folder: {error}'**
  String failedToSyncFolderMessage(String error);

  /// No description provided for @folderAndItemsDeletedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Folder {folderPrefix} and {count} items deleted'**
  String folderAndItemsDeletedAnnouncement(String folderPrefix, int count);

  /// No description provided for @folderDeletedSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Folder {folderPrefix} deleted ({count} items removed)'**
  String folderDeletedSnackbar(String folderPrefix, int count);

  /// No description provided for @deleteFolderFailedMessage.
  ///
  /// In en, this message translates to:
  /// **'Delete folder failed: {error}'**
  String deleteFolderFailedMessage(String error);

  /// No description provided for @objectUploadedToBucketAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Object {key} uploaded to bucket {bucket}'**
  String objectUploadedToBucketAnnouncement(String key, String bucket);

  /// No description provided for @errorAddingObjectSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Error adding object: {error}'**
  String errorAddingObjectSnackbar(String error);

  /// No description provided for @scanningAndIndexingFolderAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Scanning and indexing folder {baseDirName}'**
  String scanningAndIndexingFolderAnnouncement(String baseDirName);

  /// No description provided for @dismissUpper.
  ///
  /// In en, this message translates to:
  /// **'DISMISS'**
  String get dismissUpper;

  /// No description provided for @retryUpper.
  ///
  /// In en, this message translates to:
  /// **'RETRY'**
  String get retryUpper;

  /// No description provided for @uploadPickerTitle.
  ///
  /// In en, this message translates to:
  /// **'Upload to {target}'**
  String uploadPickerTitle(String target);

  /// No description provided for @uploadPickerMessage.
  ///
  /// In en, this message translates to:
  /// **'Select items to upload or launch Cryptographic Payload Studio'**
  String get uploadPickerMessage;

  /// No description provided for @uploadFilesOptionTitle.
  ///
  /// In en, this message translates to:
  /// **'Upload File(s)'**
  String get uploadFilesOptionTitle;

  /// No description provided for @uploadFilesOptionSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Pick one or more files from your device to upload'**
  String get uploadFilesOptionSubtitle;

  /// No description provided for @uploadFolderOptionTitle.
  ///
  /// In en, this message translates to:
  /// **'Upload Folder'**
  String get uploadFolderOptionTitle;

  /// No description provided for @uploadFolderOptionSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Pick an entire directory to upload recursively'**
  String get uploadFolderOptionSubtitle;

  /// No description provided for @payloadStudioOptionTitle.
  ///
  /// In en, this message translates to:
  /// **'Cryptographic Payload Studio'**
  String get payloadStudioOptionTitle;

  /// No description provided for @payloadStudioOptionSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Live Shannon entropy gauge, ChaCha20 encryption & slicing'**
  String get payloadStudioOptionSubtitle;

  /// No description provided for @downloadedObjectSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Downloaded {key} to {savedPath}'**
  String downloadedObjectSnackbar(String key, String savedPath);

  /// No description provided for @downloadedObjectAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Successfully downloaded {key} to platform downloads directory at {savedPath}'**
  String downloadedObjectAnnouncement(String key, String savedPath);

  /// No description provided for @downloadFailedSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Download failed: {error}'**
  String downloadFailedSnackbar(String error);

  /// No description provided for @downloadFailedForObjectAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Download failed for {key}: {error}'**
  String downloadFailedForObjectAnnouncement(String key, String error);

  /// No description provided for @overwriteExistingFilesTitle.
  ///
  /// In en, this message translates to:
  /// **'Overwrite existing files?'**
  String get overwriteExistingFilesTitle;

  /// No description provided for @overwriteExistingFilesMessage.
  ///
  /// In en, this message translates to:
  /// **'{count} file(s) already exist in {path} and will be replaced. Are you sure?'**
  String overwriteExistingFilesMessage(int count, String path);

  /// No description provided for @overwriteButton.
  ///
  /// In en, this message translates to:
  /// **'Overwrite'**
  String get overwriteButton;

  /// No description provided for @openFolderMenu.
  ///
  /// In en, this message translates to:
  /// **'Open Folder'**
  String get openFolderMenu;

  /// No description provided for @downloadFolderMenu.
  ///
  /// In en, this message translates to:
  /// **'Download Folder'**
  String get downloadFolderMenu;

  /// No description provided for @deleteFolderMenu.
  ///
  /// In en, this message translates to:
  /// **'Delete Folder'**
  String get deleteFolderMenu;

  /// No description provided for @downloadFileMenu.
  ///
  /// In en, this message translates to:
  /// **'Download File'**
  String get downloadFileMenu;

  /// No description provided for @secureDrmPreviewMenu.
  ///
  /// In en, this message translates to:
  /// **'Secure DRM Preview'**
  String get secureDrmPreviewMenu;

  /// No description provided for @inspectCoordinatesMenu.
  ///
  /// In en, this message translates to:
  /// **'Inspect Coordinates'**
  String get inspectCoordinatesMenu;

  /// No description provided for @deleteObjectMenu.
  ///
  /// In en, this message translates to:
  /// **'Delete Object'**
  String get deleteObjectMenu;

  /// No description provided for @storageObjectsRefreshedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Storage objects refreshed'**
  String get storageObjectsRefreshedAnnouncement;

  /// No description provided for @objectRemovedFromBucketAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Object {key} removed from bucket {bucket}'**
  String objectRemovedFromBucketAnnouncement(String key, String bucket);

  /// No description provided for @objectRemovedFromBucketSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Object removed from bucket.'**
  String get objectRemovedFromBucketSnackbar;

  /// No description provided for @failedToRemoveObjectAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Failed to remove object {key}'**
  String failedToRemoveObjectAnnouncement(String key);

  /// No description provided for @failedToRemoveObjectKeySnackbar.
  ///
  /// In en, this message translates to:
  /// **'Failed to remove object \"{key}\".'**
  String failedToRemoveObjectKeySnackbar(String key);

  /// No description provided for @failedToRemoveObjectError.
  ///
  /// In en, this message translates to:
  /// **'Failed to remove object: {error}'**
  String failedToRemoveObjectError(String error);

  /// No description provided for @folderOptionsTooltip.
  ///
  /// In en, this message translates to:
  /// **'Folder options'**
  String get folderOptionsTooltip;

  /// No description provided for @folderTileSemantic.
  ///
  /// In en, this message translates to:
  /// **'Folder {displayName}. Tap to open folder. Right click for options.'**
  String folderTileSemantic(String displayName);

  /// No description provided for @folderTileSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Folder • S3 Path-style prefix ({folder})'**
  String folderTileSubtitle(String folder);

  /// No description provided for @optionsForFolderSemantic.
  ///
  /// In en, this message translates to:
  /// **'Options for folder {displayName}'**
  String optionsForFolderSemantic(String displayName);

  /// No description provided for @optionsTooltip.
  ///
  /// In en, this message translates to:
  /// **'Options'**
  String get optionsTooltip;

  /// No description provided for @objectTileSemantic.
  ///
  /// In en, this message translates to:
  /// **'Object {displayName}, key {key}, size {kbSize} kilobytes, zero-knowledge encrypted. Right click for options.'**
  String objectTileSemantic(String displayName, String key, String kbSize);

  /// No description provided for @objectTileSubtitle.
  ///
  /// In en, this message translates to:
  /// **'{kbSize} KB • Autonomi Encrypted • {key}'**
  String objectTileSubtitle(String kbSize, String key);

  /// No description provided for @spooledBadgeTooltip.
  ///
  /// In en, this message translates to:
  /// **'On Disk (Spooled) • Awaiting Autonomi commit'**
  String get spooledBadgeTooltip;

  /// No description provided for @spooledBadgeLabel.
  ///
  /// In en, this message translates to:
  /// **'On Disk (Spooled)'**
  String get spooledBadgeLabel;

  /// No description provided for @confirmedOnAutonomiTooltip.
  ///
  /// In en, this message translates to:
  /// **'Confirmed on Autonomi: {dataMap}'**
  String confirmedOnAutonomiTooltip(String dataMap);

  /// No description provided for @optionsForObjectSemantic.
  ///
  /// In en, this message translates to:
  /// **'Options for {displayName}'**
  String optionsForObjectSemantic(String displayName);

  /// No description provided for @fastModeActiveSemantic.
  ///
  /// In en, this message translates to:
  /// **'Fast Mode is active. Tap to switch to Sync Mode'**
  String get fastModeActiveSemantic;

  /// No description provided for @syncModeActiveSemantic.
  ///
  /// In en, this message translates to:
  /// **'Sync Mode is active. Tap to switch to Fast Mode'**
  String get syncModeActiveSemantic;

  /// No description provided for @fastModeTooltip.
  ///
  /// In en, this message translates to:
  /// **'Fast Mode: Uploads spool to disk immediately (1-2ms) and commit to Autonomi in the background.'**
  String get fastModeTooltip;

  /// No description provided for @syncModeTooltip.
  ///
  /// In en, this message translates to:
  /// **'Sync Mode: Uploads wait for decentralized Autonomi commit before returning.'**
  String get syncModeTooltip;

  /// No description provided for @fastModeEnabledAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Fast mode enabled: uploads spool to disk instantly and commit asynchronously'**
  String get fastModeEnabledAnnouncement;

  /// No description provided for @syncModeEnabledAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Sync mode enabled: uploads wait for decentralized Autonomi commit'**
  String get syncModeEnabledAnnouncement;

  /// No description provided for @fastModeLabel.
  ///
  /// In en, this message translates to:
  /// **'Fast Mode'**
  String get fastModeLabel;

  /// No description provided for @syncModeLabel.
  ///
  /// In en, this message translates to:
  /// **'Sync Mode'**
  String get syncModeLabel;

  /// No description provided for @refreshObjectsSemantic.
  ///
  /// In en, this message translates to:
  /// **'Refresh storage objects list'**
  String get refreshObjectsSemantic;

  /// No description provided for @refreshObjectsTooltip.
  ///
  /// In en, this message translates to:
  /// **'Refresh objects list'**
  String get refreshObjectsTooltip;

  /// No description provided for @uploadButton.
  ///
  /// In en, this message translates to:
  /// **'Upload'**
  String get uploadButton;

  /// No description provided for @uploadToBucketTooltip.
  ///
  /// In en, this message translates to:
  /// **'Upload to bucket {bucket}'**
  String uploadToBucketTooltip(String bucket);

  /// No description provided for @dropToUploadBanner.
  ///
  /// In en, this message translates to:
  /// **'Drop to upload into {target}'**
  String dropToUploadBanner(String target);

  /// No description provided for @rootContentsHeader.
  ///
  /// In en, this message translates to:
  /// **'Root Contents in {bucket} ({folderCount} folders, {fileCount} files)'**
  String rootContentsHeader(String bucket, int folderCount, int fileCount);

  /// No description provided for @prefixContentsHeader.
  ///
  /// In en, this message translates to:
  /// **'Contents in {bucket}/{prefix} ({folderCount} folders, {fileCount} files)'**
  String prefixContentsHeader(
    String bucket,
    String prefix,
    int folderCount,
    int fileCount,
  );

  /// No description provided for @dismissGatewaySyncErrorTooltip.
  ///
  /// In en, this message translates to:
  /// **'Dismiss gateway sync error'**
  String get dismissGatewaySyncErrorTooltip;

  /// No description provided for @emptyFolderMessage.
  ///
  /// In en, this message translates to:
  /// **'This folder is empty. Drag and drop files/folders here or use the Upload button below.'**
  String get emptyFolderMessage;

  /// No description provided for @uploadedFilesToDiskStatus.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} file(s) to disk (Autonomi committing in background)'**
  String uploadedFilesToDiskStatus(int count);

  /// No description provided for @uploadedFilesIntoFolderStatus.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} file(s) into {folder}'**
  String uploadedFilesIntoFolderStatus(int count, String folder);

  /// No description provided for @partialFolderUploadWarningSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {uploaded} of {total} files ({errorCount} file error(s); last: {lastError})'**
  String partialFolderUploadWarningSnackbar(
    int uploaded,
    int total,
    int errorCount,
    String lastError,
  );

  /// No description provided for @uploadedFilesIntoPrefixSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} file(s) into \"{prefix}\"'**
  String uploadedFilesIntoPrefixSnackbar(int count, String prefix);

  /// No description provided for @uploadedFilesIntoCurrentDirAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} file(s) into current directory'**
  String uploadedFilesIntoCurrentDirAnnouncement(int count);

  /// No description provided for @filePickerUploadErrorSnackbar.
  ///
  /// In en, this message translates to:
  /// **'File picker upload error: {error}'**
  String filePickerUploadErrorSnackbar(String error);

  /// No description provided for @uploadedFolderIntoPrefixSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Uploaded folder \"{folder}\" ({count} files) into \"{prefix}\"'**
  String uploadedFolderIntoPrefixSnackbar(
    String folder,
    int count,
    String prefix,
  );

  /// No description provided for @uploadedFolderAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Uploaded folder {folder} with {count} files'**
  String uploadedFolderAnnouncement(String folder, int count);

  /// No description provided for @folderPickerUploadErrorSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Folder picker upload error: {error}'**
  String folderPickerUploadErrorSnackbar(String error);

  /// No description provided for @downloadedFolderSingleFileSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Downloaded folder \"{folder}\" (1 file) to {path}'**
  String downloadedFolderSingleFileSnackbar(String folder, String path);

  /// No description provided for @downloadedFolderMultipleFilesSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Downloaded folder \"{folder}\" ({count} files) to {path}'**
  String downloadedFolderMultipleFilesSnackbar(
    String folder,
    int count,
    String path,
  );

  /// No description provided for @downloadedFolderSuccessAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Successfully downloaded folder {folder} ({count} files) to {path}'**
  String downloadedFolderSuccessAnnouncement(
    String folder,
    int count,
    String path,
  );

  /// No description provided for @downloadedFolderWarningSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Downloaded {downloaded} file(s) to {path} ({failed} failed: {error})'**
  String downloadedFolderWarningSnackbar(
    int downloaded,
    String path,
    int failed,
    String error,
  );

  /// No description provided for @downloadedFolderWarningAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Downloaded {downloaded} files with {failed} failures to {path}'**
  String downloadedFolderWarningAnnouncement(
    int downloaded,
    int failed,
    String path,
  );

  /// No description provided for @failedToDownloadFolderSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Failed to download folder \"{folder}\": {error}'**
  String failedToDownloadFolderSnackbar(String folder, String error);

  /// No description provided for @failedToDownloadFolderAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Failed to download folder {folder}: {error}'**
  String failedToDownloadFolderAnnouncement(String folder, String error);

  /// No description provided for @downloadedEmptyFolderSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Downloaded empty folder \"{folder}\" to {path}'**
  String downloadedEmptyFolderSnackbar(String folder, String path);

  /// No description provided for @downloadedEmptyFolderAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Downloaded empty folder {folder} to {path}'**
  String downloadedEmptyFolderAnnouncement(String folder, String path);

  /// No description provided for @downloadFolderFailedSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Download folder failed: {error}'**
  String downloadFolderFailedSnackbar(String error);

  /// No description provided for @dropUploadFailedSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Upload failed: {error}'**
  String dropUploadFailedSnackbar(String error);

  /// No description provided for @dropUploadSuccessSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} item(s) directly into \"{target}\"!'**
  String dropUploadSuccessSnackbar(int count, String target);

  /// No description provided for @dropUploadSuccessAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} item(s) via drag-and-drop into {target}'**
  String dropUploadSuccessAnnouncement(int count, String target);

  /// No description provided for @transferStatusPaused.
  ///
  /// In en, this message translates to:
  /// **'Paused'**
  String get transferStatusPaused;

  /// No description provided for @transferStatusCancelled.
  ///
  /// In en, this message translates to:
  /// **'Cancelled'**
  String get transferStatusCancelled;

  /// No description provided for @transferStatusCompletedWithErrors.
  ///
  /// In en, this message translates to:
  /// **'Completed ({failedCount} failed)'**
  String transferStatusCompletedWithErrors(int failedCount);

  /// No description provided for @transferStatusCompleted.
  ///
  /// In en, this message translates to:
  /// **'Completed'**
  String get transferStatusCompleted;

  /// No description provided for @transferStatusPreparing.
  ///
  /// In en, this message translates to:
  /// **'Preparing...'**
  String get transferStatusPreparing;

  /// No description provided for @transferDirectionUploading.
  ///
  /// In en, this message translates to:
  /// **'Uploading'**
  String get transferDirectionUploading;

  /// No description provided for @transferDirectionDownloading.
  ///
  /// In en, this message translates to:
  /// **'Downloading'**
  String get transferDirectionDownloading;

  /// No description provided for @transferCancelConfirmTitle.
  ///
  /// In en, this message translates to:
  /// **'Cancel {direction}?'**
  String transferCancelConfirmTitle(String direction);

  /// No description provided for @transferCancelConfirmBody.
  ///
  /// In en, this message translates to:
  /// **'Stop {directionLower} \"{folderName}\"? Completed files will remain, and remaining files will be skipped.'**
  String transferCancelConfirmBody(String directionLower, String folderName);

  /// No description provided for @keepRunningButton.
  ///
  /// In en, this message translates to:
  /// **'Keep Running'**
  String get keepRunningButton;

  /// No description provided for @cancelTransferButton.
  ///
  /// In en, this message translates to:
  /// **'Cancel Transfer'**
  String get cancelTransferButton;

  /// No description provided for @pauseTooltip.
  ///
  /// In en, this message translates to:
  /// **'Pause'**
  String get pauseTooltip;

  /// No description provided for @resumeTooltip.
  ///
  /// In en, this message translates to:
  /// **'Resume'**
  String get resumeTooltip;

  /// No description provided for @cancelTooltip.
  ///
  /// In en, this message translates to:
  /// **'Cancel'**
  String get cancelTooltip;

  /// No description provided for @dismissTooltip.
  ///
  /// In en, this message translates to:
  /// **'Dismiss'**
  String get dismissTooltip;

  /// No description provided for @drmOpenSplitPaneTooltip.
  ///
  /// In en, this message translates to:
  /// **'Open Split View Pane'**
  String get drmOpenSplitPaneTooltip;

  /// No description provided for @drmCloseSplitPaneTooltip.
  ///
  /// In en, this message translates to:
  /// **'Close Split View Pane'**
  String get drmCloseSplitPaneTooltip;

  /// No description provided for @drmSyntaxHighlightedLabel.
  ///
  /// In en, this message translates to:
  /// **'Syntax Highlighted'**
  String get drmSyntaxHighlightedLabel;

  /// No description provided for @drmBinaryHexDumpLabel.
  ///
  /// In en, this message translates to:
  /// **'Binary / Hex Dump'**
  String get drmBinaryHexDumpLabel;

  /// No description provided for @drmOverlayProtected.
  ///
  /// In en, this message translates to:
  /// **'DRM PROTECTED'**
  String get drmOverlayProtected;

  /// No description provided for @drmOverlayZeroPlaintext.
  ///
  /// In en, this message translates to:
  /// **'ZERO PLAINTEXT'**
  String get drmOverlayZeroPlaintext;

  /// No description provided for @drmSplitPaneLabel.
  ///
  /// In en, this message translates to:
  /// **'Split #{index}'**
  String drmSplitPaneLabel(int index);

  /// No description provided for @drmClosePaneTooltip.
  ///
  /// In en, this message translates to:
  /// **'Close Split Pane'**
  String get drmClosePaneTooltip;

  /// No description provided for @drmZoomOutTooltip.
  ///
  /// In en, this message translates to:
  /// **'Zoom out'**
  String get drmZoomOutTooltip;

  /// No description provided for @drmZoomInTooltip.
  ///
  /// In en, this message translates to:
  /// **'Zoom in'**
  String get drmZoomInTooltip;

  /// No description provided for @drmZoomResetTooltip.
  ///
  /// In en, this message translates to:
  /// **'Reset zoom'**
  String get drmZoomResetTooltip;

  /// No description provided for @passphraseFeedbackEmpty.
  ///
  /// In en, this message translates to:
  /// **'Passphrase is empty. Zero-knowledge encryption requires a strong passphrase.'**
  String get passphraseFeedbackEmpty;

  /// No description provided for @passphraseFeedbackWeak.
  ///
  /// In en, this message translates to:
  /// **'Weak: Passphrase should be at least 12 characters with mixed letters, numbers, and symbols.'**
  String get passphraseFeedbackWeak;

  /// No description provided for @passphraseFeedbackFair.
  ///
  /// In en, this message translates to:
  /// **'Fair: Moderate protection. Recommended: 12+ characters with symbols.'**
  String get passphraseFeedbackFair;

  /// No description provided for @passphraseFeedbackGood.
  ///
  /// In en, this message translates to:
  /// **'Good: Strong zero-knowledge protection for your vault.'**
  String get passphraseFeedbackGood;

  /// No description provided for @passphraseFeedbackStrong.
  ///
  /// In en, this message translates to:
  /// **'Strong: Excellent high-entropy cryptographic passphrase.'**
  String get passphraseFeedbackStrong;

  /// No description provided for @presetOceanBlueName.
  ///
  /// In en, this message translates to:
  /// **'Ocean Blue (Autonomi Default)'**
  String get presetOceanBlueName;

  /// No description provided for @presetOceanBlueDesc.
  ///
  /// In en, this message translates to:
  /// **'S3nomi signature deep blue and cyan with high readability'**
  String get presetOceanBlueDesc;

  /// No description provided for @presetForestEmeraldName.
  ///
  /// In en, this message translates to:
  /// **'Forest Emerald'**
  String get presetForestEmeraldName;

  /// No description provided for @presetForestEmeraldDesc.
  ///
  /// In en, this message translates to:
  /// **'Deep forest green with tranquil high contrast'**
  String get presetForestEmeraldDesc;

  /// No description provided for @presetNordicSlateName.
  ///
  /// In en, this message translates to:
  /// **'Nordic Slate'**
  String get presetNordicSlateName;

  /// No description provided for @presetNordicSlateDesc.
  ///
  /// In en, this message translates to:
  /// **'Neutral architectural slate and cool steel'**
  String get presetNordicSlateDesc;

  /// No description provided for @presetSunsetAmberName.
  ///
  /// In en, this message translates to:
  /// **'Sunset Amber'**
  String get presetSunsetAmberName;

  /// No description provided for @presetSunsetAmberDesc.
  ///
  /// In en, this message translates to:
  /// **'Rich bronze and amber with high contrast'**
  String get presetSunsetAmberDesc;

  /// No description provided for @presetRoyalPurpleName.
  ///
  /// In en, this message translates to:
  /// **'Royal Purple'**
  String get presetRoyalPurpleName;

  /// No description provided for @presetRoyalPurpleDesc.
  ///
  /// In en, this message translates to:
  /// **'Regal deep violet and lavender'**
  String get presetRoyalPurpleDesc;

  /// No description provided for @presetHighContrastMonoName.
  ///
  /// In en, this message translates to:
  /// **'High Contrast Monochrome'**
  String get presetHighContrastMonoName;

  /// No description provided for @presetHighContrastMonoDesc.
  ///
  /// In en, this message translates to:
  /// **'Maximum black and white contrast for extreme accessibility'**
  String get presetHighContrastMonoDesc;

  /// No description provided for @bucketSelectorSemantic.
  ///
  /// In en, this message translates to:
  /// **'Active storage bucket: {bucket}'**
  String bucketSelectorSemantic(String bucket);

  /// No description provided for @vaultFileSelectorSemantic.
  ///
  /// In en, this message translates to:
  /// **'Select vaulted file: {file}'**
  String vaultFileSelectorSemantic(String file);

  /// No description provided for @synchronizingWithAutonomiStatus.
  ///
  /// In en, this message translates to:
  /// **'Synchronizing with Autonomi...'**
  String get synchronizingWithAutonomiStatus;

  /// No description provided for @uploadingFolderConfirmingProgress.
  ///
  /// In en, this message translates to:
  /// **'{completed}/{total} confirmed'**
  String uploadingFolderConfirmingProgress(int completed, int total);

  /// No description provided for @uploadingFolderFileProgress.
  ///
  /// In en, this message translates to:
  /// **'Uploading {fileName} ({completed}/{total})...'**
  String uploadingFolderFileProgress(String fileName, int completed, int total);

  /// No description provided for @uploadingFolderFileError.
  ///
  /// In en, this message translates to:
  /// **'Error on {fileName}: {error}'**
  String uploadingFolderFileError(String fileName, String error);

  /// No description provided for @downloadedEmptyFolderStatus.
  ///
  /// In en, this message translates to:
  /// **'Downloaded empty folder (100%)'**
  String get downloadedEmptyFolderStatus;

  /// No description provided for @downloadedWithFailuresStatus.
  ///
  /// In en, this message translates to:
  /// **'{downloaded} downloaded, {failed} failed'**
  String downloadedWithFailuresStatus(int downloaded, int failed);

  /// No description provided for @drmCompactLinePosition.
  ///
  /// In en, this message translates to:
  /// **'L{currentLine}/{totalLines}'**
  String drmCompactLinePosition(int currentLine, String totalLines);

  /// No description provided for @drmSplitPaneLineTelemetry.
  ///
  /// In en, this message translates to:
  /// **'{paneLabel}: L{currentLine}/{totalLines}'**
  String drmSplitPaneLineTelemetry(
    String paneLabel,
    int currentLine,
    String totalLines,
  );

  /// No description provided for @passphraseVaultKeyReady.
  ///
  /// In en, this message translates to:
  /// **'Vault Key Ready'**
  String get passphraseVaultKeyReady;

  /// No description provided for @passphraseFeedbackKeychainReady.
  ///
  /// In en, this message translates to:
  /// **'256-bit Argon2id vault key unlocked in memory. Enter a passphrase only to replace it.'**
  String get passphraseFeedbackKeychainReady;

  /// No description provided for @credentialPersistenceSectionTitle.
  ///
  /// In en, this message translates to:
  /// **'OS Keychain & Vault Lock'**
  String get credentialPersistenceSectionTitle;

  /// No description provided for @rememberCredentialsTitle.
  ///
  /// In en, this message translates to:
  /// **'Remember S3 Credentials in OS Keychain'**
  String get rememberCredentialsTitle;

  /// No description provided for @rememberCredentialsSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Store Access Key ID and Secret Access Key in your system keychain'**
  String get rememberCredentialsSubtitle;

  /// No description provided for @rememberVaultKeyTitle.
  ///
  /// In en, this message translates to:
  /// **'Remember Derived Vault Key in OS Keychain'**
  String get rememberVaultKeyTitle;

  /// No description provided for @rememberVaultKeySubtitle.
  ///
  /// In en, this message translates to:
  /// **'Store tenant-bound 256-bit key (never your cleartext passphrase) for faster unlock'**
  String get rememberVaultKeySubtitle;

  /// No description provided for @webKeychainUnavailableNotice.
  ///
  /// In en, this message translates to:
  /// **'Non-sensitive profile & appearance settings are saved locally. Secrets remain strictly in memory and are never written to browser localStorage.'**
  String get webKeychainUnavailableNotice;

  /// No description provided for @desktopKeychainUnavailableNotice.
  ///
  /// In en, this message translates to:
  /// **'OS Keychain service is unavailable on this session. Secrets remain strictly in memory.'**
  String get desktopKeychainUnavailableNotice;

  /// No description provided for @lockVaultButton.
  ///
  /// In en, this message translates to:
  /// **'Lock Vault'**
  String get lockVaultButton;

  /// No description provided for @lockVaultSemantic.
  ///
  /// In en, this message translates to:
  /// **'Lock vault and wipe encryption key from memory and keychain'**
  String get lockVaultSemantic;

  /// No description provided for @forgetCredentialsButton.
  ///
  /// In en, this message translates to:
  /// **'Forget Credentials'**
  String get forgetCredentialsButton;

  /// No description provided for @forgetCredentialsSemantic.
  ///
  /// In en, this message translates to:
  /// **'Forget saved S3 credentials and vault key from OS Keychain and memory'**
  String get forgetCredentialsSemantic;

  /// No description provided for @vaultLockedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Vault locked and encryption key wiped from memory.'**
  String get vaultLockedAnnouncement;

  /// No description provided for @credentialsForgottenAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Saved credentials removed from OS Keychain and memory.'**
  String get credentialsForgottenAnnouncement;

  /// No description provided for @defaultUploadDurabilityTitle.
  ///
  /// In en, this message translates to:
  /// **'Default Upload Durability Mode'**
  String get defaultUploadDurabilityTitle;

  /// No description provided for @defaultUploadDurabilitySubtitle.
  ///
  /// In en, this message translates to:
  /// **'Choose whether new uploads spool locally first or wait for synchronous Autonomi commit'**
  String get defaultUploadDurabilitySubtitle;

  /// No description provided for @showSecretKeyTooltip.
  ///
  /// In en, this message translates to:
  /// **'Show secret key'**
  String get showSecretKeyTooltip;

  /// No description provided for @hideSecretKeyTooltip.
  ///
  /// In en, this message translates to:
  /// **'Hide secret key'**
  String get hideSecretKeyTooltip;

  /// No description provided for @showSecretKeySemantic.
  ///
  /// In en, this message translates to:
  /// **'Show AWS Secret Access Key'**
  String get showSecretKeySemantic;

  /// No description provided for @hideSecretKeySemantic.
  ///
  /// In en, this message translates to:
  /// **'Hide AWS Secret Access Key'**
  String get hideSecretKeySemantic;

  /// No description provided for @secretKeyVisibleAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'AWS Secret Access Key shown'**
  String get secretKeyVisibleAnnouncement;

  /// No description provided for @secretKeyHiddenAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'AWS Secret Access Key hidden'**
  String get secretKeyHiddenAnnouncement;

  /// No description provided for @showPassphraseTooltip.
  ///
  /// In en, this message translates to:
  /// **'Show passphrase'**
  String get showPassphraseTooltip;

  /// No description provided for @hidePassphraseTooltip.
  ///
  /// In en, this message translates to:
  /// **'Hide passphrase'**
  String get hidePassphraseTooltip;

  /// No description provided for @showPassphraseSemantic.
  ///
  /// In en, this message translates to:
  /// **'Show master passphrase'**
  String get showPassphraseSemantic;

  /// No description provided for @hidePassphraseSemantic.
  ///
  /// In en, this message translates to:
  /// **'Hide master passphrase'**
  String get hidePassphraseSemantic;

  /// No description provided for @passphraseVisibleAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Master passphrase shown'**
  String get passphraseVisibleAnnouncement;

  /// No description provided for @passphraseHiddenAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Master passphrase hidden'**
  String get passphraseHiddenAnnouncement;

  /// No description provided for @confirmMasterPassphraseLabel.
  ///
  /// In en, this message translates to:
  /// **'Confirm Master Passphrase (New Vault)'**
  String get confirmMasterPassphraseLabel;

  /// No description provided for @confirmMasterPassphraseSemantic.
  ///
  /// In en, this message translates to:
  /// **'Confirm Master Passphrase input for new zero-knowledge vault initialization'**
  String get confirmMasterPassphraseSemantic;

  /// No description provided for @confirmMasterPassphraseHelper.
  ///
  /// In en, this message translates to:
  /// **'Re-enter your passphrase to verify there are no typos before initializing this vault'**
  String get confirmMasterPassphraseHelper;

  /// No description provided for @showConfirmPassphraseSemantic.
  ///
  /// In en, this message translates to:
  /// **'Show confirmation passphrase'**
  String get showConfirmPassphraseSemantic;

  /// No description provided for @hideConfirmPassphraseSemantic.
  ///
  /// In en, this message translates to:
  /// **'Hide confirmation passphrase'**
  String get hideConfirmPassphraseSemantic;

  /// No description provided for @confirmPassphraseVisibleAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Confirmation passphrase shown'**
  String get confirmPassphraseVisibleAnnouncement;

  /// No description provided for @confirmPassphraseHiddenAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Confirmation passphrase hidden'**
  String get confirmPassphraseHiddenAnnouncement;

  /// No description provided for @newVaultConfirmPassphrasePrompt.
  ///
  /// In en, this message translates to:
  /// **'New vault detected for \"{bucket}\". Re-enter your Master Passphrase below to confirm and initialize the vault key canary.'**
  String newVaultConfirmPassphrasePrompt(String bucket);

  /// No description provided for @passphraseConfirmationMismatchError.
  ///
  /// In en, this message translates to:
  /// **'Passphrases do not match. Re-enter the exact same Master Passphrase to initialize this vault.'**
  String get passphraseConfirmationMismatchError;

  /// No description provided for @passphrasesMatchBadge.
  ///
  /// In en, this message translates to:
  /// **'Passphrases Match'**
  String get passphrasesMatchBadge;

  /// No description provided for @passphrasesMismatchBadge.
  ///
  /// In en, this message translates to:
  /// **'Passphrases Do Not Match'**
  String get passphrasesMismatchBadge;

  /// No description provided for @confirmPassphrasePendingBadge.
  ///
  /// In en, this message translates to:
  /// **'Confirmation Required'**
  String get confirmPassphrasePendingBadge;

  /// No description provided for @confirmAndInitializeVaultButton.
  ///
  /// In en, this message translates to:
  /// **'Confirm & Initialize Vault'**
  String get confirmAndInitializeVaultButton;

  /// No description provided for @confirmAndInitializeVaultSemantic.
  ///
  /// In en, this message translates to:
  /// **'Confirm passphrase and initialize zero-knowledge vault'**
  String get confirmAndInitializeVaultSemantic;

  /// No description provided for @drmViewportSemanticSummary.
  ///
  /// In en, this message translates to:
  /// **'DRM-protected pixel viewport for {filePath}, line {currentLine} of {totalLines}. Verbatim source text is intentionally excluded from screen readers by anti-exfiltration policy; use arrow, Page Up, Page Down, Home, and End keys to scroll.'**
  String drmViewportSemanticSummary(
    String filePath,
    int currentLine,
    String totalLines,
  );

  /// No description provided for @drmZoomChangedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Code viewport zoom {percent}%'**
  String drmZoomChangedAnnouncement(int percent);

  /// No description provided for @drmSplitPaneOpenedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Opened split pane {paneCount} viewing {filePath}'**
  String drmSplitPaneOpenedAnnouncement(int paneCount, String filePath);

  /// No description provided for @drmSplitPaneClosedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Closed split pane ({paneCount} active)'**
  String drmSplitPaneClosedAnnouncement(int paneCount);

  /// No description provided for @drmSplitWidthsEqualizedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Equalized split pane widths'**
  String get drmSplitWidthsEqualizedAnnouncement;

  /// No description provided for @drmActivePaneSwitchedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Active pane {paneNumber}: {filePath}'**
  String drmActivePaneSwitchedAnnouncement(int paneNumber, String filePath);

  /// No description provided for @drmJumpedToLineAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Line {currentLine} of {totalLines}'**
  String drmJumpedToLineAnnouncement(int currentLine, String totalLines);

  /// No description provided for @drmSplitDividerSemantic.
  ///
  /// In en, this message translates to:
  /// **'Resize split panes {leftPane} and {rightPane} (double-tap to equalize)'**
  String drmSplitDividerSemantic(int leftPane, int rightPane);

  /// No description provided for @diagnosticsSectionTitle.
  ///
  /// In en, this message translates to:
  /// **'Local Diagnostics (Zero-Telemetry)'**
  String get diagnosticsSectionTitle;

  /// No description provided for @diagnosticsSectionSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Unhandled framework and async errors are sanitized locally in memory (all credentials, keys, and tokens redacted) and never transmitted over the network.'**
  String get diagnosticsSectionSubtitle;

  /// No description provided for @diagnosticsCountBadge.
  ///
  /// In en, this message translates to:
  /// **'{count} recorded events'**
  String diagnosticsCountBadge(int count);

  /// No description provided for @diagnosticsEmptyMessage.
  ///
  /// In en, this message translates to:
  /// **'No unhandled framework or async errors recorded in this session.'**
  String get diagnosticsEmptyMessage;

  /// No description provided for @copyDiagnosticReportButton.
  ///
  /// In en, this message translates to:
  /// **'Copy Bug Report'**
  String get copyDiagnosticReportButton;

  /// No description provided for @copyDiagnosticReportSemantic.
  ///
  /// In en, this message translates to:
  /// **'Copy sanitized local diagnostic bug report to clipboard'**
  String get copyDiagnosticReportSemantic;

  /// No description provided for @clearDiagnosticLogsButton.
  ///
  /// In en, this message translates to:
  /// **'Clear Log'**
  String get clearDiagnosticLogsButton;

  /// No description provided for @clearDiagnosticLogsSemantic.
  ///
  /// In en, this message translates to:
  /// **'Clear recorded local diagnostic log entries from memory'**
  String get clearDiagnosticLogsSemantic;

  /// No description provided for @diagnosticReportCopiedSnackbar.
  ///
  /// In en, this message translates to:
  /// **'Sanitized diagnostic report copied to clipboard.'**
  String get diagnosticReportCopiedSnackbar;

  /// No description provided for @diagnosticReportCopiedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Sanitized diagnostic report copied to clipboard.'**
  String get diagnosticReportCopiedAnnouncement;

  /// No description provided for @diagnosticLogsClearedAnnouncement.
  ///
  /// In en, this message translates to:
  /// **'Local diagnostic log cleared.'**
  String get diagnosticLogsClearedAnnouncement;

  /// No description provided for @diagnosticEntrySemantic.
  ///
  /// In en, this message translates to:
  /// **'Diagnostic event {id} from {source} at {timestamp}: {summary}'**
  String diagnosticEntrySemantic(
    String id,
    String source,
    String timestamp,
    String summary,
  );

  /// No description provided for @devServerSandboxSectionTitle.
  ///
  /// In en, this message translates to:
  /// **'Developer Sandbox (Local --devnet)'**
  String get devServerSandboxSectionTitle;

  /// No description provided for @devServerSandboxNotice.
  ///
  /// In en, this message translates to:
  /// **'Developer-only local devnet sandbox (s3nomi_srv_<port> in OS temp directory). Closing the app stops the daemon and preserves s3nomi.db and spool/ across restarts until OS temp cleanup or an explicit sandbox reset.'**
  String get devServerSandboxNotice;

  /// No description provided for @resetLocalDevSandboxButton.
  ///
  /// In en, this message translates to:
  /// **'Reset Dev Sandbox DB'**
  String get resetLocalDevSandboxButton;

  /// No description provided for @resetLocalDevSandboxSemantic.
  ///
  /// In en, this message translates to:
  /// **'Stop local developer server and permanently delete its temporary s3nomi.db database and spool directory'**
  String get resetLocalDevSandboxSemantic;

  /// No description provided for @resetLocalDevSandboxDialogTitle.
  ///
  /// In en, this message translates to:
  /// **'Reset Local Developer Sandbox?'**
  String get resetLocalDevSandboxDialogTitle;

  /// No description provided for @resetLocalDevSandboxDialogBody.
  ///
  /// In en, this message translates to:
  /// **'This will stop the local s3nomi daemon on port {port} and permanently delete its temporary Fjall database (s3nomi.db) and spool directory.'**
  String resetLocalDevSandboxDialogBody(int port);

  /// No description provided for @resetLocalDevSandboxConfirmButton.
  ///
  /// In en, this message translates to:
  /// **'Delete Sandbox DB'**
  String get resetLocalDevSandboxConfirmButton;

  /// No description provided for @localDevSandboxResetSuccessStatus.
  ///
  /// In en, this message translates to:
  /// **'Local developer sandbox on port {port} stopped and reset.'**
  String localDevSandboxResetSuccessStatus(int port);

  /// No description provided for @errorCancelled.
  ///
  /// In en, this message translates to:
  /// **'Transfer cancelled'**
  String get errorCancelled;

  /// No description provided for @errorRateLimited.
  ///
  /// In en, this message translates to:
  /// **'S3 gateway rate limit reached; please retry shortly'**
  String get errorRateLimited;

  /// No description provided for @errorNotFound.
  ///
  /// In en, this message translates to:
  /// **'Requested bucket or object was not found'**
  String get errorNotFound;

  /// No description provided for @errorAlreadyExists.
  ///
  /// In en, this message translates to:
  /// **'Target file or bucket already exists'**
  String get errorAlreadyExists;

  /// No description provided for @errorObjectTooLargeForBuffer.
  ///
  /// In en, this message translates to:
  /// **'Object exceeds in-memory buffer limit; use streaming transfer instead'**
  String get errorObjectTooLargeForBuffer;

  /// No description provided for @errorStreamInterrupted.
  ///
  /// In en, this message translates to:
  /// **'Network stream was interrupted before completion'**
  String get errorStreamInterrupted;

  /// No description provided for @errorAeadDecryptionFailed.
  ///
  /// In en, this message translates to:
  /// **'Zero-knowledge AEAD authentication failed; verify your vault passphrase and tenant ID'**
  String get errorAeadDecryptionFailed;

  /// No description provided for @errorVaultPassphraseMismatch.
  ///
  /// In en, this message translates to:
  /// **'Vault passphrase does not match this encrypted bucket'**
  String get errorVaultPassphraseMismatch;

  /// No description provided for @errorVaultTenantMismatch.
  ///
  /// In en, this message translates to:
  /// **'Vault tenant ID does not match this encrypted bucket'**
  String get errorVaultTenantMismatch;

  /// No description provided for @errorTenantIdMismatch.
  ///
  /// In en, this message translates to:
  /// **'Configured Tenant ID does not match these S3 gateway credentials'**
  String get errorTenantIdMismatch;

  /// No description provided for @errorTenantIdCaseMismatch.
  ///
  /// In en, this message translates to:
  /// **'Tenant ID capitalization does not match these S3 gateway credentials'**
  String get errorTenantIdCaseMismatch;

  /// No description provided for @errorInsecureEndpoint.
  ///
  /// In en, this message translates to:
  /// **'Remote cleartext HTTP endpoint blocked; HTTPS or loopback is required'**
  String get errorInsecureEndpoint;

  /// No description provided for @errorInvalidEndpoint.
  ///
  /// In en, this message translates to:
  /// **'Invalid S3 gateway endpoint URL'**
  String get errorInvalidEndpoint;

  /// No description provided for @errorInvalidBucketName.
  ///
  /// In en, this message translates to:
  /// **'Invalid S3 bucket name'**
  String get errorInvalidBucketName;

  /// No description provided for @errorInvalidObjectKey.
  ///
  /// In en, this message translates to:
  /// **'Invalid S3 object key'**
  String get errorInvalidObjectKey;

  /// No description provided for @errorInvalidTenantName.
  ///
  /// In en, this message translates to:
  /// **'Invalid Tenant ID'**
  String get errorInvalidTenantName;

  /// No description provided for @errorMissingVaultKey.
  ///
  /// In en, this message translates to:
  /// **'Vault passphrase is required for zero-knowledge encryption and decryption'**
  String get errorMissingVaultKey;

  /// No description provided for @errorAuthFailed.
  ///
  /// In en, this message translates to:
  /// **'S3 gateway authentication or authorization failed'**
  String get errorAuthFailed;

  /// No description provided for @errorCorsHeaderMissing.
  ///
  /// In en, this message translates to:
  /// **'Required S3nomi CORS response headers are not exposed by the reverse proxy'**
  String get errorCorsHeaderMissing;

  /// No description provided for @errorFilesystemSecurity.
  ///
  /// In en, this message translates to:
  /// **'Local filesystem security policy rejected the target path'**
  String get errorFilesystemSecurity;

  /// No description provided for @errorLocalDaemon.
  ///
  /// In en, this message translates to:
  /// **'Local S3nomi daemon operation failed'**
  String get errorLocalDaemon;

  /// No description provided for @errorInternal.
  ///
  /// In en, this message translates to:
  /// **'Unexpected S3nomi operation error'**
  String get errorInternal;
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  Future<AppLocalizations> load(Locale locale) {
    return SynchronousFuture<AppLocalizations>(lookupAppLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) =>
      <String>['en', 'es'].contains(locale.languageCode);

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

AppLocalizations lookupAppLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return AppLocalizationsEn();
    case 'es':
      return AppLocalizationsEs();
  }

  throw FlutterError(
    'AppLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
