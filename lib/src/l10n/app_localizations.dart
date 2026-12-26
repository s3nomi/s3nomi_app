// ignore_for_file: deprecated_member_use
import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:material_ui/material_ui.dart' show GlobalMaterialLocalizations;
import 'package:intl/intl.dart' as intl;

import 'app_localizations_ar.dart';
import 'app_localizations_en.dart';
import 'app_localizations_es.dart';
import 'app_localizations_hi.dart';
import 'app_localizations_ru.dart';
import 'app_localizations_zh.dart';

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
  /// GlobalMaterialLocalizations.delegates.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
        delegate,
        ...GlobalMaterialLocalizations.delegates,
      ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[
    Locale('ar'),
    Locale('en'),
    Locale('es'),
    Locale('hi'),
    Locale('ru'),
    Locale('zh'),
  ];

  /// Application window title shown to the host operating system and task switcher.
  ///
  /// In en, this message translates to:
  /// **'s3nomi Zero-Knowledge Client'**
  String get appTitle;

  /// Compact application bar title displayed in top navigation headers.
  ///
  /// In en, this message translates to:
  /// **'s3nomi'**
  String get appBarTitle;

  /// Heading shown in the safe fallback error widget when a UI subtree fails to build.
  ///
  /// In en, this message translates to:
  /// **'Component Display Notice'**
  String get componentDisplayNoticeTitle;

  /// Screen-reader announcement spoken when a UI component safely recovers from a rendering error.
  ///
  /// In en, this message translates to:
  /// **'Application error encountered. The component recovered safely.'**
  String get componentErrorSemanticLabel;

  /// Accessibility label announcing that the Autonomi Devnet indicator badge is active.
  ///
  /// In en, this message translates to:
  /// **'Autonomi Devnet status: Active'**
  String get devnetStatusSemantic;

  /// Full status badge text indicating the client is connected to Autonomi Devnet.
  ///
  /// In en, this message translates to:
  /// **'Autonomi Devnet Active'**
  String get devnetActiveBadge;

  /// Abbreviated status badge text for narrow viewports indicating Autonomi Devnet is active.
  ///
  /// In en, this message translates to:
  /// **'Devnet Active'**
  String get devnetActiveShortBadge;

  /// Tooltip for the top-bar action button that opens Settings and Appearance.
  ///
  /// In en, this message translates to:
  /// **'Settings & Appearance'**
  String get settingsTooltip;

  /// Accessibility label identifying the desktop side navigation rail landmark.
  ///
  /// In en, this message translates to:
  /// **'Desktop navigation rail'**
  String get desktopNavRailSemantic;

  /// Short navigation destination label for the Connection view on compact bars.
  ///
  /// In en, this message translates to:
  /// **'Connection'**
  String get navConnectionShort;

  /// Full navigation destination label for the Connection and Vault configuration view.
  ///
  /// In en, this message translates to:
  /// **'Connection & Vault'**
  String get navConnectionVault;

  /// Short Cupertino/compact navigation tab label for the Vault connection view.
  ///
  /// In en, this message translates to:
  /// **'Vault'**
  String get navVaultShort;

  /// Short navigation rail and bar label for the S3 Buckets explorer tab.
  ///
  /// In en, this message translates to:
  /// **'Buckets'**
  String get navBucketsShort;

  /// Short navigation tab label for the Storage Explorer view.
  ///
  /// In en, this message translates to:
  /// **'Storage'**
  String get navStorageShort;

  /// Full navigation destination title for the Storage Explorer view.
  ///
  /// In en, this message translates to:
  /// **'Storage Explorer'**
  String get navStorageExplorer;

  /// Live-region announcement spoken when the user switches top-level navigation tabs.
  ///
  /// In en, this message translates to:
  /// **'Navigated to {destination}'**
  String navigatedToAnnouncement(String destination);

  /// Screen-reader announcement spoken after switching the active S3 storage bucket.
  ///
  /// In en, this message translates to:
  /// **'Switched to bucket {bucket}'**
  String switchedToBucketAnnouncement(String bucket);

  /// Tooltip on the header button that opens the dialog to add a new S3 bucket.
  ///
  /// In en, this message translates to:
  /// **'Add new bucket'**
  String get addNewBucketTooltip;

  /// Tooltip on the header button that deletes the currently selected S3 bucket.
  ///
  /// In en, this message translates to:
  /// **'Delete bucket {bucket}'**
  String deleteBucketTooltip(String bucket);

  /// Dialog title shown when provisioning a new S3 storage bucket.
  ///
  /// In en, this message translates to:
  /// **'Add Storage Bucket'**
  String get addStorageBucketTitle;

  /// Explanatory helper text in the Add Bucket dialog describing lazy bucket creation on first upload.
  ///
  /// In en, this message translates to:
  /// **'Buckets are provisioned lazily on s3nomi upon the first object upload.'**
  String get lazyBucketProvisioningHint;

  /// Input field label for entering a new S3 bucket name.
  ///
  /// In en, this message translates to:
  /// **'Bucket Name'**
  String get bucketNameLabel;

  /// Example placeholder text inside the new S3 bucket name input field.
  ///
  /// In en, this message translates to:
  /// **'e.g. archive-vault'**
  String get bucketNameHint;

  /// Uppercase button label used to dismiss modal dialogs without applying changes.
  ///
  /// In en, this message translates to:
  /// **'CANCEL'**
  String get cancelUpper;

  /// Uppercase primary action label in the Add Storage Bucket dialog.
  ///
  /// In en, this message translates to:
  /// **'ADD'**
  String get addUpper;

  /// Uppercase destructive confirmation button label in bucket deletion dialogs.
  ///
  /// In en, this message translates to:
  /// **'DELETE'**
  String get deleteUpper;

  /// Validation error shown when attempting to add a bucket name that already exists.
  ///
  /// In en, this message translates to:
  /// **'Bucket \"{bucket}\" already exists'**
  String bucketAlreadyExistsError(String bucket);

  /// Snackbar confirmation shown after adding a new storage bucket to the session.
  ///
  /// In en, this message translates to:
  /// **'Bucket \"{bucket}\" added'**
  String bucketAddedSnackbar(String bucket);

  /// Screen-reader announcement spoken after adding a new storage bucket.
  ///
  /// In en, this message translates to:
  /// **'Bucket {bucket} added'**
  String bucketAddedAnnouncement(String bucket);

  /// Confirmation dialog title asking whether to delete the specified S3 bucket.
  ///
  /// In en, this message translates to:
  /// **'Delete Bucket {bucket}?'**
  String deleteBucketTitle(String bucket);

  /// Warning body text in the bucket deletion dialog explaining that all objects inside will be deleted.
  ///
  /// In en, this message translates to:
  /// **'Are you sure you want to delete bucket \"{bucket}\" and all its objects?'**
  String deleteBucketConfirmMessage(String bucket);

  /// Snackbar notification displayed after a bucket is deleted.
  ///
  /// In en, this message translates to:
  /// **'Bucket \"{bucket}\" deleted'**
  String bucketDeletedSnackbar(String bucket);

  /// Screen-reader announcement spoken after a storage bucket is deleted.
  ///
  /// In en, this message translates to:
  /// **'Bucket {bucket} deleted'**
  String bucketDeletedAnnouncement(String bucket);

  /// Error snackbar shown when the S3 gateway rejects or fails a bucket deletion request.
  ///
  /// In en, this message translates to:
  /// **'Failed to delete bucket \"{bucket}\" on gateway'**
  String bucketDeleteGatewayFailedSnackbar(String bucket);

  /// Screen-reader announcement spoken when bucket deletion fails on the S3 gateway.
  ///
  /// In en, this message translates to:
  /// **'Failed to delete bucket {bucket} on gateway'**
  String bucketDeleteGatewayFailedAnnouncement(String bucket);

  /// Error snackbar showing the specific failure reason when deleting a bucket throws an error.
  ///
  /// In en, this message translates to:
  /// **'Failed to delete bucket \"{bucket}\": {error}'**
  String bucketDeleteFailedWithReasonSnackbar(String bucket, String error);

  /// Screen-reader announcement spoken with the error detail when deleting a bucket fails.
  ///
  /// In en, this message translates to:
  /// **'Failed to delete bucket {bucket}: {error}'**
  String bucketDeleteFailedWithReasonAnnouncement(String bucket, String error);

  /// Accessibility barrier label for dismissing the modal Settings sheet by tapping outside.
  ///
  /// In en, this message translates to:
  /// **'Dismiss Settings'**
  String get dismissSettingsBarrierLabel;

  /// Header title of the Settings and Appearance configuration modal.
  ///
  /// In en, this message translates to:
  /// **'Settings & Appearance'**
  String get settingsAndAppearanceTitle;

  /// Screen-reader announcement spoken when launching the local s3nomi devnet daemon.
  ///
  /// In en, this message translates to:
  /// **'Starting local s3nomi daemon, setting up user and vault...'**
  String get startingLocalServerAnnouncement;

  /// Status banner message shown after the local devnet daemon provisions a user and vault.
  ///
  /// In en, this message translates to:
  /// **'{message}. User \"{tenant}\" and vault \"{bucket}\" setup complete. Live details prepopulated.'**
  String localServerSetupSuccessStatus(
    String message,
    String tenant,
    String bucket,
  );

  /// Screen-reader announcement spoken once local devnet server credentials are prepopulated.
  ///
  /// In en, this message translates to:
  /// **'User {tenant} and vault {bucket} set up on {endpoint}. Form details prepopulated.'**
  String localServerSetupSuccessAnnouncement(
    String tenant,
    String bucket,
    String endpoint,
  );

  /// Error status message displayed when launching the local s3nomi devnet server fails.
  ///
  /// In en, this message translates to:
  /// **'Failed to start local s3nomi server: {error}'**
  String startLocalServerFailed(String error);

  /// Validation error shown when the configured S3 gateway endpoint URL is malformed.
  ///
  /// In en, this message translates to:
  /// **'Invalid endpoint configuration: {error}'**
  String invalidEndpointConfig(String error);

  /// Validation error shown when the entered default S3 bucket name violates naming rules.
  ///
  /// In en, this message translates to:
  /// **'Invalid bucket configuration: {error}'**
  String invalidBucketConfig(String error);

  /// Validation error shown when the entered Tenant ID fails format validation.
  ///
  /// In en, this message translates to:
  /// **'Invalid tenant configuration: {error}'**
  String invalidTenantConfig(String error);

  /// Validation error shown when attempting to connect without an AWS Access Key ID or Secret Access Key.
  ///
  /// In en, this message translates to:
  /// **'Connection failed: AWS Access Key ID and Secret Access Key are required.'**
  String get missingAwsCredentialsError;

  /// Validation error shown when attempting zero-knowledge operations without a vault passphrase.
  ///
  /// In en, this message translates to:
  /// **'Vault passphrase is required for zero-knowledge encryption/decryption.'**
  String get missingPassphraseError;

  /// Screen-reader announcement spoken when initiating verification against the s3nomi gateway.
  ///
  /// In en, this message translates to:
  /// **'Connecting to s3nomi gateway at {endpoint}...'**
  String connectingToGatewayAnnouncement(String endpoint);

  /// Status banner text displaying an error message returned by the s3nomi gateway.
  ///
  /// In en, this message translates to:
  /// **'Gateway error: {message}'**
  String gatewayErrorStatus(String message);

  /// Status banner text shown when verifying the s3nomi gateway connection fails.
  ///
  /// In en, this message translates to:
  /// **'Connection failed: {error}'**
  String connectionFailedStatus(String error);

  /// Accessibility description for the decorative shield icon atop the Connection view.
  ///
  /// In en, this message translates to:
  /// **'Zero-knowledge shield icon'**
  String get zeroKnowledgeShieldIconSemantic;

  /// Primary hero heading displayed at the top of the Connection and Vault view.
  ///
  /// In en, this message translates to:
  /// **'s3nomi Zero-Knowledge Vault'**
  String get connectionHeaderTitle;

  /// Subtitle under the Connection heading describing decentralized Autonomi storage and client-side encryption.
  ///
  /// In en, this message translates to:
  /// **'Decentralized Autonomi Gateway Client & Client-Side Encryption'**
  String get connectionHeaderSubtitle;

  /// Accessibility label for the s3nomi gateway endpoint URL text input.
  ///
  /// In en, this message translates to:
  /// **'s3nomi Gateway Endpoint URL input'**
  String get endpointUrlSemantic;

  /// Visual field label for the s3nomi gateway endpoint URL input.
  ///
  /// In en, this message translates to:
  /// **'s3nomi Gateway Endpoint URL'**
  String get endpointUrlLabel;

  /// Inline live security warning shown when typing a non-loopback cleartext HTTP endpoint URL.
  ///
  /// In en, this message translates to:
  /// **'Remote cleartext HTTP endpoint blocked. Use HTTPS (or loopback http://127.0.0.1, http://[::1], or http://localhost) to protect credentials.'**
  String get insecureEndpointWarning;

  /// Blocking error message shown when attempting to connect over an insecure remote HTTP endpoint.
  ///
  /// In en, this message translates to:
  /// **'Connection blocked: Gateway endpoint is not secure (HTTPS or loopback required to prevent cleartext credential exposure).'**
  String get insecureEndpointRejectedError;

  /// Accessibility label for the Tenant ID text input on the Connection form.
  ///
  /// In en, this message translates to:
  /// **'Tenant identifier input'**
  String get tenantIdSemantic;

  /// Visual field label for the Tenant ID text input.
  ///
  /// In en, this message translates to:
  /// **'Tenant ID'**
  String get tenantIdLabel;

  /// Accessibility label for the default S3 bucket name input on the Connection form.
  ///
  /// In en, this message translates to:
  /// **'Default bucket name input'**
  String get defaultBucketSemantic;

  /// Visual field label for the default S3 bucket name input.
  ///
  /// In en, this message translates to:
  /// **'Default Bucket'**
  String get defaultBucketLabel;

  /// Accessibility label for the AWS Access Key ID input field.
  ///
  /// In en, this message translates to:
  /// **'AWS Access Key ID input'**
  String get awsAccessKeySemantic;

  /// Visual field label for the AWS Access Key ID input field.
  ///
  /// In en, this message translates to:
  /// **'AWS Access Key ID'**
  String get awsAccessKeyLabel;

  /// Accessibility label for the obscured AWS Secret Access Key input field.
  ///
  /// In en, this message translates to:
  /// **'AWS Secret Access Key input'**
  String get awsSecretKeySemantic;

  /// Visual field label for the AWS Secret Access Key input field.
  ///
  /// In en, this message translates to:
  /// **'AWS Secret Access Key'**
  String get awsSecretKeyLabel;

  /// Accessibility label for the client-side master passphrase input field.
  ///
  /// In en, this message translates to:
  /// **'Client-Side Master Passphrase input for zero-knowledge encryption'**
  String get masterPassphraseSemantic;

  /// Visual field label for the client-side zero-knowledge master passphrase input.
  ///
  /// In en, this message translates to:
  /// **'Client-Side Master Passphrase (Zero-Knowledge)'**
  String get masterPassphraseLabel;

  /// Helper caption below the passphrase field explaining local ChaCha20-Poly1305 encryption.
  ///
  /// In en, this message translates to:
  /// **'Used for in-memory ChaCha20-Poly1305 encryption before upload'**
  String get masterPassphraseHelper;

  /// Badge label indicating the entered master passphrase has weak cryptographic strength.
  ///
  /// In en, this message translates to:
  /// **'Weak Passphrase'**
  String get passphraseStrengthWeak;

  /// Badge label indicating the entered master passphrase offers fair cryptographic protection.
  ///
  /// In en, this message translates to:
  /// **'Fair Protection'**
  String get passphraseStrengthFair;

  /// Badge label indicating the entered master passphrase offers good cryptographic protection.
  ///
  /// In en, this message translates to:
  /// **'Good Protection'**
  String get passphraseStrengthGood;

  /// Badge label indicating the entered master passphrase provides strong zero-knowledge protection.
  ///
  /// In en, this message translates to:
  /// **'Strong Zero-Knowledge Vault'**
  String get passphraseStrengthStrong;

  /// Accessibility label on the dev sandbox button while the local s3nomi server is starting.
  ///
  /// In en, this message translates to:
  /// **'Starting local s3nomi server and setting up user in progress'**
  String get startingLocalServerSemantic;

  /// Accessibility label for the button that starts a local s3nomi devnet server and populates credentials.
  ///
  /// In en, this message translates to:
  /// **'Start Local s3nomi Server, setup user and vault, and prepopulate form'**
  String get startLocalServerSemantic;

  /// Button caption displayed while the local s3nomi dev sandbox daemon is initializing.
  ///
  /// In en, this message translates to:
  /// **'Setting Up User & Starting Dev Sandbox...'**
  String get startingLocalServerButton;

  /// Button caption for launching the local s3nomi developer sandbox server.
  ///
  /// In en, this message translates to:
  /// **'Start Local s3nomi Server (Dev Sandbox)'**
  String get startLocalServerButton;

  /// Accessibility label on the primary Connect button while gateway verification is in progress.
  ///
  /// In en, this message translates to:
  /// **'Connecting to gateway in progress'**
  String get connectingToGatewaySemantic;

  /// Accessibility label for the primary button that verifies and connects to the s3nomi gateway.
  ///
  /// In en, this message translates to:
  /// **'Connect to s3nomi Gateway'**
  String get connectToGatewaySemantic;

  /// Primary button caption for connecting to the configured s3nomi gateway.
  ///
  /// In en, this message translates to:
  /// **'Connect to Gateway'**
  String get connectToGatewayButton;

  /// Live-region semantic wrapper label announcing changes to the gateway connection status banner.
  ///
  /// In en, this message translates to:
  /// **'Gateway connection status: {message}'**
  String gatewayConnectionStatusSemantic(String message);

  /// Screen-reader announcement spoken when switching between Material, Cupertino, and Fluent shells.
  ///
  /// In en, this message translates to:
  /// **'Switched design system to {system} (active shell: {activeShell})'**
  String switchedDesignSystemAnnouncement(String system, String activeShell);

  /// Screen-reader announcement spoken when changing brightness mode between System, Light, and Dark.
  ///
  /// In en, this message translates to:
  /// **'Theme mode changed to {mode}'**
  String themeModeChangedAnnouncement(String mode);

  /// Screen-reader announcement spoken when selecting a WCAG-compliant color preset theme.
  ///
  /// In en, this message translates to:
  /// **'Applied preset theme {name}. Compliance: {wcagRating}'**
  String appliedPresetThemeAnnouncement(String name, String wcagRating);

  /// Screen-reader announcement spoken when changing responsive screen layout preferences.
  ///
  /// In en, this message translates to:
  /// **'Screen layout preference updated to {pref}'**
  String screenLayoutUpdatedAnnouncement(String pref);

  /// Accessibility label for the close button inside the Settings view header.
  ///
  /// In en, this message translates to:
  /// **'Close settings'**
  String get closeSettingsSemantic;

  /// Introductory subtitle in Settings describing shell, theme, dark mode, and layout options.
  ///
  /// In en, this message translates to:
  /// **'Customize design systems, accessibility preset themes, dark mode, and responsive layout behavior.'**
  String get settingsSubtitle;

  /// Informational banner in Settings showing the detected host OS and active adaptive shell.
  ///
  /// In en, this message translates to:
  /// **'Detected Platform: {platform} | Active Shell: {activeShell}'**
  String detectedPlatformBanner(String platform, String activeShell);

  /// Section heading in Settings for selecting System, Light, or Dark brightness mode.
  ///
  /// In en, this message translates to:
  /// **'Theme Brightness Mode'**
  String get themeBrightnessModeTitle;

  /// Option label for following the host operating system light or dark brightness setting.
  ///
  /// In en, this message translates to:
  /// **'System (Auto)'**
  String get themeModeSystem;

  /// Option label for forcing Light Mode brightness across the application.
  ///
  /// In en, this message translates to:
  /// **'Light Mode'**
  String get themeModeLight;

  /// Option label for forcing Dark Mode brightness across the application.
  ///
  /// In en, this message translates to:
  /// **'Dark Mode'**
  String get themeModeDark;

  /// Section heading in Settings for WCAG AAA high-contrast color theme presets.
  ///
  /// In en, this message translates to:
  /// **'Accessible Color Presets (WCAG AAA)'**
  String get accessibleColorPresetsTitle;

  /// Section heading in Settings for choosing automatic, desktop, or compact navigation layout.
  ///
  /// In en, this message translates to:
  /// **'Screen Layout Mode'**
  String get screenLayoutModeTitle;

  /// Option title for automatic responsive layout switching at the 800 dp width breakpoint.
  ///
  /// In en, this message translates to:
  /// **'Auto Responsive (Adaptive Breakpoint 800 dp)'**
  String get layoutPrefAutoTitle;

  /// Option subtitle explaining automatic switching between side rail and bottom navigation bar.
  ///
  /// In en, this message translates to:
  /// **'Switches between navigation rail and compact navigation automatically'**
  String get layoutPrefAutoSubtitle;

  /// Option title for forcing the spacious desktop and tablet navigation rail layout.
  ///
  /// In en, this message translates to:
  /// **'Dedicated Fullscreen Desktop / Tablet Mode'**
  String get layoutPrefDesktopTitle;

  /// Option subtitle describing the side navigation rail and split desktop views.
  ///
  /// In en, this message translates to:
  /// **'Spacious side navigation rail and split data views'**
  String get layoutPrefDesktopSubtitle;

  /// Option title for forcing the compact single-column phone and small-window layout.
  ///
  /// In en, this message translates to:
  /// **'Compact Small Screen (Window / Phone) Mode'**
  String get layoutPrefCompactTitle;

  /// Option subtitle describing thumb-friendly bottom navigation and single-column cards.
  ///
  /// In en, this message translates to:
  /// **'Thumb-friendly bottom navigation bar and single column cards'**
  String get layoutPrefCompactSubtitle;

  /// Section heading in Settings for choosing the adaptive UI design system shell.
  ///
  /// In en, this message translates to:
  /// **'Design System Shell'**
  String get designSystemShellTitle;

  /// Option title for automatically matching the UI shell to the host operating system.
  ///
  /// In en, this message translates to:
  /// **'System Default (Auto)'**
  String get designSystemAutoTitle;

  /// Option subtitle showing which host OS was detected and which shell it resolves to.
  ///
  /// In en, this message translates to:
  /// **'Matches host OS ({osName} -> {resolvedName})'**
  String designSystemAutoSubtitle(String osName, String resolvedName);

  /// Option title for selecting the Google Material 3 design system shell.
  ///
  /// In en, this message translates to:
  /// **'Material 3 (Android / Linux / BSD)'**
  String get designSystemMaterialTitle;

  /// Option subtitle describing Material Design 3 adaptive components.
  ///
  /// In en, this message translates to:
  /// **'Google Material Design 3 design system with adaptive components'**
  String get designSystemMaterialSubtitle;

  /// Option title for selecting the Apple Cupertino design system shell.
  ///
  /// In en, this message translates to:
  /// **'Cupertino (macOS / iOS)'**
  String get designSystemCupertinoTitle;

  /// Option subtitle describing Apple Human Interface Guidelines styling and navigation.
  ///
  /// In en, this message translates to:
  /// **'Apple human interface guidelines styling and navigation'**
  String get designSystemCupertinoSubtitle;

  /// Option title for selecting the Microsoft Windows 11 Fluent UI shell.
  ///
  /// In en, this message translates to:
  /// **'Fluent UI (Windows)'**
  String get designSystemFluentTitle;

  /// Option subtitle describing Fluent Design System styling and mica surfaces.
  ///
  /// In en, this message translates to:
  /// **'Microsoft Windows 11 Fluent Design System styling and mica effects'**
  String get designSystemFluentSubtitle;

  /// Semantic selection state token appended when a settings option is currently active.
  ///
  /// In en, this message translates to:
  /// **'Selected'**
  String get selectedState;

  /// Semantic selection state token appended when a settings option is not active.
  ///
  /// In en, this message translates to:
  /// **'Not selected'**
  String get notSelectedState;

  /// Combined accessibility label announcing a brightness mode option and whether it is selected.
  ///
  /// In en, this message translates to:
  /// **'{label} theme mode. {selectionState}'**
  String themeModeOptionSemantic(String label, String selectionState);

  /// Combined accessibility label announcing a color preset name, description, WCAG rating, and selection state.
  ///
  /// In en, this message translates to:
  /// **'{name}. {description}. Compliance: {wcagRating}. {selectionState}'**
  String presetOptionSemantic(
    String name,
    String description,
    String wcagRating,
    String selectionState,
  );

  /// Combined accessibility label announcing a settings radio card title, subtitle, and selection state.
  ///
  /// In en, this message translates to:
  /// **'{title}. {subtitle}. {selectionState}'**
  String optionWithSubtitleSemantic(
    String title,
    String subtitle,
    String selectionState,
  );

  /// Fallback display name used in quota cards when the gateway reports an unnamed default tenant.
  ///
  /// In en, this message translates to:
  /// **'Default Tenant'**
  String get defaultTenantName;

  /// Optional clause appended to quota semantics when a monthly transfer limit is present.
  ///
  /// In en, this message translates to:
  /// **', monthly quota {used} used out of {total}'**
  String monthlyQuotaSemanticsPart(String used, String total);

  /// Optional clause appended to quota semantics announcing pending background spool uploads.
  ///
  /// In en, this message translates to:
  /// **', {count} pending spool uploads'**
  String pendingUploadsSemanticsPart(String count);

  /// Comprehensive screen-reader summary of tenant storage usage, percentage, monthly quota, and spool queue.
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

  /// Card header title displaying storage quota telemetry for the active tenant.
  ///
  /// In en, this message translates to:
  /// **'Tenant Storage Quota ({tenantName})'**
  String tenantStorageQuotaTitle(String tenantName);

  /// Accessibility label for the linear progress bar visualizing tenant storage quota consumption.
  ///
  /// In en, this message translates to:
  /// **'Storage quota usage progress bar'**
  String get storageQuotaProgressBarSemantic;

  /// Compact text label displaying used versus total monthly bandwidth/storage quota.
  ///
  /// In en, this message translates to:
  /// **'Monthly: {used} / {total}'**
  String monthlyQuotaLabel(String used, String total);

  /// Telemetry label showing how many spooled objects are awaiting background Autonomi commit.
  ///
  /// In en, this message translates to:
  /// **'Pending Spool Uploads: {count}'**
  String pendingSpoolUploadsLabel(String count);

  /// Screen-reader announcement spoken when navigating back from Durability Inspector to Storage Explorer.
  ///
  /// In en, this message translates to:
  /// **'Returning to bucket explorer'**
  String get returningToBucketExplorerAnnouncement;

  /// Accessibility label for the back button returning from Durability Inspector to Storage Explorer.
  ///
  /// In en, this message translates to:
  /// **'Back to bucket explorer view'**
  String get backToBucketExplorerSemantic;

  /// Tooltip on the Durability Inspector back arrow button.
  ///
  /// In en, this message translates to:
  /// **'Back to bucket explorer'**
  String get backToBucketExplorerTooltip;

  /// Top bar title for the Autonomi Durability Inspector view when no object key is specified.
  ///
  /// In en, this message translates to:
  /// **'Durability Inspector'**
  String get durabilityInspectorTitle;

  /// Accessibility label for the empty-state card in Durability Inspector when no object is selected.
  ///
  /// In en, this message translates to:
  /// **'No object selected for durability inspection card'**
  String get noObjectSelectedCardSemantic;

  /// Empty-state heading shown in Durability Inspector before an object is chosen.
  ///
  /// In en, this message translates to:
  /// **'No Object Selected'**
  String get noObjectSelectedTitle;

  /// Empty-state instructions explaining how to inspect an object's Autonomi datamap and chunk coordinates.
  ///
  /// In en, this message translates to:
  /// **'Select an encrypted object from the Storage Explorer to inspect its live Autonomi decentralized coordinates, datamap address, and chunk offsets.'**
  String get noObjectSelectedDescription;

  /// Action button caption on the Durability Inspector empty state returning to Storage Explorer.
  ///
  /// In en, this message translates to:
  /// **'Return to Storage Explorer'**
  String get returnToStorageExplorerButton;

  /// Coordinate placeholder shown when an object is still spooled locally awaiting Autonomi datamap assignment.
  ///
  /// In en, this message translates to:
  /// **'Pending (Spooled in Local Gateway)'**
  String get datamapPendingSpooled;

  /// Batch offset placeholder shown while spooled chunks are still awaiting network ingestion.
  ///
  /// In en, this message translates to:
  /// **'Pending chunk ingestion'**
  String get datamapPendingIngestion;

  /// Header title in Durability Inspector showing the S3 key of the inspected object.
  ///
  /// In en, this message translates to:
  /// **'Durability Inspector: {key}'**
  String durabilityInspectorObjectTitle(String key);

  /// Accessibility label for the card listing Autonomi datamap and spool coordinates for an object.
  ///
  /// In en, this message translates to:
  /// **'Autonomi decentralized coordinates and durability verification card for object {key}'**
  String durabilityCoordinatesCardSemantic(String key);

  /// Section header inside Durability Inspector introducing Autonomi decentralized storage coordinates.
  ///
  /// In en, this message translates to:
  /// **'Autonomi Decentralized Coordinates'**
  String get autonomiCoordinatesHeader;

  /// Field label for the x-amz-meta-datamap root hash coordinate in Durability Inspector.
  ///
  /// In en, this message translates to:
  /// **'DataMap Root Hash (x-amz-meta-datamap):'**
  String get datamapRootHashLabel;

  /// Field label for the x-amz-meta-batch-offset coordinate in Durability Inspector.
  ///
  /// In en, this message translates to:
  /// **'Spool Batch Offset (x-amz-meta-batch-offset):'**
  String get spoolBatchOffsetLabel;

  /// Field label for the x-amz-meta-file-length byte count in Durability Inspector.
  ///
  /// In en, this message translates to:
  /// **'Constituent File Length (x-amz-meta-file-length):'**
  String get constituentFileLengthLabel;

  /// Formatted byte count value with unit suffix shown in Durability Inspector.
  ///
  /// In en, this message translates to:
  /// **'{count} bytes'**
  String bytesCountValue(String count);

  /// Accessibility status summary announcing that object chunks are verified across Autonomi P2P Swarm nodes.
  ///
  /// In en, this message translates to:
  /// **'Verification status: Object chunks dispersed across Autonomi P2P Swarm with 25 nodes verified.'**
  String get swarmVerifiedSemantic;

  /// Visual verification banner confirming object chunk dispersion across the Autonomi P2P Swarm.
  ///
  /// In en, this message translates to:
  /// **'Object chunks dispersed across Autonomi P2P Swarm (25 nodes verified).'**
  String get swarmVerifiedBanner;

  /// Accessibility status summary announcing that the object is spooled locally awaiting P2P Swarm commit.
  ///
  /// In en, this message translates to:
  /// **'Verification status: Object spooled in local gateway cache awaiting Autonomi P2P Swarm commit.'**
  String get swarmPendingSemantic;

  /// Visual status banner indicating the object is spooled in local gateway cache awaiting Autonomi commit.
  ///
  /// In en, this message translates to:
  /// **'Object spooled in local gateway cache — awaiting Autonomi P2P Swarm commit.'**
  String get swarmPendingBanner;

  /// Read-only text field placeholder shown after generating a 4096-byte CSPRNG binary stream in Payload Studio.
  ///
  /// In en, this message translates to:
  /// **'[4096 bytes pseudo-random CSPRNG binary stream]'**
  String get randomPayloadPlaceholder;

  /// Screen-reader announcement spoken after generating CSPRNG bytes and sealing them in an S3N v3 envelope.
  ///
  /// In en, this message translates to:
  /// **'Generated 4096 bytes pseudo-random CSPRNG binary stream and sealed in S3N v3 envelope. Ready for upload.'**
  String get generatedRandomPayloadAnnouncement;

  /// Error snackbar shown if Rust CSPRNG random payload generation fails.
  ///
  /// In en, this message translates to:
  /// **'Failed to generate random bytes: {error}'**
  String failedGenerateRandomBytesError(String error);

  /// Error snackbar shown in Payload Studio when a typed local file path does not exist on disk.
  ///
  /// In en, this message translates to:
  /// **'File not found: {filePath}'**
  String fileNotFoundError(String filePath);

  /// Read-only text field placeholder shown when an external file is loaded into Payload Studio via zero-copy handle.
  ///
  /// In en, this message translates to:
  /// **'[Zero-Copy File loaded: {len} bytes from {fileName}]'**
  String zeroCopyFileLoadedPlaceholder(int len, String fileName);

  /// Screen-reader announcement spoken when a local file is loaded into Payload Studio with its BLAKE3 digest prefix.
  ///
  /// In en, this message translates to:
  /// **'Loaded file {fileName} with {len} bytes. BLAKE3: {hashPrefix}'**
  String loadedFileAnnouncement(String fileName, int len, String hashPrefix);

  /// Confirmation snackbar displayed after loading a local file into Payload Studio.
  ///
  /// In en, this message translates to:
  /// **'Loaded {fileName} ({len} bytes) via Zero-Copy Handle'**
  String loadedFileSnackbar(String fileName, int len);

  /// Error snackbar shown when reading or ingesting a local file into Payload Studio fails.
  ///
  /// In en, this message translates to:
  /// **'Error reading file: {error}'**
  String errorReadingFile(String error);

  /// Screen-reader announcement spoken after sealing a Payload Studio buffer in an S3N v3 ChaCha20-Poly1305 envelope.
  ///
  /// In en, this message translates to:
  /// **'Payload encrypted with ChaCha20-Poly1305 S3N v3 envelope using fresh CSPRNG nonce. Ready for upload.'**
  String get payloadEncryptedAnnouncement;

  /// Error snackbar shown when client-side ChaCha20-Poly1305 payload encryption fails.
  ///
  /// In en, this message translates to:
  /// **'Encryption error: {error}'**
  String encryptionErrorSnackbar(String error);

  /// Status summary showing the BLAKE3 hash prefix of a sliced 256-byte opaque Rust memory chunk.
  ///
  /// In en, this message translates to:
  /// **'Created 256B opaque chunk (BLAKE3: {prefix}...)'**
  String createdOpaqueChunkInfo(String prefix);

  /// Error snackbar shown if slicing a 256-byte preview chunk in Rust fails.
  ///
  /// In en, this message translates to:
  /// **'Chunk slicing error: {error}'**
  String chunkSlicingError(String error);

  /// Validation error snackbar shown in Payload Studio when the target S3 object key is invalid.
  ///
  /// In en, this message translates to:
  /// **'Invalid object key: {error}'**
  String invalidObjectKeySnackbar(String error);

  /// Error snackbar shown when Payload Studio fails while preparing or transmitting an object upload.
  ///
  /// In en, this message translates to:
  /// **'Upload preparation failed: {error}'**
  String uploadPreparationFailedSnackbar(String error);

  /// Dialog header title in Cryptographic Payload Studio naming the destination S3 bucket.
  ///
  /// In en, this message translates to:
  /// **'Upload Object to {bucket}'**
  String uploadObjectToBucketTitle(String bucket);

  /// Accessibility label for the close icon button in the Payload Studio upload dialog.
  ///
  /// In en, this message translates to:
  /// **'Close upload dialog'**
  String get closeUploadDialogSemantic;

  /// Tooltip shown on hover for dialog close icon buttons.
  ///
  /// In en, this message translates to:
  /// **'Close dialog'**
  String get closeDialogTooltip;

  /// Accessibility label for the S3 object key name input inside Payload Studio.
  ///
  /// In en, this message translates to:
  /// **'S3 object key name input'**
  String get objectKeyNameSemantic;

  /// Visual input label for the destination S3 object key in Payload Studio.
  ///
  /// In en, this message translates to:
  /// **'S3 Object Key Name'**
  String get objectKeyNameLabel;

  /// Helper warning on the object key input reminding users that S3 keys are cleartext and must not contain PII/PHI.
  ///
  /// In en, this message translates to:
  /// **'Object keys/paths (filenames) and bucket names are visible in cleartext to the S3 gateway — avoid sensitive PII/PHI in filenames.'**
  String get objectKeyMetadataWarningHelper;

  /// Initial sample plaintext seeded in Cryptographic Payload Studio for always-on S3N v3 envelope sealing.
  ///
  /// In en, this message translates to:
  /// **'This is plaintext company data that must never be sent in the clear.'**
  String get payloadStudioSamplePlaintext;

  /// Accessibility label for the Payload Studio plaintext or sample payload editor field.
  ///
  /// In en, this message translates to:
  /// **'Payload data and text input'**
  String get payloadDataSemantic;

  /// Visual field label for the Payload Studio text input area.
  ///
  /// In en, this message translates to:
  /// **'Payload Data / Text'**
  String get payloadDataLabel;

  /// Tooltip on the clear button that unloads an external file or random buffer in Payload Studio.
  ///
  /// In en, this message translates to:
  /// **'Clear loaded payload and edit text'**
  String get clearExternalPayloadTooltip;

  /// Accessibility label for the optional local file path text input in Payload Studio.
  ///
  /// In en, this message translates to:
  /// **'Load local file from disk path'**
  String get loadLocalFileSemantic;

  /// Accessibility label for the button that loads the file at the typed local disk path.
  ///
  /// In en, this message translates to:
  /// **'Load file from typed local path'**
  String get loadLocalFileActionSemantic;

  /// Visual label for the optional local file path text field in Payload Studio.
  ///
  /// In en, this message translates to:
  /// **'Local File Path (optional)'**
  String get localFilePathLabel;

  /// Example POSIX file path hint shown inside the Payload Studio local file input.
  ///
  /// In en, this message translates to:
  /// **'/path/to/local/file.bin'**
  String get localFilePathHint;

  /// Button caption in Payload Studio that loads a payload from the typed local file path.
  ///
  /// In en, this message translates to:
  /// **'Load File'**
  String get loadFileButton;

  /// Button caption in Payload Studio that opens the native or web file picker.
  ///
  /// In en, this message translates to:
  /// **'Browse File...'**
  String get browseFileButton;

  /// Accessibility label for the Browse File button in Cryptographic Payload Studio.
  ///
  /// In en, this message translates to:
  /// **'Browse device files to load into Payload Studio'**
  String get browseLocalFileSemantic;

  /// Native OS file picker window title enforcing the 64 MB Payload Studio buffer cap.
  ///
  /// In en, this message translates to:
  /// **'Select File for Payload Studio (max 64 MB)'**
  String get browseLocalFileDialogTitle;

  /// Error message shown when a selected file exceeds the 64 MB in-memory Payload Studio limit.
  ///
  /// In en, this message translates to:
  /// **'File \"{fileName}\" ({sizeMb} MB) exceeds the {maxMb} MB Payload Studio in-memory limit. Use Upload File(s) in Storage Explorer for streaming uploads up to 80 GB.'**
  String payloadStudioFileTooLargeError(String fileName, int sizeMb, int maxMb);

  /// Accessibility label for the button that encrypts the studio buffer in Rust with ChaCha20-Poly1305.
  ///
  /// In en, this message translates to:
  /// **'Encrypt payload in Rust using ChaCha20-Poly1305'**
  String get encryptInRustSemantic;

  /// Button caption for executing in-place ChaCha20-Poly1305 AEAD encryption in Rust.
  ///
  /// In en, this message translates to:
  /// **'Encrypt in Rust (ChaCha20-Poly1305)'**
  String get encryptInRustButton;

  /// Accessibility label for generating a 4096-byte CSPRNG random binary payload.
  ///
  /// In en, this message translates to:
  /// **'Generate 4096 bytes pseudo-random CSPRNG binary stream'**
  String get generateRandomBinarySemantic;

  /// Button caption for generating a 4 KB CSPRNG binary test payload.
  ///
  /// In en, this message translates to:
  /// **'Generate 4KB Binary'**
  String get generateRandomBinaryButton;

  /// Accessibility label for slicing a 256-byte opaque preview chunk inside Rust linear memory.
  ///
  /// In en, this message translates to:
  /// **'Slice 256-byte opaque chunk in Rust linear memory'**
  String get sliceOpaqueChunkSemantic;

  /// Button caption for slicing and hashing a 256-byte opaque chunk in Rust.
  ///
  /// In en, this message translates to:
  /// **'Slice Opaque Chunk'**
  String get sliceOpaqueChunkButton;

  /// Accessibility label announcing the full BLAKE3 cryptographic digest of the current studio payload.
  ///
  /// In en, this message translates to:
  /// **'Payload BLAKE3 hash: {hash}'**
  String payloadBlake3HashSemantic(String hash);

  /// Monospace label displaying the BLAKE3 digest of the active Payload Studio buffer.
  ///
  /// In en, this message translates to:
  /// **'BLAKE3 Hash: {hash}'**
  String blake3HashLabel(String hash);

  /// Accessibility label for the Cancel button in the Payload Studio upload dialog.
  ///
  /// In en, this message translates to:
  /// **'Cancel upload'**
  String get cancelUploadSemantic;

  /// Standard Cancel button label used across confirmation and input dialogs.
  ///
  /// In en, this message translates to:
  /// **'Cancel'**
  String get cancelButton;

  /// Accessibility label for the enabled Commit Upload button when a payload is ready to seal and upload.
  ///
  /// In en, this message translates to:
  /// **'Commit upload to s3nomi gateway'**
  String get commitUploadSemantic;

  /// Primary submit button caption in Payload Studio that commits the encrypted object to s3nomi.
  ///
  /// In en, this message translates to:
  /// **'Commit Upload to s3nomi'**
  String get commitUploadButton;

  /// Tooltip on the Storage Explorer breadcrumb button that navigates up to the parent folder prefix.
  ///
  /// In en, this message translates to:
  /// **'Up to parent folder'**
  String get upToParentFolderTooltip;

  /// Accessibility label for the button that navigates up one folder level in Storage Explorer.
  ///
  /// In en, this message translates to:
  /// **'Navigate to parent folder'**
  String get navigateToParentFolderSemantic;

  /// Toolbar action button label for creating a new S3 folder prefix.
  ///
  /// In en, this message translates to:
  /// **'New Folder'**
  String get newFolderButton;

  /// Accessibility label for the New Folder button inside Storage Explorer.
  ///
  /// In en, this message translates to:
  /// **'Create new folder inside current prefix'**
  String get createNewFolderSemantic;

  /// Breadcrumb root segment label representing the top-level prefix of an S3 bucket.
  ///
  /// In en, this message translates to:
  /// **'root'**
  String get rootCrumbLabel;

  /// Destructive confirmation button label used in file and folder deletion dialogs.
  ///
  /// In en, this message translates to:
  /// **'Delete'**
  String get deleteButton;

  /// Confirmation dialog title shown before recursively deleting an S3 folder prefix.
  ///
  /// In en, this message translates to:
  /// **'Delete Folder'**
  String get deleteFolderTitle;

  /// Warning body in the Delete Folder dialog explaining recursive, irreversible deletion.
  ///
  /// In en, this message translates to:
  /// **'Are you sure you want to delete folder \"{folder}\" and all its contents? This action cannot be undone.'**
  String deleteFolderConfirmMessage(String folder);

  /// Confirmation dialog title shown before permanently deleting a single S3 object.
  ///
  /// In en, this message translates to:
  /// **'Delete File'**
  String get deleteFileTitle;

  /// Warning body in the Delete File dialog naming the object key to be permanently deleted.
  ///
  /// In en, this message translates to:
  /// **'Are you sure you want to delete file \"{fileKey}\"? This action cannot be undone.'**
  String deleteFileConfirmMessage(String fileKey);

  /// Validation error snackbar shown when a proposed new S3 folder name is invalid.
  ///
  /// In en, this message translates to:
  /// **'Invalid folder name: {error}'**
  String invalidFolderNameSnackbar(String error);

  /// Modal dialog title for creating a new S3 path-style folder marker.
  ///
  /// In en, this message translates to:
  /// **'Create New S3 Folder'**
  String get createNewS3FolderTitle;

  /// Placeholder text shown in Cupertino new-folder text inputs.
  ///
  /// In en, this message translates to:
  /// **'Folder Name (e.g. documents)'**
  String get folderNamePlaceholder;

  /// Accessibility label for the new S3 folder name text input field.
  ///
  /// In en, this message translates to:
  /// **'Folder name input'**
  String get folderNameInputSemantic;

  /// Visual field label for the new S3 folder name input in Material and Fluent dialogs.
  ///
  /// In en, this message translates to:
  /// **'Folder Name'**
  String get folderNameLabel;

  /// Example folder name hint shown inside the Create New S3 Folder dialog.
  ///
  /// In en, this message translates to:
  /// **'e.g. documents or archives'**
  String get folderNameHint;

  /// Primary action button label confirming creation of a new S3 folder.
  ///
  /// In en, this message translates to:
  /// **'Create Folder'**
  String get createFolderButton;

  /// Accessibility label on a folder tile while its local directory tree is being scanned for upload.
  ///
  /// In en, this message translates to:
  /// **'Scanning and preparing folder {folderName} for upload'**
  String scanningFolderSemantic(String folderName);

  /// Subtitle shown on a scanning folder card while indexing local files off the UI thread.
  ///
  /// In en, this message translates to:
  /// **'Scanning directory structure off UI thread...'**
  String get scanningDirectorySubtitle;

  /// Compact badge label shown next to the spinner on a folder undergoing pre-upload scanning.
  ///
  /// In en, this message translates to:
  /// **'Scanning...'**
  String get scanningBadge;

  /// Progress status on an uploading folder tile showing confirmed files, total files, and percentage.
  ///
  /// In en, this message translates to:
  /// **'{completed} of {total} files confirmed ({percent}%)'**
  String filesConfirmedProgress(int completed, int total, int percent);

  /// Accessibility summary for an active folder upload tile, including status text and tap hint.
  ///
  /// In en, this message translates to:
  /// **'Syncing folder {displayName} with Autonomi network. {statusText}. Tap to explore folder.'**
  String syncingFolderSemantic(String displayName, String statusText);

  /// Monospace subtitle on an uploading folder tile showing the latest confirmed Autonomi datamap.
  ///
  /// In en, this message translates to:
  /// **'Datamap: {datamap}'**
  String datamapLabel(String datamap);

  /// Subtitle on an uploading folder tile naming the file currently being transmitted.
  ///
  /// In en, this message translates to:
  /// **'Uploading: {fileName}'**
  String uploadingFileLabel(String fileName);

  /// Status text shown on a folder download tile before file transfer progress begins.
  ///
  /// In en, this message translates to:
  /// **'Preparing download...'**
  String get preparingDownloadStatus;

  /// Progress status on a downloading folder tile showing completed files, total files, and percentage.
  ///
  /// In en, this message translates to:
  /// **'{completed} of {total} files downloaded ({percent}%)'**
  String filesDownloadedProgress(int completed, int total, int percent);

  /// Fallback destination label announced by screen readers when downloading a folder without an explicit path.
  ///
  /// In en, this message translates to:
  /// **'disk'**
  String get defaultDownloadDestinationDisk;

  /// Accessibility summary for an active folder download tile, naming folder, destination, and progress.
  ///
  /// In en, this message translates to:
  /// **'Downloading folder {displayName} to {destination}. {statusText}.'**
  String downloadingFolderSemantic(
    String displayName,
    String destination,
    String statusText,
  );

  /// Subtitle on a downloading folder tile naming the object currently being saved locally.
  ///
  /// In en, this message translates to:
  /// **'Downloading: {fileName}'**
  String downloadingFileLabel(String fileName);

  /// Status text shown on a folder deletion tile while preparing remote prefix deletion.
  ///
  /// In en, this message translates to:
  /// **'Preparing deletion...'**
  String get preparingDeletionStatus;

  /// Progress status on a deleting folder tile showing deleted items, total items, and percentage.
  ///
  /// In en, this message translates to:
  /// **'{deleted} of {total} items deleted ({percent}%)'**
  String itemsDeletedProgress(int deleted, int total, int percent);

  /// Accessibility summary for an active folder deletion tile naming the folder and deletion progress.
  ///
  /// In en, this message translates to:
  /// **'Deleting folder {displayName}. {statusText}.'**
  String deletingFolderSemantic(String displayName, String statusText);

  /// Subtitle on a deleting folder tile showing the current object key being removed.
  ///
  /// In en, this message translates to:
  /// **'Deleting: {fileName}'**
  String deletingFileLabel(String fileName);

  /// Snackbar notification shown when background gateway sync confirms new Autonomi datamaps.
  ///
  /// In en, this message translates to:
  /// **'Autonomi confirmed: updated {count} datamap(s)'**
  String autonomiConfirmedDatamapsSnackbar(int count);

  /// Screen-reader announcement spoken when background sync updates confirmed Autonomi datamaps.
  ///
  /// In en, this message translates to:
  /// **'Updated {count} datamaps from Autonomi network'**
  String updatedDatamapsAnnouncement(int count);

  /// Error banner and snackbar message displayed when synchronizing object listings with the gateway fails.
  ///
  /// In en, this message translates to:
  /// **'Gateway sync failed: {error}'**
  String gatewaySyncFailedMessage(String error);

  /// Screen-reader announcement spoken when entering a subfolder in Storage Explorer.
  ///
  /// In en, this message translates to:
  /// **'Navigated into folder {folder}'**
  String navigatedIntoFolderAnnouncement(String folder);

  /// Screen-reader announcement spoken when navigating up to the bucket root prefix.
  ///
  /// In en, this message translates to:
  /// **'Navigated up to root'**
  String get navigatedUpToRootAnnouncement;

  /// Screen-reader announcement spoken when navigating up one level to a parent folder prefix.
  ///
  /// In en, this message translates to:
  /// **'Navigated up to {prefix}'**
  String navigatedUpToPrefixAnnouncement(String prefix);

  /// Screen-reader announcement spoken when clicking the root breadcrumb segment.
  ///
  /// In en, this message translates to:
  /// **'Navigated to bucket root'**
  String get navigatedToBucketRootAnnouncement;

  /// Screen-reader announcement spoken when jumping to a specific prefix via breadcrumbs.
  ///
  /// In en, this message translates to:
  /// **'Navigated to {prefix}'**
  String navigatedToPrefixAnnouncement(String prefix);

  /// Snackbar notice shown when creating a folder that already exists or has an active sync.
  ///
  /// In en, this message translates to:
  /// **'Folder already exists or is syncing.'**
  String get folderAlreadyExistsSnackbar;

  /// Status text on a folder upload tile indicating the folder marker was spooled locally for background commit.
  ///
  /// In en, this message translates to:
  /// **'Folder spooled on disk (Autonomi committing in background)'**
  String get folderSpooledStatus;

  /// Status text on a folder upload tile displaying the confirmed Autonomi datamap address.
  ///
  /// In en, this message translates to:
  /// **'Datamap confirmed: {dataMap}'**
  String datamapConfirmedStatus(String dataMap);

  /// Screen-reader announcement spoken when a newly created folder is spooled for background Autonomi commit.
  ///
  /// In en, this message translates to:
  /// **'Folder {path} spooled to gateway and committing to Autonomi in background'**
  String folderSpooledAnnouncement(String path);

  /// Screen-reader announcement spoken when a folder is created with an immediately confirmed datamap.
  ///
  /// In en, this message translates to:
  /// **'Folder {path} created with confirmed datamap {dataMap}'**
  String folderCreatedWithDatamapAnnouncement(String path, String dataMap);

  /// Error snackbar message shown when creating or synchronizing a new S3 folder fails.
  ///
  /// In en, this message translates to:
  /// **'Failed to sync folder: {error}'**
  String failedToSyncFolderMessage(String error);

  /// Screen-reader announcement spoken after deleting a folder prefix and its constituent objects.
  ///
  /// In en, this message translates to:
  /// **'Folder {folderPrefix} and {count} items deleted'**
  String folderAndItemsDeletedAnnouncement(String folderPrefix, int count);

  /// Snackbar notification confirming deletion of a folder prefix and reporting total removed items.
  ///
  /// In en, this message translates to:
  /// **'Folder {folderPrefix} deleted ({count} items removed)'**
  String folderDeletedSnackbar(String folderPrefix, int count);

  /// Error snackbar and announcement message shown when deleting a folder prefix fails.
  ///
  /// In en, this message translates to:
  /// **'Delete folder failed: {error}'**
  String deleteFolderFailedMessage(String error);

  /// Screen-reader announcement spoken after uploading an encrypted object into a bucket.
  ///
  /// In en, this message translates to:
  /// **'Object {key} uploaded to bucket {bucket}'**
  String objectUploadedToBucketAnnouncement(String key, String bucket);

  /// Error snackbar shown if registering a newly uploaded object in local session state fails.
  ///
  /// In en, this message translates to:
  /// **'Error adding object: {error}'**
  String errorAddingObjectSnackbar(String error);

  /// Screen-reader announcement spoken when pre-scanning a local folder prior to recursive upload.
  ///
  /// In en, this message translates to:
  /// **'Scanning and indexing folder {baseDirName}'**
  String scanningAndIndexingFolderAnnouncement(String baseDirName);

  /// Uppercase action label on persistent warning or error snackbars allowing manual dismissal.
  ///
  /// In en, this message translates to:
  /// **'DISMISS'**
  String get dismissUpper;

  /// Uppercase action label on sync error banners for retrying gateway synchronization.
  ///
  /// In en, this message translates to:
  /// **'RETRY'**
  String get retryUpper;

  /// Bottom-sheet or dialog title prompting the user to choose an upload method for the target prefix.
  ///
  /// In en, this message translates to:
  /// **'Upload to {target}'**
  String uploadPickerTitle(String target);

  /// Subtitle in the upload picker sheet describing file, folder, and Payload Studio options.
  ///
  /// In en, this message translates to:
  /// **'Select items to upload or launch Cryptographic Payload Studio'**
  String get uploadPickerMessage;

  /// Option title in the upload picker for selecting one or more individual files.
  ///
  /// In en, this message translates to:
  /// **'Upload File(s)'**
  String get uploadFilesOptionTitle;

  /// Option subtitle explaining multi-file device selection for encrypted upload.
  ///
  /// In en, this message translates to:
  /// **'Pick one or more files from your device to upload'**
  String get uploadFilesOptionSubtitle;

  /// Option title in the upload picker for recursively uploading an entire directory.
  ///
  /// In en, this message translates to:
  /// **'Upload Folder'**
  String get uploadFolderOptionTitle;

  /// Option subtitle explaining recursive directory tree upload.
  ///
  /// In en, this message translates to:
  /// **'Pick an entire directory to upload recursively'**
  String get uploadFolderOptionSubtitle;

  /// Option title in the upload picker that launches Cryptographic Payload Studio.
  ///
  /// In en, this message translates to:
  /// **'Cryptographic Payload Studio'**
  String get payloadStudioOptionTitle;

  /// Option subtitle highlighting S3N v3 ChaCha20-Poly1305 encryption, BLAKE3 hashing, and chunk slicing.
  ///
  /// In en, this message translates to:
  /// **'S3N v3 ChaCha20-Poly1305 sealing, BLAKE3 hashing & chunk slicing'**
  String get payloadStudioOptionSubtitle;

  /// Confirmation snackbar shown after downloading and decrypting a single S3 object to local storage.
  ///
  /// In en, this message translates to:
  /// **'Downloaded {key} to {savedPath}'**
  String downloadedObjectSnackbar(String key, String savedPath);

  /// Screen-reader announcement spoken when a single object finishes downloading to local storage.
  ///
  /// In en, this message translates to:
  /// **'Successfully downloaded {key} to platform downloads directory at {savedPath}'**
  String downloadedObjectAnnouncement(String key, String savedPath);

  /// Error snackbar shown when downloading a single encrypted S3 object fails.
  ///
  /// In en, this message translates to:
  /// **'Download failed: {error}'**
  String downloadFailedSnackbar(String error);

  /// Screen-reader announcement naming the object key and error when a single-object download fails.
  ///
  /// In en, this message translates to:
  /// **'Download failed for {key}: {error}'**
  String downloadFailedForObjectAnnouncement(String key, String error);

  /// Confirmation dialog title asking whether to overwrite conflicting local files during folder download.
  ///
  /// In en, this message translates to:
  /// **'Overwrite existing files?'**
  String get overwriteExistingFilesTitle;

  /// Warning message in the overwrite dialog reporting how many existing files in the target folder will be replaced.
  ///
  /// In en, this message translates to:
  /// **'{count} file(s) already exist in {path} and will be replaced. Are you sure?'**
  String overwriteExistingFilesMessage(int count, String path);

  /// Destructive action button caption confirming local file overwrite during folder download.
  ///
  /// In en, this message translates to:
  /// **'Overwrite'**
  String get overwriteButton;

  /// Context menu item label for opening and navigating into a subfolder.
  ///
  /// In en, this message translates to:
  /// **'Open Folder'**
  String get openFolderMenu;

  /// Context menu item label for downloading an entire folder prefix to local storage.
  ///
  /// In en, this message translates to:
  /// **'Download Folder'**
  String get downloadFolderMenu;

  /// Context menu item label for recursively deleting a folder prefix.
  ///
  /// In en, this message translates to:
  /// **'Delete Folder'**
  String get deleteFolderMenu;

  /// Context menu item label for downloading and decrypting a single S3 object.
  ///
  /// In en, this message translates to:
  /// **'Download File'**
  String get downloadFileMenu;

  /// Context menu item label for inspecting an object's Autonomi durability coordinates.
  ///
  /// In en, this message translates to:
  /// **'Inspect Coordinates'**
  String get inspectCoordinatesMenu;

  /// Context menu item label for deleting a single S3 object from the bucket.
  ///
  /// In en, this message translates to:
  /// **'Delete Object'**
  String get deleteObjectMenu;

  /// Screen-reader announcement spoken when the user manually refreshes the storage object listing.
  ///
  /// In en, this message translates to:
  /// **'Storage objects refreshed'**
  String get storageObjectsRefreshedAnnouncement;

  /// Screen-reader announcement spoken after removing a single object from the active bucket.
  ///
  /// In en, this message translates to:
  /// **'Object {key} removed from bucket {bucket}'**
  String objectRemovedFromBucketAnnouncement(String key, String bucket);

  /// Confirmation snackbar shown after deleting a single object from the bucket.
  ///
  /// In en, this message translates to:
  /// **'Object removed from bucket.'**
  String get objectRemovedFromBucketSnackbar;

  /// Screen-reader announcement spoken when the gateway reports false while removing an object.
  ///
  /// In en, this message translates to:
  /// **'Failed to remove object {key}'**
  String failedToRemoveObjectAnnouncement(String key);

  /// Error snackbar naming the object key when object removal returns unsuccessful.
  ///
  /// In en, this message translates to:
  /// **'Failed to remove object \"{key}\".'**
  String failedToRemoveObjectKeySnackbar(String key);

  /// Error snackbar displaying the exception details when deleting a single object throws.
  ///
  /// In en, this message translates to:
  /// **'Failed to remove object: {error}'**
  String failedToRemoveObjectError(String error);

  /// Tooltip on the trailing overflow menu button of a subfolder row.
  ///
  /// In en, this message translates to:
  /// **'Folder options'**
  String get folderOptionsTooltip;

  /// Accessibility summary for a subfolder row, explaining tap-to-open and context-menu actions.
  ///
  /// In en, this message translates to:
  /// **'Folder {displayName}. Tap to open folder. Right click for options.'**
  String folderTileSemantic(String displayName);

  /// Visual subtitle on a subfolder row showing its S3 path-style prefix.
  ///
  /// In en, this message translates to:
  /// **'Folder • S3 Path-style prefix ({folder})'**
  String folderTileSubtitle(String folder);

  /// Accessibility label for the per-folder context menu button naming the subfolder.
  ///
  /// In en, this message translates to:
  /// **'Options for folder {displayName}'**
  String optionsForFolderSemantic(String displayName);

  /// Tooltip on the trailing overflow menu button of an encrypted object row.
  ///
  /// In en, this message translates to:
  /// **'Options'**
  String get optionsTooltip;

  /// Accessibility summary for an encrypted S3 object row, including display name, key, and size in KB.
  ///
  /// In en, this message translates to:
  /// **'Object {displayName}, key {key}, size {kbSize} kilobytes, zero-knowledge encrypted. Right click for options.'**
  String objectTileSemantic(String displayName, String key, String kbSize);

  /// Visual subtitle on an object row showing size in KB, Autonomi encryption status, and S3 key.
  ///
  /// In en, this message translates to:
  /// **'{kbSize} KB • Autonomi Encrypted • {key}'**
  String objectTileSubtitle(String kbSize, String key);

  /// Tooltip on the Spooled badge explaining that the object is on local gateway disk awaiting Autonomi commit.
  ///
  /// In en, this message translates to:
  /// **'On Disk (Spooled) • Awaiting Autonomi commit'**
  String get spooledBadgeTooltip;

  /// Short pill badge label shown on objects spooled locally awaiting Autonomi network commit.
  ///
  /// In en, this message translates to:
  /// **'On Disk (Spooled)'**
  String get spooledBadgeLabel;

  /// Tooltip shown on confirmed objects displaying their Autonomi datamap address.
  ///
  /// In en, this message translates to:
  /// **'Confirmed on Autonomi: {dataMap}'**
  String confirmedOnAutonomiTooltip(String dataMap);

  /// Accessibility label for the per-object overflow actions button naming the file.
  ///
  /// In en, this message translates to:
  /// **'Options for {displayName}'**
  String optionsForObjectSemantic(String displayName);

  /// Accessibility label for the durability mode toggle when Fast Mode (spool-first) is currently active.
  ///
  /// In en, this message translates to:
  /// **'Fast Mode is active. Tap to switch to Sync Mode'**
  String get fastModeActiveSemantic;

  /// Accessibility label for the durability mode toggle when Sync Mode (wait-for-commit) is currently active.
  ///
  /// In en, this message translates to:
  /// **'Sync Mode is active. Tap to switch to Fast Mode'**
  String get syncModeActiveSemantic;

  /// Tooltip explaining Fast Mode local disk spooling and asynchronous Autonomi background commits.
  ///
  /// In en, this message translates to:
  /// **'Fast Mode: Uploads spool to disk immediately (1-2ms) and commit to Autonomi in the background.'**
  String get fastModeTooltip;

  /// Tooltip explaining Sync Mode synchronous waiting for decentralized Autonomi commit.
  ///
  /// In en, this message translates to:
  /// **'Sync Mode: Uploads wait for decentralized Autonomi commit before returning.'**
  String get syncModeTooltip;

  /// Screen-reader announcement spoken when toggling upload durability into Fast Mode.
  ///
  /// In en, this message translates to:
  /// **'Fast mode enabled: uploads spool to disk instantly and commit asynchronously'**
  String get fastModeEnabledAnnouncement;

  /// Screen-reader announcement spoken when toggling upload durability into Sync Mode.
  ///
  /// In en, this message translates to:
  /// **'Sync mode enabled: uploads wait for decentralized Autonomi commit'**
  String get syncModeEnabledAnnouncement;

  /// Compact toolbar chip label indicating Fast Mode upload durability is selected.
  ///
  /// In en, this message translates to:
  /// **'Fast Mode'**
  String get fastModeLabel;

  /// Compact toolbar chip label indicating Sync Mode upload durability is selected.
  ///
  /// In en, this message translates to:
  /// **'Sync Mode'**
  String get syncModeLabel;

  /// Accessibility label for the toolbar button that refreshes storage objects from the gateway.
  ///
  /// In en, this message translates to:
  /// **'Refresh storage objects list'**
  String get refreshObjectsSemantic;

  /// Tooltip on the toolbar refresh icon button in Storage Explorer.
  ///
  /// In en, this message translates to:
  /// **'Refresh objects list'**
  String get refreshObjectsTooltip;

  /// Primary floating action button label in Storage Explorer for initiating uploads.
  ///
  /// In en, this message translates to:
  /// **'Upload'**
  String get uploadButton;

  /// Tooltip on the Storage Explorer upload button naming the active destination bucket.
  ///
  /// In en, this message translates to:
  /// **'Upload to bucket {bucket}'**
  String uploadToBucketTooltip(String bucket);

  /// Overlay banner shown while dragging external files or folders over Storage Explorer.
  ///
  /// In en, this message translates to:
  /// **'Drop to upload into {target}'**
  String dropToUploadBanner(String target);

  /// Section header in Storage Explorer summarizing folder and file counts at the bucket root.
  ///
  /// In en, this message translates to:
  /// **'{folderCount} folders, {fileCount} files'**
  String rootContentsHeader(int folderCount, int fileCount);

  /// Section header in Storage Explorer summarizing folder and file counts inside a nested prefix.
  ///
  /// In en, this message translates to:
  /// **'Contents in {bucket}/{prefix} ({folderCount} folders, {fileCount} files)'**
  String prefixContentsHeader(
    String bucket,
    String prefix,
    int folderCount,
    int fileCount,
  );

  /// Tooltip on the close button that dismisses the gateway synchronization error banner.
  ///
  /// In en, this message translates to:
  /// **'Dismiss gateway sync error'**
  String get dismissGatewaySyncErrorTooltip;

  /// Empty-state instructional text shown when the current bucket root or folder prefix contains no items.
  ///
  /// In en, this message translates to:
  /// **'This folder is empty. Drag and drop files/folders here or use the Upload button below.'**
  String get emptyFolderMessage;

  /// Completion status on an uploading folder tile when files were spooled to disk in Fast Mode.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} file(s) to disk (Autonomi committing in background)'**
  String uploadedFilesToDiskStatus(int count);

  /// Completion status on an uploading folder tile when all files committed synchronously into the folder.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} file(s) into {folder}'**
  String uploadedFilesIntoFolderStatus(int count, String folder);

  /// Persistent warning snackbar summarizing succeeded count, error count, and last error after partial folder upload.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {uploaded} of {total} files ({errorCount} file error(s); last: {lastError})'**
  String partialFolderUploadWarningSnackbar(
    int uploaded,
    int total,
    int errorCount,
    String lastError,
  );

  /// Success snackbar shown after picking and uploading individual files into the active prefix.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} file(s) into \"{prefix}\"'**
  String uploadedFilesIntoPrefixSnackbar(int count, String prefix);

  /// Screen-reader announcement spoken after uploading picked files into the current directory.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} file(s) into current directory'**
  String uploadedFilesIntoCurrentDirAnnouncement(int count);

  /// Error snackbar shown when picking or uploading individual files fails.
  ///
  /// In en, this message translates to:
  /// **'File picker upload error: {error}'**
  String filePickerUploadErrorSnackbar(String error);

  /// Success snackbar shown after recursively uploading a folder into a target prefix.
  ///
  /// In en, this message translates to:
  /// **'Uploaded folder \"{folder}\" ({count} files) into \"{prefix}\"'**
  String uploadedFolderIntoPrefixSnackbar(
    String folder,
    int count,
    String prefix,
  );

  /// Screen-reader announcement spoken when a recursive folder upload finishes.
  ///
  /// In en, this message translates to:
  /// **'Uploaded folder {folder} with {count} files'**
  String uploadedFolderAnnouncement(String folder, int count);

  /// Error snackbar shown when folder selection or recursive folder upload fails.
  ///
  /// In en, this message translates to:
  /// **'Folder picker upload error: {error}'**
  String folderPickerUploadErrorSnackbar(String error);

  /// Success snackbar shown after downloading a folder containing exactly one file.
  ///
  /// In en, this message translates to:
  /// **'Downloaded folder \"{folder}\" (1 file) to {path}'**
  String downloadedFolderSingleFileSnackbar(String folder, String path);

  /// Success snackbar shown after downloading a folder containing multiple files.
  ///
  /// In en, this message translates to:
  /// **'Downloaded folder \"{folder}\" ({count} files) to {path}'**
  String downloadedFolderMultipleFilesSnackbar(
    String folder,
    int count,
    String path,
  );

  /// Screen-reader announcement spoken when a folder download completes with zero failures.
  ///
  /// In en, this message translates to:
  /// **'Successfully downloaded folder {folder} ({count} files) to {path}'**
  String downloadedFolderSuccessAnnouncement(
    String folder,
    int count,
    String path,
  );

  /// Warning snackbar shown when a folder download completes with some failed files.
  ///
  /// In en, this message translates to:
  /// **'Downloaded {downloaded} file(s) to {path} ({failed} failed: {error})'**
  String downloadedFolderWarningSnackbar(
    int downloaded,
    String path,
    int failed,
    String error,
  );

  /// Screen-reader announcement spoken when a folder download finishes with partial file failures.
  ///
  /// In en, this message translates to:
  /// **'Downloaded {downloaded} files with {failed} failures to {path}'**
  String downloadedFolderWarningAnnouncement(
    int downloaded,
    int failed,
    String path,
  );

  /// Error snackbar shown when every file in a requested folder download fails.
  ///
  /// In en, this message translates to:
  /// **'Failed to download folder \"{folder}\": {error}'**
  String failedToDownloadFolderSnackbar(String folder, String error);

  /// Screen-reader announcement spoken when a folder download fails completely.
  ///
  /// In en, this message translates to:
  /// **'Failed to download folder {folder}: {error}'**
  String failedToDownloadFolderAnnouncement(String folder, String error);

  /// Success snackbar shown after downloading an empty S3 folder prefix to local storage.
  ///
  /// In en, this message translates to:
  /// **'Downloaded empty folder \"{folder}\" to {path}'**
  String downloadedEmptyFolderSnackbar(String folder, String path);

  /// Screen-reader announcement spoken after downloading an empty S3 folder prefix.
  ///
  /// In en, this message translates to:
  /// **'Downloaded empty folder {folder} to {path}'**
  String downloadedEmptyFolderAnnouncement(String folder, String path);

  /// Error snackbar shown when an unhandled exception aborts folder download setup or execution.
  ///
  /// In en, this message translates to:
  /// **'Download folder failed: {error}'**
  String downloadFolderFailedSnackbar(String error);

  /// Error snackbar shown when a desktop or web drag-and-drop upload fails.
  ///
  /// In en, this message translates to:
  /// **'Upload failed: {error}'**
  String dropUploadFailedSnackbar(String error);

  /// Success snackbar shown after uploading dropped files or folders into the target prefix.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} item(s) directly into \"{target}\"!'**
  String dropUploadSuccessSnackbar(int count, String target);

  /// Screen-reader announcement spoken after completing a drag-and-drop upload.
  ///
  /// In en, this message translates to:
  /// **'Uploaded {count} item(s) via drag-and-drop into {target}'**
  String dropUploadSuccessAnnouncement(int count, String target);

  /// Guidance message below the strength badge when the master passphrase field is empty.
  ///
  /// In en, this message translates to:
  /// **'Passphrase is empty. Zero-knowledge encryption requires a strong passphrase.'**
  String get passphraseFeedbackEmpty;

  /// Guidance message advising at least 12 mixed characters when the passphrase is rated weak.
  ///
  /// In en, this message translates to:
  /// **'Weak: Passphrase should be at least 12 characters with mixed letters, numbers, and symbols.'**
  String get passphraseFeedbackWeak;

  /// Guidance message shown when the entered master passphrase achieves fair entropy.
  ///
  /// In en, this message translates to:
  /// **'Fair: Moderate protection. Recommended: 12+ characters with symbols.'**
  String get passphraseFeedbackFair;

  /// Guidance message confirming strong zero-knowledge protection for a good passphrase.
  ///
  /// In en, this message translates to:
  /// **'Good: Strong zero-knowledge protection for your vault.'**
  String get passphraseFeedbackGood;

  /// Guidance message confirming high-entropy cryptographic strength for a strong passphrase.
  ///
  /// In en, this message translates to:
  /// **'Strong: Excellent high-entropy cryptographic passphrase.'**
  String get passphraseFeedbackStrong;

  /// Display name of the default Ocean Blue WCAG AAA accessible color preset.
  ///
  /// In en, this message translates to:
  /// **'Ocean Blue (Autonomi Default)'**
  String get presetOceanBlueName;

  /// Description of the Ocean Blue color preset highlighting deep blue and cyan contrast.
  ///
  /// In en, this message translates to:
  /// **'s3nomi signature deep blue and cyan with high readability'**
  String get presetOceanBlueDesc;

  /// Display name of the Forest Emerald WCAG AAA accessible color preset.
  ///
  /// In en, this message translates to:
  /// **'Forest Emerald'**
  String get presetForestEmeraldName;

  /// Description of the Forest Emerald color preset highlighting deep green contrast.
  ///
  /// In en, this message translates to:
  /// **'Deep forest green with tranquil high contrast'**
  String get presetForestEmeraldDesc;

  /// Display name of the Nordic Slate WCAG AAA accessible color preset.
  ///
  /// In en, this message translates to:
  /// **'Nordic Slate'**
  String get presetNordicSlateName;

  /// Description of the Nordic Slate color preset highlighting neutral architectural slate tones.
  ///
  /// In en, this message translates to:
  /// **'Neutral architectural slate and cool steel'**
  String get presetNordicSlateDesc;

  /// Display name of the Sunset Amber WCAG AAA accessible color preset.
  ///
  /// In en, this message translates to:
  /// **'Sunset Amber'**
  String get presetSunsetAmberName;

  /// Description of the Sunset Amber color preset highlighting warm bronze and amber contrast.
  ///
  /// In en, this message translates to:
  /// **'Rich bronze and amber with high contrast'**
  String get presetSunsetAmberDesc;

  /// Display name of the Royal Purple WCAG AAA accessible color preset.
  ///
  /// In en, this message translates to:
  /// **'Royal Purple'**
  String get presetRoyalPurpleName;

  /// Description of the Royal Purple color preset highlighting deep violet and lavender tones.
  ///
  /// In en, this message translates to:
  /// **'Regal deep violet and lavender'**
  String get presetRoyalPurpleDesc;

  /// Display name of the High Contrast Monochrome WCAG AAA color preset.
  ///
  /// In en, this message translates to:
  /// **'High Contrast Monochrome'**
  String get presetHighContrastMonoName;

  /// Description of the High Contrast Monochrome preset designed for maximum black/white legibility.
  ///
  /// In en, this message translates to:
  /// **'Maximum black and white contrast for extreme accessibility'**
  String get presetHighContrastMonoDesc;

  /// Accessibility label for the top-bar dropdown selector announcing the active storage bucket.
  ///
  /// In en, this message translates to:
  /// **'Active storage bucket: {bucket}'**
  String bucketSelectorSemantic(String bucket);

  /// Default status text on an uploading folder tile while synchronizing metadata with Autonomi.
  ///
  /// In en, this message translates to:
  /// **'Synchronizing with Autonomi...'**
  String get synchronizingWithAutonomiStatus;

  /// Error status on an uploading folder tile naming the specific file that failed and its localized error.
  ///
  /// In en, this message translates to:
  /// **'Error on {fileName}: {error}'**
  String uploadingFolderFileError(String fileName, String error);

  /// Completion status text on a downloading folder tile when the remote folder contained zero files.
  ///
  /// In en, this message translates to:
  /// **'Downloaded empty folder (100%)'**
  String get downloadedEmptyFolderStatus;

  /// Completion status text on a downloading folder tile summarizing succeeded and failed file counts.
  ///
  /// In en, this message translates to:
  /// **'{downloaded} downloaded, {failed} failed'**
  String downloadedWithFailuresStatus(int downloaded, int failed);

  /// Badge label shown when a pre-derived 256-bit Argon2id vault key is already unlocked in memory.
  ///
  /// In en, this message translates to:
  /// **'Vault Key Ready'**
  String get passphraseVaultKeyReady;

  /// Helper text explaining that an unlocked OS Keychain vault key is active unless replaced.
  ///
  /// In en, this message translates to:
  /// **'256-bit Argon2id vault key unlocked in memory. Enter a passphrase only to replace it.'**
  String get passphraseFeedbackKeychainReady;

  /// Card title on the Connection view for OS Keychain credential storage and vault lock controls.
  ///
  /// In en, this message translates to:
  /// **'OS Keychain & Vault Lock'**
  String get credentialPersistenceSectionTitle;

  /// Button caption that wipes the in-memory and keychain-persisted vault encryption key.
  ///
  /// In en, this message translates to:
  /// **'Lock Vault'**
  String get lockVaultButton;

  /// Accessibility label for the Lock Vault button describing memory and keychain key zeroization.
  ///
  /// In en, this message translates to:
  /// **'Lock vault and wipe encryption key from memory and keychain'**
  String get lockVaultSemantic;

  /// Status and screen-reader announcement confirming the vault was locked and encryption keys wiped.
  ///
  /// In en, this message translates to:
  /// **'Vault locked and encryption key wiped from memory.'**
  String get vaultLockedAnnouncement;

  /// Status and screen-reader announcement confirming saved credentials were removed from keychain and RAM.
  ///
  /// In en, this message translates to:
  /// **'Saved credentials removed from OS Keychain and memory.'**
  String get credentialsForgottenAnnouncement;

  /// Section heading in Settings for configuring the default Fast versus Sync upload durability mode.
  ///
  /// In en, this message translates to:
  /// **'Default Upload Durability Mode'**
  String get defaultUploadDurabilityTitle;

  /// Explanatory subtitle in Settings comparing local-spool Fast Mode against synchronous Autonomi commit.
  ///
  /// In en, this message translates to:
  /// **'Choose whether new uploads spool locally first or wait for synchronous Autonomi commit'**
  String get defaultUploadDurabilitySubtitle;

  /// Tooltip on the visibility toggle icon when the AWS Secret Access Key is currently obscured.
  ///
  /// In en, this message translates to:
  /// **'Show secret key'**
  String get showSecretKeyTooltip;

  /// Tooltip on the visibility toggle icon when the AWS Secret Access Key is currently visible.
  ///
  /// In en, this message translates to:
  /// **'Hide secret key'**
  String get hideSecretKeyTooltip;

  /// Accessibility label for the button that reveals the AWS Secret Access Key characters.
  ///
  /// In en, this message translates to:
  /// **'Show AWS Secret Access Key'**
  String get showSecretKeySemantic;

  /// Accessibility label for the button that obscures the AWS Secret Access Key characters.
  ///
  /// In en, this message translates to:
  /// **'Hide AWS Secret Access Key'**
  String get hideSecretKeySemantic;

  /// Screen-reader announcement spoken when the AWS Secret Access Key is toggled visible.
  ///
  /// In en, this message translates to:
  /// **'AWS Secret Access Key shown'**
  String get secretKeyVisibleAnnouncement;

  /// Screen-reader announcement spoken when the AWS Secret Access Key is toggled hidden.
  ///
  /// In en, this message translates to:
  /// **'AWS Secret Access Key hidden'**
  String get secretKeyHiddenAnnouncement;

  /// Tooltip on the visibility toggle icon when a passphrase input field is obscured.
  ///
  /// In en, this message translates to:
  /// **'Show passphrase'**
  String get showPassphraseTooltip;

  /// Tooltip on the visibility toggle icon when a passphrase input field is visible.
  ///
  /// In en, this message translates to:
  /// **'Hide passphrase'**
  String get hidePassphraseTooltip;

  /// Accessibility label for the button that reveals the master passphrase text.
  ///
  /// In en, this message translates to:
  /// **'Show master passphrase'**
  String get showPassphraseSemantic;

  /// Accessibility label for the button that obscures the master passphrase text.
  ///
  /// In en, this message translates to:
  /// **'Hide master passphrase'**
  String get hidePassphraseSemantic;

  /// Screen-reader announcement spoken when the master passphrase text is revealed.
  ///
  /// In en, this message translates to:
  /// **'Master passphrase shown'**
  String get passphraseVisibleAnnouncement;

  /// Screen-reader announcement spoken when the master passphrase text is hidden.
  ///
  /// In en, this message translates to:
  /// **'Master passphrase hidden'**
  String get passphraseHiddenAnnouncement;

  /// Field label for the secondary passphrase confirmation input shown when initializing a brand-new vault.
  ///
  /// In en, this message translates to:
  /// **'Confirm Master Passphrase (New Vault)'**
  String get confirmMasterPassphraseLabel;

  /// Accessibility label for the master passphrase confirmation field during new vault setup.
  ///
  /// In en, this message translates to:
  /// **'Confirm Master Passphrase input for new zero-knowledge vault initialization'**
  String get confirmMasterPassphraseSemantic;

  /// Helper text under the confirmation field instructing the user to re-enter their passphrase to prevent typos.
  ///
  /// In en, this message translates to:
  /// **'Re-enter your passphrase to verify there are no typos before initializing this vault'**
  String get confirmMasterPassphraseHelper;

  /// Accessibility label for the button that reveals the confirmation passphrase field.
  ///
  /// In en, this message translates to:
  /// **'Show confirmation passphrase'**
  String get showConfirmPassphraseSemantic;

  /// Accessibility label for the button that obscures the confirmation passphrase field.
  ///
  /// In en, this message translates to:
  /// **'Hide confirmation passphrase'**
  String get hideConfirmPassphraseSemantic;

  /// Screen-reader announcement spoken when the confirmation passphrase field becomes visible.
  ///
  /// In en, this message translates to:
  /// **'Confirmation passphrase shown'**
  String get confirmPassphraseVisibleAnnouncement;

  /// Screen-reader announcement spoken when the confirmation passphrase field becomes hidden.
  ///
  /// In en, this message translates to:
  /// **'Confirmation passphrase hidden'**
  String get confirmPassphraseHiddenAnnouncement;

  /// Fallback vault label displayed in the new-vault passphrase confirmation prompt when no bucket name is specified.
  ///
  /// In en, this message translates to:
  /// **'default'**
  String get defaultVaultLabel;

  /// Banner prompt asking the user to confirm their Master Passphrase before initializing a new vault canary.
  ///
  /// In en, this message translates to:
  /// **'New vault detected for \"{bucket}\". Re-enter your Master Passphrase below to confirm and initialize the vault key canary.'**
  String newVaultConfirmPassphrasePrompt(String bucket);

  /// Validation error shown when the confirmation passphrase does not match the primary Master Passphrase.
  ///
  /// In en, this message translates to:
  /// **'Passphrases do not match. Re-enter the exact same Master Passphrase to initialize this vault.'**
  String get passphraseConfirmationMismatchError;

  /// Live validation badge indicating the primary and confirmation passphrases match.
  ///
  /// In en, this message translates to:
  /// **'Passphrases Match'**
  String get passphrasesMatchBadge;

  /// Live validation badge warning that the primary and confirmation passphrases do not match.
  ///
  /// In en, this message translates to:
  /// **'Passphrases Do Not Match'**
  String get passphrasesMismatchBadge;

  /// Live validation badge prompting the user to fill in the confirmation passphrase field.
  ///
  /// In en, this message translates to:
  /// **'Confirmation Required'**
  String get confirmPassphrasePendingBadge;

  /// Primary button caption shown when confirming a passphrase to initialize a new vault canary.
  ///
  /// In en, this message translates to:
  /// **'Confirm & Initialize Vault'**
  String get confirmAndInitializeVaultButton;

  /// Accessibility label for the button that confirms the passphrase and initializes the zero-knowledge vault.
  ///
  /// In en, this message translates to:
  /// **'Confirm passphrase and initialize zero-knowledge vault'**
  String get confirmAndInitializeVaultSemantic;

  /// Card heading in Settings for the zero-telemetry local diagnostics log.
  ///
  /// In en, this message translates to:
  /// **'Local Diagnostics (Zero-Telemetry)'**
  String get diagnosticsSectionTitle;

  /// Privacy notice explaining that diagnostic errors are redacted locally in RAM and never sent over the network.
  ///
  /// In en, this message translates to:
  /// **'Unhandled framework and async errors are sanitized locally in memory (all credentials, keys, and tokens redacted) and never transmitted over the network.'**
  String get diagnosticsSectionSubtitle;

  /// Badge showing the number of sanitized unhandled error events recorded in the current session.
  ///
  /// In en, this message translates to:
  /// **'{count} recorded events'**
  String diagnosticsCountBadge(int count);

  /// Placeholder text shown in the Local Diagnostics card when zero errors have occurred.
  ///
  /// In en, this message translates to:
  /// **'No unhandled framework or async errors recorded in this session.'**
  String get diagnosticsEmptyMessage;

  /// Button caption in Settings that copies the sanitized diagnostic report to the system clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copy Bug Report'**
  String get copyDiagnosticReportButton;

  /// Accessibility label for copying the sanitized local diagnostic bug report.
  ///
  /// In en, this message translates to:
  /// **'Copy sanitized local diagnostic bug report to clipboard'**
  String get copyDiagnosticReportSemantic;

  /// Button caption in Settings that clears all recorded in-memory diagnostic log entries.
  ///
  /// In en, this message translates to:
  /// **'Clear Log'**
  String get clearDiagnosticLogsButton;

  /// Accessibility label for clearing the in-memory local diagnostic log.
  ///
  /// In en, this message translates to:
  /// **'Clear recorded local diagnostic log entries from memory'**
  String get clearDiagnosticLogsSemantic;

  /// Snackbar confirmation shown after copying the sanitized diagnostic report to the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Sanitized diagnostic report copied to clipboard.'**
  String get diagnosticReportCopiedSnackbar;

  /// Screen-reader announcement spoken after copying the sanitized diagnostic report.
  ///
  /// In en, this message translates to:
  /// **'Sanitized diagnostic report copied to clipboard.'**
  String get diagnosticReportCopiedAnnouncement;

  /// Screen-reader announcement spoken after clearing all local diagnostic log entries.
  ///
  /// In en, this message translates to:
  /// **'Local diagnostic log cleared.'**
  String get diagnosticLogsClearedAnnouncement;

  /// Accessibility summary for a single sanitized diagnostic event row including ID, source, timestamp, and summary.
  ///
  /// In en, this message translates to:
  /// **'Diagnostic event {id} from {source} at {timestamp}: {summary}'**
  String diagnosticEntrySemantic(
    String id,
    String source,
    String timestamp,
    String summary,
  );

  /// Card heading on desktop debug builds for the local --devnet developer sandbox launcher.
  ///
  /// In en, this message translates to:
  /// **'Developer Sandbox (Local --devnet)'**
  String get devServerSandboxSectionTitle;

  /// Developer notice explaining temporary s3nomi_srv_<port> directory lifecycle and explicit sandbox reset.
  ///
  /// In en, this message translates to:
  /// **'Developer-only local devnet sandbox (s3nomi_srv_<port> in OS temp directory). Closing the app stops the daemon and preserves s3nomi.db and spool/ across restarts until OS temp cleanup or an explicit sandbox reset.'**
  String get devServerSandboxNotice;

  /// Destructive button caption for stopping the local dev daemon and wiping its temporary database.
  ///
  /// In en, this message translates to:
  /// **'Reset Dev Sandbox DB'**
  String get resetLocalDevSandboxButton;

  /// Accessibility label for resetting the local developer server and deleting its temporary Fjall database and spool.
  ///
  /// In en, this message translates to:
  /// **'Stop local developer server and permanently delete its temporary s3nomi.db database and spool directory'**
  String get resetLocalDevSandboxSemantic;

  /// Confirmation dialog title asking whether to purge the local developer sandbox database.
  ///
  /// In en, this message translates to:
  /// **'Reset Local Developer Sandbox?'**
  String get resetLocalDevSandboxDialogTitle;

  /// Confirmation dialog warning naming the daemon port whose temporary s3nomi.db and spool directory will be deleted.
  ///
  /// In en, this message translates to:
  /// **'This will stop the local s3nomi daemon on port {port} and permanently delete its temporary Fjall database (s3nomi.db) and spool directory.'**
  String resetLocalDevSandboxDialogBody(int port);

  /// Destructive dialog confirmation button caption that deletes the local developer sandbox database.
  ///
  /// In en, this message translates to:
  /// **'Delete Sandbox DB'**
  String get resetLocalDevSandboxConfirmButton;

  /// Status banner message confirming the local developer sandbox on the given port was stopped and purged.
  ///
  /// In en, this message translates to:
  /// **'Local developer sandbox on port {port} stopped and reset.'**
  String localDevSandboxResetSuccessStatus(int port);

  /// Localized summary for S3nomiErrorCode.cancelled when a transfer is cooperatively aborted.
  ///
  /// In en, this message translates to:
  /// **'Transfer cancelled'**
  String get errorCancelled;

  /// Localized summary for S3nomiErrorCode.rateLimited when the S3 gateway returns SlowDown or HTTP 429/503.
  ///
  /// In en, this message translates to:
  /// **'S3 gateway rate limit reached; please retry shortly'**
  String get errorRateLimited;

  /// Localized summary for S3nomiErrorCode.notFound when a requested bucket or object key does not exist.
  ///
  /// In en, this message translates to:
  /// **'Requested bucket or object was not found'**
  String get errorNotFound;

  /// Localized summary for S3nomiErrorCode.alreadyExists when a target local file or bucket already exists.
  ///
  /// In en, this message translates to:
  /// **'Target file or bucket already exists'**
  String get errorAlreadyExists;

  /// Localized summary for S3nomiErrorCode.objectTooLargeForBuffer when an object exceeds bounded RAM limits.
  ///
  /// In en, this message translates to:
  /// **'Object exceeds in-memory buffer limit; use streaming transfer instead'**
  String get errorObjectTooLargeForBuffer;

  /// Localized summary for S3nomiErrorCode.streamInterrupted when a network stream drops mid-transfer.
  ///
  /// In en, this message translates to:
  /// **'Network stream was interrupted before completion'**
  String get errorStreamInterrupted;

  /// Localized summary for S3nomiErrorCode.aeadDecryptionFailed when ChaCha20-Poly1305 tag verification fails.
  ///
  /// In en, this message translates to:
  /// **'Zero-knowledge AEAD authentication failed; verify your vault passphrase and tenant ID'**
  String get errorAeadDecryptionFailed;

  /// Localized summary for S3nomiErrorCode.vaultPassphraseMismatch when the passphrase fails vault canary verification.
  ///
  /// In en, this message translates to:
  /// **'Vault passphrase does not match this encrypted bucket'**
  String get errorVaultPassphraseMismatch;

  /// Localized summary for S3nomiErrorCode.vaultTenantMismatch when the tenant ID does not match the encrypted vault.
  ///
  /// In en, this message translates to:
  /// **'Vault tenant ID does not match this encrypted bucket'**
  String get errorVaultTenantMismatch;

  /// Localized summary for S3nomiErrorCode.tenantIdMismatch when the configured tenant ID conflicts with gateway credentials.
  ///
  /// In en, this message translates to:
  /// **'Configured Tenant ID does not match these S3 gateway credentials'**
  String get errorTenantIdMismatch;

  /// Localized summary for S3nomiErrorCode.tenantIdCaseMismatch when tenant ID letter casing differs from gateway credentials.
  ///
  /// In en, this message translates to:
  /// **'Tenant ID capitalization does not match these S3 gateway credentials'**
  String get errorTenantIdCaseMismatch;

  /// Localized summary for S3nomiErrorCode.insecureEndpoint when a non-loopback cleartext HTTP URL is rejected.
  ///
  /// In en, this message translates to:
  /// **'Remote cleartext HTTP endpoint blocked; HTTPS or loopback is required'**
  String get errorInsecureEndpoint;

  /// Localized summary for S3nomiErrorCode.invalidEndpoint when the S3 endpoint URL syntax is invalid.
  ///
  /// In en, this message translates to:
  /// **'Invalid S3 gateway endpoint URL'**
  String get errorInvalidEndpoint;

  /// Localized summary for S3nomiErrorCode.invalidBucketName when a bucket name violates S3 naming constraints.
  ///
  /// In en, this message translates to:
  /// **'Invalid S3 bucket name'**
  String get errorInvalidBucketName;

  /// Localized summary for S3nomiErrorCode.invalidObjectKey when an object key fails path safety validation.
  ///
  /// In en, this message translates to:
  /// **'Invalid S3 object key'**
  String get errorInvalidObjectKey;

  /// Localized summary for S3nomiErrorCode.invalidTenantName when a tenant identifier fails validation.
  ///
  /// In en, this message translates to:
  /// **'Invalid Tenant ID'**
  String get errorInvalidTenantName;

  /// Localized summary for S3nomiErrorCode.missingVaultKey when encryption or decryption is attempted without an unlocked key.
  ///
  /// In en, this message translates to:
  /// **'Vault passphrase is required for zero-knowledge encryption and decryption'**
  String get errorMissingVaultKey;

  /// Localized summary for S3nomiErrorCode.authFailed when S3 SigV4 authentication or authorization is rejected.
  ///
  /// In en, this message translates to:
  /// **'S3 gateway authentication or authorization failed'**
  String get errorAuthFailed;

  /// Localized summary for S3nomiErrorCode.clockSkewed when the gateway rejects SigV4 requests with RequestTimeTooSkewed due to device clock drift.
  ///
  /// In en, this message translates to:
  /// **'System clock differs from the S3 gateway by more than 15 minutes. Re-sync your device clock (NTP) and try again — your S3 credentials are valid.'**
  String get errorClockSkewed;

  /// Localized summary for S3nomiErrorCode.corsHeaderMissing when browser CORS headers are not exposed by a proxy.
  ///
  /// In en, this message translates to:
  /// **'Required s3nomi CORS response headers are not exposed by the reverse proxy'**
  String get errorCorsHeaderMissing;

  /// Localized summary for S3nomiErrorCode.filesystemSecurity when local path traversal or symlink checks reject a path.
  ///
  /// In en, this message translates to:
  /// **'Local filesystem security policy rejected the target path'**
  String get errorFilesystemSecurity;

  /// Localized summary for S3nomiErrorCode.localDaemon when spawning or managing the local s3nomi server fails.
  ///
  /// In en, this message translates to:
  /// **'Local s3nomi daemon operation failed'**
  String get errorLocalDaemon;

  /// Localized summary for S3nomiErrorCode.outOfBandNotCommitted when an object has not yet been committed to Autonomi.
  ///
  /// In en, this message translates to:
  /// **'Object is still spooled on the s3nomi gateway and has no committed Autonomi DataMap yet'**
  String get errorOutOfBandNotCommitted;

  /// Localized summary for S3nomiErrorCode.outOfBandUdpBlocked when outbound QUIC or WebRTC Direct UDP handshakes fail across all bootstrap peers.
  ///
  /// In en, this message translates to:
  /// **'Direct Autonomi P2P UDP/WebRTC connection is unreachable on this network'**
  String get errorOutOfBandUdpBlocked;

  /// Localized summary for S3nomiErrorCode.outOfBandP2pFailed when an out-of-band Autonomi P2P chunk fetch fails or times out.
  ///
  /// In en, this message translates to:
  /// **'Direct out-of-band Autonomi P2P chunk download failed'**
  String get errorOutOfBandP2pFailed;

  /// Localized summary for S3nomiErrorCode.outOfBandCoordinateInvalid when a DataMap URI, batch_offset, or file_length fails validation.
  ///
  /// In en, this message translates to:
  /// **'Object Autonomi DataMap or batch range coordinates are invalid or out of bounds'**
  String get errorOutOfBandCoordinateInvalid;

  /// Localized summary for S3nomiErrorCode.nonV3BespokeCiphertext when an object lacks the S3N v3 magic header and must be downloaded as raw ciphertext.
  ///
  /// In en, this message translates to:
  /// **'Object uses bespoke external pre-encryption instead of an s3nomi v3 vault envelope; use Download Raw Ciphertext to save the raw encrypted file'**
  String get errorNonV3BespokeCiphertext;

  /// Localized fallback summary for S3nomiErrorCode.internal when an unexpected runtime or FFI error occurs.
  ///
  /// In en, this message translates to:
  /// **'Unexpected s3nomi operation error'**
  String get errorInternal;

  /// Section header for selecting the application display language in settings.
  ///
  /// In en, this message translates to:
  /// **'Language'**
  String get languageSectionTitle;

  /// Option title for automatically matching the host platform system language preference.
  ///
  /// In en, this message translates to:
  /// **'System (Auto)'**
  String get languagePrefSystemTitle;

  /// Subtitle showing which supported language is currently resolved from platform preferences.
  ///
  /// In en, this message translates to:
  /// **'Follow platform system language preferences (Active: {resolvedLanguage})'**
  String languagePrefSystemSubtitle(String resolvedLanguage);

  /// Native autonym option title for selecting English as the display language.
  ///
  /// In en, this message translates to:
  /// **'English'**
  String get languagePrefEnglishTitle;

  /// Localized subtitle describing the English display language option in settings.
  ///
  /// In en, this message translates to:
  /// **'English (International)'**
  String get languagePrefEnglishSubtitle;

  /// Native autonym option title for selecting Spanish as the display language.
  ///
  /// In en, this message translates to:
  /// **'Español'**
  String get languagePrefSpanishTitle;

  /// Localized subtitle describing the Spanish display language option in settings.
  ///
  /// In en, this message translates to:
  /// **'Spanish'**
  String get languagePrefSpanishSubtitle;

  /// Native autonym option title for selecting Arabic as the display language.
  ///
  /// In en, this message translates to:
  /// **'العربية'**
  String get languagePrefArabicTitle;

  /// Localized subtitle describing the Arabic right-to-left display language option.
  ///
  /// In en, this message translates to:
  /// **'Arabic (Right-to-Left)'**
  String get languagePrefArabicSubtitle;

  /// Native autonym option title for selecting Mandarin Chinese as the display language.
  ///
  /// In en, this message translates to:
  /// **'中文'**
  String get languagePrefMandarinTitle;

  /// Localized subtitle describing the Mandarin Chinese display language option in settings.
  ///
  /// In en, this message translates to:
  /// **'Mandarin Chinese'**
  String get languagePrefMandarinSubtitle;

  /// Native autonym option title for selecting Russian as the display language.
  ///
  /// In en, this message translates to:
  /// **'Русский'**
  String get languagePrefRussianTitle;

  /// Localized subtitle describing the Russian display language option in settings.
  ///
  /// In en, this message translates to:
  /// **'Russian'**
  String get languagePrefRussianSubtitle;

  /// Native autonym option title for selecting Hindi as the display language.
  ///
  /// In en, this message translates to:
  /// **'हिन्दी'**
  String get languagePrefHindiTitle;

  /// Localized subtitle describing the Hindi display language option in settings.
  ///
  /// In en, this message translates to:
  /// **'Hindi'**
  String get languagePrefHindiSubtitle;

  /// Screen reader announcement spoken when the user changes the display language.
  ///
  /// In en, this message translates to:
  /// **'Switched display language to {language}'**
  String languageChangedAnnouncement(String language);

  /// Contrast compliance badge label for standard WCAG AAA accessible color presets.
  ///
  /// In en, this message translates to:
  /// **'WCAG AAA'**
  String get wcagAaaRating;

  /// Contrast compliance badge label for the maximum-contrast monochrome color preset.
  ///
  /// In en, this message translates to:
  /// **'WCAG AAA (Maximum)'**
  String get wcagAaaMaximumRating;

  /// Success status message when connected to the s3nomi gateway with active spool telemetry.
  ///
  /// In en, this message translates to:
  /// **'Connected to s3nomi Gateway! Spool cache active.'**
  String get gatewayConnectedSpoolActiveStatus;

  /// Success status message when S3 credentials and gateway connectivity are verified.
  ///
  /// In en, this message translates to:
  /// **'Connected to s3nomi Gateway! S3 credentials verified.'**
  String get gatewayConnectedCredentialsVerifiedStatus;

  /// Success status message when S3 credentials succeed while metrics endpoint access is restricted.
  ///
  /// In en, this message translates to:
  /// **'Connected to s3nomi Gateway! S3 credentials verified (metrics telemetry restricted).'**
  String get gatewayConnectedMetricsRestrictedStatus;

  /// Detail message when the s3nomi gateway responds with an HTTP error status code.
  ///
  /// In en, this message translates to:
  /// **'Gateway returned HTTP error status: {statusCode}'**
  String gatewayHttpErrorStatusDetail(String statusCode);

  /// Detail message when an HTTP host responds without s3nomi gateway metrics confirmation.
  ///
  /// In en, this message translates to:
  /// **'Connected to host, but s3nomi metrics not confirmed.'**
  String get gatewayMetricsNotConfirmedDetail;

  /// Status detail when the local developer s3nomi daemon is already listening on the target port.
  ///
  /// In en, this message translates to:
  /// **'s3nomi server is already active on port {port}'**
  String localServerAlreadyActiveDetail(String port);

  /// Status detail when a newly spawned local developer s3nomi daemon becomes active.
  ///
  /// In en, this message translates to:
  /// **'s3nomi daemon active on port {port} (PID {pid})'**
  String localServerDaemonActiveDetail(String port, String pid);

  /// Context-menu action on files and folders allowing explicit raw ciphertext download without S3N v3 decryption.
  ///
  /// In en, this message translates to:
  /// **'Download Raw Ciphertext'**
  String get downloadRawCiphertextAction;

  /// Title of confirmation dialog shown when a default vault download encounters an object lacking the S3N v3 header.
  ///
  /// In en, this message translates to:
  /// **'Non-v3 Ciphertext Detected'**
  String get forceRawCiphertextDialogTitle;

  /// Explanation in the Non-v3 Ciphertext confirmation dialog offering to force-download unwrapped S3 ciphertext bytes.
  ///
  /// In en, this message translates to:
  /// **'\"{targetName}\" does not carry an S3N v3 Vault AEAD envelope (for example, external .age, .gpg, rclone, restic, or SDK pre-encryption). Download the raw encrypted bytes directly from Autonomi to decrypt externally?'**
  String forceRawCiphertextDialogBody(String targetName);

  /// Primary confirmation button in the Non-v3 Ciphertext dialog that retries the transfer in raw ciphertext mode.
  ///
  /// In en, this message translates to:
  /// **'Force Download Raw Ciphertext'**
  String get forceRawCiphertextConfirmButton;

  /// Snackbar and screen-reader confirmation displayed after saving raw unwrapped ciphertext for an object.
  ///
  /// In en, this message translates to:
  /// **'Saved raw ciphertext: {target}'**
  String rawCiphertextDownloadedSnackbar(String target);

  /// High-contrast shell chrome badge indicating the session is mounted in read-only Out-of-Band Autonomi recovery mode.
  ///
  /// In en, this message translates to:
  /// **'READ-ONLY OOB RECOVERY'**
  String get readOnlyOobRecoveryBadgeLabel;

  /// Headline of the WCAG AAA banner displayed at the top of Storage Explorer during offline manifest recovery.
  ///
  /// In en, this message translates to:
  /// **'Read-Only Out-of-Band Autonomi Recovery'**
  String get readOnlyOobRecoveryBannerTitle;

  /// Body copy inside the Storage Explorer read-only Out-of-Band recovery banner explaining disabled mutations.
  ///
  /// In en, this message translates to:
  /// **'Gateway offline recovery active — uploads and deletions are disabled; files stream directly from Autonomi P2P.'**
  String get readOnlyOobRecoveryBannerBody;

  /// Additional notice shown in the read-only Out-of-Band recovery banner when mounted without a vault passphrase.
  ///
  /// In en, this message translates to:
  /// **'Mounted in passphrase-free Raw Ciphertext mode — downloads save unwrapped S3 object bytes.'**
  String get readOnlyOobRecoveryRawModeBannerNote;

  /// Button label inside the read-only Out-of-Band recovery banner that unmounts the offline manifest catalog.
  ///
  /// In en, this message translates to:
  /// **'Exit Recovery'**
  String get exitOfflineRecoveryButton;

  /// Screen-reader announcement spoken when exiting an offline Out-of-Band recovery session.
  ///
  /// In en, this message translates to:
  /// **'Exited read-only Out-of-Band Autonomi recovery session'**
  String get offlineRecoveryExitedAnnouncement;

  /// Subsection heading inside SettingsDiagnosticsCard displaying Out-of-Band P2P read and gateway fallback counters.
  ///
  /// In en, this message translates to:
  /// **'Out-of-Band Autonomi Read Routing'**
  String get oobTelemetrySectionTitle;

  /// Telemetry row label in SettingsDiagnosticsCard for completed Out-of-Band Autonomi P2P downloads.
  ///
  /// In en, this message translates to:
  /// **'Out-of-Band P2P Reads'**
  String get oobReadsCompletedLabel;

  /// Telemetry row label in SettingsDiagnosticsCard for downloads that fell back to HTTP because the object was still spooled.
  ///
  /// In en, this message translates to:
  /// **'Gateway Spooled Fallbacks'**
  String get gatewaySpooledFallbacksLabel;

  /// Telemetry row label in SettingsDiagnosticsCard for downloads that fell back to HTTP because UDP QUIC or WebRTC peers failed handshake.
  ///
  /// In en, this message translates to:
  /// **'UDP Blocked Gateway Fallbacks'**
  String get gatewayUdpBlockedFallbacksLabel;

  /// Section title in SettingsVaultSecuritySection for exporting recovery manifests and configuring custom bootstrap multiaddrs.
  ///
  /// In en, this message translates to:
  /// **'Sovereign Recovery Manifest & Autonomi Bootstrap'**
  String get recoveryManifestSectionTitle;

  /// Helper description in SettingsVaultSecuritySection explaining offline recovery manifest exports.
  ///
  /// In en, this message translates to:
  /// **'Archive committed Autonomi DataMap coordinates so you can recover files directly from Autonomi even if the S3 gateway is offline.'**
  String get recoveryManifestSectionHelper;

  /// Button in SettingsVaultSecuritySection exporting an S3N v3 encrypted bucket coordinate manifest.
  ///
  /// In en, this message translates to:
  /// **'Export Sealed Manifest (.s3nomi-manifest.v3)'**
  String get exportSealedManifestButton;

  /// Button in SettingsVaultSecuritySection exporting an unencrypted NDJSON bucket coordinate manifest.
  ///
  /// In en, this message translates to:
  /// **'Export Plain Manifest (.ndjson)'**
  String get exportNdjsonManifestButton;

  /// Snackbar and screen-reader notice confirming successful export of a bucket recovery manifest.
  ///
  /// In en, this message translates to:
  /// **'Exported {count} committed objects to {target}'**
  String recoveryManifestExportedSnackbar(int count, String target);

  /// Input field label for optional custom QUIC or WebRTC Direct Autonomi bootstrap multiaddr overrides.
  ///
  /// In en, this message translates to:
  /// **'Custom Autonomi Bootstrap Multiaddrs (Optional)'**
  String get customOobBootstrapFieldLabel;

  /// Placeholder hint explaining the expected multiaddr format for custom Autonomi bootstrap overrides.
  ///
  /// In en, this message translates to:
  /// **'One QUIC or WebRTC Direct multiaddr per line (leave blank for bundled Autonomi peers)'**
  String get customOobBootstrapFieldHint;

  /// Snackbar confirmation shown after validating and applying custom Autonomi bootstrap multiaddrs.
  ///
  /// In en, this message translates to:
  /// **'Saved {count} custom Autonomi bootstrap multiaddrs'**
  String customOobBootstrapSavedSnackbar(int count);

  /// Card title on ConnectionView for mounting a read-only Out-of-Band recovery session when the gateway is offline.
  ///
  /// In en, this message translates to:
  /// **'Offline Out-of-Band Autonomi Recovery'**
  String get offlineOobRecoveryCardTitle;

  /// Card subtitle on ConnectionView explaining gateway-offline sovereign manifest recovery.
  ///
  /// In en, this message translates to:
  /// **'Gateway unreachable? Import a .s3nomi-manifest.v3 or .ndjson archive to mount a read-only catalog and download directly from Autonomi.'**
  String get offlineOobRecoveryCardSubtitle;

  /// Action button on ConnectionView opening the Offline Out-of-Band Autonomi Recovery setup dialog.
  ///
  /// In en, this message translates to:
  /// **'Mount Recovery Manifest'**
  String get openOfflineOobRecoveryButton;

  /// File picker button label inside the Offline Out-of-Band Autonomi Recovery dialog.
  ///
  /// In en, this message translates to:
  /// **'Select Manifest (.s3nomi-manifest.v3 / .ndjson / .json)'**
  String get selectRecoveryManifestButton;

  /// Status line inside the Offline Out-of-Band Autonomi Recovery dialog showing the chosen manifest filename.
  ///
  /// In en, this message translates to:
  /// **'Selected archive: {fileName}'**
  String selectedRecoveryManifestLabel(String fileName);

  /// Toggle label enabling Ciphertext Mode for unencrypted offline coordinate manifests.
  ///
  /// In en, this message translates to:
  /// **'Ciphertext Mode'**
  String get offlineRecoveryRawOnlyToggleTitle;

  /// Helper subtitle beneath the passphrase-free Raw Ciphertext Mode toggle in the Offline Recovery dialog.
  ///
  /// In en, this message translates to:
  /// **'For external bespoke pre-encrypted S3 buckets (.age, .gpg, rclone, restic) without an S3N v3 vault passphrase.'**
  String get offlineRecoveryRawOnlyToggleSubtitle;

  /// Screen-reader announcement and snackbar shown when an offline recovery manifest mounts successfully.
  ///
  /// In en, this message translates to:
  /// **'Mounted read-only Out-of-Band recovery catalog for {bucket} ({count} objects)'**
  String offlineRecoveryMountedAnnouncement(String bucket, int count);

  /// Localized error summary when attempting to mint a share link for a co-batched or non-standalone object.
  ///
  /// In en, this message translates to:
  /// **'Link sharing requires an object uploaded with Allow Link Sharing (standalone commit) enabled'**
  String get errorShareRequiresStandaloneCommit;

  /// Localized error summary when a requested share capsule no longer exists, expired, or was revoked.
  ///
  /// In en, this message translates to:
  /// **'This share link has expired, reached its open limit, or been revoked'**
  String get errorShareLinkExpiredOrRevoked;

  /// Localized error summary when an S3S\x01 sealed share capsule or URL fragment token fails validation or AEAD verification.
  ///
  /// In en, this message translates to:
  /// **'Invalid, corrupted, or unauthenticated S3S\\x01 share capsule or link key'**
  String get errorShareCapsuleInvalid;

  /// Switch title opting an upload into standalone synchronous commit so zero-knowledge share links can be created after commit.
  ///
  /// In en, this message translates to:
  /// **'Allow Link Sharing (Standalone Sync Commit)'**
  String get allowLinkSharingToggleTitle;

  /// Helper subtitle explaining that enabling Allow Link Sharing disables fast __batch__ batching and enforces synchronous standalone commit.
  ///
  /// In en, this message translates to:
  /// **'Bypasses fast __batch__ pooling and commits a dedicated 1-object Autonomi DataMap (locks sync + standalone commit).'**
  String get allowLinkSharingToggleSubtitle;

  /// Status badge shown when Allow Link Sharing is turned on to confirm synchronous standalone upload headers will be sent.
  ///
  /// In en, this message translates to:
  /// **'Locked: Synchronous + Standalone Commit'**
  String get allowLinkSharingLockedSyncBadge;

  /// Screen-reader announcement spoken when the user enables Allow Link Sharing prior to upload.
  ///
  /// In en, this message translates to:
  /// **'Allow Link Sharing enabled: upload locked to synchronous standalone commit'**
  String get allowLinkSharingEnabledAnnouncement;

  /// Screen-reader announcement spoken when the user disables Allow Link Sharing prior to upload.
  ///
  /// In en, this message translates to:
  /// **'Allow Link Sharing disabled: upload uses standard private vault mode'**
  String get allowLinkSharingDisabledAnnouncement;

  /// Explorer upload picker menu option opening the upload confirmation dialog with standalone link-sharing opt-in.
  ///
  /// In en, this message translates to:
  /// **'Upload with Link-Sharing Options…'**
  String get uploadShareOptionsMenuTitle;

  /// Subtitle for the Explorer upload picker menu item that opens the standalone link-sharing upload options dialog.
  ///
  /// In en, this message translates to:
  /// **'Choose files or a folder and optionally enable standalone link sharing'**
  String get uploadShareOptionsMenuSubtitle;

  /// Title of the Explorer upload confirmation dialog where users opt into standalone link sharing before picking files or folders.
  ///
  /// In en, this message translates to:
  /// **'Upload & Link-Sharing Options'**
  String get uploadShareOptionsDialogTitle;

  /// Primary action button inside the Explorer upload options dialog to pick and upload one or more files.
  ///
  /// In en, this message translates to:
  /// **'Select Files'**
  String get uploadShareOptionsFilesButton;

  /// Action button inside the Explorer upload options dialog to pick and upload a directory recursively.
  ///
  /// In en, this message translates to:
  /// **'Select Folder'**
  String get uploadShareOptionsFolderButton;

  /// Context menu action label for minting, viewing, or revoking sealed S3S\x01 share links on a standalone committed object.
  ///
  /// In en, this message translates to:
  /// **'Share Link'**
  String get shareLinkMenu;

  /// Button label inside Durability Inspector for opening the sealed share link dialog on a standalone committed object.
  ///
  /// In en, this message translates to:
  /// **'Share Link'**
  String get shareLinkButton;

  /// Dialog header title showing the target object key inside the zero-knowledge share link management modal.
  ///
  /// In en, this message translates to:
  /// **'Share Link: {key}'**
  String shareLinkDialogTitle(String key);

  /// Accessible semantic label for the close icon button in the share link dialog.
  ///
  /// In en, this message translates to:
  /// **'Close share link dialog'**
  String get closeShareDialogSemantic;

  /// High-contrast warning title alerting users that zero-knowledge encryption hides file bytes and filenames, not P2P UDP IP packets.
  ///
  /// In en, this message translates to:
  /// **'P2P IP Privacy & Persistence Notice'**
  String get shareOpsecCalloutTitle;

  /// Detailed OpSec warning explaining P2P UDP IP visibility and advising VPN or Tor plus the native s3nomi app.
  ///
  /// In en, this message translates to:
  /// **'Zero-knowledge encryption hides file contents and filenames, NOT P2P UDP IP addresses. For IP anonymity, connect via VPN or Tor and open shared links with the native s3nomi app. Sharing this link also puts this file\'s decryption key in the # part of the link—so anyone who saves that link and gets ahold of the file\'s Autonomi storage map (datamap) can decrypt this file forever, even after the link expires or is revoked.'**
  String get shareOpsecCalloutBody;

  /// Toggle label inside the Share Link dialog controlling whether the object basename is sealed inside the encrypted S3S\x01 capsule.
  ///
  /// In en, this message translates to:
  /// **'Include filename in encrypted capsule'**
  String get shareIncludeFilenameTitle;

  /// Subtitle explaining that including the filename encrypts only the sanitized basename inside the S3S\x01 capsule.
  ///
  /// In en, this message translates to:
  /// **'Seals only the sanitized basename inside the client-encrypted capsule (never stored in cleartext on the gateway).'**
  String get shareIncludeFilenameSubtitle;

  /// Section label above the share link time-to-live expiration preset selector.
  ///
  /// In en, this message translates to:
  /// **'Expiration (Client + Gateway TTL)'**
  String get shareExpirationLabel;

  /// TTL preset option indicating that a created share link has no automatic expiration timestamp.
  ///
  /// In en, this message translates to:
  /// **'No expiry'**
  String get shareTtlNone;

  /// TTL preset option expiring the share link after 1 hour.
  ///
  /// In en, this message translates to:
  /// **'1 hour'**
  String get shareTtl1Hour;

  /// TTL preset option expiring the share link after 24 hours.
  ///
  /// In en, this message translates to:
  /// **'24 hours'**
  String get shareTtl24Hours;

  /// TTL preset option expiring the share link after 7 days.
  ///
  /// In en, this message translates to:
  /// **'7 days'**
  String get shareTtl7Days;

  /// TTL preset option expiring the share link after 30 days.
  ///
  /// In en, this message translates to:
  /// **'30 days'**
  String get shareTtl30Days;

  /// Section label above the maximum open count preset and custom input in the Share Link dialog.
  ///
  /// In en, this message translates to:
  /// **'Maximum Opens'**
  String get shareMaxOpensLabel;

  /// Max-opens preset option allowing unlimited capsule fetches until revoked or expired.
  ///
  /// In en, this message translates to:
  /// **'Unlimited'**
  String get shareMaxOpensUnlimited;

  /// Max-opens preset option allowing exactly one fetch (burn-after-reading).
  ///
  /// In en, this message translates to:
  /// **'1 (Burn after reading)'**
  String get shareMaxOpensBurnAfterReading;

  /// Formatted preset label displaying a numeric maximum open limit for a share link.
  ///
  /// In en, this message translates to:
  /// **'{count} opens'**
  String shareMaxOpensCountValue(int count);

  /// Text field label for entering an optional positive integer max_opens cap on a share link.
  ///
  /// In en, this message translates to:
  /// **'Custom max opens (optional)'**
  String get shareMaxOpensCustomLabel;

  /// Input hint inside the custom max_opens text field in the Share Link dialog.
  ///
  /// In en, this message translates to:
  /// **'Leave blank for unlimited or enter e.g. 10'**
  String get shareMaxOpensCustomHint;

  /// Primary action button minting and registering a sealed S3S\x01 share link.
  ///
  /// In en, this message translates to:
  /// **'Create Share Link'**
  String get createShareLinkButton;

  /// Progress label displayed while probing the object header and sealing an S3S\x01 share capsule.
  ///
  /// In en, this message translates to:
  /// **'Minting encrypted capsule…'**
  String get creatingShareLinkStatus;

  /// Screen-reader announcement spoken when a new S3S\x01 share link is minted and ready to copy.
  ///
  /// In en, this message translates to:
  /// **'Zero-knowledge share link created'**
  String get shareLinkCreatedAnnouncement;

  /// One-click action button copying the minted share URL including its #capsule_key fragment to clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copy Link'**
  String get copyShareLinkButton;

  /// Screen-reader announcement and confirmation feedback when a share URL is copied to clipboard.
  ///
  /// In en, this message translates to:
  /// **'Share link copied to clipboard'**
  String get shareLinkCopiedAnnouncement;

  /// Status badge identifying a share link minted in Raw Ciphertext mode for non-S3N v3 objects.
  ///
  /// In en, this message translates to:
  /// **'Raw Ciphertext Share Link'**
  String get shareRawCiphertextBadge;

  /// Confirmation dialog title shown when creating a share link for an external non-S3N v3 pre-encrypted object.
  ///
  /// In en, this message translates to:
  /// **'Raw Ciphertext Share Link'**
  String get rawCiphertextShareDialogTitle;

  /// Confirmation dialog message warning that a Raw Ciphertext share link grants access to un-unwrapped external ciphertext.
  ///
  /// In en, this message translates to:
  /// **'\"{targetName}\" lacks an S3N v3 vault envelope header (external bespoke pre-encryption). Creating a Raw Ciphertext Share Link lets recipients download the raw encrypted bytes directly from Autonomi to decrypt externally. Continue?'**
  String rawCiphertextShareDialogBody(String targetName);

  /// Confirmation button approving creation of a Raw Ciphertext share link for a non-S3N v3 object.
  ///
  /// In en, this message translates to:
  /// **'Create Raw Ciphertext Link'**
  String get rawCiphertextShareConfirmButton;

  /// Section heading above the list of existing gateway share capsules for the selected object.
  ///
  /// In en, this message translates to:
  /// **'Active Share Links'**
  String get activeShareLinksHeading;

  /// Empty-state text displayed when no active share capsules exist for the inspected object.
  ///
  /// In en, this message translates to:
  /// **'No active share links for this object yet.'**
  String get noActiveShareLinksText;

  /// Status line showing how many times a share capsule has been opened out of its configured maximum.
  ///
  /// In en, this message translates to:
  /// **'Opens: {opens} / {limit}'**
  String shareOpenCountLabel(int opens, String limit);

  /// Status badge indicating a share link has been administratively or legally disabled on the gateway.
  ///
  /// In en, this message translates to:
  /// **'AdminDisabled'**
  String get shareAdminDisabledBadge;

  /// Action button permanently revoking an active share link on the gateway.
  ///
  /// In en, this message translates to:
  /// **'Revoke Link'**
  String get revokeShareLinkButton;

  /// Screen-reader announcement spoken when a share link is revoked via DELETE /_s3nomi/shares.
  ///
  /// In en, this message translates to:
  /// **'Revoked share link {shareId}'**
  String shareLinkRevokedAnnouncement(String shareId);

  /// Card title on ConnectionView for receiving and decrypting S3S\x01 share links natively via Autonomi P2P.
  ///
  /// In en, this message translates to:
  /// **'Open Shared Link (Zero-Browser P2P)'**
  String get openSharedLinkCardTitle;

  /// Card subtitle on ConnectionView explaining the zero-browser native P2P shared link receiver.
  ///
  /// In en, this message translates to:
  /// **'Paste an https://.../s/ or s3nomi://share/ link to fetch the sealed capsule, unseal locally, and stream directly via native Autonomi QUIC (no browser JS/WASM or gateway GetObject).'**
  String get openSharedLinkCardSubtitle;

  /// Action button on ConnectionView opening the zero-browser native share link receiver dialog.
  ///
  /// In en, this message translates to:
  /// **'Open Shared Link (Zero-Browser P2P)'**
  String get openSharedLinkButton;

  /// Modal title for the native zero-browser shared link receiver dialog.
  ///
  /// In en, this message translates to:
  /// **'Open Shared Link (Zero-Browser P2P)'**
  String get openSharedLinkDialogTitle;

  /// Input field label for pasting an https://.../s/<share_id>#<capsule_key> or s3nomi://share/... URL.
  ///
  /// In en, this message translates to:
  /// **'Share Link URL'**
  String get openShareUrlLabel;

  /// Input field hint illustrating accepted share link URL and s3nomi:// deep-link formats.
  ///
  /// In en, this message translates to:
  /// **'https://s3nomi.link/s/sh_...#... or s3nomi://share/sh_...#...'**
  String get openShareUrlHint;

  /// Button pasting a share link URL from the system clipboard into the receiver URL field.
  ///
  /// In en, this message translates to:
  /// **'Paste'**
  String get pasteShareUrlButton;

  /// Optional endpoint origin field label used when resolving s3nomi://share/... deep links.
  ///
  /// In en, this message translates to:
  /// **'Gateway Origin URL (required for s3nomi:// deep links)'**
  String get openShareOriginLabel;

  /// Hint explaining that the gateway origin input is optional for https:// share URLs and required for s3nomi:// deep links.
  ///
  /// In en, this message translates to:
  /// **'https://gateway.example (optional for https:// links)'**
  String get openShareOriginHint;

  /// Action button fetching the sealed S3S\x01 capsule and unsealing its metadata locally without gateway download.
  ///
  /// In en, this message translates to:
  /// **'Verify & Unseal Link'**
  String get fetchShareCapsuleButton;

  /// Action button streaming and decrypting/verifying the unsealed shared file via native Autonomi QUIC into Downloads.
  ///
  /// In en, this message translates to:
  /// **'Download via Autonomi P2P'**
  String get openShareDownloadP2pButton;

  /// Secondary action button letting desktop users choose a custom output file path for a received share.
  ///
  /// In en, this message translates to:
  /// **'Save As…'**
  String get openShareSaveAsButton;

  /// Badge shown when an opened share capsule uses a verified per-object S3N v3 decryption subkey.
  ///
  /// In en, this message translates to:
  /// **'Decrypted (S3N v3 Subkey)'**
  String get openShareVerifiedV3ModeBadge;

  /// Warning badge shown when an opened share capsule delivers raw external ciphertext instead of S3N v3 plaintext.
  ///
  /// In en, this message translates to:
  /// **'Raw Ciphertext (External Pre-Encrypted)'**
  String get openShareRawModeWarningBadge;

  /// Badge confirming the opened Raw Ciphertext share capsule carries a single-part 64-hex BLAKE3 ETag.
  ///
  /// In en, this message translates to:
  /// **'BLAKE3 ETag Verified'**
  String get openShareBlake3VerifiedBadge;

  /// Notice shown when GET /_s3nomi/shares/{share_id} returns HTTP 451 legal takedown status.
  ///
  /// In en, this message translates to:
  /// **'HTTP 451 Unavailable For Legal Reasons — this share link was disabled by gateway administration.'**
  String get openShareHttp451Notice;

  /// Accessible announcement and success message after saving a shared file via native Autonomi P2P.
  ///
  /// In en, this message translates to:
  /// **'Saved shared file via Autonomi P2P to {savedPath}'**
  String openShareDownloadedAnnouncement(String savedPath);

  /// Metadata label showing the expected decrypted or raw byte length of an opened shared file.
  ///
  /// In en, this message translates to:
  /// **'Size: {size}'**
  String openShareSizeLabel(String size);

  /// Metadata label showing the sealed UTC expiration timestamp or no-expiry status of an opened share.
  ///
  /// In en, this message translates to:
  /// **'Expires: {expires}'**
  String openShareExpiresLabel(String expires);

  /// User-facing error message when strict WebPKI + TLS 1.3 X25519MLKEM768 verification fails against s3nomi.net.
  ///
  /// In en, this message translates to:
  /// **'Post-quantum TLS 1.3 (X25519MLKEM768) or WebPKI verification failed ({details}). A network proxy, firewall, or untrusted enterprise root CA may be intercepting or downgrading TLS.'**
  String errorTlsPostQuantumDowngraded(String details);

  /// Settings section heading for post-quantum TLS WebPKI pinning and optional OS enterprise root CA trust.
  ///
  /// In en, this message translates to:
  /// **'Transport Security & Enterprise TLS Roots'**
  String get enterpriseOsRootsSectionTitle;

  /// Toggle title allowing opt-in trust of operating-system enterprise root CAs instead of strict WebPKI + X25519MLKEM768 pinning.
  ///
  /// In en, this message translates to:
  /// **'Trust OS Enterprise Root CAs (Corporate / MDM Proxy Opt-In)'**
  String get allowEnterpriseOsRootsTitle;

  /// Explanatory subtitle for the OS enterprise root CA opt-in toggle.
  ///
  /// In en, this message translates to:
  /// **'Default OFF: s3nomi.net enforces strict WebPKI + TLS 1.3 X25519MLKEM768 post-quantum transport. Enable only behind an authorized corporate TLS-inspection proxy.'**
  String get allowEnterpriseOsRootsSubtitle;

  /// Persistent high-contrast warning badge displayed whenever OS enterprise root CAs are opted in.
  ///
  /// In en, this message translates to:
  /// **'TLS Inspection Active — Post-Quantum Transport Not End-to-End.'**
  String get tlsInspectionActiveWarningBadge;

  /// Screen-reader announcement spoken when OS enterprise root CAs are opted in.
  ///
  /// In en, this message translates to:
  /// **'OS enterprise root CAs enabled. TLS inspection warning active.'**
  String get enterpriseOsRootsEnabledAnnouncement;

  /// Screen-reader announcement spoken when OS enterprise root CAs are turned off.
  ///
  /// In en, this message translates to:
  /// **'Strict WebPKI post-quantum transport restored.'**
  String get enterpriseOsRootsDisabledAnnouncement;

  /// Action button caption on ConnectionView that generates a 256-bit CSPRNG quantum-safe vault passphrase.
  ///
  /// In en, this message translates to:
  /// **'Generate 256-Bit Quantum-Safe Passphrase'**
  String get generateQuantumSafePassphraseButton;

  /// Accessible semantic label for the 256-bit quantum-safe passphrase generator button.
  ///
  /// In en, this message translates to:
  /// **'Generate a 256-bit cryptographically random quantum-safe vault passphrase'**
  String get generateQuantumSafePassphraseSemantic;

  /// Screen-reader announcement spoken when a 256-bit quantum-safe passphrase is generated.
  ///
  /// In en, this message translates to:
  /// **'Generated 256-bit quantum-safe passphrase (128-bit Grover post-quantum margin). Save a backup before connecting.'**
  String get quantumSafePassphraseGeneratedAnnouncement;

  /// Non-blocking indicator label when estimated Grover post-quantum margin is below 80 bits.
  ///
  /// In en, this message translates to:
  /// **'Post-Quantum Margin: ~{pqBits}-bit Grover (< 80-bit — vulnerable to offline quantum search; use 256-bit generator)'**
  String pqMarginBelowThresholdLabel(int pqBits);

  /// Non-blocking indicator label when estimated Grover post-quantum margin is between 80 and 127 bits.
  ///
  /// In en, this message translates to:
  /// **'Post-Quantum Margin: ~{pqBits}-bit Grover (80–127-bit moderate margin; >= 128-bit recommended)'**
  String pqMarginModerateLabel(int pqBits);

  /// Indicator label confirming at least 128 bits of Grover post-quantum passphrase security.
  ///
  /// In en, this message translates to:
  /// **'Post-Quantum Margin: >= {pqBits}-bit Grover (Quantum-Safe 128-bit+ security)'**
  String pqMarginQuantumSafeLabel(int pqBits);

  /// Error message shown when x-amz-meta-s3n-bind key-to-header verification detects a server ciphertext swap.
  ///
  /// In en, this message translates to:
  /// **'Security alert: Server object-swap detected ({details}). The gateway returned ciphertext bound to a different bucket or object key. Download aborted.'**
  String errorServerObjectSwapDetected(String details);

  /// Error message shown when the 1-chunk out-of-band Autonomi Verify-on-Commit spot-check detects a fake or mismatched DataMap.
  ///
  /// In en, this message translates to:
  /// **'Security alert: Unverified or fabricated Autonomi commit detected ({details}). Out-of-band P2P chunk verification failed.'**
  String errorServerFakeCommitDetected(String details);

  /// Error message shown when .s3nomi-vault-epoch.v3 detects a regressed or stripped monotonic device vector clock.
  ///
  /// In en, this message translates to:
  /// **'Security alert: Server state rollback detected ({details}). The bucket epoch regressed below your last verified state.'**
  String errorServerRollbackDetected(String details);

  /// Error message shown when the gateway returns HTTP 403 with x-s3nomi-deactivation-reason: lapsed_natural_expiry.
  ///
  /// In en, this message translates to:
  /// **'Subscription expired ({details}). Writes and gateway reads are paused, but your 64 MiB Sovereign Manifest Rescue allowance remains available for free Autonomi P2P recovery.'**
  String errorSubscriptionLapsedNaturalExpiry(String details);

  /// Settings section heading for opt-in Privacy Proxy Read routing via gateway HTTPS.
  ///
  /// In en, this message translates to:
  /// **'Download Routing & IP Privacy'**
  String get privacyProxyReadSectionTitle;

  /// Toggle title for routing authenticated vault downloads through gateway HTTPS instead of direct Autonomi P2P.
  ///
  /// In en, this message translates to:
  /// **'Privacy Proxy Read (Route My Downloads via Gateway HTTPS Instead of Direct P2P)'**
  String get privacyProxyReadToggleTitle;

  /// Explanatory subtitle for the opt-in Privacy Proxy Read toggle.
  ///
  /// In en, this message translates to:
  /// **'Default ON in Web Vault, OFF on Desktop & Mobile (0-egress direct Autonomi P2P). Routes downloads via gateway HTTPS to hide your client IP from P2P peers; counts toward your 10x annual egress allowance and never applies to public /s/ links.'**
  String get privacyProxyReadToggleSubtitle;

  /// Badge text displayed when Privacy Proxy Read is active and direct P2P Verify-on-Commit spot-checks are skipped.
  ///
  /// In en, this message translates to:
  /// **'Committed (P2P Spot-Check Skipped — Privacy Proxy Active)'**
  String get privacyProxyReadActiveBadge;

  /// Screen-reader announcement spoken when Privacy Proxy Read is turned on.
  ///
  /// In en, this message translates to:
  /// **'Privacy Proxy Read enabled. Downloads route via gateway HTTPS.'**
  String get privacyProxyReadEnabledAnnouncement;

  /// Screen-reader announcement spoken when Privacy Proxy Read is turned off.
  ///
  /// In en, this message translates to:
  /// **'Direct Autonomi P2P reads restored.'**
  String get privacyProxyReadDisabledAnnouncement;

  /// Status label shown when an upload commits while direct P2P Verify-on-Commit UDP probing is unavailable.
  ///
  /// In en, this message translates to:
  /// **'Committed (Unverified — Outbound UDP P2P Unavailable)'**
  String get commitUnverifiedNoUdpLabel;

  /// Settings section heading for configuring Unversioned, EconomicCoalesced, or StrictS3 bucket versioning.
  ///
  /// In en, this message translates to:
  /// **'Bucket Versioning & Ransomware Protection'**
  String get bucketVersioningSectionTitle;

  /// Option label for disabling bucket object versioning.
  ///
  /// In en, this message translates to:
  /// **'Unversioned'**
  String get versioningModeUnversionedTitle;

  /// Option label for EconomicCoalesced post-commit bucket versioning.
  ///
  /// In en, this message translates to:
  /// **'Post-Commit Versioning (EconomicCoalesced — coalesces rapid overwrites during the 15m–6h spool window to save quota)'**
  String get versioningModeEconomicCoalescedTitle;

  /// Option label for ransomware-safe StrictS3 immediate bucket versioning.
  ///
  /// In en, this message translates to:
  /// **'Ransomware-Safe Immediate Versioning (StrictS3 — preserves every spooled & committed overwrite immediately)'**
  String get versioningModeStrictS3Title;

  /// Screen-reader announcement spoken after updating bucket versioning mode.
  ///
  /// In en, this message translates to:
  /// **'Bucket versioning mode updated to {mode}.'**
  String bucketVersioningUpdatedAnnouncement(String mode);

  /// In-band zero-email banner text notifying the subscriber of unread account or statutory DMCA notices.
  ///
  /// In en, this message translates to:
  /// **'You have {count} unread statutory or account notice(s).'**
  String pendingAccountNoticesBannerText(int count);

  /// Action button caption opening the zero-email statutory/account notices dialog.
  ///
  /// In en, this message translates to:
  /// **'Review Notices'**
  String get viewAccountNoticesButton;

  /// Title of the in-band account and statutory DMCA takedown notices dialog.
  ///
  /// In en, this message translates to:
  /// **'Zero-Email Account & Statutory Notices'**
  String get accountNoticesDialogTitle;

  /// High-contrast OpSec self-doxing warning displayed alongside statutory DMCA share takedown notices.
  ///
  /// In en, this message translates to:
  /// **'OpSec Warning: Filing a 17 U.S.C. § 512(g)(3) counter-notice legally requires disclosing your real legal name, physical address, and consenting to federal court jurisdiction. Do not file a counter-notice if anonymity is critical to your safety.'**
  String get dmcaCounterNoticeOpsecWarning;

  /// Button caption sending POST /_s3nomi/notices/{id}/ack to acknowledge an account notice.
  ///
  /// In en, this message translates to:
  /// **'Acknowledge Notice'**
  String get acknowledgeNoticeButton;

  /// Screen-reader announcement spoken after acknowledging an account notice.
  ///
  /// In en, this message translates to:
  /// **'Notice {noticeId} acknowledged.'**
  String noticeAcknowledgedAnnouncement(String noticeId);

  /// Banner message explaining post-expiry 64 MiB manifest rescue and free Read-Only Autonomi P2P recovery.
  ///
  /// In en, this message translates to:
  /// **'Subscription Lapsed — Your data remains intact on Autonomi P2P. Export your sovereign coordinate manifest within your 64 MiB rescue allowance to mount free Read-Only P2P recovery.'**
  String get subscriptionLapsedRescueBannerText;

  /// 1-click rescue button pulling GET /_s3nomi/manifest/{bucket} and mounting Read-Only Out-of-Band P2P recovery.
  ///
  /// In en, this message translates to:
  /// **'Subscription Lapsed — Export Your Sovereign .s3nomi-manifest.v3 & Mount Free P2P Read-Only Recovery'**
  String get subscriptionLapsedRescueActionButton;

  /// Tooltip and accessibility label on close buttons that dismiss inline error or notice banners.
  ///
  /// In en, this message translates to:
  /// **'Dismiss'**
  String get dismissErrorTooltip;

  /// Error summary when a signed release manifest or P2P witness violates monotonic anti-rollback sequence guards.
  ///
  /// In en, this message translates to:
  /// **'Security alert: Software update rejected because its sequence number regressed below your device\'s verified release floor.'**
  String get errorUpdateRollbackRejected;

  /// Error summary when a release manifest fails dual classical and post-quantum signature verification.
  ///
  /// In en, this message translates to:
  /// **'Security alert: Software update release manifest failed mandatory 2-of-2 Ed25519 + FIPS 204 ML-DSA-65 signature verification.'**
  String get errorUpdateSignatureInvalid;

  /// Error summary when the decentralized Autonomi ML-DSA-65 Pointer witness conflicts with the HTTPS release manifest.
  ///
  /// In en, this message translates to:
  /// **'Security alert: Autonomi ML-DSA-65 Pointer witness mismatched or forked against the HTTPS release manifest (possible CDN equivocation).'**
  String get errorUpdateWitnessMismatch;

  /// Error summary when a staged update archive or extracted binary fails BLAKE3, ZipSlip, or symlink validation.
  ///
  /// In en, this message translates to:
  /// **'Security alert: Staged update archive or extracted binary failed integrity digest, path traversal, or link checks.'**
  String get errorUpdateArchiveTampered;

  /// Settings section heading for offline-root release attestation and manual update checks.
  ///
  /// In en, this message translates to:
  /// **'Software Updates & Post-Quantum Release Attestation'**
  String get softwareUpdatesSectionTitle;

  /// Label displaying the compiled-in application version and monotonic release sequence number.
  ///
  /// In en, this message translates to:
  /// **'Compiled release: v{version} (seq {seq})'**
  String compiledReleaseVersionSeqLabel(String version, String seq);

  /// Label displaying the truncated composite BLAKE3 fingerprint of the compiled-in offline signing root.
  ///
  /// In en, this message translates to:
  /// **'Offline root BLAKE3: {fingerprint}'**
  String releaseRootFingerprintLabel(String fingerprint);

  /// Security note explaining offline dual-signature verification and no silent automatic updates.
  ///
  /// In en, this message translates to:
  /// **'Verified with 2-of-2 Ed25519 + FIPS 204 ML-DSA-65 offline root; updates never auto-install without your explicit confirmation.'**
  String get updatesRequireUserConfirmationNote;

  /// Notice shown in Settings on Web builds directing operators to s3nomi-cli audit-web instead of native self-update.
  ///
  /// In en, this message translates to:
  /// **'Browser Web/WASM builds are attested at origin (v{version}). Audit deployed assets via s3nomi-cli audit-web; native binary self-updates are not used on Web.'**
  String webOriginAttestedUpdateNotice(String version);

  /// Notice shown in Settings on iOS and store-distributed Android builds where in-app binary self-updates are disabled.
  ///
  /// In en, this message translates to:
  /// **'App updates are managed by your device app store (installed v{version}). In-app binary self-updates are disabled on store-distributed builds.'**
  String storeManagedUpdateNotice(String version);

  /// Primary button label triggering a verified release manifest and P2P witness check.
  ///
  /// In en, this message translates to:
  /// **'Check for Updates'**
  String get checkForUpdatesButton;

  /// Button label displayed while a software update check is in flight.
  ///
  /// In en, this message translates to:
  /// **'Checking for Updates...'**
  String get checkingForUpdatesButton;

  /// Verified update check headline shown when the running binary matches or exceeds the latest release.
  ///
  /// In en, this message translates to:
  /// **'Up to date (v{version})'**
  String updateUpToDateTitle(String version);

  /// Verified update check headline shown when a strictly newer dual-signed release is available.
  ///
  /// In en, this message translates to:
  /// **'Verified Update Available: v{version}'**
  String updateAvailableTitle(String version);

  /// Line displaying the verified manifest monotonic sequence number and minimum allowed epoch sequence.
  ///
  /// In en, this message translates to:
  /// **'Manifest sequence: {seq} (min allowed: {minSeq})'**
  String updateManifestSeqLabel(String seq, String minSeq);

  /// Line displaying the verified platform update archive filename and BLAKE3 digest.
  ///
  /// In en, this message translates to:
  /// **'Target {targetName} BLAKE3: {digest}'**
  String updateTargetBlake3Label(String targetName, String digest);

  /// Badge shown when the Autonomi ML-DSA-65 Pointer witness verified over direct QUIC P2P.
  ///
  /// In en, this message translates to:
  /// **'Autonomi ML-DSA-65 Pointer Witness: Verified P2P'**
  String get updateWitnessVerifiedP2pBadge;

  /// Badge shown when outbound UDP QUIC was unavailable to reach the Autonomi Pointer witness.
  ///
  /// In en, this message translates to:
  /// **'Autonomi ML-DSA-65 Pointer Witness: Unverified (Outbound UDP P2P Unavailable)'**
  String get updateWitnessUnverifiedNoUdpBadge;

  /// Badge shown when the Autonomi Pointer witness check was skipped because Privacy Proxy Read is active.
  ///
  /// In en, this message translates to:
  /// **'Autonomi ML-DSA-65 Pointer Witness: Skipped (Privacy Proxy Active)'**
  String get updateWitnessSkippedPrivacyProxyBadge;

  /// High-contrast alert banner displayed when the compiled release monotonic sequence is below min_allowed_seq.
  ///
  /// In en, this message translates to:
  /// **'Security alert: This compiled release epoch has been revoked by the signed manifest. Upgrade immediately via a verified mirror.'**
  String get updateCurrentEpochRevokedBanner;

  /// Anti-freeze warning banner shown when the signed update manifest is older than 90 days or expired.
  ///
  /// In en, this message translates to:
  /// **'Update manifest stale (>90 days) — check Codeberg ({mirrorUrl}) / Autonomi out-of-band mirrors.'**
  String updateManifestStaleWarningBanner(String mirrorUrl);

  /// Confirmation note reminding the user to review version and BLAKE3 digest before manual installation.
  ///
  /// In en, this message translates to:
  /// **'Review the verified version and BLAKE3 digest above before installing manually. s3nomi never auto-installs updates silently.'**
  String get updateManualConfirmInstallNote;

  /// Error summary when a guardian recovery share fails S3G\x01 parsing, pre-interpolation share_mac authentication, or ChaCha20-Poly1305 claim decryption.
  ///
  /// In en, this message translates to:
  /// **'Guardian recovery share failed MAC authentication or S3G\\x01 capsule decryption.'**
  String get errorGuardianShareCorrupt;

  /// Error summary when guardian recovery shares being combined have mismatched set_id, threshold, total count, or sealed_claim_ciphertext.
  ///
  /// In en, this message translates to:
  /// **'Guardian recovery shares belong to different recovery sets or have mismatched parameters.'**
  String get errorGuardianSetMismatch;

  /// Error summary when two or more guardian recovery shares with the same share_index coordinate are supplied during reconstruction.
  ///
  /// In en, this message translates to:
  /// **'Duplicate guardian recovery share index supplied; each share card must be unique.'**
  String get errorGuardianDuplicateShare;

  /// Error summary when fewer distinct valid guardian recovery shares than the set threshold are provided for Shamir secret reconstruction.
  ///
  /// In en, this message translates to:
  /// **'Not enough valid guardian recovery shares to reach the required recovery threshold.'**
  String get errorGuardianInsufficientShares;

  /// Error summary when a sealed .s3nomi-profile.v3 carries a newer COMPILED_SECURITY_EPOCH than the running s3nomi binary.
  ///
  /// In en, this message translates to:
  /// **'This sealed local vault profile was created by a newer security epoch of s3nomi. Refusing to open on an older binary to block downgrade attacks—update s3nomi to unlock.'**
  String get errorProfileSecurityEpochDowngrade;

  /// Error summary when a connection-only setup payload cannot initialize a bucket that already has a vault canary.
  ///
  /// In en, this message translates to:
  /// **'This vault bucket is already initialized with an encryption key, and a connection-only setup file (\"conn\") carries no Vault Key. Unlock with your Vault Passphrase, Complete Recovery Kit, or 2-of-3 Family Guardian cards.'**
  String get errorConnKitCanaryAlreadyExists;

  /// Error summary blocking uploads until the user saves and confirms their complete Recovery Kit.
  ///
  /// In en, this message translates to:
  /// **'Uploads are locked until you save and confirm your complete Recovery Kit for this newly minted Vault Key.'**
  String get errorRecoveryKitBackupRequired;

  /// Validation error shown when the Local Unlock Passphrase for a sealed profile fails the 12-character and entropy floor.
  ///
  /// In en, this message translates to:
  /// **'Local Unlock Passphrase is too weak (numeric PINs and short passwords crack rapidly offline). Enter at least 12 characters with strong entropy or generate a multi-word passphrase.'**
  String get errorWeakLocalProfilePassphrase;

  /// Section title for the Local Vault Security Posture selector replacing legacy OS Keychain persistence.
  ///
  /// In en, this message translates to:
  /// **'Local Vault Security Posture (Zero OS Keychain)'**
  String get vaultPostureSectionTitle;

  /// Radio option title for the Argon2id-encrypted .s3nomi-profile.v3 sealed local profile posture.
  ///
  /// In en, this message translates to:
  /// **'Sealed Local Profile (.s3nomi-profile.v3)'**
  String get vaultPostureSealedProfileTitle;

  /// Radio option title for Ephemeral Session Only (Amnesic) posture with zero persistent disk secrets.
  ///
  /// In en, this message translates to:
  /// **'Ephemeral'**
  String get vaultPostureEphemeralTitle;

  /// Input field label for the Local Unlock Passphrase used to seal or unseal a .s3nomi-profile.v3 file.
  ///
  /// In en, this message translates to:
  /// **'Local Unlock Passphrase'**
  String get localUnlockPassphraseLabel;

  /// Input hint encouraging at least 12 characters and discouraging 4-6 digit numeric PINs for Local Unlock Passphrase.
  ///
  /// In en, this message translates to:
  /// **'At least 12 characters (avoid 4–6 digit PINs)'**
  String get localUnlockPassphraseHint;

  /// Button label to encrypt and save the active session into a sealed .s3nomi-profile.v3 file.
  ///
  /// In en, this message translates to:
  /// **'Seal & Save Local Profile'**
  String get saveSealedLocalProfileButton;

  /// Button label to decrypt and unlock a saved .s3nomi-profile.v3 local profile.
  ///
  /// In en, this message translates to:
  /// **'Unlock Sealed Profile'**
  String get unlockSealedLocalProfileButton;

  /// Button label to securely wipe and delete a stored .s3nomi-profile.v3 local profile.
  ///
  /// In en, this message translates to:
  /// **'Wipe Sealed Local Profile'**
  String get deleteSealedLocalProfileButton;

  /// Button and field label to import a setup token or offline recovery kit.
  ///
  /// In en, this message translates to:
  /// **'Import Setup Token or Kit'**
  String get importColdRecoveryKitButton;

  /// Disclosure warning shown on Web before opting in to saving a sealed profile in browser storage.
  ///
  /// In en, this message translates to:
  /// **'Browser storage warning: Saving a sealed profile in browser storage protects secrets with 64 MiB Argon2id, but anyone who copies your local browser profile can attempt offline passphrase cracking. Use a high-entropy Local Unlock Passphrase.'**
  String get webSealedProfileOptInDisclosure;

  /// Warning banner advising that low-entropy local PINs on a tablet can be cracked offline if stolen and recommending stolen-device key rotation.
  ///
  /// In en, this message translates to:
  /// **'Physical theft warning: Low-entropy local PINs can be cracked offline if this tablet is stolen. Keep 1-click stolen-device key rotation ready.'**
  String get lowEntropyTabletPinWarning;

  /// Blocking modal/card title requiring backup of a newly minted Vault Key after importing a connection-only "conn" kit.
  ///
  /// In en, this message translates to:
  /// **'Save Your Complete Recovery Kit Before Uploading'**
  String get saveCompleteRecoveryKitGateTitle;

  /// Body copy explaining that uploads remain locked until the newly minted complete Recovery Kit is downloaded and confirmed.
  ///
  /// In en, this message translates to:
  /// **'Your imported connection file (\"conn\") contained no encryption key, so s3nomi minted a new 256-bit Vault Key in RAM. Download your complete Recovery Kit now—uploads stay locked until confirmed.'**
  String get saveCompleteRecoveryKitGateBody;

  /// Action button label to download the complete "claim" .s3nomi-kit file containing the newly minted Vault Key.
  ///
  /// In en, this message translates to:
  /// **'Download Complete .s3nomi-kit'**
  String get downloadCompleteRecoveryKitButton;

  /// Checkbox label confirming the user has saved their complete Recovery Kit offline.
  ///
  /// In en, this message translates to:
  /// **'I have saved my complete Recovery Kit offline'**
  String get confirmRecoveryKitSavedCheckbox;

  /// Primary button label confirming offline backup and unlocking uploads for the newly initialized vault.
  ///
  /// In en, this message translates to:
  /// **'Confirm Backup & Unlock Uploads'**
  String get confirmAndUnlockUploadsButton;

  /// Selector label on the Offline OOB Recovery card choosing how to supply the vault decryption key.
  ///
  /// In en, this message translates to:
  /// **'Offline Key Source'**
  String get offlineRecoveryUnlockMethodLabel;

  /// Offline key source option selecting Master Passphrase unlock.
  ///
  /// In en, this message translates to:
  /// **'Master Passphrase'**
  String get offlineRecoveryMethodPassphrase;

  /// Offline recovery key source option selecting a complete recovery kit or setup token.
  ///
  /// In en, this message translates to:
  /// **'Recovery Kit or Setup Token'**
  String get offlineRecoveryMethodKit;

  /// Offline key source option selecting a sealed .s3nomi-profile.v3 file.
  ///
  /// In en, this message translates to:
  /// **'Sealed Profile (.s3nomi-profile.v3)'**
  String get offlineRecoveryMethodSealedProfile;

  /// Offline key source option selecting 2-of-3 Family Guardian share cards.
  ///
  /// In en, this message translates to:
  /// **'2-of-3 Family Guardian Cards'**
  String get offlineRecoveryMethodGuardian;

  /// Button label to open a file picker for selecting a local .s3nomi-kit recovery kit file.
  ///
  /// In en, this message translates to:
  /// **'Select .s3nomi-kit File'**
  String get pickColdRecoveryKitFileButton;

  /// Toggle switch label opting into a shorter lower-entropy local PIN on a dedicated home tablet.
  ///
  /// In en, this message translates to:
  /// **'Allow Short Dedicated-Tablet PIN (Lower Offline Theft Resistance)'**
  String get allowLowEntropyTabletPinSwitchLabel;

  /// Consent switch label on Web acknowledging offline browser-profile copy risks before enabling a sealed local profile.
  ///
  /// In en, this message translates to:
  /// **'I Accept Browser-Profile Theft Risks — Enable Local Sealed Profile'**
  String get webSealedProfileOptInSwitchLabel;

  /// Subsection heading inside Cold Recovery Kit posture for unlocking with a quorum of Family Guardian share cards.
  ///
  /// In en, this message translates to:
  /// **'2-of-3 Family Guardian Cards (.s3nomi-guardian)'**
  String get postureGuardianSharesSectionTitle;

  /// Button label to select two or more local .s3nomi-guardian or .s3nomi-guardian-kit share files.
  ///
  /// In en, this message translates to:
  /// **'Select Guardian Share Files (.s3nomi-guardian)'**
  String get pickColdGuardianSharesButton;

  /// Text field label for pasting two or more scheme-free Base32 guardian share tokens, legacy S3NOMI://GUARDIAN/V1 share URIs, or guardian kit JSON.
  ///
  /// In en, this message translates to:
  /// **'Guardian Share URIs or Kit JSON'**
  String get coldGuardianSharesInputLabel;

  /// Hint text inside the Cold Recovery posture guardian shares input field.
  ///
  /// In en, this message translates to:
  /// **'Paste 2+ A-Z2-7 QR codes (legacy sheets accepted)'**
  String get coldGuardianSharesInputHint;

  /// Action button label combining a quorum of Guardian shares to unlock the vault in RAM.
  ///
  /// In en, this message translates to:
  /// **'Unlock with Guardian Shares'**
  String get unlockWithGuardianSharesButton;

  /// Primary card title for the 3-way keyless vault onboarding and key rotation panel.
  ///
  /// In en, this message translates to:
  /// **'Quick Keyless Vault Setup & Key Rotation'**
  String get keylessOnboardingCardTitle;

  /// Subtitle explaining keyless vault claim, 12-character post-quantum pairing, and S3 key rotation options.
  ///
  /// In en, this message translates to:
  /// **'Claim a new vault, pair this device with a 12-character post-quantum code, or apply a rotated S3 key without typing 6 manual fields.'**
  String get keylessOnboardingCardSubtitle;

  /// Tab label for onboarding or rotating credentials by scanning a pairing QR code.
  ///
  /// In en, this message translates to:
  /// **'Scan Pairing QR'**
  String get onboardingOptionScanQrTitle;

  /// Onboarding option tab label for pasting a setup token or importing a recovery kit.
  ///
  /// In en, this message translates to:
  /// **'Paste Setup Token or Import Kit'**
  String get onboardingOptionImportKitTitle;

  /// Tab label for pairing a device using a 12-character SLOT4-SAS4-PIN4 relay code.
  ///
  /// In en, this message translates to:
  /// **'Pair via 12-Character Code'**
  String get onboardingOptionPairCodeTitle;

  /// Button label to load a pairing QR code from an SVG or image file.
  ///
  /// In en, this message translates to:
  /// **'Load QR SVG / File'**
  String get onboardingPickQrFileButton;

  /// Button label to paste a setup token from the OS clipboard into RAM and immediately clear the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Paste Setup Token & Clear Clipboard'**
  String get pasteSetupTokenAndClearClipboardButton;

  /// Confirmation banner text shown after a pasted setup token is scrubbed from the OS clipboard.
  ///
  /// In en, this message translates to:
  /// **'Setup token imported into RAM and cleared from the OS clipboard.'**
  String get clipboardClearedAfterPasteNotice;

  /// Text field label for configuring the HTTPS origin of the SLOT4-SAS4-PIN4 pairing relay.
  ///
  /// In en, this message translates to:
  /// **'Pairing Relay Origin'**
  String get pairingRelayOriginLabel;

  /// Placeholder hint showing the default s3nomi.net pairing relay HTTPS origin.
  ///
  /// In en, this message translates to:
  /// **'https://s3nomi.net'**
  String get pairingRelayOriginHint;

  /// Action button label to initialize a 12-character SLOT4-SAS4-PIN4 pairing code session.
  ///
  /// In en, this message translates to:
  /// **'Generate 12-Character Pairing Code'**
  String get startPairingCodeButton;

  /// Action button label to cancel an active 12-character pairing code session.
  ///
  /// In en, this message translates to:
  /// **'Cancel Pairing Code'**
  String get cancelPairingCodeButton;

  /// Instructions telling the user where to enter the 12-character SLOT4-SAS4-PIN4 code before expiration while keeping local PIN4 private.
  ///
  /// In en, this message translates to:
  /// **'Enter this 12-character SLOT4-SAS4-PIN4 code on your s3nomi.net /welcome or Key Rotation screen within {seconds}s. Your local PIN4 never leaves this device.'**
  String pairingCodeInstructions(int seconds);

  /// Live countdown badge showing remaining seconds while waiting for the X-Wing hybrid pairing seal.
  ///
  /// In en, this message translates to:
  /// **'Expires in {seconds}s — waiting for X-Wing hybrid seal…'**
  String pairingCodeCountdownLabel(int seconds);

  /// Action button label to immediately poll the pairing relay slot for a sealed response.
  ///
  /// In en, this message translates to:
  /// **'Check Pairing Status Now'**
  String get checkPairingCodeNowButton;

  /// Label displaying the 3-word deterministic visual vault and binary build fingerprint.
  ///
  /// In en, this message translates to:
  /// **'Vault & Build Fingerprint: {words}'**
  String visualVaultFingerprintLabel(String words);

  /// Section heading for choosing between SIV encrypted object paths and cleartext S3 keys.
  ///
  /// In en, this message translates to:
  /// **'Object Path & Filename Privacy Mode'**
  String get objectPathEncryptionModeTitle;

  /// Option label selecting deterministic prefix-preserving SIV encryption for S3 object paths and filenames.
  ///
  /// In en, this message translates to:
  /// **'Encrypted Paths (Prefix-Preserving SIV — Default)'**
  String get objectPathModeEncryptedSivLabel;

  /// Explanation of prefix-preserving SIV path encryption preserving virtual folders and opaque-key enforcement.
  ///
  /// In en, this message translates to:
  /// **'Encrypts folder and file names deterministically (base64url without extensions) while preserving virtual folders and --require-opaque-keys.'**
  String get objectPathModeEncryptedSivSubtitle;

  /// Option label selecting cleartext S3 object paths for interoperability with external S3 CLI tools.
  ///
  /// In en, this message translates to:
  /// **'Cleartext Paths (External S3 CLI Interop)'**
  String get objectPathModeCleartextLabel;

  /// Warning and explanation for cleartext object path mode regarding external AWS/rclone interoperability and PII/ePHI risks.
  ///
  /// In en, this message translates to:
  /// **'Keeps S3 object keys readable by external AWS/rclone CLIs (use path-style: addressing_style = path, force_path_style = true, -o s3.bucket-lookup=path). Never place PII or ePHI in cleartext filenames.'**
  String get objectPathModeCleartextSubtitle;

  /// Prompt shown after S3 key rotation asking for the Local Unlock Passphrase to atomically re-seal .s3nomi-profile.v3.
  ///
  /// In en, this message translates to:
  /// **'S3 credentials rotated while preserving your Vault Key. Enter your Local Unlock Passphrase to re-seal .s3nomi-profile.v3 atomically.'**
  String get rotationAppliedResealPrompt;

  /// Button label to atomically re-seal the local .s3nomi-profile.v3 file with the rotated S3 credentials.
  ///
  /// In en, this message translates to:
  /// **'Re-Seal Profile with Rotated Key'**
  String get resealProfileAfterRotationButton;

  /// Validation error shown when a pairing code does not match three 4-character groups.
  ///
  /// In en, this message translates to:
  /// **'Invalid 12-character pairing code. Enter all three 4-character groups (e.g. K7M4-9R2W-T8X3).'**
  String get errorPairingCodeInvalid;

  /// Security error shown when pairing SAS/PIN verification or X-Wing AEAD unsealing fails.
  ///
  /// In en, this message translates to:
  /// **'Pairing verification failed (SAS/PIN mismatch or tampered relay ciphertext). Cancel and generate a fresh 12-character code.'**
  String get errorPairingSasMismatch;

  /// Error shown when the 120-second pairing slot expired or was already consumed on the relay.
  ///
  /// In en, this message translates to:
  /// **'Pairing code expired or was already consumed (120-second limit). Generate a new 12-character code.'**
  String get errorPairingSlotExpired;

  /// Button label requesting on-demand camera access to scan a pairing or recovery QR code locally in zeroizing memory.
  ///
  /// In en, this message translates to:
  /// **'Scan QR with Camera'**
  String get scanOnboardingQrCameraButton;

  /// Error guidance shown when on-demand camera permission for QR scanning is denied.
  ///
  /// In en, this message translates to:
  /// **'Camera access was denied. Enable camera permission in system settings, or load a QR image/SVG file, paste a setup token, or pair via 12-character code.'**
  String get errorCameraPermissionDenied;

  /// Error guidance shown when no camera hardware or platform camera bridge is available for QR scanning.
  ///
  /// In en, this message translates to:
  /// **'No camera is available on this device or browser policy blocks camera capture. Load a QR file, paste a setup token, or pair via 12-character code.'**
  String get errorCameraUnavailable;

  /// Primary button label on the Connection screen opening the Family Guardian Vault Recovery sheet.
  ///
  /// In en, this message translates to:
  /// **'Recover Vault with Family'**
  String get recoverVaultWithFamilyButton;

  /// Secondary button label on the Connection screen opening the Family Guardian helper workflow.
  ///
  /// In en, this message translates to:
  /// **'Help a Family Member Recover'**
  String get helpFamilyMemberRecoverButton;

  /// Modal sheet title for the Family Guardian Shamir vault recovery and helper forwarding dialog.
  ///
  /// In en, this message translates to:
  /// **'Family Guardian Vault Recovery'**
  String get guardianRecoverySheetTitle;

  /// Modal sheet subtitle explaining remote phone-call relay recovery and offline 2-card Shamir recovery.
  ///
  /// In en, this message translates to:
  /// **'Restore access via a remote phone call with family helpers (zero travel, zero key exposure on helper devices) or scan 2 safety cards offline.'**
  String get guardianRecoverySheetSubtitle;

  /// Workflow tab label for recovering a vault over a remote phone call with family helpers.
  ///
  /// In en, this message translates to:
  /// **'Phone Call with Family'**
  String get guardianWorkflowPhoneCallTab;

  /// Workflow tab label for reconstructing a vault offline by scanning or loading safety cards.
  ///
  /// In en, this message translates to:
  /// **'Scan 2 Safety Cards'**
  String get guardianWorkflowOfflineScanTab;

  /// Workflow tab label for a family helper forwarding an X-Wing sealed share to a recovering relative.
  ///
  /// In en, this message translates to:
  /// **'Help Family Member'**
  String get guardianWorkflowHelperSendTab;

  /// Helper hint for step 1 of phone-call recovery explaining optional pre-staging of local Share #1.
  ///
  /// In en, this message translates to:
  /// **'Optional: Scan or load your printed Share #1 Fridge Safety Card first so you only need 1 family helper on the phone.'**
  String get guardianPhoneCallStep1Helper;

  /// Status badge showing how many Guardian shares have been collected toward the required recovery quorum.
  ///
  /// In en, this message translates to:
  /// **'{collected} of {required} shares ready ✓ (Set {setCode})'**
  String guardianQuorumProgressReadyBadge(
    int collected,
    int required,
    String setCode,
  );

  /// Prompt instructing the user to read a newly generated Rescue Code to the next family helper.
  ///
  /// In en, this message translates to:
  /// **'{collected} of {required} shares received ✓ (Set {setCode}) — Read this next Rescue Code to your next helper:'**
  String guardianSecondRescueCodePrompt(
    int collected,
    int required,
    String setCode,
  );

  /// Button label opening the on-demand camera QR scanner to capture a Guardian safety card.
  ///
  /// In en, this message translates to:
  /// **'Scan Safety Card with Camera'**
  String get guardianScanSafetyCardCameraButton;

  /// Button label opening a file picker for a .s3nomi-guardian JSON or printable SVG safety card.
  ///
  /// In en, this message translates to:
  /// **'Load Safety Card File (.s3nomi-guardian / SVG)'**
  String get guardianLoadSafetyCardFileButton;

  /// Text field label for manually pasting a scheme-free Base32 safety card token or legacy guardian URI.
  ///
  /// In en, this message translates to:
  /// **'Or Paste Safety Card URI'**
  String get guardianManualShareUriLabel;

  /// Input hint showing an example scheme-free uppercase Base32 guardian QR token while noting legacy URIs remain accepted.
  ///
  /// In en, this message translates to:
  /// **'ABCD2345... (legacy URIs accepted)'**
  String get guardianManualShareUriHint;

  /// Action button label staging a pasted Guardian safety card URI into local recovery memory.
  ///
  /// In en, this message translates to:
  /// **'Add Safety Card'**
  String get guardianStageShareButton;

  /// Action button label clearing all currently staged Guardian safety cards from RAM.
  ///
  /// In en, this message translates to:
  /// **'Reset Scanned Cards'**
  String get guardianClearStagedSharesButton;

  /// Action button label generating a fresh 12-character SLOT4-SAS4-PIN4 Guardian rescue code.
  ///
  /// In en, this message translates to:
  /// **'Get 12-Character Rescue Code'**
  String get guardianGetRescueCodeButton;

  /// Instructions for reading the expiring 12-character rescue code aloud to a family helper over the phone.
  ///
  /// In en, this message translates to:
  /// **'Read this 12-character code to your family helper within {seconds}s. Their device forwards only their encrypted share — your Vault Key never enters their device memory.'**
  String guardianPhoneCallCodeInstructions(int seconds);

  /// Instructions for 100% offline Guardian recovery requiring threshold safety cards from the same set.
  ///
  /// In en, this message translates to:
  /// **'100% offline rescue: scan or select {threshold} safety cards from the same Set (#XXXX) to reconstruct your vault in local RAM.'**
  String guardianOfflineScanInstructions(int threshold);

  /// Switch title enabling direct Out-of-Band P2P manifest mounting from an attached Guardian manifest snapshot.
  ///
  /// In en, this message translates to:
  /// **'Offline Autonomi P2P Manifest Rescue (Gateway Offline)'**
  String get guardianOfflineManifestToggleTitle;

  /// Switch subtitle explaining direct K_rec-sealed manifest mounting into Read-Only Out-of-Band P2P Recovery.
  ///
  /// In en, this message translates to:
  /// **'Mount an attached K_rec-sealed .s3nomi-manifest.v3 directly into Read-Only Out-of-Band P2P Recovery without contacting the s3nomi gateway.'**
  String get guardianOfflineManifestToggleSubtitle;

  /// Dropdown label for choosing one of the locally stored relative Guardian shares to forward.
  ///
  /// In en, this message translates to:
  /// **'Select Held Family Share'**
  String get guardianHelperSelectHeldShareLabel;

  /// Empty-state helper message shown when no held family Guardian shares are stored locally yet.
  ///
  /// In en, this message translates to:
  /// **'No saved family shares yet — pick a .s3nomi-guardian file below or add shares in Settings → Family Shares Held.'**
  String get guardianHelperNoHeldSharesHint;

  /// Button label allowing a helper to pick a one-off .s3nomi-guardian file from disk without saving it.
  ///
  /// In en, this message translates to:
  /// **'Select .s3nomi-guardian File'**
  String get guardianHelperPickOneOffShareButton;

  /// Text field label where a family helper enters the recovering relative's 12-character rescue code.
  ///
  /// In en, this message translates to:
  /// **'Family Member\'s 12-Character Rescue Code'**
  String get guardianHelperPairingCodeLabel;

  /// Example format hint for the recovering relative's 12-character Guardian rescue code.
  ///
  /// In en, this message translates to:
  /// **'K7M4-9R2W-T8X3'**
  String get guardianHelperPairingCodeHint;

  /// Primary action button label verifying the relay SAS and sending an X-Wing sealed Guardian share.
  ///
  /// In en, this message translates to:
  /// **'Verify SAS & Send Encrypted Share'**
  String get guardianHelperSendShareButton;

  /// Success confirmation shown after a helper seals and transmits a Guardian share over the relay.
  ///
  /// In en, this message translates to:
  /// **'Encrypted Guardian share sealed via X-Wing and sent! Zero family vault keys touched this device.'**
  String get guardianHelperShareSentSuccess;

  /// Post-Guardian-recovery banner heading prompting the user if their previous device was stolen.
  ///
  /// In en, this message translates to:
  /// **'Was Your Old Device Stolen?'**
  String get stolenDeviceRotationBannerTitle;

  /// Post-recovery banner body explaining one-click S3 credential deactivation and minting a superseding Guardian set.
  ///
  /// In en, this message translates to:
  /// **'Deactivate your old device\'s S3 credentials on the gateway in one click while keeping your Vault Key intact, then mint a fresh 2-of-3 Family Safety Net to supersede any stolen Fridge Card.'**
  String get stolenDeviceRotationBannerBody;

  /// Action button label triggering gateway S3 key rotation to revoke a stolen device's access.
  ///
  /// In en, this message translates to:
  /// **'Deactivate Old Device Access'**
  String get deactivateStolenDeviceButton;

  /// Follow-up confirmation prompt after revoking old device S3 access advising to mint a superseding safety net.
  ///
  /// In en, this message translates to:
  /// **'Old device S3 access deactivated! Re-seal your local profile if prompted, and mint a fresh 2-of-3 Family Safety Net now to supersede your old cards.'**
  String get stolenDeviceRotatedSupersedePrompt;

  /// Action button label opening the Guardian Setup Wizard to mint a superseding 2-of-3 safety net.
  ///
  /// In en, this message translates to:
  /// **'Mint Fresh 2-of-3 Safety Net'**
  String get mintSupersedingGuardianSetButton;

  /// Settings section heading for configuring the Family Safety Net zero-custody Shamir recovery cards.
  ///
  /// In en, this message translates to:
  /// **'Family Safety Net (Zero-Custody Shamir Recovery)'**
  String get familySafetyNetSectionTitle;

  /// Settings section subtitle describing Shamir capsule splitting across 2-of-3 up to 5 opaque safety cards.
  ///
  /// In en, this message translates to:
  /// **'Split an encrypted recovery capsule across 2-of-3 (Grandparent Preset) or up to 5 cards. No single card reveals your account name, bucket, or keys.'**
  String get familySafetyNetSectionSubtitle;

  /// Settings button label launching the Family Safety Net 2-of-3 Guardian Setup Wizard.
  ///
  /// In en, this message translates to:
  /// **'Set Up Family Safety Net (2-of-3)'**
  String get setUpFamilySafetyNetButton;

  /// Dialog title for the Family Safety Net Shamir share generation wizard.
  ///
  /// In en, this message translates to:
  /// **'Set Up Family Safety Net'**
  String get guardianWizardTitle;

  /// Dropdown label selecting the threshold-of-total Shamir recovery quorum preset.
  ///
  /// In en, this message translates to:
  /// **'Recovery Quorum (Cards Needed of Total Cards)'**
  String get guardianQuorumPresetLabel;

  /// Recommended 2-of-3 Grandparent Preset option label inside the Guardian Setup Wizard quorum selector.
  ///
  /// In en, this message translates to:
  /// **'2-of-3 Cards — Grandparent Preset (Recommended)'**
  String get guardianQuorumPresetGrandparent2of3;

  /// Formatted Shamir recovery quorum option label showing threshold out of total cards.
  ///
  /// In en, this message translates to:
  /// **'{threshold}-of-{total} Cards'**
  String guardianQuorumPresetOption(int threshold, int total);

  /// Wizard switch title opting to embed a K_rec-sealed P2P manifest snapshot inside the Guardian kit.
  ///
  /// In en, this message translates to:
  /// **'Attach Encrypted P2P Manifest Snapshot (.s3nomi-guardian-kit)'**
  String get guardianIncludeManifestToggleTitle;

  /// Wizard switch subtitle explaining that attaching a sealed manifest enables gateway-free Autonomi recovery.
  ///
  /// In en, this message translates to:
  /// **'Seals your current Autonomi DataMap coordinates with a fresh nonce under K_rec so family can recover files directly from Autonomi even if the gateway is offline.'**
  String get guardianIncludeManifestToggleSubtitle;

  /// Primary wizard button label minting the Family Guardian Shamir share set.
  ///
  /// In en, this message translates to:
  /// **'Generate Family Safety Cards'**
  String get guardianMintCardsButton;

  /// Header displaying the newly minted Guardian set identifier badge and quorum configuration.
  ///
  /// In en, this message translates to:
  /// **'Family Safety Net Ready — Set {setBadge} ({threshold}-of-{total})'**
  String guardianMintedSetHeader(String setBadge, int threshold, int total);

  /// Role card title for Guardian Share #1 designated as the printable home Fridge or Binder Safety Card.
  ///
  /// In en, this message translates to:
  /// **'Card #1 — Fridge / Binder Safety Card (Printable 21:1 SVG)'**
  String get guardianShare1FridgeRoleTitle;

  /// Role description for Share #1 reassuring users that printed home cards expose zero account identifiers or keys.
  ///
  /// In en, this message translates to:
  /// **'Print and keep at home. Contains zero readable account names, buckets, or keys — safe from casual visitors.'**
  String get guardianShare1FridgeRoleSubtitle;

  /// Role card title for Guardian Share #2 designated for the primary family helper.
  ///
  /// In en, this message translates to:
  /// **'Card #2 — Primary Family Helper (Grandchild / Relative)'**
  String get guardianShare2PrimaryHelperTitle;

  /// Role card title for Guardian Share #3 designated for a backup helper or estate records.
  ///
  /// In en, this message translates to:
  /// **'Card #3 — Backup Helper / Estate Papers'**
  String get guardianShare3BackupHelperTitle;

  /// Role card title for Guardian Share #4 or #5 assigned to additional family helpers.
  ///
  /// In en, this message translates to:
  /// **'Card #{index} — Additional Family Helper'**
  String guardianShareExtraHelperTitle(int index);

  /// Export button label saving Share #1 as a printable 21:1 Fridge Safety Card SVG sheet.
  ///
  /// In en, this message translates to:
  /// **'Save Printable Fridge Safety Sheet (.svg)'**
  String get guardianExportPrintableFridgeSvgButton;

  /// Switch title in the Guardian setup wizard toggling export of an unbranded plain-matrix SVG sheet.
  ///
  /// In en, this message translates to:
  /// **'Wall Art / Plain Matrix (.svg)'**
  String get guardianPlainMatrixToggleTitle;

  /// Switch subtitle explaining that plain-matrix SVG export removes all text labels, titles, and brand identifiers.
  ///
  /// In en, this message translates to:
  /// **'Exports an unbranded black-on-white QR matrix sheet with no titles, labels, or app identifiers (still scans cleanly inside the app).'**
  String get guardianPlainMatrixToggleSubtitle;

  /// Export button label saving Share #1 as an unbranded black-on-white plain-matrix SVG sheet.
  ///
  /// In en, this message translates to:
  /// **'Save Plain Matrix QR Sheet (.svg)'**
  String get guardianExportPlainMatrixSvgButton;

  /// Export button label saving a numbered Guardian helper card as a .s3nomi-guardian file.
  ///
  /// In en, this message translates to:
  /// **'Export Card #{index} File'**
  String guardianExportHelperShareFileButton(int index);

  /// Preview button label displaying a scannable QR code dialog for a numbered Guardian share card.
  ///
  /// In en, this message translates to:
  /// **'Show Card #{index} QR'**
  String guardianPreviewShareQrButton(int index);

  /// Settings section heading listing opaque Guardian shares held on behalf of family members.
  ///
  /// In en, this message translates to:
  /// **'Family Shares Held for Relatives'**
  String get familySharesHeldSectionTitle;

  /// Settings section subtitle explaining 0600 local storage of opaque relative Guardian shares by nickname and set badge.
  ///
  /// In en, this message translates to:
  /// **'Store opaque .s3nomi-guardian cards for family members in 0600 local storage labeled only by nickname and Set #XXXX.'**
  String get familySharesHeldSectionSubtitle;

  /// Text field label for entering a friendly local nickname when storing a relative's Guardian card.
  ///
  /// In en, this message translates to:
  /// **'Relative Nickname (e.g. Grandma Rose)'**
  String get heldGuardianNicknameLabel;

  /// Action button label importing and saving a relative's .s3nomi-guardian file into local held-shares storage.
  ///
  /// In en, this message translates to:
  /// **'Save Relative\'s .s3nomi-guardian Card'**
  String get importHeldGuardianShareButton;

  /// Subtitle on a held Guardian share list tile showing set badge, share index, and quorum.
  ///
  /// In en, this message translates to:
  /// **'Set {setBadge} • Card #{shareIndex} of {total} ({threshold}-of-{total})'**
  String heldGuardianShareCardSubtitle(
    String setBadge,
    int shareIndex,
    int total,
    int threshold,
  );

  /// Security warning banner shown after writing sensitive local files to a FAT32, exFAT, or non-ACL volume that cannot persist OS user permissions.
  ///
  /// In en, this message translates to:
  /// **'Saved onto a FAT32/exFAT or non-ACL volume that does not enforce OS user permissions. Keep this removable drive physically secured.'**
  String get nonPersistentAclVolumeWarning;

  /// Settings category tab label for theme, color preset, layout, shell, and language.
  ///
  /// In en, this message translates to:
  /// **'Appearance'**
  String get settingsCategoryAppearance;

  /// Settings category tab label for storage quota, upload durability, and bucket versioning.
  ///
  /// In en, this message translates to:
  /// **'Storage'**
  String get settingsCategoryStorage;

  /// Settings category tab label for vault fingerprint, path encryption, privacy proxy, OS roots, and credentials.
  ///
  /// In en, this message translates to:
  /// **'Security'**
  String get settingsCategorySecurity;

  /// Settings category tab label for family safety net, held shares, recovery manifests, and bootstrap seeds.
  ///
  /// In en, this message translates to:
  /// **'Recovery'**
  String get settingsCategoryRecovery;

  /// Settings category tab label for software updates, release attestation, and local diagnostics.
  ///
  /// In en, this message translates to:
  /// **'Diagnostics'**
  String get settingsCategoryDiagnostics;

  /// Connection screen tab label for keyless onboarding, pairing, and saved local vault postures.
  ///
  /// In en, this message translates to:
  /// **'Sign In'**
  String get connectionTabSignIn;

  /// Connection screen tab label for manual S3 gateway credentials and vault passphrase setup.
  ///
  /// In en, this message translates to:
  /// **'Advanced'**
  String get connectionTabAdvanced;

  /// Connection screen tab label for family guardian recovery and offline P2P recovery.
  ///
  /// In en, this message translates to:
  /// **'Recovery'**
  String get connectionTabRecovery;

  /// Connection screen tab label for opening a shared s3nomi link.
  ///
  /// In en, this message translates to:
  /// **'Shared Link'**
  String get connectionTabSharedLink;

  /// Card heading in the Connection Advanced tab for S3 endpoint, tenant, bucket, and access keys.
  ///
  /// In en, this message translates to:
  /// **'Gateway & Credentials'**
  String get advancedGatewayCredentialsTitle;

  /// Card heading in the Connection Advanced tab for master passphrase and path encryption mode.
  ///
  /// In en, this message translates to:
  /// **'Vault Passphrase & Encryption'**
  String get advancedVaultPassphraseTitle;

  /// Button label to import a post-KDF Guardian-recovered claim JSON file without double-deriving the vault key.
  ///
  /// In en, this message translates to:
  /// **'Import Guardian Claim'**
  String get importGuardianClaimButton;

  /// Title of the dialog asking eligible users whether a Fast Mode upload under 18 MB should be committed standalone for immediate link sharing.
  ///
  /// In en, this message translates to:
  /// **'Make this upload shareable?'**
  String get shareableUploadPromptTitle;

  /// Body copy explaining the quota trade-off between immediate standalone shareable upload and standard Fast batched upload.
  ///
  /// In en, this message translates to:
  /// **'Immediate shareable uploads commit standalone at the 18 MB sync quota floor per small file. Standard Fast upload spools and batches normally, and individual files can still be re-uploaded for sharing later from the file menu.'**
  String get shareableUploadPromptMessage;

  /// Toggle label inside the shareable upload prompt letting the user persist their selection.
  ///
  /// In en, this message translates to:
  /// **'Remember my choice'**
  String get shareableUploadRememberChoiceLabel;

  /// Action button choosing immediate standalone shareable upload in the shareable upload prompt.
  ///
  /// In en, this message translates to:
  /// **'Make Shareable'**
  String get shareableUploadMakeShareableButton;

  /// Action button choosing standard Fast Mode batched upload in the shareable upload prompt.
  ///
  /// In en, this message translates to:
  /// **'Standard Upload'**
  String get shareableUploadStandardFastButton;

  /// Settings section heading for choosing default shareable upload behavior for files under 18 MB in Fast Mode.
  ///
  /// In en, this message translates to:
  /// **'Shareable Upload Preference'**
  String get shareableUploadPreferenceSectionTitle;

  /// Settings section description clarifying that Sync Mode and files over 18 MB skip the prompt and upload standalone automatically.
  ///
  /// In en, this message translates to:
  /// **'Choose how Fast Mode handles files under 18 MB when link sharing is enabled for your account. Sync Mode and files over 18 MB are always uploaded shareable.'**
  String get shareableUploadPreferenceSectionSubtitle;

  /// Option label prompting the user before each eligible Fast Mode upload containing small files.
  ///
  /// In en, this message translates to:
  /// **'Ask every time'**
  String get shareableUploadPrefAskLabel;

  /// Option label automatically committing eligible uploads standalone for immediate link sharing.
  ///
  /// In en, this message translates to:
  /// **'Always make shareable'**
  String get shareableUploadPrefAlwaysLabel;

  /// Option label uploading small files in standard Fast Mode without prompting.
  ///
  /// In en, this message translates to:
  /// **'Standard Fast upload'**
  String get shareableUploadPrefNeverLabel;

  /// Confirmation dialog title before re-uploading a non-standalone object as a standalone committed file for sharing.
  ///
  /// In en, this message translates to:
  /// **'Re-upload file for sharing?'**
  String get reuploadForShareDialogTitle;

  /// Confirmation dialog body warning that re-uploading an object standalone for sharing consumes upload quota.
  ///
  /// In en, this message translates to:
  /// **'{fileName} was uploaded in batched or spooled mode and must be re-uploaded as a standalone committed object before a share link can be created. Re-uploading will consume upload quota (estimated at least {estimatedSize}).'**
  String reuploadForShareDialogMessage(String fileName, String estimatedSize);

  /// Primary button confirming standalone re-upload promotion so a share link can be created.
  ///
  /// In en, this message translates to:
  /// **'Re-upload & Share'**
  String get reuploadForShareConfirmButton;

  /// Progress label displayed while re-uploading an object in place as standalone for link sharing.
  ///
  /// In en, this message translates to:
  /// **'Re-uploading {fileName} as standalone…'**
  String reuploadForShareProgressTitle(String fileName);

  /// Error snackbar shown when standalone re-upload promotion fails before opening the share link dialog.
  ///
  /// In en, this message translates to:
  /// **'Failed to re-upload file for sharing: {error}'**
  String reuploadForShareFailedSnackbar(String error);

  /// Heading of the post-QR/paste banner prompting users to seal their imported credentials into .s3nomi-profile.v3 before closing the app.
  ///
  /// In en, this message translates to:
  /// **'Save Encrypted Local Profile Before Continuing'**
  String get initialProfileSealPromptTitle;

  /// Explanation shown inside the initial encrypted local profile seal prompt banner after QR scan or pasted setup token import.
  ///
  /// In en, this message translates to:
  /// **'Set a Local Unlock Passphrase to seal your imported credentials into .s3nomi-profile.v3 on this device so closing s3nomi does not erase them.'**
  String get initialProfileSealPromptDescription;

  /// Primary button that seals .s3nomi-profile.v3 with the entered local unlock passphrase and finishes connecting.
  ///
  /// In en, this message translates to:
  /// **'Seal Local Profile & Continue'**
  String get initialProfileSealConfirmButton;

  /// Secondary opt-out button letting users skip saving .s3nomi-profile.v3 and continue in ephemeral RAM-only mode.
  ///
  /// In en, this message translates to:
  /// **'Continue Without Saving (RAM-Only)'**
  String get initialProfileSealSkipButton;

  /// Primary action button inside the Android Software Updates card that downloads, verifies, and launches the staged APK update.
  ///
  /// In en, this message translates to:
  /// **'Download & Install Verified APK'**
  String get installVerifiedApkUpdateButton;

  /// In-progress button label shown while downloading, verifying 2-of-2 signatures, and staging the Android APK update.
  ///
  /// In en, this message translates to:
  /// **'Verifying & Staging APK…'**
  String get installingVerifiedApkUpdateButton;

  /// Guidance banner displayed when Android package installation permission is not yet granted for in-place verified APK updates.
  ///
  /// In en, this message translates to:
  /// **'Enable \"Install unknown apps\" for s3nomi in Android Settings to install verified updates in place.'**
  String get apkUpdatePermissionRequiredNotice;

  /// Status notice displayed after a verified Android APK update is staged and handed off to the system package installer prompt.
  ///
  /// In en, this message translates to:
  /// **'Verified update {version} staged. Confirm the Android system prompt to finish updating.'**
  String apkUpdatePromptLaunchedNotice(String version);

  /// Status notice displayed when the user cancels the Android system package update confirmation dialog.
  ///
  /// In en, this message translates to:
  /// **'Android update installation was cancelled.'**
  String get apkUpdateInstallCancelledNotice;

  /// Error banner displayed when staging or installing an Android APK update fails, including redacted diagnostic details.
  ///
  /// In en, this message translates to:
  /// **'Android update installer failed: {details}'**
  String apkUpdateInstallFailedBanner(String details);

  /// Placeholder hint for setup token and recovery payload text inputs without exposing file extensions.
  ///
  /// In en, this message translates to:
  /// **'Paste setup token or recovery payload'**
  String get onboardingTokenInputHint;

  /// Security disclosure warning that complete recovery kit files contain unencrypted vault keys directly on disk.
  ///
  /// In en, this message translates to:
  /// **'This Recovery Kit file stores your unencrypted vault key directly on disk. Anyone with this file can unlock your vault without a passphrase—keep it offline or encrypted, and do not mix it with Passphrase Setup on the same vault.'**
  String get recoveryKitPlaintextKeyNotice;

  /// Heading for the inline passphrase prompt shown after importing connection details for an existing passphrase vault.
  ///
  /// In en, this message translates to:
  /// **'Enter Vault Passphrase'**
  String get connVaultPassphraseSetupTitle;

  /// Heading for the inline passphrase setup prompt shown after importing connection details for an empty vault.
  ///
  /// In en, this message translates to:
  /// **'Create Vault Passphrase'**
  String get connVaultPassphraseSetupNewTitle;

  /// Summary copy explaining imported connection details and prompting for the existing vault passphrase.
  ///
  /// In en, this message translates to:
  /// **'Connection details imported for {bucket} ({endpoint}). Enter your Vault Passphrase to unlock this existing vault.'**
  String connVaultPassphraseSetupBody(String bucket, String endpoint);

  /// Summary copy explaining imported connection details for an empty vault requiring a new confirmed passphrase.
  ///
  /// In en, this message translates to:
  /// **'Connection details imported for {bucket} ({endpoint}). This vault is empty—choose a strong Vault Passphrase and confirm it to initialize your vault.'**
  String connVaultPassphraseSetupNewBody(String bucket, String endpoint);

  /// Progress text shown while checking whether an imported connection vault already has a canary.
  ///
  /// In en, this message translates to:
  /// **'Checking whether this vault is new or already initialized...'**
  String get connVaultPassphraseProbingLabel;

  /// Notice shown when probing the imported connection vault fails offline before the user submits.
  ///
  /// In en, this message translates to:
  /// **'Could not check vault status right now. Enter your Vault Passphrase and we will check when connecting.'**
  String get connVaultPassphraseProbeOfflineNotice;

  /// Primary action button to initialize a brand-new empty vault with the chosen passphrase and connect.
  ///
  /// In en, this message translates to:
  /// **'Initialize & Unlock Vault'**
  String get connVaultInitializeSubmitButton;

  /// Primary action button to unlock an existing passphrase-protected vault after importing connection details.
  ///
  /// In en, this message translates to:
  /// **'Unlock Vault'**
  String get connVaultUnlockSubmitButton;

  /// Secondary button to leave the inline vault passphrase prompt and return to onboarding options.
  ///
  /// In en, this message translates to:
  /// **'Cancel / Change Account'**
  String get connVaultCancelButton;

  /// Confirmation dialog heading shown before permanently wiping the local sealed profile.
  ///
  /// In en, this message translates to:
  /// **'Wipe Local Sealed Profile?'**
  String get wipeSealedProfileDialogTitle;

  /// Warning body explaining permanent local deletion and sign-in requirements after wiping .s3nomi-profile.v3.
  ///
  /// In en, this message translates to:
  /// **'This permanently overwrites and deletes the local sealed profile (.s3nomi-profile.v3) from this device. Your remote vault data is untouched, but you will need your Vault Passphrase and S3 connection details (or your Complete Recovery Kit / 2-of-3 Family Guardian cards) to sign back in.'**
  String get wipeSealedProfileDialogBody;

  /// Safe cancel button label inside the wipe local sealed profile confirmation dialog.
  ///
  /// In en, this message translates to:
  /// **'Cancel'**
  String get wipeSealedProfileCancelButton;

  /// Destructive confirmation button label that executes wiping the local sealed profile.
  ///
  /// In en, this message translates to:
  /// **'Wipe Local Profile'**
  String get wipeSealedProfileConfirmButton;

  /// Positive acknowledgement shown when an existing local sealed profile is securely deleted and verified absent.
  ///
  /// In en, this message translates to:
  /// **'Local sealed profile (.s3nomi-profile.v3) securely wiped and removed from this device.'**
  String get wipeSealedProfileSuccessMessage;

  /// Acknowledgement shown when wiping completes as a no-op because no local sealed profile existed.
  ///
  /// In en, this message translates to:
  /// **'No local sealed profile was present on this device — local storage is already clean.'**
  String get wipeSealedProfileAlreadyCleanMessage;

  /// Error acknowledgement shown when wiping or verifying removal of the local sealed profile fails.
  ///
  /// In en, this message translates to:
  /// **'Failed to wipe local sealed profile: {details}'**
  String wipeSealedProfileFailedMessage(String details);

  /// Confirmation dialog heading shown before enabling Ciphertext Mode in offline recovery.
  ///
  /// In en, this message translates to:
  /// **'Enable Ciphertext Mode?'**
  String get offlineCiphertextModeDialogTitle;

  /// Warning body explaining that Ciphertext Mode skips decryption and renders encrypted vault files unreadable inside the app.
  ///
  /// In en, this message translates to:
  /// **'Ciphertext Mode skips decryption and will make encrypted vault files unreadable within the app. Files can only be downloaded as raw encrypted ciphertext, and encrypted .s3nomi-manifest.v3 manifests cannot be opened without unlocking keys—only unencrypted .ndjson coordinate manifests work in Ciphertext Mode.'**
  String get offlineCiphertextModeDialogBody;

  /// Safe cancel button label keeping offline recovery decryption enabled instead of entering Ciphertext Mode.
  ///
  /// In en, this message translates to:
  /// **'Keep Decryption On'**
  String get offlineCiphertextModeCancelButton;

  /// Warning confirmation button label enabling Ciphertext Mode in offline recovery.
  ///
  /// In en, this message translates to:
  /// **'Enable Ciphertext Mode'**
  String get offlineCiphertextModeConfirmButton;

  /// Subtle summary badge shown on the offline recovery card when local saved recovery artifacts are detected.
  ///
  /// In en, this message translates to:
  /// **'Saved recovery files found on this device'**
  String get offlineAutodetectedCardBadge;

  /// Heading for the quick offline recovery view displayed when local saved recovery files are detected.
  ///
  /// In en, this message translates to:
  /// **'Saved Recovery Files Detected'**
  String get offlineAutodetectedTitle;

  /// Explanation copy offering quick offline recovery with detected local files or switching to Advanced Recovery.
  ///
  /// In en, this message translates to:
  /// **'We found recovery file(s) saved on this device. Use them for quick offline recovery, or switch to Advanced Recovery to pick files manually.'**
  String get offlineAutodetectedBody;

  /// Section heading above the detected local manifest file selector in quick offline recovery.
  ///
  /// In en, this message translates to:
  /// **'Detected Manifest'**
  String get offlineAutodetectedManifestSection;

  /// Section heading above the detected recovery kit or local sealed profile unlock source.
  ///
  /// In en, this message translates to:
  /// **'Detected Unlock Key'**
  String get offlineAutodetectedCredentialSection;

  /// Display label indicating that the device's local sealed profile will be used to unlock the detected manifest.
  ///
  /// In en, this message translates to:
  /// **'Local Sealed Profile (.s3nomi-profile.v3)'**
  String get offlineAutodetectedSealedProfileLabel;

  /// Primary action button mounting offline recovery directly from autodetected local files.
  ///
  /// In en, this message translates to:
  /// **'Use Detected Files'**
  String get offlineAutodetectedUseFilesButton;

  /// Secondary button switching from quick autodetected offline recovery to the full manual recovery form.
  ///
  /// In en, this message translates to:
  /// **'Advanced Recovery'**
  String get offlineAutodetectedAdvancedButton;

  /// Link button at the top of Advanced Recovery allowing users to return to detected local recovery files.
  ///
  /// In en, this message translates to:
  /// **'Use Detected Local Files'**
  String get offlineAutodetectedBackButton;

  /// Instruction text shown inside the native live camera QR scanner viewfinder overlay.
  ///
  /// In en, this message translates to:
  /// **'Align QR code inside frame'**
  String get qrScannerAlignPrompt;

  /// Accessibility label announced for the Cancel button inside the native live camera QR scanner.
  ///
  /// In en, this message translates to:
  /// **'Cancel QR scan'**
  String get qrScannerCancelSemantic;

  /// Button label shown on the native QR scanner torch toggle when the camera flash is currently off.
  ///
  /// In en, this message translates to:
  /// **'Flash Off'**
  String get qrScannerFlashOffLabel;

  /// Button label shown on the native QR scanner torch toggle when the camera flash is currently on.
  ///
  /// In en, this message translates to:
  /// **'Flash On'**
  String get qrScannerFlashOnLabel;

  /// Accessibility label announced for the native QR scanner torch button when flash is currently off.
  ///
  /// In en, this message translates to:
  /// **'Turn flash on'**
  String get qrScannerTurnFlashOnSemantic;

  /// Accessibility label announced for the native QR scanner torch button when flash is currently on.
  ///
  /// In en, this message translates to:
  /// **'Turn flash off'**
  String get qrScannerTurnFlashOffSemantic;

  /// Label on the passphrase setup card toggle selecting persistent local sealed profile storage.
  ///
  /// In en, this message translates to:
  /// **'Save Profile'**
  String get connSaveProfileSwitchTitle;

  /// Helper text under the passphrase setup toggle when Save Profile is enabled.
  ///
  /// In en, this message translates to:
  /// **'Encrypts and saves a local sealed profile (.s3nomi-profile.v3) on this device under your vault passphrase.'**
  String get connSaveProfileSwitchSubtitle;

  /// Helper text under the passphrase setup toggle when Ephemeral RAM-only mode is selected.
  ///
  /// In en, this message translates to:
  /// **'Ephemeral (RAM only): No local profile is saved. Keys and credentials are wiped when locked or closed.'**
  String get connEphemeralModeActiveSubtitle;

  /// Confirmation dialog title shown when toggling passphrase setup from Save Profile to Ephemeral mode.
  ///
  /// In en, this message translates to:
  /// **'Switch to Ephemeral Mode?'**
  String get connEphemeralWarnDialogTitle;

  /// Confirmation dialog body warning that Ephemeral mode skips saving a local sealed profile to disk.
  ///
  /// In en, this message translates to:
  /// **'No local profile will be saved on this device. Your credentials and vault key stay in RAM only and are wiped when the app locks or closes. Next time, you will need your Setup QR or Setup Token (or S3 credentials) and your Vault Passphrase to sign back in.'**
  String get connEphemeralWarnDialogBody;

  /// Cancel button in the Ephemeral mode warning dialog that preserves Save Profile.
  ///
  /// In en, this message translates to:
  /// **'Keep Save Profile'**
  String get connEphemeralWarnCancelButton;

  /// Confirm button in the Ephemeral mode warning dialog that enables RAM-only sign-in.
  ///
  /// In en, this message translates to:
  /// **'Use Ephemeral Mode'**
  String get connEphemeralWarnConfirmButton;

  /// Header title shown on the Connection view while a server or offline manifest recovery session is unlocked.
  ///
  /// In en, this message translates to:
  /// **'Active Vault Session'**
  String get activeVaultSessionTitle;

  /// Subtitle explaining local profile sealing and exit controls during an active offline manifest recovery session.
  ///
  /// In en, this message translates to:
  /// **'Offline manifest recovery is active. You can seal a local profile for faster future unlocks or exit recovery.'**
  String get activeManifestRecoverySessionSubtitle;

  /// Heading of the persistent non-dismissible scheduled Zulu maintenance banner shown on Connection and Bucket Explorer views.
  ///
  /// In en, this message translates to:
  /// **'Scheduled Maintenance'**
  String get scheduledMaintenanceBannerTitle;

  /// Displays the scheduled gateway downtime start and end timestamps in UTC Zulu ISO-8601 format.
  ///
  /// In en, this message translates to:
  /// **'Scheduled window (UTC/Zulu): {startsAtZulu} – {endsAtZulu}'**
  String scheduledMaintenanceWindowRange(
    String startsAtZulu,
    String endsAtZulu,
  );

  /// Mandatory reminder inside the scheduled maintenance banner urging users to export and store offline manifest backups.
  ///
  /// In en, this message translates to:
  /// **'Back up your bucket coordinate manifests (.s3nomi-manifest.v3 / .ndjson) in a safe offline place so your files remain recoverable from Autonomi P2P while the gateway is offline.'**
  String get scheduledMaintenanceBackupReminder;

  /// Explains why the scheduled maintenance banner has no dismiss button until explicit server all_clear.
  ///
  /// In en, this message translates to:
  /// **'This notice remains visible until the server confirms all clear.'**
  String get scheduledMaintenancePersistentNote;

  /// Call-to-action button label on the unlocked scheduled maintenance banner that exports the active bucket recovery manifest.
  ///
  /// In en, this message translates to:
  /// **'Back Up Manifest'**
  String get scheduledMaintenanceBackupManifestButton;

  /// Accessibility label announced for the persistent scheduled maintenance banner.
  ///
  /// In en, this message translates to:
  /// **'Scheduled maintenance alert, {startsAtZulu} to {endsAtZulu} UTC/Zulu. Back up your bucket manifests safely offline. Active until the server confirms all clear.'**
  String scheduledMaintenanceBannerSemanticLabel(
    String startsAtZulu,
    String endsAtZulu,
  );

  /// Section header in Settings for the active bucket's DataMap encryption posture.
  ///
  /// In en, this message translates to:
  /// **'Bucket DataMap Encryption'**
  String get datamapEncryptionSectionTitle;

  /// Posture title indicating object DataMaps are sealed locally to the tenant's X25519 + ML-KEM-768 key.
  ///
  /// In en, this message translates to:
  /// **'Hybrid-PQ Client-Sealed (s3dm1:)'**
  String get datamapEncryptionTenantSealedTitle;

  /// Explanation of client-sealed s3dm1: DataMaps in Settings.
  ///
  /// In en, this message translates to:
  /// **'Object DataMaps are sealed locally to your X25519 + ML-KEM-768 tenant key. The gateway cannot read committed DataMaps at rest or during proxy reads.'**
  String get datamapEncryptionTenantSealedSubtitle;

  /// Displays the short public key fingerprint for the tenant's DataMap sealing key.
  ///
  /// In en, this message translates to:
  /// **'DataMap key fingerprint: {fingerprint}'**
  String datamapEncryptionFingerprintLabel(String fingerprint);

  /// Posture title indicating object DataMaps remain unsealed on the gateway for external S3 clients.
  ///
  /// In en, this message translates to:
  /// **'Gateway Interop Mode (Unsealed)'**
  String get datamapEncryptionGatewayInteropTitle;

  /// Explanation of gateway-interop DataMap policy in Settings.
  ///
  /// In en, this message translates to:
  /// **'DataMaps remain unsealed on the gateway so external S3 clients (rclone, restic, kopia) can read committed objects via GetObject. Payload bytes stay client-side encrypted.'**
  String get datamapEncryptionGatewayInteropSubtitle;

  /// Helper message shown when a keyed vault bucket has no cached DataMap encryption policy yet.
  ///
  /// In en, this message translates to:
  /// **'Bucket DataMap policy has not been synced yet. Keyed vault uploads auto-register Hybrid-PQ client sealing (s3dm1:).'**
  String get datamapEncryptionUnconfiguredSubtitle;

  /// Helper message shown when the vault is locked and no DataMap encryption key is active.
  ///
  /// In en, this message translates to:
  /// **'Unlock your vault passphrase or recovery kit to activate Hybrid-PQ client-sealed DataMaps (s3dm1:).'**
  String get datamapEncryptionUnkeyedSubtitle;
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  Future<AppLocalizations> load(Locale locale) {
    return SynchronousFuture<AppLocalizations>(lookupAppLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) => <String>[
    'ar',
    'en',
    'es',
    'hi',
    'ru',
    'zh',
  ].contains(locale.languageCode);

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

AppLocalizations lookupAppLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'ar':
      return AppLocalizationsAr();
    case 'en':
      return AppLocalizationsEn();
    case 'es':
      return AppLocalizationsEs();
    case 'hi':
      return AppLocalizationsHi();
    case 'ru':
      return AppLocalizationsRu();
    case 'zh':
      return AppLocalizationsZh();
  }

  throw FlutterError(
    'AppLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
