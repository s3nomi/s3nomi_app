// ignore_for_file: deprecated_member_use

// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class AppLocalizationsEn extends AppLocalizations {
  AppLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get appTitle => 's3nomi Zero-Knowledge Client';

  @override
  String get appBarTitle => 's3nomi';

  @override
  String get componentDisplayNoticeTitle => 'Component Display Notice';

  @override
  String get componentErrorSemanticLabel =>
      'Application error encountered. The component recovered safely.';

  @override
  String get devnetStatusSemantic => 'Autonomi Devnet status: Active';

  @override
  String get devnetActiveBadge => 'Autonomi Devnet Active';

  @override
  String get devnetActiveShortBadge => 'Devnet Active';

  @override
  String get settingsTooltip => 'Settings & Appearance';

  @override
  String get desktopNavRailSemantic => 'Desktop navigation rail';

  @override
  String get navConnectionShort => 'Connection';

  @override
  String get navConnectionVault => 'Connection & Vault';

  @override
  String get navVaultShort => 'Vault';

  @override
  String get navBucketsShort => 'Buckets';

  @override
  String get navStorageShort => 'Storage';

  @override
  String get navStorageExplorer => 'Storage Explorer';

  @override
  String navigatedToAnnouncement(String destination) {
    return 'Navigated to $destination';
  }

  @override
  String switchedToBucketAnnouncement(String bucket) {
    return 'Switched to bucket $bucket';
  }

  @override
  String get addNewBucketTooltip => 'Add new bucket';

  @override
  String deleteBucketTooltip(String bucket) {
    return 'Delete bucket $bucket';
  }

  @override
  String get addStorageBucketTitle => 'Add Storage Bucket';

  @override
  String get lazyBucketProvisioningHint =>
      'Buckets are provisioned lazily on s3nomi upon the first object upload.';

  @override
  String get bucketNameLabel => 'Bucket Name';

  @override
  String get bucketNameHint => 'e.g. archive-vault';

  @override
  String get cancelUpper => 'CANCEL';

  @override
  String get addUpper => 'ADD';

  @override
  String get deleteUpper => 'DELETE';

  @override
  String bucketAlreadyExistsError(String bucket) {
    return 'Bucket \"$bucket\" already exists';
  }

  @override
  String bucketAddedSnackbar(String bucket) {
    return 'Bucket \"$bucket\" added';
  }

  @override
  String bucketAddedAnnouncement(String bucket) {
    return 'Bucket $bucket added';
  }

  @override
  String deleteBucketTitle(String bucket) {
    return 'Delete Bucket $bucket?';
  }

  @override
  String deleteBucketConfirmMessage(String bucket) {
    return 'Are you sure you want to delete bucket \"$bucket\" and all its objects?';
  }

  @override
  String bucketDeletedSnackbar(String bucket) {
    return 'Bucket \"$bucket\" deleted';
  }

  @override
  String bucketDeletedAnnouncement(String bucket) {
    return 'Bucket $bucket deleted';
  }

  @override
  String bucketDeleteGatewayFailedSnackbar(String bucket) {
    return 'Failed to delete bucket \"$bucket\" on gateway';
  }

  @override
  String bucketDeleteGatewayFailedAnnouncement(String bucket) {
    return 'Failed to delete bucket $bucket on gateway';
  }

  @override
  String bucketDeleteFailedWithReasonSnackbar(String bucket, String error) {
    return 'Failed to delete bucket \"$bucket\": $error';
  }

  @override
  String bucketDeleteFailedWithReasonAnnouncement(String bucket, String error) {
    return 'Failed to delete bucket $bucket: $error';
  }

  @override
  String get dismissSettingsBarrierLabel => 'Dismiss Settings';

  @override
  String get settingsAndAppearanceTitle => 'Settings & Appearance';

  @override
  String get startingLocalServerAnnouncement =>
      'Starting local s3nomi daemon, setting up user and vault...';

  @override
  String localServerSetupSuccessStatus(
    String message,
    String tenant,
    String bucket,
  ) {
    return '$message. User \"$tenant\" and vault \"$bucket\" setup complete. Live details prepopulated.';
  }

  @override
  String localServerSetupSuccessAnnouncement(
    String tenant,
    String bucket,
    String endpoint,
  ) {
    return 'User $tenant and vault $bucket set up on $endpoint. Form details prepopulated.';
  }

  @override
  String startLocalServerFailed(String error) {
    return 'Failed to start local s3nomi server: $error';
  }

  @override
  String invalidEndpointConfig(String error) {
    return 'Invalid endpoint configuration: $error';
  }

  @override
  String invalidBucketConfig(String error) {
    return 'Invalid bucket configuration: $error';
  }

  @override
  String invalidTenantConfig(String error) {
    return 'Invalid tenant configuration: $error';
  }

  @override
  String get missingAwsCredentialsError =>
      'Connection failed: AWS Access Key ID and Secret Access Key are required.';

  @override
  String get missingPassphraseError =>
      'Vault passphrase is required for zero-knowledge encryption/decryption.';

  @override
  String connectingToGatewayAnnouncement(String endpoint) {
    return 'Connecting to s3nomi gateway at $endpoint...';
  }

  @override
  String gatewayErrorStatus(String message) {
    return 'Gateway error: $message';
  }

  @override
  String connectionFailedStatus(String error) {
    return 'Connection failed: $error';
  }

  @override
  String get zeroKnowledgeShieldIconSemantic => 'Zero-knowledge shield icon';

  @override
  String get connectionHeaderTitle => 's3nomi Zero-Knowledge Vault';

  @override
  String get connectionHeaderSubtitle =>
      'Decentralized Autonomi Gateway Client & Client-Side Encryption';

  @override
  String get endpointUrlSemantic => 's3nomi Gateway Endpoint URL input';

  @override
  String get endpointUrlLabel => 's3nomi Gateway Endpoint URL';

  @override
  String get insecureEndpointWarning =>
      'Remote cleartext HTTP endpoint blocked. Use HTTPS (or loopback http://127.0.0.1, http://[::1], or http://localhost) to protect credentials.';

  @override
  String get insecureEndpointRejectedError =>
      'Connection blocked: Gateway endpoint is not secure (HTTPS or loopback required to prevent cleartext credential exposure).';

  @override
  String get tenantIdSemantic => 'Tenant identifier input';

  @override
  String get tenantIdLabel => 'Tenant ID';

  @override
  String get defaultBucketSemantic => 'Default bucket name input';

  @override
  String get defaultBucketLabel => 'Default Bucket';

  @override
  String get awsAccessKeySemantic => 'AWS Access Key ID input';

  @override
  String get awsAccessKeyLabel => 'AWS Access Key ID';

  @override
  String get awsSecretKeySemantic => 'AWS Secret Access Key input';

  @override
  String get awsSecretKeyLabel => 'AWS Secret Access Key';

  @override
  String get masterPassphraseSemantic =>
      'Client-Side Master Passphrase input for zero-knowledge encryption';

  @override
  String get masterPassphraseLabel =>
      'Client-Side Master Passphrase (Zero-Knowledge)';

  @override
  String get masterPassphraseHelper =>
      'Used for in-memory ChaCha20-Poly1305 encryption before upload';

  @override
  String get passphraseStrengthWeak => 'Weak Passphrase';

  @override
  String get passphraseStrengthFair => 'Fair Protection';

  @override
  String get passphraseStrengthGood => 'Good Protection';

  @override
  String get passphraseStrengthStrong => 'Strong Zero-Knowledge Vault';

  @override
  String get startingLocalServerSemantic =>
      'Starting local s3nomi server and setting up user in progress';

  @override
  String get startLocalServerSemantic =>
      'Start Local s3nomi Server, setup user and vault, and prepopulate form';

  @override
  String get startingLocalServerButton =>
      'Setting Up User & Starting Dev Sandbox...';

  @override
  String get startLocalServerButton =>
      'Start Local s3nomi Server (Dev Sandbox)';

  @override
  String get connectingToGatewaySemantic => 'Connecting to gateway in progress';

  @override
  String get connectToGatewaySemantic => 'Connect to s3nomi Gateway';

  @override
  String get connectToGatewayButton => 'Connect to Gateway';

  @override
  String gatewayConnectionStatusSemantic(String message) {
    return 'Gateway connection status: $message';
  }

  @override
  String switchedDesignSystemAnnouncement(String system, String activeShell) {
    return 'Switched design system to $system (active shell: $activeShell)';
  }

  @override
  String themeModeChangedAnnouncement(String mode) {
    return 'Theme mode changed to $mode';
  }

  @override
  String appliedPresetThemeAnnouncement(String name, String wcagRating) {
    return 'Applied preset theme $name. Compliance: $wcagRating';
  }

  @override
  String screenLayoutUpdatedAnnouncement(String pref) {
    return 'Screen layout preference updated to $pref';
  }

  @override
  String get closeSettingsSemantic => 'Close settings';

  @override
  String get settingsSubtitle =>
      'Customize design systems, accessibility preset themes, dark mode, and responsive layout behavior.';

  @override
  String detectedPlatformBanner(String platform, String activeShell) {
    return 'Detected Platform: $platform | Active Shell: $activeShell';
  }

  @override
  String get themeBrightnessModeTitle => 'Theme Brightness Mode';

  @override
  String get themeModeSystem => 'System (Auto)';

  @override
  String get themeModeLight => 'Light Mode';

  @override
  String get themeModeDark => 'Dark Mode';

  @override
  String get accessibleColorPresetsTitle =>
      'Accessible Color Presets (WCAG AAA)';

  @override
  String get screenLayoutModeTitle => 'Screen Layout Mode';

  @override
  String get layoutPrefAutoTitle =>
      'Auto Responsive (Adaptive Breakpoint 800 dp)';

  @override
  String get layoutPrefAutoSubtitle =>
      'Switches between navigation rail and compact navigation automatically';

  @override
  String get layoutPrefDesktopTitle =>
      'Dedicated Fullscreen Desktop / Tablet Mode';

  @override
  String get layoutPrefDesktopSubtitle =>
      'Spacious side navigation rail and split data views';

  @override
  String get layoutPrefCompactTitle =>
      'Compact Small Screen (Window / Phone) Mode';

  @override
  String get layoutPrefCompactSubtitle =>
      'Thumb-friendly bottom navigation bar and single column cards';

  @override
  String get designSystemShellTitle => 'Design System Shell';

  @override
  String get designSystemAutoTitle => 'System Default (Auto)';

  @override
  String designSystemAutoSubtitle(String osName, String resolvedName) {
    return 'Matches host OS ($osName -> $resolvedName)';
  }

  @override
  String get designSystemMaterialTitle => 'Material 3 (Android / Linux / BSD)';

  @override
  String get designSystemMaterialSubtitle =>
      'Google Material Design 3 design system with adaptive components';

  @override
  String get designSystemCupertinoTitle => 'Cupertino (macOS / iOS)';

  @override
  String get designSystemCupertinoSubtitle =>
      'Apple human interface guidelines styling and navigation';

  @override
  String get designSystemFluentTitle => 'Fluent UI (Windows)';

  @override
  String get designSystemFluentSubtitle =>
      'Microsoft Windows 11 Fluent Design System styling and mica effects';

  @override
  String get selectedState => 'Selected';

  @override
  String get notSelectedState => 'Not selected';

  @override
  String themeModeOptionSemantic(String label, String selectionState) {
    return '$label theme mode. $selectionState';
  }

  @override
  String presetOptionSemantic(
    String name,
    String description,
    String wcagRating,
    String selectionState,
  ) {
    return '$name. $description. Compliance: $wcagRating. $selectionState';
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
  String get defaultTenantName => 'Default Tenant';

  @override
  String monthlyQuotaSemanticsPart(String used, String total) {
    return ', monthly quota $used used out of $total';
  }

  @override
  String pendingUploadsSemanticsPart(String count) {
    return ', $count pending spool uploads';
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
    return 'Tenant storage quota for $tenantName: $used used out of $total ($percent percent)$monthlyPart$pendingPart';
  }

  @override
  String tenantStorageQuotaTitle(String tenantName) {
    return 'Tenant Storage Quota ($tenantName)';
  }

  @override
  String get storageQuotaProgressBarSemantic =>
      'Storage quota usage progress bar';

  @override
  String monthlyQuotaLabel(String used, String total) {
    return 'Monthly: $used / $total';
  }

  @override
  String pendingSpoolUploadsLabel(String count) {
    return 'Pending Spool Uploads: $count';
  }

  @override
  String get returningToBucketExplorerAnnouncement =>
      'Returning to bucket explorer';

  @override
  String get backToBucketExplorerSemantic => 'Back to bucket explorer view';

  @override
  String get backToBucketExplorerTooltip => 'Back to bucket explorer';

  @override
  String get durabilityInspectorTitle => 'Durability Inspector';

  @override
  String get noObjectSelectedCardSemantic =>
      'No object selected for durability inspection card';

  @override
  String get noObjectSelectedTitle => 'No Object Selected';

  @override
  String get noObjectSelectedDescription =>
      'Select an encrypted object from the Storage Explorer to inspect its live Autonomi decentralized coordinates, datamap address, and chunk offsets.';

  @override
  String get returnToStorageExplorerButton => 'Return to Storage Explorer';

  @override
  String get datamapPendingSpooled => 'Pending (Spooled in Local Gateway)';

  @override
  String get datamapPendingIngestion => 'Pending chunk ingestion';

  @override
  String durabilityInspectorObjectTitle(String key) {
    return 'Durability Inspector: $key';
  }

  @override
  String durabilityCoordinatesCardSemantic(String key) {
    return 'Autonomi decentralized coordinates and durability verification card for object $key';
  }

  @override
  String get autonomiCoordinatesHeader => 'Autonomi Decentralized Coordinates';

  @override
  String get datamapRootHashLabel => 'DataMap Root Hash (x-amz-meta-datamap):';

  @override
  String get spoolBatchOffsetLabel =>
      'Spool Batch Offset (x-amz-meta-batch-offset):';

  @override
  String get constituentFileLengthLabel =>
      'Constituent File Length (x-amz-meta-file-length):';

  @override
  String bytesCountValue(String count) {
    return '$count bytes';
  }

  @override
  String get swarmVerifiedSemantic =>
      'Verification status: Object chunks dispersed across Autonomi P2P Swarm with 25 nodes verified.';

  @override
  String get swarmVerifiedBanner =>
      'Object chunks dispersed across Autonomi P2P Swarm (25 nodes verified).';

  @override
  String get swarmPendingSemantic =>
      'Verification status: Object spooled in local gateway cache awaiting Autonomi P2P Swarm commit.';

  @override
  String get swarmPendingBanner =>
      'Object spooled in local gateway cache — awaiting Autonomi P2P Swarm commit.';

  @override
  String get randomPayloadPlaceholder =>
      '[4096 bytes pseudo-random CSPRNG binary stream]';

  @override
  String get generatedRandomPayloadAnnouncement =>
      'Generated 4096 bytes pseudo-random CSPRNG binary stream and sealed in S3N v3 envelope. Ready for upload.';

  @override
  String failedGenerateRandomBytesError(String error) {
    return 'Failed to generate random bytes: $error';
  }

  @override
  String fileNotFoundError(String filePath) {
    return 'File not found: $filePath';
  }

  @override
  String zeroCopyFileLoadedPlaceholder(int len, String fileName) {
    return '[Zero-Copy File loaded: $len bytes from $fileName]';
  }

  @override
  String loadedFileAnnouncement(String fileName, int len, String hashPrefix) {
    return 'Loaded file $fileName with $len bytes. BLAKE3: $hashPrefix';
  }

  @override
  String loadedFileSnackbar(String fileName, int len) {
    return 'Loaded $fileName ($len bytes) via Zero-Copy Handle';
  }

  @override
  String errorReadingFile(String error) {
    return 'Error reading file: $error';
  }

  @override
  String get payloadEncryptedAnnouncement =>
      'Payload encrypted with ChaCha20-Poly1305 S3N v3 envelope using fresh CSPRNG nonce. Ready for upload.';

  @override
  String encryptionErrorSnackbar(String error) {
    return 'Encryption error: $error';
  }

  @override
  String createdOpaqueChunkInfo(String prefix) {
    return 'Created 256B opaque chunk (BLAKE3: $prefix...)';
  }

  @override
  String chunkSlicingError(String error) {
    return 'Chunk slicing error: $error';
  }

  @override
  String invalidObjectKeySnackbar(String error) {
    return 'Invalid object key: $error';
  }

  @override
  String uploadPreparationFailedSnackbar(String error) {
    return 'Upload preparation failed: $error';
  }

  @override
  String uploadObjectToBucketTitle(String bucket) {
    return 'Upload Object to $bucket';
  }

  @override
  String get closeUploadDialogSemantic => 'Close upload dialog';

  @override
  String get closeDialogTooltip => 'Close dialog';

  @override
  String get objectKeyNameSemantic => 'S3 object key name input';

  @override
  String get objectKeyNameLabel => 'S3 Object Key Name';

  @override
  String get objectKeyMetadataWarningHelper =>
      'Object keys/paths (filenames) and bucket names are visible in cleartext to the S3 gateway — avoid sensitive PII/PHI in filenames.';

  @override
  String get payloadStudioSamplePlaintext =>
      'This is plaintext company data that must never be sent in the clear.';

  @override
  String get payloadDataSemantic => 'Payload data and text input';

  @override
  String get payloadDataLabel => 'Payload Data / Text';

  @override
  String get clearExternalPayloadTooltip =>
      'Clear loaded payload and edit text';

  @override
  String get loadLocalFileSemantic => 'Load local file from disk path';

  @override
  String get loadLocalFileActionSemantic => 'Load file from typed local path';

  @override
  String get localFilePathLabel => 'Local File Path (optional)';

  @override
  String get localFilePathHint => '/path/to/local/file.bin';

  @override
  String get loadFileButton => 'Load File';

  @override
  String get browseFileButton => 'Browse File...';

  @override
  String get browseLocalFileSemantic =>
      'Browse device files to load into Payload Studio';

  @override
  String get browseLocalFileDialogTitle =>
      'Select File for Payload Studio (max 64 MB)';

  @override
  String payloadStudioFileTooLargeError(
    String fileName,
    int sizeMb,
    int maxMb,
  ) {
    return 'File \"$fileName\" ($sizeMb MB) exceeds the $maxMb MB Payload Studio in-memory limit. Use Upload File(s) in Storage Explorer for streaming uploads up to 80 GB.';
  }

  @override
  String get encryptInRustSemantic =>
      'Encrypt payload in Rust using ChaCha20-Poly1305';

  @override
  String get encryptInRustButton => 'Encrypt in Rust (ChaCha20-Poly1305)';

  @override
  String get generateRandomBinarySemantic =>
      'Generate 4096 bytes pseudo-random CSPRNG binary stream';

  @override
  String get generateRandomBinaryButton => 'Generate 4KB Binary';

  @override
  String get sliceOpaqueChunkSemantic =>
      'Slice 256-byte opaque chunk in Rust linear memory';

  @override
  String get sliceOpaqueChunkButton => 'Slice Opaque Chunk';

  @override
  String payloadBlake3HashSemantic(String hash) {
    return 'Payload BLAKE3 hash: $hash';
  }

  @override
  String blake3HashLabel(String hash) {
    return 'BLAKE3 Hash: $hash';
  }

  @override
  String get cancelUploadSemantic => 'Cancel upload';

  @override
  String get cancelButton => 'Cancel';

  @override
  String get commitUploadSemantic => 'Commit upload to s3nomi gateway';

  @override
  String get commitUploadButton => 'Commit Upload to s3nomi';

  @override
  String get upToParentFolderTooltip => 'Up to parent folder';

  @override
  String get navigateToParentFolderSemantic => 'Navigate to parent folder';

  @override
  String get newFolderButton => 'New Folder';

  @override
  String get createNewFolderSemantic =>
      'Create new folder inside current prefix';

  @override
  String get rootCrumbLabel => 'root';

  @override
  String get deleteButton => 'Delete';

  @override
  String get deleteFolderTitle => 'Delete Folder';

  @override
  String deleteFolderConfirmMessage(String folder) {
    return 'Are you sure you want to delete folder \"$folder\" and all its contents? This action cannot be undone.';
  }

  @override
  String get deleteFileTitle => 'Delete File';

  @override
  String deleteFileConfirmMessage(String fileKey) {
    return 'Are you sure you want to delete file \"$fileKey\"? This action cannot be undone.';
  }

  @override
  String invalidFolderNameSnackbar(String error) {
    return 'Invalid folder name: $error';
  }

  @override
  String get createNewS3FolderTitle => 'Create New S3 Folder';

  @override
  String get folderNamePlaceholder => 'Folder Name (e.g. documents)';

  @override
  String get folderNameInputSemantic => 'Folder name input';

  @override
  String get folderNameLabel => 'Folder Name';

  @override
  String get folderNameHint => 'e.g. documents or archives';

  @override
  String get createFolderButton => 'Create Folder';

  @override
  String scanningFolderSemantic(String folderName) {
    return 'Scanning and preparing folder $folderName for upload';
  }

  @override
  String get scanningDirectorySubtitle =>
      'Scanning directory structure off UI thread...';

  @override
  String get scanningBadge => 'Scanning...';

  @override
  String filesConfirmedProgress(int completed, int total, int percent) {
    return '$completed of $total files confirmed ($percent%)';
  }

  @override
  String syncingFolderSemantic(String displayName, String statusText) {
    return 'Syncing folder $displayName with Autonomi network. $statusText. Tap to explore folder.';
  }

  @override
  String datamapLabel(String datamap) {
    return 'Datamap: $datamap';
  }

  @override
  String uploadingFileLabel(String fileName) {
    return 'Uploading: $fileName';
  }

  @override
  String get preparingDownloadStatus => 'Preparing download...';

  @override
  String filesDownloadedProgress(int completed, int total, int percent) {
    return '$completed of $total files downloaded ($percent%)';
  }

  @override
  String get defaultDownloadDestinationDisk => 'disk';

  @override
  String downloadingFolderSemantic(
    String displayName,
    String destination,
    String statusText,
  ) {
    return 'Downloading folder $displayName to $destination. $statusText.';
  }

  @override
  String downloadingFileLabel(String fileName) {
    return 'Downloading: $fileName';
  }

  @override
  String get preparingDeletionStatus => 'Preparing deletion...';

  @override
  String itemsDeletedProgress(int deleted, int total, int percent) {
    return '$deleted of $total items deleted ($percent%)';
  }

  @override
  String deletingFolderSemantic(String displayName, String statusText) {
    return 'Deleting folder $displayName. $statusText.';
  }

  @override
  String deletingFileLabel(String fileName) {
    return 'Deleting: $fileName';
  }

  @override
  String autonomiConfirmedDatamapsSnackbar(int count) {
    return 'Autonomi confirmed: updated $count datamap(s)';
  }

  @override
  String updatedDatamapsAnnouncement(int count) {
    return 'Updated $count datamaps from Autonomi network';
  }

  @override
  String gatewaySyncFailedMessage(String error) {
    return 'Gateway sync failed: $error';
  }

  @override
  String navigatedIntoFolderAnnouncement(String folder) {
    return 'Navigated into folder $folder';
  }

  @override
  String get navigatedUpToRootAnnouncement => 'Navigated up to root';

  @override
  String navigatedUpToPrefixAnnouncement(String prefix) {
    return 'Navigated up to $prefix';
  }

  @override
  String get navigatedToBucketRootAnnouncement => 'Navigated to bucket root';

  @override
  String navigatedToPrefixAnnouncement(String prefix) {
    return 'Navigated to $prefix';
  }

  @override
  String get folderAlreadyExistsSnackbar =>
      'Folder already exists or is syncing.';

  @override
  String get folderSpooledStatus =>
      'Folder spooled on disk (Autonomi committing in background)';

  @override
  String datamapConfirmedStatus(String dataMap) {
    return 'Datamap confirmed: $dataMap';
  }

  @override
  String folderSpooledAnnouncement(String path) {
    return 'Folder $path spooled to gateway and committing to Autonomi in background';
  }

  @override
  String folderCreatedWithDatamapAnnouncement(String path, String dataMap) {
    return 'Folder $path created with confirmed datamap $dataMap';
  }

  @override
  String failedToSyncFolderMessage(String error) {
    return 'Failed to sync folder: $error';
  }

  @override
  String folderAndItemsDeletedAnnouncement(String folderPrefix, int count) {
    return 'Folder $folderPrefix and $count items deleted';
  }

  @override
  String folderDeletedSnackbar(String folderPrefix, int count) {
    return 'Folder $folderPrefix deleted ($count items removed)';
  }

  @override
  String deleteFolderFailedMessage(String error) {
    return 'Delete folder failed: $error';
  }

  @override
  String objectUploadedToBucketAnnouncement(String key, String bucket) {
    return 'Object $key uploaded to bucket $bucket';
  }

  @override
  String errorAddingObjectSnackbar(String error) {
    return 'Error adding object: $error';
  }

  @override
  String scanningAndIndexingFolderAnnouncement(String baseDirName) {
    return 'Scanning and indexing folder $baseDirName';
  }

  @override
  String get dismissUpper => 'DISMISS';

  @override
  String get retryUpper => 'RETRY';

  @override
  String uploadPickerTitle(String target) {
    return 'Upload to $target';
  }

  @override
  String get uploadPickerMessage =>
      'Select items to upload or launch Cryptographic Payload Studio';

  @override
  String get uploadFilesOptionTitle => 'Upload File(s)';

  @override
  String get uploadFilesOptionSubtitle =>
      'Pick one or more files from your device to upload';

  @override
  String get uploadFolderOptionTitle => 'Upload Folder';

  @override
  String get uploadFolderOptionSubtitle =>
      'Pick an entire directory to upload recursively';

  @override
  String get payloadStudioOptionTitle => 'Cryptographic Payload Studio';

  @override
  String get payloadStudioOptionSubtitle =>
      'S3N v3 ChaCha20-Poly1305 sealing, BLAKE3 hashing & chunk slicing';

  @override
  String downloadedObjectSnackbar(String key, String savedPath) {
    return 'Downloaded $key to $savedPath';
  }

  @override
  String downloadedObjectAnnouncement(String key, String savedPath) {
    return 'Successfully downloaded $key to platform downloads directory at $savedPath';
  }

  @override
  String downloadFailedSnackbar(String error) {
    return 'Download failed: $error';
  }

  @override
  String downloadFailedForObjectAnnouncement(String key, String error) {
    return 'Download failed for $key: $error';
  }

  @override
  String get overwriteExistingFilesTitle => 'Overwrite existing files?';

  @override
  String overwriteExistingFilesMessage(int count, String path) {
    return '$count file(s) already exist in $path and will be replaced. Are you sure?';
  }

  @override
  String get overwriteButton => 'Overwrite';

  @override
  String get openFolderMenu => 'Open Folder';

  @override
  String get downloadFolderMenu => 'Download Folder';

  @override
  String get deleteFolderMenu => 'Delete Folder';

  @override
  String get downloadFileMenu => 'Download File';

  @override
  String get inspectCoordinatesMenu => 'Inspect Coordinates';

  @override
  String get deleteObjectMenu => 'Delete Object';

  @override
  String get storageObjectsRefreshedAnnouncement => 'Storage objects refreshed';

  @override
  String objectRemovedFromBucketAnnouncement(String key, String bucket) {
    return 'Object $key removed from bucket $bucket';
  }

  @override
  String get objectRemovedFromBucketSnackbar => 'Object removed from bucket.';

  @override
  String failedToRemoveObjectAnnouncement(String key) {
    return 'Failed to remove object $key';
  }

  @override
  String failedToRemoveObjectKeySnackbar(String key) {
    return 'Failed to remove object \"$key\".';
  }

  @override
  String failedToRemoveObjectError(String error) {
    return 'Failed to remove object: $error';
  }

  @override
  String get folderOptionsTooltip => 'Folder options';

  @override
  String folderTileSemantic(String displayName) {
    return 'Folder $displayName. Tap to open folder. Right click for options.';
  }

  @override
  String folderTileSubtitle(String folder) {
    return 'Folder • S3 Path-style prefix ($folder)';
  }

  @override
  String optionsForFolderSemantic(String displayName) {
    return 'Options for folder $displayName';
  }

  @override
  String get optionsTooltip => 'Options';

  @override
  String objectTileSemantic(String displayName, String key, String kbSize) {
    return 'Object $displayName, key $key, size $kbSize kilobytes, zero-knowledge encrypted. Right click for options.';
  }

  @override
  String objectTileSubtitle(String kbSize, String key) {
    return '$kbSize KB • Autonomi Encrypted • $key';
  }

  @override
  String get spooledBadgeTooltip =>
      'On Disk (Spooled) • Awaiting Autonomi commit';

  @override
  String get spooledBadgeLabel => 'On Disk (Spooled)';

  @override
  String confirmedOnAutonomiTooltip(String dataMap) {
    return 'Confirmed on Autonomi: $dataMap';
  }

  @override
  String optionsForObjectSemantic(String displayName) {
    return 'Options for $displayName';
  }

  @override
  String get fastModeActiveSemantic =>
      'Fast Mode is active. Tap to switch to Sync Mode';

  @override
  String get syncModeActiveSemantic =>
      'Sync Mode is active. Tap to switch to Fast Mode';

  @override
  String get fastModeTooltip =>
      'Fast Mode: Uploads spool to disk immediately (1-2ms) and commit to Autonomi in the background.';

  @override
  String get syncModeTooltip =>
      'Sync Mode: Uploads wait for decentralized Autonomi commit before returning.';

  @override
  String get fastModeEnabledAnnouncement =>
      'Fast mode enabled: uploads spool to disk instantly and commit asynchronously';

  @override
  String get syncModeEnabledAnnouncement =>
      'Sync mode enabled: uploads wait for decentralized Autonomi commit';

  @override
  String get fastModeLabel => 'Fast Mode';

  @override
  String get syncModeLabel => 'Sync Mode';

  @override
  String get refreshObjectsSemantic => 'Refresh storage objects list';

  @override
  String get refreshObjectsTooltip => 'Refresh objects list';

  @override
  String get uploadButton => 'Upload';

  @override
  String uploadToBucketTooltip(String bucket) {
    return 'Upload to bucket $bucket';
  }

  @override
  String dropToUploadBanner(String target) {
    return 'Drop to upload into $target';
  }

  @override
  String rootContentsHeader(int folderCount, int fileCount) {
    return '$folderCount folders, $fileCount files';
  }

  @override
  String prefixContentsHeader(
    String bucket,
    String prefix,
    int folderCount,
    int fileCount,
  ) {
    return 'Contents in $bucket/$prefix ($folderCount folders, $fileCount files)';
  }

  @override
  String get dismissGatewaySyncErrorTooltip => 'Dismiss gateway sync error';

  @override
  String get emptyFolderMessage =>
      'This folder is empty. Drag and drop files/folders here or use the Upload button below.';

  @override
  String uploadedFilesToDiskStatus(int count) {
    return 'Uploaded $count file(s) to disk (Autonomi committing in background)';
  }

  @override
  String uploadedFilesIntoFolderStatus(int count, String folder) {
    return 'Uploaded $count file(s) into $folder';
  }

  @override
  String partialFolderUploadWarningSnackbar(
    int uploaded,
    int total,
    int errorCount,
    String lastError,
  ) {
    return 'Uploaded $uploaded of $total files ($errorCount file error(s); last: $lastError)';
  }

  @override
  String uploadedFilesIntoPrefixSnackbar(int count, String prefix) {
    return 'Uploaded $count file(s) into \"$prefix\"';
  }

  @override
  String uploadedFilesIntoCurrentDirAnnouncement(int count) {
    return 'Uploaded $count file(s) into current directory';
  }

  @override
  String filePickerUploadErrorSnackbar(String error) {
    return 'File picker upload error: $error';
  }

  @override
  String uploadedFolderIntoPrefixSnackbar(
    String folder,
    int count,
    String prefix,
  ) {
    return 'Uploaded folder \"$folder\" ($count files) into \"$prefix\"';
  }

  @override
  String uploadedFolderAnnouncement(String folder, int count) {
    return 'Uploaded folder $folder with $count files';
  }

  @override
  String folderPickerUploadErrorSnackbar(String error) {
    return 'Folder picker upload error: $error';
  }

  @override
  String downloadedFolderSingleFileSnackbar(String folder, String path) {
    return 'Downloaded folder \"$folder\" (1 file) to $path';
  }

  @override
  String downloadedFolderMultipleFilesSnackbar(
    String folder,
    int count,
    String path,
  ) {
    return 'Downloaded folder \"$folder\" ($count files) to $path';
  }

  @override
  String downloadedFolderSuccessAnnouncement(
    String folder,
    int count,
    String path,
  ) {
    return 'Successfully downloaded folder $folder ($count files) to $path';
  }

  @override
  String downloadedFolderWarningSnackbar(
    int downloaded,
    String path,
    int failed,
    String error,
  ) {
    return 'Downloaded $downloaded file(s) to $path ($failed failed: $error)';
  }

  @override
  String downloadedFolderWarningAnnouncement(
    int downloaded,
    int failed,
    String path,
  ) {
    return 'Downloaded $downloaded files with $failed failures to $path';
  }

  @override
  String failedToDownloadFolderSnackbar(String folder, String error) {
    return 'Failed to download folder \"$folder\": $error';
  }

  @override
  String failedToDownloadFolderAnnouncement(String folder, String error) {
    return 'Failed to download folder $folder: $error';
  }

  @override
  String downloadedEmptyFolderSnackbar(String folder, String path) {
    return 'Downloaded empty folder \"$folder\" to $path';
  }

  @override
  String downloadedEmptyFolderAnnouncement(String folder, String path) {
    return 'Downloaded empty folder $folder to $path';
  }

  @override
  String downloadFolderFailedSnackbar(String error) {
    return 'Download folder failed: $error';
  }

  @override
  String dropUploadFailedSnackbar(String error) {
    return 'Upload failed: $error';
  }

  @override
  String dropUploadSuccessSnackbar(int count, String target) {
    return 'Uploaded $count item(s) directly into \"$target\"!';
  }

  @override
  String dropUploadSuccessAnnouncement(int count, String target) {
    return 'Uploaded $count item(s) via drag-and-drop into $target';
  }

  @override
  String get passphraseFeedbackEmpty =>
      'Passphrase is empty. Zero-knowledge encryption requires a strong passphrase.';

  @override
  String get passphraseFeedbackWeak =>
      'Weak: Passphrase should be at least 12 characters with mixed letters, numbers, and symbols.';

  @override
  String get passphraseFeedbackFair =>
      'Fair: Moderate protection. Recommended: 12+ characters with symbols.';

  @override
  String get passphraseFeedbackGood =>
      'Good: Strong zero-knowledge protection for your vault.';

  @override
  String get passphraseFeedbackStrong =>
      'Strong: Excellent high-entropy cryptographic passphrase.';

  @override
  String get presetOceanBlueName => 'Ocean Blue (Autonomi Default)';

  @override
  String get presetOceanBlueDesc =>
      's3nomi signature deep blue and cyan with high readability';

  @override
  String get presetForestEmeraldName => 'Forest Emerald';

  @override
  String get presetForestEmeraldDesc =>
      'Deep forest green with tranquil high contrast';

  @override
  String get presetNordicSlateName => 'Nordic Slate';

  @override
  String get presetNordicSlateDesc =>
      'Neutral architectural slate and cool steel';

  @override
  String get presetSunsetAmberName => 'Sunset Amber';

  @override
  String get presetSunsetAmberDesc =>
      'Rich bronze and amber with high contrast';

  @override
  String get presetRoyalPurpleName => 'Royal Purple';

  @override
  String get presetRoyalPurpleDesc => 'Regal deep violet and lavender';

  @override
  String get presetHighContrastMonoName => 'High Contrast Monochrome';

  @override
  String get presetHighContrastMonoDesc =>
      'Maximum black and white contrast for extreme accessibility';

  @override
  String bucketSelectorSemantic(String bucket) {
    return 'Active storage bucket: $bucket';
  }

  @override
  String get synchronizingWithAutonomiStatus =>
      'Synchronizing with Autonomi...';

  @override
  String uploadingFolderFileError(String fileName, String error) {
    return 'Error on $fileName: $error';
  }

  @override
  String get downloadedEmptyFolderStatus => 'Downloaded empty folder (100%)';

  @override
  String downloadedWithFailuresStatus(int downloaded, int failed) {
    return '$downloaded downloaded, $failed failed';
  }

  @override
  String get passphraseVaultKeyReady => 'Vault Key Ready';

  @override
  String get passphraseFeedbackKeychainReady =>
      '256-bit Argon2id vault key unlocked in memory. Enter a passphrase only to replace it.';

  @override
  String get credentialPersistenceSectionTitle => 'OS Keychain & Vault Lock';

  @override
  String get lockVaultButton => 'Lock Vault';

  @override
  String get lockVaultSemantic =>
      'Lock vault and wipe encryption key from memory and keychain';

  @override
  String get vaultLockedAnnouncement =>
      'Vault locked and encryption key wiped from memory.';

  @override
  String get credentialsForgottenAnnouncement =>
      'Saved credentials removed from OS Keychain and memory.';

  @override
  String get defaultUploadDurabilityTitle => 'Default Upload Durability Mode';

  @override
  String get defaultUploadDurabilitySubtitle =>
      'Choose whether new uploads spool locally first or wait for synchronous Autonomi commit';

  @override
  String get showSecretKeyTooltip => 'Show secret key';

  @override
  String get hideSecretKeyTooltip => 'Hide secret key';

  @override
  String get showSecretKeySemantic => 'Show AWS Secret Access Key';

  @override
  String get hideSecretKeySemantic => 'Hide AWS Secret Access Key';

  @override
  String get secretKeyVisibleAnnouncement => 'AWS Secret Access Key shown';

  @override
  String get secretKeyHiddenAnnouncement => 'AWS Secret Access Key hidden';

  @override
  String get showPassphraseTooltip => 'Show passphrase';

  @override
  String get hidePassphraseTooltip => 'Hide passphrase';

  @override
  String get showPassphraseSemantic => 'Show master passphrase';

  @override
  String get hidePassphraseSemantic => 'Hide master passphrase';

  @override
  String get passphraseVisibleAnnouncement => 'Master passphrase shown';

  @override
  String get passphraseHiddenAnnouncement => 'Master passphrase hidden';

  @override
  String get confirmMasterPassphraseLabel =>
      'Confirm Master Passphrase (New Vault)';

  @override
  String get confirmMasterPassphraseSemantic =>
      'Confirm Master Passphrase input for new zero-knowledge vault initialization';

  @override
  String get confirmMasterPassphraseHelper =>
      'Re-enter your passphrase to verify there are no typos before initializing this vault';

  @override
  String get showConfirmPassphraseSemantic => 'Show confirmation passphrase';

  @override
  String get hideConfirmPassphraseSemantic => 'Hide confirmation passphrase';

  @override
  String get confirmPassphraseVisibleAnnouncement =>
      'Confirmation passphrase shown';

  @override
  String get confirmPassphraseHiddenAnnouncement =>
      'Confirmation passphrase hidden';

  @override
  String get defaultVaultLabel => 'default';

  @override
  String newVaultConfirmPassphrasePrompt(String bucket) {
    return 'New vault detected for \"$bucket\". Re-enter your Master Passphrase below to confirm and initialize the vault key canary.';
  }

  @override
  String get passphraseConfirmationMismatchError =>
      'Passphrases do not match. Re-enter the exact same Master Passphrase to initialize this vault.';

  @override
  String get passphrasesMatchBadge => 'Passphrases Match';

  @override
  String get passphrasesMismatchBadge => 'Passphrases Do Not Match';

  @override
  String get confirmPassphrasePendingBadge => 'Confirmation Required';

  @override
  String get confirmAndInitializeVaultButton => 'Confirm & Initialize Vault';

  @override
  String get confirmAndInitializeVaultSemantic =>
      'Confirm passphrase and initialize zero-knowledge vault';

  @override
  String get diagnosticsSectionTitle => 'Local Diagnostics (Zero-Telemetry)';

  @override
  String get diagnosticsSectionSubtitle =>
      'Unhandled framework and async errors are sanitized locally in memory (all credentials, keys, and tokens redacted) and never transmitted over the network.';

  @override
  String diagnosticsCountBadge(int count) {
    return '$count recorded events';
  }

  @override
  String get diagnosticsEmptyMessage =>
      'No unhandled framework or async errors recorded in this session.';

  @override
  String get copyDiagnosticReportButton => 'Copy Bug Report';

  @override
  String get copyDiagnosticReportSemantic =>
      'Copy sanitized local diagnostic bug report to clipboard';

  @override
  String get clearDiagnosticLogsButton => 'Clear Log';

  @override
  String get clearDiagnosticLogsSemantic =>
      'Clear recorded local diagnostic log entries from memory';

  @override
  String get diagnosticReportCopiedSnackbar =>
      'Sanitized diagnostic report copied to clipboard.';

  @override
  String get diagnosticReportCopiedAnnouncement =>
      'Sanitized diagnostic report copied to clipboard.';

  @override
  String get diagnosticLogsClearedAnnouncement =>
      'Local diagnostic log cleared.';

  @override
  String diagnosticEntrySemantic(
    String id,
    String source,
    String timestamp,
    String summary,
  ) {
    return 'Diagnostic event $id from $source at $timestamp: $summary';
  }

  @override
  String get devServerSandboxSectionTitle =>
      'Developer Sandbox (Local --devnet)';

  @override
  String get devServerSandboxNotice =>
      'Developer-only local devnet sandbox (s3nomi_srv_<port> in OS temp directory). Closing the app stops the daemon and preserves s3nomi.db and spool/ across restarts until OS temp cleanup or an explicit sandbox reset.';

  @override
  String get resetLocalDevSandboxButton => 'Reset Dev Sandbox DB';

  @override
  String get resetLocalDevSandboxSemantic =>
      'Stop local developer server and permanently delete its temporary s3nomi.db database and spool directory';

  @override
  String get resetLocalDevSandboxDialogTitle =>
      'Reset Local Developer Sandbox?';

  @override
  String resetLocalDevSandboxDialogBody(int port) {
    return 'This will stop the local s3nomi daemon on port $port and permanently delete its temporary Fjall database (s3nomi.db) and spool directory.';
  }

  @override
  String get resetLocalDevSandboxConfirmButton => 'Delete Sandbox DB';

  @override
  String localDevSandboxResetSuccessStatus(int port) {
    return 'Local developer sandbox on port $port stopped and reset.';
  }

  @override
  String get errorCancelled => 'Transfer cancelled';

  @override
  String get errorRateLimited =>
      'S3 gateway rate limit reached; please retry shortly';

  @override
  String get errorNotFound => 'Requested bucket or object was not found';

  @override
  String get errorAlreadyExists => 'Target file or bucket already exists';

  @override
  String get errorObjectTooLargeForBuffer =>
      'Object exceeds in-memory buffer limit; use streaming transfer instead';

  @override
  String get errorStreamInterrupted =>
      'Network stream was interrupted before completion';

  @override
  String get errorAeadDecryptionFailed =>
      'Zero-knowledge AEAD authentication failed; verify your vault passphrase and tenant ID';

  @override
  String get errorVaultPassphraseMismatch =>
      'Vault passphrase does not match this encrypted bucket';

  @override
  String get errorVaultTenantMismatch =>
      'Vault tenant ID does not match this encrypted bucket';

  @override
  String get errorTenantIdMismatch =>
      'Configured Tenant ID does not match these S3 gateway credentials';

  @override
  String get errorTenantIdCaseMismatch =>
      'Tenant ID capitalization does not match these S3 gateway credentials';

  @override
  String get errorInsecureEndpoint =>
      'Remote cleartext HTTP endpoint blocked; HTTPS or loopback is required';

  @override
  String get errorInvalidEndpoint => 'Invalid S3 gateway endpoint URL';

  @override
  String get errorInvalidBucketName => 'Invalid S3 bucket name';

  @override
  String get errorInvalidObjectKey => 'Invalid S3 object key';

  @override
  String get errorInvalidTenantName => 'Invalid Tenant ID';

  @override
  String get errorMissingVaultKey =>
      'Vault passphrase is required for zero-knowledge encryption and decryption';

  @override
  String get errorAuthFailed =>
      'S3 gateway authentication or authorization failed';

  @override
  String get errorClockSkewed =>
      'System clock differs from the S3 gateway by more than 15 minutes. Re-sync your device clock (NTP) and try again — your S3 credentials are valid.';

  @override
  String get errorCorsHeaderMissing =>
      'Required s3nomi CORS response headers are not exposed by the reverse proxy';

  @override
  String get errorFilesystemSecurity =>
      'Local filesystem security policy rejected the target path';

  @override
  String get errorLocalDaemon => 'Local s3nomi daemon operation failed';

  @override
  String get errorOutOfBandNotCommitted =>
      'Object is still spooled on the s3nomi gateway and has no committed Autonomi DataMap yet';

  @override
  String get errorOutOfBandUdpBlocked =>
      'Direct Autonomi P2P UDP/WebRTC connection is unreachable on this network';

  @override
  String get errorOutOfBandP2pFailed =>
      'Direct out-of-band Autonomi P2P chunk download failed';

  @override
  String get errorOutOfBandCoordinateInvalid =>
      'Object Autonomi DataMap or batch range coordinates are invalid or out of bounds';

  @override
  String get errorNonV3BespokeCiphertext =>
      'Object uses bespoke external pre-encryption instead of an s3nomi v3 vault envelope; use Download Raw Ciphertext to save the raw encrypted file';

  @override
  String get errorInternal => 'Unexpected s3nomi operation error';

  @override
  String get languageSectionTitle => 'Language';

  @override
  String get languagePrefSystemTitle => 'System (Auto)';

  @override
  String languagePrefSystemSubtitle(String resolvedLanguage) {
    return 'Follow platform system language preferences (Active: $resolvedLanguage)';
  }

  @override
  String get languagePrefEnglishTitle => 'English';

  @override
  String get languagePrefEnglishSubtitle => 'English (International)';

  @override
  String get languagePrefSpanishTitle => 'Español';

  @override
  String get languagePrefSpanishSubtitle => 'Spanish';

  @override
  String get languagePrefArabicTitle => 'العربية';

  @override
  String get languagePrefArabicSubtitle => 'Arabic (Right-to-Left)';

  @override
  String get languagePrefMandarinTitle => '中文';

  @override
  String get languagePrefMandarinSubtitle => 'Mandarin Chinese';

  @override
  String get languagePrefRussianTitle => 'Русский';

  @override
  String get languagePrefRussianSubtitle => 'Russian';

  @override
  String get languagePrefHindiTitle => 'हिन्दी';

  @override
  String get languagePrefHindiSubtitle => 'Hindi';

  @override
  String languageChangedAnnouncement(String language) {
    return 'Switched display language to $language';
  }

  @override
  String get wcagAaaRating => 'WCAG AAA';

  @override
  String get wcagAaaMaximumRating => 'WCAG AAA (Maximum)';

  @override
  String get gatewayConnectedSpoolActiveStatus =>
      'Connected to s3nomi Gateway! Spool cache active.';

  @override
  String get gatewayConnectedCredentialsVerifiedStatus =>
      'Connected to s3nomi Gateway! S3 credentials verified.';

  @override
  String get gatewayConnectedMetricsRestrictedStatus =>
      'Connected to s3nomi Gateway! S3 credentials verified (metrics telemetry restricted).';

  @override
  String gatewayHttpErrorStatusDetail(String statusCode) {
    return 'Gateway returned HTTP error status: $statusCode';
  }

  @override
  String get gatewayMetricsNotConfirmedDetail =>
      'Connected to host, but s3nomi metrics not confirmed.';

  @override
  String localServerAlreadyActiveDetail(String port) {
    return 's3nomi server is already active on port $port';
  }

  @override
  String localServerDaemonActiveDetail(String port, String pid) {
    return 's3nomi daemon active on port $port (PID $pid)';
  }

  @override
  String get downloadRawCiphertextAction => 'Download Raw Ciphertext';

  @override
  String get forceRawCiphertextDialogTitle => 'Non-v3 Ciphertext Detected';

  @override
  String forceRawCiphertextDialogBody(String targetName) {
    return '\"$targetName\" does not carry an S3N v3 Vault AEAD envelope (for example, external .age, .gpg, rclone, restic, or SDK pre-encryption). Download the raw encrypted bytes directly from Autonomi to decrypt externally?';
  }

  @override
  String get forceRawCiphertextConfirmButton => 'Force Download Raw Ciphertext';

  @override
  String rawCiphertextDownloadedSnackbar(String target) {
    return 'Saved raw ciphertext: $target';
  }

  @override
  String get readOnlyOobRecoveryBadgeLabel => 'READ-ONLY OOB RECOVERY';

  @override
  String get readOnlyOobRecoveryBannerTitle =>
      'Read-Only Out-of-Band Autonomi Recovery';

  @override
  String get readOnlyOobRecoveryBannerBody =>
      'Gateway offline recovery active — uploads and deletions are disabled; files stream directly from Autonomi P2P.';

  @override
  String get readOnlyOobRecoveryRawModeBannerNote =>
      'Mounted in passphrase-free Raw Ciphertext mode — downloads save unwrapped S3 object bytes.';

  @override
  String get exitOfflineRecoveryButton => 'Exit Recovery';

  @override
  String get offlineRecoveryExitedAnnouncement =>
      'Exited read-only Out-of-Band Autonomi recovery session';

  @override
  String get oobTelemetrySectionTitle => 'Out-of-Band Autonomi Read Routing';

  @override
  String get oobReadsCompletedLabel => 'Out-of-Band P2P Reads';

  @override
  String get gatewaySpooledFallbacksLabel => 'Gateway Spooled Fallbacks';

  @override
  String get gatewayUdpBlockedFallbacksLabel => 'UDP Blocked Gateway Fallbacks';

  @override
  String get recoveryManifestSectionTitle =>
      'Sovereign Recovery Manifest & Autonomi Bootstrap';

  @override
  String get recoveryManifestSectionHelper =>
      'Archive committed Autonomi DataMap coordinates so you can recover files directly from Autonomi even if the S3 gateway is offline.';

  @override
  String get exportSealedManifestButton =>
      'Export Sealed Manifest (.s3nomi-manifest.v3)';

  @override
  String get exportNdjsonManifestButton => 'Export Plain Manifest (.ndjson)';

  @override
  String recoveryManifestExportedSnackbar(int count, String target) {
    return 'Exported $count committed objects to $target';
  }

  @override
  String get customOobBootstrapFieldLabel =>
      'Custom Autonomi Bootstrap Multiaddrs (Optional)';

  @override
  String get customOobBootstrapFieldHint =>
      'One QUIC or WebRTC Direct multiaddr per line (leave blank for bundled Autonomi peers)';

  @override
  String customOobBootstrapSavedSnackbar(int count) {
    return 'Saved $count custom Autonomi bootstrap multiaddrs';
  }

  @override
  String get offlineOobRecoveryCardTitle =>
      'Offline Out-of-Band Autonomi Recovery';

  @override
  String get offlineOobRecoveryCardSubtitle =>
      'Gateway unreachable? Import a .s3nomi-manifest.v3 or .ndjson archive to mount a read-only catalog and download directly from Autonomi.';

  @override
  String get openOfflineOobRecoveryButton => 'Mount Recovery Manifest';

  @override
  String get selectRecoveryManifestButton =>
      'Select Manifest (.s3nomi-manifest.v3 / .ndjson / .json)';

  @override
  String selectedRecoveryManifestLabel(String fileName) {
    return 'Selected archive: $fileName';
  }

  @override
  String get offlineRecoveryRawOnlyToggleTitle => 'Ciphertext Mode';

  @override
  String get offlineRecoveryRawOnlyToggleSubtitle =>
      'For external bespoke pre-encrypted S3 buckets (.age, .gpg, rclone, restic) without an S3N v3 vault passphrase.';

  @override
  String offlineRecoveryMountedAnnouncement(String bucket, int count) {
    return 'Mounted read-only Out-of-Band recovery catalog for $bucket ($count objects)';
  }

  @override
  String get errorShareRequiresStandaloneCommit =>
      'Link sharing requires an object uploaded with Allow Link Sharing (standalone commit) enabled';

  @override
  String get errorShareLinkExpiredOrRevoked =>
      'This share link has expired, reached its open limit, or been revoked';

  @override
  String get errorShareCapsuleInvalid =>
      'Invalid, corrupted, or unauthenticated S3S\\x01 share capsule or link key';

  @override
  String get allowLinkSharingToggleTitle =>
      'Allow Link Sharing (Standalone Sync Commit)';

  @override
  String get allowLinkSharingToggleSubtitle =>
      'Bypasses fast __batch__ pooling and commits a dedicated 1-object Autonomi DataMap (locks sync + standalone commit).';

  @override
  String get allowLinkSharingLockedSyncBadge =>
      'Locked: Synchronous + Standalone Commit';

  @override
  String get allowLinkSharingEnabledAnnouncement =>
      'Allow Link Sharing enabled: upload locked to synchronous standalone commit';

  @override
  String get allowLinkSharingDisabledAnnouncement =>
      'Allow Link Sharing disabled: upload uses standard private vault mode';

  @override
  String get uploadShareOptionsMenuTitle => 'Upload with Link-Sharing Options…';

  @override
  String get uploadShareOptionsMenuSubtitle =>
      'Choose files or a folder and optionally enable standalone link sharing';

  @override
  String get uploadShareOptionsDialogTitle => 'Upload & Link-Sharing Options';

  @override
  String get uploadShareOptionsFilesButton => 'Select Files';

  @override
  String get uploadShareOptionsFolderButton => 'Select Folder';

  @override
  String get shareLinkMenu => 'Share Link';

  @override
  String get shareLinkButton => 'Share Link';

  @override
  String shareLinkDialogTitle(String key) {
    return 'Share Link: $key';
  }

  @override
  String get closeShareDialogSemantic => 'Close share link dialog';

  @override
  String get shareOpsecCalloutTitle => 'P2P IP Privacy & Persistence Notice';

  @override
  String get shareOpsecCalloutBody =>
      'Zero-knowledge encryption hides file contents and filenames, NOT P2P UDP IP addresses. For IP anonymity, connect via VPN or Tor and open shared links with the native s3nomi app. Sharing this link also puts this file\'s decryption key in the # part of the link—so anyone who saves that link and gets ahold of the file\'s Autonomi storage map (datamap) can decrypt this file forever, even after the link expires or is revoked.';

  @override
  String get shareIncludeFilenameTitle =>
      'Include filename in encrypted capsule';

  @override
  String get shareIncludeFilenameSubtitle =>
      'Seals only the sanitized basename inside the client-encrypted capsule (never stored in cleartext on the gateway).';

  @override
  String get shareExpirationLabel => 'Expiration (Client + Gateway TTL)';

  @override
  String get shareTtlNone => 'No expiry';

  @override
  String get shareTtl1Hour => '1 hour';

  @override
  String get shareTtl24Hours => '24 hours';

  @override
  String get shareTtl7Days => '7 days';

  @override
  String get shareTtl30Days => '30 days';

  @override
  String get shareMaxOpensLabel => 'Maximum Opens';

  @override
  String get shareMaxOpensUnlimited => 'Unlimited';

  @override
  String get shareMaxOpensBurnAfterReading => '1 (Burn after reading)';

  @override
  String shareMaxOpensCountValue(int count) {
    return '$count opens';
  }

  @override
  String get shareMaxOpensCustomLabel => 'Custom max opens (optional)';

  @override
  String get shareMaxOpensCustomHint =>
      'Leave blank for unlimited or enter e.g. 10';

  @override
  String get createShareLinkButton => 'Create Share Link';

  @override
  String get creatingShareLinkStatus => 'Minting encrypted capsule…';

  @override
  String get shareLinkCreatedAnnouncement =>
      'Zero-knowledge share link created';

  @override
  String get copyShareLinkButton => 'Copy Link';

  @override
  String get shareLinkCopiedAnnouncement => 'Share link copied to clipboard';

  @override
  String get shareRawCiphertextBadge => 'Raw Ciphertext Share Link';

  @override
  String get rawCiphertextShareDialogTitle => 'Raw Ciphertext Share Link';

  @override
  String rawCiphertextShareDialogBody(String targetName) {
    return '\"$targetName\" lacks an S3N v3 vault envelope header (external bespoke pre-encryption). Creating a Raw Ciphertext Share Link lets recipients download the raw encrypted bytes directly from Autonomi to decrypt externally. Continue?';
  }

  @override
  String get rawCiphertextShareConfirmButton => 'Create Raw Ciphertext Link';

  @override
  String get activeShareLinksHeading => 'Active Share Links';

  @override
  String get noActiveShareLinksText =>
      'No active share links for this object yet.';

  @override
  String shareOpenCountLabel(int opens, String limit) {
    return 'Opens: $opens / $limit';
  }

  @override
  String get shareAdminDisabledBadge => 'AdminDisabled';

  @override
  String get revokeShareLinkButton => 'Revoke Link';

  @override
  String shareLinkRevokedAnnouncement(String shareId) {
    return 'Revoked share link $shareId';
  }

  @override
  String get openSharedLinkCardTitle => 'Open Shared Link (Zero-Browser P2P)';

  @override
  String get openSharedLinkCardSubtitle =>
      'Paste an https://.../s/ or s3nomi://share/ link to fetch the sealed capsule, unseal locally, and stream directly via native Autonomi QUIC (no browser JS/WASM or gateway GetObject).';

  @override
  String get openSharedLinkButton => 'Open Shared Link (Zero-Browser P2P)';

  @override
  String get openSharedLinkDialogTitle => 'Open Shared Link (Zero-Browser P2P)';

  @override
  String get openShareUrlLabel => 'Share Link URL';

  @override
  String get openShareUrlHint =>
      'https://s3nomi.link/s/sh_...#... or s3nomi://share/sh_...#...';

  @override
  String get pasteShareUrlButton => 'Paste';

  @override
  String get openShareOriginLabel =>
      'Gateway Origin URL (required for s3nomi:// deep links)';

  @override
  String get openShareOriginHint =>
      'https://gateway.example (optional for https:// links)';

  @override
  String get fetchShareCapsuleButton => 'Verify & Unseal Link';

  @override
  String get openShareDownloadP2pButton => 'Download via Autonomi P2P';

  @override
  String get openShareSaveAsButton => 'Save As…';

  @override
  String get openShareVerifiedV3ModeBadge => 'Decrypted (S3N v3 Subkey)';

  @override
  String get openShareRawModeWarningBadge =>
      'Raw Ciphertext (External Pre-Encrypted)';

  @override
  String get openShareBlake3VerifiedBadge => 'BLAKE3 ETag Verified';

  @override
  String get openShareHttp451Notice =>
      'HTTP 451 Unavailable For Legal Reasons — this share link was disabled by gateway administration.';

  @override
  String openShareDownloadedAnnouncement(String savedPath) {
    return 'Saved shared file via Autonomi P2P to $savedPath';
  }

  @override
  String openShareSizeLabel(String size) {
    return 'Size: $size';
  }

  @override
  String openShareExpiresLabel(String expires) {
    return 'Expires: $expires';
  }

  @override
  String errorTlsPostQuantumDowngraded(String details) {
    return 'Post-quantum TLS 1.3 (X25519MLKEM768) or WebPKI verification failed ($details). A network proxy, firewall, or untrusted enterprise root CA may be intercepting or downgrading TLS.';
  }

  @override
  String get enterpriseOsRootsSectionTitle =>
      'Transport Security & Enterprise TLS Roots';

  @override
  String get allowEnterpriseOsRootsTitle =>
      'Trust OS Enterprise Root CAs (Corporate / MDM Proxy Opt-In)';

  @override
  String get allowEnterpriseOsRootsSubtitle =>
      'Default OFF: s3nomi.net enforces strict WebPKI + TLS 1.3 X25519MLKEM768 post-quantum transport. Enable only behind an authorized corporate TLS-inspection proxy.';

  @override
  String get tlsInspectionActiveWarningBadge =>
      'TLS Inspection Active — Post-Quantum Transport Not End-to-End.';

  @override
  String get enterpriseOsRootsEnabledAnnouncement =>
      'OS enterprise root CAs enabled. TLS inspection warning active.';

  @override
  String get enterpriseOsRootsDisabledAnnouncement =>
      'Strict WebPKI post-quantum transport restored.';

  @override
  String get generateQuantumSafePassphraseButton =>
      'Generate 256-Bit Quantum-Safe Passphrase';

  @override
  String get generateQuantumSafePassphraseSemantic =>
      'Generate a 256-bit cryptographically random quantum-safe vault passphrase';

  @override
  String get quantumSafePassphraseGeneratedAnnouncement =>
      'Generated 256-bit quantum-safe passphrase (128-bit Grover post-quantum margin). Save a backup before connecting.';

  @override
  String pqMarginBelowThresholdLabel(int pqBits) {
    return 'Post-Quantum Margin: ~$pqBits-bit Grover (< 80-bit — vulnerable to offline quantum search; use 256-bit generator)';
  }

  @override
  String pqMarginModerateLabel(int pqBits) {
    return 'Post-Quantum Margin: ~$pqBits-bit Grover (80–127-bit moderate margin; >= 128-bit recommended)';
  }

  @override
  String pqMarginQuantumSafeLabel(int pqBits) {
    return 'Post-Quantum Margin: >= $pqBits-bit Grover (Quantum-Safe 128-bit+ security)';
  }

  @override
  String errorServerObjectSwapDetected(String details) {
    return 'Security alert: Server object-swap detected ($details). The gateway returned ciphertext bound to a different bucket or object key. Download aborted.';
  }

  @override
  String errorServerFakeCommitDetected(String details) {
    return 'Security alert: Unverified or fabricated Autonomi commit detected ($details). Out-of-band P2P chunk verification failed.';
  }

  @override
  String errorServerRollbackDetected(String details) {
    return 'Security alert: Server state rollback detected ($details). The bucket epoch regressed below your last verified state.';
  }

  @override
  String errorSubscriptionLapsedNaturalExpiry(String details) {
    return 'Subscription expired ($details). Writes and gateway reads are paused, but your 64 MiB Sovereign Manifest Rescue allowance remains available for free Autonomi P2P recovery.';
  }

  @override
  String get privacyProxyReadSectionTitle => 'Download Routing & IP Privacy';

  @override
  String get privacyProxyReadToggleTitle =>
      'Privacy Proxy Read (Route My Downloads via Gateway HTTPS Instead of Direct P2P)';

  @override
  String get privacyProxyReadToggleSubtitle =>
      'Default ON in Web Vault, OFF on Desktop & Mobile (0-egress direct Autonomi P2P). Routes downloads via gateway HTTPS to hide your client IP from P2P peers; counts toward your 10x annual egress allowance and never applies to public /s/ links.';

  @override
  String get privacyProxyReadActiveBadge =>
      'Committed (P2P Spot-Check Skipped — Privacy Proxy Active)';

  @override
  String get privacyProxyReadEnabledAnnouncement =>
      'Privacy Proxy Read enabled. Downloads route via gateway HTTPS.';

  @override
  String get privacyProxyReadDisabledAnnouncement =>
      'Direct Autonomi P2P reads restored.';

  @override
  String get commitUnverifiedNoUdpLabel =>
      'Committed (Unverified — Outbound UDP P2P Unavailable)';

  @override
  String get bucketVersioningSectionTitle =>
      'Bucket Versioning & Ransomware Protection';

  @override
  String get versioningModeUnversionedTitle => 'Unversioned';

  @override
  String get versioningModeEconomicCoalescedTitle =>
      'Post-Commit Versioning (EconomicCoalesced — coalesces rapid overwrites during the 15m–6h spool window to save quota)';

  @override
  String get versioningModeStrictS3Title =>
      'Ransomware-Safe Immediate Versioning (StrictS3 — preserves every spooled & committed overwrite immediately)';

  @override
  String bucketVersioningUpdatedAnnouncement(String mode) {
    return 'Bucket versioning mode updated to $mode.';
  }

  @override
  String pendingAccountNoticesBannerText(int count) {
    return 'You have $count unread statutory or account notice(s).';
  }

  @override
  String get viewAccountNoticesButton => 'Review Notices';

  @override
  String get accountNoticesDialogTitle =>
      'Zero-Email Account & Statutory Notices';

  @override
  String get dmcaCounterNoticeOpsecWarning =>
      'OpSec Warning: Filing a 17 U.S.C. § 512(g)(3) counter-notice legally requires disclosing your real legal name, physical address, and consenting to federal court jurisdiction. Do not file a counter-notice if anonymity is critical to your safety.';

  @override
  String get acknowledgeNoticeButton => 'Acknowledge Notice';

  @override
  String noticeAcknowledgedAnnouncement(String noticeId) {
    return 'Notice $noticeId acknowledged.';
  }

  @override
  String get subscriptionLapsedRescueBannerText =>
      'Subscription Lapsed — Your data remains intact on Autonomi P2P. Export your sovereign coordinate manifest within your 64 MiB rescue allowance to mount free Read-Only P2P recovery.';

  @override
  String get subscriptionLapsedRescueActionButton =>
      'Subscription Lapsed — Export Your Sovereign .s3nomi-manifest.v3 & Mount Free P2P Read-Only Recovery';

  @override
  String get dismissErrorTooltip => 'Dismiss';

  @override
  String get errorUpdateRollbackRejected =>
      'Security alert: Software update rejected because its sequence number regressed below your device\'s verified release floor.';

  @override
  String get errorUpdateSignatureInvalid =>
      'Security alert: Software update release manifest failed mandatory 2-of-2 Ed25519 + FIPS 204 ML-DSA-65 signature verification.';

  @override
  String get errorUpdateWitnessMismatch =>
      'Security alert: Autonomi ML-DSA-65 Pointer witness mismatched or forked against the HTTPS release manifest (possible CDN equivocation).';

  @override
  String get errorUpdateArchiveTampered =>
      'Security alert: Staged update archive or extracted binary failed integrity digest, path traversal, or link checks.';

  @override
  String get softwareUpdatesSectionTitle =>
      'Software Updates & Post-Quantum Release Attestation';

  @override
  String compiledReleaseVersionSeqLabel(String version, String seq) {
    return 'Compiled release: v$version (seq $seq)';
  }

  @override
  String releaseRootFingerprintLabel(String fingerprint) {
    return 'Offline root BLAKE3: $fingerprint';
  }

  @override
  String get updatesRequireUserConfirmationNote =>
      'Verified with 2-of-2 Ed25519 + FIPS 204 ML-DSA-65 offline root; updates never auto-install without your explicit confirmation.';

  @override
  String webOriginAttestedUpdateNotice(String version) {
    return 'Browser Web/WASM builds are attested at origin (v$version). Audit deployed assets via s3nomi-cli audit-web; native binary self-updates are not used on Web.';
  }

  @override
  String storeManagedUpdateNotice(String version) {
    return 'App updates are managed by your device app store (installed v$version). In-app binary self-updates are disabled on store-distributed builds.';
  }

  @override
  String get checkForUpdatesButton => 'Check for Updates';

  @override
  String get checkingForUpdatesButton => 'Checking for Updates...';

  @override
  String updateUpToDateTitle(String version) {
    return 'Up to date (v$version)';
  }

  @override
  String updateAvailableTitle(String version) {
    return 'Verified Update Available: v$version';
  }

  @override
  String updateManifestSeqLabel(String seq, String minSeq) {
    return 'Manifest sequence: $seq (min allowed: $minSeq)';
  }

  @override
  String updateTargetBlake3Label(String targetName, String digest) {
    return 'Target $targetName BLAKE3: $digest';
  }

  @override
  String get updateWitnessVerifiedP2pBadge =>
      'Autonomi ML-DSA-65 Pointer Witness: Verified P2P';

  @override
  String get updateWitnessUnverifiedNoUdpBadge =>
      'Autonomi ML-DSA-65 Pointer Witness: Unverified (Outbound UDP P2P Unavailable)';

  @override
  String get updateWitnessSkippedPrivacyProxyBadge =>
      'Autonomi ML-DSA-65 Pointer Witness: Skipped (Privacy Proxy Active)';

  @override
  String get updateCurrentEpochRevokedBanner =>
      'Security alert: This compiled release epoch has been revoked by the signed manifest. Upgrade immediately via a verified mirror.';

  @override
  String updateManifestStaleWarningBanner(String mirrorUrl) {
    return 'Update manifest stale (>90 days) — check Codeberg ($mirrorUrl) / Autonomi out-of-band mirrors.';
  }

  @override
  String get updateManualConfirmInstallNote =>
      'Review the verified version and BLAKE3 digest above before installing manually. s3nomi never auto-installs updates silently.';

  @override
  String get errorGuardianShareCorrupt =>
      'Guardian recovery share failed MAC authentication or S3G\\x01 capsule decryption.';

  @override
  String get errorGuardianSetMismatch =>
      'Guardian recovery shares belong to different recovery sets or have mismatched parameters.';

  @override
  String get errorGuardianDuplicateShare =>
      'Duplicate guardian recovery share index supplied; each share card must be unique.';

  @override
  String get errorGuardianInsufficientShares =>
      'Not enough valid guardian recovery shares to reach the required recovery threshold.';

  @override
  String get errorProfileSecurityEpochDowngrade =>
      'This sealed local vault profile was created by a newer security epoch of s3nomi. Refusing to open on an older binary to block downgrade attacks—update s3nomi to unlock.';

  @override
  String get errorConnKitCanaryAlreadyExists =>
      'This vault bucket is already initialized with an encryption key, and a connection-only setup file (\"conn\") carries no Vault Key. Unlock with your Vault Passphrase, Complete Recovery Kit, or 2-of-3 Family Guardian cards.';

  @override
  String get errorRecoveryKitBackupRequired =>
      'Uploads are locked until you save and confirm your complete Recovery Kit for this newly minted Vault Key.';

  @override
  String get errorWeakLocalProfilePassphrase =>
      'Local Unlock Passphrase is too weak (numeric PINs and short passwords crack rapidly offline). Enter at least 12 characters with strong entropy or generate a multi-word passphrase.';

  @override
  String get vaultPostureSectionTitle =>
      'Local Vault Security Posture (Zero OS Keychain)';

  @override
  String get vaultPostureSealedProfileTitle =>
      'Sealed Local Profile (.s3nomi-profile.v3)';

  @override
  String get vaultPostureEphemeralTitle => 'Ephemeral';

  @override
  String get localUnlockPassphraseLabel => 'Local Unlock Passphrase';

  @override
  String get localUnlockPassphraseHint =>
      'At least 12 characters (avoid 4–6 digit PINs)';

  @override
  String get saveSealedLocalProfileButton => 'Seal & Save Local Profile';

  @override
  String get unlockSealedLocalProfileButton => 'Unlock Sealed Profile';

  @override
  String get deleteSealedLocalProfileButton => 'Wipe Sealed Local Profile';

  @override
  String get importColdRecoveryKitButton => 'Import Setup Token or Kit';

  @override
  String get webSealedProfileOptInDisclosure =>
      'Browser storage warning: Saving a sealed profile in browser storage protects secrets with 64 MiB Argon2id, but anyone who copies your local browser profile can attempt offline passphrase cracking. Use a high-entropy Local Unlock Passphrase.';

  @override
  String get lowEntropyTabletPinWarning =>
      'Physical theft warning: Low-entropy local PINs can be cracked offline if this tablet is stolen. Keep 1-click stolen-device key rotation ready.';

  @override
  String get saveCompleteRecoveryKitGateTitle =>
      'Save Your Complete Recovery Kit Before Uploading';

  @override
  String get saveCompleteRecoveryKitGateBody =>
      'Your imported connection file (\"conn\") contained no encryption key, so s3nomi minted a new 256-bit Vault Key in RAM. Download your complete Recovery Kit now—uploads stay locked until confirmed.';

  @override
  String get downloadCompleteRecoveryKitButton =>
      'Download Complete .s3nomi-kit';

  @override
  String get confirmRecoveryKitSavedCheckbox =>
      'I have saved my complete Recovery Kit offline';

  @override
  String get confirmAndUnlockUploadsButton => 'Confirm Backup & Unlock Uploads';

  @override
  String get offlineRecoveryUnlockMethodLabel => 'Offline Key Source';

  @override
  String get offlineRecoveryMethodPassphrase => 'Master Passphrase';

  @override
  String get offlineRecoveryMethodKit => 'Recovery Kit or Setup Token';

  @override
  String get offlineRecoveryMethodSealedProfile =>
      'Sealed Profile (.s3nomi-profile.v3)';

  @override
  String get offlineRecoveryMethodGuardian => '2-of-3 Family Guardian Cards';

  @override
  String get pickColdRecoveryKitFileButton => 'Select .s3nomi-kit File';

  @override
  String get allowLowEntropyTabletPinSwitchLabel =>
      'Allow Short Dedicated-Tablet PIN (Lower Offline Theft Resistance)';

  @override
  String get webSealedProfileOptInSwitchLabel =>
      'I Accept Browser-Profile Theft Risks — Enable Local Sealed Profile';

  @override
  String get postureGuardianSharesSectionTitle =>
      '2-of-3 Family Guardian Cards (.s3nomi-guardian)';

  @override
  String get pickColdGuardianSharesButton =>
      'Select Guardian Share Files (.s3nomi-guardian)';

  @override
  String get coldGuardianSharesInputLabel => 'Guardian Share URIs or Kit JSON';

  @override
  String get coldGuardianSharesInputHint =>
      'Paste 2+ A-Z2-7 QR codes (legacy sheets accepted)';

  @override
  String get unlockWithGuardianSharesButton => 'Unlock with Guardian Shares';

  @override
  String get keylessOnboardingCardTitle =>
      'Quick Keyless Vault Setup & Key Rotation';

  @override
  String get keylessOnboardingCardSubtitle =>
      'Claim a new vault, pair this device with a 12-character post-quantum code, or apply a rotated S3 key without typing 6 manual fields.';

  @override
  String get onboardingOptionScanQrTitle => 'Scan Pairing QR';

  @override
  String get onboardingOptionImportKitTitle =>
      'Paste Setup Token or Import Kit';

  @override
  String get onboardingOptionPairCodeTitle => 'Pair via 12-Character Code';

  @override
  String get onboardingPickQrFileButton => 'Load QR SVG / File';

  @override
  String get pasteSetupTokenAndClearClipboardButton =>
      'Paste Setup Token & Clear Clipboard';

  @override
  String get clipboardClearedAfterPasteNotice =>
      'Setup token imported into RAM and cleared from the OS clipboard.';

  @override
  String get pairingRelayOriginLabel => 'Pairing Relay Origin';

  @override
  String get pairingRelayOriginHint => 'https://s3nomi.net';

  @override
  String get startPairingCodeButton => 'Generate 12-Character Pairing Code';

  @override
  String get cancelPairingCodeButton => 'Cancel Pairing Code';

  @override
  String pairingCodeInstructions(int seconds) {
    return 'Enter this 12-character SLOT4-SAS4-PIN4 code on your s3nomi.net /welcome or Key Rotation screen within ${seconds}s. Your local PIN4 never leaves this device.';
  }

  @override
  String pairingCodeCountdownLabel(int seconds) {
    return 'Expires in ${seconds}s — waiting for X-Wing hybrid seal…';
  }

  @override
  String get checkPairingCodeNowButton => 'Check Pairing Status Now';

  @override
  String visualVaultFingerprintLabel(String words) {
    return 'Vault & Build Fingerprint: $words';
  }

  @override
  String get objectPathEncryptionModeTitle =>
      'Object Path & Filename Privacy Mode';

  @override
  String get objectPathModeEncryptedSivLabel =>
      'Encrypted Paths (Prefix-Preserving SIV — Default)';

  @override
  String get objectPathModeEncryptedSivSubtitle =>
      'Encrypts folder and file names deterministically (base64url without extensions) while preserving virtual folders and --require-opaque-keys.';

  @override
  String get objectPathModeCleartextLabel =>
      'Cleartext Paths (External S3 CLI Interop)';

  @override
  String get objectPathModeCleartextSubtitle =>
      'Keeps S3 object keys readable by external AWS/rclone CLIs (use path-style: addressing_style = path, force_path_style = true, -o s3.bucket-lookup=path). Never place PII or ePHI in cleartext filenames.';

  @override
  String get rotationAppliedResealPrompt =>
      'S3 credentials rotated while preserving your Vault Key. Enter your Local Unlock Passphrase to re-seal .s3nomi-profile.v3 atomically.';

  @override
  String get resealProfileAfterRotationButton =>
      'Re-Seal Profile with Rotated Key';

  @override
  String get errorPairingCodeInvalid =>
      'Invalid 12-character pairing code. Enter all three 4-character groups (e.g. K7M4-9R2W-T8X3).';

  @override
  String get errorPairingSasMismatch =>
      'Pairing verification failed (SAS/PIN mismatch or tampered relay ciphertext). Cancel and generate a fresh 12-character code.';

  @override
  String get errorPairingSlotExpired =>
      'Pairing code expired or was already consumed (120-second limit). Generate a new 12-character code.';

  @override
  String get scanOnboardingQrCameraButton => 'Scan QR with Camera';

  @override
  String get errorCameraPermissionDenied =>
      'Camera access was denied. Enable camera permission in system settings, or load a QR image/SVG file, paste a setup token, or pair via 12-character code.';

  @override
  String get errorCameraUnavailable =>
      'No camera is available on this device or browser policy blocks camera capture. Load a QR file, paste a setup token, or pair via 12-character code.';

  @override
  String get recoverVaultWithFamilyButton => 'Recover Vault with Family';

  @override
  String get helpFamilyMemberRecoverButton => 'Help a Family Member Recover';

  @override
  String get guardianRecoverySheetTitle => 'Family Guardian Vault Recovery';

  @override
  String get guardianRecoverySheetSubtitle =>
      'Restore access via a remote phone call with family helpers (zero travel, zero key exposure on helper devices) or scan 2 safety cards offline.';

  @override
  String get guardianWorkflowPhoneCallTab => 'Phone Call with Family';

  @override
  String get guardianWorkflowOfflineScanTab => 'Scan 2 Safety Cards';

  @override
  String get guardianWorkflowHelperSendTab => 'Help Family Member';

  @override
  String get guardianPhoneCallStep1Helper =>
      'Optional: Scan or load your printed Share #1 Fridge Safety Card first so you only need 1 family helper on the phone.';

  @override
  String guardianQuorumProgressReadyBadge(
    int collected,
    int required,
    String setCode,
  ) {
    return '$collected of $required shares ready ✓ (Set $setCode)';
  }

  @override
  String guardianSecondRescueCodePrompt(
    int collected,
    int required,
    String setCode,
  ) {
    return '$collected of $required shares received ✓ (Set $setCode) — Read this next Rescue Code to your next helper:';
  }

  @override
  String get guardianScanSafetyCardCameraButton =>
      'Scan Safety Card with Camera';

  @override
  String get guardianLoadSafetyCardFileButton =>
      'Load Safety Card File (.s3nomi-guardian / SVG)';

  @override
  String get guardianManualShareUriLabel => 'Or Paste Safety Card URI';

  @override
  String get guardianManualShareUriHint => 'ABCD2345... (legacy URIs accepted)';

  @override
  String get guardianStageShareButton => 'Add Safety Card';

  @override
  String get guardianClearStagedSharesButton => 'Reset Scanned Cards';

  @override
  String get guardianGetRescueCodeButton => 'Get 12-Character Rescue Code';

  @override
  String guardianPhoneCallCodeInstructions(int seconds) {
    return 'Read this 12-character code to your family helper within ${seconds}s. Their device forwards only their encrypted share — your Vault Key never enters their device memory.';
  }

  @override
  String guardianOfflineScanInstructions(int threshold) {
    return '100% offline rescue: scan or select $threshold safety cards from the same Set (#XXXX) to reconstruct your vault in local RAM.';
  }

  @override
  String get guardianOfflineManifestToggleTitle =>
      'Offline Autonomi P2P Manifest Rescue (Gateway Offline)';

  @override
  String get guardianOfflineManifestToggleSubtitle =>
      'Mount an attached K_rec-sealed .s3nomi-manifest.v3 directly into Read-Only Out-of-Band P2P Recovery without contacting the s3nomi gateway.';

  @override
  String get guardianHelperSelectHeldShareLabel => 'Select Held Family Share';

  @override
  String get guardianHelperNoHeldSharesHint =>
      'No saved family shares yet — pick a .s3nomi-guardian file below or add shares in Settings → Family Shares Held.';

  @override
  String get guardianHelperPickOneOffShareButton =>
      'Select .s3nomi-guardian File';

  @override
  String get guardianHelperPairingCodeLabel =>
      'Family Member\'s 12-Character Rescue Code';

  @override
  String get guardianHelperPairingCodeHint => 'K7M4-9R2W-T8X3';

  @override
  String get guardianHelperSendShareButton =>
      'Verify SAS & Send Encrypted Share';

  @override
  String get guardianHelperShareSentSuccess =>
      'Encrypted Guardian share sealed via X-Wing and sent! Zero family vault keys touched this device.';

  @override
  String get stolenDeviceRotationBannerTitle => 'Was Your Old Device Stolen?';

  @override
  String get stolenDeviceRotationBannerBody =>
      'Deactivate your old device\'s S3 credentials on the gateway in one click while keeping your Vault Key intact, then mint a fresh 2-of-3 Family Safety Net to supersede any stolen Fridge Card.';

  @override
  String get deactivateStolenDeviceButton => 'Deactivate Old Device Access';

  @override
  String get stolenDeviceRotatedSupersedePrompt =>
      'Old device S3 access deactivated! Re-seal your local profile if prompted, and mint a fresh 2-of-3 Family Safety Net now to supersede your old cards.';

  @override
  String get mintSupersedingGuardianSetButton => 'Mint Fresh 2-of-3 Safety Net';

  @override
  String get familySafetyNetSectionTitle =>
      'Family Safety Net (Zero-Custody Shamir Recovery)';

  @override
  String get familySafetyNetSectionSubtitle =>
      'Split an encrypted recovery capsule across 2-of-3 (Grandparent Preset) or up to 5 cards. No single card reveals your account name, bucket, or keys.';

  @override
  String get setUpFamilySafetyNetButton => 'Set Up Family Safety Net (2-of-3)';

  @override
  String get guardianWizardTitle => 'Set Up Family Safety Net';

  @override
  String get guardianQuorumPresetLabel =>
      'Recovery Quorum (Cards Needed of Total Cards)';

  @override
  String get guardianQuorumPresetGrandparent2of3 =>
      '2-of-3 Cards — Grandparent Preset (Recommended)';

  @override
  String guardianQuorumPresetOption(int threshold, int total) {
    return '$threshold-of-$total Cards';
  }

  @override
  String get guardianIncludeManifestToggleTitle =>
      'Attach Encrypted P2P Manifest Snapshot (.s3nomi-guardian-kit)';

  @override
  String get guardianIncludeManifestToggleSubtitle =>
      'Seals your current Autonomi DataMap coordinates with a fresh nonce under K_rec so family can recover files directly from Autonomi even if the gateway is offline.';

  @override
  String get guardianMintCardsButton => 'Generate Family Safety Cards';

  @override
  String guardianMintedSetHeader(String setBadge, int threshold, int total) {
    return 'Family Safety Net Ready — Set $setBadge ($threshold-of-$total)';
  }

  @override
  String get guardianShare1FridgeRoleTitle =>
      'Card #1 — Fridge / Binder Safety Card (Printable 21:1 SVG)';

  @override
  String get guardianShare1FridgeRoleSubtitle =>
      'Print and keep at home. Contains zero readable account names, buckets, or keys — safe from casual visitors.';

  @override
  String get guardianShare2PrimaryHelperTitle =>
      'Card #2 — Primary Family Helper (Grandchild / Relative)';

  @override
  String get guardianShare3BackupHelperTitle =>
      'Card #3 — Backup Helper / Estate Papers';

  @override
  String guardianShareExtraHelperTitle(int index) {
    return 'Card #$index — Additional Family Helper';
  }

  @override
  String get guardianExportPrintableFridgeSvgButton =>
      'Save Printable Fridge Safety Sheet (.svg)';

  @override
  String get guardianPlainMatrixToggleTitle => 'Wall Art / Plain Matrix (.svg)';

  @override
  String get guardianPlainMatrixToggleSubtitle =>
      'Exports an unbranded black-on-white QR matrix sheet with no titles, labels, or app identifiers (still scans cleanly inside the app).';

  @override
  String get guardianExportPlainMatrixSvgButton =>
      'Save Plain Matrix QR Sheet (.svg)';

  @override
  String guardianExportHelperShareFileButton(int index) {
    return 'Export Card #$index File';
  }

  @override
  String guardianPreviewShareQrButton(int index) {
    return 'Show Card #$index QR';
  }

  @override
  String get familySharesHeldSectionTitle => 'Family Shares Held for Relatives';

  @override
  String get familySharesHeldSectionSubtitle =>
      'Store opaque .s3nomi-guardian cards for family members in 0600 local storage labeled only by nickname and Set #XXXX.';

  @override
  String get heldGuardianNicknameLabel =>
      'Relative Nickname (e.g. Grandma Rose)';

  @override
  String get importHeldGuardianShareButton =>
      'Save Relative\'s .s3nomi-guardian Card';

  @override
  String heldGuardianShareCardSubtitle(
    String setBadge,
    int shareIndex,
    int total,
    int threshold,
  ) {
    return 'Set $setBadge • Card #$shareIndex of $total ($threshold-of-$total)';
  }

  @override
  String get nonPersistentAclVolumeWarning =>
      'Saved onto a FAT32/exFAT or non-ACL volume that does not enforce OS user permissions. Keep this removable drive physically secured.';

  @override
  String get settingsCategoryAppearance => 'Appearance';

  @override
  String get settingsCategoryStorage => 'Storage';

  @override
  String get settingsCategorySecurity => 'Security';

  @override
  String get settingsCategoryRecovery => 'Recovery';

  @override
  String get settingsCategoryDiagnostics => 'Diagnostics';

  @override
  String get connectionTabSignIn => 'Sign In';

  @override
  String get connectionTabAdvanced => 'Advanced';

  @override
  String get connectionTabRecovery => 'Recovery';

  @override
  String get connectionTabSharedLink => 'Shared Link';

  @override
  String get advancedGatewayCredentialsTitle => 'Gateway & Credentials';

  @override
  String get advancedVaultPassphraseTitle => 'Vault Passphrase & Encryption';

  @override
  String get importGuardianClaimButton => 'Import Guardian Claim';

  @override
  String get shareableUploadPromptTitle => 'Make this upload shareable?';

  @override
  String get shareableUploadPromptMessage =>
      'Immediate shareable uploads commit standalone at the 18 MB sync quota floor per small file. Standard Fast upload spools and batches normally, and individual files can still be re-uploaded for sharing later from the file menu.';

  @override
  String get shareableUploadRememberChoiceLabel => 'Remember my choice';

  @override
  String get shareableUploadMakeShareableButton => 'Make Shareable';

  @override
  String get shareableUploadStandardFastButton => 'Standard Upload';

  @override
  String get shareableUploadPreferenceSectionTitle =>
      'Shareable Upload Preference';

  @override
  String get shareableUploadPreferenceSectionSubtitle =>
      'Choose how Fast Mode handles files under 18 MB when link sharing is enabled for your account. Sync Mode and files over 18 MB are always uploaded shareable.';

  @override
  String get shareableUploadPrefAskLabel => 'Ask every time';

  @override
  String get shareableUploadPrefAlwaysLabel => 'Always make shareable';

  @override
  String get shareableUploadPrefNeverLabel => 'Standard Fast upload';

  @override
  String get reuploadForShareDialogTitle => 'Re-upload file for sharing?';

  @override
  String reuploadForShareDialogMessage(String fileName, String estimatedSize) {
    return '$fileName was uploaded in batched or spooled mode and must be re-uploaded as a standalone committed object before a share link can be created. Re-uploading will consume upload quota (estimated at least $estimatedSize).';
  }

  @override
  String get reuploadForShareConfirmButton => 'Re-upload & Share';

  @override
  String reuploadForShareProgressTitle(String fileName) {
    return 'Re-uploading $fileName as standalone…';
  }

  @override
  String reuploadForShareFailedSnackbar(String error) {
    return 'Failed to re-upload file for sharing: $error';
  }

  @override
  String get initialProfileSealPromptTitle =>
      'Save Encrypted Local Profile Before Continuing';

  @override
  String get initialProfileSealPromptDescription =>
      'Set a Local Unlock Passphrase to seal your imported credentials into .s3nomi-profile.v3 on this device so closing s3nomi does not erase them.';

  @override
  String get initialProfileSealConfirmButton => 'Seal Local Profile & Continue';

  @override
  String get initialProfileSealSkipButton =>
      'Continue Without Saving (RAM-Only)';

  @override
  String get installVerifiedApkUpdateButton =>
      'Download & Install Verified APK';

  @override
  String get installingVerifiedApkUpdateButton => 'Verifying & Staging APK…';

  @override
  String get apkUpdatePermissionRequiredNotice =>
      'Enable \"Install unknown apps\" for s3nomi in Android Settings to install verified updates in place.';

  @override
  String apkUpdatePromptLaunchedNotice(String version) {
    return 'Verified update $version staged. Confirm the Android system prompt to finish updating.';
  }

  @override
  String get apkUpdateInstallCancelledNotice =>
      'Android update installation was cancelled.';

  @override
  String apkUpdateInstallFailedBanner(String details) {
    return 'Android update installer failed: $details';
  }

  @override
  String get onboardingTokenInputHint =>
      'Paste setup token or recovery payload';

  @override
  String get recoveryKitPlaintextKeyNotice =>
      'This Recovery Kit file stores your unencrypted vault key directly on disk. Anyone with this file can unlock your vault without a passphrase—keep it offline or encrypted, and do not mix it with Passphrase Setup on the same vault.';

  @override
  String get connVaultPassphraseSetupTitle => 'Enter Vault Passphrase';

  @override
  String get connVaultPassphraseSetupNewTitle => 'Create Vault Passphrase';

  @override
  String connVaultPassphraseSetupBody(String bucket, String endpoint) {
    return 'Connection details imported for $bucket ($endpoint). Enter your Vault Passphrase to unlock this existing vault.';
  }

  @override
  String connVaultPassphraseSetupNewBody(String bucket, String endpoint) {
    return 'Connection details imported for $bucket ($endpoint). This vault is empty—choose a strong Vault Passphrase and confirm it to initialize your vault.';
  }

  @override
  String get connVaultPassphraseProbingLabel =>
      'Checking whether this vault is new or already initialized...';

  @override
  String get connVaultPassphraseProbeOfflineNotice =>
      'Could not check vault status right now. Enter your Vault Passphrase and we will check when connecting.';

  @override
  String get connVaultInitializeSubmitButton => 'Initialize & Unlock Vault';

  @override
  String get connVaultUnlockSubmitButton => 'Unlock Vault';

  @override
  String get connVaultCancelButton => 'Cancel / Change Account';

  @override
  String get wipeSealedProfileDialogTitle => 'Wipe Local Sealed Profile?';

  @override
  String get wipeSealedProfileDialogBody =>
      'This permanently overwrites and deletes the local sealed profile (.s3nomi-profile.v3) from this device. Your remote vault data is untouched, but you will need your Vault Passphrase and S3 connection details (or your Complete Recovery Kit / 2-of-3 Family Guardian cards) to sign back in.';

  @override
  String get wipeSealedProfileCancelButton => 'Cancel';

  @override
  String get wipeSealedProfileConfirmButton => 'Wipe Local Profile';

  @override
  String get wipeSealedProfileSuccessMessage =>
      'Local sealed profile (.s3nomi-profile.v3) securely wiped and removed from this device.';

  @override
  String get wipeSealedProfileAlreadyCleanMessage =>
      'No local sealed profile was present on this device — local storage is already clean.';

  @override
  String wipeSealedProfileFailedMessage(String details) {
    return 'Failed to wipe local sealed profile: $details';
  }

  @override
  String get offlineCiphertextModeDialogTitle => 'Enable Ciphertext Mode?';

  @override
  String get offlineCiphertextModeDialogBody =>
      'Ciphertext Mode skips decryption and will make encrypted vault files unreadable within the app. Files can only be downloaded as raw encrypted ciphertext, and encrypted .s3nomi-manifest.v3 manifests cannot be opened without unlocking keys—only unencrypted .ndjson coordinate manifests work in Ciphertext Mode.';

  @override
  String get offlineCiphertextModeCancelButton => 'Keep Decryption On';

  @override
  String get offlineCiphertextModeConfirmButton => 'Enable Ciphertext Mode';

  @override
  String get offlineAutodetectedCardBadge =>
      'Saved recovery files found on this device';

  @override
  String get offlineAutodetectedTitle => 'Saved Recovery Files Detected';

  @override
  String get offlineAutodetectedBody =>
      'We found recovery file(s) saved on this device. Use them for quick offline recovery, or switch to Advanced Recovery to pick files manually.';

  @override
  String get offlineAutodetectedManifestSection => 'Detected Manifest';

  @override
  String get offlineAutodetectedCredentialSection => 'Detected Unlock Key';

  @override
  String get offlineAutodetectedSealedProfileLabel =>
      'Local Sealed Profile (.s3nomi-profile.v3)';

  @override
  String get offlineAutodetectedUseFilesButton => 'Use Detected Files';

  @override
  String get offlineAutodetectedAdvancedButton => 'Advanced Recovery';

  @override
  String get offlineAutodetectedBackButton => 'Use Detected Local Files';

  @override
  String get qrScannerAlignPrompt => 'Align QR code inside frame';

  @override
  String get qrScannerCancelSemantic => 'Cancel QR scan';

  @override
  String get qrScannerFlashOffLabel => 'Flash Off';

  @override
  String get qrScannerFlashOnLabel => 'Flash On';

  @override
  String get qrScannerTurnFlashOnSemantic => 'Turn flash on';

  @override
  String get qrScannerTurnFlashOffSemantic => 'Turn flash off';

  @override
  String get connSaveProfileSwitchTitle => 'Save Profile';

  @override
  String get connSaveProfileSwitchSubtitle =>
      'Encrypts and saves a local sealed profile (.s3nomi-profile.v3) on this device under your vault passphrase.';

  @override
  String get connEphemeralModeActiveSubtitle =>
      'Ephemeral (RAM only): No local profile is saved. Keys and credentials are wiped when locked or closed.';

  @override
  String get connEphemeralWarnDialogTitle => 'Switch to Ephemeral Mode?';

  @override
  String get connEphemeralWarnDialogBody =>
      'No local profile will be saved on this device. Your credentials and vault key stay in RAM only and are wiped when the app locks or closes. Next time, you will need your Setup QR or Setup Token (or S3 credentials) and your Vault Passphrase to sign back in.';

  @override
  String get connEphemeralWarnCancelButton => 'Keep Save Profile';

  @override
  String get connEphemeralWarnConfirmButton => 'Use Ephemeral Mode';

  @override
  String get activeVaultSessionTitle => 'Active Vault Session';

  @override
  String get activeManifestRecoverySessionSubtitle =>
      'Offline manifest recovery is active. You can seal a local profile for faster future unlocks or exit recovery.';

  @override
  String get scheduledMaintenanceBannerTitle => 'Scheduled Maintenance';

  @override
  String scheduledMaintenanceWindowRange(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return 'Scheduled window (UTC/Zulu): $startsAtZulu – $endsAtZulu';
  }

  @override
  String get scheduledMaintenanceBackupReminder =>
      'Back up your bucket coordinate manifests (.s3nomi-manifest.v3 / .ndjson) in a safe offline place so your files remain recoverable from Autonomi P2P while the gateway is offline.';

  @override
  String get scheduledMaintenancePersistentNote =>
      'This notice remains visible until the server confirms all clear.';

  @override
  String get scheduledMaintenanceBackupManifestButton => 'Back Up Manifest';

  @override
  String scheduledMaintenanceBannerSemanticLabel(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return 'Scheduled maintenance alert, $startsAtZulu to $endsAtZulu UTC/Zulu. Back up your bucket manifests safely offline. Active until the server confirms all clear.';
  }

  @override
  String get datamapEncryptionSectionTitle => 'Bucket DataMap Encryption';

  @override
  String get datamapEncryptionTenantSealedTitle =>
      'Hybrid-PQ Client-Sealed (s3dm1:)';

  @override
  String get datamapEncryptionTenantSealedSubtitle =>
      'Object DataMaps are sealed locally to your X25519 + ML-KEM-768 tenant key. The gateway cannot read committed DataMaps at rest or during proxy reads.';

  @override
  String datamapEncryptionFingerprintLabel(String fingerprint) {
    return 'DataMap key fingerprint: $fingerprint';
  }

  @override
  String get datamapEncryptionGatewayInteropTitle =>
      'Gateway Interop Mode (Unsealed)';

  @override
  String get datamapEncryptionGatewayInteropSubtitle =>
      'DataMaps remain unsealed on the gateway so external S3 clients (rclone, restic, kopia) can read committed objects via GetObject. Payload bytes stay client-side encrypted.';

  @override
  String get datamapEncryptionUnconfiguredSubtitle =>
      'Bucket DataMap policy has not been synced yet. Keyed vault uploads auto-register Hybrid-PQ client sealing (s3dm1:).';

  @override
  String get datamapEncryptionUnkeyedSubtitle =>
      'Unlock your vault passphrase or recovery kit to activate Hybrid-PQ client-sealed DataMaps (s3dm1:).';
}
