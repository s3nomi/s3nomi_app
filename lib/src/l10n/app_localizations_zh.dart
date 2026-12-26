// ignore_for_file: deprecated_member_use

// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Chinese (`zh`).
class AppLocalizationsZh extends AppLocalizations {
  AppLocalizationsZh([String locale = 'zh']) : super(locale);

  @override
  String get appTitle => 's3nomi 零知识客户端';

  @override
  String get appBarTitle => 's3nomi';

  @override
  String get componentDisplayNoticeTitle => '组件显示提示';

  @override
  String get componentErrorSemanticLabel => '应用程序遇到错误，组件已安全恢复。';

  @override
  String get devnetStatusSemantic => 'Autonomi 测试网状态：已激活';

  @override
  String get devnetActiveBadge => 'Autonomi 测试网已激活';

  @override
  String get devnetActiveShortBadge => '测试网在线';

  @override
  String get settingsTooltip => '设置与外观';

  @override
  String get desktopNavRailSemantic => '桌面侧边导航栏';

  @override
  String get navConnectionShort => '连接';

  @override
  String get navConnectionVault => '连接与保险库';

  @override
  String get navVaultShort => '保险库';

  @override
  String get navBucketsShort => '存储桶';

  @override
  String get navStorageShort => '存储';

  @override
  String get navStorageExplorer => '存储浏览器';

  @override
  String navigatedToAnnouncement(String destination) {
    return '已切换到$destination';
  }

  @override
  String switchedToBucketAnnouncement(String bucket) {
    return '已切换到存储桶 $bucket';
  }

  @override
  String get addNewBucketTooltip => '添加新存储桶';

  @override
  String deleteBucketTooltip(String bucket) {
    return '删除存储桶 $bucket';
  }

  @override
  String get addStorageBucketTitle => '添加存储桶';

  @override
  String get lazyBucketProvisioningHint => '存储桶将在首次上传对象时在 s3nomi 上按需自动创建。';

  @override
  String get bucketNameLabel => '存储桶名称';

  @override
  String get bucketNameHint => '例如 archive-vault';

  @override
  String get cancelUpper => '取消';

  @override
  String get addUpper => '添加';

  @override
  String get deleteUpper => '删除';

  @override
  String bucketAlreadyExistsError(String bucket) {
    return '存储桶“$bucket”已存在';
  }

  @override
  String bucketAddedSnackbar(String bucket) {
    return '已添加存储桶“$bucket”';
  }

  @override
  String bucketAddedAnnouncement(String bucket) {
    return '已添加存储桶 $bucket';
  }

  @override
  String deleteBucketTitle(String bucket) {
    return '删除存储桶 $bucket？';
  }

  @override
  String deleteBucketConfirmMessage(String bucket) {
    return '确定要删除存储桶“$bucket”及其中的所有对象吗？';
  }

  @override
  String bucketDeletedSnackbar(String bucket) {
    return '已删除存储桶“$bucket”';
  }

  @override
  String bucketDeletedAnnouncement(String bucket) {
    return '已删除存储桶 $bucket';
  }

  @override
  String bucketDeleteGatewayFailedSnackbar(String bucket) {
    return '无法在网关上删除存储桶“$bucket”';
  }

  @override
  String bucketDeleteGatewayFailedAnnouncement(String bucket) {
    return '无法在网关上删除存储桶 $bucket';
  }

  @override
  String bucketDeleteFailedWithReasonSnackbar(String bucket, String error) {
    return '删除存储桶“$bucket”失败：$error';
  }

  @override
  String bucketDeleteFailedWithReasonAnnouncement(String bucket, String error) {
    return '删除存储桶 $bucket 失败：$error';
  }

  @override
  String get dismissSettingsBarrierLabel => '关闭设置';

  @override
  String get settingsAndAppearanceTitle => '设置与外观';

  @override
  String get startingLocalServerAnnouncement => '正在启动本地 s3nomi 守护进程并配置用户与保险库……';

  @override
  String localServerSetupSuccessStatus(
    String message,
    String tenant,
    String bucket,
  ) {
    return '$message。用户“$tenant”与保险库“$bucket”配置完成，连接参数已自动填入。';
  }

  @override
  String localServerSetupSuccessAnnouncement(
    String tenant,
    String bucket,
    String endpoint,
  ) {
    return '已在 $endpoint 上完成用户 $tenant 与保险库 $bucket 配置，表单信息已自动填入。';
  }

  @override
  String startLocalServerFailed(String error) {
    return '启动本地 s3nomi 服务器失败：$error';
  }

  @override
  String invalidEndpointConfig(String error) {
    return '端点配置无效：$error';
  }

  @override
  String invalidBucketConfig(String error) {
    return '存储桶配置无效：$error';
  }

  @override
  String invalidTenantConfig(String error) {
    return '租户配置无效：$error';
  }

  @override
  String get missingAwsCredentialsError => '连接失败：必须填写 AWS 访问密钥 ID 和秘密访问密钥。';

  @override
  String get missingPassphraseError => '零知识加密与解密需要填写保险库主口令。';

  @override
  String connectingToGatewayAnnouncement(String endpoint) {
    return '正在连接位于 $endpoint 的 s3nomi 网关……';
  }

  @override
  String gatewayErrorStatus(String message) {
    return '网关错误：$message';
  }

  @override
  String connectionFailedStatus(String error) {
    return '连接失败：$error';
  }

  @override
  String get zeroKnowledgeShieldIconSemantic => '零知识安全盾牌图标';

  @override
  String get connectionHeaderTitle => 's3nomi 零知识保险库';

  @override
  String get connectionHeaderSubtitle => '去中心化 Autonomi 网关客户端与端到端本地加密';

  @override
  String get endpointUrlSemantic => 's3nomi 网关端点 URL 输入框';

  @override
  String get endpointUrlLabel => 's3nomi 网关端点 URL';

  @override
  String get insecureEndpointWarning =>
      '已拦截远程明文 HTTP 端点。请使用 HTTPS（或本地回环地址 http://127.0.0.1、http://[::1]、http://localhost）以保护凭据安全。';

  @override
  String get insecureEndpointRejectedError =>
      '连接已拦截：网关端点不安全（必须使用 HTTPS 或本地回环地址以防止明文凭据泄露）。';

  @override
  String get tenantIdSemantic => '租户标识符输入框';

  @override
  String get tenantIdLabel => '租户 ID';

  @override
  String get defaultBucketSemantic => '默认存储桶名称输入框';

  @override
  String get defaultBucketLabel => '默认存储桶';

  @override
  String get awsAccessKeySemantic => 'AWS 访问密钥 ID 输入框';

  @override
  String get awsAccessKeyLabel => 'AWS 访问密钥 ID';

  @override
  String get awsSecretKeySemantic => 'AWS 秘密访问密钥输入框';

  @override
  String get awsSecretKeyLabel => 'AWS 秘密访问密钥';

  @override
  String get masterPassphraseSemantic => '用于零知识加密的客户端主口令输入框';

  @override
  String get masterPassphraseLabel => '客户端主口令（零知识）';

  @override
  String get masterPassphraseHelper => '用于在上传前于内存中执行 ChaCha20-Poly1305 加密';

  @override
  String get passphraseStrengthWeak => '口令强度较弱';

  @override
  String get passphraseStrengthFair => '中等保护强度';

  @override
  String get passphraseStrengthGood => '良好保护强度';

  @override
  String get passphraseStrengthStrong => '高强度零知识保险库';

  @override
  String get startingLocalServerSemantic => '正在启动本地 s3nomi 服务器并配置用户';

  @override
  String get startLocalServerSemantic => '启动本地 s3nomi 服务器、配置用户与保险库并自动填充表单';

  @override
  String get startingLocalServerButton => '正在配置用户并启动开发沙盒……';

  @override
  String get startLocalServerButton => '启动本地 s3nomi 服务器（开发沙盒）';

  @override
  String get connectingToGatewaySemantic => '正在连接网关';

  @override
  String get connectToGatewaySemantic => '连接到 s3nomi 网关';

  @override
  String get connectToGatewayButton => '连接网关';

  @override
  String gatewayConnectionStatusSemantic(String message) {
    return '网关连接状态：$message';
  }

  @override
  String switchedDesignSystemAnnouncement(String system, String activeShell) {
    return '设计系统已切换为 $system（当前外壳：$activeShell）';
  }

  @override
  String themeModeChangedAnnouncement(String mode) {
    return '主题模式已更改为$mode';
  }

  @override
  String appliedPresetThemeAnnouncement(String name, String wcagRating) {
    return '已应用预设主题 $name，无障碍标准：$wcagRating';
  }

  @override
  String screenLayoutUpdatedAnnouncement(String pref) {
    return '屏幕布局偏好已更新为 $pref';
  }

  @override
  String get closeSettingsSemantic => '关闭设置';

  @override
  String get settingsSubtitle => '自定义设计系统、无障碍高对比度配色预设、深色模式、响应式布局及界面语言。';

  @override
  String detectedPlatformBanner(String platform, String activeShell) {
    return '检测到平台：$platform | 当前外壳：$activeShell';
  }

  @override
  String get themeBrightnessModeTitle => '主题明暗模式';

  @override
  String get themeModeSystem => '跟随系统（自动）';

  @override
  String get themeModeLight => '浅色模式';

  @override
  String get themeModeDark => '深色模式';

  @override
  String get accessibleColorPresetsTitle => '无障碍配色预设 (WCAG AAA)';

  @override
  String get screenLayoutModeTitle => '屏幕布局模式';

  @override
  String get layoutPrefAutoTitle => '自动响应式布局（自适应断点 800 dp）';

  @override
  String get layoutPrefAutoSubtitle => '根据窗口宽度在侧边导航栏与紧凑底部导航之间自动切换';

  @override
  String get layoutPrefDesktopTitle => '桌面 / 平板宽屏专用模式';

  @override
  String get layoutPrefDesktopSubtitle => '宽敞的侧边导航栏与分栏数据视图';

  @override
  String get layoutPrefCompactTitle => '紧凑小屏（窗口 / 手机）模式';

  @override
  String get layoutPrefCompactSubtitle => '适合单手操作的底部导航栏与单列卡片布局';

  @override
  String get designSystemShellTitle => '界面设计系统外壳';

  @override
  String get designSystemAutoTitle => '系统默认（自动）';

  @override
  String designSystemAutoSubtitle(String osName, String resolvedName) {
    return '匹配宿主操作系统 ($osName -> $resolvedName)';
  }

  @override
  String get designSystemMaterialTitle => 'Material 3 (Android / Linux / BSD)';

  @override
  String get designSystemMaterialSubtitle => 'Google Material Design 3 自适应组件风格';

  @override
  String get designSystemCupertinoTitle => 'Cupertino (macOS / iOS)';

  @override
  String get designSystemCupertinoSubtitle => 'Apple 人机界面指南风格与导航体验';

  @override
  String get designSystemFluentTitle => 'Fluent UI (Windows)';

  @override
  String get designSystemFluentSubtitle =>
      'Microsoft Windows 11 Fluent 设计体系与云母质感';

  @override
  String get selectedState => '已选中';

  @override
  String get notSelectedState => '未选中';

  @override
  String themeModeOptionSemantic(String label, String selectionState) {
    return '$label主题模式。$selectionState';
  }

  @override
  String presetOptionSemantic(
    String name,
    String description,
    String wcagRating,
    String selectionState,
  ) {
    return '$name。$description。合规等级：$wcagRating。$selectionState';
  }

  @override
  String optionWithSubtitleSemantic(
    String title,
    String subtitle,
    String selectionState,
  ) {
    return '$title。$subtitle。$selectionState';
  }

  @override
  String get defaultTenantName => '默认租户';

  @override
  String monthlyQuotaSemanticsPart(String used, String total) {
    return '，月度配额已用 $used / 共 $total';
  }

  @override
  String pendingUploadsSemanticsPart(String count) {
    return '，另有 $count 个待提交暂存上传任务';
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
    return '租户 $tenantName 存储配额：已使用 $used，总计 $total（百分之 $percent）$monthlyPart$pendingPart';
  }

  @override
  String tenantStorageQuotaTitle(String tenantName) {
    return '租户存储配额 ($tenantName)';
  }

  @override
  String get storageQuotaProgressBarSemantic => '存储配额使用率进度条';

  @override
  String monthlyQuotaLabel(String used, String total) {
    return '月度流量：$used / $total';
  }

  @override
  String pendingSpoolUploadsLabel(String count) {
    return '待提交暂存上传：$count';
  }

  @override
  String get returningToBucketExplorerAnnouncement => '正在返回存储桶浏览器';

  @override
  String get backToBucketExplorerSemantic => '返回存储桶浏览器视图';

  @override
  String get backToBucketExplorerTooltip => '返回存储桶浏览器';

  @override
  String get durabilityInspectorTitle => '持久性检查器';

  @override
  String get noObjectSelectedCardSemantic => '尚未选择用于持久性检查的对象提示卡片';

  @override
  String get noObjectSelectedTitle => '未选择任何对象';

  @override
  String get noObjectSelectedDescription =>
      '请从存储浏览器中选择一个加密对象，以检查其实时 Autonomi 去中心化网络坐标、数据映射地址及分片偏移量。';

  @override
  String get returnToStorageExplorerButton => '返回存储浏览器';

  @override
  String get datamapPendingSpooled => '待提交（已暂存于本地网关）';

  @override
  String get datamapPendingIngestion => '等待分片写入网络';

  @override
  String durabilityInspectorObjectTitle(String key) {
    return '持久性检查器：$key';
  }

  @override
  String durabilityCoordinatesCardSemantic(String key) {
    return '对象 $key 的 Autonomi 去中心化坐标与持久性验证卡片';
  }

  @override
  String get autonomiCoordinatesHeader => 'Autonomi 去中心化网络坐标';

  @override
  String get datamapRootHashLabel => 'DataMap 根哈希 (x-amz-meta-datamap)：';

  @override
  String get spoolBatchOffsetLabel => '暂存批次偏移量 (x-amz-meta-batch-offset)：';

  @override
  String get constituentFileLengthLabel => '原始文件长度 (x-amz-meta-file-length)：';

  @override
  String bytesCountValue(String count) {
    return '$count 字节';
  }

  @override
  String get swarmVerifiedSemantic =>
      '验证状态：对象分片已分散存储至 Autonomi P2P 网络并通过 25 个节点验证。';

  @override
  String get swarmVerifiedBanner => '对象分片已分散存储至 Autonomi P2P 网络（已验证 25 个节点）。';

  @override
  String get swarmPendingSemantic =>
      '验证状态：对象已暂存于本地网关缓存，正在等待提交至 Autonomi P2P 网络。';

  @override
  String get swarmPendingBanner => '对象已暂存于本地网关缓存 — 正在等待提交至 Autonomi P2P 网络。';

  @override
  String get randomPayloadPlaceholder => '[4096 字节伪随机 CSPRNG 二进制流]';

  @override
  String get generatedRandomPayloadAnnouncement =>
      '已生成 4096 字节伪随机 CSPRNG 二进制流并封装为 S3N v3 信封，可随时上传。';

  @override
  String failedGenerateRandomBytesError(String error) {
    return '生成随机字节失败：$error';
  }

  @override
  String fileNotFoundError(String filePath) {
    return '未找到文件：$filePath';
  }

  @override
  String zeroCopyFileLoadedPlaceholder(int len, String fileName) {
    return '[已通过零拷贝加载文件：来自 $fileName 的 $len 字节]';
  }

  @override
  String loadedFileAnnouncement(String fileName, int len, String hashPrefix) {
    return '已加载文件 $fileName，共 $len 字节。BLAKE3：$hashPrefix';
  }

  @override
  String loadedFileSnackbar(String fileName, int len) {
    return '已通过零拷贝句柄加载 $fileName（$len 字节）';
  }

  @override
  String errorReadingFile(String error) {
    return '读取文件出错：$error';
  }

  @override
  String get payloadEncryptedAnnouncement =>
      '载荷已使用全新 CSPRNG 随机数通过 ChaCha20-Poly1305 S3N v3 信封加密，可随时上传。';

  @override
  String encryptionErrorSnackbar(String error) {
    return '加密出错：$error';
  }

  @override
  String createdOpaqueChunkInfo(String prefix) {
    return '已生成 256B 不透明分片 (BLAKE3: $prefix...)';
  }

  @override
  String chunkSlicingError(String error) {
    return '分片切分出错：$error';
  }

  @override
  String invalidObjectKeySnackbar(String error) {
    return '无效的对象键：$error';
  }

  @override
  String uploadPreparationFailedSnackbar(String error) {
    return '上传准备失败：$error';
  }

  @override
  String uploadObjectToBucketTitle(String bucket) {
    return '上传对象至 $bucket';
  }

  @override
  String get closeUploadDialogSemantic => '关闭上传对话框';

  @override
  String get closeDialogTooltip => '关闭对话框';

  @override
  String get objectKeyNameSemantic => 'S3 对象键名称输入框';

  @override
  String get objectKeyNameLabel => 'S3 对象键名称';

  @override
  String get objectKeyMetadataWarningHelper =>
      '对象键/路径（文件名）与存储桶名称对 S3 网关以明文可见 — 请勿在文件名中包含敏感 PII/PHI 信息。';

  @override
  String get payloadStudioSamplePlaintext => '这是一段绝不能以明文发送的企业内部敏感数据示例。';

  @override
  String get payloadDataSemantic => '载荷数据与文本输入框';

  @override
  String get payloadDataLabel => '载荷数据 / 文本';

  @override
  String get clearExternalPayloadTooltip => '清除已加载载荷并编辑文本';

  @override
  String get loadLocalFileSemantic => '从磁盘路径加载本地文件';

  @override
  String get loadLocalFileActionSemantic => '从输入的本地路径加载文件';

  @override
  String get localFilePathLabel => '本地文件路径（可选）';

  @override
  String get localFilePathHint => '/path/to/local/file.bin';

  @override
  String get loadFileButton => '加载文件';

  @override
  String get browseFileButton => '浏览文件…';

  @override
  String get browseLocalFileSemantic => '浏览设备文件以加载至载荷工作台';

  @override
  String get browseLocalFileDialogTitle => '选择要加载至载荷工作台的文件（最大 64 MB）';

  @override
  String payloadStudioFileTooLargeError(
    String fileName,
    int sizeMb,
    int maxMb,
  ) {
    return '文件“$fileName”（$sizeMb MB）超出载荷工作台 $maxMb MB 的内存上限。请使用存储浏览器中的“上传文件”进行最高 80 GB 的流式上传。';
  }

  @override
  String get encryptInRustSemantic => '在 Rust 中使用 ChaCha20-Poly1305 加密载荷';

  @override
  String get encryptInRustButton => 'Rust 本地加密 (ChaCha20-Poly1305)';

  @override
  String get generateRandomBinarySemantic => '生成 4096 字节伪随机 CSPRNG 二进制流';

  @override
  String get generateRandomBinaryButton => '生成 4KB 随机二进制';

  @override
  String get sliceOpaqueChunkSemantic => '在 Rust 线性内存中切分 256 字节不透明分片';

  @override
  String get sliceOpaqueChunkButton => '切分不透明分片';

  @override
  String payloadBlake3HashSemantic(String hash) {
    return '载荷 BLAKE3 哈希：$hash';
  }

  @override
  String blake3HashLabel(String hash) {
    return 'BLAKE3 哈希：$hash';
  }

  @override
  String get cancelUploadSemantic => '取消上传';

  @override
  String get cancelButton => '取消';

  @override
  String get commitUploadSemantic => '提交上传至 s3nomi 网关';

  @override
  String get commitUploadButton => '提交上传至 s3nomi';

  @override
  String get upToParentFolderTooltip => '返回上级文件夹';

  @override
  String get navigateToParentFolderSemantic => '导航至上级文件夹';

  @override
  String get newFolderButton => '新建文件夹';

  @override
  String get createNewFolderSemantic => '在当前前缀路径下新建文件夹';

  @override
  String get rootCrumbLabel => '根目录';

  @override
  String get deleteButton => '删除';

  @override
  String get deleteFolderTitle => '删除文件夹';

  @override
  String deleteFolderConfirmMessage(String folder) {
    return '确定要删除文件夹“$folder”及其全部内容吗？此操作无法撤销。';
  }

  @override
  String get deleteFileTitle => '删除文件';

  @override
  String deleteFileConfirmMessage(String fileKey) {
    return '确定要删除文件“$fileKey”吗？此操作无法撤销。';
  }

  @override
  String invalidFolderNameSnackbar(String error) {
    return '无效的文件夹名称：$error';
  }

  @override
  String get createNewS3FolderTitle => '新建 S3 文件夹';

  @override
  String get folderNamePlaceholder => '文件夹名称（例如 documents）';

  @override
  String get folderNameInputSemantic => '文件夹名称输入框';

  @override
  String get folderNameLabel => '文件夹名称';

  @override
  String get folderNameHint => '例如 documents 或 archives';

  @override
  String get createFolderButton => '创建文件夹';

  @override
  String scanningFolderSemantic(String folderName) {
    return '正在扫描并准备上传文件夹 $folderName';
  }

  @override
  String get scanningDirectorySubtitle => '正在后台线程扫描目录结构……';

  @override
  String get scanningBadge => '正在扫描…';

  @override
  String filesConfirmedProgress(int completed, int total, int percent) {
    return '已确认 $completed / $total 个文件 ($percent%)';
  }

  @override
  String syncingFolderSemantic(String displayName, String statusText) {
    return '正在将文件夹 $displayName 同步至 Autonomi 网络。$statusText。轻触以浏览文件夹。';
  }

  @override
  String datamapLabel(String datamap) {
    return '数据映射：$datamap';
  }

  @override
  String uploadingFileLabel(String fileName) {
    return '正在上传：$fileName';
  }

  @override
  String get preparingDownloadStatus => '正在准备下载……';

  @override
  String filesDownloadedProgress(int completed, int total, int percent) {
    return '已下载 $completed / $total 个文件 ($percent%)';
  }

  @override
  String get defaultDownloadDestinationDisk => '本地磁盘';

  @override
  String downloadingFolderSemantic(
    String displayName,
    String destination,
    String statusText,
  ) {
    return '正在将文件夹 $displayName 下载至 $destination。$statusText。';
  }

  @override
  String downloadingFileLabel(String fileName) {
    return '正在下载：$fileName';
  }

  @override
  String get preparingDeletionStatus => '正在准备删除……';

  @override
  String itemsDeletedProgress(int deleted, int total, int percent) {
    return '已删除 $deleted / $total 项 ($percent%)';
  }

  @override
  String deletingFolderSemantic(String displayName, String statusText) {
    return '正在删除文件夹 $displayName。$statusText。';
  }

  @override
  String deletingFileLabel(String fileName) {
    return '正在删除：$fileName';
  }

  @override
  String autonomiConfirmedDatamapsSnackbar(int count) {
    return 'Autonomi 已确认：更新了 $count 个数据映射';
  }

  @override
  String updatedDatamapsAnnouncement(int count) {
    return '已从 Autonomi 网络更新 $count 个数据映射';
  }

  @override
  String gatewaySyncFailedMessage(String error) {
    return '网关同步失败：$error';
  }

  @override
  String navigatedIntoFolderAnnouncement(String folder) {
    return '已进入文件夹 $folder';
  }

  @override
  String get navigatedUpToRootAnnouncement => '已返回根目录';

  @override
  String navigatedUpToPrefixAnnouncement(String prefix) {
    return '已返回上级 $prefix';
  }

  @override
  String get navigatedToBucketRootAnnouncement => '已跳转至存储桶根目录';

  @override
  String navigatedToPrefixAnnouncement(String prefix) {
    return '已跳转至 $prefix';
  }

  @override
  String get folderAlreadyExistsSnackbar => '文件夹已存在或正在同步中。';

  @override
  String get folderSpooledStatus => '文件夹已暂存至磁盘（Autonomi 正在后台提交）';

  @override
  String datamapConfirmedStatus(String dataMap) {
    return '数据映射已确认：$dataMap';
  }

  @override
  String folderSpooledAnnouncement(String path) {
    return '文件夹 $path 已暂存至网关并在后台提交至 Autonomi';
  }

  @override
  String folderCreatedWithDatamapAnnouncement(String path, String dataMap) {
    return '文件夹 $path 已创建，确认的数据映射为 $dataMap';
  }

  @override
  String failedToSyncFolderMessage(String error) {
    return '同步文件夹失败：$error';
  }

  @override
  String folderAndItemsDeletedAnnouncement(String folderPrefix, int count) {
    return '已删除文件夹 $folderPrefix 及 $count 个项目';
  }

  @override
  String folderDeletedSnackbar(String folderPrefix, int count) {
    return '已删除文件夹 $folderPrefix（共移除 $count 项）';
  }

  @override
  String deleteFolderFailedMessage(String error) {
    return '删除文件夹失败：$error';
  }

  @override
  String objectUploadedToBucketAnnouncement(String key, String bucket) {
    return '对象 $key 已上传至存储桶 $bucket';
  }

  @override
  String errorAddingObjectSnackbar(String error) {
    return '添加对象出错：$error';
  }

  @override
  String scanningAndIndexingFolderAnnouncement(String baseDirName) {
    return '正在扫描并索引文件夹 $baseDirName';
  }

  @override
  String get dismissUpper => '忽略';

  @override
  String get retryUpper => '重试';

  @override
  String uploadPickerTitle(String target) {
    return '上传至 $target';
  }

  @override
  String get uploadPickerMessage => '选择要上传的文件或文件夹，或打开加密载荷工作台';

  @override
  String get uploadFilesOptionTitle => '上传文件';

  @override
  String get uploadFilesOptionSubtitle => '从设备中选择一个或多个文件进行上传';

  @override
  String get uploadFolderOptionTitle => '上传文件夹';

  @override
  String get uploadFolderOptionSubtitle => '选择整个目录并递归上传全部内容';

  @override
  String get payloadStudioOptionTitle => '加密载荷工作台';

  @override
  String get payloadStudioOptionSubtitle =>
      'S3N v3 ChaCha20-Poly1305 加密、BLAKE3 哈希与分片工具';

  @override
  String downloadedObjectSnackbar(String key, String savedPath) {
    return '已将 $key 下载至 $savedPath';
  }

  @override
  String downloadedObjectAnnouncement(String key, String savedPath) {
    return '已成功将 $key 下载至系统下载目录 $savedPath';
  }

  @override
  String downloadFailedSnackbar(String error) {
    return '下载失败：$error';
  }

  @override
  String downloadFailedForObjectAnnouncement(String key, String error) {
    return '下载 $key 失败：$error';
  }

  @override
  String get overwriteExistingFilesTitle => '覆盖现有文件？';

  @override
  String overwriteExistingFilesMessage(int count, String path) {
    return '$path 中已存在 $count 个同名文件，继续操作将覆盖它们。确定继续吗？';
  }

  @override
  String get overwriteButton => '覆盖';

  @override
  String get openFolderMenu => '打开文件夹';

  @override
  String get downloadFolderMenu => '下载文件夹';

  @override
  String get deleteFolderMenu => '删除文件夹';

  @override
  String get downloadFileMenu => '下载文件';

  @override
  String get inspectCoordinatesMenu => '检查网络坐标';

  @override
  String get deleteObjectMenu => '删除对象';

  @override
  String get storageObjectsRefreshedAnnouncement => '存储对象列表已刷新';

  @override
  String objectRemovedFromBucketAnnouncement(String key, String bucket) {
    return '已从存储桶 $bucket 移除对象 $key';
  }

  @override
  String get objectRemovedFromBucketSnackbar => '已从存储桶中移除对象。';

  @override
  String failedToRemoveObjectAnnouncement(String key) {
    return '移除对象 $key 失败';
  }

  @override
  String failedToRemoveObjectKeySnackbar(String key) {
    return '移除对象“$key”失败。';
  }

  @override
  String failedToRemoveObjectError(String error) {
    return '移除对象失败：$error';
  }

  @override
  String get folderOptionsTooltip => '文件夹选项';

  @override
  String folderTileSemantic(String displayName) {
    return '文件夹 $displayName。轻触打开文件夹，右键打开选项菜单。';
  }

  @override
  String folderTileSubtitle(String folder) {
    return '文件夹 • S3 路径前缀 ($folder)';
  }

  @override
  String optionsForFolderSemantic(String displayName) {
    return '文件夹 $displayName 的选项';
  }

  @override
  String get optionsTooltip => '选项';

  @override
  String objectTileSemantic(String displayName, String key, String kbSize) {
    return '对象 $displayName，键 $key，大小 $kbSize KB，零知识加密。右键打开选项菜单。';
  }

  @override
  String objectTileSubtitle(String kbSize, String key) {
    return '$kbSize KB • Autonomi 加密 • $key';
  }

  @override
  String get spooledBadgeTooltip => '已落盘暂存 • 等待提交至 Autonomi';

  @override
  String get spooledBadgeLabel => '已暂存磁盘';

  @override
  String confirmedOnAutonomiTooltip(String dataMap) {
    return 'Autonomi 已确认：$dataMap';
  }

  @override
  String optionsForObjectSemantic(String displayName) {
    return '$displayName 的选项';
  }

  @override
  String get fastModeActiveSemantic => '极速模式已启用。轻触切换为同步模式';

  @override
  String get syncModeActiveSemantic => '同步模式已启用。轻触切换为极速模式';

  @override
  String get fastModeTooltip =>
      '极速模式：上传立即写入本地磁盘缓存（1–2 毫秒），并在后台异步提交至 Autonomi 网络。';

  @override
  String get syncModeTooltip => '同步模式：上传在完成去中心化 Autonomi 网络确认后才返回结果。';

  @override
  String get fastModeEnabledAnnouncement => '已启用极速模式：上传立即暂存至磁盘并在后台异步提交';

  @override
  String get syncModeEnabledAnnouncement => '已启用同步模式：上传等待去中心化 Autonomi 网络提交完成';

  @override
  String get fastModeLabel => '极速模式';

  @override
  String get syncModeLabel => '同步模式';

  @override
  String get refreshObjectsSemantic => '刷新存储对象列表';

  @override
  String get refreshObjectsTooltip => '刷新对象列表';

  @override
  String get uploadButton => '上传';

  @override
  String uploadToBucketTooltip(String bucket) {
    return '上传至存储桶 $bucket';
  }

  @override
  String dropToUploadBanner(String target) {
    return '拖放至此以直接上传到 $target';
  }

  @override
  String rootContentsHeader(int folderCount, int fileCount) {
    return '$folderCount 个文件夹，$fileCount 个文件';
  }

  @override
  String prefixContentsHeader(
    String bucket,
    String prefix,
    int folderCount,
    int fileCount,
  ) {
    return '$bucket/$prefix 内容（$folderCount 个文件夹，$fileCount 个文件）';
  }

  @override
  String get dismissGatewaySyncErrorTooltip => '关闭网关同步错误提示';

  @override
  String get emptyFolderMessage => '此文件夹为空。可将文件或文件夹拖放到此处，或点击下方“上传”按钮。';

  @override
  String uploadedFilesToDiskStatus(int count) {
    return '已将 $count 个文件上传至本地缓存（Autonomi 正在后台提交）';
  }

  @override
  String uploadedFilesIntoFolderStatus(int count, String folder) {
    return '已上传 $count 个文件至 $folder';
  }

  @override
  String partialFolderUploadWarningSnackbar(
    int uploaded,
    int total,
    int errorCount,
    String lastError,
  ) {
    return '已上传 $uploaded / $total 个文件（$errorCount 个文件出错；最后错误：$lastError）';
  }

  @override
  String uploadedFilesIntoPrefixSnackbar(int count, String prefix) {
    return '已上传 $count 个文件至“$prefix”';
  }

  @override
  String uploadedFilesIntoCurrentDirAnnouncement(int count) {
    return '已向当前目录上传 $count 个文件';
  }

  @override
  String filePickerUploadErrorSnackbar(String error) {
    return '文件选择器上传出错：$error';
  }

  @override
  String uploadedFolderIntoPrefixSnackbar(
    String folder,
    int count,
    String prefix,
  ) {
    return '已将文件夹“$folder”（$count 个文件）上传至“$prefix”';
  }

  @override
  String uploadedFolderAnnouncement(String folder, int count) {
    return '已上传文件夹 $folder，共 $count 个文件';
  }

  @override
  String folderPickerUploadErrorSnackbar(String error) {
    return '文件夹选择器上传出错：$error';
  }

  @override
  String downloadedFolderSingleFileSnackbar(String folder, String path) {
    return '已将文件夹“$folder”（1 个文件）下载至 $path';
  }

  @override
  String downloadedFolderMultipleFilesSnackbar(
    String folder,
    int count,
    String path,
  ) {
    return '已将文件夹“$folder”（$count 个文件）下载至 $path';
  }

  @override
  String downloadedFolderSuccessAnnouncement(
    String folder,
    int count,
    String path,
  ) {
    return '已成功将文件夹 $folder（$count 个文件）下载至 $path';
  }

  @override
  String downloadedFolderWarningSnackbar(
    int downloaded,
    String path,
    int failed,
    String error,
  ) {
    return '已下载 $downloaded 个文件至 $path（$failed 个失败：$error）';
  }

  @override
  String downloadedFolderWarningAnnouncement(
    int downloaded,
    int failed,
    String path,
  ) {
    return '已下载 $downloaded 个文件至 $path，其中 $failed 个失败';
  }

  @override
  String failedToDownloadFolderSnackbar(String folder, String error) {
    return '下载文件夹“$folder”失败：$error';
  }

  @override
  String failedToDownloadFolderAnnouncement(String folder, String error) {
    return '下载文件夹 $folder 失败：$error';
  }

  @override
  String downloadedEmptyFolderSnackbar(String folder, String path) {
    return '已将空文件夹“$folder”下载至 $path';
  }

  @override
  String downloadedEmptyFolderAnnouncement(String folder, String path) {
    return '已将空文件夹 $folder 下载至 $path';
  }

  @override
  String downloadFolderFailedSnackbar(String error) {
    return '文件夹下载失败：$error';
  }

  @override
  String dropUploadFailedSnackbar(String error) {
    return '上传失败：$error';
  }

  @override
  String dropUploadSuccessSnackbar(int count, String target) {
    return '已成功将 $count 个项目直接上传至“$target”！';
  }

  @override
  String dropUploadSuccessAnnouncement(int count, String target) {
    return '已通过拖放将 $count 个项目上传至 $target';
  }

  @override
  String get passphraseFeedbackEmpty => '主口令为空。零知识加密必须设置高强度主口令。';

  @override
  String get passphraseFeedbackWeak => '较弱：口令长度应至少为 12 个字符，并混合大小写字母、数字和符号。';

  @override
  String get passphraseFeedbackFair => '一般：中等防护强度。建议使用 12 位以上含特殊符号的口令。';

  @override
  String get passphraseFeedbackGood => '良好：可为您的保险库提供可靠的零知识加密保护。';

  @override
  String get passphraseFeedbackStrong => '极强：高熵密码学主口令，防护强度极佳。';

  @override
  String get presetOceanBlueName => '深海蔚蓝（Autonomi 默认）';

  @override
  String get presetOceanBlueDesc => 's3nomi 标志性深蓝与青色搭配，清晰易读';

  @override
  String get presetForestEmeraldName => '森林翡绿';

  @override
  String get presetForestEmeraldDesc => '沉稳深林绿配色，柔和且具备高对比度';

  @override
  String get presetNordicSlateName => '北欧岩灰';

  @override
  String get presetNordicSlateDesc => '中性建筑岩灰与冷钢色调';

  @override
  String get presetSunsetAmberName => '落日琥珀';

  @override
  String get presetSunsetAmberDesc => '醇厚古铜与琥珀色，高对比度显示';

  @override
  String get presetRoyalPurpleName => '皇家深紫';

  @override
  String get presetRoyalPurpleDesc => '典雅深紫罗兰与薰衣草色调';

  @override
  String get presetHighContrastMonoName => '高对比度黑白';

  @override
  String get presetHighContrastMonoDesc => '极致黑白对比度，专为严苛无障碍阅读设计';

  @override
  String bucketSelectorSemantic(String bucket) {
    return '当前活动存储桶：$bucket';
  }

  @override
  String get synchronizingWithAutonomiStatus => '正在与 Autonomi 同步……';

  @override
  String uploadingFolderFileError(String fileName, String error) {
    return '$fileName 出错：$error';
  }

  @override
  String get downloadedEmptyFolderStatus => '已下载空文件夹 (100%)';

  @override
  String downloadedWithFailuresStatus(int downloaded, int failed) {
    return '已下载 $downloaded 个，失败 $failed 个';
  }

  @override
  String get passphraseVaultKeyReady => '保险库密钥已就绪';

  @override
  String get passphraseFeedbackKeychainReady =>
      '256 位 Argon2id 保险库密钥已在内存中解锁。仅在需要更换密钥时输入新口令。';

  @override
  String get credentialPersistenceSectionTitle => '系统钥匙串与保险库锁定';

  @override
  String get lockVaultButton => '锁定保险库';

  @override
  String get lockVaultSemantic => '锁定保险库并从内存与系统钥匙串中擦除加密密钥';

  @override
  String get vaultLockedAnnouncement => '保险库已锁定，内存中的加密密钥已安全擦除。';

  @override
  String get credentialsForgottenAnnouncement => '已从系统钥匙串和内存中移除保存的凭据。';

  @override
  String get defaultUploadDurabilityTitle => '默认上传持久性模式';

  @override
  String get defaultUploadDurabilitySubtitle =>
      '选择新上传是先写入本地暂存区还是等待 Autonomi 同步提交完成';

  @override
  String get showSecretKeyTooltip => '显示秘密密钥';

  @override
  String get hideSecretKeyTooltip => '隐藏秘密密钥';

  @override
  String get showSecretKeySemantic => '显示 AWS 秘密访问密钥';

  @override
  String get hideSecretKeySemantic => '隐藏 AWS 秘密访问密钥';

  @override
  String get secretKeyVisibleAnnouncement => '已显示 AWS 秘密访问密钥';

  @override
  String get secretKeyHiddenAnnouncement => '已隐藏 AWS 秘密访问密钥';

  @override
  String get showPassphraseTooltip => '显示主口令';

  @override
  String get hidePassphraseTooltip => '隐藏主口令';

  @override
  String get showPassphraseSemantic => '显示主口令';

  @override
  String get hidePassphraseSemantic => '隐藏主口令';

  @override
  String get passphraseVisibleAnnouncement => '已显示主口令';

  @override
  String get passphraseHiddenAnnouncement => '已隐藏主口令';

  @override
  String get confirmMasterPassphraseLabel => '确认主口令（新建保险库）';

  @override
  String get confirmMasterPassphraseSemantic => '新建零知识保险库初始化的确认主口令输入框';

  @override
  String get confirmMasterPassphraseHelper => '请再次输入主口令以确认无拼写错误，然后再初始化此保险库';

  @override
  String get showConfirmPassphraseSemantic => '显示确认口令';

  @override
  String get hideConfirmPassphraseSemantic => '隐藏确认口令';

  @override
  String get confirmPassphraseVisibleAnnouncement => '已显示确认口令';

  @override
  String get confirmPassphraseHiddenAnnouncement => '已隐藏确认口令';

  @override
  String get defaultVaultLabel => '默认';

  @override
  String newVaultConfirmPassphrasePrompt(String bucket) {
    return '检测到“$bucket”为新建保险库。请在下方再次输入主口令以确认并初始化保险库校验信标。';
  }

  @override
  String get passphraseConfirmationMismatchError =>
      '两次输入的口令不一致。请输入完全相同的主口令以初始化此保险库。';

  @override
  String get passphrasesMatchBadge => '口令一致';

  @override
  String get passphrasesMismatchBadge => '口令不一致';

  @override
  String get confirmPassphrasePendingBadge => '需要确认口令';

  @override
  String get confirmAndInitializeVaultButton => '确认并初始化保险库';

  @override
  String get confirmAndInitializeVaultSemantic => '确认主口令并初始化零知识保险库';

  @override
  String get diagnosticsSectionTitle => '本地诊断日志（零遥测）';

  @override
  String get diagnosticsSectionSubtitle =>
      '未捕获的框架与异步错误仅在本地内存中脱敏记录（自动隐去凭据、密钥和令牌），绝不通过网络发送。';

  @override
  String diagnosticsCountBadge(int count) {
    return '已记录 $count 条事件';
  }

  @override
  String get diagnosticsEmptyMessage => '本次会话未记录到任何未处理的框架或异步错误。';

  @override
  String get copyDiagnosticReportButton => '复制诊断报告';

  @override
  String get copyDiagnosticReportSemantic => '将脱敏后的本地诊断报告复制到剪贴板';

  @override
  String get clearDiagnosticLogsButton => '清空日志';

  @override
  String get clearDiagnosticLogsSemantic => '从内存中清空已记录的本地诊断日志条目';

  @override
  String get diagnosticReportCopiedSnackbar => '脱敏诊断报告已复制到剪贴板。';

  @override
  String get diagnosticReportCopiedAnnouncement => '脱敏诊断报告已复制到剪贴板。';

  @override
  String get diagnosticLogsClearedAnnouncement => '本地诊断日志已清空。';

  @override
  String diagnosticEntrySemantic(
    String id,
    String source,
    String timestamp,
    String summary,
  ) {
    return '来自 $source 于 $timestamp 记录的诊断事件 $id：$summary';
  }

  @override
  String get devServerSandboxSectionTitle => '开发者沙盒（本地 --devnet）';

  @override
  String get devServerSandboxNotice =>
      '仅供开发使用的本地测试网沙盒（位于系统临时目录 s3nomi_srv_<port>）。关闭应用会停止守护进程，但跨重启保留 s3nomi.db 与 spool/，直至系统清理临时目录或手动重置沙盒。';

  @override
  String get resetLocalDevSandboxButton => '重置开发沙盒数据库';

  @override
  String get resetLocalDevSandboxSemantic =>
      '停止本地开发服务器并永久删除其临时 s3nomi.db 数据库与 spool 目录';

  @override
  String get resetLocalDevSandboxDialogTitle => '重置本地开发沙盒？';

  @override
  String resetLocalDevSandboxDialogBody(int port) {
    return '这将停止端口 $port 上的本地 s3nomi 守护进程，并永久删除其临时 Fjall 数据库 (s3nomi.db) 与 spool 目录。';
  }

  @override
  String get resetLocalDevSandboxConfirmButton => '删除沙盒数据库';

  @override
  String localDevSandboxResetSuccessStatus(int port) {
    return '端口 $port 上的本地开发沙盒已停止并重置。';
  }

  @override
  String get errorCancelled => '传输已取消';

  @override
  String get errorRateLimited => '已触发 S3 网关速率限制，请稍后重试';

  @override
  String get errorNotFound => '未找到请求的存储桶或对象';

  @override
  String get errorAlreadyExists => '目标文件或存储桶已存在';

  @override
  String get errorObjectTooLargeForBuffer => '对象超出内存缓冲区上限，请改用流式传输';

  @override
  String get errorStreamInterrupted => '网络数据流在完成前中断';

  @override
  String get errorAeadDecryptionFailed => '零知识 AEAD 认证失败，请核对您的保险库主口令与租户 ID';

  @override
  String get errorVaultPassphraseMismatch => '保险库主口令与此加密存储桶不匹配';

  @override
  String get errorVaultTenantMismatch => '保险库租户 ID 与此加密存储桶不匹配';

  @override
  String get errorTenantIdMismatch => '配置的租户 ID 与当前 S3 网关凭据不匹配';

  @override
  String get errorTenantIdCaseMismatch => '租户 ID 的大小写与当前 S3 网关凭据不一致';

  @override
  String get errorInsecureEndpoint => '已拦截远程明文 HTTP 端点，必须使用 HTTPS 或本地回环地址';

  @override
  String get errorInvalidEndpoint => '无效的 S3 网关端点 URL';

  @override
  String get errorInvalidBucketName => '无效的 S3 存储桶名称';

  @override
  String get errorInvalidObjectKey => '无效的 S3 对象键';

  @override
  String get errorInvalidTenantName => '无效的租户 ID';

  @override
  String get errorMissingVaultKey => '零知识加密与解密需要提供保险库主口令';

  @override
  String get errorAuthFailed => 'S3 网关身份认证或授权失败';

  @override
  String get errorClockSkewed =>
      '系统时间与 S3 网关相差超过 15 分钟。请重新同步设备时钟（NTP）后重试——您的 S3 凭据有效。';

  @override
  String get errorCorsHeaderMissing => '反向代理未暴露必需的 s3nomi CORS 响应头';

  @override
  String get errorFilesystemSecurity => '本地文件系统安全策略拒绝了目标路径';

  @override
  String get errorLocalDaemon => '本地 s3nomi 守护进程操作失败';

  @override
  String get errorOutOfBandNotCommitted =>
      '对象仍在 s3nomi 网关暂存队列中，尚未生成已提交的 Autonomi DataMap';

  @override
  String get errorOutOfBandUdpBlocked =>
      '当前网络无法建立 Autonomi P2P UDP/WebRTC 直连连接';

  @override
  String get errorOutOfBandP2pFailed => '带外 Autonomi P2P 数据块直接下载失败';

  @override
  String get errorOutOfBandCoordinateInvalid =>
      '对象的 Autonomi DataMap 或批处理范围坐标无效或超出边界';

  @override
  String get errorNonV3BespokeCiphertext =>
      '该对象采用外部自定义预加密而非 s3nomi v3 保险库信封格式；请使用“下载原始密文”保存加密文件并在外部解密';

  @override
  String get errorInternal => 's3nomi 操作发生意外错误';

  @override
  String get languageSectionTitle => '显示语言';

  @override
  String get languagePrefSystemTitle => '跟随系统（自动）';

  @override
  String languagePrefSystemSubtitle(String resolvedLanguage) {
    return '遵循系统语言偏好设置（当前生效：$resolvedLanguage）';
  }

  @override
  String get languagePrefEnglishTitle => 'English';

  @override
  String get languagePrefEnglishSubtitle => '英语（国际）';

  @override
  String get languagePrefSpanishTitle => 'Español';

  @override
  String get languagePrefSpanishSubtitle => '西班牙语';

  @override
  String get languagePrefArabicTitle => 'العربية';

  @override
  String get languagePrefArabicSubtitle => '阿拉伯语（从右向左布局）';

  @override
  String get languagePrefMandarinTitle => '中文';

  @override
  String get languagePrefMandarinSubtitle => '简体中文（普通话）';

  @override
  String get languagePrefRussianTitle => 'Русский';

  @override
  String get languagePrefRussianSubtitle => '俄语';

  @override
  String get languagePrefHindiTitle => 'हिन्दी';

  @override
  String get languagePrefHindiSubtitle => '印地语';

  @override
  String languageChangedAnnouncement(String language) {
    return '显示语言已切换为 $language';
  }

  @override
  String get wcagAaaRating => 'WCAG AAA';

  @override
  String get wcagAaaMaximumRating => 'WCAG AAA（最高对比度）';

  @override
  String get gatewayConnectedSpoolActiveStatus => '已连接至 s3nomi 网关！本地暂存缓存已激活。';

  @override
  String get gatewayConnectedCredentialsVerifiedStatus =>
      '已连接至 s3nomi 网关！S3 凭据已验证。';

  @override
  String get gatewayConnectedMetricsRestrictedStatus =>
      '已连接至 s3nomi 网关！S3 凭据已验证（指标遥测受限）。';

  @override
  String gatewayHttpErrorStatusDetail(String statusCode) {
    return '网关返回 HTTP 错误状态码：$statusCode';
  }

  @override
  String get gatewayMetricsNotConfirmedDetail => '已连接至主机，但未能确认 s3nomi 指标接口。';

  @override
  String localServerAlreadyActiveDetail(String port) {
    return 's3nomi 服务器已在端口 $port 上运行';
  }

  @override
  String localServerDaemonActiveDetail(String port, String pid) {
    return 's3nomi 守护进程已在端口 $port 上激活 (PID $pid)';
  }

  @override
  String get downloadRawCiphertextAction => '下载原始密文';

  @override
  String get forceRawCiphertextDialogTitle => '检测到非 v3 外部密文';

  @override
  String forceRawCiphertextDialogBody(String targetName) {
    return '“$targetName”不包含 S3N v3 Vault AEAD 加密信封（例如由外部 .age、.gpg、rclone、restic 或 SDK 预加密）。是否直接从 Autonomi 下载原始加密字节并在外部解密？';
  }

  @override
  String get forceRawCiphertextConfirmButton => '强制下载原始密文';

  @override
  String rawCiphertextDownloadedSnackbar(String target) {
    return '已保存原始密文：$target';
  }

  @override
  String get readOnlyOobRecoveryBadgeLabel => '只读带外恢复';

  @override
  String get readOnlyOobRecoveryBannerTitle => '只读带外 Autonomi 主权恢复';

  @override
  String get readOnlyOobRecoveryBannerBody =>
      '网关离线恢复已激活 — 上传与删除已禁用；文件直接通过 Autonomi P2P 网络流式传输。';

  @override
  String get readOnlyOobRecoveryRawModeBannerNote =>
      '已按免口令原始密文模式挂载 — 下载将原样保存未解包的 S3 对象字节。';

  @override
  String get exitOfflineRecoveryButton => '退出恢复';

  @override
  String get offlineRecoveryExitedAnnouncement => '已退出只读带外 Autonomi 恢复会话';

  @override
  String get oobTelemetrySectionTitle => '带外 Autonomi 读取路由';

  @override
  String get oobReadsCompletedLabel => '带外 P2P 读取次数';

  @override
  String get gatewaySpooledFallbacksLabel => '网关暂存回退次数';

  @override
  String get gatewayUdpBlockedFallbacksLabel => 'UDP 受阻网关回退次数';

  @override
  String get recoveryManifestSectionTitle => '主权恢复清单与 Autonomi 引导节点';

  @override
  String get recoveryManifestSectionHelper =>
      '备份已确认的 Autonomi DataMap 坐标，以便在 S3 网关完全离线时仍能直接从 Autonomi 恢复文件。';

  @override
  String get exportSealedManifestButton => '导出加密清单 (.s3nomi-manifest.v3)';

  @override
  String get exportNdjsonManifestButton => '导出明文清单 (.ndjson)';

  @override
  String recoveryManifestExportedSnackbar(int count, String target) {
    return '已将 $count 个已提交对象导出至 $target';
  }

  @override
  String get customOobBootstrapFieldLabel => '自定义 Autonomi 引导 Multiaddr（可选）';

  @override
  String get customOobBootstrapFieldHint =>
      '每行输入一个 QUIC 或 WebRTC Direct multiaddr（留空则使用内置 Autonomi 节点）';

  @override
  String customOobBootstrapSavedSnackbar(int count) {
    return '已保存 $count 个自定义 Autonomi 引导地址';
  }

  @override
  String get offlineOobRecoveryCardTitle => '离线带外 Autonomi 恢复';

  @override
  String get offlineOobRecoveryCardSubtitle =>
      '网关无法访问？导入 .s3nomi-manifest.v3 或 .ndjson 清单即可挂载只读目录并直接从 Autonomi 下载。';

  @override
  String get openOfflineOobRecoveryButton => '挂载恢复清单';

  @override
  String get selectRecoveryManifestButton =>
      '选择清单文件 (.s3nomi-manifest.v3 / .ndjson / .json)';

  @override
  String selectedRecoveryManifestLabel(String fileName) {
    return '已选择清单：$fileName';
  }

  @override
  String get offlineRecoveryRawOnlyToggleTitle => '密文模式';

  @override
  String get offlineRecoveryRawOnlyToggleSubtitle =>
      '适用于使用外部工具（.age、.gpg、rclone、restic）预加密且无 S3N v3 口令的 S3 存储桶。';

  @override
  String offlineRecoveryMountedAnnouncement(String bucket, int count) {
    return '已为 $bucket 挂载只读带外恢复目录（共 $count 个对象）';
  }

  @override
  String get errorShareRequiresStandaloneCommit =>
      '链接分享要求对象在上传时已启用“允许链接分享（独立提交）”';

  @override
  String get errorShareLinkExpiredOrRevoked => '此分享链接已过期、达到打开次数上限或已被撤销';

  @override
  String get errorShareCapsuleInvalid => 'S3S\\x01 分享胶囊或链接密钥无效、已损坏或认证失败';

  @override
  String get allowLinkSharingToggleTitle => '允许链接分享（独立同步提交）';

  @override
  String get allowLinkSharingToggleSubtitle =>
      '绕过快速 __batch__ 合并并提交独立的单对象 Autonomi DataMap（锁定同步与独立提交）。';

  @override
  String get allowLinkSharingLockedSyncBadge => '已锁定：同步 + 独立提交';

  @override
  String get allowLinkSharingEnabledAnnouncement => '已启用允许链接分享：上传已锁定为同步独立提交';

  @override
  String get allowLinkSharingDisabledAnnouncement => '已禁用允许链接分享：上传将使用标准隐私存储模式';

  @override
  String get uploadShareOptionsMenuTitle => '带链接分享选项上传…';

  @override
  String get uploadShareOptionsMenuSubtitle => '选择文件或文件夹，并按需开启独立链接分享';

  @override
  String get uploadShareOptionsDialogTitle => '上传与链接分享选项';

  @override
  String get uploadShareOptionsFilesButton => '选择文件';

  @override
  String get uploadShareOptionsFolderButton => '选择文件夹';

  @override
  String get shareLinkMenu => '分享链接';

  @override
  String get shareLinkButton => '分享链接';

  @override
  String shareLinkDialogTitle(String key) {
    return '分享链接：$key';
  }

  @override
  String get closeShareDialogSemantic => '关闭分享链接对话框';

  @override
  String get shareOpsecCalloutTitle => 'P2P IP 隐私与持久性提示';

  @override
  String get shareOpsecCalloutBody =>
      '零知识加密仅隐藏文件内容与文件名，不会隐藏 P2P UDP IP 数据包。如需隐藏 IP，请配合 VPN 或 Tor 并使用原生 s3nomi 应用打开链接。分享此链接还会将该文件的解密密钥放入链接的 # 部分，因此任何保存了该链接并获取该文件 Autonomi 存储映射（datamap）的人都可以永久解密此文件，即使链接已过期或被撤销。';

  @override
  String get shareIncludeFilenameTitle => '在加密胶囊中包含文件名';

  @override
  String get shareIncludeFilenameSubtitle =>
      '仅在客户端加密胶囊内封装净化后的基础文件名（网关端绝不保存明文）。';

  @override
  String get shareExpirationLabel => '过期时间（客户端 + 网关 TTL）';

  @override
  String get shareTtlNone => '永不过期';

  @override
  String get shareTtl1Hour => '1 小时';

  @override
  String get shareTtl24Hours => '24 小时';

  @override
  String get shareTtl7Days => '7 天';

  @override
  String get shareTtl30Days => '30 天';

  @override
  String get shareMaxOpensLabel => '最大打开次数';

  @override
  String get shareMaxOpensUnlimited => '不限次';

  @override
  String get shareMaxOpensBurnAfterReading => '1（阅后即焚）';

  @override
  String shareMaxOpensCountValue(int count) {
    return '$count 次';
  }

  @override
  String get shareMaxOpensCustomLabel => '自定义最大次数（可选）';

  @override
  String get shareMaxOpensCustomHint => '留空表示不限，或输入如 10';

  @override
  String get createShareLinkButton => '创建分享链接';

  @override
  String get creatingShareLinkStatus => '正在封装加密胶囊…';

  @override
  String get shareLinkCreatedAnnouncement => '已创建零知识分享链接';

  @override
  String get copyShareLinkButton => '复制链接';

  @override
  String get shareLinkCopiedAnnouncement => '分享链接已复制到剪贴板';

  @override
  String get shareRawCiphertextBadge => '原始密文分享链接';

  @override
  String get rawCiphertextShareDialogTitle => '原始密文分享链接';

  @override
  String rawCiphertextShareDialogBody(String targetName) {
    return '“$targetName”不含 S3N v3 Vault 加密信封（外部预加密）。创建原始密文分享链接将允许接收方直接从 Autonomi 下载原始密文字节并在外部解密。是否继续？';
  }

  @override
  String get rawCiphertextShareConfirmButton => '创建原始密文链接';

  @override
  String get activeShareLinksHeading => '有效分享链接';

  @override
  String get noActiveShareLinksText => '此对象暂无有效分享链接。';

  @override
  String shareOpenCountLabel(int opens, String limit) {
    return '已打开：$opens / $limit';
  }

  @override
  String get shareAdminDisabledBadge => 'AdminDisabled';

  @override
  String get revokeShareLinkButton => '撤销链接';

  @override
  String shareLinkRevokedAnnouncement(String shareId) {
    return '已撤销分享链接 $shareId';
  }

  @override
  String get openSharedLinkCardTitle => '打开分享链接（无浏览器 P2P）';

  @override
  String get openSharedLinkCardSubtitle =>
      '粘贴 https://.../s/ 或 s3nomi://share/ 链接以获取密封胶囊、在本地解封并直接通过原生 Autonomi QUIC 下载（无需浏览器 JS/WASM 或网关 GetObject）。';

  @override
  String get openSharedLinkButton => '打开分享链接（无浏览器 P2P）';

  @override
  String get openSharedLinkDialogTitle => '打开分享链接（无浏览器 P2P）';

  @override
  String get openShareUrlLabel => '分享链接 URL';

  @override
  String get openShareUrlHint =>
      'https://s3nomi.link/s/sh_...#... 或 s3nomi://share/sh_...#...';

  @override
  String get pasteShareUrlButton => '粘贴';

  @override
  String get openShareOriginLabel => '网关源地址（s3nomi:// 深链必填）';

  @override
  String get openShareOriginHint => 'https://gateway.example（https:// 链接可选）';

  @override
  String get fetchShareCapsuleButton => '验证并解封链接';

  @override
  String get openShareDownloadP2pButton => '通过 Autonomi P2P 下载';

  @override
  String get openShareSaveAsButton => '另存为…';

  @override
  String get openShareVerifiedV3ModeBadge => '已解密 (S3N v3 子密钥)';

  @override
  String get openShareRawModeWarningBadge => '原始密文（外部预加密）';

  @override
  String get openShareBlake3VerifiedBadge => 'BLAKE3 ETag 已验证';

  @override
  String get openShareHttp451Notice => 'HTTP 451 因法律原因不可用 — 该分享链接已被网关管理员禁用。';

  @override
  String openShareDownloadedAnnouncement(String savedPath) {
    return '已通过 Autonomi P2P 将分享文件保存至 $savedPath';
  }

  @override
  String openShareSizeLabel(String size) {
    return '大小：$size';
  }

  @override
  String openShareExpiresLabel(String expires) {
    return '过期时间：$expires';
  }

  @override
  String errorTlsPostQuantumDowngraded(String details) {
    return '后量子 TLS 1.3 (X25519MLKEM768) 或 WebPKI 验证失败（$details）。网络代理、防火墙或不受信任的企业根证书可能正在拦截或降级 TLS。';
  }

  @override
  String get enterpriseOsRootsSectionTitle => '传输安全与企业 TLS 根证书';

  @override
  String get allowEnterpriseOsRootsTitle => '信任操作系统企业根 CA（企业 / MDM 代理可选启用）';

  @override
  String get allowEnterpriseOsRootsSubtitle =>
      '默认关闭：s3nomi.net 强制使用严格 WebPKI + TLS 1.3 X25519MLKEM768 后量子传输。仅在授权企业 TLS 审查代理后启用。';

  @override
  String get tlsInspectionActiveWarningBadge => 'TLS 审查已激活 — 后量子传输非端到端。';

  @override
  String get enterpriseOsRootsEnabledAnnouncement =>
      '已启用操作系统企业根 CA，TLS 审查警告已激活。';

  @override
  String get enterpriseOsRootsDisabledAnnouncement => '已恢复严格的 WebPKI 后量子传输。';

  @override
  String get generateQuantumSafePassphraseButton => '生成 256 位抗量子安全通行短语';

  @override
  String get generateQuantumSafePassphraseSemantic => '生成 256 位密码学随机抗量子保险库通行短语';

  @override
  String get quantumSafePassphraseGeneratedAnnouncement =>
      '已生成 256 位抗量子通行短语（128 位 Grover 后量子安全裕度）。连接前请保存备份。';

  @override
  String pqMarginBelowThresholdLabel(int pqBits) {
    return '后量子裕度：~$pqBits 位 Grover（< 80 位 — 易受离线量子搜索攻击；请使用 256 位生成器）';
  }

  @override
  String pqMarginModerateLabel(int pqBits) {
    return '后量子裕度：~$pqBits 位 Grover（80–127 位中等裕度；建议 >= 128 位）';
  }

  @override
  String pqMarginQuantumSafeLabel(int pqBits) {
    return '后量子裕度：>= $pqBits 位 Grover（抗量子 128+ 位安全）';
  }

  @override
  String errorServerObjectSwapDetected(String details) {
    return '安全警报：检测到服务器对象替换（$details）。网关返回了绑定到其他存储桶或对象键的密文，下载已中止。';
  }

  @override
  String errorServerFakeCommitDetected(String details) {
    return '安全警报：检测到未验证或伪造的 Autonomi 提交（$details）。带外 P2P 数据块抽检失败。';
  }

  @override
  String errorServerRollbackDetected(String details) {
    return '安全警报：检测到服务器状态回滚（$details）。存储桶纪元低于您上次验证的状态。';
  }

  @override
  String errorSubscriptionLapsedNaturalExpiry(String details) {
    return '订阅已到期（$details）。写入与网关读取已暂停，但您的 64 MiB 主权清单救援额度仍可用于免费 Autonomi P2P 恢复。';
  }

  @override
  String get privacyProxyReadSectionTitle => '下载路由与 IP 隐私';

  @override
  String get privacyProxyReadToggleTitle =>
      '隐私代理读取（通过网关 HTTPS 而非直连 P2P 路由我的下载）';

  @override
  String get privacyProxyReadToggleSubtitle =>
      '在 Web Vault 中默认开启，在桌面端与移动端默认关闭（0 流量费直连 Autonomi P2P）。开启后通过网关 HTTPS 路由下载以向 P2P 节点隐藏客户端 IP；计入 10 倍年度流量额度，且绝不适用于公开 /s/ 分享链接。';

  @override
  String get privacyProxyReadActiveBadge => '已提交（已跳过 P2P 抽检 — 隐私代理已启用）';

  @override
  String get privacyProxyReadEnabledAnnouncement =>
      '已启用隐私代理读取，下载将通过网关 HTTPS 路由。';

  @override
  String get privacyProxyReadDisabledAnnouncement => '已恢复直连 Autonomi P2P 读取。';

  @override
  String get commitUnverifiedNoUdpLabel => '已提交（未抽检 — 出站 UDP P2P 不可用）';

  @override
  String get bucketVersioningSectionTitle => '存储桶版本控制与防勒索保护';

  @override
  String get versioningModeUnversionedTitle => '无版本控制';

  @override
  String get versioningModeEconomicCoalescedTitle =>
      '提交后版本控制（EconomicCoalesced — 在 15 分钟至 6 小时暂存窗口内合并高频覆盖以节省配额）';

  @override
  String get versioningModeStrictS3Title =>
      '防勒索即时版本控制（StrictS3 — 立即保留每一次暂存与已提交覆盖）';

  @override
  String bucketVersioningUpdatedAnnouncement(String mode) {
    return '存储桶版本控制模式已更新为 $mode。';
  }

  @override
  String pendingAccountNoticesBannerText(int count) {
    return '您有 $count 条未读法定或账户通知。';
  }

  @override
  String get viewAccountNoticesButton => '查看通知';

  @override
  String get accountNoticesDialogTitle => '零邮箱账户与法定通知';

  @override
  String get dmcaCounterNoticeOpsecWarning =>
      'OpSec 警告：根据 17 U.S.C. § 512(g)(3) 提交反通知在法律上必须披露您的真实法定姓名、实际住址并同意联邦法院管辖。若匿名性关乎您的安全，请勿提交反通知。';

  @override
  String get acknowledgeNoticeButton => '确认已知悉通知';

  @override
  String noticeAcknowledgedAnnouncement(String noticeId) {
    return '已确认通知 $noticeId。';
  }

  @override
  String get subscriptionLapsedRescueBannerText =>
      '订阅已到期 — 您的数据在 Autonomi P2P 网络上完好无损。请在 64 MiB 救援额度内导出主权坐标清单以挂载免费只读 P2P 恢复。';

  @override
  String get subscriptionLapsedRescueActionButton =>
      '订阅已到期 — 导出主权 .s3nomi-manifest.v3 并挂载免费只读 P2P 恢复';

  @override
  String get dismissErrorTooltip => '关闭';

  @override
  String get errorUpdateRollbackRejected =>
      '安全警报：软件更新被拒绝，因为其序列号回退到了设备已验证的最低版本之下。';

  @override
  String get errorUpdateSignatureInvalid =>
      '安全警报：软件更新清单未通过强制 2-of-2 Ed25519 + FIPS 204 ML-DSA-65 双重签名验证。';

  @override
  String get errorUpdateWitnessMismatch =>
      '安全警报：Autonomi ML-DSA-65 Pointer 见证与 HTTPS 发布清单不匹配或发生分叉（可能存在 CDN 欺诈）。';

  @override
  String get errorUpdateArchiveTampered =>
      '安全警报：暂存的更新压缩包或提取的可执行文件未通过完整性摘要、路径穿越或链接校验。';

  @override
  String get softwareUpdatesSectionTitle => '软件更新与后量子发布认证';

  @override
  String compiledReleaseVersionSeqLabel(String version, String seq) {
    return '当前编译版本：v$version（序列 $seq）';
  }

  @override
  String releaseRootFingerprintLabel(String fingerprint) {
    return '离线根公钥 BLAKE3：$fingerprint';
  }

  @override
  String get updatesRequireUserConfirmationNote =>
      '由 2-of-2 Ed25519 + FIPS 204 ML-DSA-65 离线根公钥验证；未经您明确确认，更新绝不会静默自动安装。';

  @override
  String webOriginAttestedUpdateNotice(String version) {
    return '浏览器 Web/WASM 构建在源站进行认证（v$version）。请通过 s3nomi-cli audit-web 审计已部署资产；Web 端不使用原生二进制自更新。';
  }

  @override
  String storeManagedUpdateNotice(String version) {
    return '应用更新由设备应用商店管理（已安装 v$version）。商店分发版本已禁用应用内二进制自更新。';
  }

  @override
  String get checkForUpdatesButton => '检查更新';

  @override
  String get checkingForUpdatesButton => '正在检查更新...';

  @override
  String updateUpToDateTitle(String version) {
    return '已是最新版本 (v$version)';
  }

  @override
  String updateAvailableTitle(String version) {
    return '发现已验证更新：v$version';
  }

  @override
  String updateManifestSeqLabel(String seq, String minSeq) {
    return '清单序列号：$seq（最低允许：$minSeq）';
  }

  @override
  String updateTargetBlake3Label(String targetName, String digest) {
    return '目标 $targetName BLAKE3：$digest';
  }

  @override
  String get updateWitnessVerifiedP2pBadge =>
      'Autonomi ML-DSA-65 Pointer 见证：已通过 P2P 验证';

  @override
  String get updateWitnessUnverifiedNoUdpBadge =>
      'Autonomi ML-DSA-65 Pointer 见证：未验证（出站 UDP P2P 不可用）';

  @override
  String get updateWitnessSkippedPrivacyProxyBadge =>
      'Autonomi ML-DSA-65 Pointer 见证：已跳过（隐私代理已启用）';

  @override
  String get updateCurrentEpochRevokedBanner =>
      '安全警报：此编译版本的纪元已被签名清单吊销。请立即通过已验证镜像升级。';

  @override
  String updateManifestStaleWarningBanner(String mirrorUrl) {
    return '更新清单已过期（>90 天）— 请检查 Codeberg（$mirrorUrl）和 Autonomi 带外镜像。';
  }

  @override
  String get updateManualConfirmInstallNote =>
      '手动安装前请核对上方的已验证版本与 BLAKE3 摘要。s3nomi 绝不会静默自动安装更新。';

  @override
  String get errorGuardianShareCorrupt => '守护者恢复分片未通过 MAC 认证或 S3G\\x01 胶囊解密。';

  @override
  String get errorGuardianSetMismatch => '守护者恢复分片属于不同的恢复集合或参数不匹配。';

  @override
  String get errorGuardianDuplicateShare => '提供了重复的守护者恢复分片索引；每张分片卡必须唯一。';

  @override
  String get errorGuardianInsufficientShares => '有效的守护者恢复分片数量不足，未达到所需的恢复阈值。';

  @override
  String get errorProfileSecurityEpochDowngrade =>
      '此密封本地保险库配置文件由更新安全纪元的 s3nomi 创建。为阻止降级攻击，拒绝在旧版二进制程序中打开——请更新 s3nomi 后再解锁。';

  @override
  String get errorConnKitCanaryAlreadyExists =>
      '此保险库存储桶已使用加密密钥初始化，而仅连接设置文件（\"conn\"）不包含保险库密钥。请使用您的保险库口令、完整恢复套件或 2/3 家庭守护卡解锁。';

  @override
  String get errorRecoveryKitBackupRequired =>
      '在您保存并确认此新生成的保险库密钥的完整恢复套件之前，上传已锁定。';

  @override
  String get errorWeakLocalProfilePassphrase =>
      '本地解锁口令过弱（数字 PIN 和短密码在离线状态下极易被破解）。请输入至少 12 个高熵字符或生成多词口令。';

  @override
  String get vaultPostureSectionTitle => '本地保险库安全策略（零系统钥匙串）';

  @override
  String get vaultPostureSealedProfileTitle => '密封本地配置文件 (.s3nomi-profile.v3)';

  @override
  String get vaultPostureEphemeralTitle => '临时';

  @override
  String get localUnlockPassphraseLabel => '本地解锁口令';

  @override
  String get localUnlockPassphraseHint => '至少 12 个字符（避免使用 4–6 位数字 PIN）';

  @override
  String get saveSealedLocalProfileButton => '密封并保存本地配置';

  @override
  String get unlockSealedLocalProfileButton => '解锁密封配置';

  @override
  String get deleteSealedLocalProfileButton => '擦除密封本地配置';

  @override
  String get importColdRecoveryKitButton => '导入设置令牌或套件';

  @override
  String get webSealedProfileOptInDisclosure =>
      '浏览器存储警告：在浏览器存储中保存密封配置文件会使用 64 MiB Argon2id 保护密钥，但任何复制您本地浏览器配置文件的人都可以尝试离线破解口令。请使用高熵本地解锁口令。';

  @override
  String get lowEntropyTabletPinWarning =>
      '物理失窃警告：如果此平板电脑被盗，低熵本地 PIN 可能会在离线状态下被破解。请随时准备好一键失窃设备密钥轮换。';

  @override
  String get saveCompleteRecoveryKitGateTitle => '上传前请保存您的完整恢复套件';

  @override
  String get saveCompleteRecoveryKitGateBody =>
      '您导入的连接文件（\"conn\"）不包含加密密钥，因此 s3nomi 已在内存中生成了新的 256 位保险库密钥。请立即下载完整的恢复套件——确认前上传将保持锁定。';

  @override
  String get downloadCompleteRecoveryKitButton => '下载完整 .s3nomi-kit';

  @override
  String get confirmRecoveryKitSavedCheckbox => '我已在离线环境中保存了完整的恢复套件';

  @override
  String get confirmAndUnlockUploadsButton => '确认备份并解锁上传';

  @override
  String get offlineRecoveryUnlockMethodLabel => '离线密钥来源';

  @override
  String get offlineRecoveryMethodPassphrase => '主口令';

  @override
  String get offlineRecoveryMethodKit => '恢复套件或设置令牌';

  @override
  String get offlineRecoveryMethodSealedProfile => '密封配置 (.s3nomi-profile.v3)';

  @override
  String get offlineRecoveryMethodGuardian => '2-of-3 家庭守护者卡片';

  @override
  String get pickColdRecoveryKitFileButton => '选择 .s3nomi-kit 文件';

  @override
  String get allowLowEntropyTabletPinSwitchLabel => '允许专用平板使用短 PIN（离线防盗强度较低）';

  @override
  String get webSealedProfileOptInSwitchLabel => '我接受浏览器配置文件被盗风险 — 启用本地密封配置文件';

  @override
  String get postureGuardianSharesSectionTitle =>
      '2-of-3 家庭守护者卡片 (.s3nomi-guardian)';

  @override
  String get pickColdGuardianSharesButton => '选择守护者分片文件 (.s3nomi-guardian)';

  @override
  String get coldGuardianSharesInputLabel => '守护者分片 URI 或套件 JSON';

  @override
  String get coldGuardianSharesInputHint => '粘贴 2 个或更多 A-Z2-7 QR 码（兼容旧版安全卡）';

  @override
  String get unlockWithGuardianSharesButton => '使用守护者分片解锁';

  @override
  String get keylessOnboardingCardTitle => '快速无密钥保险库设置与密钥轮换';

  @override
  String get keylessOnboardingCardSubtitle =>
      '认领新保险库、使用 12 位后量子配对码配对此设备，或应用已轮换的 S3 密钥，无需手动输入 6 个字段。';

  @override
  String get onboardingOptionScanQrTitle => '扫描配对二维码';

  @override
  String get onboardingOptionImportKitTitle => '粘贴设置令牌或导入套件';

  @override
  String get onboardingOptionPairCodeTitle => '通过 12 位配对码配对';

  @override
  String get onboardingPickQrFileButton => '加载二维码 SVG / 文件';

  @override
  String get pasteSetupTokenAndClearClipboardButton => '粘贴设置令牌并清除剪贴板';

  @override
  String get clipboardClearedAfterPasteNotice => '设置令牌已导入内存并从系统剪贴板清除。';

  @override
  String get pairingRelayOriginLabel => '配对中继来源';

  @override
  String get pairingRelayOriginHint => 'https://s3nomi.net';

  @override
  String get startPairingCodeButton => '生成 12 位配对码';

  @override
  String get cancelPairingCodeButton => '取消配对码';

  @override
  String pairingCodeInstructions(int seconds) {
    return '请在 $seconds 秒内在 s3nomi.net /welcome 或密钥轮换页面输入此 12 位 SLOT4-SAS4-PIN4 配对码。您的本地 PIN4 绝不会离开此设备。';
  }

  @override
  String pairingCodeCountdownLabel(int seconds) {
    return '$seconds 秒后过期 — 正在等待 X-Wing 混合密封…';
  }

  @override
  String get checkPairingCodeNowButton => '立即检查配对状态';

  @override
  String visualVaultFingerprintLabel(String words) {
    return '保险库与构建指纹：$words';
  }

  @override
  String get objectPathEncryptionModeTitle => '对象路径与文件名隐私模式';

  @override
  String get objectPathModeEncryptedSivLabel => '加密路径（保留前缀的 SIV — 默认）';

  @override
  String get objectPathModeEncryptedSivSubtitle =>
      '以确定性方式加密文件夹和文件名（无扩展名的 base64url），同时保留虚拟文件夹和 --require-opaque-keys。';

  @override
  String get objectPathModeCleartextLabel => '明文路径（兼容外部 S3 CLI）';

  @override
  String get objectPathModeCleartextSubtitle =>
      '保持 S3 对象键可被外部 AWS/rclone CLI 读取（使用路径风格：addressing_style = path、force_path_style = true、-o s3.bucket-lookup=path）。切勿在明文文件名中放置 PII 或 ePHI。';

  @override
  String get rotationAppliedResealPrompt =>
      'S3 凭据已轮换且保留了您的保险库密钥。请输入您的本地解锁口令以原子方式重新密封 .s3nomi-profile.v3。';

  @override
  String get resealProfileAfterRotationButton => '使用轮换后的密钥重新密封配置';

  @override
  String get errorPairingCodeInvalid =>
      '12 位配对码无效。请输入全部三组 4 位字符（例如 K7M4-9R2W-T8X3）。';

  @override
  String get errorPairingSasMismatch =>
      '配对验证失败（SAS/PIN 不匹配或中继密文被篡改）。请取消并生成新的 12 位配对码。';

  @override
  String get errorPairingSlotExpired => '配对码已过期或已被使用（120 秒限制）。请生成新的 12 位配对码。';

  @override
  String get scanOnboardingQrCameraButton => '使用相机扫描二维码';

  @override
  String get errorCameraPermissionDenied =>
      '相机访问权限被拒绝。请在系统设置中启用相机权限，或加载二维码图片/SVG 文件、粘贴设置令牌，或通过 12 位配对码进行配对。';

  @override
  String get errorCameraUnavailable =>
      '此设备上没有可用相机，或浏览器策略阻止了相机捕获。请加载二维码文件、粘贴设置令牌，或通过 12 位配对码进行配对。';

  @override
  String get recoverVaultWithFamilyButton => '与家人一起恢复保险库';

  @override
  String get helpFamilyMemberRecoverButton => '协助家人恢复';

  @override
  String get guardianRecoverySheetTitle => '家庭守护者保险库恢复';

  @override
  String get guardianRecoverySheetSubtitle =>
      '通过与家人协助者的远程通话恢复访问（无需奔波，协助者设备零密钥暴露），或离线扫描 2 张安全卡。';

  @override
  String get guardianWorkflowPhoneCallTab => '与家人通话';

  @override
  String get guardianWorkflowOfflineScanTab => '扫描 2 张安全卡';

  @override
  String get guardianWorkflowHelperSendTab => '协助家人';

  @override
  String get guardianPhoneCallStep1Helper =>
      '可选：先扫描或加载您打印的 #1 冰箱安全卡，这样您只需通过电话联系 1 位家人协助者。';

  @override
  String guardianQuorumProgressReadyBadge(
    int collected,
    int required,
    String setCode,
  ) {
    return '已就绪 $collected / $required 个分片 ✓（集合 $setCode）';
  }

  @override
  String guardianSecondRescueCodePrompt(
    int collected,
    int required,
    String setCode,
  ) {
    return '已收到 $collected / $required 个分片 ✓（集合 $setCode）— 请向下一位协助者读出此救援码：';
  }

  @override
  String get guardianScanSafetyCardCameraButton => '使用相机扫描安全卡';

  @override
  String get guardianLoadSafetyCardFileButton =>
      '加载安全卡文件 (.s3nomi-guardian / SVG)';

  @override
  String get guardianManualShareUriLabel => '或粘贴安全卡 URI';

  @override
  String get guardianManualShareUriHint => 'ABCD2345...（兼容旧版 URI）';

  @override
  String get guardianStageShareButton => '添加安全卡';

  @override
  String get guardianClearStagedSharesButton => '重置已扫描的卡片';

  @override
  String get guardianGetRescueCodeButton => '获取 12 位救援码';

  @override
  String guardianPhoneCallCodeInstructions(int seconds) {
    return '请在 $seconds 秒内向家人协助者读出此 12 位救援码。对方设备仅转发其加密分片 — 您的保险库密钥绝不会进入对方设备内存。';
  }

  @override
  String guardianOfflineScanInstructions(int threshold) {
    return '100% 离线救援：从同一集合（#XXXX）扫描或选择 $threshold 张安全卡，在本地 RAM 中重建您的保险库。';
  }

  @override
  String get guardianOfflineManifestToggleTitle => '离线 Autonomi P2P 清单救援（网关离线）';

  @override
  String get guardianOfflineManifestToggleSubtitle =>
      '无需联系 s3nomi 网关，直接将随附的 K_rec 密封 .s3nomi-manifest.v3 挂载到只读带外 P2P 恢复模式。';

  @override
  String get guardianHelperSelectHeldShareLabel => '选择保管的家人分片';

  @override
  String get guardianHelperNoHeldSharesHint =>
      '尚无已保存的家人分片 — 请在下方选择 .s3nomi-guardian 文件，或在“设置 → 为亲友保管的分片”中添加。';

  @override
  String get guardianHelperPickOneOffShareButton => '选择 .s3nomi-guardian 文件';

  @override
  String get guardianHelperPairingCodeLabel => '家人的 12 位救援码';

  @override
  String get guardianHelperPairingCodeHint => 'K7M4-9R2W-T8X3';

  @override
  String get guardianHelperSendShareButton => '验证 SAS 并发送加密分片';

  @override
  String get guardianHelperShareSentSuccess =>
      '已通过 X-Wing 密封并发送加密守护者分片！没有任何家人保险库密钥触及此设备。';

  @override
  String get stolenDeviceRotationBannerTitle => '您的旧设备是否被盗？';

  @override
  String get stolenDeviceRotationBannerBody =>
      '一键停用网关上旧设备的 S3 凭据并保持保险库密钥完好，然后生成一套新的 2-of-3 家庭安全网以取代任何被盗的冰箱卡。';

  @override
  String get deactivateStolenDeviceButton => '停用旧设备访问权限';

  @override
  String get stolenDeviceRotatedSupersedePrompt =>
      '旧设备 S3 访问已停用！如提示请重新密封本地配置，并立即生成新的 2-of-3 家庭安全网以取代旧卡片。';

  @override
  String get mintSupersedingGuardianSetButton => '生成新的 2-of-3 安全网';

  @override
  String get familySafetyNetSectionTitle => '家庭安全网（零托管 Shamir 恢复）';

  @override
  String get familySafetyNetSectionSubtitle =>
      '将加密恢复胶囊拆分为 2-of-3（祖父母预设）或最多 5 张卡片。任何单张卡片都不会泄露您的账户名、存储桶或密钥。';

  @override
  String get setUpFamilySafetyNetButton => '设置家庭安全网 (2-of-3)';

  @override
  String get guardianWizardTitle => '设置家庭安全网';

  @override
  String get guardianQuorumPresetLabel => '恢复法定人数（总卡片中所需张数）';

  @override
  String get guardianQuorumPresetGrandparent2of3 => '2-of-3 卡片 — 祖父母预设（推荐）';

  @override
  String guardianQuorumPresetOption(int threshold, int total) {
    return '$threshold-of-$total 张卡片';
  }

  @override
  String get guardianIncludeManifestToggleTitle =>
      '附加加密 P2P 清单快照 (.s3nomi-guardian-kit)';

  @override
  String get guardianIncludeManifestToggleSubtitle =>
      '使用新随机数在 K_rec 下密封您当前的 Autonomi DataMap 坐标，即使网关离线，家人也能直接从 Autonomi 恢复文件。';

  @override
  String get guardianMintCardsButton => '生成家庭安全卡';

  @override
  String guardianMintedSetHeader(String setBadge, int threshold, int total) {
    return '家庭安全网已就绪 — 集合 $setBadge ($threshold-of-$total)';
  }

  @override
  String get guardianShare1FridgeRoleTitle =>
      '卡片 #1 — 冰箱 / 文件夹安全卡（可打印 21:1 SVG）';

  @override
  String get guardianShare1FridgeRoleSubtitle =>
      '打印并保存在家中。不包含任何可读账户名、存储桶或密钥 — 即使有访客经过也安全无虞。';

  @override
  String get guardianShare2PrimaryHelperTitle => '卡片 #2 — 主要家人协助者（孙辈 / 亲属）';

  @override
  String get guardianShare3BackupHelperTitle => '卡片 #3 — 备用协助者 / 遗产文件';

  @override
  String guardianShareExtraHelperTitle(int index) {
    return '卡片 #$index — 额外家人协助者';
  }

  @override
  String get guardianExportPrintableFridgeSvgButton => '保存可打印冰箱安全卡 (.svg)';

  @override
  String get guardianPlainMatrixToggleTitle => '墙面装饰 / 纯矩阵 (.svg)';

  @override
  String get guardianPlainMatrixToggleSubtitle =>
      '导出无品牌标识的黑白纯 QR 矩阵打印页，不含任何标题、文字标签或应用标识（仍可在应用内正常扫描）。';

  @override
  String get guardianExportPlainMatrixSvgButton => '保存纯矩阵 QR 打印页 (.svg)';

  @override
  String guardianExportHelperShareFileButton(int index) {
    return '导出卡片 #$index 文件';
  }

  @override
  String guardianPreviewShareQrButton(int index) {
    return '显示卡片 #$index 二维码';
  }

  @override
  String get familySharesHeldSectionTitle => '为亲友保管的家庭分片';

  @override
  String get familySharesHeldSectionSubtitle =>
      '将亲友的不透明 .s3nomi-guardian 卡片保存在 0600 权限本地存储中，仅标注昵称和集合 #XXXX。';

  @override
  String get heldGuardianNicknameLabel => '亲友昵称（例如：外婆 Rose）';

  @override
  String get importHeldGuardianShareButton => '保存亲友的 .s3nomi-guardian 卡片';

  @override
  String heldGuardianShareCardSubtitle(
    String setBadge,
    int shareIndex,
    int total,
    int threshold,
  ) {
    return '集合 $setBadge • 第 #$shareIndex / $total 张卡片 ($threshold-of-$total)';
  }

  @override
  String get nonPersistentAclVolumeWarning =>
      '已保存到不支持操作系统用户权限（ACL）的 FAT32/exFAT 卷。请妥善保管此移动存储设备。';

  @override
  String get settingsCategoryAppearance => '外观';

  @override
  String get settingsCategoryStorage => '存储';

  @override
  String get settingsCategorySecurity => '安全';

  @override
  String get settingsCategoryRecovery => '恢复';

  @override
  String get settingsCategoryDiagnostics => '诊断';

  @override
  String get connectionTabSignIn => '登录';

  @override
  String get connectionTabAdvanced => '高级';

  @override
  String get connectionTabRecovery => '恢复';

  @override
  String get connectionTabSharedLink => '共享链接';

  @override
  String get advancedGatewayCredentialsTitle => '网关与凭据';

  @override
  String get advancedVaultPassphraseTitle => '保险库密码与加密';

  @override
  String get importGuardianClaimButton => '导入守护者恢复凭据';

  @override
  String get shareableUploadPromptTitle => '要使此次上传可分享吗？';

  @override
  String get shareableUploadPromptMessage =>
      '立即分享的上传会按独立对象提交，每个小文件按 18 MB 同步配额下限计费。标准快速上传会正常暂存并批量提交，后续仍可从文件菜单重新上传以创建分享链接。';

  @override
  String get shareableUploadRememberChoiceLabel => '记住我的选择';

  @override
  String get shareableUploadMakeShareableButton => '设为可分享';

  @override
  String get shareableUploadStandardFastButton => '标准上传';

  @override
  String get shareableUploadPreferenceSectionTitle => '可分享上传偏好';

  @override
  String get shareableUploadPreferenceSectionSubtitle =>
      '在账户已启用链接分享时，选择快速模式如何处理小于 18 MB 的文件。同步模式及大于 18 MB 的文件将始终以可分享方式上传。';

  @override
  String get shareableUploadPrefAskLabel => '每次询问';

  @override
  String get shareableUploadPrefAlwaysLabel => '始终设为可分享';

  @override
  String get shareableUploadPrefNeverLabel => '标准快速上传';

  @override
  String get reuploadForShareDialogTitle => '重新上传该文件以便分享？';

  @override
  String reuploadForShareDialogMessage(String fileName, String estimatedSize) {
    return '$fileName 是以批量或暂存模式上传的，必须重新上传为独立提交的对象后才能创建分享链接。重新上传将消耗上传配额（预计至少 $estimatedSize）。';
  }

  @override
  String get reuploadForShareConfirmButton => '重新上传并分享';

  @override
  String reuploadForShareProgressTitle(String fileName) {
    return '正在以独立模式重新上传 $fileName…';
  }

  @override
  String reuploadForShareFailedSnackbar(String error) {
    return '为分享重新上传文件失败：$error';
  }

  @override
  String get initialProfileSealPromptTitle => '继续前保存加密本地配置文件';

  @override
  String get initialProfileSealPromptDescription =>
      '设置本地解锁口令，将导入的凭据封装到此设备上的 .s3nomi-profile.v3 中，防止关闭 s3nomi 后凭据丢失。';

  @override
  String get initialProfileSealConfirmButton => '封装本地配置文件并继续';

  @override
  String get initialProfileSealSkipButton => '不保存并继续（仅内存）';

  @override
  String get installVerifiedApkUpdateButton => '下载并安装已验证 APK';

  @override
  String get installingVerifiedApkUpdateButton => '正在验证并暂存 APK…';

  @override
  String get apkUpdatePermissionRequiredNotice =>
      '请在 Android 设置中为 s3nomi 开启“安装未知应用”，以便就地安装已验证的更新。';

  @override
  String apkUpdatePromptLaunchedNotice(String version) {
    return '已验证更新 $version 已就绪，请在 Android 系统提示中确认以完成更新。';
  }

  @override
  String get apkUpdateInstallCancelledNotice => 'Android 更新安装已取消。';

  @override
  String apkUpdateInstallFailedBanner(String details) {
    return 'Android 更新安装程序失败：$details';
  }

  @override
  String get onboardingTokenInputHint => '粘贴设置令牌或恢复载荷';

  @override
  String get recoveryKitPlaintextKeyNotice =>
      '此恢复套件文件将您未加密的保险库密钥直接存储在磁盘上。任何拥有该文件的人都可以在没有口令的情况下解锁您的保险库——请离线或加密保存，且不要在同一保险库上与口令设置混用。';

  @override
  String get connVaultPassphraseSetupTitle => '输入保险库口令';

  @override
  String get connVaultPassphraseSetupNewTitle => '创建保险库口令';

  @override
  String connVaultPassphraseSetupBody(String bucket, String endpoint) {
    return '已导入 $bucket（$endpoint）的连接信息。请输入您的保险库口令以解锁此现有保险库。';
  }

  @override
  String connVaultPassphraseSetupNewBody(String bucket, String endpoint) {
    return '已导入 $bucket（$endpoint）的连接信息。此保险库为空——请设置一个强保险库口令并确认以初始化。';
  }

  @override
  String get connVaultPassphraseProbingLabel => '正在检查此保险库是新建还是已初始化……';

  @override
  String get connVaultPassphraseProbeOfflineNotice =>
      '当前无法检查保险库状态。请输入您的保险库口令，连接时将再次检查。';

  @override
  String get connVaultInitializeSubmitButton => '初始化并解锁保险库';

  @override
  String get connVaultUnlockSubmitButton => '解锁保险库';

  @override
  String get connVaultCancelButton => '取消 / 切换账户';

  @override
  String get wipeSealedProfileDialogTitle => '清除本地密封配置文件？';

  @override
  String get wipeSealedProfileDialogBody =>
      '这将永久覆写并删除此设备上的本地密封配置文件（.s3nomi-profile.v3）。您的远程保险库数据不会受到影响，但重新登录时需要您的保险库口令和 S3 连接信息（或完整恢复套件 / 2/3 家庭守护卡）。';

  @override
  String get wipeSealedProfileCancelButton => '取消';

  @override
  String get wipeSealedProfileConfirmButton => '清除本地配置';

  @override
  String get wipeSealedProfileSuccessMessage =>
      '本地密封配置文件（.s3nomi-profile.v3）已从此设备安全清除并移除。';

  @override
  String get wipeSealedProfileAlreadyCleanMessage =>
      '此设备上未找到本地密封配置文件——本地存储已是干净状态。';

  @override
  String wipeSealedProfileFailedMessage(String details) {
    return '清除本地密封配置文件失败：$details';
  }

  @override
  String get offlineCiphertextModeDialogTitle => '启用密文模式？';

  @override
  String get offlineCiphertextModeDialogBody =>
      '密文模式会跳过解密，这将使加密的保险库文件在应用内无法阅读。文件只能作为原始加密密文下载，且未解锁密钥时无法打开加密的 .s3nomi-manifest.v3 清单——密文模式下仅支持未加密的 .ndjson 坐标清单。';

  @override
  String get offlineCiphertextModeCancelButton => '保持解密开启';

  @override
  String get offlineCiphertextModeConfirmButton => '启用密文模式';

  @override
  String get offlineAutodetectedCardBadge => '在此设备上检测到已保存的恢复文件';

  @override
  String get offlineAutodetectedTitle => '检测到已保存的恢复文件';

  @override
  String get offlineAutodetectedBody =>
      '我们在此设备上发现了已保存的恢复文件。您可以直接使用它们进行快速离线恢复，或切换到高级恢复以手动选择文件。';

  @override
  String get offlineAutodetectedManifestSection => '检测到的清单';

  @override
  String get offlineAutodetectedCredentialSection => '检测到的解锁密钥';

  @override
  String get offlineAutodetectedSealedProfileLabel =>
      '本地密封配置文件（.s3nomi-profile.v3）';

  @override
  String get offlineAutodetectedUseFilesButton => '使用检测到的文件';

  @override
  String get offlineAutodetectedAdvancedButton => '高级恢复';

  @override
  String get offlineAutodetectedBackButton => '使用检测到的本地文件';

  @override
  String get qrScannerAlignPrompt => '将二维码对准框内';

  @override
  String get qrScannerCancelSemantic => '取消二维码扫描';

  @override
  String get qrScannerFlashOffLabel => '闪光灯关';

  @override
  String get qrScannerFlashOnLabel => '闪光灯开';

  @override
  String get qrScannerTurnFlashOnSemantic => '打开闪光灯';

  @override
  String get qrScannerTurnFlashOffSemantic => '关闭闪光灯';

  @override
  String get connSaveProfileSwitchTitle => '保存配置文件';

  @override
  String get connSaveProfileSwitchSubtitle =>
      '使用您的保险库口令在此设备上加密并保存本地密封配置文件（.s3nomi-profile.v3）。';

  @override
  String get connEphemeralModeActiveSubtitle =>
      '临时模式（仅内存）：不保存本地配置文件。锁定或关闭时将清除密钥和凭据。';

  @override
  String get connEphemeralWarnDialogTitle => '切换到临时模式？';

  @override
  String get connEphemeralWarnDialogBody =>
      '此设备上不会保存本地配置文件。您的凭据和保险库密钥仅保留在内存中，在应用锁定或关闭时清除。下次需要重新使用设置二维码或设置令牌（或 S3 凭据）和保险库口令登录。';

  @override
  String get connEphemeralWarnCancelButton => '保持保存配置文件';

  @override
  String get connEphemeralWarnConfirmButton => '使用临时模式';

  @override
  String get activeVaultSessionTitle => '当前保险库会话';

  @override
  String get activeManifestRecoverySessionSubtitle =>
      '离线清单恢复已激活。您可以密封本地配置文件以便下次更快解锁，或退出恢复。';

  @override
  String get scheduledMaintenanceBannerTitle => '计划维护';

  @override
  String scheduledMaintenanceWindowRange(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return '计划时间窗口（UTC/Zulu）：$startsAtZulu – $endsAtZulu';
  }

  @override
  String get scheduledMaintenanceBackupReminder =>
      '请将您的存储桶坐标清单（.s3nomi-manifest.v3 / .ndjson）安全备份到离线位置，以便在网关离线期间仍可通过 Autonomi P2P 恢复文件。';

  @override
  String get scheduledMaintenancePersistentNote => '在服务器确认全部恢复正常之前，此通知将持续显示。';

  @override
  String get scheduledMaintenanceBackupManifestButton => '备份清单';

  @override
  String scheduledMaintenanceBannerSemanticLabel(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return '计划维护提醒，UTC/Zulu 时间 $startsAtZulu 至 $endsAtZulu。请安全离线备份存储桶清单。在服务器确认恢复前持续显示。';
  }

  @override
  String get datamapEncryptionSectionTitle => '存储桶 DataMap 加密';

  @override
  String get datamapEncryptionTenantSealedTitle => '客户端混合后量子密封（s3dm1:）';

  @override
  String get datamapEncryptionTenantSealedSubtitle =>
      '对象 DataMap 在本地使用您的 X25519 + ML-KEM-768 租户密钥密封。网关在静态存储和代理读取期间均无法读取已提交的 DataMap。';

  @override
  String datamapEncryptionFingerprintLabel(String fingerprint) {
    return 'DataMap 密钥指纹：$fingerprint';
  }

  @override
  String get datamapEncryptionGatewayInteropTitle => '网关兼容模式（未密封）';

  @override
  String get datamapEncryptionGatewayInteropSubtitle =>
      'DataMap 在网关上保持未密封状态，以便外部 S3 客户端（rclone、restic、kopia）通过 GetObject 读取已提交对象。文件载荷仍保持客户端加密。';

  @override
  String get datamapEncryptionUnconfiguredSubtitle =>
      '存储桶 DataMap 策略尚未同步。已解锁的保险库上传将自动注册混合后量子客户端密封（s3dm1:）。';

  @override
  String get datamapEncryptionUnkeyedSubtitle =>
      '请解锁您的保险库口令或恢复套件以启用混合后量子客户端密封 DataMap（s3dm1:）。';
}
