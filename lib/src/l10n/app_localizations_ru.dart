// ignore_for_file: deprecated_member_use

// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Russian (`ru`).
class AppLocalizationsRu extends AppLocalizations {
  AppLocalizationsRu([String locale = 'ru']) : super(locale);

  @override
  String get appTitle => 'Клиент s3nomi с нулевым разглашением';

  @override
  String get appBarTitle => 's3nomi';

  @override
  String get componentDisplayNoticeTitle => 'Уведомление компонента';

  @override
  String get componentErrorSemanticLabel =>
      'Произошла ошибка приложения. Компонент безопасно восстановлен.';

  @override
  String get devnetStatusSemantic => 'Статус тестовой сети Autonomi: Активна';

  @override
  String get devnetActiveBadge => 'Тестовая сеть Autonomi активна';

  @override
  String get devnetActiveShortBadge => 'Devnet активна';

  @override
  String get settingsTooltip => 'Настройки и оформление';

  @override
  String get desktopNavRailSemantic => 'Боковая панель навигации';

  @override
  String get navConnectionShort => 'Связь';

  @override
  String get navConnectionVault => 'Подключение и сейф';

  @override
  String get navVaultShort => 'Сейф';

  @override
  String get navBucketsShort => 'Бакеты';

  @override
  String get navStorageShort => 'Хранилище';

  @override
  String get navStorageExplorer => 'Проводник хранилища';

  @override
  String navigatedToAnnouncement(String destination) {
    return 'Переход в раздел $destination';
  }

  @override
  String switchedToBucketAnnouncement(String bucket) {
    return 'Выбран бакет $bucket';
  }

  @override
  String get addNewBucketTooltip => 'Добавить новый бакет';

  @override
  String deleteBucketTooltip(String bucket) {
    return 'Удалить бакет $bucket';
  }

  @override
  String get addStorageBucketTitle => 'Добавить бакет хранилища';

  @override
  String get lazyBucketProvisioningHint =>
      'Бакеты создаются автоматически на шлюзе s3nomi при первой загрузке объекта.';

  @override
  String get bucketNameLabel => 'Имя бакета';

  @override
  String get bucketNameHint => 'напр., archive-vault';

  @override
  String get cancelUpper => 'ОТМЕНА';

  @override
  String get addUpper => 'ДОБАВИТЬ';

  @override
  String get deleteUpper => 'УДАЛИТЬ';

  @override
  String bucketAlreadyExistsError(String bucket) {
    return 'Бакет «$bucket» уже существует';
  }

  @override
  String bucketAddedSnackbar(String bucket) {
    return 'Бакет «$bucket» добавлен';
  }

  @override
  String bucketAddedAnnouncement(String bucket) {
    return 'Бакет $bucket добавлен';
  }

  @override
  String deleteBucketTitle(String bucket) {
    return 'Удалить бакет $bucket?';
  }

  @override
  String deleteBucketConfirmMessage(String bucket) {
    return 'Вы уверены, что хотите удалить бакет «$bucket» и все его объекты?';
  }

  @override
  String bucketDeletedSnackbar(String bucket) {
    return 'Бакет «$bucket» удалён';
  }

  @override
  String bucketDeletedAnnouncement(String bucket) {
    return 'Бакет $bucket удалён';
  }

  @override
  String bucketDeleteGatewayFailedSnackbar(String bucket) {
    return 'Не удалось удалить бакет «$bucket» на шлюзе';
  }

  @override
  String bucketDeleteGatewayFailedAnnouncement(String bucket) {
    return 'Не удалось удалить бакет $bucket на шлюзе';
  }

  @override
  String bucketDeleteFailedWithReasonSnackbar(String bucket, String error) {
    return 'Ошибка удаления бакета «$bucket»: $error';
  }

  @override
  String bucketDeleteFailedWithReasonAnnouncement(String bucket, String error) {
    return 'Ошибка удаления бакета $bucket: $error';
  }

  @override
  String get dismissSettingsBarrierLabel => 'Закрыть настройки';

  @override
  String get settingsAndAppearanceTitle => 'Настройки и оформление';

  @override
  String get startingLocalServerAnnouncement =>
      'Запуск локального демона s3nomi, настройка пользователя и сейфа...';

  @override
  String localServerSetupSuccessStatus(
    String message,
    String tenant,
    String bucket,
  ) {
    return '$message. Пользователь «$tenant» и сейф «$bucket» настроены. Данные подставлены автоматически.';
  }

  @override
  String localServerSetupSuccessAnnouncement(
    String tenant,
    String bucket,
    String endpoint,
  ) {
    return 'Пользователь $tenant и сейф $bucket настроены на $endpoint. Поля формы заполнены.';
  }

  @override
  String startLocalServerFailed(String error) {
    return 'Не удалось запустить локальный сервер s3nomi: $error';
  }

  @override
  String invalidEndpointConfig(String error) {
    return 'Некорректная конфигурация адреса шлюза: $error';
  }

  @override
  String invalidBucketConfig(String error) {
    return 'Некорректная конфигурация бакета: $error';
  }

  @override
  String invalidTenantConfig(String error) {
    return 'Некорректная конфигурация тенанта: $error';
  }

  @override
  String get missingAwsCredentialsError =>
      'Ошибка подключения: требуются AWS Access Key ID и секретный ключ доступа.';

  @override
  String get missingPassphraseError =>
      'Для шифрования и расшифровки с нулевым разглашением требуется мастер-фраза сейфа.';

  @override
  String connectingToGatewayAnnouncement(String endpoint) {
    return 'Подключение к шлюзу s3nomi по адресу $endpoint...';
  }

  @override
  String gatewayErrorStatus(String message) {
    return 'Ошибка шлюза: $message';
  }

  @override
  String connectionFailedStatus(String error) {
    return 'Сбой подключения: $error';
  }

  @override
  String get zeroKnowledgeShieldIconSemantic =>
      'Значок защиты с нулевым разглашением';

  @override
  String get connectionHeaderTitle => 'Хранилище s3nomi с нулевым разглашением';

  @override
  String get connectionHeaderSubtitle =>
      'Клиент децентрализованного шлюза Autonomi и клиентское шифрование';

  @override
  String get endpointUrlSemantic => 'Поле ввода URL шлюза s3nomi';

  @override
  String get endpointUrlLabel => 'URL шлюза s3nomi';

  @override
  String get insecureEndpointWarning =>
      'Удалённый незашифрованный HTTP-адрес заблокирован. Используйте HTTPS (или локальный адрес http://127.0.0.1, http://[::1], http://localhost) для защиты учётных данных.';

  @override
  String get insecureEndpointRejectedError =>
      'Подключение заблокировано: адрес шлюза небезопасен (требуется HTTPS или loopback для предотвращения утечки ключей в открытом виде).';

  @override
  String get tenantIdSemantic => 'Поле ввода идентификатора тенанта';

  @override
  String get tenantIdLabel => 'ID тенанта';

  @override
  String get defaultBucketSemantic => 'Поле ввода имени бакета по умолчанию';

  @override
  String get defaultBucketLabel => 'Бакет по умолчанию';

  @override
  String get awsAccessKeySemantic =>
      'Поле ввода идентификатора ключа доступа AWS';

  @override
  String get awsAccessKeyLabel => 'ID ключа доступа AWS';

  @override
  String get awsSecretKeySemantic => 'Поле ввода секретного ключа доступа AWS';

  @override
  String get awsSecretKeyLabel => 'Секретный ключ доступа AWS';

  @override
  String get masterPassphraseSemantic =>
      'Поле ввода клиентской мастер-фразы для шифрования с нулевым разглашением';

  @override
  String get masterPassphraseLabel =>
      'Клиентская мастер-фраза (нулевое разглашение)';

  @override
  String get masterPassphraseHelper =>
      'Используется для шифрования ChaCha20-Poly1305 в памяти перед отправкой';

  @override
  String get passphraseStrengthWeak => 'Слабая мастер-фраза';

  @override
  String get passphraseStrengthFair => 'Средняя защита';

  @override
  String get passphraseStrengthGood => 'Надёжная защита';

  @override
  String get passphraseStrengthStrong => 'Стойкая защита сейфа';

  @override
  String get startingLocalServerSemantic =>
      'Выполняется запуск локального сервера s3nomi и настройка пользователя';

  @override
  String get startLocalServerSemantic =>
      'Запустить локальный сервер s3nomi, настроить пользователя и сейф и заполнить форму';

  @override
  String get startingLocalServerButton => 'Настройка и запуск песочницы...';

  @override
  String get startLocalServerButton =>
      'Запустить локальный сервер s3nomi (песочница)';

  @override
  String get connectingToGatewaySemantic => 'Выполняется подключение к шлюзу';

  @override
  String get connectToGatewaySemantic => 'Подключиться к шлюзу s3nomi';

  @override
  String get connectToGatewayButton => 'Подключиться к шлюзу';

  @override
  String gatewayConnectionStatusSemantic(String message) {
    return 'Статус подключения к шлюзу: $message';
  }

  @override
  String switchedDesignSystemAnnouncement(String system, String activeShell) {
    return 'Дизайн-система переключена на $system (активная оболочка: $activeShell)';
  }

  @override
  String themeModeChangedAnnouncement(String mode) {
    return 'Режим темы изменён на $mode';
  }

  @override
  String appliedPresetThemeAnnouncement(String name, String wcagRating) {
    return 'Применена цветовая схема $name. Стандарт: $wcagRating';
  }

  @override
  String screenLayoutUpdatedAnnouncement(String pref) {
    return 'Режим макета экрана изменён на $pref';
  }

  @override
  String get closeSettingsSemantic => 'Закрыть настройки';

  @override
  String get settingsSubtitle =>
      'Настройте дизайн-систему, высококонтрастные темы, тёмный режим, адаптивный макет и язык интерфейса.';

  @override
  String detectedPlatformBanner(String platform, String activeShell) {
    return 'Платформа: $platform | Активная оболочка: $activeShell';
  }

  @override
  String get themeBrightnessModeTitle => 'Режим яркости темы';

  @override
  String get themeModeSystem => 'Системный (авто)';

  @override
  String get themeModeLight => 'Светлая тема';

  @override
  String get themeModeDark => 'Тёмная тема';

  @override
  String get accessibleColorPresetsTitle =>
      'Контрастные цветовые схемы (WCAG AAA)';

  @override
  String get screenLayoutModeTitle => 'Режим макета экрана';

  @override
  String get layoutPrefAutoTitle => 'Автоматический адаптивный (порог 800 dp)';

  @override
  String get layoutPrefAutoSubtitle =>
      'Автоматически переключается между боковой панелью и нижней навигацией';

  @override
  String get layoutPrefDesktopTitle => 'Полноэкранный режим ПК / планшета';

  @override
  String get layoutPrefDesktopSubtitle =>
      'Просторная боковая панель навигации и разделённые области данных';

  @override
  String get layoutPrefCompactTitle => 'Компактный режим (окно / смартфон)';

  @override
  String get layoutPrefCompactSubtitle =>
      'Удобная нижняя панель навигации и карточки в одну колонку';

  @override
  String get designSystemShellTitle => 'Оболочка дизайн-системы';

  @override
  String get designSystemAutoTitle => 'По умолчанию ОС (авто)';

  @override
  String designSystemAutoSubtitle(String osName, String resolvedName) {
    return 'Соответствует ОС ($osName -> $resolvedName)';
  }

  @override
  String get designSystemMaterialTitle => 'Material 3 (Android / Linux / BSD)';

  @override
  String get designSystemMaterialSubtitle =>
      'Дизайн-система Google Material Design 3 с адаптивными компонентами';

  @override
  String get designSystemCupertinoTitle => 'Cupertino (macOS / iOS)';

  @override
  String get designSystemCupertinoSubtitle =>
      'Стиль и навигация по руководству Apple Human Interface Guidelines';

  @override
  String get designSystemFluentTitle => 'Fluent UI (Windows)';

  @override
  String get designSystemFluentSubtitle =>
      'Оформление Microsoft Windows 11 Fluent Design с эффектом слюды';

  @override
  String get selectedState => 'Выбрано';

  @override
  String get notSelectedState => 'Не выбрано';

  @override
  String themeModeOptionSemantic(String label, String selectionState) {
    return 'Режим темы: $label. $selectionState';
  }

  @override
  String presetOptionSemantic(
    String name,
    String description,
    String wcagRating,
    String selectionState,
  ) {
    return '$name. $description. Соответствие: $wcagRating. $selectionState';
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
  String get defaultTenantName => 'Тенант по умолчанию';

  @override
  String monthlyQuotaSemanticsPart(String used, String total) {
    return ', месячная квота: использовано $used из $total';
  }

  @override
  String pendingUploadsSemanticsPart(String count) {
    return ', ожидает выгрузки из буфера: $count';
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
    return 'Квота хранилища тенанта $tenantName: использовано $used из $total ($percent процентов)$monthlyPart$pendingPart';
  }

  @override
  String tenantStorageQuotaTitle(String tenantName) {
    return 'Квота хранилища тенанта ($tenantName)';
  }

  @override
  String get storageQuotaProgressBarSemantic =>
      'Индикатор использования квоты хранилища';

  @override
  String monthlyQuotaLabel(String used, String total) {
    return 'За месяц: $used / $total';
  }

  @override
  String pendingSpoolUploadsLabel(String count) {
    return 'В очереди буфера spool: $count';
  }

  @override
  String get returningToBucketExplorerAnnouncement =>
      'Возврат в проводник бакета';

  @override
  String get backToBucketExplorerSemantic => 'Назад к проводнику бакета';

  @override
  String get backToBucketExplorerTooltip => 'Назад к проводнику бакета';

  @override
  String get durabilityInspectorTitle => 'Инспектор надёжности';

  @override
  String get noObjectSelectedCardSemantic =>
      'Карточка: объект для проверки надёжности не выбран';

  @override
  String get noObjectSelectedTitle => 'Объект не выбран';

  @override
  String get noObjectSelectedDescription =>
      'Выберите зашифрованный объект в проводнике хранилища, чтобы проверить его децентрализованные координаты Autonomi, адрес карты данных и смещения фрагментов.';

  @override
  String get returnToStorageExplorerButton => 'Вернуться в проводник';

  @override
  String get datamapPendingSpooled => 'Ожидание (в локальном буфере шлюза)';

  @override
  String get datamapPendingIngestion => 'Ожидание приёма фрагментов';

  @override
  String durabilityInspectorObjectTitle(String key) {
    return 'Инспектор надёжности: $key';
  }

  @override
  String durabilityCoordinatesCardSemantic(String key) {
    return 'Карточка децентрализованных координат Autonomi и проверки надёжности объекта $key';
  }

  @override
  String get autonomiCoordinatesHeader =>
      'Децентрализованные координаты Autonomi';

  @override
  String get datamapRootHashLabel =>
      'Корневой хеш DataMap (x-amz-meta-datamap):';

  @override
  String get spoolBatchOffsetLabel =>
      'Смещение пакета в буфере (x-amz-meta-batch-offset):';

  @override
  String get constituentFileLengthLabel =>
      'Длина исходного файла (x-amz-meta-file-length):';

  @override
  String bytesCountValue(String count) {
    return '$count байт';
  }

  @override
  String get swarmVerifiedSemantic =>
      'Статус проверки: фрагменты объекта распределены в P2P-рое Autonomi, подтверждено 25 узлами.';

  @override
  String get swarmVerifiedBanner =>
      'Фрагменты объекта распределены в P2P-рое Autonomi (подтверждено 25 узлами).';

  @override
  String get swarmPendingSemantic =>
      'Статус проверки: объект сохранён в локальном кеше шлюза и ожидает фиксации в P2P-рое Autonomi.';

  @override
  String get swarmPendingBanner =>
      'Объект в локальном буфере шлюза — ожидание фиксации в P2P-рое Autonomi.';

  @override
  String get randomPayloadPlaceholder =>
      '[Псевдослучайный двоичный поток CSPRNG, 4096 байт]';

  @override
  String get generatedRandomPayloadAnnouncement =>
      'Сгенерирован псевдослучайный поток CSPRNG объёмом 4096 байт и запечатан в конверт S3N v3. Готово к загрузке.';

  @override
  String failedGenerateRandomBytesError(String error) {
    return 'Не удалось сгенерировать случайные байты: $error';
  }

  @override
  String fileNotFoundError(String filePath) {
    return 'Файл не найден: $filePath';
  }

  @override
  String zeroCopyFileLoadedPlaceholder(int len, String fileName) {
    return '[Файл загружен без копирования: $len байт из $fileName]';
  }

  @override
  String loadedFileAnnouncement(String fileName, int len, String hashPrefix) {
    return 'Загружен файл $fileName, размер $len байт. BLAKE3: $hashPrefix';
  }

  @override
  String loadedFileSnackbar(String fileName, int len) {
    return 'Загружен файл $fileName ($len байт) через дескриптор без копирования';
  }

  @override
  String errorReadingFile(String error) {
    return 'Ошибка чтения файла: $error';
  }

  @override
  String get payloadEncryptedAnnouncement =>
      'Данные зашифрованы в конверте ChaCha20-Poly1305 S3N v3 со свежим CSPRNG-нонсом. Готово к загрузке.';

  @override
  String encryptionErrorSnackbar(String error) {
    return 'Ошибка шифрования: $error';
  }

  @override
  String createdOpaqueChunkInfo(String prefix) {
    return 'Создан непрозрачный фрагмент 256 Б (BLAKE3: $prefix...)';
  }

  @override
  String chunkSlicingError(String error) {
    return 'Ошибка нарезки фрагмента: $error';
  }

  @override
  String invalidObjectKeySnackbar(String error) {
    return 'Некорректный ключ объекта: $error';
  }

  @override
  String uploadPreparationFailedSnackbar(String error) {
    return 'Не удалось подготовить загрузку: $error';
  }

  @override
  String uploadObjectToBucketTitle(String bucket) {
    return 'Загрузка объекта в $bucket';
  }

  @override
  String get closeUploadDialogSemantic => 'Закрыть окно загрузки';

  @override
  String get closeDialogTooltip => 'Закрыть окно';

  @override
  String get objectKeyNameSemantic => 'Поле ввода имени ключа объекта S3';

  @override
  String get objectKeyNameLabel => 'Ключ объекта S3 (имя)';

  @override
  String get objectKeyMetadataWarningHelper =>
      'Ключи/пути объектов (имена файлов) и имена бакетов видны шлюзу S3 в открытом виде — не включайте чувствительные данные PII/PHI в имена файлов.';

  @override
  String get payloadStudioSamplePlaintext =>
      'Это открытые корпоративные данные, которые никогда нельзя передавать без шифрования.';

  @override
  String get payloadDataSemantic => 'Поле ввода полезных данных и текста';

  @override
  String get payloadDataLabel => 'Полезные данные / текст';

  @override
  String get clearExternalPayloadTooltip =>
      'Очистить загруженный файл и редактировать текст';

  @override
  String get loadLocalFileSemantic =>
      'Загрузить локальный файл по пути на диске';

  @override
  String get loadLocalFileActionSemantic =>
      'Загрузить файл по указанному локальному пути';

  @override
  String get localFilePathLabel => 'Путь к локальному файлу (необязательно)';

  @override
  String get localFilePathHint => '/path/to/local/file.bin';

  @override
  String get loadFileButton => 'Загрузить файл';

  @override
  String get browseFileButton => 'Обзор...';

  @override
  String get browseLocalFileSemantic =>
      'Выбрать файл на устройстве для криптостудии';

  @override
  String get browseLocalFileDialogTitle =>
      'Выберите файл для криптостудии (макс. 64 МБ)';

  @override
  String payloadStudioFileTooLargeError(
    String fileName,
    int sizeMb,
    int maxMb,
  ) {
    return 'Файл «$fileName» ($sizeMb МБ) превышает лимит памяти криптостудии ($maxMb МБ). Используйте «Загрузить файлы» в проводнике для потоковой загрузки до 80 ГБ.';
  }

  @override
  String get encryptInRustSemantic =>
      'Зашифровать данные в Rust алгоритмом ChaCha20-Poly1305';

  @override
  String get encryptInRustButton => 'Зашифровать в Rust (ChaCha20-Poly1305)';

  @override
  String get generateRandomBinarySemantic =>
      'Сгенерировать 4096 байт псевдослучайных двоичных данных CSPRNG';

  @override
  String get generateRandomBinaryButton => 'Сгенерировать 4 КБ';

  @override
  String get sliceOpaqueChunkSemantic =>
      'Нарезать непрозрачный фрагмент 256 байт в линейной памяти Rust';

  @override
  String get sliceOpaqueChunkButton => 'Нарезать фрагмент';

  @override
  String payloadBlake3HashSemantic(String hash) {
    return 'Хеш BLAKE3 данных: $hash';
  }

  @override
  String blake3HashLabel(String hash) {
    return 'Хеш BLAKE3: $hash';
  }

  @override
  String get cancelUploadSemantic => 'Отменить загрузку';

  @override
  String get cancelButton => 'Отмена';

  @override
  String get commitUploadSemantic => 'Отправить объект на шлюз s3nomi';

  @override
  String get commitUploadButton => 'Отправить в s3nomi';

  @override
  String get upToParentFolderTooltip => 'В родительскую папку';

  @override
  String get navigateToParentFolderSemantic => 'Перейти в родительскую папку';

  @override
  String get newFolderButton => 'Новая папка';

  @override
  String get createNewFolderSemantic =>
      'Создать новую папку в текущем префиксе';

  @override
  String get rootCrumbLabel => 'корень';

  @override
  String get deleteButton => 'Удалить';

  @override
  String get deleteFolderTitle => 'Удалить папку';

  @override
  String deleteFolderConfirmMessage(String folder) {
    return 'Вы уверены, что хотите удалить папку «$folder» и всё её содержимое? Это действие необратимо.';
  }

  @override
  String get deleteFileTitle => 'Удалить файл';

  @override
  String deleteFileConfirmMessage(String fileKey) {
    return 'Вы уверены, что хотите удалить файл «$fileKey»? Это действие необратимо.';
  }

  @override
  String invalidFolderNameSnackbar(String error) {
    return 'Недопустимое имя папки: $error';
  }

  @override
  String get createNewS3FolderTitle => 'Создать папку S3';

  @override
  String get folderNamePlaceholder => 'Имя папки (напр., documents)';

  @override
  String get folderNameInputSemantic => 'Поле ввода имени папки';

  @override
  String get folderNameLabel => 'Имя папки';

  @override
  String get folderNameHint => 'напр., documents или archives';

  @override
  String get createFolderButton => 'Создать';

  @override
  String scanningFolderSemantic(String folderName) {
    return 'Сканирование и подготовка папки $folderName к загрузке';
  }

  @override
  String get scanningDirectorySubtitle =>
      'Фоновое сканирование структуры каталога...';

  @override
  String get scanningBadge => 'Сканирование...';

  @override
  String filesConfirmedProgress(int completed, int total, int percent) {
    return 'Подтверждено $completed из $total файлов ($percent%)';
  }

  @override
  String syncingFolderSemantic(String displayName, String statusText) {
    return 'Синхронизация папки $displayName с сетью Autonomi. $statusText. Нажмите, чтобы открыть папку.';
  }

  @override
  String datamapLabel(String datamap) {
    return 'Карта данных: $datamap';
  }

  @override
  String uploadingFileLabel(String fileName) {
    return 'Загрузка: $fileName';
  }

  @override
  String get preparingDownloadStatus => 'Подготовка скачивания...';

  @override
  String filesDownloadedProgress(int completed, int total, int percent) {
    return 'Скачано $completed из $total файлов ($percent%)';
  }

  @override
  String get defaultDownloadDestinationDisk => 'диск';

  @override
  String downloadingFolderSemantic(
    String displayName,
    String destination,
    String statusText,
  ) {
    return 'Скачивание папки $displayName в $destination. $statusText.';
  }

  @override
  String downloadingFileLabel(String fileName) {
    return 'Скачивание: $fileName';
  }

  @override
  String get preparingDeletionStatus => 'Подготовка удаления...';

  @override
  String itemsDeletedProgress(int deleted, int total, int percent) {
    return 'Удалено $deleted из $total элементов ($percent%)';
  }

  @override
  String deletingFolderSemantic(String displayName, String statusText) {
    return 'Удаление папки $displayName. $statusText.';
  }

  @override
  String deletingFileLabel(String fileName) {
    return 'Удаление: $fileName';
  }

  @override
  String autonomiConfirmedDatamapsSnackbar(int count) {
    return 'Autonomi подтвердила обновление карт данных ($count)';
  }

  @override
  String updatedDatamapsAnnouncement(int count) {
    return 'Обновлено карт данных из сети Autonomi: $count';
  }

  @override
  String gatewaySyncFailedMessage(String error) {
    return 'Ошибка синхронизации со шлюзом: $error';
  }

  @override
  String navigatedIntoFolderAnnouncement(String folder) {
    return 'Открыта папка $folder';
  }

  @override
  String get navigatedUpToRootAnnouncement => 'Переход вверх в корень';

  @override
  String navigatedUpToPrefixAnnouncement(String prefix) {
    return 'Переход вверх в $prefix';
  }

  @override
  String get navigatedToBucketRootAnnouncement => 'Переход в корень бакета';

  @override
  String navigatedToPrefixAnnouncement(String prefix) {
    return 'Переход в $prefix';
  }

  @override
  String get folderAlreadyExistsSnackbar =>
      'Папка уже существует или синхронизируется.';

  @override
  String get folderSpooledStatus =>
      'Папка записана в буфер диска (фиксация в Autonomi в фоне)';

  @override
  String datamapConfirmedStatus(String dataMap) {
    return 'Карта данных подтверждена: $dataMap';
  }

  @override
  String folderSpooledAnnouncement(String path) {
    return 'Папка $path помещена в буфер шлюза и фиксируется в Autonomi в фоновом режиме';
  }

  @override
  String folderCreatedWithDatamapAnnouncement(String path, String dataMap) {
    return 'Папка $path создана с подтверждённой картой данных $dataMap';
  }

  @override
  String failedToSyncFolderMessage(String error) {
    return 'Ошибка синхронизации папки: $error';
  }

  @override
  String folderAndItemsDeletedAnnouncement(String folderPrefix, int count) {
    return 'Папка $folderPrefix и элементов ($count) удалены';
  }

  @override
  String folderDeletedSnackbar(String folderPrefix, int count) {
    return 'Папка $folderPrefix удалена (удалено элементов: $count)';
  }

  @override
  String deleteFolderFailedMessage(String error) {
    return 'Не удалось удалить папку: $error';
  }

  @override
  String objectUploadedToBucketAnnouncement(String key, String bucket) {
    return 'Объект $key загружен в бакет $bucket';
  }

  @override
  String errorAddingObjectSnackbar(String error) {
    return 'Ошибка добавления объекта: $error';
  }

  @override
  String scanningAndIndexingFolderAnnouncement(String baseDirName) {
    return 'Сканирование и индексация папки $baseDirName';
  }

  @override
  String get dismissUpper => 'СКРЫТЬ';

  @override
  String get retryUpper => 'ПОВТОР';

  @override
  String uploadPickerTitle(String target) {
    return 'Загрузка в $target';
  }

  @override
  String get uploadPickerMessage =>
      'Выберите элементы для загрузки или откройте криптостудию данных';

  @override
  String get uploadFilesOptionTitle => 'Загрузить файлы';

  @override
  String get uploadFilesOptionSubtitle =>
      'Выбрать один или несколько файлов на устройстве';

  @override
  String get uploadFolderOptionTitle => 'Загрузить папку';

  @override
  String get uploadFolderOptionSubtitle =>
      'Выбрать целый каталог для рекурсивной загрузки';

  @override
  String get payloadStudioOptionTitle => 'Криптостудия данных';

  @override
  String get payloadStudioOptionSubtitle =>
      'Шифрование S3N v3 ChaCha20-Poly1305, хеш BLAKE3 и нарезка фрагментов';

  @override
  String downloadedObjectSnackbar(String key, String savedPath) {
    return 'Скачано $key в $savedPath';
  }

  @override
  String downloadedObjectAnnouncement(String key, String savedPath) {
    return 'Объект $key успешно скачан в папку загрузок $savedPath';
  }

  @override
  String downloadFailedSnackbar(String error) {
    return 'Ошибка скачивания: $error';
  }

  @override
  String downloadFailedForObjectAnnouncement(String key, String error) {
    return 'Не удалось скачать $key: $error';
  }

  @override
  String get overwriteExistingFilesTitle => 'Перезаписать существующие файлы?';

  @override
  String overwriteExistingFilesMessage(int count, String path) {
    return 'В каталоге $path уже существует файлов: $count. Они будут заменены. Продолжить?';
  }

  @override
  String get overwriteButton => 'Заменить';

  @override
  String get openFolderMenu => 'Открыть папку';

  @override
  String get downloadFolderMenu => 'Скачать папку';

  @override
  String get deleteFolderMenu => 'Удалить папку';

  @override
  String get downloadFileMenu => 'Скачать файл';

  @override
  String get inspectCoordinatesMenu => 'Проверить координаты';

  @override
  String get deleteObjectMenu => 'Удалить объект';

  @override
  String get storageObjectsRefreshedAnnouncement => 'Список объектов обновлён';

  @override
  String objectRemovedFromBucketAnnouncement(String key, String bucket) {
    return 'Объект $key удалён из бакета $bucket';
  }

  @override
  String get objectRemovedFromBucketSnackbar => 'Объект удалён из бакета.';

  @override
  String failedToRemoveObjectAnnouncement(String key) {
    return 'Не удалось удалить объект $key';
  }

  @override
  String failedToRemoveObjectKeySnackbar(String key) {
    return 'Не удалось удалить объект «$key».';
  }

  @override
  String failedToRemoveObjectError(String error) {
    return 'Ошибка удаления объекта: $error';
  }

  @override
  String get folderOptionsTooltip => 'Действия с папкой';

  @override
  String folderTileSemantic(String displayName) {
    return 'Папка $displayName. Нажмите, чтобы открыть. Правый клик — меню действий.';
  }

  @override
  String folderTileSubtitle(String folder) {
    return 'Папка • Префикс пути S3 ($folder)';
  }

  @override
  String optionsForFolderSemantic(String displayName) {
    return 'Действия для папки $displayName';
  }

  @override
  String get optionsTooltip => 'Действия';

  @override
  String objectTileSemantic(String displayName, String key, String kbSize) {
    return 'Объект $displayName, ключ $key, размер $kbSize килобайт, зашифрован с нулевым разглашением. Правый клик — действия.';
  }

  @override
  String objectTileSubtitle(String kbSize, String key) {
    return '$kbSize КБ • Зашифровано Autonomi • $key';
  }

  @override
  String get spooledBadgeTooltip =>
      'На диске (в буфере) • Ожидание фиксации в Autonomi';

  @override
  String get spooledBadgeLabel => 'На диске (буфер)';

  @override
  String confirmedOnAutonomiTooltip(String dataMap) {
    return 'Подтверждено в Autonomi: $dataMap';
  }

  @override
  String optionsForObjectSemantic(String displayName) {
    return 'Действия для $displayName';
  }

  @override
  String get fastModeActiveSemantic =>
      'Быстрый режим активен. Нажмите для переключения в синхронный режим';

  @override
  String get syncModeActiveSemantic =>
      'Синхронный режим активен. Нажмите для переключения в быстрый режим';

  @override
  String get fastModeTooltip =>
      'Быстрый режим: загрузка мгновенно пишется в буфер на диске (1–2 мс) и фиксируется в Autonomi в фоновом режиме.';

  @override
  String get syncModeTooltip =>
      'Синхронный режим: загрузка ожидает децентрализованного подтверждения в сети Autonomi.';

  @override
  String get fastModeEnabledAnnouncement =>
      'Включён быстрый режим: мгновенная запись в буфер диска и фоновая фиксация';

  @override
  String get syncModeEnabledAnnouncement =>
      'Включён синхронный режим: ожидание подтверждения фиксации в сети Autonomi';

  @override
  String get fastModeLabel => 'Быстрый';

  @override
  String get syncModeLabel => 'Синхронный';

  @override
  String get refreshObjectsSemantic => 'Обновить список объектов хранилища';

  @override
  String get refreshObjectsTooltip => 'Обновить список объектов';

  @override
  String get uploadButton => 'Загрузить';

  @override
  String uploadToBucketTooltip(String bucket) {
    return 'Загрузить в бакет $bucket';
  }

  @override
  String dropToUploadBanner(String target) {
    return 'Перетащите сюда для загрузки в $target';
  }

  @override
  String rootContentsHeader(int folderCount, int fileCount) {
    return 'Папок: $folderCount, файлов: $fileCount';
  }

  @override
  String prefixContentsHeader(
    String bucket,
    String prefix,
    int folderCount,
    int fileCount,
  ) {
    return 'Содержимое $bucket/$prefix (папок: $folderCount, файлов: $fileCount)';
  }

  @override
  String get dismissGatewaySyncErrorTooltip =>
      'Скрыть ошибку синхронизации шлюза';

  @override
  String get emptyFolderMessage =>
      'Эта папка пуста. Перетащите сюда файлы или папки либо нажмите кнопку «Загрузить» ниже.';

  @override
  String uploadedFilesToDiskStatus(int count) {
    return 'Файлов записано в буфер диска: $count (фиксация в Autonomi в фоне)';
  }

  @override
  String uploadedFilesIntoFolderStatus(int count, String folder) {
    return 'Загружено файлов в $folder: $count';
  }

  @override
  String partialFolderUploadWarningSnackbar(
    int uploaded,
    int total,
    int errorCount,
    String lastError,
  ) {
    return 'Загружено $uploaded из $total файлов (ошибок: $errorCount; последняя: $lastError)';
  }

  @override
  String uploadedFilesIntoPrefixSnackbar(int count, String prefix) {
    return 'Загружено файлов в «$prefix»: $count';
  }

  @override
  String uploadedFilesIntoCurrentDirAnnouncement(int count) {
    return 'В текущий каталог загружено файлов: $count';
  }

  @override
  String filePickerUploadErrorSnackbar(String error) {
    return 'Ошибка выбора файлов для загрузки: $error';
  }

  @override
  String uploadedFolderIntoPrefixSnackbar(
    String folder,
    int count,
    String prefix,
  ) {
    return 'Папка «$folder» (файлов: $count) загружена в «$prefix»';
  }

  @override
  String uploadedFolderAnnouncement(String folder, int count) {
    return 'Загружена папка $folder, файлов: $count';
  }

  @override
  String folderPickerUploadErrorSnackbar(String error) {
    return 'Ошибка выбора папки для загрузки: $error';
  }

  @override
  String downloadedFolderSingleFileSnackbar(String folder, String path) {
    return 'Папка «$folder» (1 файл) скачана в $path';
  }

  @override
  String downloadedFolderMultipleFilesSnackbar(
    String folder,
    int count,
    String path,
  ) {
    return 'Папка «$folder» (файлов: $count) скачана в $path';
  }

  @override
  String downloadedFolderSuccessAnnouncement(
    String folder,
    int count,
    String path,
  ) {
    return 'Папка $folder (файлов: $count) успешно скачана в $path';
  }

  @override
  String downloadedFolderWarningSnackbar(
    int downloaded,
    String path,
    int failed,
    String error,
  ) {
    return 'Скачано файлов в $path: $downloaded (ошибок $failed: $error)';
  }

  @override
  String downloadedFolderWarningAnnouncement(
    int downloaded,
    int failed,
    String path,
  ) {
    return 'Скачано файлов в $path: $downloaded, ошибок: $failed';
  }

  @override
  String failedToDownloadFolderSnackbar(String folder, String error) {
    return 'Не удалось скачать папку «$folder»: $error';
  }

  @override
  String failedToDownloadFolderAnnouncement(String folder, String error) {
    return 'Не удалось скачать папку $folder: $error';
  }

  @override
  String downloadedEmptyFolderSnackbar(String folder, String path) {
    return 'Пустая папка «$folder» скачана в $path';
  }

  @override
  String downloadedEmptyFolderAnnouncement(String folder, String path) {
    return 'Пустая папка $folder скачана в $path';
  }

  @override
  String downloadFolderFailedSnackbar(String error) {
    return 'Ошибка скачивания папки: $error';
  }

  @override
  String dropUploadFailedSnackbar(String error) {
    return 'Ошибка загрузки: $error';
  }

  @override
  String dropUploadSuccessSnackbar(int count, String target) {
    return 'Элементов напрямую загружено в «$target»: $count!';
  }

  @override
  String dropUploadSuccessAnnouncement(int count, String target) {
    return 'Через перетаскивание загружено элементов в $target: $count';
  }

  @override
  String get passphraseFeedbackEmpty =>
      'Мастер-фраза не введена. Для шифрования с нулевым разглашением требуется надёжная фраза.';

  @override
  String get passphraseFeedbackWeak =>
      'Слабая: мастер-фраза должна содержать не менее 12 символов с буквами, цифрами и спецсимволами.';

  @override
  String get passphraseFeedbackFair =>
      'Средняя: умеренная защита. Рекомендуется от 12 символов со спецсимволами.';

  @override
  String get passphraseFeedbackGood =>
      'Хорошая: надёжная защита с нулевым разглашением для вашего сейфа.';

  @override
  String get passphraseFeedbackStrong =>
      'Сильная: отличная высокоэнтропийная криптографическая мастер-фраза.';

  @override
  String get presetOceanBlueName =>
      'Океанический синий (по умолчанию Autonomi)';

  @override
  String get presetOceanBlueDesc =>
      'Фирменный глубокий синий и бирюзовый s3nomi с высокой читаемостью';

  @override
  String get presetForestEmeraldName => 'Лесной изумруд';

  @override
  String get presetForestEmeraldDesc =>
      'Глубокий хвойно-зелёный со спокойным высоким контрастом';

  @override
  String get presetNordicSlateName => 'Северный сланец';

  @override
  String get presetNordicSlateDesc =>
      'Нейтральный архитектурный графит и холодная сталь';

  @override
  String get presetSunsetAmberName => 'Янтарный закат';

  @override
  String get presetSunsetAmberDesc =>
      'Насыщенная бронза и янтарь с высокой контрастностью';

  @override
  String get presetRoyalPurpleName => 'Королевский пурпур';

  @override
  String get presetRoyalPurpleDesc =>
      'Благородный тёмно-фиолетовый и лавандовый';

  @override
  String get presetHighContrastMonoName => 'Высококонтрастный монохром';

  @override
  String get presetHighContrastMonoDesc =>
      'Максимальный чёрно-белый контраст для экстремальной доступности';

  @override
  String bucketSelectorSemantic(String bucket) {
    return 'Активный бакет хранилища: $bucket';
  }

  @override
  String get synchronizingWithAutonomiStatus => 'Синхронизация с Autonomi...';

  @override
  String uploadingFolderFileError(String fileName, String error) {
    return 'Ошибка файла $fileName: $error';
  }

  @override
  String get downloadedEmptyFolderStatus => 'Пустая папка скачана (100%)';

  @override
  String downloadedWithFailuresStatus(int downloaded, int failed) {
    return 'Скачано: $downloaded, ошибок: $failed';
  }

  @override
  String get passphraseVaultKeyReady => 'Ключ сейфа готов';

  @override
  String get passphraseFeedbackKeychainReady =>
      '256-битный ключ сейфа Argon2id разблокирован в памяти. Вводите мастер-фразу только для его замены.';

  @override
  String get credentialPersistenceSectionTitle =>
      'Системная связка ключей и блокировка сейфа';

  @override
  String get lockVaultButton => 'Заблокировать сейф';

  @override
  String get lockVaultSemantic =>
      'Заблокировать сейф и стереть ключ шифрования из памяти и связки ключей';

  @override
  String get vaultLockedAnnouncement =>
      'Сейф заблокирован, ключ шифрования стёрт из памяти.';

  @override
  String get credentialsForgottenAnnouncement =>
      'Сохранённые учётные данные удалены из связки ключей ОС и памяти.';

  @override
  String get defaultUploadDurabilityTitle =>
      'Режим надёжности загрузки по умолчанию';

  @override
  String get defaultUploadDurabilitySubtitle =>
      'Выберите, записывать ли новые загрузки сначала в локальный буфер или ждать синхронной фиксации в Autonomi';

  @override
  String get showSecretKeyTooltip => 'Показать секретный ключ';

  @override
  String get hideSecretKeyTooltip => 'Скрыть секретный ключ';

  @override
  String get showSecretKeySemantic => 'Показать секретный ключ доступа AWS';

  @override
  String get hideSecretKeySemantic => 'Скрыть секретный ключ доступа AWS';

  @override
  String get secretKeyVisibleAnnouncement =>
      'Секретный ключ доступа AWS показан';

  @override
  String get secretKeyHiddenAnnouncement => 'Секретный ключ доступа AWS скрыт';

  @override
  String get showPassphraseTooltip => 'Показать мастер-фразу';

  @override
  String get hidePassphraseTooltip => 'Скрыть мастер-фразу';

  @override
  String get showPassphraseSemantic => 'Показать мастер-фразу';

  @override
  String get hidePassphraseSemantic => 'Скрыть мастер-фразу';

  @override
  String get passphraseVisibleAnnouncement => 'Мастер-фраза показана';

  @override
  String get passphraseHiddenAnnouncement => 'Мастер-фраза скрыта';

  @override
  String get confirmMasterPassphraseLabel =>
      'Подтвердите мастер-фразу (новый сейф)';

  @override
  String get confirmMasterPassphraseSemantic =>
      'Поле подтверждения мастер-фразы для инициализации нового сейфа с нулевым разглашением';

  @override
  String get confirmMasterPassphraseHelper =>
      'Введите мастер-фразу повторно, чтобы исключить опечатки перед инициализацией сейфа';

  @override
  String get showConfirmPassphraseSemantic =>
      'Показать подтверждение мастер-фразы';

  @override
  String get hideConfirmPassphraseSemantic =>
      'Скрыть подтверждение мастер-фразы';

  @override
  String get confirmPassphraseVisibleAnnouncement =>
      'Подтверждение мастер-фразы показано';

  @override
  String get confirmPassphraseHiddenAnnouncement =>
      'Подтверждение мастер-фразы скрыто';

  @override
  String get defaultVaultLabel => 'по умолчанию';

  @override
  String newVaultConfirmPassphrasePrompt(String bucket) {
    return 'Обнаружен новый сейф для «$bucket». Повторно введите мастер-фразу ниже для подтверждения и инициализации проверочного маркера сейфа.';
  }

  @override
  String get passphraseConfirmationMismatchError =>
      'Мастер-фразы не совпадают. Введите точно такую же мастер-фразу для инициализации этого сейфа.';

  @override
  String get passphrasesMatchBadge => 'Фразы совпадают';

  @override
  String get passphrasesMismatchBadge => 'Фразы не совпадают';

  @override
  String get confirmPassphrasePendingBadge => 'Требуется подтверждение';

  @override
  String get confirmAndInitializeVaultButton => 'Подтвердить и создать сейф';

  @override
  String get confirmAndInitializeVaultSemantic =>
      'Подтвердить мастер-фразу и инициализировать сейф с нулевым разглашением';

  @override
  String get diagnosticsSectionTitle =>
      'Локальная диагностика (без телеметрии)';

  @override
  String get diagnosticsSectionSubtitle =>
      'Необработанные ошибки очищаются локально в памяти (ключи, токены и пароли скрываются) и никогда не передаются по сети.';

  @override
  String diagnosticsCountBadge(int count) {
    return 'Записано событий: $count';
  }

  @override
  String get diagnosticsEmptyMessage =>
      'В этом сеансе не зафиксировано необработанных ошибок.';

  @override
  String get copyDiagnosticReportButton => 'Скопировать отчёт';

  @override
  String get copyDiagnosticReportSemantic =>
      'Скопировать обезличенный локальный отчёт диагностики в буфер обмена';

  @override
  String get clearDiagnosticLogsButton => 'Очистить журнал';

  @override
  String get clearDiagnosticLogsSemantic =>
      'Очистить записи локального диагностического журнала в памяти';

  @override
  String get diagnosticReportCopiedSnackbar =>
      'Обезличенный отчёт диагностики скопирован в буфер обмена.';

  @override
  String get diagnosticReportCopiedAnnouncement =>
      'Обезличенный отчёт диагностики скопирован в буфер обмена.';

  @override
  String get diagnosticLogsClearedAnnouncement =>
      'Локальный журнал диагностики очищен.';

  @override
  String diagnosticEntrySemantic(
    String id,
    String source,
    String timestamp,
    String summary,
  ) {
    return 'Диагностическое событие $id из $source в $timestamp: $summary';
  }

  @override
  String get devServerSandboxSectionTitle =>
      'Песочница разработчика (локальная --devnet)';

  @override
  String get devServerSandboxNotice =>
      'Локальная песочница --devnet для разработки (s3nomi_srv_<port> во временном каталоге ОС). Закрытие приложения останавливает демон, сохраняя s3nomi.db и spool/ между перезапусками до очистки временных файлов ОС или явного сброса.';

  @override
  String get resetLocalDevSandboxButton => 'Сбросить БД песочницы';

  @override
  String get resetLocalDevSandboxSemantic =>
      'Остановить локальный сервер разработки и безвозвратно удалить временную базу s3nomi.db и каталог spool';

  @override
  String get resetLocalDevSandboxDialogTitle =>
      'Сбросить локальную песочницу разработчика?';

  @override
  String resetLocalDevSandboxDialogBody(int port) {
    return 'Демон s3nomi на порту $port будет остановлен, а временная база данных Fjall (s3nomi.db) и каталог spool будут безвозвратно удалены.';
  }

  @override
  String get resetLocalDevSandboxConfirmButton => 'Удалить БД песочницы';

  @override
  String localDevSandboxResetSuccessStatus(int port) {
    return 'Локальная песочница разработки на порту $port остановлена и очищена.';
  }

  @override
  String get errorCancelled => 'Передача отменена';

  @override
  String get errorRateLimited =>
      'Достигнут лимит запросов на шлюзе S3; повторите попытку чуть позже';

  @override
  String get errorNotFound => 'Запрошенный бакет или объект не найден';

  @override
  String get errorAlreadyExists => 'Целевой файл или бакет уже существует';

  @override
  String get errorObjectTooLargeForBuffer =>
      'Объект превышает лимит буфера в памяти; используйте потоковую передачу';

  @override
  String get errorStreamInterrupted =>
      'Сетевой поток был прерван до завершения передачи';

  @override
  String get errorAeadDecryptionFailed =>
      'Ошибка AEAD-аутентификации с нулевым разглашением; проверьте мастер-фразу сейфа и ID тенанта';

  @override
  String get errorVaultPassphraseMismatch =>
      'Мастер-фраза сейфа не подходит к этому зашифрованному бакету';

  @override
  String get errorVaultTenantMismatch =>
      'ID тенанта сейфа не совпадает с этим зашифрованным бакетом';

  @override
  String get errorTenantIdMismatch =>
      'Указанный ID тенанта не соответствует этим учётным данным шлюза S3';

  @override
  String get errorTenantIdCaseMismatch =>
      'Регистр символов ID тенанта не совпадает с учётными данными шлюза S3';

  @override
  String get errorInsecureEndpoint =>
      'Удалённый открытый HTTP-адрес заблокирован; требуется HTTPS или локальный адрес';

  @override
  String get errorInvalidEndpoint => 'Некорректный URL шлюза S3';

  @override
  String get errorInvalidBucketName => 'Недопустимое имя бакета S3';

  @override
  String get errorInvalidObjectKey => 'Недопустимый ключ объекта S3';

  @override
  String get errorInvalidTenantName => 'Недопустимый ID тенанта';

  @override
  String get errorMissingVaultKey =>
      'Для шифрования и расшифровки с нулевым разглашением необходима мастер-фраза сейфа';

  @override
  String get errorAuthFailed =>
      'Ошибка аутентификации или авторизации на шлюзе S3';

  @override
  String get errorClockSkewed =>
      'Системные часы отличаются от шлюза S3 более чем на 15 минут. Повторно синхронизируйте часы устройства (NTP) и повторите попытку — ваши учётные данные S3 действительны.';

  @override
  String get errorCorsHeaderMissing =>
      'Обратный прокси не передаёт обязательные заголовки CORS s3nomi';

  @override
  String get errorFilesystemSecurity =>
      'Политика безопасности локальной файловой системы отклонила указанный путь';

  @override
  String get errorLocalDaemon => 'Сбой операции локального демона s3nomi';

  @override
  String get errorOutOfBandNotCommitted =>
      'Объект ещё находится в буфере шлюза s3nomi и пока не имеет зафиксированного DataMap в Autonomi';

  @override
  String get errorOutOfBandUdpBlocked =>
      'Прямое соединение Autonomi P2P по UDP/WebRTC недоступно в этой сети';

  @override
  String get errorOutOfBandP2pFailed =>
      'Не удалось выполнить прямую внеполосную загрузку фрагментов Autonomi P2P';

  @override
  String get errorOutOfBandCoordinateInvalid =>
      'Координаты DataMap Autonomi или диапазона пакета объекта некорректны либо выходят за допустимые границы';

  @override
  String get errorNonV3BespokeCiphertext =>
      'Объект зашифрован внешним пользовательским алгоритмом вместо конверта сейфа s3nomi v3; используйте «Скачать исходный шифротекст» для сохранения зашифрованного файла';

  @override
  String get errorInternal => 'Непредвиденная ошибка операции s3nomi';

  @override
  String get languageSectionTitle => 'Язык интерфейса';

  @override
  String get languagePrefSystemTitle => 'Системный (авто)';

  @override
  String languagePrefSystemSubtitle(String resolvedLanguage) {
    return 'Следовать языковым настройкам системы (активен: $resolvedLanguage)';
  }

  @override
  String get languagePrefEnglishTitle => 'English';

  @override
  String get languagePrefEnglishSubtitle => 'Английский (международный)';

  @override
  String get languagePrefSpanishTitle => 'Español';

  @override
  String get languagePrefSpanishSubtitle => 'Испанский';

  @override
  String get languagePrefArabicTitle => 'العربية';

  @override
  String get languagePrefArabicSubtitle => 'Арабский (справа налево)';

  @override
  String get languagePrefMandarinTitle => '中文';

  @override
  String get languagePrefMandarinSubtitle => 'Китайский (мандаринский)';

  @override
  String get languagePrefRussianTitle => 'Русский';

  @override
  String get languagePrefRussianSubtitle => 'Русский';

  @override
  String get languagePrefHindiTitle => 'हिन्दी';

  @override
  String get languagePrefHindiSubtitle => 'Хинди';

  @override
  String languageChangedAnnouncement(String language) {
    return 'Язык отображения изменён на $language';
  }

  @override
  String get wcagAaaRating => 'WCAG AAA';

  @override
  String get wcagAaaMaximumRating => 'WCAG AAA (Максимум)';

  @override
  String get gatewayConnectedSpoolActiveStatus =>
      'Подключено к шлюзу s3nomi! Локальный кеш spool активен.';

  @override
  String get gatewayConnectedCredentialsVerifiedStatus =>
      'Подключено к шлюзу s3nomi! Учётные данные S3 подтверждены.';

  @override
  String get gatewayConnectedMetricsRestrictedStatus =>
      'Подключено к шлюзу s3nomi! Учётные данные S3 подтверждены (метрики ограничены).';

  @override
  String gatewayHttpErrorStatusDetail(String statusCode) {
    return 'Шлюз вернул код ошибки HTTP: $statusCode';
  }

  @override
  String get gatewayMetricsNotConfirmedDetail =>
      'Соединение с узлом установлено, но метрики s3nomi не подтверждены.';

  @override
  String localServerAlreadyActiveDetail(String port) {
    return 'Сервер s3nomi уже активен на порту $port';
  }

  @override
  String localServerDaemonActiveDetail(String port, String pid) {
    return 'Демон s3nomi активен на порту $port (PID $pid)';
  }

  @override
  String get downloadRawCiphertextAction => 'Скачать исходный шифротекст';

  @override
  String get forceRawCiphertextDialogTitle =>
      'Обнаружен шифротекст стороннего формата (не v3)';

  @override
  String forceRawCiphertextDialogBody(String targetName) {
    return '«$targetName» не содержит конверта S3N v3 Vault AEAD (например, внешнее шифрование .age, .gpg, rclone, restic или SDK). Скачать исходные зашифрованные байты напрямую из Autonomi для внешней расшифровки?';
  }

  @override
  String get forceRawCiphertextConfirmButton =>
      'Скачать исходный шифротекст принудительно';

  @override
  String rawCiphertextDownloadedSnackbar(String target) {
    return 'Исходный шифротекст сохранён: $target';
  }

  @override
  String get readOnlyOobRecoveryBadgeLabel => 'ВОССТАНОВЛЕНИЕ OOB (ЧТЕНИЕ)';

  @override
  String get readOnlyOobRecoveryBannerTitle =>
      'Внеполосное восстановление Autonomi (только чтение)';

  @override
  String get readOnlyOobRecoveryBannerBody =>
      'Активно автономное восстановление без шлюза — загрузка и удаление отключены; файлы передаются напрямую из сети Autonomi P2P.';

  @override
  String get readOnlyOobRecoveryRawModeBannerNote =>
      'Смонтировано в режиме исходного шифротекста без парольной фразы — файлы сохраняются без расшифровки.';

  @override
  String get exitOfflineRecoveryButton => 'Выйти из режима';

  @override
  String get offlineRecoveryExitedAnnouncement =>
      'Сеанс внеполосного восстановления Autonomi только для чтения завершён';

  @override
  String get oobTelemetrySectionTitle =>
      'Внеполосная маршрутизация чтения Autonomi';

  @override
  String get oobReadsCompletedLabel => 'Внеполосные чтения P2P';

  @override
  String get gatewaySpooledFallbacksLabel => 'Возвраты к шлюзу (в спуле)';

  @override
  String get gatewayUdpBlockedFallbacksLabel =>
      'Возвраты к шлюзу (блокировка UDP)';

  @override
  String get recoveryManifestSectionTitle =>
      'Суверенный манифест восстановления и узлы Autonomi';

  @override
  String get recoveryManifestSectionHelper =>
      'Сохраните подтверждённые координаты DataMap Autonomi, чтобы восстанавливать файлы напрямую из сети Autonomi даже при недоступности S3-шлюза.';

  @override
  String get exportSealedManifestButton =>
      'Экспорт защищённого манифеста (.s3nomi-manifest.v3)';

  @override
  String get exportNdjsonManifestButton =>
      'Экспорт открытого манифеста (.ndjson)';

  @override
  String recoveryManifestExportedSnackbar(int count, String target) {
    return 'Экспортировано подтверждённых объектов ($count) в $target';
  }

  @override
  String get customOobBootstrapFieldLabel =>
      'Пользовательские bootstrap-адреса Autonomi (необязательно)';

  @override
  String get customOobBootstrapFieldHint =>
      'По одному multiaddr QUIC или WebRTC Direct на строку (оставьте пустым для встроенных узлов)';

  @override
  String customOobBootstrapSavedSnackbar(int count) {
    return 'Сохранено пользовательских bootstrap-адресов Autonomi: $count';
  }

  @override
  String get offlineOobRecoveryCardTitle =>
      'Автономное внеполосное восстановление Autonomi';

  @override
  String get offlineOobRecoveryCardSubtitle =>
      'Шлюз недоступен? Импортируйте архив .s3nomi-manifest.v3 или .ndjson для монтирования каталога только для чтения и прямой загрузки из Autonomi.';

  @override
  String get openOfflineOobRecoveryButton => 'Смонтировать манифест';

  @override
  String get selectRecoveryManifestButton =>
      'Выбрать манифест (.s3nomi-manifest.v3 / .ndjson / .json)';

  @override
  String selectedRecoveryManifestLabel(String fileName) {
    return 'Выбранный архив: $fileName';
  }

  @override
  String get offlineRecoveryRawOnlyToggleTitle => 'Режим шифротекста';

  @override
  String get offlineRecoveryRawOnlyToggleSubtitle =>
      'Для внешних предварительно зашифрованных бакетов S3 (.age, .gpg, rclone, restic) без парольной фразы S3N v3.';

  @override
  String offlineRecoveryMountedAnnouncement(String bucket, int count) {
    return 'Смонтирован каталог внеполосного восстановления только для чтения для $bucket (объектов: $count)';
  }

  @override
  String get errorShareRequiresStandaloneCommit =>
      'Для создания ссылки общий доступ должен быть включён при загрузке объекта (изолированная фиксация)';

  @override
  String get errorShareLinkExpiredOrRevoked =>
      'Срок действия ссылки истёк, исчерпан лимит открытий или ссылка была отозвана';

  @override
  String get errorShareCapsuleInvalid =>
      'Капсула общего доступа S3S\\x01 или ключ ссылки недействительны, повреждены либо не прошли проверку подлинности';

  @override
  String get allowLinkSharingToggleTitle =>
      'Разрешить публикацию ссылки (изолированная синхронизация)';

  @override
  String get allowLinkSharingToggleSubtitle =>
      'Обходит быстрый пул __batch__ и фиксирует отдельный однообъектный DataMap Autonomi (фиксирует синхронную и изолированную запись).';

  @override
  String get allowLinkSharingLockedSyncBadge =>
      'Зафиксировано: синхронно + изолированно';

  @override
  String get allowLinkSharingEnabledAnnouncement =>
      'Публикация ссылки включена: загрузка зафиксирована в синхронном изолированном режиме';

  @override
  String get allowLinkSharingDisabledAnnouncement =>
      'Публикация ссылки выключена: используется стандартный приватный режим';

  @override
  String get uploadShareOptionsMenuTitle => 'Загрузить с параметрами ссылки…';

  @override
  String get uploadShareOptionsMenuSubtitle =>
      'Выберите файлы или папку и при необходимости включите изолированную публикацию ссылки';

  @override
  String get uploadShareOptionsDialogTitle => 'Параметры загрузки и ссылки';

  @override
  String get uploadShareOptionsFilesButton => 'Выбрать файлы';

  @override
  String get uploadShareOptionsFolderButton => 'Выбрать папку';

  @override
  String get shareLinkMenu => 'Поделиться ссылкой';

  @override
  String get shareLinkButton => 'Поделиться ссылкой';

  @override
  String shareLinkDialogTitle(String key) {
    return 'Поделиться ссылкой: $key';
  }

  @override
  String get closeShareDialogSemantic => 'Закрыть диалог ссылки';

  @override
  String get shareOpsecCalloutTitle =>
      'Уведомление о конфиденциальности IP в P2P';

  @override
  String get shareOpsecCalloutBody =>
      'Шифрование с нулевым разглашением скрывает содержимое и имена файлов, но НЕ IP-пакеты P2P UDP. Для анонимности IP используйте VPN или Tor и открывайте ссылки в нативном приложении s3nomi. Отправка этой ссылки также помещает ключ расшифровки этого файла в часть # ссылки — поэтому любой, кто сохранит эту ссылку и получит карту хранения Autonomi (datamap) файла, сможет расшифровывать его вечно, даже после истечения срока действия или отзыва ссылки.';

  @override
  String get shareIncludeFilenameTitle =>
      'Включить имя файла в зашифрованную капсулу';

  @override
  String get shareIncludeFilenameSubtitle =>
      'Запечатывает только очищенное базовое имя файла внутри клиентской зашифрованной капсулы (никогда в открытом виде на шлюзе).';

  @override
  String get shareExpirationLabel => 'Срок действия (TTL клиента и шлюза)';

  @override
  String get shareTtlNone => 'Без срока';

  @override
  String get shareTtl1Hour => '1 час';

  @override
  String get shareTtl24Hours => '24 часа';

  @override
  String get shareTtl7Days => '7 дней';

  @override
  String get shareTtl30Days => '30 дней';

  @override
  String get shareMaxOpensLabel => 'Максимум открытий';

  @override
  String get shareMaxOpensUnlimited => 'Без ограничений';

  @override
  String get shareMaxOpensBurnAfterReading => '1 (удалить после прочтения)';

  @override
  String shareMaxOpensCountValue(int count) {
    return '$count открытий';
  }

  @override
  String get shareMaxOpensCustomLabel => 'Своё число открытий (необязательно)';

  @override
  String get shareMaxOpensCustomHint =>
      'Оставьте пустым или введите, например, 10';

  @override
  String get createShareLinkButton => 'Создать ссылку';

  @override
  String get creatingShareLinkStatus => 'Шифрование и упаковка капсулы…';

  @override
  String get shareLinkCreatedAnnouncement =>
      'Создана ссылка общего доступа с нулевым разглашением';

  @override
  String get copyShareLinkButton => 'Копировать ссылку';

  @override
  String get shareLinkCopiedAnnouncement => 'Ссылка скопирована в буфер обмена';

  @override
  String get shareRawCiphertextBadge => 'Ссылка на исходный шифротекст';

  @override
  String get rawCiphertextShareDialogTitle => 'Ссылка на исходный шифротекст';

  @override
  String rawCiphertextShareDialogBody(String targetName) {
    return 'В «$targetName» отсутствует конверт S3N v3 Vault (внешнее предварительное шифрование). Создание ссылки на исходный шифротекст позволит получателям загрузить зашифрованные байты напрямую из Autonomi для внешней расшифровки. Продолжить?';
  }

  @override
  String get rawCiphertextShareConfirmButton => 'Создать ссылку на шифротекст';

  @override
  String get activeShareLinksHeading => 'Активные ссылки';

  @override
  String get noActiveShareLinksText =>
      'Для этого объекта ещё нет активных ссылок.';

  @override
  String shareOpenCountLabel(int opens, String limit) {
    return 'Открытий: $opens / $limit';
  }

  @override
  String get shareAdminDisabledBadge => 'AdminDisabled';

  @override
  String get revokeShareLinkButton => 'Отозвать ссылку';

  @override
  String shareLinkRevokedAnnouncement(String shareId) {
    return 'Ссылка $shareId отозвана';
  }

  @override
  String get openSharedLinkCardTitle =>
      'Открыть общую ссылку (P2P без браузера)';

  @override
  String get openSharedLinkCardSubtitle =>
      'Вставьте ссылку https://.../s/ или s3nomi://share/, чтобы получить капсулу, расшифровать её локально и скачать напрямую по нативному Autonomi QUIC (без JS/WASM и GetObject).';

  @override
  String get openSharedLinkButton => 'Открыть общую ссылку (P2P без браузера)';

  @override
  String get openSharedLinkDialogTitle =>
      'Открыть общую ссылку (P2P без браузера)';

  @override
  String get openShareUrlLabel => 'URL общей ссылки';

  @override
  String get openShareUrlHint =>
      'https://s3nomi.link/s/sh_...#... или s3nomi://share/sh_...#...';

  @override
  String get pasteShareUrlButton => 'Вставить';

  @override
  String get openShareOriginLabel =>
      'Источник шлюза (нужен для диплинков s3nomi://)';

  @override
  String get openShareOriginHint =>
      'https://gateway.example (необязательно для https://)';

  @override
  String get fetchShareCapsuleButton => 'Проверить и открыть капсулу';

  @override
  String get openShareDownloadP2pButton => 'Скачать через Autonomi P2P';

  @override
  String get openShareSaveAsButton => 'Сохранить как…';

  @override
  String get openShareVerifiedV3ModeBadge => 'Расшифровано (подключ S3N v3)';

  @override
  String get openShareRawModeWarningBadge =>
      'Исходный шифротекст (внешнее шифрование)';

  @override
  String get openShareBlake3VerifiedBadge => 'BLAKE3 ETag проверен';

  @override
  String get openShareHttp451Notice =>
      'HTTP 451 Недоступно по юридическим причинам — ссылка отключена администрацией шлюза.';

  @override
  String openShareDownloadedAnnouncement(String savedPath) {
    return 'Общий файл сохранён через Autonomi P2P в $savedPath';
  }

  @override
  String openShareSizeLabel(String size) {
    return 'Размер: $size';
  }

  @override
  String openShareExpiresLabel(String expires) {
    return 'Истекает: $expires';
  }

  @override
  String errorTlsPostQuantumDowngraded(String details) {
    return 'Ошибка проверки постквантового TLS 1.3 (X25519MLKEM768) или WebPKI ($details). Сетевой прокси, межсетевой экран или недоверенный корпоративный корневой ЦС может перехватывать или понижать TLS.';
  }

  @override
  String get enterpriseOsRootsSectionTitle =>
      'Безопасность транспорта и корпоративные корни TLS';

  @override
  String get allowEnterpriseOsRootsTitle =>
      'Доверять корпоративным корневым ЦС ОС (опция для MDM / прокси)';

  @override
  String get allowEnterpriseOsRootsSubtitle =>
      'По умолчанию ВЫКЛ: s3nomi.net требует строгий постквантовый транспорт WebPKI + TLS 1.3 X25519MLKEM768. Включайте только за авторизованным корпоративным прокси.';

  @override
  String get tlsInspectionActiveWarningBadge =>
      'Инспекция TLS активна — постквантовый транспорт не сквозной.';

  @override
  String get enterpriseOsRootsEnabledAnnouncement =>
      'Корпоративные корневые ЦС ОС включены. Активно предупреждение об инспекции TLS.';

  @override
  String get enterpriseOsRootsDisabledAnnouncement =>
      'Строгий постквантовый транспорт WebPKI восстановлен.';

  @override
  String get generateQuantumSafePassphraseButton =>
      'Создать 256-битную квантово-стойкую парольную фразу';

  @override
  String get generateQuantumSafePassphraseSemantic =>
      'Сгенерировать 256-битную криптографически случайную квантово-стойкую парольную фразу';

  @override
  String get quantumSafePassphraseGeneratedAnnouncement =>
      'Создана 256-битная квантово-стойкая фраза (запас Гровера 128 бит). Сохраните резервную копию перед подключением.';

  @override
  String pqMarginBelowThresholdLabel(int pqBits) {
    return 'Постквантовый запас: ~$pqBits бит Гровера (< 80 бит — уязвимо для квантового перебора; используйте генератор 256 бит)';
  }

  @override
  String pqMarginModerateLabel(int pqBits) {
    return 'Постквантовый запас: ~$pqBits бит Гровера (умеренный запас 80–127 бит; рекомендуется >= 128 бит)';
  }

  @override
  String pqMarginQuantumSafeLabel(int pqBits) {
    return 'Постквантовый запас: >= $pqBits бит Гровера (квантово-стойкая защита 128+ бит)';
  }

  @override
  String errorServerObjectSwapDetected(String details) {
    return 'Тревога безопасности: обнаружена подмена объекта сервером ($details). Шлюз вернул шифротекст от другого бакета или ключа. Скачивание прервано.';
  }

  @override
  String errorServerFakeCommitDetected(String details) {
    return 'Тревога безопасности: обнаружена неподтверждённая или фиктивная фиксация Autonomi ($details). Проверка P2P-фрагмента не пройдена.';
  }

  @override
  String errorServerRollbackDetected(String details) {
    return 'Тревога безопасности: обнаружен откат состояния сервера ($details). Эпоха бакета ниже последнего проверенного состояния.';
  }

  @override
  String errorSubscriptionLapsedNaturalExpiry(String details) {
    return 'Подписка истекла ($details). Запись и чтение через шлюз приостановлены, но резерв 64 МиБ для экспорта суверенного манифеста доступен для бесплатного P2P-восстановления.';
  }

  @override
  String get privacyProxyReadSectionTitle =>
      'Маршрутизация загрузок и приватность IP';

  @override
  String get privacyProxyReadToggleTitle =>
      'Чтение через приватный прокси (скачивать по HTTPS через шлюз вместо прямого P2P)';

  @override
  String get privacyProxyReadToggleSubtitle =>
      'По умолчанию ВКЛ в Web Vault и ВЫКЛ на ПК и мобильных устройствах (прямой Autonomi P2P без трафика шлюза). Направляет загрузки по HTTPS через шлюз, скрывая IP от P2P-узлов; учитывается в годовом 10x лимите и не применяется к публичным ссылкам /s/.';

  @override
  String get privacyProxyReadActiveBadge =>
      'Зафиксировано (P2P-проверка пропущена — активен приватный прокси)';

  @override
  String get privacyProxyReadEnabledAnnouncement =>
      'Чтение через приватный прокси включено. Загрузки идут по HTTPS шлюза.';

  @override
  String get privacyProxyReadDisabledAnnouncement =>
      'Прямое чтение через Autonomi P2P восстановлено.';

  @override
  String get commitUnverifiedNoUdpLabel =>
      'Зафиксировано (без проверки — исходящий UDP P2P недоступен)';

  @override
  String get bucketVersioningSectionTitle =>
      'Версионирование бакета и защита от шифровальщиков';

  @override
  String get versioningModeUnversionedTitle => 'Без версионирования';

  @override
  String get versioningModeEconomicCoalescedTitle =>
      'Версионирование после фиксации (EconomicCoalesced — объединяет частые перезаписи в окне буфера 15м–6ч для экономии квоты)';

  @override
  String get versioningModeStrictS3Title =>
      'Мгновенное версионирование против шифровальщиков (StrictS3 — сразу сохраняет каждую буферизованную и зафиксированную версию)';

  @override
  String bucketVersioningUpdatedAnnouncement(String mode) {
    return 'Режим версионирования бакета изменён на $mode.';
  }

  @override
  String pendingAccountNoticesBannerText(int count) {
    return 'У вас $count непрочитанных юридических или аккаунтных уведомлений.';
  }

  @override
  String get viewAccountNoticesButton => 'Открыть уведомления';

  @override
  String get accountNoticesDialogTitle =>
      'Юридические и аккаунтные уведомления без электронной почты';

  @override
  String get dmcaCounterNoticeOpsecWarning =>
      'Предупреждение OpSec: подача встречного уведомления по 17 U.S.C. § 512(g)(3) по закону требует раскрытия вашего настоящего полного имени, физического адреса и согласия на юрисдикцию федерального суда США. Не подавайте встречное уведомление, если анонимность критична для вашей безопасности.';

  @override
  String get acknowledgeNoticeButton => 'Подтвердить ознакомление';

  @override
  String noticeAcknowledgedAnnouncement(String noticeId) {
    return 'Уведомление $noticeId подтверждено.';
  }

  @override
  String get subscriptionLapsedRescueBannerText =>
      'Срок подписки истёк — ваши данные сохранены в сети Autonomi P2P. Экспортируйте суверенный манифест координат в рамках резерва 64 МиБ для бесплатного P2P-восстановления только для чтения.';

  @override
  String get subscriptionLapsedRescueActionButton =>
      'Подписка истекла — экспортировать суверенный .s3nomi-manifest.v3 и открыть бесплатный режим чтения P2P';

  @override
  String get dismissErrorTooltip => 'Скрыть';

  @override
  String get errorUpdateRollbackRejected =>
      'Тревога безопасности: обновление отклонено, так как его порядковый номер откатился ниже проверенного уровня устройства.';

  @override
  String get errorUpdateSignatureInvalid =>
      'Тревога безопасности: манифест обновления не прошёл обязательную двойную проверку подписей Ed25519 + FIPS 204 ML-DSA-65.';

  @override
  String get errorUpdateWitnessMismatch =>
      'Тревога безопасности: свидетель Autonomi ML-DSA-65 Pointer не совпадает с HTTPS-манифестом или разветвлён (возможна подмена CDN).';

  @override
  String get errorUpdateArchiveTampered =>
      'Тревога безопасности: загруженный архив обновления или извлечённый бинарный файл не прошёл проверку целостности, путей или ссылок.';

  @override
  String get softwareUpdatesSectionTitle =>
      'Обновления ПО и постквантовая аттестация сборок';

  @override
  String compiledReleaseVersionSeqLabel(String version, String seq) {
    return 'Скомпилированная сборка: v$version (посл. $seq)';
  }

  @override
  String releaseRootFingerprintLabel(String fingerprint) {
    return 'BLAKE3 офлайн-корня: $fingerprint';
  }

  @override
  String get updatesRequireUserConfirmationNote =>
      'Проверяется офлайн-корнем 2 из 2 Ed25519 + FIPS 204 ML-DSA-65; обновления никогда не устанавливаются без вашего явного подтверждения.';

  @override
  String webOriginAttestedUpdateNotice(String version) {
    return 'Сборки Web/WASM заверяются на источнике (v$version). Проверяйте развёрнутые файлы через s3nomi-cli audit-web; нативное самообновление в браузере не используется.';
  }

  @override
  String storeManagedUpdateNotice(String version) {
    return 'Обновления приложения управляются магазином приложений устройства (установлена v$version). Встроенное самообновление бинарного файла отключено в сборках из магазина.';
  }

  @override
  String get checkForUpdatesButton => 'Проверить обновления';

  @override
  String get checkingForUpdatesButton => 'Проверка обновлений...';

  @override
  String updateUpToDateTitle(String version) {
    return 'Актуальная версия (v$version)';
  }

  @override
  String updateAvailableTitle(String version) {
    return 'Доступно проверенное обновление: v$version';
  }

  @override
  String updateManifestSeqLabel(String seq, String minSeq) {
    return 'Последовательность манифеста: $seq (мин. допустимо: $minSeq)';
  }

  @override
  String updateTargetBlake3Label(String targetName, String digest) {
    return 'Целевой BLAKE3 ($targetName): $digest';
  }

  @override
  String get updateWitnessVerifiedP2pBadge =>
      'Свидетель Autonomi ML-DSA-65 Pointer: проверено P2P';

  @override
  String get updateWitnessUnverifiedNoUdpBadge =>
      'Свидетель Autonomi ML-DSA-65 Pointer: не проверено (исходящий UDP P2P недоступен)';

  @override
  String get updateWitnessSkippedPrivacyProxyBadge =>
      'Свидетель Autonomi ML-DSA-65 Pointer: пропущено (активен приватный прокси)';

  @override
  String get updateCurrentEpochRevokedBanner =>
      'Тревога безопасности: эпоха этой скомпилированной сборки отозвана подписанным манифестом. Немедленно обновитесь через проверенное зеркало.';

  @override
  String updateManifestStaleWarningBanner(String mirrorUrl) {
    return 'Манифест обновлений устарел (>90 дней) — проверьте Codeberg ($mirrorUrl) и внеполосные зеркала Autonomi.';
  }

  @override
  String get updateManualConfirmInstallNote =>
      'Перед ручной установкой проверьте версию и дайджест BLAKE3 выше. s3nomi никогда не устанавливает обновления скрытно.';

  @override
  String get errorGuardianShareCorrupt =>
      'Фрагмент восстановления хранителя не прошёл проверку MAC или расшифровку капсулы S3G\\x01.';

  @override
  String get errorGuardianSetMismatch =>
      'Фрагменты восстановления хранителей принадлежат разным наборам или имеют несовпадающие параметры.';

  @override
  String get errorGuardianDuplicateShare =>
      'Предоставлен дублирующийся индекс фрагмента хранителя; каждая карта фрагмента должна быть уникальной.';

  @override
  String get errorGuardianInsufficientShares =>
      'Недостаточно действительных фрагментов хранителей для достижения требуемого порога восстановления.';

  @override
  String get errorProfileSecurityEpochDowngrade =>
      'Этот запечатанный локальный профиль сейфа создан в более новой эпохе безопасности s3nomi. Открытие в старой версии заблокировано для защиты от атак отката — обновите s3nomi для разблокировки.';

  @override
  String get errorConnKitCanaryAlreadyExists =>
      'Этот бакет хранилища уже инициализирован с ключом шифрования, а файл только для подключения (\"conn\") не содержит ключа хранилища. Откройте его с помощью парольной фразы, полного комплекта восстановления или карт семейных хранителей (2 из 3).';

  @override
  String get errorRecoveryKitBackupRequired =>
      'Загрузка заблокирована, пока вы не сохраните и не подтвердите полный комплект восстановления для этого нового ключа хранилища.';

  @override
  String get errorWeakLocalProfilePassphrase =>
      'Локальная фраза разблокировки слишком слабая (числовые ПИН-коды и короткие пароли быстро взламываются офлайн). Введите не менее 12 символов с высокой энтропией или сгенерируйте фразу из нескольких слов.';

  @override
  String get vaultPostureSectionTitle =>
      'Локальный режим безопасности сейфа (без связки ключей ОС)';

  @override
  String get vaultPostureSealedProfileTitle =>
      'Запечатанный локальный профиль (.s3nomi-profile.v3)';

  @override
  String get vaultPostureEphemeralTitle => 'Временный';

  @override
  String get localUnlockPassphraseLabel => 'Локальная фраза разблокировки';

  @override
  String get localUnlockPassphraseHint =>
      'Не менее 12 символов (избегайте ПИН-кодов из 4–6 цифр)';

  @override
  String get saveSealedLocalProfileButton => 'Запечатать и сохранить профиль';

  @override
  String get unlockSealedLocalProfileButton => 'Разблокировать профиль';

  @override
  String get deleteSealedLocalProfileButton => 'Стереть запечатанный профиль';

  @override
  String get importColdRecoveryKitButton =>
      'Импортировать токен настройки или комплект';

  @override
  String get webSealedProfileOptInDisclosure =>
      'Предупреждение о хранилище браузера: сохранение запечатанного профиля в хранилище браузера защищает секреты с помощью Argon2id (64 MiB), однако любой, кто скопирует ваш локальный профиль браузера, сможет попытаться подобрать фразу офлайн. Используйте локальную фразу разблокировки с высокой энтропией.';

  @override
  String get lowEntropyTabletPinWarning =>
      'Предупреждение о физической краже: локальные ПИН-коды с низкой энтропией могут быть взломаны офлайн при краже планшета. Держите наготове смену ключей в 1 клик на случай кражи устройства.';

  @override
  String get saveCompleteRecoveryKitGateTitle =>
      'Сохраните полный набор восстановления перед загрузкой';

  @override
  String get saveCompleteRecoveryKitGateBody =>
      'Импортированный файл подключения (\"conn\") не содержал ключа шифрования, поэтому s3nomi создал новый 256-битный ключ хранилища в ОЗУ. Скачайте полный комплект восстановления сейчас — загрузка останется заблокированной до подтверждения.';

  @override
  String get downloadCompleteRecoveryKitButton => 'Скачать полный .s3nomi-kit';

  @override
  String get confirmRecoveryKitSavedCheckbox =>
      'Я сохранил полный комплект восстановления офлайн';

  @override
  String get confirmAndUnlockUploadsButton =>
      'Подтвердить копию и разблокировать загрузки';

  @override
  String get offlineRecoveryUnlockMethodLabel => 'Офлайн-источник ключа';

  @override
  String get offlineRecoveryMethodPassphrase => 'Мастер-фраза';

  @override
  String get offlineRecoveryMethodKit =>
      'Комплект восстановления или токен настройки';

  @override
  String get offlineRecoveryMethodSealedProfile =>
      'Запечатанный профиль (.s3nomi-profile.v3)';

  @override
  String get offlineRecoveryMethodGuardian => '2 из 3 карт семейного хранителя';

  @override
  String get pickColdRecoveryKitFileButton => 'Выбрать файл .s3nomi-kit';

  @override
  String get allowLowEntropyTabletPinSwitchLabel =>
      'Разрешить короткий ПИН-код для выделенного планшета (ниже защита от офлайн-кражи)';

  @override
  String get webSealedProfileOptInSwitchLabel =>
      'Я принимаю риски кражи профиля браузера — включить локальный запечатанный профиль';

  @override
  String get postureGuardianSharesSectionTitle =>
      '2 из 3 карт семейного хранителя (.s3nomi-guardian)';

  @override
  String get pickColdGuardianSharesButton =>
      'Выбрать файлы долей хранителя (.s3nomi-guardian)';

  @override
  String get coldGuardianSharesInputLabel =>
      'URI долей хранителя или JSON набора';

  @override
  String get coldGuardianSharesInputHint =>
      'Вставьте 2+ QR-кода A-Z2-7 (старые листы поддерживаются)';

  @override
  String get unlockWithGuardianSharesButton =>
      'Разблокировать долями хранителя';

  @override
  String get keylessOnboardingCardTitle =>
      'Быстрая бесключевая настройка хранилища и ротация ключей';

  @override
  String get keylessOnboardingCardSubtitle =>
      'Получите новое хранилище, свяжите это устройство 12-символьным постквантовым кодом или примените ротированный ключ S3 без ручного ввода 6 полей.';

  @override
  String get onboardingOptionScanQrTitle => 'Сканировать QR для привязки';

  @override
  String get onboardingOptionImportKitTitle =>
      'Вставить токен или импортировать комплект';

  @override
  String get onboardingOptionPairCodeTitle => 'Привязка по 12-символьному коду';

  @override
  String get onboardingPickQrFileButton => 'Загрузить SVG / файл QR';

  @override
  String get pasteSetupTokenAndClearClipboardButton =>
      'Вставить токен настройки и очистить буфер';

  @override
  String get clipboardClearedAfterPasteNotice =>
      'Токен настройки импортирован в ОЗУ и удалён из системного буфера обмена.';

  @override
  String get pairingRelayOriginLabel => 'Источник ретранслятора привязки';

  @override
  String get pairingRelayOriginHint => 'https://s3nomi.net';

  @override
  String get startPairingCodeButton => 'Создать 12-символьный код привязки';

  @override
  String get cancelPairingCodeButton => 'Отменить код привязки';

  @override
  String pairingCodeInstructions(int seconds) {
    return 'Введите этот 12-символьный код SLOT4-SAS4-PIN4 на экране s3nomi.net /welcome или ротации ключей в течение $seconds с. Ваш локальный PIN4 никогда не покидает это устройство.';
  }

  @override
  String pairingCodeCountdownLabel(int seconds) {
    return 'Истекает через $seconds с — ожидание гибридного запечатывания X-Wing…';
  }

  @override
  String get checkPairingCodeNowButton => 'Проверить статус привязки сейчас';

  @override
  String visualVaultFingerprintLabel(String words) {
    return 'Отпечаток хранилища и сборки: $words';
  }

  @override
  String get objectPathEncryptionModeTitle =>
      'Режим приватности путей объектов и имён файлов';

  @override
  String get objectPathModeEncryptedSivLabel =>
      'Зашифрованные пути (SIV с сохранением префикса — по умолчанию)';

  @override
  String get objectPathModeEncryptedSivSubtitle =>
      'Детерминированно шифрует имена папок и файлов (base64url без расширений), сохраняя виртуальные папки и --require-opaque-keys.';

  @override
  String get objectPathModeCleartextLabel =>
      'Открытые пути (совместимость с внешними S3 CLI)';

  @override
  String get objectPathModeCleartextSubtitle =>
      'Оставляет ключи объектов S3 читаемыми для внешних утилит AWS/rclone CLI (используйте path-style: addressing_style = path, force_path_style = true, -o s3.bucket-lookup=path). Никогда не помещайте PII или ePHI в открытые имена файлов.';

  @override
  String get rotationAppliedResealPrompt =>
      'Учётные данные S3 ротированы с сохранением ключа хранилища. Введите локальную фразу разблокировки для атомарного перезапечатывания .s3nomi-profile.v3.';

  @override
  String get resealProfileAfterRotationButton =>
      'Перезапечатать профиль с новым ключом';

  @override
  String get errorPairingCodeInvalid =>
      'Недопустимый 12-символьный код привязки. Введите все три группы по 4 символа (например, K7M4-9R2W-T8X3).';

  @override
  String get errorPairingSasMismatch =>
      'Проверка привязки не удалась (несовпадение SAS/PIN или подмена шифротекста ретранслятора). Отмените и создайте новый 12-символьный код.';

  @override
  String get errorPairingSlotExpired =>
      'Срок действия кода привязки истёк или он уже использован (лимит 120 секунд). Создайте новый 12-символьный код.';

  @override
  String get scanOnboardingQrCameraButton => 'Сканировать QR камерой';

  @override
  String get errorCameraPermissionDenied =>
      'Доступ к камере отклонён. Включите разрешение камеры в настройках системы или загрузите файл изображения/SVG QR, вставьте токен настройки либо выполните привязку по 12-символьному коду.';

  @override
  String get errorCameraUnavailable =>
      'На этом устройстве нет доступной камеры или политика браузера блокирует захват с камеры. Загрузите файл QR, вставьте токен настройки или выполните привязку по 12-символьному коду.';

  @override
  String get recoverVaultWithFamilyButton => 'Восстановить хранилище с семьёй';

  @override
  String get helpFamilyMemberRecoverButton =>
      'Помочь члену семьи восстановиться';

  @override
  String get guardianRecoverySheetTitle => 'Семейное восстановление хранилища';

  @override
  String get guardianRecoverySheetSubtitle =>
      'Восстановите доступ по телефонному звонку с родственниками-помощниками (без поездок и без утечки ключей на их устройства) или отсканируйте 2 карты безопасности офлайн.';

  @override
  String get guardianWorkflowPhoneCallTab => 'Звонок семье';

  @override
  String get guardianWorkflowOfflineScanTab => 'Сканировать 2 карты';

  @override
  String get guardianWorkflowHelperSendTab => 'Помочь родственнику';

  @override
  String get guardianPhoneCallStep1Helper =>
      'Необязательно: сначала отсканируйте или загрузите свою распечатанную карту #1 для холодильника — тогда по телефону понадобится только 1 помощник из семьи.';

  @override
  String guardianQuorumProgressReadyBadge(
    int collected,
    int required,
    String setCode,
  ) {
    return 'Готово $collected из $required долей ✓ (Набор $setCode)';
  }

  @override
  String guardianSecondRescueCodePrompt(
    int collected,
    int required,
    String setCode,
  ) {
    return 'Получено $collected из $required долей ✓ (Набор $setCode) — Продиктуйте этот следующий код спасения следующему помощнику:';
  }

  @override
  String get guardianScanSafetyCardCameraButton =>
      'Сканировать карту безопасности камерой';

  @override
  String get guardianLoadSafetyCardFileButton =>
      'Загрузить файл карты (.s3nomi-guardian / SVG)';

  @override
  String get guardianManualShareUriLabel =>
      'Или вставить URI карты безопасности';

  @override
  String get guardianManualShareUriHint =>
      'ABCD2345... (старые URI поддерживаются)';

  @override
  String get guardianStageShareButton => 'Добавить карту безопасности';

  @override
  String get guardianClearStagedSharesButton =>
      'Сбросить отсканированные карты';

  @override
  String get guardianGetRescueCodeButton =>
      'Получить 12-символьный код спасения';

  @override
  String guardianPhoneCallCodeInstructions(int seconds) {
    return 'Продиктуйте этот 12-символьный код вашему родственнику-помощнику в течение $seconds с. Его устройство передаст только зашифрованную долю — ваш ключ хранилища никогда не попадёт в память его устройства.';
  }

  @override
  String guardianOfflineScanInstructions(int threshold) {
    return '100% офлайн-спасение: отсканируйте или выберите $threshold карты безопасности из одного набора (#XXXX), чтобы восстановить хранилище в локальной RAM.';
  }

  @override
  String get guardianOfflineManifestToggleTitle =>
      'Офлайн-спасение по P2P-манифесту Autonomi (шлюз недоступен)';

  @override
  String get guardianOfflineManifestToggleSubtitle =>
      'Смонтировать прикреплённый .s3nomi-manifest.v3, запечатанный ключом K_rec, напрямую в режим внеполосного P2P-восстановления только для чтения без обращения к шлюзу s3nomi.';

  @override
  String get guardianHelperSelectHeldShareLabel =>
      'Выберите сохранённую семейную долю';

  @override
  String get guardianHelperNoHeldSharesHint =>
      'Сохранённых семейных долей пока нет — выберите файл .s3nomi-guardian ниже или добавьте доли в Настройки → Хранимые доли семьи.';

  @override
  String get guardianHelperPickOneOffShareButton =>
      'Выбрать файл .s3nomi-guardian';

  @override
  String get guardianHelperPairingCodeLabel =>
      '12-символьный код спасения родственника';

  @override
  String get guardianHelperPairingCodeHint => 'K7M4-9R2W-T8X3';

  @override
  String get guardianHelperSendShareButton =>
      'Проверить SAS и отправить зашифрованную долю';

  @override
  String get guardianHelperShareSentSuccess =>
      'Зашифрованная доля хранителя запечатана через X-Wing и отправлена! Ни один ключ семейного хранилища не коснулся этого устройства.';

  @override
  String get stolenDeviceRotationBannerTitle =>
      'Ваше старое устройство украдено?';

  @override
  String get stolenDeviceRotationBannerBody =>
      'Отключите учётные данные S3 старого устройства на шлюзе в один клик, сохранив ключ хранилища, а затем создайте новую Семейную сеть безопасности 2 из 3, чтобы аннулировать украденную карту с холодильника.';

  @override
  String get deactivateStolenDeviceButton =>
      'Отключить доступ старого устройства';

  @override
  String get stolenDeviceRotatedSupersedePrompt =>
      'Доступ S3 старого устройства отключён! При необходимости перезапечатайте локальный профиль и создайте сейчас новую Семейную сеть безопасности 2 из 3 вместо старых карт.';

  @override
  String get mintSupersedingGuardianSetButton =>
      'Создать новую сеть безопасности 2 из 3';

  @override
  String get familySafetyNetSectionTitle =>
      'Семейная сеть безопасности (безопекунское восстановление Шамира)';

  @override
  String get familySafetyNetSectionSubtitle =>
      'Разделите зашифрованную капсулу восстановления по схеме 2 из 3 (пресет для бабушек и дедушек) или до 5 карт. Ни одна карта по отдельности не раскрывает имя аккаунта, бакет или ключи.';

  @override
  String get setUpFamilySafetyNetButton =>
      'Настроить семейную сеть безопасности (2 из 3)';

  @override
  String get guardianWizardTitle => 'Настройка семейной сети безопасности';

  @override
  String get guardianQuorumPresetLabel =>
      'Кворум восстановления (нужно карт из общего числа)';

  @override
  String get guardianQuorumPresetGrandparent2of3 =>
      '2 из 3 карт — пресет для старших (рекомендуется)';

  @override
  String guardianQuorumPresetOption(int threshold, int total) {
    return '$threshold из $total карт';
  }

  @override
  String get guardianIncludeManifestToggleTitle =>
      'Прикрепить зашифрованный снимок P2P-манифеста (.s3nomi-guardian-kit)';

  @override
  String get guardianIncludeManifestToggleSubtitle =>
      'Запечатывает текущие координаты DataMap в Autonomi новым одноразовым номером под K_rec, чтобы семья могла восстановить файлы напрямую из Autonomi даже при отключённом шлюзе.';

  @override
  String get guardianMintCardsButton => 'Создать семейные карты безопасности';

  @override
  String guardianMintedSetHeader(String setBadge, int threshold, int total) {
    return 'Семейная сеть безопасности готова — Набор $setBadge ($threshold из $total)';
  }

  @override
  String get guardianShare1FridgeRoleTitle =>
      'Карта #1 — Карта для холодильника / папки (печатный SVG 21:1)';

  @override
  String get guardianShare1FridgeRoleSubtitle =>
      'Распечатайте и храните дома. Не содержит читаемых имён аккаунтов, бакетов или ключей — безопасна при случайных гостях.';

  @override
  String get guardianShare2PrimaryHelperTitle =>
      'Карта #2 — Основной семейный помощник (внук / родственник)';

  @override
  String get guardianShare3BackupHelperTitle =>
      'Карта #3 — Резервный помощник / документы о наследстве';

  @override
  String guardianShareExtraHelperTitle(int index) {
    return 'Карта #$index — Дополнительный семейный помощник';
  }

  @override
  String get guardianExportPrintableFridgeSvgButton =>
      'Сохранить печатный лист для холодильника (.svg)';

  @override
  String get guardianPlainMatrixToggleTitle => 'Декор / Чистая матрица (.svg)';

  @override
  String get guardianPlainMatrixToggleSubtitle =>
      'Экспортирует чёрно-белый лист с чистой матрицей QR без заголовков, подписей и названий приложения (сканируется в приложении как обычно).';

  @override
  String get guardianExportPlainMatrixSvgButton =>
      'Сохранить чистую матрицу QR (.svg)';

  @override
  String guardianExportHelperShareFileButton(int index) {
    return 'Экспортировать файл карты #$index';
  }

  @override
  String guardianPreviewShareQrButton(int index) {
    return 'Показать QR карты #$index';
  }

  @override
  String get familySharesHeldSectionTitle =>
      'Семейные доли, хранимые для родственников';

  @override
  String get familySharesHeldSectionSubtitle =>
      'Храните непрозрачные карты .s3nomi-guardian родственников в локальном хранилище с правами 0600, помеченные только псевдонимом и Набором #XXXX.';

  @override
  String get heldGuardianNicknameLabel =>
      'Псевдоним родственника (напр., Бабушка Роза)';

  @override
  String get importHeldGuardianShareButton =>
      'Сохранить карту .s3nomi-guardian родственника';

  @override
  String heldGuardianShareCardSubtitle(
    String setBadge,
    int shareIndex,
    int total,
    int threshold,
  ) {
    return 'Набор $setBadge • Карта #$shareIndex из $total ($threshold из $total)';
  }

  @override
  String get nonPersistentAclVolumeWarning =>
      'Сохранено на том FAT32/exFAT без поддержки прав доступа пользователей ОС (ACL). Храните этот съёмный носитель в физически защищённом месте.';

  @override
  String get settingsCategoryAppearance => 'Оформление';

  @override
  String get settingsCategoryStorage => 'Хранилище';

  @override
  String get settingsCategorySecurity => 'Безопасность';

  @override
  String get settingsCategoryRecovery => 'Восстановление';

  @override
  String get settingsCategoryDiagnostics => 'Диагностика';

  @override
  String get connectionTabSignIn => 'Вход';

  @override
  String get connectionTabAdvanced => 'Дополнительно';

  @override
  String get connectionTabRecovery => 'Восстановление';

  @override
  String get connectionTabSharedLink => 'Общая ссылка';

  @override
  String get advancedGatewayCredentialsTitle => 'Шлюз и учётные данные';

  @override
  String get advancedVaultPassphraseTitle => 'Парольная фраза и шифрование';

  @override
  String get importGuardianClaimButton => 'Импорт заявки хранителя';

  @override
  String get shareableUploadPromptTitle =>
      'Сделать эту загрузку доступной для отправки?';

  @override
  String get shareableUploadPromptMessage =>
      'Загрузки с немедленной ссылкой фиксируются отдельно с минимальной квотой синхронизации 18 МБ на небольшой файл. Обычная быстрая загрузка объединяет файлы как обычно, а любой файл можно перезагрузить для ссылки позже через меню.';

  @override
  String get shareableUploadRememberChoiceLabel => 'Запомнить мой выбор';

  @override
  String get shareableUploadMakeShareableButton => 'Сделать общей';

  @override
  String get shareableUploadStandardFastButton => 'Обычная загрузка';

  @override
  String get shareableUploadPreferenceSectionTitle =>
      'Настройка загрузок для ссылок';

  @override
  String get shareableUploadPreferenceSectionSubtitle =>
      'Выберите, как быстрый режим обрабатывает файлы меньше 18 МБ, когда ссылки включены. Режим синхронизации и файлы больше 18 МБ всегда загружаются доступными для ссылок.';

  @override
  String get shareableUploadPrefAskLabel => 'Спрашивать каждый раз';

  @override
  String get shareableUploadPrefAlwaysLabel => 'Всегда делать общими';

  @override
  String get shareableUploadPrefNeverLabel => 'Обычная быстрая загрузка';

  @override
  String get reuploadForShareDialogTitle =>
      'Перезагрузить файл для создания ссылки?';

  @override
  String reuploadForShareDialogMessage(String fileName, String estimatedSize) {
    return 'Файл $fileName был загружен в пакетном или буферном режиме и должен быть перезагружен как отдельный зафиксированный объект для создания ссылки. Перезагрузка израсходует квоту загрузки (ориентировочно не менее $estimatedSize).';
  }

  @override
  String get reuploadForShareConfirmButton => 'Перезагрузить и поделиться';

  @override
  String reuploadForShareProgressTitle(String fileName) {
    return 'Перезагрузка $fileName как отдельного объекта…';
  }

  @override
  String reuploadForShareFailedSnackbar(String error) {
    return 'Не удалось перезагрузить файл для ссылки: $error';
  }

  @override
  String get initialProfileSealPromptTitle =>
      'Сохраните зашифрованный локальный профиль перед продолжением';

  @override
  String get initialProfileSealPromptDescription =>
      'Задайте локальную парольную фразу, чтобы запечатать импортированные учётные данные в .s3nomi-profile.v3 на этом устройстве и не потерять их при закрытии s3nomi.';

  @override
  String get initialProfileSealConfirmButton =>
      'Запечатать профиль и продолжить';

  @override
  String get initialProfileSealSkipButton =>
      'Продолжить без сохранения (только ОЗУ)';

  @override
  String get installVerifiedApkUpdateButton =>
      'Скачать и установить проверенный APK';

  @override
  String get installingVerifiedApkUpdateButton => 'Проверка и подготовка APK…';

  @override
  String get apkUpdatePermissionRequiredNotice =>
      'Включите «Установка неизвестных приложений» для s3nomi в настройках Android, чтобы устанавливать проверенные обновления.';

  @override
  String apkUpdatePromptLaunchedNotice(String version) {
    return 'Проверенное обновление $version подготовлено. Подтвердите системный запрос Android для завершения обновления.';
  }

  @override
  String get apkUpdateInstallCancelledNotice =>
      'Установка обновления Android была отменена.';

  @override
  String apkUpdateInstallFailedBanner(String details) {
    return 'Сбой установщика обновлений Android: $details';
  }

  @override
  String get onboardingTokenInputHint =>
      'Вставьте токен настройки или данные восстановления';

  @override
  String get recoveryKitPlaintextKeyNotice =>
      'Этот файл комплекта восстановления хранит незашифрованный ключ хранилища прямо на диске. Любой, у кого есть этот файл, сможет открыть хранилище без парольной фразы — храните его офлайн или зашифрованным и не смешивайте с настройкой парольной фразы для того же хранилища.';

  @override
  String get connVaultPassphraseSetupTitle =>
      'Введите парольную фразу хранилища';

  @override
  String get connVaultPassphraseSetupNewTitle =>
      'Создайте парольную фразу хранилища';

  @override
  String connVaultPassphraseSetupBody(String bucket, String endpoint) {
    return 'Данные подключения для $bucket ($endpoint) импортированы. Введите парольную фразу, чтобы разблокировать существующее хранилище.';
  }

  @override
  String connVaultPassphraseSetupNewBody(String bucket, String endpoint) {
    return 'Данные подключения для $bucket ($endpoint) импортированы. Это хранилище пустое — придумайте надёжную парольную фразу и подтвердите её для инициализации.';
  }

  @override
  String get connVaultPassphraseProbingLabel =>
      'Проверяем, новое ли это хранилище или оно уже инициализировано...';

  @override
  String get connVaultPassphraseProbeOfflineNotice =>
      'Не удалось проверить состояние хранилища прямо сейчас. Введите парольную фразу — мы проверим её при подключении.';

  @override
  String get connVaultInitializeSubmitButton =>
      'Инициализировать и открыть хранилище';

  @override
  String get connVaultUnlockSubmitButton => 'Открыть хранилище';

  @override
  String get connVaultCancelButton => 'Отмена / Сменить аккаунт';

  @override
  String get wipeSealedProfileDialogTitle =>
      'Удалить локальный запечатанный профиль?';

  @override
  String get wipeSealedProfileDialogBody =>
      'Это навсегда перезапишет и удалит локальный запечатанный профиль (.s3nomi-profile.v3) с этого устройства. Данные в удалённом хранилище останутся нетронутыми, но для повторного входа понадобятся парольная фраза и данные подключения S3 (или полный комплект восстановления / карты хранителей 2 из 3).';

  @override
  String get wipeSealedProfileCancelButton => 'Отмена';

  @override
  String get wipeSealedProfileConfirmButton => 'Удалить профиль';

  @override
  String get wipeSealedProfileSuccessMessage =>
      'Локальный запечатанный профиль (.s3nomi-profile.v3) надёжно перезаписан и удалён с этого устройства.';

  @override
  String get wipeSealedProfileAlreadyCleanMessage =>
      'На этом устройстве не было локального запечатанного профиля — локальное хранилище уже очищено.';

  @override
  String wipeSealedProfileFailedMessage(String details) {
    return 'Не удалось удалить локальный запечатанный профиль: $details';
  }

  @override
  String get offlineCiphertextModeDialogTitle => 'Включить режим шифротекста?';

  @override
  String get offlineCiphertextModeDialogBody =>
      'Режим шифротекста пропускает расшифровку, из-за чего зашифрованные файлы хранилища станут нечитаемыми внутри приложения. Файлы можно скачивать только как сырой шифротекст, а зашифрованные манифесты .s3nomi-manifest.v3 нельзя открыть без ключей — в этом режиме работают только незашифрованные координатные манифесты .ndjson.';

  @override
  String get offlineCiphertextModeCancelButton => 'Оставить расшифровку';

  @override
  String get offlineCiphertextModeConfirmButton => 'Включить режим шифротекста';

  @override
  String get offlineAutodetectedCardBadge =>
      'На этом устройстве найдены сохранённые файлы восстановления';

  @override
  String get offlineAutodetectedTitle =>
      'Обнаружены сохранённые файлы восстановления';

  @override
  String get offlineAutodetectedBody =>
      'На этом устройстве найдены файлы восстановления. Используйте их для быстрого офлайн-восстановления или перейдите к расширенному восстановлению для ручного выбора.';

  @override
  String get offlineAutodetectedManifestSection => 'Найденный манифест';

  @override
  String get offlineAutodetectedCredentialSection =>
      'Найденный ключ разблокировки';

  @override
  String get offlineAutodetectedSealedProfileLabel =>
      'Локальный запечатанный профиль (.s3nomi-profile.v3)';

  @override
  String get offlineAutodetectedUseFilesButton =>
      'Использовать найденные файлы';

  @override
  String get offlineAutodetectedAdvancedButton => 'Расширенное восстановление';

  @override
  String get offlineAutodetectedBackButton => 'Вернуться к найденным файлам';

  @override
  String get qrScannerAlignPrompt => 'Поместите QR-код в рамку';

  @override
  String get qrScannerCancelSemantic => 'Отменить сканирование QR-кода';

  @override
  String get qrScannerFlashOffLabel => 'Вспышка выкл.';

  @override
  String get qrScannerFlashOnLabel => 'Вспышка вкл.';

  @override
  String get qrScannerTurnFlashOnSemantic => 'Включить вспышку';

  @override
  String get qrScannerTurnFlashOffSemantic => 'Выключить вспышку';

  @override
  String get connSaveProfileSwitchTitle => 'Сохранить профиль';

  @override
  String get connSaveProfileSwitchSubtitle =>
      'Шифрует и сохраняет локальный запечатанный профиль (.s3nomi-profile.v3) на этом устройстве под парольной фразой хранилища.';

  @override
  String get connEphemeralModeActiveSubtitle =>
      'Временный режим (только ОЗУ): локальный профиль не сохраняется. Ключи и учётные данные стираются при блокировке или закрытии.';

  @override
  String get connEphemeralWarnDialogTitle =>
      'Переключиться во временный режим?';

  @override
  String get connEphemeralWarnDialogBody =>
      'Локальный профиль не будет сохранён на этом устройстве. Учётные данные и ключ хранилища хранятся только в ОЗУ и стираются при блокировке или закрытии приложения. В следующий раз для входа понадобятся QR-код или токен настройки (либо учётные данные S3) и парольная фраза хранилища.';

  @override
  String get connEphemeralWarnCancelButton => 'Оставить сохранение профиля';

  @override
  String get connEphemeralWarnConfirmButton => 'Использовать временный режим';

  @override
  String get activeVaultSessionTitle => 'Активная сессия хранилища';

  @override
  String get activeManifestRecoverySessionSubtitle =>
      'Активно автономное восстановление манифеста. Можно запечатать локальный профиль для быстрого входа в будущем или выйти из восстановления.';

  @override
  String get scheduledMaintenanceBannerTitle => 'Плановое обслуживание';

  @override
  String scheduledMaintenanceWindowRange(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return 'Плановое окно (UTC/Zulu): $startsAtZulu – $endsAtZulu';
  }

  @override
  String get scheduledMaintenanceBackupReminder =>
      'Сохраните резервную копию манифестов координат бакета (.s3nomi-manifest.v3 / .ndjson) в безопасном офлайн-месте, чтобы файлы оставались доступны для восстановления из Autonomi P2P во время недоступности шлюза.';

  @override
  String get scheduledMaintenancePersistentNote =>
      'Это уведомление остаётся видимым до подтверждения завершения от сервера.';

  @override
  String get scheduledMaintenanceBackupManifestButton => 'Сохранить манифест';

  @override
  String scheduledMaintenanceBannerSemanticLabel(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return 'Оповещение о плановом обслуживании с $startsAtZulu до $endsAtZulu UTC/Zulu. Сохраните резервную копию манифестов бакета офлайн. Активно до подтверждения от сервера.';
  }

  @override
  String get datamapEncryptionSectionTitle => 'Шифрование DataMap бакета';

  @override
  String get datamapEncryptionTenantSealedTitle =>
      'Гибридно-постквантовое запечатывание на клиенте (s3dm1:)';

  @override
  String get datamapEncryptionTenantSealedSubtitle =>
      'DataMap объектов запечатываются локально вашим ключом арендатора X25519 + ML-KEM-768. Шлюз не может читать подтверждённые DataMap при хранении или прокси-чтении.';

  @override
  String datamapEncryptionFingerprintLabel(String fingerprint) {
    return 'Отпечаток ключа DataMap: $fingerprint';
  }

  @override
  String get datamapEncryptionGatewayInteropTitle =>
      'Режим совместимости со шлюзом (не запечатано)';

  @override
  String get datamapEncryptionGatewayInteropSubtitle =>
      'DataMap остаются незапечатанными на шлюзе, чтобы внешние S3-клиенты (rclone, restic, kopia) могли читать подтверждённые объекты через GetObject. Содержимое файлов остаётся зашифрованным на клиенте.';

  @override
  String get datamapEncryptionUnconfiguredSubtitle =>
      'Политика DataMap бакета ещё не синхронизирована. Загрузки из разблокированного хранилища автоматически регистрируют запечатывание на клиенте (s3dm1:).';

  @override
  String get datamapEncryptionUnkeyedSubtitle =>
      'Разблокируйте парольную фразу хранилища или комплект восстановления, чтобы активировать запечатанные DataMap (s3dm1:).';
}
