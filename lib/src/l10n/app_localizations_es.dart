// ignore_for_file: deprecated_member_use

// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Spanish Castilian (`es`).
class AppLocalizationsEs extends AppLocalizations {
  AppLocalizationsEs([String locale = 'es']) : super(locale);

  @override
  String get appTitle => 'Cliente s3nomi de Conocimiento Cero';

  @override
  String get appBarTitle => 's3nomi';

  @override
  String get componentDisplayNoticeTitle =>
      'Aviso de visualización del componente';

  @override
  String get componentErrorSemanticLabel =>
      'Se encontró un error en la aplicación. El componente se recuperó de forma segura.';

  @override
  String get devnetStatusSemantic => 'Estado de Autonomi Devnet: Activo';

  @override
  String get devnetActiveBadge => 'Autonomi Devnet Activo';

  @override
  String get devnetActiveShortBadge => 'Devnet Activo';

  @override
  String get settingsTooltip => 'Configuración y apariencia';

  @override
  String get desktopNavRailSemantic =>
      'Barra lateral de navegación de escritorio';

  @override
  String get navConnectionShort => 'Conexión';

  @override
  String get navConnectionVault => 'Conexión y bóveda';

  @override
  String get navVaultShort => 'Bóveda';

  @override
  String get navBucketsShort => 'Cubos';

  @override
  String get navStorageShort => 'Almacenamiento';

  @override
  String get navStorageExplorer => 'Explorador de almacenamiento';

  @override
  String navigatedToAnnouncement(String destination) {
    return 'Navegado a $destination';
  }

  @override
  String switchedToBucketAnnouncement(String bucket) {
    return 'Cambiado al bucket $bucket';
  }

  @override
  String get addNewBucketTooltip => 'Añadir nuevo bucket';

  @override
  String deleteBucketTooltip(String bucket) {
    return 'Eliminar bucket $bucket';
  }

  @override
  String get addStorageBucketTitle => 'Añadir bucket de almacenamiento';

  @override
  String get lazyBucketProvisioningHint =>
      'Los buckets se aprovisionan de forma diferida en s3nomi al subir el primer objeto.';

  @override
  String get bucketNameLabel => 'Nombre del bucket';

  @override
  String get bucketNameHint => 'p. ej. archive-vault';

  @override
  String get cancelUpper => 'CANCELAR';

  @override
  String get addUpper => 'AÑADIR';

  @override
  String get deleteUpper => 'ELIMINAR';

  @override
  String bucketAlreadyExistsError(String bucket) {
    return 'El bucket \"$bucket\" ya existe';
  }

  @override
  String bucketAddedSnackbar(String bucket) {
    return 'Bucket \"$bucket\" añadido';
  }

  @override
  String bucketAddedAnnouncement(String bucket) {
    return 'Bucket $bucket añadido';
  }

  @override
  String deleteBucketTitle(String bucket) {
    return '¿Eliminar bucket $bucket?';
  }

  @override
  String deleteBucketConfirmMessage(String bucket) {
    return '¿Está seguro de que desea eliminar el bucket \"$bucket\" y todos sus objetos?';
  }

  @override
  String bucketDeletedSnackbar(String bucket) {
    return 'Bucket \"$bucket\" eliminado';
  }

  @override
  String bucketDeletedAnnouncement(String bucket) {
    return 'Bucket $bucket eliminado';
  }

  @override
  String bucketDeleteGatewayFailedSnackbar(String bucket) {
    return 'Error al eliminar el bucket \"$bucket\" en la pasarela';
  }

  @override
  String bucketDeleteGatewayFailedAnnouncement(String bucket) {
    return 'Error al eliminar el bucket $bucket en la pasarela';
  }

  @override
  String bucketDeleteFailedWithReasonSnackbar(String bucket, String error) {
    return 'Error al eliminar el bucket \"$bucket\": $error';
  }

  @override
  String bucketDeleteFailedWithReasonAnnouncement(String bucket, String error) {
    return 'Error al eliminar el bucket $bucket: $error';
  }

  @override
  String get dismissSettingsBarrierLabel => 'Cerrar configuración';

  @override
  String get settingsAndAppearanceTitle => 'Configuración y apariencia';

  @override
  String get startingLocalServerAnnouncement =>
      'Iniciando el demonio local s3nomi, configurando usuario y bóveda...';

  @override
  String localServerSetupSuccessStatus(
    String message,
    String tenant,
    String bucket,
  ) {
    return '$message. Configuración de usuario \"$tenant\" y bóveda \"$bucket\" completada. Detalles en vivo autocompletados.';
  }

  @override
  String localServerSetupSuccessAnnouncement(
    String tenant,
    String bucket,
    String endpoint,
  ) {
    return 'Usuario $tenant y bóveda $bucket configurados en $endpoint. Detalles del formulario autocompletados.';
  }

  @override
  String startLocalServerFailed(String error) {
    return 'Error al iniciar el servidor local s3nomi: $error';
  }

  @override
  String invalidEndpointConfig(String error) {
    return 'Configuración de endpoint no válida: $error';
  }

  @override
  String invalidBucketConfig(String error) {
    return 'Configuración de bucket no válida: $error';
  }

  @override
  String invalidTenantConfig(String error) {
    return 'Configuración de tenant no válida: $error';
  }

  @override
  String get missingAwsCredentialsError =>
      'Error de conexión: Se requieren AWS Access Key ID y Secret Access Key.';

  @override
  String get missingPassphraseError =>
      'Se requiere la frase de contraseña de la bóveda para el cifrado/descifrado de conocimiento cero.';

  @override
  String connectingToGatewayAnnouncement(String endpoint) {
    return 'Conectando a la pasarela s3nomi en $endpoint...';
  }

  @override
  String gatewayErrorStatus(String message) {
    return 'Error de pasarela: $message';
  }

  @override
  String connectionFailedStatus(String error) {
    return 'Error de conexión: $error';
  }

  @override
  String get zeroKnowledgeShieldIconSemantic =>
      'Icono de escudo de conocimiento cero';

  @override
  String get connectionHeaderTitle => 'Bóveda de Conocimiento Cero s3nomi';

  @override
  String get connectionHeaderSubtitle =>
      'Cliente de Pasarela Descentralizada Autonomi y Cifrado del Lado del Cliente';

  @override
  String get endpointUrlSemantic =>
      'Entrada de URL de endpoint de pasarela s3nomi';

  @override
  String get endpointUrlLabel => 'URL de Endpoint de Pasarela s3nomi';

  @override
  String get insecureEndpointWarning =>
      'Endpoint HTTP remoto sin cifrar bloqueado. Use HTTPS (o loopback http://127.0.0.1, http://[::1] o http://localhost) para proteger las credenciales.';

  @override
  String get insecureEndpointRejectedError =>
      'Conexión bloqueada: El endpoint de la pasarela no es seguro (se requiere HTTPS o loopback para evitar la exposición de credenciales sin cifrar).';

  @override
  String get tenantIdSemantic => 'Entrada de identificador de inquilino';

  @override
  String get tenantIdLabel => 'ID de Inquilino';

  @override
  String get defaultBucketSemantic =>
      'Entrada de nombre de bucket predeterminado';

  @override
  String get defaultBucketLabel => 'Bucket Predeterminado';

  @override
  String get awsAccessKeySemantic => 'Entrada de ID de clave de acceso de AWS';

  @override
  String get awsAccessKeyLabel => 'ID de Clave de Acceso de AWS';

  @override
  String get awsSecretKeySemantic =>
      'Entrada de clave de acceso secreta de AWS';

  @override
  String get awsSecretKeyLabel => 'Clave de Acceso Secreta de AWS';

  @override
  String get masterPassphraseSemantic =>
      'Entrada de frase de contraseña maestra del lado del cliente para cifrado de conocimiento cero';

  @override
  String get masterPassphraseLabel =>
      'Frase de Contraseña Maestra (Conocimiento Cero)';

  @override
  String get masterPassphraseHelper =>
      'Se utiliza para el cifrado ChaCha20-Poly1305 en memoria antes de subir';

  @override
  String get passphraseStrengthWeak => 'Frase débil';

  @override
  String get passphraseStrengthFair => 'Protección aceptable';

  @override
  String get passphraseStrengthGood => 'Buena protección';

  @override
  String get passphraseStrengthStrong => 'Bóveda fuerte de conocimiento cero';

  @override
  String get startingLocalServerSemantic =>
      'Iniciando servidor local s3nomi y configurando usuario en progreso';

  @override
  String get startLocalServerSemantic =>
      'Iniciar servidor local s3nomi, configurar usuario y bóveda, y autocompletar formulario';

  @override
  String get startingLocalServerButton =>
      'Configurando usuario e iniciando sandbox...';

  @override
  String get startLocalServerButton =>
      'Iniciar Servidor Local s3nomi (Sandbox Dev)';

  @override
  String get connectingToGatewaySemantic =>
      'Conexión a la pasarela en progreso';

  @override
  String get connectToGatewaySemantic => 'Conectar a la pasarela s3nomi';

  @override
  String get connectToGatewayButton => 'Conectar a la Pasarela';

  @override
  String gatewayConnectionStatusSemantic(String message) {
    return 'Estado de conexión de la pasarela: $message';
  }

  @override
  String switchedDesignSystemAnnouncement(String system, String activeShell) {
    return 'Sistema de diseño cambiado a $system (interfaz activa: $activeShell)';
  }

  @override
  String themeModeChangedAnnouncement(String mode) {
    return 'Modo de tema cambiado a $mode';
  }

  @override
  String appliedPresetThemeAnnouncement(String name, String wcagRating) {
    return 'Tema preestablecido $name aplicado. Cumplimiento: $wcagRating';
  }

  @override
  String screenLayoutUpdatedAnnouncement(String pref) {
    return 'Preferencia de diseño de pantalla actualizada a $pref';
  }

  @override
  String get closeSettingsSemantic => 'Cerrar configuración';

  @override
  String get settingsSubtitle =>
      'Personalice los sistemas de diseño, temas de accesibilidad, modo oscuro y comportamiento adaptable.';

  @override
  String detectedPlatformBanner(String platform, String activeShell) {
    return 'Plataforma detectada: $platform | Interfaz activa: $activeShell';
  }

  @override
  String get themeBrightnessModeTitle => 'Modo de Brillo del Tema';

  @override
  String get themeModeSystem => 'Sistema (Auto)';

  @override
  String get themeModeLight => 'Modo Claro';

  @override
  String get themeModeDark => 'Modo Oscuro';

  @override
  String get accessibleColorPresetsTitle =>
      'Temas de Color Accesibles (WCAG AAA)';

  @override
  String get screenLayoutModeTitle => 'Modo de Diseño de Pantalla';

  @override
  String get layoutPrefAutoTitle =>
      'Adaptable Automático (Punto de corte 800 dp)';

  @override
  String get layoutPrefAutoSubtitle =>
      'Cambia entre barra lateral y navegación compacta automáticamente';

  @override
  String get layoutPrefDesktopTitle => 'Modo Dedicado de Escritorio / Tableta';

  @override
  String get layoutPrefDesktopSubtitle =>
      'Barra de navegación lateral amplia y vistas divididas';

  @override
  String get layoutPrefCompactTitle =>
      'Modo Compacto de Pantalla Pequeña (Ventana / Móvil)';

  @override
  String get layoutPrefCompactSubtitle =>
      'Barra de navegación inferior cómoda y tarjetas en una sola columna';

  @override
  String get designSystemShellTitle => 'Sistema de Diseño de Interfaz';

  @override
  String get designSystemAutoTitle => 'Predeterminado del Sistema (Auto)';

  @override
  String designSystemAutoSubtitle(String osName, String resolvedName) {
    return 'Coincide con el SO anfitrión ($osName -> $resolvedName)';
  }

  @override
  String get designSystemMaterialTitle => 'Material 3 (Android / Linux / BSD)';

  @override
  String get designSystemMaterialSubtitle =>
      'Sistema de diseño Google Material Design 3 con componentes adaptables';

  @override
  String get designSystemCupertinoTitle => 'Cupertino (macOS / iOS)';

  @override
  String get designSystemCupertinoSubtitle =>
      'Estilo y navegación según las directrices de interfaz humana de Apple';

  @override
  String get designSystemFluentTitle => 'Fluent UI (Windows)';

  @override
  String get designSystemFluentSubtitle =>
      'Sistema de diseño Microsoft Windows 11 Fluent y efectos mica';

  @override
  String get selectedState => 'Seleccionado';

  @override
  String get notSelectedState => 'No seleccionado';

  @override
  String themeModeOptionSemantic(String label, String selectionState) {
    return 'Modo de tema $label. $selectionState';
  }

  @override
  String presetOptionSemantic(
    String name,
    String description,
    String wcagRating,
    String selectionState,
  ) {
    return '$name. $description. Cumplimiento: $wcagRating. $selectionState';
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
  String get defaultTenantName => 'Inquilino predeterminado';

  @override
  String monthlyQuotaSemanticsPart(String used, String total) {
    return ', cuota mensual $used usados de $total';
  }

  @override
  String pendingUploadsSemanticsPart(String count) {
    return ', $count subidas en cola pendientes';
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
    return 'Cuota de almacenamiento del inquilino para $tenantName: $used usados de $total ($percent por ciento)$monthlyPart$pendingPart';
  }

  @override
  String tenantStorageQuotaTitle(String tenantName) {
    return 'Cuota de Almacenamiento del Inquilino ($tenantName)';
  }

  @override
  String get storageQuotaProgressBarSemantic =>
      'Barra de progreso de uso de cuota de almacenamiento';

  @override
  String monthlyQuotaLabel(String used, String total) {
    return 'Mensual: $used / $total';
  }

  @override
  String pendingSpoolUploadsLabel(String count) {
    return 'Subidas en Cola Pendientes: $count';
  }

  @override
  String get returningToBucketExplorerAnnouncement =>
      'Volviendo al explorador de buckets';

  @override
  String get backToBucketExplorerSemantic =>
      'Volver a la vista del explorador de buckets';

  @override
  String get backToBucketExplorerTooltip => 'Volver al explorador de buckets';

  @override
  String get durabilityInspectorTitle => 'Inspector de Durabilidad';

  @override
  String get noObjectSelectedCardSemantic =>
      'Tarjeta de ningún objeto seleccionado para inspección de durabilidad';

  @override
  String get noObjectSelectedTitle => 'Ningún Objeto Seleccionado';

  @override
  String get noObjectSelectedDescription =>
      'Seleccione un objeto cifrado del Explorador de almacenamiento para inspeccionar sus coordenadas descentralizadas Autonomi en vivo, dirección de datamap y desplazamientos de fragmentos.';

  @override
  String get returnToStorageExplorerButton =>
      'Volver al Explorador de Almacenamiento';

  @override
  String get datamapPendingSpooled =>
      'Pendiente (En cola en la pasarela local)';

  @override
  String get datamapPendingIngestion => 'Ingestión de fragmentos pendiente';

  @override
  String durabilityInspectorObjectTitle(String key) {
    return 'Inspector de Durabilidad: $key';
  }

  @override
  String durabilityCoordinatesCardSemantic(String key) {
    return 'Tarjeta de coordenadas descentralizadas Autonomi y verificación de durabilidad para el objeto $key';
  }

  @override
  String get autonomiCoordinatesHeader =>
      'Coordenadas Descentralizadas Autonomi';

  @override
  String get datamapRootHashLabel =>
      'Hash Raíz de DataMap (x-amz-meta-datamap):';

  @override
  String get spoolBatchOffsetLabel =>
      'Desplazamiento de Lote en Cola (x-amz-meta-batch-offset):';

  @override
  String get constituentFileLengthLabel =>
      'Longitud de Archivo Constituyente (x-amz-meta-file-length):';

  @override
  String bytesCountValue(String count) {
    return '$count bytes';
  }

  @override
  String get swarmVerifiedSemantic =>
      'Estado de verificación: Fragmentos del objeto dispersos en el enjambre P2P Autonomi con 25 nodos verificados.';

  @override
  String get swarmVerifiedBanner =>
      'Fragmentos del objeto dispersos en el enjambre P2P Autonomi (25 nodos verificados).';

  @override
  String get swarmPendingSemantic =>
      'Estado de verificación: Objeto en cola en la caché de la pasarela local esperando confirmación del enjambre P2P Autonomi.';

  @override
  String get swarmPendingBanner =>
      'Objeto en cola en la caché de la pasarela local — esperando confirmación del enjambre P2P Autonomi.';

  @override
  String get randomPayloadPlaceholder =>
      '[Flujo binario pseudoaleatorio CSPRNG de 4096 bytes]';

  @override
  String get generatedRandomPayloadAnnouncement =>
      'Generado flujo binario pseudoaleatorio CSPRNG de 4096 bytes y sellado en sobre S3N v3. Listo para subir.';

  @override
  String failedGenerateRandomBytesError(String error) {
    return 'Error al generar bytes aleatorios: $error';
  }

  @override
  String fileNotFoundError(String filePath) {
    return 'Archivo no encontrado: $filePath';
  }

  @override
  String zeroCopyFileLoadedPlaceholder(int len, String fileName) {
    return '[Archivo de copia cero cargado: $len bytes desde $fileName]';
  }

  @override
  String loadedFileAnnouncement(String fileName, int len, String hashPrefix) {
    return 'Archivo $fileName cargado con $len bytes. BLAKE3: $hashPrefix';
  }

  @override
  String loadedFileSnackbar(String fileName, int len) {
    return 'Cargado $fileName ($len bytes) mediante manejador de copia cero';
  }

  @override
  String errorReadingFile(String error) {
    return 'Error al leer el archivo: $error';
  }

  @override
  String get payloadEncryptedAnnouncement =>
      'Carga útil cifrada con sobre ChaCha20-Poly1305 S3N v3 usando nonce CSPRNG nuevo. Lista para subir.';

  @override
  String encryptionErrorSnackbar(String error) {
    return 'Error de cifrado: $error';
  }

  @override
  String createdOpaqueChunkInfo(String prefix) {
    return 'Fragmento opaco de 256B creado (BLAKE3: $prefix...)';
  }

  @override
  String chunkSlicingError(String error) {
    return 'Error al dividir fragmento: $error';
  }

  @override
  String invalidObjectKeySnackbar(String error) {
    return 'Clave de objeto no válida: $error';
  }

  @override
  String uploadPreparationFailedSnackbar(String error) {
    return 'Error en la preparación de la subida: $error';
  }

  @override
  String uploadObjectToBucketTitle(String bucket) {
    return 'Subir Objeto a $bucket';
  }

  @override
  String get closeUploadDialogSemantic => 'Cerrar diálogo de subida';

  @override
  String get closeDialogTooltip => 'Cerrar diálogo';

  @override
  String get objectKeyNameSemantic => 'Entrada de nombre de clave de objeto S3';

  @override
  String get objectKeyNameLabel => 'Nombre de Clave de Objeto S3';

  @override
  String get objectKeyMetadataWarningHelper =>
      'Las claves/rutas de objetos (nombres de archivo) y nombres de buckets son visibles sin cifrar para la pasarela S3 — evite PII/PHI sensible en nombres de archivo.';

  @override
  String get payloadStudioSamplePlaintext =>
      'Estos son datos confidenciales de la empresa en texto plano que nunca deben enviarse sin cifrar.';

  @override
  String get payloadDataSemantic => 'Entrada de datos y texto de carga útil';

  @override
  String get payloadDataLabel => 'Datos / Texto de Carga Útil';

  @override
  String get clearExternalPayloadTooltip =>
      'Borrar carga útil cargada y editar texto';

  @override
  String get loadLocalFileSemantic =>
      'Cargar archivo local desde ruta en disco';

  @override
  String get loadLocalFileActionSemantic =>
      'Cargar archivo desde la ruta local ingresada';

  @override
  String get localFilePathLabel => 'Ruta de Archivo Local (opcional)';

  @override
  String get localFilePathHint => '/ruta/al/archivo/local.bin';

  @override
  String get loadFileButton => 'Cargar Archivo';

  @override
  String get browseFileButton => 'Examinar...';

  @override
  String get browseLocalFileSemantic =>
      'Examinar archivos del dispositivo para cargar en el Estudio de Carga Útil';

  @override
  String get browseLocalFileDialogTitle =>
      'Seleccionar archivo para Estudio de Carga Útil (máx. 64 MB)';

  @override
  String payloadStudioFileTooLargeError(
    String fileName,
    int sizeMb,
    int maxMb,
  ) {
    return 'El archivo \"$fileName\" ($sizeMb MB) supera el límite en memoria de $maxMb MB del Estudio de Carga Útil. Use Subir Archivo(s) en el Explorador para subidas por flujo de hasta 80 GB.';
  }

  @override
  String get encryptInRustSemantic =>
      'Cifrar carga útil en Rust usando ChaCha20-Poly1305';

  @override
  String get encryptInRustButton => 'Cifrar en Rust (ChaCha20-Poly1305)';

  @override
  String get generateRandomBinarySemantic =>
      'Generar flujo binario pseudoaleatorio CSPRNG de 4096 bytes';

  @override
  String get generateRandomBinaryButton => 'Generar Binario 4KB';

  @override
  String get sliceOpaqueChunkSemantic =>
      'Dividir fragmento opaco de 256 bytes en memoria lineal de Rust';

  @override
  String get sliceOpaqueChunkButton => 'Dividir Fragmento Opaco';

  @override
  String payloadBlake3HashSemantic(String hash) {
    return 'Hash BLAKE3 de la carga útil: $hash';
  }

  @override
  String blake3HashLabel(String hash) {
    return 'Hash BLAKE3: $hash';
  }

  @override
  String get cancelUploadSemantic => 'Cancelar subida';

  @override
  String get cancelButton => 'Cancelar';

  @override
  String get commitUploadSemantic => 'Confirmar subida a la pasarela s3nomi';

  @override
  String get commitUploadButton => 'Confirmar Subida a s3nomi';

  @override
  String get upToParentFolderTooltip => 'Subir a la carpeta superior';

  @override
  String get navigateToParentFolderSemantic => 'Navegar a la carpeta superior';

  @override
  String get newFolderButton => 'Nueva Carpeta';

  @override
  String get createNewFolderSemantic =>
      'Crear nueva carpeta dentro del prefijo actual';

  @override
  String get rootCrumbLabel => 'raíz';

  @override
  String get deleteButton => 'Eliminar';

  @override
  String get deleteFolderTitle => 'Eliminar Carpeta';

  @override
  String deleteFolderConfirmMessage(String folder) {
    return '¿Está seguro de que desea eliminar la carpeta \"$folder\" y todo su contenido? Esta acción no se puede deshacer.';
  }

  @override
  String get deleteFileTitle => 'Eliminar Archivo';

  @override
  String deleteFileConfirmMessage(String fileKey) {
    return '¿Está seguro de que desea eliminar el archivo \"$fileKey\"? Esta acción no se puede deshacer.';
  }

  @override
  String invalidFolderNameSnackbar(String error) {
    return 'Nombre de carpeta no válido: $error';
  }

  @override
  String get createNewS3FolderTitle => 'Crear Nueva Carpeta S3';

  @override
  String get folderNamePlaceholder => 'Nombre de carpeta (p. ej. documentos)';

  @override
  String get folderNameInputSemantic => 'Entrada de nombre de carpeta';

  @override
  String get folderNameLabel => 'Nombre de Carpeta';

  @override
  String get folderNameHint => 'p. ej. documentos o archivos';

  @override
  String get createFolderButton => 'Crear Carpeta';

  @override
  String scanningFolderSemantic(String folderName) {
    return 'Escaneando y preparando la carpeta $folderName para subir';
  }

  @override
  String get scanningDirectorySubtitle =>
      'Escaneando estructura de directorios fuera del hilo de interfaz...';

  @override
  String get scanningBadge => 'Escaneando...';

  @override
  String filesConfirmedProgress(int completed, int total, int percent) {
    return '$completed de $total archivos confirmados ($percent%)';
  }

  @override
  String syncingFolderSemantic(String displayName, String statusText) {
    return 'Sincronizando carpeta $displayName con la red Autonomi. $statusText. Toque para explorar la carpeta.';
  }

  @override
  String datamapLabel(String datamap) {
    return 'Datamap: $datamap';
  }

  @override
  String uploadingFileLabel(String fileName) {
    return 'Subiendo: $fileName';
  }

  @override
  String get preparingDownloadStatus => 'Preparando descarga...';

  @override
  String filesDownloadedProgress(int completed, int total, int percent) {
    return '$completed de $total archivos descargados ($percent%)';
  }

  @override
  String get defaultDownloadDestinationDisk => 'disco';

  @override
  String downloadingFolderSemantic(
    String displayName,
    String destination,
    String statusText,
  ) {
    return 'Descargando carpeta $displayName en $destination. $statusText.';
  }

  @override
  String downloadingFileLabel(String fileName) {
    return 'Descargando: $fileName';
  }

  @override
  String get preparingDeletionStatus => 'Preparando eliminación...';

  @override
  String itemsDeletedProgress(int deleted, int total, int percent) {
    return '$deleted de $total elementos eliminados ($percent%)';
  }

  @override
  String deletingFolderSemantic(String displayName, String statusText) {
    return 'Eliminando carpeta $displayName. $statusText.';
  }

  @override
  String deletingFileLabel(String fileName) {
    return 'Eliminando: $fileName';
  }

  @override
  String autonomiConfirmedDatamapsSnackbar(int count) {
    return 'Autonomi confirmado: $count datamap(s) actualizado(s)';
  }

  @override
  String updatedDatamapsAnnouncement(int count) {
    return 'Actualizados $count datamaps desde la red Autonomi';
  }

  @override
  String gatewaySyncFailedMessage(String error) {
    return 'Error de sincronización de pasarela: $error';
  }

  @override
  String navigatedIntoFolderAnnouncement(String folder) {
    return 'Navegado a la carpeta $folder';
  }

  @override
  String get navigatedUpToRootAnnouncement => 'Navegado arriba a la raíz';

  @override
  String navigatedUpToPrefixAnnouncement(String prefix) {
    return 'Navegado arriba a $prefix';
  }

  @override
  String get navigatedToBucketRootAnnouncement =>
      'Navegado a la raíz del bucket';

  @override
  String navigatedToPrefixAnnouncement(String prefix) {
    return 'Navegado a $prefix';
  }

  @override
  String get folderAlreadyExistsSnackbar =>
      'La carpeta ya existe o se está sincronizando.';

  @override
  String get folderSpooledStatus =>
      'Carpeta en cola en disco (Autonomi confirmando en segundo plano)';

  @override
  String datamapConfirmedStatus(String dataMap) {
    return 'Datamap confirmado: $dataMap';
  }

  @override
  String folderSpooledAnnouncement(String path) {
    return 'Carpeta $path en cola en la pasarela y confirmando en Autonomi en segundo plano';
  }

  @override
  String folderCreatedWithDatamapAnnouncement(String path, String dataMap) {
    return 'Carpeta $path creada con datamap confirmado $dataMap';
  }

  @override
  String failedToSyncFolderMessage(String error) {
    return 'Error al sincronizar carpeta: $error';
  }

  @override
  String folderAndItemsDeletedAnnouncement(String folderPrefix, int count) {
    return 'Carpeta $folderPrefix y $count elementos eliminados';
  }

  @override
  String folderDeletedSnackbar(String folderPrefix, int count) {
    return 'Carpeta $folderPrefix eliminada ($count elementos eliminados)';
  }

  @override
  String deleteFolderFailedMessage(String error) {
    return 'Error al eliminar carpeta: $error';
  }

  @override
  String objectUploadedToBucketAnnouncement(String key, String bucket) {
    return 'Objeto $key subido al bucket $bucket';
  }

  @override
  String errorAddingObjectSnackbar(String error) {
    return 'Error al añadir objeto: $error';
  }

  @override
  String scanningAndIndexingFolderAnnouncement(String baseDirName) {
    return 'Escaneando e indexando carpeta $baseDirName';
  }

  @override
  String get dismissUpper => 'DESCARTAR';

  @override
  String get retryUpper => 'REINTENTAR';

  @override
  String uploadPickerTitle(String target) {
    return 'Subir a $target';
  }

  @override
  String get uploadPickerMessage =>
      'Seleccione elementos para subir o inicie el Estudio de Carga Útil Criptográfica';

  @override
  String get uploadFilesOptionTitle => 'Subir Archivo(s)';

  @override
  String get uploadFilesOptionSubtitle =>
      'Seleccione uno o más archivos de su dispositivo para subir';

  @override
  String get uploadFolderOptionTitle => 'Subir Carpeta';

  @override
  String get uploadFolderOptionSubtitle =>
      'Seleccione un directorio completo para subir de forma recursiva';

  @override
  String get payloadStudioOptionTitle => 'Estudio de Carga Útil Criptográfica';

  @override
  String get payloadStudioOptionSubtitle =>
      'Sellado S3N v3 ChaCha20-Poly1305, hash BLAKE3 y división';

  @override
  String downloadedObjectSnackbar(String key, String savedPath) {
    return 'Descargado $key en $savedPath';
  }

  @override
  String downloadedObjectAnnouncement(String key, String savedPath) {
    return 'Descargado exitosamente $key en el directorio de descargas de la plataforma en $savedPath';
  }

  @override
  String downloadFailedSnackbar(String error) {
    return 'Error en la descarga: $error';
  }

  @override
  String downloadFailedForObjectAnnouncement(String key, String error) {
    return 'Error en la descarga de $key: $error';
  }

  @override
  String get overwriteExistingFilesTitle =>
      '¿Sobrescribir archivos existentes?';

  @override
  String overwriteExistingFilesMessage(int count, String path) {
    return '$count archivo(s) ya existen en $path y serán reemplazados. ¿Está seguro?';
  }

  @override
  String get overwriteButton => 'Sobrescribir';

  @override
  String get openFolderMenu => 'Abrir Carpeta';

  @override
  String get downloadFolderMenu => 'Descargar Carpeta';

  @override
  String get deleteFolderMenu => 'Eliminar Carpeta';

  @override
  String get downloadFileMenu => 'Descargar Archivo';

  @override
  String get inspectCoordinatesMenu => 'Inspeccionar Coordenadas';

  @override
  String get deleteObjectMenu => 'Eliminar Objeto';

  @override
  String get storageObjectsRefreshedAnnouncement =>
      'Objetos de almacenamiento actualizados';

  @override
  String objectRemovedFromBucketAnnouncement(String key, String bucket) {
    return 'Objeto $key eliminado del bucket $bucket';
  }

  @override
  String get objectRemovedFromBucketSnackbar => 'Objeto eliminado del bucket.';

  @override
  String failedToRemoveObjectAnnouncement(String key) {
    return 'Error al eliminar el objeto $key';
  }

  @override
  String failedToRemoveObjectKeySnackbar(String key) {
    return 'Error al eliminar el objeto \"$key\".';
  }

  @override
  String failedToRemoveObjectError(String error) {
    return 'Error al eliminar el objeto: $error';
  }

  @override
  String get folderOptionsTooltip => 'Opciones de carpeta';

  @override
  String folderTileSemantic(String displayName) {
    return 'Carpeta $displayName. Toque para abrir carpeta. Clic derecho para opciones.';
  }

  @override
  String folderTileSubtitle(String folder) {
    return 'Carpeta • Prefijo estilo ruta S3 ($folder)';
  }

  @override
  String optionsForFolderSemantic(String displayName) {
    return 'Opciones para la carpeta $displayName';
  }

  @override
  String get optionsTooltip => 'Opciones';

  @override
  String objectTileSemantic(String displayName, String key, String kbSize) {
    return 'Objeto $displayName, clave $key, tamaño $kbSize kilobytes, cifrado de conocimiento cero. Clic derecho para opciones.';
  }

  @override
  String objectTileSubtitle(String kbSize, String key) {
    return '$kbSize KB • Cifrado en Autonomi • $key';
  }

  @override
  String get spooledBadgeTooltip =>
      'En disco (En cola) • Esperando confirmación de Autonomi';

  @override
  String get spooledBadgeLabel => 'En Disco (En Cola)';

  @override
  String confirmedOnAutonomiTooltip(String dataMap) {
    return 'Confirmado en Autonomi: $dataMap';
  }

  @override
  String optionsForObjectSemantic(String displayName) {
    return 'Opciones para $displayName';
  }

  @override
  String get fastModeActiveSemantic =>
      'Modo Rápido activo. Toque para cambiar a Modo Síncrono';

  @override
  String get syncModeActiveSemantic =>
      'Modo Síncrono activo. Toque para cambiar a Modo Rápido';

  @override
  String get fastModeTooltip =>
      'Modo Rápido: Las subidas se guardan en cola en disco inmediatamente (1-2ms) y se confirman en Autonomi en segundo plano.';

  @override
  String get syncModeTooltip =>
      'Modo Síncrono: Las subidas esperan la confirmación descentralizada de Autonomi antes de retornar.';

  @override
  String get fastModeEnabledAnnouncement =>
      'Modo rápido activado: las subidas se guardan en disco al instante y se confirman de forma asíncrona';

  @override
  String get syncModeEnabledAnnouncement =>
      'Modo síncrono activado: las subidas esperan la confirmación descentralizada de Autonomi';

  @override
  String get fastModeLabel => 'Modo Rápido';

  @override
  String get syncModeLabel => 'Modo Síncrono';

  @override
  String get refreshObjectsSemantic =>
      'Actualizar lista de objetos de almacenamiento';

  @override
  String get refreshObjectsTooltip => 'Actualizar lista de objetos';

  @override
  String get uploadButton => 'Subir';

  @override
  String uploadToBucketTooltip(String bucket) {
    return 'Subir al bucket $bucket';
  }

  @override
  String dropToUploadBanner(String target) {
    return 'Suelte para subir en $target';
  }

  @override
  String rootContentsHeader(int folderCount, int fileCount) {
    return '$folderCount carpetas, $fileCount archivos';
  }

  @override
  String prefixContentsHeader(
    String bucket,
    String prefix,
    int folderCount,
    int fileCount,
  ) {
    return 'Contenido en $bucket/$prefix ($folderCount carpetas, $fileCount archivos)';
  }

  @override
  String get dismissGatewaySyncErrorTooltip =>
      'Descartar error de sincronización de pasarela';

  @override
  String get emptyFolderMessage =>
      'Esta carpeta está vacía. Arrastre y suelte archivos/carpetas aquí o use el botón Subir abajo.';

  @override
  String uploadedFilesToDiskStatus(int count) {
    return 'Se subieron $count archivo(s) al disco (Autonomi confirmando en segundo plano)';
  }

  @override
  String uploadedFilesIntoFolderStatus(int count, String folder) {
    return 'Se subieron $count archivo(s) en $folder';
  }

  @override
  String partialFolderUploadWarningSnackbar(
    int uploaded,
    int total,
    int errorCount,
    String lastError,
  ) {
    return 'Se subieron $uploaded de $total archivos ($errorCount error(es) de archivo; último: $lastError)';
  }

  @override
  String uploadedFilesIntoPrefixSnackbar(int count, String prefix) {
    return 'Se subieron $count archivo(s) en \"$prefix\"';
  }

  @override
  String uploadedFilesIntoCurrentDirAnnouncement(int count) {
    return 'Se subieron $count archivo(s) en el directorio actual';
  }

  @override
  String filePickerUploadErrorSnackbar(String error) {
    return 'Error al subir desde el selector de archivos: $error';
  }

  @override
  String uploadedFolderIntoPrefixSnackbar(
    String folder,
    int count,
    String prefix,
  ) {
    return 'Carpeta \"$folder\" subida ($count archivos) en \"$prefix\"';
  }

  @override
  String uploadedFolderAnnouncement(String folder, int count) {
    return 'Carpeta $folder subida con $count archivos';
  }

  @override
  String folderPickerUploadErrorSnackbar(String error) {
    return 'Error al subir carpeta: $error';
  }

  @override
  String downloadedFolderSingleFileSnackbar(String folder, String path) {
    return 'Carpeta \"$folder\" descargada (1 archivo) en $path';
  }

  @override
  String downloadedFolderMultipleFilesSnackbar(
    String folder,
    int count,
    String path,
  ) {
    return 'Carpeta \"$folder\" descargada ($count archivos) en $path';
  }

  @override
  String downloadedFolderSuccessAnnouncement(
    String folder,
    int count,
    String path,
  ) {
    return 'Carpeta $folder descargada con éxito ($count archivos) en $path';
  }

  @override
  String downloadedFolderWarningSnackbar(
    int downloaded,
    String path,
    int failed,
    String error,
  ) {
    return 'Se descargaron $downloaded archivo(s) en $path ($failed fallaron: $error)';
  }

  @override
  String downloadedFolderWarningAnnouncement(
    int downloaded,
    int failed,
    String path,
  ) {
    return 'Se descargaron $downloaded archivos con $failed fallos en $path';
  }

  @override
  String failedToDownloadFolderSnackbar(String folder, String error) {
    return 'Error al descargar la carpeta \"$folder\": $error';
  }

  @override
  String failedToDownloadFolderAnnouncement(String folder, String error) {
    return 'Error al descargar la carpeta $folder: $error';
  }

  @override
  String downloadedEmptyFolderSnackbar(String folder, String path) {
    return 'Carpeta vacía \"$folder\" descargada en $path';
  }

  @override
  String downloadedEmptyFolderAnnouncement(String folder, String path) {
    return 'Carpeta vacía $folder descargada en $path';
  }

  @override
  String downloadFolderFailedSnackbar(String error) {
    return 'Error al descargar la carpeta: $error';
  }

  @override
  String dropUploadFailedSnackbar(String error) {
    return 'Error en la subida: $error';
  }

  @override
  String dropUploadSuccessSnackbar(int count, String target) {
    return '¡Se subieron $count elemento(s) directamente en \"$target\"!';
  }

  @override
  String dropUploadSuccessAnnouncement(int count, String target) {
    return 'Se subieron $count elemento(s) mediante arrastrar y soltar en $target';
  }

  @override
  String get passphraseFeedbackEmpty =>
      'La frase de contraseña está vacía. El cifrado de conocimiento cero requiere una frase fuerte.';

  @override
  String get passphraseFeedbackWeak =>
      'Débil: La frase debe tener al menos 12 caracteres combinando letras, números y símbolos.';

  @override
  String get passphraseFeedbackFair =>
      'Regular: Protección moderada. Recomendado: 12+ caracteres con símbolos.';

  @override
  String get passphraseFeedbackGood =>
      'Buena: Protección fuerte de conocimiento cero para su bóveda.';

  @override
  String get passphraseFeedbackStrong =>
      'Fuerte: Excelente frase criptográfica de alta entropía.';

  @override
  String get presetOceanBlueName => 'Azul océano (predeterminado de Autonomi)';

  @override
  String get presetOceanBlueDesc =>
      'Azul profundo y cian característicos de s3nomi con alta legibilidad';

  @override
  String get presetForestEmeraldName => 'Esmeralda del bosque';

  @override
  String get presetForestEmeraldDesc =>
      'Verde bosque profundo con alto contraste tranquilo';

  @override
  String get presetNordicSlateName => 'Pizarra nórdica';

  @override
  String get presetNordicSlateDesc =>
      'Pizarra arquitectónica neutra y acero frío';

  @override
  String get presetSunsetAmberName => 'Ámbar del atardecer';

  @override
  String get presetSunsetAmberDesc => 'Bronce rico y ámbar con alto contraste';

  @override
  String get presetRoyalPurpleName => 'Púrpura real';

  @override
  String get presetRoyalPurpleDesc => 'Violeta profundo real y lavanda';

  @override
  String get presetHighContrastMonoName => 'Monocromo de alto contraste';

  @override
  String get presetHighContrastMonoDesc =>
      'Contraste máximo en blanco y negro para accesibilidad extrema';

  @override
  String bucketSelectorSemantic(String bucket) {
    return 'Bucket de almacenamiento activo: $bucket';
  }

  @override
  String get synchronizingWithAutonomiStatus => 'Sincronizando con Autonomi...';

  @override
  String uploadingFolderFileError(String fileName, String error) {
    return 'Error en $fileName: $error';
  }

  @override
  String get downloadedEmptyFolderStatus => 'Carpeta vacía descargada (100%)';

  @override
  String downloadedWithFailuresStatus(int downloaded, int failed) {
    return '$downloaded descargados, $failed fallidos';
  }

  @override
  String get passphraseVaultKeyReady => 'Clave de bóveda lista';

  @override
  String get passphraseFeedbackKeychainReady =>
      'Clave Argon2id de 256 bits activa en memoria. Ingrese una frase solo para reemplazarla.';

  @override
  String get credentialPersistenceSectionTitle =>
      'Llavero del sistema y bloqueo de bóveda';

  @override
  String get lockVaultButton => 'Bloquear bóveda';

  @override
  String get lockVaultSemantic =>
      'Bloquear la bóveda y borrar la clave de cifrado de la memoria y del llavero';

  @override
  String get vaultLockedAnnouncement =>
      'Bóveda bloqueada y clave de cifrado borrada de la memoria.';

  @override
  String get credentialsForgottenAnnouncement =>
      'Credenciales guardadas eliminadas del llavero del sistema y de la memoria.';

  @override
  String get defaultUploadDurabilityTitle =>
      'Modo predeterminado de durabilidad de subida';

  @override
  String get defaultUploadDurabilitySubtitle =>
      'Elija si las subidas nuevas se almacenan primero en spool o esperan confirmación síncrona en Autonomi';

  @override
  String get showSecretKeyTooltip => 'Mostrar clave secreta';

  @override
  String get hideSecretKeyTooltip => 'Ocultar clave secreta';

  @override
  String get showSecretKeySemantic => 'Mostrar AWS Secret Access Key';

  @override
  String get hideSecretKeySemantic => 'Ocultar AWS Secret Access Key';

  @override
  String get secretKeyVisibleAnnouncement => 'AWS Secret Access Key visible';

  @override
  String get secretKeyHiddenAnnouncement => 'AWS Secret Access Key oculta';

  @override
  String get showPassphraseTooltip => 'Mostrar frase de contraseña';

  @override
  String get hidePassphraseTooltip => 'Ocultar frase de contraseña';

  @override
  String get showPassphraseSemantic => 'Mostrar frase de contraseña maestra';

  @override
  String get hidePassphraseSemantic => 'Ocultar frase de contraseña maestra';

  @override
  String get passphraseVisibleAnnouncement =>
      'Frase de contraseña maestra visible';

  @override
  String get passphraseHiddenAnnouncement =>
      'Frase de contraseña maestra oculta';

  @override
  String get confirmMasterPassphraseLabel =>
      'Confirmar Frase de Contraseña Maestra (Nueva Bóveda)';

  @override
  String get confirmMasterPassphraseSemantic =>
      'Entrada de confirmación de frase de contraseña maestra para inicializar nueva bóveda';

  @override
  String get confirmMasterPassphraseHelper =>
      'Vuelva a ingresar su frase de contraseña para verificar que no haya errores tipográficos';

  @override
  String get showConfirmPassphraseSemantic =>
      'Mostrar confirmación de frase de contraseña';

  @override
  String get hideConfirmPassphraseSemantic =>
      'Ocultar confirmación de frase de contraseña';

  @override
  String get confirmPassphraseVisibleAnnouncement =>
      'Confirmación de frase de contraseña visible';

  @override
  String get confirmPassphraseHiddenAnnouncement =>
      'Confirmación de frase de contraseña oculta';

  @override
  String get defaultVaultLabel => 'predeterminada';

  @override
  String newVaultConfirmPassphrasePrompt(String bucket) {
    return 'Nueva bóveda detectada para \"$bucket\". Vuelva a ingresar su Frase de Contraseña Maestra para confirmar e inicializar el canario de clave.';
  }

  @override
  String get passphraseConfirmationMismatchError =>
      'Las frases de contraseña no coinciden. Vuelva a ingresar exactamente la misma frase para inicializar esta bóveda.';

  @override
  String get passphrasesMatchBadge => 'Las frases coinciden';

  @override
  String get passphrasesMismatchBadge => 'Las frases no coinciden';

  @override
  String get confirmPassphrasePendingBadge => 'Confirmación requerida';

  @override
  String get confirmAndInitializeVaultButton =>
      'Confirmar e Inicializar Bóveda';

  @override
  String get confirmAndInitializeVaultSemantic =>
      'Confirmar frase de contraseña e inicializar bóveda de conocimiento cero';

  @override
  String get diagnosticsSectionTitle => 'Diagnóstico Local (Cero Telemetría)';

  @override
  String get diagnosticsSectionSubtitle =>
      'Los errores no controlados se sanean localmente en memoria (credenciales, claves y tokens redactados) y nunca se transmiten por la red.';

  @override
  String diagnosticsCountBadge(int count) {
    return '$count eventos registrados';
  }

  @override
  String get diagnosticsEmptyMessage =>
      'No se han registrado errores no controlados en esta sesión.';

  @override
  String get copyDiagnosticReportButton => 'Copiar Informe';

  @override
  String get copyDiagnosticReportSemantic =>
      'Copiar informe de diagnóstico local saneado al portapapeles';

  @override
  String get clearDiagnosticLogsButton => 'Borrar Registro';

  @override
  String get clearDiagnosticLogsSemantic =>
      'Borrar entradas de diagnóstico local registradas en memoria';

  @override
  String get diagnosticReportCopiedSnackbar =>
      'Informe de diagnóstico saneado copiado al portapapeles.';

  @override
  String get diagnosticReportCopiedAnnouncement =>
      'Informe de diagnóstico saneado copiado al portapapeles.';

  @override
  String get diagnosticLogsClearedAnnouncement =>
      'Registro de diagnóstico local borrado.';

  @override
  String diagnosticEntrySemantic(
    String id,
    String source,
    String timestamp,
    String summary,
  ) {
    return 'Evento de diagnóstico $id de $source a las $timestamp: $summary';
  }

  @override
  String get devServerSandboxSectionTitle =>
      'Entorno de Desarrollo (Local --devnet)';

  @override
  String get devServerSandboxNotice =>
      'Entorno local --devnet exclusivo para desarrollo (s3nomi_srv_<port> en el directorio temporal del SO). Al cerrar la aplicación se detiene el demonio conservando s3nomi.db y spool/ entre reinicios hasta la limpieza temporal del SO o un reinicio explícito.';

  @override
  String get resetLocalDevSandboxButton => 'Purgar Base Sandbox';

  @override
  String get resetLocalDevSandboxSemantic =>
      'Detener el servidor local de desarrollo y eliminar permanentemente su base de datos temporal s3nomi.db y directorio spool';

  @override
  String get resetLocalDevSandboxDialogTitle =>
      '¿Purgar Entorno Local de Desarrollo?';

  @override
  String resetLocalDevSandboxDialogBody(int port) {
    return 'Esto detendrá el demonio local s3nomi en el puerto $port y eliminará permanentemente su base de datos temporal Fjall (s3nomi.db) y su directorio spool.';
  }

  @override
  String get resetLocalDevSandboxConfirmButton => 'Eliminar Base Sandbox';

  @override
  String localDevSandboxResetSuccessStatus(int port) {
    return 'Entorno local de desarrollo en el puerto $port detenido y purgado.';
  }

  @override
  String get errorCancelled => 'Transferencia cancelada';

  @override
  String get errorRateLimited =>
      'Límite de velocidad alcanzado en la pasarela S3; reintente en breve';

  @override
  String get errorNotFound => 'No se encontró el bucket u objeto solicitado';

  @override
  String get errorAlreadyExists => 'El archivo o bucket de destino ya existe';

  @override
  String get errorObjectTooLargeForBuffer =>
      'El objeto supera el límite de memoria intermedia; use transferencia por flujo';

  @override
  String get errorStreamInterrupted =>
      'El flujo de red se interrumpió antes de completarse';

  @override
  String get errorAeadDecryptionFailed =>
      'Falló la autenticación AEAD de conocimiento cero; verifique su frase de contraseña e ID de tenant';

  @override
  String get errorVaultPassphraseMismatch =>
      'La frase de contraseña no coincide con esta bóveda cifrada';

  @override
  String get errorVaultTenantMismatch =>
      'El ID de tenant de la bóveda no coincide con este bucket cifrado';

  @override
  String get errorTenantIdMismatch =>
      'El ID de tenant configurado no coincide con estas credenciales S3';

  @override
  String get errorTenantIdCaseMismatch =>
      'Las mayúsculas/minúsculas del ID de tenant no coinciden con estas credenciales S3';

  @override
  String get errorInsecureEndpoint =>
      'Endpoint HTTP remoto sin cifrar bloqueado; se requiere HTTPS o loopback';

  @override
  String get errorInvalidEndpoint => 'URL de endpoint de pasarela S3 no válida';

  @override
  String get errorInvalidBucketName => 'Nombre de bucket S3 no válido';

  @override
  String get errorInvalidObjectKey => 'Clave de objeto S3 no válida';

  @override
  String get errorInvalidTenantName => 'ID de tenant no válido';

  @override
  String get errorMissingVaultKey =>
      'Se requiere la frase de contraseña de la bóveda para el cifrado y descifrado de conocimiento cero';

  @override
  String get errorAuthFailed =>
      'Falló la autenticación o autorización en la pasarela S3';

  @override
  String get errorClockSkewed =>
      'El reloj del sistema difiere de la pasarela S3 en más de 15 minutos. Vuelva a sincronizar el reloj del dispositivo (NTP) e inténtelo de nuevo; sus credenciales de S3 son válidas.';

  @override
  String get errorCorsHeaderMissing =>
      'El proxy inverso no expone las cabeceras CORS requeridas por s3nomi';

  @override
  String get errorFilesystemSecurity =>
      'La política de seguridad del sistema de archivos local rechazó la ruta de destino';

  @override
  String get errorLocalDaemon => 'Falló la operación del demonio local s3nomi';

  @override
  String get errorOutOfBandNotCommitted =>
      'El objeto aún está en spool en la pasarela s3nomi y todavía no tiene un DataMap confirmado en Autonomi';

  @override
  String get errorOutOfBandUdpBlocked =>
      'La conexión directa P2P UDP/WebRTC de Autonomi no está disponible en esta red';

  @override
  String get errorOutOfBandP2pFailed =>
      'Falló la descarga directa fuera de banda de fragmentos P2P de Autonomi';

  @override
  String get errorOutOfBandCoordinateInvalid =>
      'El DataMap de Autonomi o las coordenadas de rango del lote del objeto no son válidos o están fuera de límites';

  @override
  String get errorNonV3BespokeCiphertext =>
      'El objeto usa precifrado externo personalizado en lugar de un sobre de bóveda s3nomi v3; use Descargar texto cifrado sin procesar para guardar el archivo cifrado original';

  @override
  String get errorInternal => 'Error inesperado en la operación de s3nomi';

  @override
  String get languageSectionTitle => 'Idioma';

  @override
  String get languagePrefSystemTitle => 'Sistema (Automático)';

  @override
  String languagePrefSystemSubtitle(String resolvedLanguage) {
    return 'Seguir las preferencias de idioma del sistema (Activo: $resolvedLanguage)';
  }

  @override
  String get languagePrefEnglishTitle => 'English';

  @override
  String get languagePrefEnglishSubtitle => 'Inglés (Internacional)';

  @override
  String get languagePrefSpanishTitle => 'Español';

  @override
  String get languagePrefSpanishSubtitle => 'Español (Internacional)';

  @override
  String get languagePrefArabicTitle => 'العربية';

  @override
  String get languagePrefArabicSubtitle => 'Árabe (de derecha a izquierda)';

  @override
  String get languagePrefMandarinTitle => '中文';

  @override
  String get languagePrefMandarinSubtitle => 'Chino mandarín';

  @override
  String get languagePrefRussianTitle => 'Русский';

  @override
  String get languagePrefRussianSubtitle => 'Ruso';

  @override
  String get languagePrefHindiTitle => 'हिन्दी';

  @override
  String get languagePrefHindiSubtitle => 'Hindi';

  @override
  String languageChangedAnnouncement(String language) {
    return 'Idioma de visualización cambiado a $language';
  }

  @override
  String get wcagAaaRating => 'WCAG AAA';

  @override
  String get wcagAaaMaximumRating => 'WCAG AAA (Máximo)';

  @override
  String get gatewayConnectedSpoolActiveStatus =>
      '¡Conectado a la pasarela s3nomi! Caché de spool activa.';

  @override
  String get gatewayConnectedCredentialsVerifiedStatus =>
      '¡Conectado a la pasarela s3nomi! Credenciales S3 verificadas.';

  @override
  String get gatewayConnectedMetricsRestrictedStatus =>
      '¡Conectado a la pasarela s3nomi! Credenciales S3 verificadas (telemetría de métricas restringida).';

  @override
  String gatewayHttpErrorStatusDetail(String statusCode) {
    return 'La pasarela devolvió el estado de error HTTP: $statusCode';
  }

  @override
  String get gatewayMetricsNotConfirmedDetail =>
      'Conectado al host, pero las métricas de s3nomi no se confirmaron.';

  @override
  String localServerAlreadyActiveDetail(String port) {
    return 'El servidor s3nomi ya está activo en el puerto $port';
  }

  @override
  String localServerDaemonActiveDetail(String port, String pid) {
    return 'Demonio s3nomi activo en el puerto $port (PID $pid)';
  }

  @override
  String get downloadRawCiphertextAction =>
      'Descargar texto cifrado sin procesar';

  @override
  String get forceRawCiphertextDialogTitle =>
      'Texto cifrado externo detectado (no v3)';

  @override
  String forceRawCiphertextDialogBody(String targetName) {
    return '«$targetName» no contiene una envolvente AEAD Vault S3N v3 (por ejemplo, precifrado externo con .age, .gpg, rclone, restic o SDK). ¿Deseas descargar los bytes cifrados directamente desde Autonomi para descifrarlos externamente?';
  }

  @override
  String get forceRawCiphertextConfirmButton =>
      'Forzar descarga de texto cifrado';

  @override
  String rawCiphertextDownloadedSnackbar(String target) {
    return 'Texto cifrado sin procesar guardado: $target';
  }

  @override
  String get readOnlyOobRecoveryBadgeLabel => 'RECUPERACIÓN OOB SOLO LECTURA';

  @override
  String get readOnlyOobRecoveryBannerTitle =>
      'Recuperación Autonomi fuera de banda de solo lectura';

  @override
  String get readOnlyOobRecoveryBannerBody =>
      'Recuperación sin pasarela activa — las subidas y eliminaciones están deshabilitadas; los archivos se transmiten directamente desde Autonomi P2P.';

  @override
  String get readOnlyOobRecoveryRawModeBannerNote =>
      'Montado en modo de texto cifrado sin frase maestra — las descargas guardan los bytes S3 sin desenvolver.';

  @override
  String get exitOfflineRecoveryButton => 'Salir de recuperación';

  @override
  String get offlineRecoveryExitedAnnouncement =>
      'Sesión de recuperación Autonomi fuera de banda de solo lectura finalizada';

  @override
  String get oobTelemetrySectionTitle =>
      'Enrutamiento de lectura Autonomi fuera de banda';

  @override
  String get oobReadsCompletedLabel => 'Lecturas P2P fuera de banda';

  @override
  String get gatewaySpooledFallbacksLabel => 'Respaldos a pasarela por spool';

  @override
  String get gatewayUdpBlockedFallbacksLabel =>
      'Respaldos a pasarela por UDP bloqueado';

  @override
  String get recoveryManifestSectionTitle =>
      'Manifiesto de recuperación soberana y arranque Autonomi';

  @override
  String get recoveryManifestSectionHelper =>
      'Archiva las coordenadas DataMap confirmadas en Autonomi para recuperar archivos directamente desde Autonomi incluso si la pasarela S3 está sin conexión.';

  @override
  String get exportSealedManifestButton =>
      'Exportar manifiesto sellado (.s3nomi-manifest.v3)';

  @override
  String get exportNdjsonManifestButton =>
      'Exportar manifiesto plano (.ndjson)';

  @override
  String recoveryManifestExportedSnackbar(int count, String target) {
    return 'Exportados $count objetos confirmados en $target';
  }

  @override
  String get customOobBootstrapFieldLabel =>
      'Multiaddrs de arranque Autonomi personalizados (opcional)';

  @override
  String get customOobBootstrapFieldHint =>
      'Un multiaddr QUIC o WebRTC Direct por línea (déjalo vacío para usar los nodos integrados)';

  @override
  String customOobBootstrapSavedSnackbar(int count) {
    return 'Guardados $count multiaddrs de arranque Autonomi personalizados';
  }

  @override
  String get offlineOobRecoveryCardTitle =>
      'Recuperación Autonomi fuera de banda sin pasarela';

  @override
  String get offlineOobRecoveryCardSubtitle =>
      '¿Pasarela inaccesible? Importa un archivo .s3nomi-manifest.v3 o .ndjson para montar un catálogo de solo lectura y descargar directamente desde Autonomi.';

  @override
  String get openOfflineOobRecoveryButton =>
      'Montar manifiesto de recuperación';

  @override
  String get selectRecoveryManifestButton =>
      'Seleccionar manifiesto (.s3nomi-manifest.v3 / .ndjson / .json)';

  @override
  String selectedRecoveryManifestLabel(String fileName) {
    return 'Archivo seleccionado: $fileName';
  }

  @override
  String get offlineRecoveryRawOnlyToggleTitle => 'Modo de texto cifrado';

  @override
  String get offlineRecoveryRawOnlyToggleSubtitle =>
      'Para cubos S3 precifrados externamente (.age, .gpg, rclone, restic) sin frase maestra S3N v3.';

  @override
  String offlineRecoveryMountedAnnouncement(String bucket, int count) {
    return 'Catálogo de recuperación fuera de banda de solo lectura montado para $bucket ($count objetos)';
  }

  @override
  String get errorShareRequiresStandaloneCommit =>
      'Compartir mediante enlace requiere un objeto subido con Permitir enlaces compartidos (confirmación independiente) activado';

  @override
  String get errorShareLinkExpiredOrRevoked =>
      'Este enlace compartido ha caducado, alcanzó su límite de aperturas o fue revocado';

  @override
  String get errorShareCapsuleInvalid =>
      'Cápsula compartida S3S\\x01 o clave del enlace no válida, dañada o sin autenticar';

  @override
  String get allowLinkSharingToggleTitle =>
      'Permitir compartir enlace (Confirmación independiente)';

  @override
  String get allowLinkSharingToggleSubtitle =>
      'Omite el agrupamiento rápido __batch__ y confirma un DataMap de Autonomi individual (bloquea sincronización + confirmación independiente).';

  @override
  String get allowLinkSharingLockedSyncBadge =>
      'Bloqueado: Sincronizado + Confirmación independiente';

  @override
  String get allowLinkSharingEnabledAnnouncement =>
      'Permitir compartir enlace activado: la subida queda bloqueada en confirmación síncrona independiente';

  @override
  String get allowLinkSharingDisabledAnnouncement =>
      'Permitir compartir enlace desactivado: la subida usa el modo privado estándar';

  @override
  String get uploadShareOptionsMenuTitle =>
      'Subir con opciones de enlace compartido…';

  @override
  String get uploadShareOptionsMenuSubtitle =>
      'Elige archivos o una carpeta y activa opcionalmente enlaces compartidos independientes';

  @override
  String get uploadShareOptionsDialogTitle =>
      'Opciones de subida y enlace compartido';

  @override
  String get uploadShareOptionsFilesButton => 'Seleccionar archivos';

  @override
  String get uploadShareOptionsFolderButton => 'Seleccionar carpeta';

  @override
  String get shareLinkMenu => 'Compartir enlace';

  @override
  String get shareLinkButton => 'Compartir enlace';

  @override
  String shareLinkDialogTitle(String key) {
    return 'Compartir enlace: $key';
  }

  @override
  String get closeShareDialogSemantic => 'Cerrar diálogo de enlace compartido';

  @override
  String get shareOpsecCalloutTitle =>
      'Aviso de privacidad IP P2P y persistencia';

  @override
  String get shareOpsecCalloutBody =>
      'El cifrado de conocimiento cero oculta el contenido y los nombres de archivo, NO las direcciones IP UDP P2P. Para anonimato IP, usa VPN o Tor y abre enlaces con la app nativa s3nomi. Compartir este enlace también incluye la clave de descifrado de este archivo en la parte # del enlace, por lo que cualquiera que guarde ese enlace y obtenga el mapa de almacenamiento de Autonomi (datamap) del archivo podrá descifrarlo para siempre, incluso después de que el enlace expire o sea revocado.';

  @override
  String get shareIncludeFilenameTitle =>
      'Incluir nombre de archivo en la cápsula cifrada';

  @override
  String get shareIncludeFilenameSubtitle =>
      'Sella únicamente el nombre base saneado dentro de la cápsula cifrada en el cliente (nunca en texto plano en la pasarela).';

  @override
  String get shareExpirationLabel => 'Caducidad (TTL en cliente + pasarela)';

  @override
  String get shareTtlNone => 'Sin caducidad';

  @override
  String get shareTtl1Hour => '1 hora';

  @override
  String get shareTtl24Hours => '24 horas';

  @override
  String get shareTtl7Days => '7 días';

  @override
  String get shareTtl30Days => '30 días';

  @override
  String get shareMaxOpensLabel => 'Máximo de aperturas';

  @override
  String get shareMaxOpensUnlimited => 'Ilimitado';

  @override
  String get shareMaxOpensBurnAfterReading => '1 (Destruir al leer)';

  @override
  String shareMaxOpensCountValue(int count) {
    return '$count aperturas';
  }

  @override
  String get shareMaxOpensCustomLabel => 'Máximo personalizado (opcional)';

  @override
  String get shareMaxOpensCustomHint =>
      'Déjalo vacío para ilimitado o escribe p. ej. 10';

  @override
  String get createShareLinkButton => 'Crear enlace compartido';

  @override
  String get creatingShareLinkStatus => 'Sellando cápsula cifrada…';

  @override
  String get shareLinkCreatedAnnouncement =>
      'Enlace compartido de conocimiento cero creado';

  @override
  String get copyShareLinkButton => 'Copiar enlace';

  @override
  String get shareLinkCopiedAnnouncement =>
      'Enlace compartido copiado al portapapeles';

  @override
  String get shareRawCiphertextBadge => 'Enlace de texto cifrado sin procesar';

  @override
  String get rawCiphertextShareDialogTitle =>
      'Enlace de texto cifrado sin procesar';

  @override
  String rawCiphertextShareDialogBody(String targetName) {
    return '«$targetName» carece de envolvente Vault S3N v3 (precifrado externo). Crear un enlace de texto cifrado sin procesar permite a los destinatarios descargar los bytes cifrados directamente desde Autonomi para descifrarlos externamente. ¿Continuar?';
  }

  @override
  String get rawCiphertextShareConfirmButton => 'Crear enlace sin procesar';

  @override
  String get activeShareLinksHeading => 'Enlaces compartidos activos';

  @override
  String get noActiveShareLinksText =>
      'Aún no hay enlaces compartidos activos para este objeto.';

  @override
  String shareOpenCountLabel(int opens, String limit) {
    return 'Aperturas: $opens / $limit';
  }

  @override
  String get shareAdminDisabledBadge => 'AdminDisabled';

  @override
  String get revokeShareLinkButton => 'Revocar enlace';

  @override
  String shareLinkRevokedAnnouncement(String shareId) {
    return 'Enlace compartido revocado $shareId';
  }

  @override
  String get openSharedLinkCardTitle =>
      'Abrir enlace compartido (P2P sin navegador)';

  @override
  String get openSharedLinkCardSubtitle =>
      'Pega un enlace https://.../s/ o s3nomi://share/ para obtener la cápsula sellada, abrirla localmente y descargar por Autonomi QUIC nativo (sin JS/WASM ni GetObject).';

  @override
  String get openSharedLinkButton =>
      'Abrir enlace compartido (P2P sin navegador)';

  @override
  String get openSharedLinkDialogTitle =>
      'Abrir enlace compartido (P2P sin navegador)';

  @override
  String get openShareUrlLabel => 'URL del enlace compartido';

  @override
  String get openShareUrlHint =>
      'https://s3nomi.link/s/sh_...#... o s3nomi://share/sh_...#...';

  @override
  String get pasteShareUrlButton => 'Pegar';

  @override
  String get openShareOriginLabel =>
      'Origen de la pasarela (requerido para enlaces s3nomi://)';

  @override
  String get openShareOriginHint =>
      'https://pasarela.ejemplo (opcional para enlaces https://)';

  @override
  String get fetchShareCapsuleButton => 'Verificar y abrir enlace';

  @override
  String get openShareDownloadP2pButton => 'Descargar vía Autonomi P2P';

  @override
  String get openShareSaveAsButton => 'Guardar como…';

  @override
  String get openShareVerifiedV3ModeBadge => 'Descifrado (Subclave S3N v3)';

  @override
  String get openShareRawModeWarningBadge =>
      'Texto cifrado sin procesar (precifrado externo)';

  @override
  String get openShareBlake3VerifiedBadge => 'ETag BLAKE3 verificado';

  @override
  String get openShareHttp451Notice =>
      'HTTP 451 No disponible por motivos legales — este enlace fue deshabilitado por la administración de la pasarela.';

  @override
  String openShareDownloadedAnnouncement(String savedPath) {
    return 'Archivo compartido guardado vía Autonomi P2P en $savedPath';
  }

  @override
  String openShareSizeLabel(String size) {
    return 'Tamaño: $size';
  }

  @override
  String openShareExpiresLabel(String expires) {
    return 'Caduca: $expires';
  }

  @override
  String errorTlsPostQuantumDowngraded(String details) {
    return 'Falló la verificación TLS 1.3 poscuántica (X25519MLKEM768) o WebPKI ($details). Un proxy de red, cortafuegos o CA raíz empresarial no confiable puede estar interceptando o degradando TLS.';
  }

  @override
  String get enterpriseOsRootsSectionTitle =>
      'Seguridad de transporte y raíces TLS empresariales';

  @override
  String get allowEnterpriseOsRootsTitle =>
      'Confiar en CA raíz empresariales del SO (proxy corporativo / MDM opcional)';

  @override
  String get allowEnterpriseOsRootsSubtitle =>
      'Desactivado por defecto: s3nomi.net exige transporte poscuántico WebPKI + TLS 1.3 X25519MLKEM768 estricto. Actívalo solo detrás de un proxy corporativo autorizado.';

  @override
  String get tlsInspectionActiveWarningBadge =>
      'Inspección TLS activa — El transporte poscuántico no es de extremo a extremo.';

  @override
  String get enterpriseOsRootsEnabledAnnouncement =>
      'CA raíz empresariales del SO habilitadas. Advertencia de inspección TLS activa.';

  @override
  String get enterpriseOsRootsDisabledAnnouncement =>
      'Transporte poscuántico WebPKI estricto restaurado.';

  @override
  String get generateQuantumSafePassphraseButton =>
      'Generar frase de contraseña poscuántica de 256 bits';

  @override
  String get generateQuantumSafePassphraseSemantic =>
      'Generar una frase de contraseña aleatoria criptográfica de 256 bits resistente a computación cuántica';

  @override
  String get quantumSafePassphraseGeneratedAnnouncement =>
      'Frase poscuántica de 256 bits generada (margen Grover de 128 bits). Guarda una copia antes de conectar.';

  @override
  String pqMarginBelowThresholdLabel(int pqBits) {
    return 'Margen poscuántico: ~$pqBits bits Grover (< 80 bits — vulnerable a búsqueda cuántica; usa el generador de 256 bits)';
  }

  @override
  String pqMarginModerateLabel(int pqBits) {
    return 'Margen poscuántico: ~$pqBits bits Grover (margen moderado de 80–127 bits; se recomiendan >= 128 bits)';
  }

  @override
  String pqMarginQuantumSafeLabel(int pqBits) {
    return 'Margen poscuántico: >= $pqBits bits Grover (seguridad poscuántica de 128+ bits)';
  }

  @override
  String errorServerObjectSwapDetected(String details) {
    return 'Alerta de seguridad: Intercambio de objetos detectado en el servidor ($details). La pasarela devolvió texto cifrado vinculado a otro bucket o clave. Descarga abortada.';
  }

  @override
  String errorServerFakeCommitDetected(String details) {
    return 'Alerta de seguridad: Confirmación Autonomi no verificada o falsificada ($details). Falló la verificación P2P fuera de banda.';
  }

  @override
  String errorServerRollbackDetected(String details) {
    return 'Alerta de seguridad: Reversión de estado detectada en el servidor ($details). La época del bucket retrocedió respecto al último estado verificado.';
  }

  @override
  String errorSubscriptionLapsedNaturalExpiry(String details) {
    return 'Suscripción vencida ($details). Las escrituras y lecturas por pasarela están en pausa, pero tu reserva de rescate de manifiesto de 64 MiB sigue disponible para recuperación P2P gratuita.';
  }

  @override
  String get privacyProxyReadSectionTitle =>
      'Enrutamiento de descargas y privacidad IP';

  @override
  String get privacyProxyReadToggleTitle =>
      'Lectura por proxy de privacidad (enrutar mis descargas por HTTPS de la pasarela en lugar de P2P directo)';

  @override
  String get privacyProxyReadToggleSubtitle =>
      'Activado por defecto en Web Vault y desactivado en escritorio y móvil (0 egreso P2P directo Autonomi). Enruta descargas por HTTPS de la pasarela para ocultar tu IP a nodos P2P; cuenta hacia tu límite anual de 10x y nunca aplica a enlaces públicos /s/.';

  @override
  String get privacyProxyReadActiveBadge =>
      'Confirmado (verificación P2P omitida — proxy de privacidad activo)';

  @override
  String get privacyProxyReadEnabledAnnouncement =>
      'Lectura por proxy de privacidad activada. Las descargas usan HTTPS de la pasarela.';

  @override
  String get privacyProxyReadDisabledAnnouncement =>
      'Lecturas directas Autonomi P2P restauradas.';

  @override
  String get commitUnverifiedNoUdpLabel =>
      'Confirmado (sin verificar — UDP P2P saliente no disponible)';

  @override
  String get bucketVersioningSectionTitle =>
      'Versionado de bucket y protección contra ransomware';

  @override
  String get versioningModeUnversionedTitle => 'Sin versionado';

  @override
  String get versioningModeEconomicCoalescedTitle =>
      'Versionado posconfirmación (EconomicCoalesced — fusiona sobrescrituras rápidas durante la ventana de cola de 15m–6h para ahorrar cuota)';

  @override
  String get versioningModeStrictS3Title =>
      'Versionado inmediato contra ransomware (StrictS3 — conserva inmediatamente cada sobrescritura en cola y confirmada)';

  @override
  String bucketVersioningUpdatedAnnouncement(String mode) {
    return 'Modo de versionado del bucket actualizado a $mode.';
  }

  @override
  String pendingAccountNoticesBannerText(int count) {
    return 'Tienes $count aviso(s) legal(es) o de cuenta sin leer.';
  }

  @override
  String get viewAccountNoticesButton => 'Revisar avisos';

  @override
  String get accountNoticesDialogTitle =>
      'Avisos legales y de cuenta sin correo electrónico';

  @override
  String get dmcaCounterNoticeOpsecWarning =>
      'Advertencia OpSec: Presentar una contranotificación según 17 U.S.C. § 512(g)(3) exige legalmente revelar tu nombre legal real, dirección física y aceptar jurisdicción judicial federal. No presentes contranotificación si el anonimato es vital para tu seguridad.';

  @override
  String get acknowledgeNoticeButton => 'Confirmar lectura';

  @override
  String noticeAcknowledgedAnnouncement(String noticeId) {
    return 'Aviso $noticeId confirmado.';
  }

  @override
  String get subscriptionLapsedRescueBannerText =>
      'Suscripción vencida — Tus datos siguen intactos en Autonomi P2P. Exporta tu manifiesto soberano dentro de tu reserva de rescate de 64 MiB para montar la recuperación P2P gratuita de solo lectura.';

  @override
  String get subscriptionLapsedRescueActionButton =>
      'Suscripción vencida — Exportar tu .s3nomi-manifest.v3 soberano y montar recuperación P2P gratuita de solo lectura';

  @override
  String get dismissErrorTooltip => 'Descartar';

  @override
  String get errorUpdateRollbackRejected =>
      'Alerta de seguridad: Actualización rechazada porque su número de secuencia retrocedió por debajo del nivel verificado del dispositivo.';

  @override
  String get errorUpdateSignatureInvalid =>
      'Alerta de seguridad: El manifiesto de actualización falló la verificación obligatoria 2 de 2 Ed25519 + FIPS 204 ML-DSA-65.';

  @override
  String get errorUpdateWitnessMismatch =>
      'Alerta de seguridad: El testigo Pointer ML-DSA-65 de Autonomi no coincide o está bifurcado respecto al manifiesto HTTPS (posible equivocación del CDN).';

  @override
  String get errorUpdateArchiveTampered =>
      'Alerta de seguridad: El archivo de actualización o binario extraído falló la verificación de integridad, rutas seguras o enlaces.';

  @override
  String get softwareUpdatesSectionTitle =>
      'Actualizaciones y atestación poscuántica de versiones';

  @override
  String compiledReleaseVersionSeqLabel(String version, String seq) {
    return 'Versión compilada: v$version (sec $seq)';
  }

  @override
  String releaseRootFingerprintLabel(String fingerprint) {
    return 'Raíz sin conexión BLAKE3: $fingerprint';
  }

  @override
  String get updatesRequireUserConfirmationNote =>
      'Verificado con raíz sin conexión 2 de 2 Ed25519 + FIPS 204 ML-DSA-65; las actualizaciones nunca se instalan automáticamente sin tu confirmación explícita.';

  @override
  String webOriginAttestedUpdateNotice(String version) {
    return 'Las compilaciones Web/WASM se atestan en origen (v$version). Audita los archivos publicados con s3nomi-cli audit-web; las autoactualizaciones nativas no se usan en Web.';
  }

  @override
  String storeManagedUpdateNotice(String version) {
    return 'Las actualizaciones se gestionan a través de la tienda de aplicaciones de tu dispositivo (instalada v$version). Las autoactualizaciones binarias dentro de la app están deshabilitadas en compilaciones de tienda.';
  }

  @override
  String get checkForUpdatesButton => 'Buscar actualizaciones';

  @override
  String get checkingForUpdatesButton => 'Buscando actualizaciones...';

  @override
  String updateUpToDateTitle(String version) {
    return 'Actualizado (v$version)';
  }

  @override
  String updateAvailableTitle(String version) {
    return 'Actualización verificada disponible: v$version';
  }

  @override
  String updateManifestSeqLabel(String seq, String minSeq) {
    return 'Secuencia del manifiesto: $seq (mín. permitido: $minSeq)';
  }

  @override
  String updateTargetBlake3Label(String targetName, String digest) {
    return 'Objetivo $targetName BLAKE3: $digest';
  }

  @override
  String get updateWitnessVerifiedP2pBadge =>
      'Testigo Pointer ML-DSA-65 de Autonomi: Verificado P2P';

  @override
  String get updateWitnessUnverifiedNoUdpBadge =>
      'Testigo Pointer ML-DSA-65 de Autonomi: Sin verificar (UDP P2P saliente no disponible)';

  @override
  String get updateWitnessSkippedPrivacyProxyBadge =>
      'Testigo Pointer ML-DSA-65 de Autonomi: Omitido (Proxy de privacidad activo)';

  @override
  String get updateCurrentEpochRevokedBanner =>
      'Alerta de seguridad: Esta época de versión compilada fue revocada por el manifiesto firmado. Actualiza de inmediato mediante un espejo verificado.';

  @override
  String updateManifestStaleWarningBanner(String mirrorUrl) {
    return 'Manifiesto de actualización obsoleto (>90 días) — revisa Codeberg ($mirrorUrl) y los espejos fuera de banda de Autonomi.';
  }

  @override
  String get updateManualConfirmInstallNote =>
      'Revisa la versión verificada y el resumen BLAKE3 antes de instalar manualmente. s3nomi nunca instala actualizaciones en silencio.';

  @override
  String get errorGuardianShareCorrupt =>
      'La participación de recuperación del guardián falló la autenticación MAC o el descifrado de la cápsula S3G\\x01.';

  @override
  String get errorGuardianSetMismatch =>
      'Las participaciones de recuperación del guardián pertenecen a conjuntos distintos o tienen parámetros incompatibles.';

  @override
  String get errorGuardianDuplicateShare =>
      'Se proporcionó un índice duplicado de participación del guardián; cada tarjeta de participación debe ser única.';

  @override
  String get errorGuardianInsufficientShares =>
      'No hay suficientes participaciones válidas de guardián para alcanzar el umbral de recuperación requerido.';

  @override
  String get errorProfileSecurityEpochDowngrade =>
      'Este perfil local sellado de bóveda fue creado por una época de seguridad más reciente de s3nomi. Se rechaza abrirlo en un binario anterior para bloquear ataques de degradación; actualiza s3nomi para desbloquear.';

  @override
  String get errorConnKitCanaryAlreadyExists =>
      'Este bucket de bóveda ya está inicializado con una clave de cifrado y un archivo de solo conexión (\"conn\") no incluye ninguna clave de bóveda. Desbloquéalo con tu frase de contraseña, tu kit de recuperación completo o tus tarjetas de guardián familiar (2 de 3).';

  @override
  String get errorRecoveryKitBackupRequired =>
      'Las subidas están bloqueadas hasta que guardes y confirmes tu kit de recuperación completo para esta nueva clave de bóveda.';

  @override
  String get errorWeakLocalProfilePassphrase =>
      'La frase de desbloqueo local es demasiado débil (los PIN numéricos y las contraseñas cortas se descifran rápidamente sin conexión). Introduce al menos 12 caracteres con alta entropía o genera una frase de varias palabras.';

  @override
  String get vaultPostureSectionTitle =>
      'Postura de seguridad local de la bóveda (Cero llavero del sistema)';

  @override
  String get vaultPostureSealedProfileTitle =>
      'Perfil local sellado (.s3nomi-profile.v3)';

  @override
  String get vaultPostureEphemeralTitle => 'Efímero';

  @override
  String get localUnlockPassphraseLabel => 'Frase de desbloqueo local';

  @override
  String get localUnlockPassphraseHint =>
      'Al menos 12 caracteres (evita PIN de 4–6 dígitos)';

  @override
  String get saveSealedLocalProfileButton => 'Sellar y guardar perfil local';

  @override
  String get unlockSealedLocalProfileButton => 'Desbloquear perfil sellado';

  @override
  String get deleteSealedLocalProfileButton => 'Borrar perfil local sellado';

  @override
  String get importColdRecoveryKitButton =>
      'Importar token de configuración o kit';

  @override
  String get webSealedProfileOptInDisclosure =>
      'Advertencia de almacenamiento del navegador: Guardar un perfil sellado en el almacenamiento del navegador protege los secretos con Argon2id de 64 MiB, pero cualquiera que copie tu perfil local del navegador puede intentar descifrar la frase sin conexión. Usa una frase de desbloqueo local de alta entropía.';

  @override
  String get lowEntropyTabletPinWarning =>
      'Advertencia de robo físico: Los PIN locales de baja entropía pueden descifrarse sin conexión si roban esta tableta. Ten lista la rotación de claves de 1 clic por dispositivo robado.';

  @override
  String get saveCompleteRecoveryKitGateTitle =>
      'Guarda tu Kit de Recuperación completo antes de subir';

  @override
  String get saveCompleteRecoveryKitGateBody =>
      'Tu archivo de conexión importado (\"conn\") no contenía ninguna clave de cifrado, por lo que s3nomi generó una nueva clave de bóveda de 256 bits en RAM. Descarga tu kit de recuperación completo ahora; las subidas permanecerán bloqueadas hasta confirmarlo.';

  @override
  String get downloadCompleteRecoveryKitButton =>
      'Descargar .s3nomi-kit completo';

  @override
  String get confirmRecoveryKitSavedCheckbox =>
      'He guardado mi kit de recuperación completo sin conexión';

  @override
  String get confirmAndUnlockUploadsButton =>
      'Confirmar respaldo y desbloquear subidas';

  @override
  String get offlineRecoveryUnlockMethodLabel => 'Origen de clave sin conexión';

  @override
  String get offlineRecoveryMethodPassphrase => 'Frase de contraseña maestra';

  @override
  String get offlineRecoveryMethodKit =>
      'Kit de recuperación o token de configuración';

  @override
  String get offlineRecoveryMethodSealedProfile =>
      'Perfil sellado (.s3nomi-profile.v3)';

  @override
  String get offlineRecoveryMethodGuardian =>
      'Tarjetas de Guardián Familiar 2 de 3';

  @override
  String get pickColdRecoveryKitFileButton => 'Seleccionar archivo .s3nomi-kit';

  @override
  String get allowLowEntropyTabletPinSwitchLabel =>
      'Permitir PIN corto para tableta dedicada (menor resistencia al robo sin conexión)';

  @override
  String get webSealedProfileOptInSwitchLabel =>
      'Acepto los riesgos de robo del perfil del navegador: habilitar perfil local sellado';

  @override
  String get postureGuardianSharesSectionTitle =>
      'Tarjetas de Guardián Familiar 2 de 3 (.s3nomi-guardian)';

  @override
  String get pickColdGuardianSharesButton =>
      'Seleccionar archivos de participación de Guardián (.s3nomi-guardian)';

  @override
  String get coldGuardianSharesInputLabel =>
      'URIs de participación de Guardián o JSON del kit';

  @override
  String get coldGuardianSharesInputHint =>
      'Pega 2 o más códigos QR A-Z2-7 (se aceptan hojas antiguas)';

  @override
  String get unlockWithGuardianSharesButton =>
      'Desbloquear con participaciones de Guardián';

  @override
  String get keylessOnboardingCardTitle =>
      'Configuración rápida de bóveda sin contraseña y rotación de claves';

  @override
  String get keylessOnboardingCardSubtitle =>
      'Reclama una nueva bóveda, vincula este dispositivo con un código poscuántico de 12 caracteres o aplica una clave S3 rotada sin escribir 6 campos manuales.';

  @override
  String get onboardingOptionScanQrTitle => 'Escanear QR de vinculación';

  @override
  String get onboardingOptionImportKitTitle => 'Pegar token o importar kit';

  @override
  String get onboardingOptionPairCodeTitle =>
      'Vincular con código de 12 caracteres';

  @override
  String get onboardingPickQrFileButton => 'Cargar archivo / SVG de QR';

  @override
  String get pasteSetupTokenAndClearClipboardButton =>
      'Pegar token de configuración y limpiar portapapeles';

  @override
  String get clipboardClearedAfterPasteNotice =>
      'Token de configuración importado en RAM y eliminado del portapapeles del sistema.';

  @override
  String get pairingRelayOriginLabel => 'Origen del relé de vinculación';

  @override
  String get pairingRelayOriginHint => 'https://s3nomi.net';

  @override
  String get startPairingCodeButton =>
      'Generar código de vinculación de 12 caracteres';

  @override
  String get cancelPairingCodeButton => 'Cancelar código de vinculación';

  @override
  String pairingCodeInstructions(int seconds) {
    return 'Introduce este código SLOT4-SAS4-PIN4 de 12 caracteres en tu pantalla s3nomi.net /welcome o de rotación de claves antes de ${seconds}s. Tu PIN4 local nunca sale de este dispositivo.';
  }

  @override
  String pairingCodeCountdownLabel(int seconds) {
    return 'Expira en ${seconds}s — esperando sellado híbrido X-Wing…';
  }

  @override
  String get checkPairingCodeNowButton =>
      'Comprobar estado de vinculación ahora';

  @override
  String visualVaultFingerprintLabel(String words) {
    return 'Huella visual de bóveda y compilación: $words';
  }

  @override
  String get objectPathEncryptionModeTitle =>
      'Modo de privacidad de rutas de objetos y nombres de archivo';

  @override
  String get objectPathModeEncryptedSivLabel =>
      'Rutas cifradas (SIV con preservación de prefijo — Predeterminado)';

  @override
  String get objectPathModeEncryptedSivSubtitle =>
      'Cifra nombres de carpetas y archivos de forma determinista (base64url sin extensiones) preservando carpetas virtuales y --require-opaque-keys.';

  @override
  String get objectPathModeCleartextLabel =>
      'Rutas en texto claro (interoperabilidad con CLI S3 externa)';

  @override
  String get objectPathModeCleartextSubtitle =>
      'Mantiene las claves de objetos S3 legibles por CLI externas de AWS/rclone (usa estilo ruta: addressing_style = path, force_path_style = true, -o s3.bucket-lookup=path). Nunca pongas PII ni ePHI en nombres de archivo en texto claro.';

  @override
  String get rotationAppliedResealPrompt =>
      'Las credenciales S3 se rotaron conservando tu Clave de Bóveda. Introduce tu frase de desbloqueo local para volver a sellar .s3nomi-profile.v3 atómicamente.';

  @override
  String get resealProfileAfterRotationButton =>
      'Volver a sellar perfil con clave rotada';

  @override
  String get errorPairingCodeInvalid =>
      'Código de vinculación de 12 caracteres no válido. Introduce los tres grupos de 4 caracteres (p. ej., K7M4-9R2W-T8X3).';

  @override
  String get errorPairingSasMismatch =>
      'Error en la verificación de vinculación (discrepancia de SAS/PIN o texto cifrado del relé manipulado). Cancela y genera un nuevo código de 12 caracteres.';

  @override
  String get errorPairingSlotExpired =>
      'El código de vinculación expiró o ya fue consumido (límite de 120 segundos). Genera un nuevo código de 12 caracteres.';

  @override
  String get scanOnboardingQrCameraButton => 'Escanear QR con la cámara';

  @override
  String get errorCameraPermissionDenied =>
      'Se denegó el acceso a la cámara. Activa el permiso de cámara en los ajustes del sistema, o carga un archivo de imagen/SVG de QR, pega un token de configuración o vincula mediante un código de 12 caracteres.';

  @override
  String get errorCameraUnavailable =>
      'No hay ninguna cámara disponible en este dispositivo o la política del navegador bloquea la captura de cámara. Carga un archivo QR, pega un token de configuración o vincula mediante un código de 12 caracteres.';

  @override
  String get recoverVaultWithFamilyButton => 'Recuperar bóveda con la familia';

  @override
  String get helpFamilyMemberRecoverButton =>
      'Ayudar a un familiar a recuperar';

  @override
  String get guardianRecoverySheetTitle =>
      'Recuperación de bóveda con Guardián Familiar';

  @override
  String get guardianRecoverySheetSubtitle =>
      'Restaura el acceso mediante una llamada telefónica remota con familiares ayudantes (cero viajes, cero exposición de claves en sus dispositivos) o escanea 2 tarjetas de seguridad sin conexión.';

  @override
  String get guardianWorkflowPhoneCallTab => 'Llamada con la familia';

  @override
  String get guardianWorkflowOfflineScanTab => 'Escanear 2 tarjetas';

  @override
  String get guardianWorkflowHelperSendTab => 'Ayudar a un familiar';

  @override
  String get guardianPhoneCallStep1Helper =>
      'Opcional: escanea o carga primero tu Tarjeta de Seguridad de Nevera #1 impresa para necesitar solo 1 familiar ayudante por teléfono.';

  @override
  String guardianQuorumProgressReadyBadge(
    int collected,
    int required,
    String setCode,
  ) {
    return '$collected de $required participaciones listas ✓ (Conjunto $setCode)';
  }

  @override
  String guardianSecondRescueCodePrompt(
    int collected,
    int required,
    String setCode,
  ) {
    return '$collected de $required participaciones recibidas ✓ (Conjunto $setCode) — Lee este siguiente Código de Rescate a tu siguiente ayudante:';
  }

  @override
  String get guardianScanSafetyCardCameraButton =>
      'Escanear tarjeta de seguridad con cámara';

  @override
  String get guardianLoadSafetyCardFileButton =>
      'Cargar archivo de tarjeta (.s3nomi-guardian / SVG)';

  @override
  String get guardianManualShareUriLabel =>
      'O pegar URI de la tarjeta de seguridad';

  @override
  String get guardianManualShareUriHint =>
      'ABCD2345... (se aceptan URIs antiguos)';

  @override
  String get guardianStageShareButton => 'Añadir tarjeta de seguridad';

  @override
  String get guardianClearStagedSharesButton => 'Reiniciar tarjetas escaneadas';

  @override
  String get guardianGetRescueCodeButton =>
      'Obtener código de rescate de 12 caracteres';

  @override
  String guardianPhoneCallCodeInstructions(int seconds) {
    return 'Lee este código de 12 caracteres a tu familiar ayudante antes de ${seconds}s. Su dispositivo reenvía solo su participación cifrada; tu Clave de Bóveda nunca entra en la memoria de su dispositivo.';
  }

  @override
  String guardianOfflineScanInstructions(int threshold) {
    return 'Rescate 100% sin conexión: escanea o selecciona $threshold tarjetas de seguridad del mismo Conjunto (#XXXX) para reconstruir tu bóveda en la RAM local.';
  }

  @override
  String get guardianOfflineManifestToggleTitle =>
      'Rescate de manifiesto P2P Autonomi sin conexión (pasarela desconectada)';

  @override
  String get guardianOfflineManifestToggleSubtitle =>
      'Monta un .s3nomi-manifest.v3 adjunto sellado con K_rec directamente en Recuperación P2P Fuera de Banda de Solo Lectura sin contactar con la pasarela s3nomi.';

  @override
  String get guardianHelperSelectHeldShareLabel =>
      'Seleccionar participación familiar guardada';

  @override
  String get guardianHelperNoHeldSharesHint =>
      'Aún no hay participaciones familiares guardadas — elige un archivo .s3nomi-guardian abajo o añade participaciones en Ajustes → Participaciones familiares guardadas.';

  @override
  String get guardianHelperPickOneOffShareButton =>
      'Seleccionar archivo .s3nomi-guardian';

  @override
  String get guardianHelperPairingCodeLabel =>
      'Código de rescate de 12 caracteres del familiar';

  @override
  String get guardianHelperPairingCodeHint => 'K7M4-9R2W-T8X3';

  @override
  String get guardianHelperSendShareButton =>
      'Verificar SAS y enviar participación cifrada';

  @override
  String get guardianHelperShareSentSuccess =>
      '¡Participación de Guardián cifrada sellada con X-Wing y enviada! Cero claves de bóveda familiar tocaron este dispositivo.';

  @override
  String get stolenDeviceRotationBannerTitle =>
      '¿Te robaron tu dispositivo anterior?';

  @override
  String get stolenDeviceRotationBannerBody =>
      'Desactiva las credenciales S3 de tu dispositivo anterior en la pasarela con un clic manteniendo intacta tu Clave de Bóveda, y luego genera una nueva Red de Seguridad Familiar 2 de 3 para reemplazar cualquier Tarjeta de Nevera robada.';

  @override
  String get deactivateStolenDeviceButton =>
      'Desactivar acceso del dispositivo anterior';

  @override
  String get stolenDeviceRotatedSupersedePrompt =>
      '¡Acceso S3 del dispositivo anterior desactivado! Vuelve a sellar tu perfil local si se solicita y genera ahora una nueva Red de Seguridad Familiar 2 de 3 para reemplazar tus tarjetas anteriores.';

  @override
  String get mintSupersedingGuardianSetButton =>
      'Generar nueva Red de Seguridad 2 de 3';

  @override
  String get familySafetyNetSectionTitle =>
      'Red de Seguridad Familiar (Recuperación Shamir sin custodia)';

  @override
  String get familySafetyNetSectionSubtitle =>
      'Divide una cápsula de recuperación cifrada en 2 de 3 (Preajuste de Abuelos) o hasta 5 tarjetas. Ninguna tarjeta individual revela el nombre de tu cuenta, bucket ni claves.';

  @override
  String get setUpFamilySafetyNetButton =>
      'Configurar Red de Seguridad Familiar (2 de 3)';

  @override
  String get guardianWizardTitle => 'Configurar Red de Seguridad Familiar';

  @override
  String get guardianQuorumPresetLabel =>
      'Quórum de recuperación (tarjetas necesarias del total)';

  @override
  String get guardianQuorumPresetGrandparent2of3 =>
      '2 de 3 tarjetas — Preajuste de Abuelos (Recomendado)';

  @override
  String guardianQuorumPresetOption(int threshold, int total) {
    return '$threshold de $total tarjetas';
  }

  @override
  String get guardianIncludeManifestToggleTitle =>
      'Adjuntar instantánea cifrada del manifiesto P2P (.s3nomi-guardian-kit)';

  @override
  String get guardianIncludeManifestToggleSubtitle =>
      'Sella tus coordenadas actuales de DataMap de Autonomi con un nonce nuevo bajo K_rec para que tu familia pueda recuperar archivos directamente desde Autonomi incluso si la pasarela está desconectada.';

  @override
  String get guardianMintCardsButton =>
      'Generar tarjetas de seguridad familiar';

  @override
  String guardianMintedSetHeader(String setBadge, int threshold, int total) {
    return 'Red de Seguridad Familiar lista — Conjunto $setBadge ($threshold de $total)';
  }

  @override
  String get guardianShare1FridgeRoleTitle =>
      'Tarjeta #1 — Tarjeta de Nevera / Carpeta (SVG imprimible 21:1)';

  @override
  String get guardianShare1FridgeRoleSubtitle =>
      'Imprímela y guárdala en casa. No contiene nombres de cuenta, buckets ni claves legibles — segura ante visitas ocasionales.';

  @override
  String get guardianShare2PrimaryHelperTitle =>
      'Tarjeta #2 — Ayudante familiar principal (nieto/a o familiar)';

  @override
  String get guardianShare3BackupHelperTitle =>
      'Tarjeta #3 — Ayudante de respaldo / Documentos sucesorios';

  @override
  String guardianShareExtraHelperTitle(int index) {
    return 'Tarjeta #$index — Ayudante familiar adicional';
  }

  @override
  String get guardianExportPrintableFridgeSvgButton =>
      'Guardar hoja imprimible de nevera (.svg)';

  @override
  String get guardianPlainMatrixToggleTitle =>
      'Arte mural / Matriz simple (.svg)';

  @override
  String get guardianPlainMatrixToggleSubtitle =>
      'Exporta una hoja de matriz QR sin marca en negro sobre blanco, sin títulos, etiquetas ni identificadores de la app (sigue escaneándose en la app).';

  @override
  String get guardianExportPlainMatrixSvgButton =>
      'Guardar hoja QR de matriz simple (.svg)';

  @override
  String guardianExportHelperShareFileButton(int index) {
    return 'Exportar archivo de tarjeta #$index';
  }

  @override
  String guardianPreviewShareQrButton(int index) {
    return 'Mostrar QR de tarjeta #$index';
  }

  @override
  String get familySharesHeldSectionTitle =>
      'Participaciones familiares guardadas para parientes';

  @override
  String get familySharesHeldSectionSubtitle =>
      'Guarda tarjetas opacas .s3nomi-guardian de familiares en almacenamiento local 0600 etiquetadas solo por apodo y Conjunto #XXXX.';

  @override
  String get heldGuardianNicknameLabel =>
      'Apodo del familiar (p. ej., Abuela Rosa)';

  @override
  String get importHeldGuardianShareButton =>
      'Guardar tarjeta .s3nomi-guardian del familiar';

  @override
  String heldGuardianShareCardSubtitle(
    String setBadge,
    int shareIndex,
    int total,
    int threshold,
  ) {
    return 'Conjunto $setBadge • Tarjeta #$shareIndex de $total ($threshold de $total)';
  }

  @override
  String get nonPersistentAclVolumeWarning =>
      'Guardado en un volumen FAT32/exFAT sin permisos ACL del sistema operativo. Mantenga esta unidad extraíble físicamente protegida.';

  @override
  String get settingsCategoryAppearance => 'Apariencia';

  @override
  String get settingsCategoryStorage => 'Almacenamiento';

  @override
  String get settingsCategorySecurity => 'Seguridad';

  @override
  String get settingsCategoryRecovery => 'Recuperación';

  @override
  String get settingsCategoryDiagnostics => 'Diagnóstico';

  @override
  String get connectionTabSignIn => 'Iniciar sesión';

  @override
  String get connectionTabAdvanced => 'Avanzado';

  @override
  String get connectionTabRecovery => 'Recuperación';

  @override
  String get connectionTabSharedLink => 'Enlace compartido';

  @override
  String get advancedGatewayCredentialsTitle =>
      'Puerta de enlace y credenciales';

  @override
  String get advancedVaultPassphraseTitle => 'Frase de contraseña y cifrado';

  @override
  String get importGuardianClaimButton => 'Importar reclamo de Guardián';

  @override
  String get shareableUploadPromptTitle =>
      '¿Hacer que esta carga sea compartible?';

  @override
  String get shareableUploadPromptMessage =>
      'Las cargas compartibles inmediatas se confirman de forma independiente con el mínimo de cuota sincronizada de 18 MB por archivo pequeño. La carga rápida estándar agrupa normalmente y cualquier archivo puede volver a subirse para compartirse más tarde desde su menú.';

  @override
  String get shareableUploadRememberChoiceLabel => 'Recordar mi elección';

  @override
  String get shareableUploadMakeShareableButton => 'Hacer compartible';

  @override
  String get shareableUploadStandardFastButton => 'Carga estándar';

  @override
  String get shareableUploadPreferenceSectionTitle =>
      'Preferencia de carga compartible';

  @override
  String get shareableUploadPreferenceSectionSubtitle =>
      'Elige cómo gestiona el modo rápido los archivos menores de 18 MB cuando tu cuenta puede compartir enlaces. El modo sincronizado y los archivos mayores de 18 MB siempre se suben compartibles.';

  @override
  String get shareableUploadPrefAskLabel => 'Preguntar cada vez';

  @override
  String get shareableUploadPrefAlwaysLabel => 'Hacer siempre compartible';

  @override
  String get shareableUploadPrefNeverLabel => 'Carga rápida estándar';

  @override
  String get reuploadForShareDialogTitle =>
      '¿Volver a subir el archivo para compartir?';

  @override
  String reuploadForShareDialogMessage(String fileName, String estimatedSize) {
    return '$fileName se subió en modo agrupado o en cola y debe volver a subirse como un objeto independiente confirmado antes de crear un enlace. Volver a subir consumirá cuota de carga (estimado al menos $estimatedSize).';
  }

  @override
  String get reuploadForShareConfirmButton => 'Volver a subir y compartir';

  @override
  String reuploadForShareProgressTitle(String fileName) {
    return 'Volviendo a subir $fileName de forma independiente…';
  }

  @override
  String reuploadForShareFailedSnackbar(String error) {
    return 'No se pudo volver a subir el archivo para compartir: $error';
  }

  @override
  String get initialProfileSealPromptTitle =>
      'Guardar perfil local cifrado antes de continuar';

  @override
  String get initialProfileSealPromptDescription =>
      'Define una frase de desbloqueo local para sellar tus credenciales importadas en .s3nomi-profile.v3 en este dispositivo y evitar que se borren al cerrar s3nomi.';

  @override
  String get initialProfileSealConfirmButton =>
      'Sellar perfil local y continuar';

  @override
  String get initialProfileSealSkipButton => 'Continuar sin guardar (solo RAM)';

  @override
  String get installVerifiedApkUpdateButton =>
      'Descargar e instalar APK verificado';

  @override
  String get installingVerifiedApkUpdateButton =>
      'Verificando y preparando APK…';

  @override
  String get apkUpdatePermissionRequiredNotice =>
      'Activa \"Instalar aplicaciones desconocidas\" para s3nomi en Ajustes de Android para instalar actualizaciones verificadas directamente.';

  @override
  String apkUpdatePromptLaunchedNotice(String version) {
    return 'Actualización verificada $version preparada. Confirma el aviso del sistema Android para finalizar la actualización.';
  }

  @override
  String get apkUpdateInstallCancelledNotice =>
      'Se canceló la instalación de la actualización en Android.';

  @override
  String apkUpdateInstallFailedBanner(String details) {
    return 'Error del instalador de actualizaciones de Android: $details';
  }

  @override
  String get onboardingTokenInputHint =>
      'Pega el token de configuración o la carga de recuperación';

  @override
  String get recoveryKitPlaintextKeyNotice =>
      'Este archivo de kit de recuperación almacena tu clave de bóveda sin cifrar directamente en el disco. Cualquiera con este archivo puede desbloquear tu bóveda sin frase de contraseña; guárdalo sin conexión o cifrado y no lo mezcles con la configuración por contraseña en la misma bóveda.';

  @override
  String get connVaultPassphraseSetupTitle =>
      'Introduce la frase de contraseña de la bóveda';

  @override
  String get connVaultPassphraseSetupNewTitle =>
      'Crea la frase de contraseña de la bóveda';

  @override
  String connVaultPassphraseSetupBody(String bucket, String endpoint) {
    return 'Se importaron los detalles de conexión de $bucket ($endpoint). Introduce tu frase de contraseña para desbloquear esta bóveda existente.';
  }

  @override
  String connVaultPassphraseSetupNewBody(String bucket, String endpoint) {
    return 'Se importaron los detalles de conexión de $bucket ($endpoint). Esta bóveda está vacía; elige una frase de contraseña segura y confírmala para inicializarla.';
  }

  @override
  String get connVaultPassphraseProbingLabel =>
      'Comprobando si esta bóveda es nueva o ya está inicializada...';

  @override
  String get connVaultPassphraseProbeOfflineNotice =>
      'No se pudo comprobar el estado de la bóveda ahora mismo. Introduce tu frase de contraseña y lo comprobaremos al conectar.';

  @override
  String get connVaultInitializeSubmitButton =>
      'Inicializar y desbloquear bóveda';

  @override
  String get connVaultUnlockSubmitButton => 'Desbloquear bóveda';

  @override
  String get connVaultCancelButton => 'Cancelar / Cambiar cuenta';

  @override
  String get wipeSealedProfileDialogTitle => '¿Borrar el perfil sellado local?';

  @override
  String get wipeSealedProfileDialogBody =>
      'Esto sobrescribe y elimina permanentemente el perfil sellado local (.s3nomi-profile.v3) de este dispositivo. Los datos remotos de tu bóveda no se ven afectados, pero necesitarás tu frase de contraseña y los detalles de conexión S3 (o tu kit de recuperación completo / tarjetas de guardián 2 de 3) para volver a entrar.';

  @override
  String get wipeSealedProfileCancelButton => 'Cancelar';

  @override
  String get wipeSealedProfileConfirmButton => 'Borrar perfil local';

  @override
  String get wipeSealedProfileSuccessMessage =>
      'El perfil sellado local (.s3nomi-profile.v3) se borró de forma segura y se eliminó de este dispositivo.';

  @override
  String get wipeSealedProfileAlreadyCleanMessage =>
      'No había ningún perfil sellado local en este dispositivo: el almacenamiento local ya está limpio.';

  @override
  String wipeSealedProfileFailedMessage(String details) {
    return 'No se pudo borrar el perfil sellado local: $details';
  }

  @override
  String get offlineCiphertextModeDialogTitle =>
      '¿Activar el modo de texto cifrado?';

  @override
  String get offlineCiphertextModeDialogBody =>
      'El modo de texto cifrado omite el descifrado y hará que los archivos cifrados de la bóveda sean ilegibles dentro de la aplicación. Los archivos solo podrán descargarse como texto cifrado sin procesar y los manifiestos cifrados .s3nomi-manifest.v3 no se podrán abrir sin claves; solo funcionan los manifiestos de coordenadas .ndjson sin cifrar.';

  @override
  String get offlineCiphertextModeCancelButton => 'Mantener descifrado';

  @override
  String get offlineCiphertextModeConfirmButton => 'Activar modo cifrado';

  @override
  String get offlineAutodetectedCardBadge =>
      'Se encontraron archivos de recuperación guardados en este dispositivo';

  @override
  String get offlineAutodetectedTitle =>
      'Archivos de recuperación guardados detectados';

  @override
  String get offlineAutodetectedBody =>
      'Encontramos archivos de recuperación guardados en este dispositivo. Úsalos para una recuperación rápida sin conexión o cambia a Recuperación avanzada para elegirlos manualmente.';

  @override
  String get offlineAutodetectedManifestSection => 'Manifiesto detectado';

  @override
  String get offlineAutodetectedCredentialSection =>
      'Clave de desbloqueo detectada';

  @override
  String get offlineAutodetectedSealedProfileLabel =>
      'Perfil sellado local (.s3nomi-profile.v3)';

  @override
  String get offlineAutodetectedUseFilesButton => 'Usar archivos detectados';

  @override
  String get offlineAutodetectedAdvancedButton => 'Recuperación avanzada';

  @override
  String get offlineAutodetectedBackButton =>
      'Usar archivos locales detectados';

  @override
  String get qrScannerAlignPrompt => 'Alinea el código QR dentro del marco';

  @override
  String get qrScannerCancelSemantic => 'Cancelar escaneo QR';

  @override
  String get qrScannerFlashOffLabel => 'Flash apagado';

  @override
  String get qrScannerFlashOnLabel => 'Flash encendido';

  @override
  String get qrScannerTurnFlashOnSemantic => 'Encender flash';

  @override
  String get qrScannerTurnFlashOffSemantic => 'Apagar flash';

  @override
  String get connSaveProfileSwitchTitle => 'Guardar perfil';

  @override
  String get connSaveProfileSwitchSubtitle =>
      'Cifra y guarda un perfil local sellado (.s3nomi-profile.v3) en este dispositivo con tu frase de contraseña de la bóveda.';

  @override
  String get connEphemeralModeActiveSubtitle =>
      'Efímero (solo RAM): No se guarda ningún perfil local. Las claves y credenciales se borran al bloquear o cerrar.';

  @override
  String get connEphemeralWarnDialogTitle => '¿Cambiar a modo efímero?';

  @override
  String get connEphemeralWarnDialogBody =>
      'No se guardará ningún perfil local en este dispositivo. Tus credenciales y clave de bóveda permanecen solo en RAM y se borran al bloquear o cerrar la app. La próxima vez necesitarás tu QR de configuración o token de configuración (o credenciales S3) y tu frase de contraseña de la bóveda para volver a entrar.';

  @override
  String get connEphemeralWarnCancelButton => 'Mantener Guardar perfil';

  @override
  String get connEphemeralWarnConfirmButton => 'Usar modo efímero';

  @override
  String get activeVaultSessionTitle => 'Sesión de bóveda activa';

  @override
  String get activeManifestRecoverySessionSubtitle =>
      'La recuperación de manifiesto sin conexión está activa. Puedes sellar un perfil local para desbloqueos futuros más rápidos o salir de la recuperación.';

  @override
  String get scheduledMaintenanceBannerTitle => 'Mantenimiento programado';

  @override
  String scheduledMaintenanceWindowRange(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return 'Ventana programada (UTC/Zulu): $startsAtZulu – $endsAtZulu';
  }

  @override
  String get scheduledMaintenanceBackupReminder =>
      'Haz una copia de seguridad de los manifiestos de coordenadas de tu bucket (.s3nomi-manifest.v3 / .ndjson) en un lugar seguro sin conexión para que tus archivos sigan siendo recuperables desde Autonomi P2P mientras la pasarela esté fuera de línea.';

  @override
  String get scheduledMaintenancePersistentNote =>
      'Este aviso permanece visible hasta que el servidor confirme todo despejado.';

  @override
  String get scheduledMaintenanceBackupManifestButton => 'Respaldar manifiesto';

  @override
  String scheduledMaintenanceBannerSemanticLabel(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    return 'Alerta de mantenimiento programado, de $startsAtZulu a $endsAtZulu UTC/Zulu. Respalda los manifiestos de tu bucket en un lugar seguro sin conexión. Activa hasta que el servidor confirme todo despejado.';
  }

  @override
  String get datamapEncryptionSectionTitle => 'Cifrado de DataMap del bucket';

  @override
  String get datamapEncryptionTenantSealedTitle =>
      'Sellado en cliente híbrido PQ (s3dm1:)';

  @override
  String get datamapEncryptionTenantSealedSubtitle =>
      'Los DataMaps de los objetos se sellan localmente con tu clave de inquilino X25519 + ML-KEM-768. La pasarela no puede leer DataMaps confirmados en reposo ni durante lecturas proxy.';

  @override
  String datamapEncryptionFingerprintLabel(String fingerprint) {
    return 'Huella de clave DataMap: $fingerprint';
  }

  @override
  String get datamapEncryptionGatewayInteropTitle =>
      'Modo interoperable con pasarela (sin sellar)';

  @override
  String get datamapEncryptionGatewayInteropSubtitle =>
      'Los DataMaps permanecen sin sellar en la pasarela para que clientes S3 externos (rclone, restic, kopia) lean objetos confirmados mediante GetObject. Los datos del archivo permanecen cifrados en el cliente.';

  @override
  String get datamapEncryptionUnconfiguredSubtitle =>
      'La política DataMap del bucket aún no se ha sincronizado. Las subidas de bóveda con clave registran automáticamente el sellado híbrido PQ (s3dm1:).';

  @override
  String get datamapEncryptionUnkeyedSubtitle =>
      'Desbloquea tu frase de contraseña o kit de recuperación para activar DataMaps sellados en cliente híbrido PQ (s3dm1:).';
}
