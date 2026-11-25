part of "../bucket_explorer_view.dart";

extension _ExplorerTransferOrchestrator on _StorageExplorerViewState {
  Future<void> _startSyncFolderUpload(String fullPath) async {
    final cleanPath = fullPath.endsWith('/') ? fullPath : '$fullPath/';
    if (cleanPath.trim().isEmpty) return;

    final cleanNormalized = cleanPath.replaceAll(RegExp(r'^/+'), '');
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;
    final alreadyExistsInBucket = widget.session
        .listObjects(bucket: initialBucket)
        .any(
          (o) => o.key == cleanNormalized || o.key.startsWith(cleanNormalized),
        );

    if (_subfolders.contains(cleanPath) ||
        alreadyExistsInBucket ||
        _hasOverlappingUpload(cleanPath) ||
        _hasOverlappingDownload(cleanPath) ||
        _hasOverlappingDelete(cleanPath)) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(context.l10n.folderAlreadyExistsSnackbar)),
        );
      }
      return;
    }

    final item = UploadingFolderItem(
      key: cleanPath,
      status: context.l10n.synchronizingWithAutonomiStatus,
    );
    _updateExplorerState(() {
      _uploadingFolders.add(item);
    });

    try {
      final created = await widget.session.createFolder(
        folderPath: cleanPath,
        bucket: initialBucket,
      );
      if (!mounted || !_isSameBucketSession(initialBucket, initialBucketGen)) {
        if (mounted) {
          _updateExplorerState(() {
            _uploadingFolders.remove(item);
          });
        }
        return;
      }
      if (!created) {
        _updateExplorerState(() {
          _uploadingFolders.remove(item);
        });
        _refreshLocalStateFromRust();
        ScaffoldMessenger.maybeOf(context)?.showSnackBar(
          SnackBar(content: Text(context.l10n.folderAlreadyExistsSnackbar)),
        );
        return;
      }

      final meta = widget.session
          .listObjects(bucket: initialBucket)
          .firstWhere(
            (o) => o.key == cleanNormalized || o.key == cleanPath,
            orElse: () => ObjectMetadata(
              key: cleanNormalized,
              sizeBytes: BigInt.zero,
              lastModifiedEpochMs: toPlatformInt64(
                DateTime.now().millisecondsSinceEpoch,
              ),
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.zero,
            ),
          );

      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        _updateExplorerState(() {
          item.progress = 1.0;
          item.status = meta.dataMap == 'spooled'
              ? l10n.folderSpooledStatus
              : l10n.datamapConfirmedStatus(meta.dataMap);
          item.resultMeta = meta;
          _uploadingFolders.remove(item);
        });
        unawaited(_loadStateFromRust());
        AppAccessibility.announce(
          context,
          meta.dataMap == 'spooled'
              ? l10n.folderSpooledAnnouncement(cleanPath)
              : l10n.folderCreatedWithDatamapAnnouncement(
                  cleanPath,
                  meta.dataMap,
                ),
        );
      }
    } catch (e) {
      _uploadingFolders.remove(item);
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, l10n);
        _updateExplorerState(() {});
        _refreshLocalStateFromRust();
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.clearSnackBars();
        messenger?.showSnackBar(
          SnackBar(
            key: const Key('snackbar_folder_create_error'),
            content: Text(l10n.failedToSyncFolderMessage(cleanErr)),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.failedToSyncFolderMessage(cleanErr),
        );
      }
    } finally {
      _uploadingFolders.remove(item);
    }
  }

  Future<bool> _confirmDeleteFolderDialog(
    String folder, {
    FocusNode? returnFocusNode,
  }) {
    return confirmDeleteFolderDialog(
      context: context,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      folder: folder,
      returnFocusNode:
          returnFocusNode ?? _lastTriggerFocusNode ?? _explorerFocusNode,
    );
  }

  Future<bool> _confirmDeleteFileDialog(
    String fileKey, {
    FocusNode? returnFocusNode,
  }) {
    return confirmDeleteFileDialog(
      context: context,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      fileKey: fileKey,
      returnFocusNode:
          returnFocusNode ?? _lastTriggerFocusNode ?? _explorerFocusNode,
    );
  }

  Future<void> _deleteFolder(String folderPrefix) async {
    final clean = folderPrefix.replaceAll(RegExp(r'^/+'), '');
    if (clean.replaceAll('/', '').trim().isEmpty) return;
    final normalizedPrefix = clean.endsWith('/') ? clean : '$clean/';

    // Prevent deleting a folder when it or any parent/child folder has an
    // active upload, download, or delete in flight.
    if (_hasAnyOverlappingFolderTransfer(normalizedPrefix)) {
      return;
    }

    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;
    final allObjects = widget.session.listObjects(bucket: initialBucket);
    final keysToDelete = allObjects
        .where(
          (o) =>
              o.key.startsWith(normalizedPrefix) || o.key == normalizedPrefix,
        )
        .map((o) => o.key)
        .toList();

    var totalCount = keysToDelete.isEmpty ? 1 : keysToDelete.length;
    final initialL10n = context.l10n;

    final deleteItem = DeletingFolderItem(
      key: normalizedPrefix,
      totalFiles: totalCount,
      deletedFiles: 0,
      progress: 0.0,
      status: initialL10n.itemsDeletedProgress(0, totalCount, 0),
    );

    _updateExplorerState(() {
      _deletingFolders.add(deleteItem);
    });

    bool isDeleteCancelled = false;
    void cancelDelete() {
      if (isDeleteCancelled) return;
      isDeleteCancelled = true;
      if (!widget.session.isDisposed) {
        widget.session.cancelActiveTransfers();
      }
    }

    _activeTransferCancels.add(cancelDelete);

    try {
      int totalRemoved = 0;

      if (_syncInProgress) {
        try {
          await _syncRemotePrefixIntoSession(normalizedPrefix, initialBucket);
        } catch (_) {}
        if (!mounted ||
            isDeleteCancelled ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        final knownKeys = keysToDelete.toSet();
        for (final obj in widget.session.listObjects(bucket: initialBucket)) {
          if ((obj.key.startsWith(normalizedPrefix) ||
                  obj.key == normalizedPrefix) &&
              knownKeys.add(obj.key)) {
            keysToDelete.add(obj.key);
          }
        }
        totalCount = keysToDelete.isEmpty ? 1 : keysToDelete.length;
        deleteItem.totalFiles = totalCount;
        deleteItem.status = context.l10n.itemsDeletedProgress(0, totalCount, 0);
        if (mounted) _updateExplorerState(() {});
      }

      if (keysToDelete.isEmpty) {
        await widget.session.deleteFolderRemote(
          folderPrefix: normalizedPrefix,
          bucket: initialBucket,
        );
        if (!mounted ||
            isDeleteCancelled ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        final removed = widget.session.removeLocalFolder(
          folderPrefix: normalizedPrefix,
          bucket: initialBucket,
        );
        totalRemoved = removed.toInt();
        deleteItem.deletedFiles = 1;
        deleteItem.progress = 1.0;
        deleteItem.status = context.l10n.itemsDeletedProgress(1, 1, 100);
        if (mounted) _updateExplorerState(() {});
      } else {
        const chunkSize = 16;
        int lastUiUpdateMs = 0;

        for (int i = 0; i < keysToDelete.length; i += chunkSize) {
          if (!mounted ||
              isDeleteCancelled ||
              !_isSameBucketSession(initialBucket, initialBucketGen)) {
            return;
          }
          final end = (i + chunkSize < keysToDelete.length)
              ? i + chunkSize
              : keysToDelete.length;
          final chunk = keysToDelete.sublist(i, end);

          final currentKey = chunk.last;
          final shortName = currentKey.substring(
            currentKey.lastIndexOf('/') + 1,
          );
          deleteItem.currentFileName = shortName.isNotEmpty
              ? shortName
              : currentKey;

          await widget.session.deleteRemoteObjects(
            keys: chunk,
            bucket: initialBucket,
          );
          if (!mounted ||
              isDeleteCancelled ||
              !_isSameBucketSession(initialBucket, initialBucketGen)) {
            return;
          }
          final removed = (widget.session.removeLocalObjects(
            keys: chunk,
            bucket: initialBucket,
          )).toInt();
          totalRemoved += removed;

          deleteItem.deletedFiles = end;
          deleteItem.progress = (end / totalCount).clamp(0.0, 1.0);
          final pct = (deleteItem.progress * 100).toInt();
          if (mounted) {
            deleteItem.status = context.l10n.itemsDeletedProgress(
              end,
              totalCount,
              pct,
            );
          }

          final now = DateTime.now().millisecondsSinceEpoch;
          if (now - lastUiUpdateMs >= 80 || end == keysToDelete.length) {
            lastUiUpdateMs = now;
            if (mounted) _updateExplorerState(() {});
          }

          // Yield execution to Flutter event loop so frame is rendered and window events process
          await Future<void>.delayed(const Duration(milliseconds: 10));
        }

        if (!mounted ||
            isDeleteCancelled ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }

        // Clean up any remaining folder marker
        await widget.session.deleteFolderRemote(
          folderPrefix: normalizedPrefix,
          bucket: initialBucket,
        );
        if (!mounted ||
            isDeleteCancelled ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        final leftover = widget.session
            .removeLocalFolder(
              folderPrefix: normalizedPrefix,
              bucket: initialBucket,
            )
            .toInt();
        totalRemoved += leftover;
      }

      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        deleteItem.progress = 1.0;
        deleteItem.currentFileName = null;
        _updateExplorerState(() {});
      }

      await Future<void>.delayed(const Duration(milliseconds: 60));

      if (mounted &&
          !isDeleteCancelled &&
          _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        _updateExplorerState(() {
          _deletingFolders.remove(deleteItem);
          if (doesKeyFallUnderPrefix(_currentPrefix, normalizedPrefix)) {
            final stripped = normalizedPrefix.substring(
              0,
              normalizedPrefix.length - 1,
            );
            final lastSlash = stripped.lastIndexOf('/');
            _currentPrefix = lastSlash >= 0
                ? stripped.substring(0, lastSlash + 1)
                : '';
          }
        });
        unawaited(_loadStateFromRust());

        final itemsCount = totalRemoved > 0 ? totalRemoved : totalCount;
        AppAccessibility.announce(
          context,
          l10n.folderAndItemsDeletedAnnouncement(folderPrefix, itemsCount),
        );
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.hideCurrentSnackBar();
        messenger?.showSnackBar(
          SnackBar(
            key: const Key('snackbar_folder_deleted'),
            content: Text(l10n.folderDeletedSnackbar(folderPrefix, itemsCount)),
            backgroundColor: Colors.orange,
          ),
        );
      }
    } catch (e) {
      if (mounted &&
          !isDeleteCancelled &&
          _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, l10n);
        _updateExplorerState(() {
          _deletingFolders.remove(deleteItem);
        });
        _refreshLocalStateFromRust();
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.clearSnackBars();
        messenger?.showSnackBar(
          SnackBar(
            key: const Key('snackbar_folder_delete_error'),
            content: Text(l10n.deleteFolderFailedMessage(cleanErr)),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.deleteFolderFailedMessage(cleanErr),
        );
      }
    } finally {
      _activeTransferCancels.remove(cancelDelete);
      if (mounted && _deletingFolders.contains(deleteItem)) {
        _updateExplorerState(() {
          _deletingFolders.remove(deleteItem);
        });
      } else {
        _deletingFolders.remove(deleteItem);
      }
    }
  }

  void _showUploadDialog() {
    _lastTriggerFocusNode = _fabUploadFocusNode;
    final dialogBucket = _selectedBucket;
    unawaited(
      showDialog(
        context: context,
        builder: (ctx) => UploadDialog(
          session: widget.session,
          bucket: dialogBucket,
          prefix: _currentPrefix,
          returnFocusNode: _fabUploadFocusNode,
          onUploaded: (newItem) {
            try {
              unawaited(_loadStateFromRust());
              if (mounted) {
                AppAccessibility.announce(
                  context,
                  context.l10n.objectUploadedToBucketAnnouncement(
                    newItem.key,
                    dialogBucket,
                  ),
                );
              }
            } catch (e) {
              if (mounted) {
                final l10n = context.l10n;
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(
                    content: Text(
                      l10n.errorAddingObjectSnackbar(
                        S3nomiErrorFormatter.format(e, l10n),
                      ),
                    ),
                    backgroundColor: Colors.red,
                  ),
                );
              }
            }
          },
        ),
      ).whenComplete(() {
        if (mounted) {
          AppAccessibility.restoreFocus(
            _fabUploadFocusNode,
            _explorerFocusNode,
          );
        }
      }),
    );
  }

  Future<ObjectMetadata> _uploadBytes(
    String targetKey,
    Uint8List rawBytes, {
    bool? isSync,
    String? bucket,
  }) async {
    validateObjectKey(key: targetKey);
    if (isSync != null) {
      return await widget.session.uploadObjectMode(
        key: targetKey,
        rawBytes: rawBytes,
        isSync: isSync,
        bucket: bucket,
      );
    }
    return await widget.session.uploadObject(
      key: targetKey,
      rawBytes: rawBytes,
      bucket: bucket,
    );
  }

  Future<ObjectMetadata> _uploadFile(
    String targetKey,
    String filePath, {
    bool? isSync,
    String? bucket,
  }) async {
    validateObjectKey(key: targetKey);
    if (kIsWeb) {
      final rawBytes = readLocalFileBytesSync(filePath);
      try {
        return await _uploadBytes(
          targetKey,
          rawBytes,
          isSync: isSync,
          bucket: bucket,
        );
      } finally {
        rawBytes.fillRange(0, rawBytes.length, 0);
      }
    }
    if (isSync != null) {
      return await widget.session.uploadFileFromPathMode(
        key: targetKey,
        filePath: filePath,
        isSync: isSync,
        bucket: bucket,
      );
    }
    return await widget.session.uploadFileFromPath(
      key: targetKey,
      filePath: filePath,
      bucket: bucket,
    );
  }

  Future<({int uploadedCount, int errorCount})> _uploadDirectoryRecursive(
    String dirPath,
    String baseDirName, {
    String? bucket,
    String? prefix,
    bool syncGatewayOnComplete = true,
  }) async {
    if (!localDirectoryExistsSync(dirPath)) {
      return (uploadedCount: 0, errorCount: 0);
    }
    if (!widget.session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }

    var initialPrefix = (prefix ?? _currentPrefix).replaceAll(r'\', '/');
    while (initialPrefix.startsWith('/')) {
      initialPrefix = initialPrefix.substring(1);
    }
    if (initialPrefix.isNotEmpty && !initialPrefix.endsWith('/')) {
      initialPrefix = '$initialPrefix/';
    }
    final rootFolderKey = '$initialPrefix$baseDirName/';
    final initialBucket = bucket ?? widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;

    // Prevent concurrent duplicate or overlapping parent/child folder uploads, downloads, or deletes.
    if (_hasAnyOverlappingFolderTransfer(rootFolderKey)) {
      return (uploadedCount: 0, errorCount: 0);
    }

    _updateExplorerState(() {
      _scanningFolders.add(rootFolderKey);
      _activeUploadRootPrefixes.add(rootFolderKey);
    });
    try {
      if (mounted) {
        AppAccessibility.announce(
          context,
          context.l10n.scanningAndIndexingFolderAnnouncement(baseDirName),
        );
      }
      // Yield execution to allow the UI to immediately render the loading circle
      await Future<void>.delayed(const Duration(milliseconds: 60));

      if (!mounted || !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return (uploadedCount: 0, errorCount: 0);
      }

      final bool isTestEnv = isFlutterTestEnvironment();

      final scanArgs = DirectoryScanArgs(
        dirPath: dirPath,
        baseDirName: baseDirName,
        currentPrefix: initialPrefix,
      );

      DirectoryScanResult scanResult;
      try {
        if (isTestEnv || kIsWeb) {
          scanResult = scanDirectoryWorker(scanArgs);
        } else {
          try {
            scanResult = await compute(scanDirectoryWorker, scanArgs);
          } catch (isolateErr, st) {
            debugPrint(
              'Directory scan isolate error: $isolateErr\n$st; running direct scan',
            );
            logStderr(
              'Directory scan isolate error: $isolateErr\n$st; running direct scan',
            );
            scanResult = scanDirectoryWorker(scanArgs);
          }
        }
      } finally {
        if (_bucketSwitchGeneration == initialBucketGen &&
            widget.session.currentBucket() == initialBucket) {
          _scanningFolders.remove(rootFolderKey);
          if (mounted) {
            _updateExplorerState(() {});
          }
        }
      }

      if (!mounted || !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return (uploadedCount: 0, errorCount: 0);
      }

      final fileKeys = scanResult.fileKeys;
      final filePaths = scanResult.filePaths;
      final discoveredFolders = scanResult.discoveredFolders;
      final folderCountMap = scanResult.folderCountMap;

      final emptyFolderKeys = <String>[];
      final nonZeroFolders = <String>[];
      for (final folderKey in discoveredFolders) {
        if (!folderKey.startsWith(rootFolderKey)) continue;
        final totalCount = folderCountMap[folderKey] ?? 0;
        if (totalCount == 0) {
          emptyFolderKeys.add(folderKey);
        } else {
          nonZeroFolders.add(folderKey);
        }
      }

      final newFolderItems = <UploadingFolderItem>[];
      final folderItemMap = <String, UploadingFolderItem>{};
      final uploadL10n = context.l10n;

      // Register root folder item
      final rootItem = UploadingFolderItem(
        key: rootFolderKey,
        totalFiles: fileKeys.length,
        completedFiles: 0,
        progress: 0.0,
        status: uploadL10n.uploadingFolderConfirmingProgress(
          0,
          fileKeys.length,
        ),
      );
      newFolderItems.add(rootItem);
      folderItemMap[rootFolderKey] = rootItem;

      for (final folderKey in nonZeroFolders) {
        if (folderKey == rootFolderKey) continue;
        final totalCount = folderCountMap[folderKey] ?? 0;
        final item = UploadingFolderItem(
          key: folderKey,
          totalFiles: totalCount,
          completedFiles: 0,
          progress: 0.0,
          status: uploadL10n.uploadingFolderConfirmingProgress(0, totalCount),
        );
        folderItemMap[folderKey] = item;
        newFolderItems.add(item);
      }

      // Sort folders alphabetically so parent folders appear before nested subfolders
      newFolderItems.sort((a, b) => a.key.compareTo(b.key));

      // If completely empty directory (0 files anywhere)
      if (fileKeys.isEmpty) {
        final foldersToCreate = <String>{
          rootFolderKey,
          ...emptyFolderKeys,
        }.toList()..sort();
        int createdFolders = 0;
        int folderErrorCount = 0;
        Object? folderCreateError;
        for (final folderKey in foldersToCreate) {
          if (!mounted ||
              !_isSameBucketSession(initialBucket, initialBucketGen)) {
            break;
          }
          try {
            final created = await widget.session.createFolder(
              folderPath: folderKey,
              bucket: initialBucket,
            );
            if (created) {
              createdFolders++;
            }
          } catch (e) {
            folderCreateError = e;
            folderErrorCount++;
          }
        }
        if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
          _refreshLocalStateFromRust();
        }
        if (createdFolders == 0 && folderCreateError != null) {
          S3nomiErrorFormatter.throwPreservingStructuredError(
            folderCreateError,
          );
        }
        if (mounted &&
            _isSameBucketSession(initialBucket, initialBucketGen) &&
            folderErrorCount > 0) {
          final l10n = context.l10n;
          final messenger = ScaffoldMessenger.of(context);
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              key: const Key('snackbar_folder_upload_partial'),
              duration: const Duration(seconds: 45),
              backgroundColor: Colors.amber.shade900,
              content: SelectableText(
                l10n.partialFolderUploadWarningSnackbar(
                  createdFolders,
                  foldersToCreate.length,
                  folderErrorCount,
                  S3nomiErrorFormatter.format(folderCreateError, l10n),
                ),
                style: const TextStyle(color: Colors.white),
              ),
              action: SnackBarAction(
                label: l10n.dismissUpper,
                textColor: Colors.white,
                onPressed: () => messenger.hideCurrentSnackBar(),
              ),
            ),
          );
        }
        return (uploadedCount: createdFolders, errorCount: folderErrorCount);
      }

      // Immediately register active folders in UI before file uploads begin
      _updateExplorerState(() {
        _uploadingFolders.addAll(newFolderItems);
      });

      int uploadedCount = 0;
      int spooledCount = 0;
      int errorCount = 0;
      Object? lastError;
      int consecutiveErrors = 0;
      int lastUiUpdateMs = 0;
      int lastRustSyncMs = 0;
      final uploadedFileKeys = <String>{};

      void updateFolderProgress(String fileKey, String datamap) {
        if (datamap == 'spooled') {
          spooledCount++;
        }
        int updateSlash = fileKey.indexOf('/', initialPrefix.length);
        while (updateSlash != -1) {
          final prefix = fileKey.substring(0, updateSlash + 1);
          final item = folderItemMap[prefix];
          if (item != null) {
            item.completedFiles++;
            final processedFiles = item.completedFiles + item.failedFiles;
            item.progress = item.totalFiles > 0
                ? (processedFiles / item.totalFiles).clamp(0.0, 1.0)
                : 1.0;
            item.latestDatamap = datamap;
            item.isErrorStatus = false;
            item.hasCustomStatus = false;
            final l10n = mounted ? context.l10n : uploadL10n;
            item.status = l10n.uploadingFolderConfirmingProgress(
              item.completedFiles,
              item.totalFiles,
            );

            // If a non-root subfolder processed all its files, remove it from active uploading
            if (item.key != rootFolderKey &&
                processedFiles >= item.totalFiles) {
              _uploadingFolders.remove(item);
              folderItemMap.remove(prefix);
            }
          }
          updateSlash = fileKey.indexOf('/', updateSlash + 1);
        }
      }

      void updateFolderStatus(
        String fileKey,
        String status, {
        bool isError = false,
      }) {
        int statusSlash = fileKey.indexOf('/', initialPrefix.length);
        while (statusSlash != -1) {
          final prefix = fileKey.substring(0, statusSlash + 1);
          final item = folderItemMap[prefix];
          if (item != null) {
            item.status = status;
            item.isErrorStatus = isError;
            if (isError) {
              item.failedFiles++;
              final processedFiles = item.completedFiles + item.failedFiles;
              item.progress = item.totalFiles > 0
                  ? (processedFiles / item.totalFiles).clamp(0.0, 1.0)
                  : 1.0;
              if (item.key != rootFolderKey &&
                  processedFiles >= item.totalFiles) {
                _uploadingFolders.remove(item);
                folderItemMap.remove(prefix);
              }
            }
          }
          statusSlash = fileKey.indexOf('/', statusSlash + 1);
        }
      }

      ObjectMetadata parseWorkerSuccessMap(Map msg) {
        final fileKey = msg['key'] as String;
        final datamap = msg['dataMap'] as String? ?? 'spooled';
        final meta = ObjectMetadata(
          key: fileKey,
          sizeBytes: BigInt.from(msg['sizeBytes'] as int),
          lastModifiedEpochMs: toPlatformInt64(
            (msg['lastModifiedEpochMs'] as num).toInt(),
          ),
          dataMap: datamap,
          batchOffset: BigInt.from(msg['batchOffset'] as int),
          fileLength: BigInt.from(msg['fileLength'] as int),
        );
        if (uploadedFileKeys.add(fileKey)) {
          uploadedCount++;
          updateFolderProgress(fileKey, datamap);
        }
        return meta;
      }

      Timer? trailingUiTimer;
      Timer? trailingRustSyncTimer;

      void flushUiUpdate({bool syncRust = false}) {
        trailingUiTimer?.cancel();
        trailingUiTimer = null;
        lastUiUpdateMs = DateTime.now().millisecondsSinceEpoch;
        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        if (syncRust) {
          trailingRustSyncTimer?.cancel();
          trailingRustSyncTimer = null;
          lastRustSyncMs = lastUiUpdateMs;
          _refreshLocalStateFromRust();
        } else {
          _updateExplorerState(() {});
        }
      }

      void scheduleThrottledUiUpdate({bool includeRustSync = false}) {
        final now = DateTime.now().millisecondsSinceEpoch;
        final uiElapsed = now - lastUiUpdateMs;
        final rustElapsed = now - lastRustSyncMs;

        if (includeRustSync) {
          if (rustElapsed >= 1000) {
            flushUiUpdate(syncRust: true);
            return;
          }
          trailingRustSyncTimer ??= Timer(
            Duration(milliseconds: (1000 - rustElapsed).clamp(1, 1000)),
            () {
              trailingRustSyncTimer = null;
              if (mounted &&
                  _isSameBucketSession(initialBucket, initialBucketGen)) {
                lastRustSyncMs = DateTime.now().millisecondsSinceEpoch;
                lastUiUpdateMs = lastRustSyncMs;
                trailingUiTimer?.cancel();
                trailingUiTimer = null;
                _refreshLocalStateFromRust();
              }
            },
          );
        }

        if (uiElapsed >= 100) {
          flushUiUpdate(syncRust: false);
        } else {
          trailingUiTimer ??= Timer(
            Duration(milliseconds: (100 - uiElapsed).clamp(1, 100)),
            () {
              trailingUiTimer = null;
              if (mounted &&
                  _isSameBucketSession(initialBucket, initialBucketGen)) {
                lastUiUpdateMs = DateTime.now().millisecondsSinceEpoch;
                _updateExplorerState(() {});
              }
            },
          );
        }
      }

      if (widget.session.isVaultCanaryEnforcementActive() &&
          initialBucket.trim().isNotEmpty) {
        await widget.session.verifyBucketVault(
          bucket: initialBucket,
          createCanaryIfEmpty: true,
        );
        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return (uploadedCount: 0, errorCount: 0);
        }
      }

      try {
        bool isolateRan = false;
        final poolRunner =
            widget.directoryUploadPoolRunner ??
            (!isTestEnv ? runDirectoryUploadIsolatePool : null);
        if (poolRunner != null) {
          final cfg = widget.session.getConfig();
          Uint8List? derivedVaultKey;
          if (widget.session.hasVaultKey()) {
            final rawKey = widget.session.hasCachedVaultKey()
                ? widget.session.deriveVaultKey()
                : await widget.session.warmVaultKey();
            derivedVaultKey = Uint8List.fromList(rawKey);
            rawKey.fillRange(0, rawKey.length, 0);
          }
          try {
            isolateRan = await poolRunner(
              config: cfg,
              bucket: initialBucket,
              derivedVaultKey: derivedVaultKey,
              filePaths: filePaths,
              fileKeys: fileKeys,
              emptyFolderKeys: emptyFolderKeys,
              isFastMode: _fastMode,
              maxUploadWorkers: _effectiveMaxUploadWorkers,
              registerCancel: _activeTransferCancels.add,
              unregisterCancel: _activeTransferCancels.remove,
              shouldAbort: () {
                final abort = !_isSameBucketSession(
                  initialBucket,
                  initialBucketGen,
                );
                if (abort) {
                  widget.session.cancelActiveTransfers();
                }
                return abort;
              },
              onMessage: (msg, shutdownAll, decrementAndCheckDone) {
                final type = msg['type'];
                if (type == 'starting') {
                  final fileKey = msg['key'] as String;
                  final fileName = msg['fileName'] as String;
                  final fileSize = msg['fileSize'] as int? ?? 0;
                  final sizeStr = fileSize > 0
                      ? ' (${formatBytes(bytes: BigInt.from(fileSize))})'
                      : '';
                  int statusSlash = fileKey.indexOf('/', initialPrefix.length);
                  while (statusSlash != -1) {
                    final prefix = fileKey.substring(0, statusSlash + 1);
                    final item = folderItemMap[prefix];
                    if (item != null) {
                      final l10n = mounted ? context.l10n : uploadL10n;
                      item.currentFileName = '$fileName$sizeStr';
                      if (!item.isErrorStatus) {
                        item.status = l10n.uploadingFolderFileProgress(
                          '$fileName$sizeStr',
                          item.completedFiles,
                          item.totalFiles,
                        );
                      }
                    }
                    statusSlash = fileKey.indexOf('/', statusSlash + 1);
                  }
                  scheduleThrottledUiUpdate(includeRustSync: false);
                } else if (type == 'success') {
                  final meta = parseWorkerSuccessMap(msg);
                  widget.session.addObjectsBatch(
                    items: [meta],
                    bucket: initialBucket,
                  );
                  scheduleThrottledUiUpdate(includeRustSync: true);
                } else if (type == 'batch_success') {
                  final items = msg['items'];
                  if (items is List) {
                    final batch = <ObjectMetadata>[];
                    for (final item in items) {
                      if (item is Map) {
                        batch.add(parseWorkerSuccessMap(item));
                      }
                    }
                    if (batch.isNotEmpty) {
                      widget.session.addObjectsBatch(
                        items: batch,
                        bucket: initialBucket,
                      );
                    }
                  }
                  scheduleThrottledUiUpdate(includeRustSync: true);
                } else if (type == 'file_error') {
                  final fileKey = msg['key'] as String;
                  final fileName = msg['fileName'] as String;
                  final errStr = msg['error'] as String;
                  final errCode = S3nomiErrorFormatter.tryParseCodeName(
                    msg['errorCode'] as String?,
                  );
                  lastError = errCode != null
                      ? S3nomiError(code: errCode, message: errStr)
                      : errStr;
                  errorCount++;
                  final l10n = mounted ? context.l10n : uploadL10n;
                  updateFolderStatus(
                    fileKey,
                    l10n.uploadingFolderFileError(
                      fileName,
                      S3nomiErrorFormatter.format(
                        errStr,
                        l10n,
                        errorCode: errCode,
                      ),
                    ),
                    isError: true,
                  );
                  scheduleThrottledUiUpdate(includeRustSync: false);
                } else if (type == 'done') {
                  if (msg['lastError'] != null) {
                    final doneErrStr = '${msg['lastError']}';
                    final doneCode = S3nomiErrorFormatter.tryParseCodeName(
                      msg['lastErrorCode'] as String?,
                    );
                    lastError = doneCode != null
                        ? S3nomiError(code: doneCode, message: doneErrStr)
                        : doneErrStr;
                  }
                  final createdEmpty = msg['createdEmptyFolders'];
                  if (createdEmpty is List && createdEmpty.isNotEmpty) {
                    final existingKeys = widget.session
                        .listObjects(bucket: initialBucket)
                        .map((o) => o.key)
                        .toSet();
                    final emptyBatch = <ObjectMetadata>[];
                    for (final entry in createdEmpty) {
                      if (entry is Map) {
                        final folderKey = entry['key'] as String;
                        if (existingKeys.add(folderKey)) {
                          emptyBatch.add(
                            ObjectMetadata(
                              key: folderKey,
                              sizeBytes: BigInt.from(
                                (entry['sizeBytes'] as int?) ?? 0,
                              ),
                              lastModifiedEpochMs: toPlatformInt64(
                                ((entry['lastModifiedEpochMs'] as num?) ?? 0)
                                    .toInt(),
                              ),
                              dataMap:
                                  (entry['dataMap'] as String?) ?? 'spooled',
                              batchOffset: BigInt.from(
                                (entry['batchOffset'] as int?) ?? 0,
                              ),
                              fileLength: BigInt.from(
                                (entry['fileLength'] as int?) ?? 0,
                              ),
                            ),
                          );
                        }
                      }
                    }
                    if (emptyBatch.isNotEmpty) {
                      widget.session.addObjectsBatch(
                        items: emptyBatch,
                        bucket: initialBucket,
                      );
                    }
                  }
                  flushUiUpdate(syncRust: true);
                  if (decrementAndCheckDone()) {
                    shutdownAll();
                  }
                } else if (type == 'fatal_error') {
                  final fatalCode = S3nomiErrorFormatter.tryParseCodeName(
                    msg['errorCode'] as String?,
                  );
                  final fatalStr = S3nomiErrorFormatter.cleanMessage(
                    msg['error'],
                  ).split('\n').first.trim();
                  lastError = fatalCode != null
                      ? S3nomiError(code: fatalCode, message: fatalStr)
                      : fatalStr;
                  errorCount++;
                  flushUiUpdate(syncRust: true);
                  if (decrementAndCheckDone()) {
                    shutdownAll();
                  }
                }
              },
            );
          } finally {
            derivedVaultKey?.fillRange(0, derivedVaultKey.length, 0);
          }
        }

        if (!isolateRan) {
          // Fallback for Flutter widget test environments (FakeAsync)
          for (int i = 0; i < fileKeys.length; i++) {
            if (!mounted ||
                !_isSameBucketSession(initialBucket, initialBucketGen)) {
              break;
            }
            final filePath = filePaths[i];
            final fileKey = fileKeys[i];
            if (uploadedFileKeys.contains(fileKey)) continue;
            final fileName = fileKey.substring(fileKey.lastIndexOf('/') + 1);
            final int fileSize = localFileLengthSync(filePath);
            final sizeStr = fileSize > 0
                ? ' (${formatBytes(bytes: BigInt.from(fileSize))})'
                : '';

            int statusSlash = fileKey.indexOf('/', initialPrefix.length);
            while (statusSlash != -1) {
              final prefix = fileKey.substring(0, statusSlash + 1);
              final item = folderItemMap[prefix];
              if (item != null) {
                final l10n = mounted ? context.l10n : uploadL10n;
                item.currentFileName = '$fileName$sizeStr';
                if (!item.isErrorStatus) {
                  item.status = l10n.uploadingFolderFileProgress(
                    '$fileName$sizeStr',
                    item.completedFiles,
                    item.totalFiles,
                  );
                }
              }
              statusSlash = fileKey.indexOf('/', statusSlash + 1);
            }

            await Future<void>.delayed(Duration.zero);
            if (!mounted ||
                !_isSameBucketSession(initialBucket, initialBucketGen)) {
              break;
            }

            try {
              final meta = await _uploadFile(
                fileKey,
                filePath,
                isSync: !_fastMode,
                bucket: initialBucket,
              );
              if (!mounted ||
                  !_isSameBucketSession(initialBucket, initialBucketGen)) {
                break;
              }
              uploadedFileKeys.add(fileKey);
              uploadedCount++;
              consecutiveErrors = 0;

              final datamap = meta.dataMap.isNotEmpty
                  ? meta.dataMap
                  : 'spooled';
              updateFolderProgress(fileKey, datamap);

              final isDirectChild = _isDirectChildFile(fileKey, _currentPrefix);
              final now = DateTime.now().millisecondsSinceEpoch;
              if (isDirectChild ||
                  (now - lastUiUpdateMs >= 80) ||
                  i == fileKeys.length - 1) {
                lastUiUpdateMs = now;
                if (mounted) {
                  _updateExplorerState(() {});
                  _refreshLocalStateFromRust();
                }
              }
            } catch (e) {
              lastError = e;
              errorCount++;
              consecutiveErrors++;
              final l10n = mounted ? context.l10n : uploadL10n;
              updateFolderStatus(
                fileKey,
                l10n.uploadingFolderFileError(
                  fileName,
                  S3nomiErrorFormatter.format(e, l10n),
                ),
                isError: true,
              );
              if (mounted) _updateExplorerState(() {});

              if (consecutiveErrors >= 50) {
                break;
              }
            }
          }

          if (mounted &&
              _isSameBucketSession(initialBucket, initialBucketGen)) {
            for (final emptyKey in emptyFolderKeys) {
              if (!mounted ||
                  !_isSameBucketSession(initialBucket, initialBucketGen)) {
                break;
              }
              try {
                await widget.session.createFolder(
                  folderPath: emptyKey,
                  bucket: initialBucket,
                );
              } catch (e) {
                lastError = e;
                errorCount++;
              }
            }
          }
        }

        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return (uploadedCount: uploadedCount, errorCount: errorCount);
        }

        if (uploadedCount == 0 && lastError != null) {
          S3nomiErrorFormatter.throwPreservingStructuredError(lastError);
        }

        final rootItem = _uploadingFolders.firstWhere(
          (u) => u.key == rootFolderKey,
          orElse: () => UploadingFolderItem(
            key: rootFolderKey,
            status: mounted
                ? context.l10n.synchronizingWithAutonomiStatus
                : uploadL10n.synchronizingWithAutonomiStatus,
          ),
        );
        if (mounted) {
          final l10n = context.l10n;
          _updateExplorerState(() {
            rootItem.progress = 1.0;
            rootItem.isErrorStatus = false;
            rootItem.hasCustomStatus = true;
            rootItem.status = (_fastMode || spooledCount > 0)
                ? l10n.uploadedFilesToDiskStatus(uploadedCount)
                : l10n.uploadedFilesIntoFolderStatus(
                    uploadedCount,
                    baseDirName,
                  );
          });
        }
        await Future.delayed(const Duration(milliseconds: 150));

        if (mounted &&
            _isSameBucketSession(initialBucket, initialBucketGen) &&
            errorCount > 0) {
          final l10n = context.l10n;
          final messenger = ScaffoldMessenger.of(context);
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              key: const Key('snackbar_folder_upload_partial'),
              duration: const Duration(seconds: 45),
              backgroundColor: Colors.amber.shade900,
              content: SelectableText(
                l10n.partialFolderUploadWarningSnackbar(
                  uploadedCount,
                  fileKeys.length,
                  errorCount,
                  S3nomiErrorFormatter.format(lastError, l10n),
                ),
                style: const TextStyle(color: Colors.white),
              ),
              action: SnackBarAction(
                label: l10n.dismissUpper,
                textColor: Colors.white,
                onPressed: () => messenger.hideCurrentSnackBar(),
              ),
            ),
          );
        }
      } finally {
        trailingUiTimer?.cancel();
        trailingRustSyncTimer?.cancel();
        if (mounted) {
          _updateExplorerState(() {
            for (final item in newFolderItems) {
              _uploadingFolders.remove(item);
            }
          });
          if (mounted &&
              _isSameBucketSession(initialBucket, initialBucketGen)) {
            if (syncGatewayOnComplete) {
              unawaited(_loadStateFromRust(syncGateway: true));
            } else {
              _refreshLocalStateFromRust();
            }
          }
        }
      }

      return (uploadedCount: uploadedCount, errorCount: errorCount);
    } finally {
      if (_bucketSwitchGeneration == initialBucketGen &&
          widget.session.currentBucket() == initialBucket) {
        _scanningFolders.remove(rootFolderKey);
        _activeUploadRootPrefixes.remove(rootFolderKey);
      }
    }
  }

  Future<void> _pickAndUploadFilesOnWeb({
    required String initialBucket,
    required int initialBucketGen,
    required String initialPrefix,
  }) async {
    try {
      final webFiles = await pickFilesForUploadOnWeb(allowMultiple: true);
      if (webFiles == null ||
          webFiles.isEmpty ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }

      int count = 0;
      for (final file in webFiles) {
        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          break;
        }
        final targetKey = '$initialPrefix${file.relPath}';
        await streamUploadSlicesOnWeb(
          session: widget.session,
          getLength: file.getLength,
          openRead: file.openRead,
          key: targetKey,
          isSync: !_fastMode,
          bucket: initialBucket,
          shouldAbort: () =>
              !mounted ||
              !_isSameBucketSession(initialBucket, initialBucketGen),
        );
        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          break;
        }
        count++;
        _refreshLocalStateFromRust();
      }

      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        unawaited(_loadStateFromRust(syncGateway: true));
        if (count > 0) {
          final l10n = context.l10n;
          final targetPrefixLabel = initialPrefix.isEmpty
              ? l10n.rootCrumbLabel
              : initialPrefix;
          final messenger = ScaffoldMessenger.of(context);
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              content: Text(
                l10n.uploadedFilesIntoPrefixSnackbar(count, targetPrefixLabel),
              ),
              backgroundColor: Colors.green,
            ),
          );
          AppAccessibility.announce(
            context,
            l10n.uploadedFilesIntoCurrentDirAnnouncement(count),
          );
        }
      }
    } catch (e, st) {
      debugPrint('File picker upload error: $e\n$st');
      logStderr('File picker upload error: $e\n$st');
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: SelectableText(
              l10n.filePickerUploadErrorSnackbar(
                S3nomiErrorFormatter.format(e, l10n),
              ),
            ),
            backgroundColor: Colors.red.shade800,
            duration: const Duration(seconds: 45),
            action: SnackBarAction(
              label: l10n.dismissUpper,
              textColor: Colors.white,
              onPressed: () => messenger.hideCurrentSnackBar(),
            ),
          ),
        );
      }
    }
  }

  Future<void> _pickFiles() async {
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;
    final initialPrefix = _currentPrefix;
    if (kIsWeb) {
      await _pickAndUploadFilesOnWeb(
        initialBucket: initialBucket,
        initialBucketGen: initialBucketGen,
        initialPrefix: initialPrefix,
      );
      return;
    }
    List<String?> pickedAndroidPaths = const <String?>[];
    try {
      final files = await FilePicker.pickFiles();
      if (files.isEmpty ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        if (files.isNotEmpty) {
          final paths = files.map((f) => f.path).toList(growable: false);
          await AndroidSafBridge.wipeAndClearAndroidPickedFiles(paths);
          await AppleStorageBridge.wipeAndClearIOSPickedFiles(paths);
        }
        return;
      }
      pickedAndroidPaths = files.map((f) => f.path).toList(growable: false);

      int count = 0;
      for (final file in files) {
        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          break;
        }
        final targetKey = '$initialPrefix${file.name}';
        try {
          if (!kIsWeb && file.path != null && file.path!.isNotEmpty) {
            await _uploadFile(
              targetKey,
              file.path!,
              isSync: !_fastMode,
              bucket: initialBucket,
            );
          } else if (kIsWeb) {
            await streamUploadSlicesOnWeb(
              session: widget.session,
              getLength: file.xFile.length,
              openRead: file.xFile.openRead,
              key: targetKey,
              isSync: !_fastMode,
              bucket: initialBucket,
              shouldAbort: () =>
                  !mounted ||
                  !_isSameBucketSession(initialBucket, initialBucketGen),
            );
          } else {
            final bytes = await file.xFile.readAsBytes();
            try {
              if (!mounted ||
                  !_isSameBucketSession(initialBucket, initialBucketGen)) {
                break;
              }
              await _uploadBytes(
                targetKey,
                bytes,
                isSync: !_fastMode,
                bucket: initialBucket,
              );
            } finally {
              bytes.fillRange(0, bytes.length, 0);
            }
          }
        } finally {
          if (AndroidSafBridge.isAndroidPlatform &&
              file.path != null &&
              file.path!.replaceAll('\\', '/').contains('/file_picker/')) {
            scrubAndDeleteLocalTempFileSync(file.path!);
          }
          if (AppleStorageBridge.isIOSPlatform &&
              file.path != null &&
              file.path!
                  .replaceAll('\\', '/')
                  .contains('/flutter_file_picker/')) {
            scrubAndDeleteLocalTempFileSync(file.path!);
          }
        }
        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          break;
        }
        count++;
        _refreshLocalStateFromRust();
      }

      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        unawaited(_loadStateFromRust(syncGateway: true));
        if (count > 0) {
          final l10n = context.l10n;
          final targetPrefixLabel = initialPrefix.isEmpty
              ? l10n.rootCrumbLabel
              : initialPrefix;
          final messenger = ScaffoldMessenger.of(context);
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              content: Text(
                l10n.uploadedFilesIntoPrefixSnackbar(count, targetPrefixLabel),
              ),
              backgroundColor: Colors.green,
            ),
          );
          AppAccessibility.announce(
            context,
            l10n.uploadedFilesIntoCurrentDirAnnouncement(count),
          );
        }
      }
    } catch (e, st) {
      debugPrint('File picker upload error: $e\n$st');
      logStderr('File picker upload error: $e\n$st');
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: SelectableText(
              l10n.filePickerUploadErrorSnackbar(
                S3nomiErrorFormatter.format(e, l10n),
              ),
            ),
            backgroundColor: Colors.red.shade800,
            duration: const Duration(seconds: 45),
            action: SnackBarAction(
              label: l10n.dismissUpper,
              textColor: Colors.white,
              onPressed: () => messenger.hideCurrentSnackBar(),
            ),
          ),
        );
      }
    } finally {
      await AndroidSafBridge.wipeAndClearAndroidPickedFiles(pickedAndroidPaths);
      await AppleStorageBridge.wipeAndClearIOSPickedFiles(pickedAndroidPaths);
    }
  }

  Future<void> _pickFolder() async {
    if (AndroidSafBridge.isAndroidPlatform && widget.onPickDirectory == null) {
      await _pickAndUploadFolderOnAndroidSaf();
      return;
    }
    if (kIsWeb && widget.onPickDirectory == null) {
      await _pickAndUploadFolderOnWeb();
      return;
    }
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;
    final initialPrefix = _currentPrefix;
    AppleSecurityScopedDirectory? iosScopedDir;
    try {
      final String? selectedDirectory;
      if (widget.onPickDirectory != null) {
        selectedDirectory = await widget.onPickDirectory!();
      } else if (AppleStorageBridge.isIOSPlatform) {
        iosScopedDir = await AppleStorageBridge.pickSecurityScopedDirectory();
        selectedDirectory = iosScopedDir?.path;
      } else {
        selectedDirectory = await FilePicker.getDirectoryPath();
      }
      if (selectedDirectory == null ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }

      if (!await localDirectoryExists(selectedDirectory) ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }

      final baseDirName =
          (iosScopedDir != null && iosScopedDir.displayName.trim().isNotEmpty)
          ? iosScopedDir.displayName.trim()
          : localDirectoryLeafName(selectedDirectory, fallback: 'folder');
      final result = await _uploadDirectoryRecursive(
        selectedDirectory,
        baseDirName,
        bucket: initialBucket,
        prefix: initialPrefix,
        syncGatewayOnComplete: false,
      );
      final count = result.uploadedCount;

      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        unawaited(_loadStateFromRust(syncGateway: true));
        if (count > 0) {
          final l10n = context.l10n;
          final targetPrefixLabel = initialPrefix.isEmpty
              ? l10n.rootCrumbLabel
              : initialPrefix;
          if (result.errorCount == 0) {
            final messenger = ScaffoldMessenger.of(context);
            messenger.hideCurrentSnackBar();
            messenger.showSnackBar(
              SnackBar(
                content: Text(
                  l10n.uploadedFolderIntoPrefixSnackbar(
                    baseDirName,
                    count,
                    targetPrefixLabel,
                  ),
                ),
                backgroundColor: Colors.green,
              ),
            );
          }
          AppAccessibility.announce(
            context,
            l10n.uploadedFolderAnnouncement(baseDirName, count),
          );
        }
      }
    } catch (e, st) {
      debugPrint('Folder picker upload error: $e\n$st');
      logStderr('Folder picker upload error: $e\n$st');
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, l10n);
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: SelectableText(
              l10n.folderPickerUploadErrorSnackbar(cleanErr),
            ),
            backgroundColor: Colors.red.shade800,
            duration: const Duration(seconds: 45),
            action: SnackBarAction(
              label: l10n.dismissUpper,
              textColor: Colors.white,
              onPressed: () => messenger.hideCurrentSnackBar(),
            ),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.folderPickerUploadErrorSnackbar(cleanErr),
        );
      }
    } finally {
      await iosScopedDir?.release();
    }
  }

  void _openUploadPickerMenu() {
    final l10n = context.l10n;
    _lastTriggerFocusNode = _fabUploadFocusNode;
    final title = l10n.uploadPickerTitle(
      _currentPrefix.isEmpty
          ? _selectedBucket
          : '$_selectedBucket/$_currentPrefix',
    );
    bool openingSubDialog = false;

    if (_isCupertino) {
      unawaited(
        cupertino
            .showCupertinoModalPopup(
              context: context,
              builder: (ctx) => cupertino.CupertinoActionSheet(
                key: const Key('sheet_upload_picker'),
                title: Text(
                  title,
                  style: const TextStyle(
                    fontFamily: '.SF Pro Text',
                    fontWeight: FontWeight.bold,
                  ),
                ),
                message: Text(l10n.uploadPickerMessage),
                actions: [
                  cupertino.CupertinoActionSheetAction(
                    key: const Key('btn_pick_files'),
                    onPressed: () {
                      Navigator.of(ctx).pop();
                      unawaited(_pickFiles());
                    },
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        const Icon(
                          cupertino.CupertinoIcons.doc,
                          size: 20,
                          color: cupertino.CupertinoColors.activeBlue,
                        ),
                        const SizedBox(width: 8),
                        Flexible(
                          child: Text(
                            l10n.uploadFilesOptionTitle,
                            textAlign: TextAlign.center,
                          ),
                        ),
                      ],
                    ),
                  ),
                  cupertino.CupertinoActionSheetAction(
                    key: const Key('btn_pick_folder'),
                    onPressed: () {
                      Navigator.of(ctx).pop();
                      unawaited(_pickFolder());
                    },
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        const Icon(
                          cupertino.CupertinoIcons.folder,
                          size: 20,
                          color: cupertino.CupertinoColors.systemYellow,
                        ),
                        const SizedBox(width: 8),
                        Flexible(
                          child: Text(
                            l10n.uploadFolderOptionTitle,
                            textAlign: TextAlign.center,
                          ),
                        ),
                      ],
                    ),
                  ),
                  cupertino.CupertinoActionSheetAction(
                    key: const Key('btn_open_custom_payload'),
                    onPressed: () {
                      openingSubDialog = true;
                      Navigator.of(ctx).pop();
                      _showUploadDialog();
                    },
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        const Icon(
                          cupertino.CupertinoIcons.shield,
                          size: 20,
                          color: cupertino.CupertinoColors.systemTeal,
                        ),
                        const SizedBox(width: 8),
                        Flexible(
                          child: Text(
                            l10n.payloadStudioOptionTitle,
                            textAlign: TextAlign.center,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
                cancelButton: cupertino.CupertinoActionSheetAction(
                  isDestructiveAction: true,
                  onPressed: () => Navigator.of(ctx).pop(),
                  child: Text(l10n.cancelButton),
                ),
              ),
            )
            .whenComplete(() {
              if (!openingSubDialog && mounted) {
                AppAccessibility.restoreFocus(
                  _fabUploadFocusNode,
                  _explorerFocusNode,
                );
              }
            }),
      );
      return;
    }

    if (_isFluent) {
      unawaited(
        fluent
            .showDialog(
              context: context,
              builder: (ctx) => fluent.ContentDialog(
                key: const Key('sheet_upload_picker'),
                title: Text(
                  title,
                  style: const TextStyle(
                    fontFamily: 'Segoe UI',
                    fontWeight: FontWeight.bold,
                  ),
                ),
                content: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    fluent.ListTile(
                      key: const Key('btn_pick_files'),
                      leading: const Icon(
                        fluent.FluentIcons.page,
                        color: Colors.blueAccent,
                      ),
                      title: Text(l10n.uploadFilesOptionTitle),
                      subtitle: Text(l10n.uploadFilesOptionSubtitle),
                      onPressed: () {
                        Navigator.of(ctx).pop();
                        unawaited(_pickFiles());
                      },
                    ),
                    fluent.ListTile(
                      key: const Key('btn_pick_folder'),
                      leading: const Icon(
                        fluent.FluentIcons.folder,
                        color: Colors.amber,
                      ),
                      title: Text(l10n.uploadFolderOptionTitle),
                      subtitle: Text(l10n.uploadFolderOptionSubtitle),
                      onPressed: () {
                        Navigator.of(ctx).pop();
                        unawaited(_pickFolder());
                      },
                    ),
                    fluent.ListTile(
                      key: const Key('btn_open_custom_payload'),
                      leading: const Icon(
                        fluent.FluentIcons.security_group,
                        color: Colors.teal,
                      ),
                      title: Text(l10n.payloadStudioOptionTitle),
                      subtitle: Text(l10n.payloadStudioOptionSubtitle),
                      onPressed: () {
                        openingSubDialog = true;
                        Navigator.of(ctx).pop();
                        _showUploadDialog();
                      },
                    ),
                  ],
                ),
                actions: [
                  fluent.Button(
                    onPressed: () => Navigator.of(ctx).pop(),
                    child: Text(l10n.cancelButton),
                  ),
                ],
              ),
            )
            .whenComplete(() {
              if (!openingSubDialog && mounted) {
                AppAccessibility.restoreFocus(
                  _fabUploadFocusNode,
                  _explorerFocusNode,
                );
              }
            }),
      );
      return;
    }

    unawaited(
      showModalBottomSheet(
        context: context,
        shape: const RoundedRectangleBorder(
          borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
        ),
        builder: (ctx) => SafeArea(
          child: Wrap(
            key: const Key('sheet_upload_picker'),
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
                child: Text(
                  title,
                  style: const TextStyle(
                    fontWeight: FontWeight.bold,
                    fontSize: 16,
                  ),
                ),
              ),
              const Divider(),
              ListTile(
                key: const Key('btn_pick_files'),
                leading: const Icon(
                  Icons.upload_file,
                  color: Colors.blueAccent,
                ),
                title: Text(l10n.uploadFilesOptionTitle),
                subtitle: Text(l10n.uploadFilesOptionSubtitle),
                onTap: () {
                  Navigator.of(ctx).pop();
                  unawaited(_pickFiles());
                },
              ),
              ListTile(
                key: const Key('btn_pick_folder'),
                leading: const Icon(
                  Icons.drive_folder_upload,
                  color: Colors.amber,
                ),
                title: Text(l10n.uploadFolderOptionTitle),
                subtitle: Text(l10n.uploadFolderOptionSubtitle),
                onTap: () {
                  Navigator.of(ctx).pop();
                  unawaited(_pickFolder());
                },
              ),
              ListTile(
                key: const Key('btn_open_custom_payload'),
                leading: const Icon(Icons.security, color: Colors.teal),
                title: Text(l10n.payloadStudioOptionTitle),
                subtitle: Text(l10n.payloadStudioOptionSubtitle),
                onTap: () {
                  openingSubDialog = true;
                  Navigator.of(ctx).pop();
                  _showUploadDialog();
                },
              ),
            ],
          ),
        ),
      ).whenComplete(() {
        if (!openingSubDialog && mounted) {
          AppAccessibility.restoreFocus(
            _fabUploadFocusNode,
            _explorerFocusNode,
          );
        }
      }),
    );
  }

  Future<void> _downloadObject(String key) async {
    final cleanKey = key.replaceAll(RegExp(r'^/+'), '');
    if (cleanKey.isEmpty) return;
    if (_hasAnyActiveObjectTransfer(cleanKey)) {
      return;
    }
    _inFlightObjectDownloadKeys.add(cleanKey);
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;
    try {
      final String savedPath;
      if (kIsWeb) {
        final leafName = cleanKey.contains('/')
            ? cleanKey.substring(cleanKey.lastIndexOf('/') + 1)
            : cleanKey;
        final webSaved = await streamDownloadObjectOnWeb(
          session: widget.session,
          key: key,
          targetPathOrName: leafName,
          bucket: initialBucket,
          allowFilePicker: true,
        );
        if (webSaved == null) {
          return;
        }
        savedPath = webSaved;
      } else if (AndroidSafBridge.isAndroidPlatform) {
        final leafName = cleanKey.contains('/')
            ? cleanKey.substring(cleanKey.lastIndexOf('/') + 1)
            : cleanKey;
        final androidSaved =
            await AndroidSafBridge.streamDownloadObjectOnAndroid(
              session: widget.session,
              key: key,
              suggestedFileName: leafName,
              bucket: initialBucket,
            );
        if (androidSaved == null) {
          return;
        }
        savedPath = androidSaved;
      } else if (AppleStorageBridge.isIOSPlatform) {
        final leafName = cleanKey.contains('/')
            ? cleanKey.substring(cleanKey.lastIndexOf('/') + 1)
            : cleanKey;
        final iosSaved = await AppleStorageBridge.streamDownloadObjectOnIOS(
          session: widget.session,
          key: key,
          suggestedFileName: leafName,
          bucket: initialBucket,
        );
        if (iosSaved == null) {
          return;
        }
        savedPath = iosSaved;
      } else {
        savedPath = await widget.session.downloadObjectToDownloadsFolder(
          key: key,
          bucket: initialBucket,
        );
      }
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_success'),
            content: Text(l10n.downloadedObjectSnackbar(key, savedPath)),
            backgroundColor: Colors.teal,
            duration: const Duration(seconds: 4),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadedObjectAnnouncement(key, savedPath),
        );
      }
    } catch (e) {
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, l10n);
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_failed'),
            content: Text(l10n.downloadFailedSnackbar(cleanErr)),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadFailedForObjectAnnouncement(key, cleanErr),
        );
      }
    } finally {
      if (_bucketSwitchGeneration == initialBucketGen &&
          widget.session.currentBucket() == initialBucket) {
        _inFlightObjectDownloadKeys.remove(cleanKey);
      }
    }
  }

  Future<void> _downloadFolder(String folderPrefix) async {
    if (AndroidSafBridge.isAndroidPlatform && widget.onPickDirectory == null) {
      await _downloadFolderOnAndroidSaf(folderPrefix);
      return;
    }
    if (kIsWeb && widget.onPickDirectory == null) {
      await _downloadFolderOnWeb(folderPrefix);
      return;
    }
    final cleanPrefix = folderPrefix.replaceAll(RegExp(r'^/+'), '');
    final normalizedPrefix = cleanPrefix.endsWith('/')
        ? cleanPrefix
        : '$cleanPrefix/';
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;

    // Prevent concurrent duplicate or overlapping parent/child folder transfers.
    if (_hasOverlappingDownload(normalizedPrefix) ||
        _hasOverlappingDelete(normalizedPrefix) ||
        _hasOverlappingUpload(normalizedPrefix) ||
        _inFlightObjectDeleteKeys.any(
          (k) => doesKeyFallUnderPrefix(k, normalizedPrefix),
        )) {
      return;
    }
    _inFlightDownloadKeys.add(normalizedPrefix);

    DownloadingFolderItem? downloadItem;
    String? reservedTargetDir;
    VoidCallback? cancelDownload;
    AppleSecurityScopedDirectory? iosScopedDir;
    try {
      final String? selectedDirectory;
      if (widget.onPickDirectory != null) {
        selectedDirectory = await widget.onPickDirectory!();
      } else if (kIsWeb) {
        selectedDirectory = 'Downloads';
      } else if (AppleStorageBridge.isIOSPlatform) {
        iosScopedDir = await AppleStorageBridge.pickSecurityScopedDirectory();
        selectedDirectory = iosScopedDir?.path;
      } else {
        selectedDirectory = await FilePicker.getDirectoryPath();
      }
      if (!mounted ||
          selectedDirectory == null ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }

      final isWindowsTarget = defaultTargetPlatform == TargetPlatform.windows;
      final segments = normalizedPrefix
          .split('/')
          .where((s) => s.trim().isNotEmpty)
          .toList();
      final rawFolderDirName = segments.isNotEmpty
          ? segments.last.trim()
          : 'downloaded_folder';
      final sanitizedFolderDir = isWindowsTarget
          ? sanitizeDownloadPathForOs(
              relPath: rawFolderDirName,
              osName: defaultTargetPlatform.name,
            )
          : rawFolderDirName;
      final folderDirName = sanitizedFolderDir.isNotEmpty
          ? sanitizedFolderDir
          : 'downloaded_folder';

      final ownerKey = '$initialBucket::$normalizedPrefix';
      var targetBaseDirPath = folderDirName.isNotEmpty
          ? '$selectedDirectory/$folderDirName'
          : selectedDirectory;
      if (folderDirName.isNotEmpty) {
        var counter = 1;
        while (_reservedDownloadTargetDirs.contains(targetBaseDirPath) ||
            (_downloadedTargetDirOwners.containsKey(targetBaseDirPath) &&
                _downloadedTargetDirOwners[targetBaseDirPath] != ownerKey &&
                localDirectoryExistsSync(targetBaseDirPath))) {
          targetBaseDirPath = '$selectedDirectory/$folderDirName ($counter)';
          counter++;
        }
      }
      reservedTargetDir = targetBaseDirPath;
      _reservedDownloadTargetDirs.add(reservedTargetDir);

      var allObjects = widget.session.listObjects(bucket: initialBucket);
      var folderObjects = allObjects
          .where((o) => o.key.startsWith(normalizedPrefix))
          .toList();

      bool isSafeRelPath(String rel) {
        final norm = rel.replaceAll('\\', '/');
        return !norm.split('/').any((s) => s == '.' || s == '..');
      }

      var filesToDownload = folderObjects.where((o) {
        final relPath = o.key.substring(normalizedPrefix.length);
        return relPath.isNotEmpty &&
            !relPath.endsWith('/') &&
            isSafeRelPath(relPath);
      }).toList();

      if (_syncInProgress || filesToDownload.isEmpty) {
        try {
          await _syncRemotePrefixIntoSession(normalizedPrefix, initialBucket);
        } catch (_) {}
        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        allObjects = widget.session.listObjects(bucket: initialBucket);
        folderObjects = allObjects
            .where((o) => o.key.startsWith(normalizedPrefix))
            .toList();
        filesToDownload = folderObjects.where((o) {
          final relPath = o.key.substring(normalizedPrefix.length);
          return relPath.isNotEmpty &&
              !relPath.endsWith('/') &&
              isSafeRelPath(relPath);
        }).toList();
      }

      final resolvedRelPathByObjectKey = <String, String>{};
      final usedWinLowerRelPaths = <String>{};
      for (final obj in filesToDownload) {
        final rawRel = obj.key
            .substring(normalizedPrefix.length)
            .replaceAll('\\', '/');
        var cleanRel = isWindowsTarget
            ? sanitizeDownloadPathForOs(
                relPath: rawRel,
                osName: defaultTargetPlatform.name,
              )
            : rawRel;
        if (cleanRel.isEmpty) {
          cleanRel = 'downloaded_object';
        }
        if (isWindowsTarget) {
          var candidate = cleanRel;
          var dupIdx = 1;
          while (!usedWinLowerRelPaths.add(candidate.toLowerCase())) {
            final slashIdx = cleanRel.lastIndexOf('/');
            final dirPart = slashIdx >= 0
                ? cleanRel.substring(0, slashIdx + 1)
                : '';
            final leafPart = slashIdx >= 0
                ? cleanRel.substring(slashIdx + 1)
                : cleanRel;
            final dotIdx = leafPart.lastIndexOf('.');
            if (dotIdx > 0) {
              final stem = leafPart.substring(0, dotIdx);
              final ext = leafPart.substring(dotIdx);
              candidate = '$dirPart$stem ($dupIdx)$ext';
            } else {
              candidate = '$dirPart$leafPart ($dupIdx)';
            }
            dupIdx++;
          }
          cleanRel = candidate;
        }
        resolvedRelPathByObjectKey[obj.key] = cleanRel;
      }

      // Ask before replacing any files that already exist at the destination.
      final conflicts = filesToDownload.where((o) {
        final relPath = resolvedRelPathByObjectKey[o.key]!;
        return localFileExistsSync('$targetBaseDirPath/$relPath');
      }).toList();
      var overwriteExisting = false;
      if (conflicts.isNotEmpty) {
        if (!mounted) return;
        final confirmed = await confirmOverwriteFilesDialog(
          context: context,
          isCupertino: _isCupertino,
          isFluent: _isFluent,
          conflictCount: conflicts.length,
          targetBaseDirPath: targetBaseDirPath,
          returnFocusNode: _lastTriggerFocusNode ?? _explorerFocusNode,
        );
        if (!mounted ||
            !confirmed ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        overwriteExisting = true;
      }

      _downloadedTargetDirOwners[targetBaseDirPath] = ownerKey;
      createLocalDirectorySync(targetBaseDirPath);

      // Pre-create any subdirectories
      for (final obj in folderObjects) {
        final relPath = obj.key.substring(normalizedPrefix.length);
        if (relPath.isNotEmpty &&
            relPath.endsWith('/') &&
            isSafeRelPath(relPath)) {
          final cleanSubdir = isWindowsTarget
              ? sanitizeDownloadPathForOs(
                  relPath: relPath,
                  osName: defaultTargetPlatform.name,
                )
              : relPath.replaceAll('\\', '/');
          if (cleanSubdir.isNotEmpty) {
            createLocalDirectorySync('$targetBaseDirPath/$cleanSubdir');
          }
        }
      }

      final downloadL10n = context.l10n;
      downloadItem = DownloadingFolderItem(
        key: normalizedPrefix,
        totalFiles: filesToDownload.length,
        completedFiles: 0,
        progress: filesToDownload.isEmpty ? 1.0 : 0.0,
        status: filesToDownload.isEmpty
            ? downloadL10n.downloadedEmptyFolderStatus
            : downloadL10n.filesDownloadedProgress(
                0,
                filesToDownload.length,
                0,
              ),
        destinationPath: targetBaseDirPath,
      );

      _updateExplorerState(() {
        _downloadingFolders.add(downloadItem!);
      });

      int downloadedFiles = 0;
      int failedFiles = 0;
      Object? lastError;
      int lastUiUpdateMs = 0;
      bool isDownloadCancelled = false;

      cancelDownload = () {
        if (isDownloadCancelled) return;
        isDownloadCancelled = true;
        downloadItem?.timer?.cancel();
        TransferWorkerPoolLimiter.notifyWaiters();
        widget.session.cancelActiveTransfers();
      };
      _activeTransferCancels.add(cancelDownload);

      if (filesToDownload.isNotEmpty) {
        final desiredWorkers = filesToDownload.length.clamp(
          1,
          _effectiveMaxUploadWorkers,
        );
        final acquiredSlots =
            await TransferWorkerPoolLimiter.acquireWorkerSlots(
              desiredWorkers,
              shouldAbort: () =>
                  isDownloadCancelled ||
                  !_isSameBucketSession(initialBucket, initialBucketGen),
            );
        if (acquiredSlots > 0) {
          final workerCount = acquiredSlots.clamp(1, desiredWorkers);
          if (acquiredSlots > workerCount) {
            TransferWorkerPoolLimiter.releaseWorkerSlots(
              acquiredSlots - workerCount,
            );
          }
          int nextFileIndex = 0;
          final activeDownloadItem = downloadItem;

          Future<void> runDownloadWorker() async {
            try {
              while (!isDownloadCancelled &&
                  _isSameBucketSession(initialBucket, initialBucketGen)) {
                final i = nextFileIndex++;
                if (i >= filesToDownload.length) break;
                final obj = filesToDownload[i];
                final relPath = resolvedRelPathByObjectKey[obj.key]!;
                final fileName = relPath.substring(
                  relPath.lastIndexOf('/') + 1,
                );
                final targetFilePath = '$targetBaseDirPath/$relPath';

                activeDownloadItem.currentFileName = fileName;
                final currentCount = downloadedFiles + failedFiles;
                final currentPct =
                    ((currentCount / filesToDownload.length) * 100).toInt();
                final stepL10n = mounted ? context.l10n : downloadL10n;
                activeDownloadItem.status = stepL10n.filesDownloadedProgress(
                  currentCount,
                  filesToDownload.length,
                  currentPct,
                );

                final now = DateTime.now().millisecondsSinceEpoch;
                if (now - lastUiUpdateMs >= 80) {
                  lastUiUpdateMs = now;
                  if (mounted) _updateExplorerState(() {});
                }

                try {
                  if (kIsWeb) {
                    final webSaved = await streamDownloadObjectOnWeb(
                      session: widget.session,
                      key: obj.key,
                      targetPathOrName: targetFilePath,
                      bucket: initialBucket,
                      allowFilePicker: false,
                    );
                    if (webSaved == null) {
                      continue;
                    }
                  } else {
                    createLocalParentDirectorySync(targetFilePath);
                    await widget.session.downloadObjectToPath(
                      key: obj.key,
                      targetPath: targetFilePath,
                      overwrite: overwriteExisting,
                      bucket: initialBucket,
                    );
                  }
                  downloadedFiles++;
                } catch (e) {
                  failedFiles++;
                  lastError = e;
                  debugPrint('Failed to download ${obj.key}: $e');
                }

                activeDownloadItem.completedFiles =
                    downloadedFiles + failedFiles;
                activeDownloadItem.progress =
                    (activeDownloadItem.completedFiles / filesToDownload.length)
                        .clamp(0.0, 1.0);
                final percent = (activeDownloadItem.progress * 100).toInt();
                final doneL10n = mounted ? context.l10n : downloadL10n;
                activeDownloadItem.status = doneL10n.filesDownloadedProgress(
                  activeDownloadItem.completedFiles,
                  filesToDownload.length,
                  percent,
                );

                final afterMs = DateTime.now().millisecondsSinceEpoch;
                if (afterMs - lastUiUpdateMs >= 80 ||
                    activeDownloadItem.completedFiles ==
                        filesToDownload.length) {
                  lastUiUpdateMs = afterMs;
                  if (mounted) _updateExplorerState(() {});
                }

                if (i > 0 && i % 5 == 0) {
                  await Future<void>.delayed(Duration.zero);
                }
              }
            } finally {
              TransferWorkerPoolLimiter.releaseWorkerSlots(1);
            }
          }

          await Future.wait(
            List<Future<void>>.generate(
              workerCount,
              (_) => runDownloadWorker(),
            ),
          );
        }
      }

      if (!mounted ||
          isDownloadCancelled ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        downloadItem.timer?.cancel();
        if (mounted) {
          _updateExplorerState(() {
            _downloadingFolders.remove(downloadItem);
          });
        } else {
          _downloadingFolders.remove(downloadItem);
        }
        return;
      }

      final l10n = context.l10n;
      downloadItem.progress = 1.0;
      downloadItem.currentFileName = null;
      if (failedFiles == 0) {
        downloadItem.status = downloadedFiles > 0
            ? l10n.filesDownloadedProgress(
                downloadedFiles,
                downloadedFiles,
                100,
              )
            : l10n.downloadedEmptyFolderStatus;
      } else {
        downloadItem.status = l10n.downloadedWithFailuresStatus(
          downloadedFiles,
          failedFiles,
        );
      }
      _updateExplorerState(() {});
      final messenger = ScaffoldMessenger.of(context);
      messenger.hideCurrentSnackBar();

      if (downloadedFiles > 0 && failedFiles == 0) {
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_success'),
            content: Text(
              downloadedFiles == 1
                  ? l10n.downloadedFolderSingleFileSnackbar(
                      folderDirName,
                      targetBaseDirPath,
                    )
                  : l10n.downloadedFolderMultipleFilesSnackbar(
                      folderDirName,
                      downloadedFiles,
                      targetBaseDirPath,
                    ),
            ),
            backgroundColor: Colors.teal,
            duration: const Duration(seconds: 4),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadedFolderSuccessAnnouncement(
            folderDirName,
            downloadedFiles,
            targetBaseDirPath,
          ),
        );
      } else if (downloadedFiles > 0 && failedFiles > 0) {
        final formattedErr = S3nomiErrorFormatter.format(lastError, l10n);
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_warning'),
            content: Text(
              l10n.downloadedFolderWarningSnackbar(
                downloadedFiles,
                targetBaseDirPath,
                failedFiles,
                formattedErr,
              ),
            ),
            backgroundColor: Colors.orange,
            duration: const Duration(seconds: 6),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadedFolderWarningAnnouncement(
            downloadedFiles,
            failedFiles,
            targetBaseDirPath,
          ),
        );
      } else if (downloadedFiles == 0 && failedFiles > 0) {
        final formattedErr = S3nomiErrorFormatter.format(lastError, l10n);
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_failed'),
            content: Text(
              l10n.failedToDownloadFolderSnackbar(folderDirName, formattedErr),
            ),
            backgroundColor: Colors.red,
            duration: const Duration(seconds: 6),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.failedToDownloadFolderAnnouncement(folderDirName, formattedErr),
        );
      } else {
        // 0 files, 0 errors -> e.g. empty directory
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_success'),
            content: Text(
              l10n.downloadedEmptyFolderSnackbar(
                folderDirName,
                targetBaseDirPath,
              ),
            ),
            backgroundColor: Colors.teal,
            duration: const Duration(seconds: 4),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadedEmptyFolderAnnouncement(
            folderDirName,
            targetBaseDirPath,
          ),
        );
      }

      final completedDownloadItem = downloadItem;
      completedDownloadItem.timer = Timer(
        const Duration(milliseconds: 2500),
        () {
          if (mounted) {
            _updateExplorerState(() {
              _downloadingFolders.remove(completedDownloadItem);
            });
          } else {
            _downloadingFolders.remove(completedDownloadItem);
          }
        },
      );
    } catch (e) {
      if (downloadItem != null && mounted) {
        _updateExplorerState(() {
          _downloadingFolders.remove(downloadItem);
        });
      }
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, l10n);
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_failed'),
            content: Text(l10n.downloadFolderFailedSnackbar(cleanErr)),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadFolderFailedSnackbar(cleanErr),
        );
      }
    } finally {
      await iosScopedDir?.release();
      if (cancelDownload != null) {
        _activeTransferCancels.remove(cancelDownload);
      }
      if (reservedTargetDir != null) {
        _reservedDownloadTargetDirs.remove(reservedTargetDir);
      }
      if (_bucketSwitchGeneration == initialBucketGen &&
          widget.session.currentBucket() == initialBucket) {
        _inFlightDownloadKeys.remove(normalizedPrefix);
      }
    }
  }

  Future<void> _deleteObject(String objectKey, {String? bucket}) async {
    final cleanKey = objectKey.replaceAll(RegExp(r'^/+'), '');
    if (cleanKey.trim().isEmpty) return;
    if (_hasAnyActiveObjectTransfer(cleanKey)) {
      return;
    }
    _inFlightObjectDeleteKeys.add(cleanKey);
    final targetBucket = bucket ?? widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;
    try {
      final deleted = await widget.session.removeObject(
        key: objectKey,
        bucket: targetBucket,
      );
      if (deleted) {
        if (mounted && _isSameBucketSession(targetBucket, initialBucketGen)) {
          unawaited(_loadStateFromRust());
          final l10n = context.l10n;
          AppAccessibility.announce(
            context,
            l10n.objectRemovedFromBucketAnnouncement(objectKey, targetBucket),
          );
          final messenger = ScaffoldMessenger.maybeOf(context);
          messenger?.hideCurrentSnackBar();
          messenger?.showSnackBar(
            SnackBar(
              key: const Key('snackbar_file_deleted'),
              content: Text(l10n.objectRemovedFromBucketSnackbar),
            ),
          );
        }
      } else if (mounted &&
          _isSameBucketSession(targetBucket, initialBucketGen)) {
        final l10n = context.l10n;
        _refreshLocalStateFromRust();
        AppAccessibility.announce(
          context,
          l10n.failedToRemoveObjectAnnouncement(objectKey),
        );
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.clearSnackBars();
        messenger?.showSnackBar(
          SnackBar(
            key: const Key('snackbar_file_delete_error'),
            content: Text(l10n.failedToRemoveObjectKeySnackbar(objectKey)),
            backgroundColor: Colors.red,
          ),
        );
      }
    } catch (e) {
      if (mounted && _isSameBucketSession(targetBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, l10n);
        _refreshLocalStateFromRust();
        AppAccessibility.announce(
          context,
          l10n.failedToRemoveObjectError(cleanErr),
        );
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.clearSnackBars();
        messenger?.showSnackBar(
          SnackBar(
            key: const Key('snackbar_file_delete_error'),
            content: Text(l10n.failedToRemoveObjectError(cleanErr)),
            backgroundColor: Colors.red,
          ),
        );
      }
    } finally {
      if (_bucketSwitchGeneration == initialBucketGen &&
          widget.session.currentBucket() == targetBucket) {
        _inFlightObjectDeleteKeys.remove(cleanKey);
      }
    }
  }

  Future<void> _downloadFolderOnAndroidSaf(String folderPrefix) async {
    final cleanPrefix = folderPrefix.replaceAll(RegExp(r'^/+'), '');
    final normalizedPrefix = cleanPrefix.endsWith('/')
        ? cleanPrefix
        : '$cleanPrefix/';
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;

    if (_hasOverlappingDownload(normalizedPrefix) ||
        _hasOverlappingDelete(normalizedPrefix) ||
        _hasOverlappingUpload(normalizedPrefix) ||
        _inFlightObjectDeleteKeys.any(
          (k) => doesKeyFallUnderPrefix(k, normalizedPrefix),
        )) {
      return;
    }
    _inFlightDownloadKeys.add(normalizedPrefix);

    DownloadingFolderItem? downloadItem;
    VoidCallback? cancelDownload;
    try {
      final pickedTree = await AndroidSafBridge.pickDocumentTree(write: true);
      if (!mounted ||
          pickedTree == null ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }

      final segments = normalizedPrefix
          .split('/')
          .where((s) => s.trim().isNotEmpty)
          .toList();
      final folderDirName = segments.isNotEmpty
          ? segments.last.trim()
          : 'downloaded_folder';

      bool isSafeRelPath(String rel) {
        final norm = rel.replaceAll('\\', '/');
        return !norm.split('/').any((s) => s == '.' || s == '..');
      }

      var allObjects = widget.session.listObjects(bucket: initialBucket);
      var folderObjects = allObjects
          .where((o) => o.key.startsWith(normalizedPrefix))
          .toList();
      var filesToDownload = folderObjects.where((o) {
        final relPath = o.key.substring(normalizedPrefix.length);
        return relPath.isNotEmpty &&
            !relPath.endsWith('/') &&
            isSafeRelPath(relPath);
      }).toList();

      if (_syncInProgress || filesToDownload.isEmpty) {
        try {
          await _syncRemotePrefixIntoSession(normalizedPrefix, initialBucket);
        } catch (_) {}
        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        allObjects = widget.session.listObjects(bucket: initialBucket);
        folderObjects = allObjects
            .where((o) => o.key.startsWith(normalizedPrefix))
            .toList();
        filesToDownload = folderObjects.where((o) {
          final relPath = o.key.substring(normalizedPrefix.length);
          return relPath.isNotEmpty &&
              !relPath.endsWith('/') &&
              isSafeRelPath(relPath);
        }).toList();
      }

      final relPaths = filesToDownload
          .map(
            (o) =>
                o.key.substring(normalizedPrefix.length).replaceAll('\\', '/'),
          )
          .toList(growable: false);
      final emptySubdirs = folderObjects
          .map(
            (o) =>
                o.key.substring(normalizedPrefix.length).replaceAll('\\', '/'),
          )
          .where(
            (rel) => rel.isNotEmpty && rel.endsWith('/') && isSafeRelPath(rel),
          )
          .toList(growable: false);

      var overwriteExisting = false;
      if (relPaths.isNotEmpty) {
        final conflictCheck = await AndroidSafBridge.checkTreeConflicts(
          treeUri: pickedTree.treeUri,
          folderDirName: folderDirName,
          relPaths: relPaths,
        );
        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        if (conflictCheck.conflicts.isNotEmpty) {
          final previewPath = folderDirName.isNotEmpty
              ? '${pickedTree.displayName}/$folderDirName'
              : pickedTree.displayName;
          final confirmed = await confirmOverwriteFilesDialog(
            context: context,
            isCupertino: _isCupertino,
            isFluent: _isFluent,
            conflictCount: conflictCheck.conflicts.length,
            targetBaseDirPath: previewPath,
            returnFocusNode: _lastTriggerFocusNode ?? _explorerFocusNode,
          );
          if (!mounted ||
              !confirmed ||
              !_isSameBucketSession(initialBucket, initialBucketGen)) {
            return;
          }
          overwriteExisting = true;
        }
      }

      final targetBaseDirPath = await AndroidSafBridge.ensureTreeSubdirectories(
        treeUri: pickedTree.treeUri,
        folderDirName: folderDirName,
        subdirs: emptySubdirs,
      );
      if (!mounted || !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }

      final downloadL10n = context.l10n;
      downloadItem = DownloadingFolderItem(
        key: normalizedPrefix,
        totalFiles: filesToDownload.length,
        completedFiles: 0,
        progress: filesToDownload.isEmpty ? 1.0 : 0.0,
        status: filesToDownload.isEmpty
            ? downloadL10n.downloadedEmptyFolderStatus
            : downloadL10n.filesDownloadedProgress(
                0,
                filesToDownload.length,
                0,
              ),
        destinationPath: targetBaseDirPath,
      );

      _updateExplorerState(() {
        _downloadingFolders.add(downloadItem!);
      });

      int downloadedFiles = 0;
      int failedFiles = 0;
      Object? lastError;
      int lastUiUpdateMs = 0;
      bool isDownloadCancelled = false;

      cancelDownload = () {
        if (isDownloadCancelled) return;
        isDownloadCancelled = true;
        downloadItem?.timer?.cancel();
        TransferWorkerPoolLimiter.notifyWaiters();
        widget.session.cancelActiveTransfers();
      };
      _activeTransferCancels.add(cancelDownload);

      if (filesToDownload.isNotEmpty) {
        final desiredWorkers = filesToDownload.length.clamp(
          1,
          _effectiveMaxUploadWorkers,
        );
        final acquiredSlots =
            await TransferWorkerPoolLimiter.acquireWorkerSlots(
              desiredWorkers,
              shouldAbort: () =>
                  isDownloadCancelled ||
                  !_isSameBucketSession(initialBucket, initialBucketGen),
            );
        if (acquiredSlots > 0) {
          final workerCount = acquiredSlots.clamp(1, desiredWorkers);
          if (acquiredSlots > workerCount) {
            TransferWorkerPoolLimiter.releaseWorkerSlots(
              acquiredSlots - workerCount,
            );
          }
          int nextFileIndex = 0;
          final activeDownloadItem = downloadItem;

          Future<void> runSafDownloadWorker() async {
            try {
              while (!isDownloadCancelled &&
                  _isSameBucketSession(initialBucket, initialBucketGen)) {
                final i = nextFileIndex++;
                if (i >= filesToDownload.length) break;
                final obj = filesToDownload[i];
                final relPath = obj.key
                    .substring(normalizedPrefix.length)
                    .replaceAll('\\', '/');
                final fileName = relPath.substring(
                  relPath.lastIndexOf('/') + 1,
                );

                activeDownloadItem.currentFileName = fileName;
                final currentCount = downloadedFiles + failedFiles;
                final currentPct =
                    ((currentCount / filesToDownload.length) * 100).toInt();
                final stepL10n = mounted ? context.l10n : downloadL10n;
                activeDownloadItem.status = stepL10n.filesDownloadedProgress(
                  currentCount,
                  filesToDownload.length,
                  currentPct,
                );

                final now = DateTime.now().millisecondsSinceEpoch;
                if (now - lastUiUpdateMs >= 80) {
                  lastUiUpdateMs = now;
                  if (mounted) _updateExplorerState(() {});
                }

                try {
                  await AndroidSafBridge.streamDownloadObjectToSafTreeFile(
                    session: widget.session,
                    treeUri: pickedTree.treeUri,
                    folderDirName: folderDirName,
                    relPath: relPath,
                    key: obj.key,
                    overwrite: overwriteExisting,
                    bucket: initialBucket,
                  );
                  downloadedFiles++;
                } catch (e) {
                  failedFiles++;
                  lastError = e;
                  debugPrint(
                    'Failed to download ${obj.key} via Android SAF: $e',
                  );
                }

                activeDownloadItem.completedFiles =
                    downloadedFiles + failedFiles;
                activeDownloadItem.progress =
                    (activeDownloadItem.completedFiles / filesToDownload.length)
                        .clamp(0.0, 1.0);
                final percent = (activeDownloadItem.progress * 100).toInt();
                final doneL10n = mounted ? context.l10n : downloadL10n;
                activeDownloadItem.status = doneL10n.filesDownloadedProgress(
                  activeDownloadItem.completedFiles,
                  filesToDownload.length,
                  percent,
                );

                final afterMs = DateTime.now().millisecondsSinceEpoch;
                if (afterMs - lastUiUpdateMs >= 80 ||
                    activeDownloadItem.completedFiles ==
                        filesToDownload.length) {
                  lastUiUpdateMs = afterMs;
                  if (mounted) _updateExplorerState(() {});
                }

                if (i > 0 && i % 5 == 0) {
                  await Future<void>.delayed(Duration.zero);
                }
              }
            } finally {
              TransferWorkerPoolLimiter.releaseWorkerSlots(1);
            }
          }

          await Future.wait(
            List<Future<void>>.generate(
              workerCount,
              (_) => runSafDownloadWorker(),
            ),
          );
        }
      }

      if (!mounted ||
          isDownloadCancelled ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        downloadItem.timer?.cancel();
        if (mounted) {
          _updateExplorerState(() {
            _downloadingFolders.remove(downloadItem);
          });
        } else {
          _downloadingFolders.remove(downloadItem);
        }
        return;
      }

      final l10n = context.l10n;
      downloadItem.progress = 1.0;
      downloadItem.currentFileName = null;
      if (failedFiles == 0) {
        downloadItem.status = downloadedFiles > 0
            ? l10n.filesDownloadedProgress(
                downloadedFiles,
                downloadedFiles,
                100,
              )
            : l10n.downloadedEmptyFolderStatus;
      } else {
        downloadItem.status = l10n.downloadedWithFailuresStatus(
          downloadedFiles,
          failedFiles,
        );
      }
      _updateExplorerState(() {});
      final messenger = ScaffoldMessenger.of(context);
      messenger.hideCurrentSnackBar();

      if (downloadedFiles > 0 && failedFiles == 0) {
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_success'),
            content: Text(
              downloadedFiles == 1
                  ? l10n.downloadedFolderSingleFileSnackbar(
                      folderDirName,
                      targetBaseDirPath,
                    )
                  : l10n.downloadedFolderMultipleFilesSnackbar(
                      folderDirName,
                      downloadedFiles,
                      targetBaseDirPath,
                    ),
            ),
            backgroundColor: Colors.teal,
            duration: const Duration(seconds: 4),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadedFolderSuccessAnnouncement(
            folderDirName,
            downloadedFiles,
            targetBaseDirPath,
          ),
        );
      } else if (downloadedFiles > 0 && failedFiles > 0) {
        final formattedErr = S3nomiErrorFormatter.format(lastError, l10n);
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_warning'),
            content: Text(
              l10n.downloadedFolderWarningSnackbar(
                downloadedFiles,
                targetBaseDirPath,
                failedFiles,
                formattedErr,
              ),
            ),
            backgroundColor: Colors.orange,
            duration: const Duration(seconds: 6),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadedFolderWarningAnnouncement(
            downloadedFiles,
            failedFiles,
            targetBaseDirPath,
          ),
        );
      } else if (downloadedFiles == 0 && failedFiles > 0) {
        final formattedErr = S3nomiErrorFormatter.format(lastError, l10n);
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_failed'),
            content: Text(
              l10n.failedToDownloadFolderSnackbar(folderDirName, formattedErr),
            ),
            backgroundColor: Colors.red,
            duration: const Duration(seconds: 6),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.failedToDownloadFolderAnnouncement(folderDirName, formattedErr),
        );
      } else {
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_success'),
            content: Text(
              l10n.downloadedEmptyFolderSnackbar(
                folderDirName,
                targetBaseDirPath,
              ),
            ),
            backgroundColor: Colors.teal,
            duration: const Duration(seconds: 4),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadedEmptyFolderAnnouncement(
            folderDirName,
            targetBaseDirPath,
          ),
        );
      }

      final completedDownloadItem = downloadItem;
      completedDownloadItem.timer = Timer(
        const Duration(milliseconds: 2500),
        () {
          if (mounted) {
            _updateExplorerState(() {
              _downloadingFolders.remove(completedDownloadItem);
            });
          } else {
            _downloadingFolders.remove(completedDownloadItem);
          }
        },
      );
    } catch (e) {
      if (downloadItem != null && mounted) {
        _updateExplorerState(() {
          _downloadingFolders.remove(downloadItem);
        });
      }
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, l10n);
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_failed'),
            content: Text(l10n.downloadFolderFailedSnackbar(cleanErr)),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadFolderFailedSnackbar(cleanErr),
        );
      }
    } finally {
      if (cancelDownload != null) {
        _activeTransferCancels.remove(cancelDownload);
      }
      if (_bucketSwitchGeneration == initialBucketGen &&
          widget.session.currentBucket() == initialBucket) {
        _inFlightDownloadKeys.remove(normalizedPrefix);
      }
    }
  }

  Future<void> _pickAndUploadFolderOnAndroidSaf() async {
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;
    var cleanPrefix = _currentPrefix.replaceAll(r'\', '/');
    while (cleanPrefix.startsWith('/')) {
      cleanPrefix = cleanPrefix.substring(1);
    }
    if (cleanPrefix.isNotEmpty && !cleanPrefix.endsWith('/')) {
      cleanPrefix = '$cleanPrefix/';
    }

    String? rootFolderKey;
    final newFolderItems = <UploadingFolderItem>[];
    VoidCallback? cancelSafUpload;
    try {
      final pickedTree = await AndroidSafBridge.pickDocumentTree(write: false);
      if (pickedTree == null ||
          !mounted ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }

      if (!widget.session.hasVaultKey()) {
        throw const S3nomiError(
          code: S3nomiErrorCode.missingVaultKey,
          message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
        );
      }

      final baseDirName = pickedTree.displayName.trim().isNotEmpty
          ? pickedTree.displayName.trim()
          : 'folder';
      final resolvedRootKey = '$cleanPrefix$baseDirName/';
      if (_hasAnyOverlappingFolderTransfer(resolvedRootKey)) {
        return;
      }
      rootFolderKey = resolvedRootKey;
      _updateExplorerState(() {
        _scanningFolders.add(resolvedRootKey);
        _activeUploadRootPrefixes.add(resolvedRootKey);
      });

      if (mounted) {
        AppAccessibility.announce(
          context,
          context.l10n.scanningAndIndexingFolderAnnouncement(baseDirName),
        );
      }

      final AndroidSafTreeListing listing;
      try {
        listing = await AndroidSafBridge.listTreeDocuments(pickedTree.treeUri);
      } finally {
        if (_bucketSwitchGeneration == initialBucketGen &&
            widget.session.currentBucket() == initialBucket) {
          _scanningFolders.remove(resolvedRootKey);
          if (mounted) _updateExplorerState(() {});
        }
      }

      if (!mounted || !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }

      final files = listing.files;
      final emptyFolderKeys =
          listing.emptyDirs
              .map((rel) {
                final cleanRel = rel
                    .replaceAll('\\', '/')
                    .replaceFirst(RegExp(r'^/+'), '');
                final withSlash = cleanRel.endsWith('/')
                    ? cleanRel
                    : '$cleanRel/';
                return '$resolvedRootKey$withSlash';
              })
              .toSet()
              .toList()
            ..sort();

      if (files.isEmpty) {
        final foldersToCreate = <String>{
          resolvedRootKey,
          ...emptyFolderKeys,
        }.toList()..sort();
        int createdFolders = 0;
        int folderErrorCount = 0;
        Object? folderCreateError;
        for (final folderKey in foldersToCreate) {
          if (!mounted ||
              !_isSameBucketSession(initialBucket, initialBucketGen)) {
            break;
          }
          try {
            final created = await widget.session.createFolder(
              folderPath: folderKey,
              bucket: initialBucket,
            );
            if (created) createdFolders++;
          } catch (e) {
            folderCreateError = e;
            folderErrorCount++;
          }
        }
        if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
          unawaited(_loadStateFromRust());
          if (createdFolders > 0 && folderErrorCount == 0) {
            final l10n = context.l10n;
            final targetPrefixLabel = cleanPrefix.isEmpty
                ? l10n.rootCrumbLabel
                : cleanPrefix;
            ScaffoldMessenger.of(context)
              ..hideCurrentSnackBar()
              ..showSnackBar(
                SnackBar(
                  content: Text(
                    l10n.uploadedFolderIntoPrefixSnackbar(
                      baseDirName,
                      createdFolders,
                      targetPrefixLabel,
                    ),
                  ),
                  backgroundColor: Colors.green,
                ),
              );
            AppAccessibility.announce(
              context,
              l10n.uploadedFolderAnnouncement(baseDirName, createdFolders),
            );
          }
        }
        if (createdFolders == 0 && folderCreateError != null) {
          S3nomiErrorFormatter.throwPreservingStructuredError(
            folderCreateError,
          );
        }
        return;
      }

      final uploadL10n = context.l10n;
      final folderCounts = <String, int>{resolvedRootKey: files.length};
      for (final f in files) {
        final fileKey = '$resolvedRootKey${f.relPath.replaceAll('\\', '/')}';
        int slash = fileKey.indexOf('/', resolvedRootKey.length);
        while (slash != -1) {
          final subKey = fileKey.substring(0, slash + 1);
          folderCounts[subKey] = (folderCounts[subKey] ?? 0) + 1;
          slash = fileKey.indexOf('/', slash + 1);
        }
      }

      final folderItemMap = <String, UploadingFolderItem>{};
      final sortedSubKeys = folderCounts.keys.toList()..sort();
      for (final k in sortedSubKeys) {
        final total = folderCounts[k] ?? 0;
        final item = UploadingFolderItem(
          key: k,
          totalFiles: total,
          completedFiles: 0,
          progress: 0.0,
          status: uploadL10n.uploadingFolderConfirmingProgress(0, total),
        );
        folderItemMap[k] = item;
        newFolderItems.add(item);
      }

      _updateExplorerState(() {
        _uploadingFolders.addAll(newFolderItems);
      });

      if (!widget.session.hasCachedVaultKey() && !isFlutterTestEnvironment()) {
        await widget.session.warmVaultKey();
      }
      if (!mounted || !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }

      int uploadedCount = 0;
      int spooledCount = 0;
      int errorCount = 0;
      Object? lastError;
      int lastUiUpdateMs = 0;
      bool isCancelled = false;

      cancelSafUpload = () {
        if (isCancelled) return;
        isCancelled = true;
        TransferWorkerPoolLimiter.notifyWaiters();
        widget.session.cancelActiveTransfers();
      };
      _activeTransferCancels.add(cancelSafUpload);

      final desiredWorkers = files.length.clamp(1, _maxUploadWorkers);
      final acquiredSlots = await TransferWorkerPoolLimiter.acquireWorkerSlots(
        desiredWorkers,
        shouldAbort: () =>
            isCancelled ||
            !_isSameBucketSession(initialBucket, initialBucketGen),
      );

      if (acquiredSlots > 0) {
        final workerCount = acquiredSlots.clamp(1, desiredWorkers);
        if (acquiredSlots > workerCount) {
          TransferWorkerPoolLimiter.releaseWorkerSlots(
            acquiredSlots - workerCount,
          );
        }
        int nextIdx = 0;

        Future<void> runSafUploadWorker() async {
          try {
            while (!isCancelled &&
                _isSameBucketSession(initialBucket, initialBucketGen)) {
              final i = nextIdx++;
              if (i >= files.length) break;
              final entry = files[i];
              final cleanRel = entry.relPath.replaceAll('\\', '/');
              final fileKey = '$resolvedRootKey$cleanRel';
              final fileName = cleanRel.substring(
                cleanRel.lastIndexOf('/') + 1,
              );
              final sizeStr = entry.sizeBytes > 0
                  ? ' (${formatBytes(bytes: BigInt.from(entry.sizeBytes))})'
                  : '';

              int statusSlash = fileKey.indexOf('/', cleanPrefix.length);
              while (statusSlash != -1) {
                final pref = fileKey.substring(0, statusSlash + 1);
                final item = folderItemMap[pref];
                if (item != null) {
                  final stepL10n = mounted ? context.l10n : uploadL10n;
                  item.currentFileName = '$fileName$sizeStr';
                  if (!item.isErrorStatus) {
                    item.status = stepL10n.uploadingFolderFileProgress(
                      '$fileName$sizeStr',
                      item.completedFiles,
                      item.totalFiles,
                    );
                  }
                }
                statusSlash = fileKey.indexOf('/', statusSlash + 1);
              }

              try {
                final meta = await AndroidSafBridge.streamUploadSafDocument(
                  session: widget.session,
                  uri: entry.uri,
                  key: fileKey,
                  reportedSizeBytes: entry.sizeBytes,
                  isSync: !_fastMode,
                  bucket: initialBucket,
                  shouldAbort: () =>
                      isCancelled ||
                      !mounted ||
                      !_isSameBucketSession(initialBucket, initialBucketGen),
                );
                uploadedCount++;
                final dm = meta.dataMap.isNotEmpty ? meta.dataMap : 'spooled';
                if (dm == 'spooled') spooledCount++;
                int slash = fileKey.indexOf('/', cleanPrefix.length);
                while (slash != -1) {
                  final pref = fileKey.substring(0, slash + 1);
                  final item = folderItemMap[pref];
                  if (item != null) {
                    item.completedFiles++;
                    final processed = item.completedFiles + item.failedFiles;
                    item.progress = item.totalFiles > 0
                        ? (processed / item.totalFiles).clamp(0.0, 1.0)
                        : 1.0;
                    item.latestDatamap = dm;
                    item.isErrorStatus = false;
                    final doneL10n = mounted ? context.l10n : uploadL10n;
                    item.status = doneL10n.uploadingFolderConfirmingProgress(
                      item.completedFiles,
                      item.totalFiles,
                    );
                    if (item.key != resolvedRootKey &&
                        processed >= item.totalFiles) {
                      _uploadingFolders.remove(item);
                      folderItemMap.remove(pref);
                    }
                  }
                  slash = fileKey.indexOf('/', slash + 1);
                }
              } catch (e) {
                if (isCancelled || S3nomiErrorFormatter.isCancelled(e)) break;
                lastError = e;
                errorCount++;
                final errL10n = mounted ? context.l10n : uploadL10n;
                int slash = fileKey.indexOf('/', cleanPrefix.length);
                while (slash != -1) {
                  final pref = fileKey.substring(0, slash + 1);
                  final item = folderItemMap[pref];
                  if (item != null) {
                    item.failedFiles++;
                    item.isErrorStatus = true;
                    item.status = errL10n.uploadingFolderFileError(
                      fileName,
                      S3nomiErrorFormatter.format(e, errL10n),
                    );
                    final processed = item.completedFiles + item.failedFiles;
                    item.progress = item.totalFiles > 0
                        ? (processed / item.totalFiles).clamp(0.0, 1.0)
                        : 1.0;
                    if (item.key != resolvedRootKey &&
                        processed >= item.totalFiles) {
                      _uploadingFolders.remove(item);
                      folderItemMap.remove(pref);
                    }
                  }
                  slash = fileKey.indexOf('/', slash + 1);
                }
              }

              final now = DateTime.now().millisecondsSinceEpoch;
              if (now - lastUiUpdateMs >= 80 || i == files.length - 1) {
                lastUiUpdateMs = now;
                if (mounted &&
                    _isSameBucketSession(initialBucket, initialBucketGen)) {
                  _refreshLocalStateFromRust();
                }
              }
            }
          } finally {
            TransferWorkerPoolLimiter.releaseWorkerSlots(1);
          }
        }

        await Future.wait(
          List<Future<void>>.generate(workerCount, (_) => runSafUploadWorker()),
        );
      }

      if (!isCancelled &&
          mounted &&
          _isSameBucketSession(initialBucket, initialBucketGen)) {
        for (final emptyKey in emptyFolderKeys) {
          if (isCancelled ||
              !mounted ||
              !_isSameBucketSession(initialBucket, initialBucketGen)) {
            break;
          }
          try {
            await widget.session.createFolder(
              folderPath: emptyKey,
              bucket: initialBucket,
            );
          } catch (e) {
            lastError = e;
            errorCount++;
          }
        }
      }

      if (isCancelled ||
          !mounted ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }

      if (uploadedCount == 0 && lastError != null) {
        S3nomiErrorFormatter.throwPreservingStructuredError(lastError);
      }

      final rootItem = folderItemMap[resolvedRootKey];
      if (rootItem != null && mounted) {
        final l10n = context.l10n;
        _updateExplorerState(() {
          rootItem.progress = 1.0;
          rootItem.isErrorStatus = false;
          rootItem.hasCustomStatus = true;
          rootItem.status = (_fastMode || spooledCount > 0)
              ? l10n.uploadedFilesToDiskStatus(uploadedCount)
              : l10n.uploadedFilesIntoFolderStatus(uploadedCount, baseDirName);
        });
      }

      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        unawaited(_loadStateFromRust());
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        if (errorCount > 0) {
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              key: const Key('snackbar_folder_upload_partial'),
              duration: const Duration(seconds: 45),
              backgroundColor: Colors.amber.shade900,
              content: SelectableText(
                l10n.partialFolderUploadWarningSnackbar(
                  uploadedCount,
                  files.length,
                  errorCount,
                  S3nomiErrorFormatter.format(lastError, l10n),
                ),
                style: const TextStyle(color: Colors.white),
              ),
              action: SnackBarAction(
                label: l10n.dismissUpper,
                textColor: Colors.white,
                onPressed: () => messenger.hideCurrentSnackBar(),
              ),
            ),
          );
        } else if (uploadedCount > 0) {
          final targetPrefixLabel = cleanPrefix.isEmpty
              ? l10n.rootCrumbLabel
              : cleanPrefix;
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              content: Text(
                l10n.uploadedFolderIntoPrefixSnackbar(
                  baseDirName,
                  uploadedCount,
                  targetPrefixLabel,
                ),
              ),
              backgroundColor: Colors.green,
            ),
          );
        }
        if (uploadedCount > 0) {
          AppAccessibility.announce(
            context,
            l10n.uploadedFolderAnnouncement(baseDirName, uploadedCount),
          );
        }
      }
    } catch (e, st) {
      debugPrint('Android SAF folder upload error: $e\n$st');
      logStderr('Android SAF folder upload error: $e\n$st');
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, l10n);
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: SelectableText(
              l10n.folderPickerUploadErrorSnackbar(cleanErr),
            ),
            backgroundColor: Colors.red.shade800,
            duration: const Duration(seconds: 45),
            action: SnackBarAction(
              label: l10n.dismissUpper,
              textColor: Colors.white,
              onPressed: () => messenger.hideCurrentSnackBar(),
            ),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.folderPickerUploadErrorSnackbar(cleanErr),
        );
      }
    } finally {
      if (cancelSafUpload != null) {
        _activeTransferCancels.remove(cancelSafUpload);
      }
      if (mounted && newFolderItems.isNotEmpty) {
        _updateExplorerState(() {
          for (final item in newFolderItems) {
            _uploadingFolders.remove(item);
          }
        });
      }
      if (rootFolderKey != null &&
          _bucketSwitchGeneration == initialBucketGen &&
          widget.session.currentBucket() == initialBucket) {
        _scanningFolders.remove(rootFolderKey);
        _activeUploadRootPrefixes.remove(rootFolderKey);
      }
    }
  }

  Future<void> _downloadFolderOnWeb(String folderPrefix) async {
    final cleanPrefix = folderPrefix.replaceAll(RegExp(r'^/+'), '');
    final normalizedPrefix = cleanPrefix.endsWith('/')
        ? cleanPrefix
        : '$cleanPrefix/';
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;

    if (_hasOverlappingDownload(normalizedPrefix) ||
        _hasOverlappingDelete(normalizedPrefix) ||
        _hasOverlappingUpload(normalizedPrefix) ||
        _inFlightObjectDeleteKeys.any(
          (k) => doesKeyFallUnderPrefix(k, normalizedPrefix),
        )) {
      return;
    }
    _inFlightDownloadKeys.add(normalizedPrefix);

    DownloadingFolderItem? downloadItem;
    VoidCallback? cancelDownload;
    bool isDownloadCancelled = false;
    try {
      final segments = normalizedPrefix
          .split('/')
          .where((s) => s.trim().isNotEmpty)
          .toList();
      final folderDirName = segments.isNotEmpty
          ? segments.last.trim()
          : 'downloaded_folder';

      bool isSafeRelPath(String rel) {
        final norm = rel.replaceAll('\\', '/');
        return !norm.split('/').any((s) => s == '.' || s == '..');
      }

      var allObjects = widget.session.listObjects(bucket: initialBucket);
      var folderObjects = allObjects
          .where((o) => o.key.startsWith(normalizedPrefix))
          .toList();
      var filesToDownload = folderObjects.where((o) {
        final relPath = o.key.substring(normalizedPrefix.length);
        return relPath.isNotEmpty &&
            !relPath.endsWith('/') &&
            isSafeRelPath(relPath);
      }).toList();

      if (_syncInProgress || filesToDownload.isEmpty) {
        try {
          await _syncRemotePrefixIntoSession(normalizedPrefix, initialBucket);
        } catch (_) {}
        if (!mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        allObjects = widget.session.listObjects(bucket: initialBucket);
        folderObjects = allObjects
            .where((o) => o.key.startsWith(normalizedPrefix))
            .toList();
        filesToDownload = folderObjects.where((o) {
          final relPath = o.key.substring(normalizedPrefix.length);
          return relPath.isNotEmpty &&
              !relPath.endsWith('/') &&
              isSafeRelPath(relPath);
        }).toList();
      }

      final webFiles = filesToDownload
          .map(
            (o) => WebFolderFileEntry(
              key: o.key,
              relPath: o.key
                  .substring(normalizedPrefix.length)
                  .replaceAll('\\', '/'),
              expectedSizeBytes: o.fileLength > BigInt.zero
                  ? o.fileLength.toInt()
                  : o.sizeBytes.toInt(),
            ),
          )
          .toList(growable: false);

      final emptySubdirs = folderObjects
          .map(
            (o) =>
                o.key.substring(normalizedPrefix.length).replaceAll('\\', '/'),
          )
          .where(
            (rel) => rel.isNotEmpty && rel.endsWith('/') && isSafeRelPath(rel),
          )
          .toList(growable: false);

      cancelDownload = () {
        if (isDownloadCancelled) return;
        isDownloadCancelled = true;
        downloadItem?.timer?.cancel();
        TransferWorkerPoolLimiter.notifyWaiters();
        widget.session.cancelActiveTransfers();
      };
      _activeTransferCancels.add(cancelDownload);

      final downloadL10n = context.l10n;
      int lastUiUpdateMs = 0;

      void ensureDownloadTileInitialized(String destPath) {
        if (downloadItem != null) return;
        downloadItem = DownloadingFolderItem(
          key: normalizedPrefix,
          totalFiles: webFiles.length,
          completedFiles: 0,
          progress: webFiles.isEmpty ? 1.0 : 0.0,
          status: webFiles.isEmpty
              ? downloadL10n.downloadedEmptyFolderStatus
              : downloadL10n.filesDownloadedProgress(0, webFiles.length, 0),
          destinationPath: destPath,
        );
        if (mounted) {
          _updateExplorerState(() {
            _downloadingFolders.add(downloadItem!);
          });
        }
      }

      final outcome = await downloadFolderOnWeb(
        session: widget.session,
        folderDirName: folderDirName,
        files: webFiles,
        emptySubdirs: emptySubdirs,
        maxWorkers: _effectiveMaxUploadWorkers,
        bucket: initialBucket,
        shouldAbort: () =>
            isDownloadCancelled ||
            !mounted ||
            !_isSameBucketSession(initialBucket, initialBucketGen),
        confirmOverwrite: (conflictCount, previewPath) async {
          if (!mounted) return false;
          return confirmOverwriteFilesDialog(
            context: context,
            isCupertino: _isCupertino,
            isFluent: _isFluent,
            conflictCount: conflictCount,
            targetBaseDirPath: previewPath,
            returnFocusNode: _lastTriggerFocusNode ?? _explorerFocusNode,
          );
        },
        onProgress: (currentFileName, completed, failed) {
          ensureDownloadTileInitialized('Downloads/$folderDirName');
          final active = downloadItem!;
          active.currentFileName = currentFileName;
          active.completedFiles = completed + failed;
          active.progress = webFiles.isEmpty
              ? 1.0
              : (active.completedFiles / webFiles.length).clamp(0.0, 1.0);
          final pct = (active.progress * 100).toInt();
          final stepL10n = mounted ? context.l10n : downloadL10n;
          active.status = stepL10n.filesDownloadedProgress(
            active.completedFiles,
            webFiles.length,
            pct,
          );
          final now = DateTime.now().millisecondsSinceEpoch;
          if (now - lastUiUpdateMs >= 80 ||
              active.completedFiles == webFiles.length) {
            lastUiUpdateMs = now;
            if (mounted) _updateExplorerState(() {});
          }
        },
      );

      if (outcome == null ||
          !mounted ||
          isDownloadCancelled ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        downloadItem?.timer?.cancel();
        if (downloadItem != null) {
          if (mounted) {
            _updateExplorerState(() {
              _downloadingFolders.remove(downloadItem);
            });
          } else {
            _downloadingFolders.remove(downloadItem);
          }
        }
        return;
      }

      ensureDownloadTileInitialized(outcome.destinationLabel);
      final activeItem = downloadItem!;
      final l10n = context.l10n;
      activeItem.destinationPath = outcome.destinationLabel;
      activeItem.progress = 1.0;
      activeItem.currentFileName = null;
      if (outcome.failedFiles == 0) {
        activeItem.status = outcome.downloadedFiles > 0
            ? l10n.filesDownloadedProgress(
                outcome.downloadedFiles,
                outcome.downloadedFiles,
                100,
              )
            : l10n.downloadedEmptyFolderStatus;
      } else {
        activeItem.status = l10n.downloadedWithFailuresStatus(
          outcome.downloadedFiles,
          outcome.failedFiles,
        );
      }
      _updateExplorerState(() {});

      final messenger = ScaffoldMessenger.of(context);
      messenger.hideCurrentSnackBar();
      final targetLabel = outcome.destinationLabel;
      final dlCount = outcome.downloadedFiles;
      final failCount = outcome.failedFiles;

      if (dlCount > 0 && failCount == 0) {
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_success'),
            content: Text(
              dlCount == 1
                  ? l10n.downloadedFolderSingleFileSnackbar(
                      folderDirName,
                      targetLabel,
                    )
                  : l10n.downloadedFolderMultipleFilesSnackbar(
                      folderDirName,
                      dlCount,
                      targetLabel,
                    ),
            ),
            backgroundColor: Colors.teal,
            duration: const Duration(seconds: 4),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadedFolderSuccessAnnouncement(
            folderDirName,
            dlCount,
            targetLabel,
          ),
        );
      } else if (dlCount > 0 && failCount > 0) {
        final formattedErr = S3nomiErrorFormatter.format(
          outcome.lastError,
          l10n,
          errorCode: outcome.lastErrorCode,
        );
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_warning'),
            content: Text(
              l10n.downloadedFolderWarningSnackbar(
                dlCount,
                targetLabel,
                failCount,
                formattedErr,
              ),
            ),
            backgroundColor: Colors.orange,
            duration: const Duration(seconds: 6),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadedFolderWarningAnnouncement(
            dlCount,
            failCount,
            targetLabel,
          ),
        );
      } else if (dlCount == 0 && failCount > 0) {
        final formattedErr = S3nomiErrorFormatter.format(
          outcome.lastError,
          l10n,
          errorCode: outcome.lastErrorCode,
        );
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_failed'),
            content: Text(
              l10n.failedToDownloadFolderSnackbar(folderDirName, formattedErr),
            ),
            backgroundColor: Colors.red,
            duration: const Duration(seconds: 6),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.failedToDownloadFolderAnnouncement(folderDirName, formattedErr),
        );
      } else {
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_success'),
            content: Text(
              l10n.downloadedEmptyFolderSnackbar(folderDirName, targetLabel),
            ),
            backgroundColor: Colors.teal,
            duration: const Duration(seconds: 4),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadedEmptyFolderAnnouncement(folderDirName, targetLabel),
        );
      }

      activeItem.timer = Timer(const Duration(milliseconds: 2500), () {
        if (mounted) {
          _updateExplorerState(() {
            _downloadingFolders.remove(activeItem);
          });
        } else {
          _downloadingFolders.remove(activeItem);
        }
      });
    } catch (e) {
      if (downloadItem != null && mounted) {
        _updateExplorerState(() {
          _downloadingFolders.remove(downloadItem);
        });
      }
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, l10n);
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_failed'),
            content: Text(l10n.downloadFolderFailedSnackbar(cleanErr)),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.downloadFolderFailedSnackbar(cleanErr),
        );
      }
    } finally {
      if (cancelDownload != null) {
        _activeTransferCancels.remove(cancelDownload);
      }
      if (_bucketSwitchGeneration == initialBucketGen &&
          widget.session.currentBucket() == initialBucket) {
        _inFlightDownloadKeys.remove(normalizedPrefix);
      }
    }
  }

  Future<void> _pickAndUploadFolderOnWeb() async {
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _bucketSwitchGeneration;
    final initialPrefix = _currentPrefix;
    try {
      final picked = await pickDirectoryForUploadOnWeb();
      if (picked == null ||
          !mounted ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }
      await _uploadWebSliceEntriesRecursive(
        picked: picked,
        bucket: initialBucket,
        prefix: initialPrefix,
        emitCompletionSnackbars: true,
      );
    } catch (e, st) {
      debugPrint('Web folder picker upload error: $e\n$st');
      logStderr('Web folder picker upload error: $e\n$st');
      if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
        final l10n = context.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, l10n);
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: SelectableText(
              l10n.folderPickerUploadErrorSnackbar(cleanErr),
            ),
            backgroundColor: Colors.red.shade800,
            duration: const Duration(seconds: 45),
            action: SnackBarAction(
              label: l10n.dismissUpper,
              textColor: Colors.white,
              onPressed: () => messenger.hideCurrentSnackBar(),
            ),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.folderPickerUploadErrorSnackbar(cleanErr),
        );
      }
    }
  }

  Future<({int uploadedCount, int errorCount})>
  _uploadWebSliceEntriesRecursive({
    required WebPickedDirectoryForUpload picked,
    required String bucket,
    required String prefix,
    required bool emitCompletionSnackbars,
  }) async {
    final initialBucket = bucket;
    final initialBucketGen = _bucketSwitchGeneration;
    var cleanPrefix = prefix.replaceAll(r'\', '/');
    while (cleanPrefix.startsWith('/')) {
      cleanPrefix = cleanPrefix.substring(1);
    }
    if (cleanPrefix.isNotEmpty && !cleanPrefix.endsWith('/')) {
      cleanPrefix = '$cleanPrefix/';
    }

    if (!widget.session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }

    final baseDirName = picked.folderName.trim().isNotEmpty
        ? picked.folderName.trim()
        : 'folder';
    final resolvedRootKey = '$cleanPrefix$baseDirName/';
    if (_hasAnyOverlappingFolderTransfer(resolvedRootKey)) {
      return (uploadedCount: 0, errorCount: 0);
    }

    final newFolderItems = <UploadingFolderItem>[];
    VoidCallback? cancelWebUpload;
    _updateExplorerState(() {
      _activeUploadRootPrefixes.add(resolvedRootKey);
    });

    try {
      final files = picked.files;
      final emptyFolderKeys =
          picked.emptyDirs
              .map((rel) {
                final cleanRel = rel
                    .replaceAll('\\', '/')
                    .replaceFirst(RegExp(r'^/+'), '');
                final withSlash = cleanRel.endsWith('/')
                    ? cleanRel
                    : '$cleanRel/';
                return '$resolvedRootKey$withSlash';
              })
              .toSet()
              .toList()
            ..sort();

      if (files.isEmpty) {
        final foldersToCreate = <String>{
          resolvedRootKey,
          ...emptyFolderKeys,
        }.toList()..sort();
        int createdFolders = 0;
        int folderErrorCount = 0;
        Object? folderCreateError;
        for (final folderKey in foldersToCreate) {
          if (!mounted ||
              !_isSameBucketSession(initialBucket, initialBucketGen)) {
            break;
          }
          try {
            final created = await widget.session.createFolder(
              folderPath: folderKey,
              bucket: initialBucket,
            );
            if (created) createdFolders++;
          } catch (e) {
            folderCreateError = e;
            folderErrorCount++;
          }
        }
        if (mounted && _isSameBucketSession(initialBucket, initialBucketGen)) {
          if (emitCompletionSnackbars) {
            unawaited(_loadStateFromRust());
          } else {
            _refreshLocalStateFromRust();
          }
          if (emitCompletionSnackbars &&
              createdFolders > 0 &&
              folderErrorCount == 0) {
            final l10n = context.l10n;
            final targetPrefixLabel = cleanPrefix.isEmpty
                ? l10n.rootCrumbLabel
                : cleanPrefix;
            ScaffoldMessenger.of(context)
              ..hideCurrentSnackBar()
              ..showSnackBar(
                SnackBar(
                  content: Text(
                    l10n.uploadedFolderIntoPrefixSnackbar(
                      baseDirName,
                      createdFolders,
                      targetPrefixLabel,
                    ),
                  ),
                  backgroundColor: Colors.green,
                ),
              );
            AppAccessibility.announce(
              context,
              l10n.uploadedFolderAnnouncement(baseDirName, createdFolders),
            );
          }
        }
        if (createdFolders == 0 && folderCreateError != null) {
          S3nomiErrorFormatter.throwPreservingStructuredError(
            folderCreateError,
          );
        }
        return (uploadedCount: createdFolders, errorCount: folderErrorCount);
      }

      final uploadL10n = context.l10n;
      final folderCounts = <String, int>{resolvedRootKey: files.length};
      for (final f in files) {
        final fileKey = '$resolvedRootKey${f.relPath.replaceAll('\\', '/')}';
        int slash = fileKey.indexOf('/', resolvedRootKey.length);
        while (slash != -1) {
          final subKey = fileKey.substring(0, slash + 1);
          folderCounts[subKey] = (folderCounts[subKey] ?? 0) + 1;
          slash = fileKey.indexOf('/', slash + 1);
        }
      }

      final folderItemMap = <String, UploadingFolderItem>{};
      final sortedSubKeys = folderCounts.keys.toList()..sort();
      for (final k in sortedSubKeys) {
        final total = folderCounts[k] ?? 0;
        final item = UploadingFolderItem(
          key: k,
          totalFiles: total,
          completedFiles: 0,
          progress: 0.0,
          status: uploadL10n.uploadingFolderConfirmingProgress(0, total),
        );
        folderItemMap[k] = item;
        newFolderItems.add(item);
      }

      _updateExplorerState(() {
        _uploadingFolders.addAll(newFolderItems);
      });

      if (!widget.session.hasCachedVaultKey() && !isFlutterTestEnvironment()) {
        await widget.session.warmVaultKey();
      }
      if (!mounted || !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return (uploadedCount: 0, errorCount: 0);
      }

      int uploadedCount = 0;
      int spooledCount = 0;
      int errorCount = 0;
      Object? lastError;
      int lastUiUpdateMs = 0;
      bool isCancelled = false;

      cancelWebUpload = () {
        if (isCancelled) return;
        isCancelled = true;
        TransferWorkerPoolLimiter.notifyWaiters();
        widget.session.cancelActiveTransfers();
      };
      _activeTransferCancels.add(cancelWebUpload);

      final desiredWorkers = files.length.clamp(1, _effectiveMaxUploadWorkers);
      final acquiredSlots = await TransferWorkerPoolLimiter.acquireWorkerSlots(
        desiredWorkers,
        shouldAbort: () =>
            isCancelled ||
            !_isSameBucketSession(initialBucket, initialBucketGen),
      );

      if (acquiredSlots > 0) {
        final workerCount = acquiredSlots.clamp(1, desiredWorkers);
        if (acquiredSlots > workerCount) {
          TransferWorkerPoolLimiter.releaseWorkerSlots(
            acquiredSlots - workerCount,
          );
        }
        int nextIdx = 0;

        Future<void> runWebSliceWorker() async {
          try {
            while (!isCancelled &&
                _isSameBucketSession(initialBucket, initialBucketGen)) {
              final i = nextIdx++;
              if (i >= files.length) break;
              final entry = files[i];
              final cleanRel = entry.relPath.replaceAll('\\', '/');
              final fileKey = '$resolvedRootKey$cleanRel';
              final fileName = cleanRel.substring(
                cleanRel.lastIndexOf('/') + 1,
              );
              final sizeStr = entry.sizeBytes > 0
                  ? ' (${formatBytes(bytes: BigInt.from(entry.sizeBytes))})'
                  : '';

              int statusSlash = fileKey.indexOf('/', cleanPrefix.length);
              while (statusSlash != -1) {
                final pref = fileKey.substring(0, statusSlash + 1);
                final item = folderItemMap[pref];
                if (item != null) {
                  final stepL10n = mounted ? context.l10n : uploadL10n;
                  item.currentFileName = '$fileName$sizeStr';
                  if (!item.isErrorStatus) {
                    item.status = stepL10n.uploadingFolderFileProgress(
                      '$fileName$sizeStr',
                      item.completedFiles,
                      item.totalFiles,
                    );
                  }
                }
                statusSlash = fileKey.indexOf('/', statusSlash + 1);
              }

              try {
                final meta = await streamUploadSlicesOnWeb(
                  session: widget.session,
                  getLength: entry.getLength,
                  openRead: entry.openRead,
                  key: fileKey,
                  isSync: !_fastMode,
                  bucket: initialBucket,
                  shouldAbort: () =>
                      isCancelled ||
                      !mounted ||
                      !_isSameBucketSession(initialBucket, initialBucketGen),
                );
                uploadedCount++;
                final dm = meta.dataMap.isNotEmpty ? meta.dataMap : 'spooled';
                if (dm == 'spooled') spooledCount++;
                int slash = fileKey.indexOf('/', cleanPrefix.length);
                while (slash != -1) {
                  final pref = fileKey.substring(0, slash + 1);
                  final item = folderItemMap[pref];
                  if (item != null) {
                    item.completedFiles++;
                    final processed = item.completedFiles + item.failedFiles;
                    item.progress = item.totalFiles > 0
                        ? (processed / item.totalFiles).clamp(0.0, 1.0)
                        : 1.0;
                    item.latestDatamap = dm;
                    item.isErrorStatus = false;
                    final doneL10n = mounted ? context.l10n : uploadL10n;
                    item.status = doneL10n.uploadingFolderConfirmingProgress(
                      item.completedFiles,
                      item.totalFiles,
                    );
                    if (item.key != resolvedRootKey &&
                        processed >= item.totalFiles) {
                      _uploadingFolders.remove(item);
                      folderItemMap.remove(pref);
                    }
                  }
                  slash = fileKey.indexOf('/', slash + 1);
                }
              } catch (e) {
                if (isCancelled || S3nomiErrorFormatter.isCancelled(e)) break;
                lastError = e;
                errorCount++;
                final errL10n = mounted ? context.l10n : uploadL10n;
                int slash = fileKey.indexOf('/', cleanPrefix.length);
                while (slash != -1) {
                  final pref = fileKey.substring(0, slash + 1);
                  final item = folderItemMap[pref];
                  if (item != null) {
                    item.failedFiles++;
                    item.isErrorStatus = true;
                    item.status = errL10n.uploadingFolderFileError(
                      fileName,
                      S3nomiErrorFormatter.format(e, errL10n),
                    );
                    final processed = item.completedFiles + item.failedFiles;
                    item.progress = item.totalFiles > 0
                        ? (processed / item.totalFiles).clamp(0.0, 1.0)
                        : 1.0;
                    if (item.key != resolvedRootKey &&
                        processed >= item.totalFiles) {
                      _uploadingFolders.remove(item);
                      folderItemMap.remove(pref);
                    }
                  }
                  slash = fileKey.indexOf('/', slash + 1);
                }
              }

              final now = DateTime.now().millisecondsSinceEpoch;
              if (now - lastUiUpdateMs >= 80 || i == files.length - 1) {
                lastUiUpdateMs = now;
                if (mounted &&
                    _isSameBucketSession(initialBucket, initialBucketGen)) {
                  _refreshLocalStateFromRust();
                }
              }
            }
          } finally {
            TransferWorkerPoolLimiter.releaseWorkerSlots(1);
          }
        }

        await Future.wait(
          List<Future<void>>.generate(workerCount, (_) => runWebSliceWorker()),
        );
      }

      if (!isCancelled &&
          mounted &&
          _isSameBucketSession(initialBucket, initialBucketGen)) {
        for (final emptyKey in emptyFolderKeys) {
          if (isCancelled ||
              !mounted ||
              !_isSameBucketSession(initialBucket, initialBucketGen)) {
            break;
          }
          try {
            await widget.session.createFolder(
              folderPath: emptyKey,
              bucket: initialBucket,
            );
          } catch (e) {
            lastError = e;
            errorCount++;
          }
        }
      }

      if (isCancelled ||
          !mounted ||
          !_isSameBucketSession(initialBucket, initialBucketGen)) {
        return (uploadedCount: uploadedCount, errorCount: errorCount);
      }

      if (uploadedCount == 0 && lastError != null) {
        S3nomiErrorFormatter.throwPreservingStructuredError(lastError);
      }

      final rootItem = folderItemMap[resolvedRootKey];
      if (rootItem != null && mounted) {
        final l10n = context.l10n;
        _updateExplorerState(() {
          rootItem.progress = 1.0;
          rootItem.isErrorStatus = false;
          rootItem.hasCustomStatus = true;
          rootItem.status = (_fastMode || spooledCount > 0)
              ? l10n.uploadedFilesToDiskStatus(uploadedCount)
              : l10n.uploadedFilesIntoFolderStatus(uploadedCount, baseDirName);
        });
      }

      if (emitCompletionSnackbars &&
          mounted &&
          _isSameBucketSession(initialBucket, initialBucketGen)) {
        unawaited(_loadStateFromRust());
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        if (errorCount > 0) {
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              key: const Key('snackbar_folder_upload_partial'),
              duration: const Duration(seconds: 45),
              backgroundColor: Colors.amber.shade900,
              content: SelectableText(
                l10n.partialFolderUploadWarningSnackbar(
                  uploadedCount,
                  files.length,
                  errorCount,
                  S3nomiErrorFormatter.format(lastError, l10n),
                ),
                style: const TextStyle(color: Colors.white),
              ),
              action: SnackBarAction(
                label: l10n.dismissUpper,
                textColor: Colors.white,
                onPressed: () => messenger.hideCurrentSnackBar(),
              ),
            ),
          );
        } else if (uploadedCount > 0) {
          final targetPrefixLabel = cleanPrefix.isEmpty
              ? l10n.rootCrumbLabel
              : cleanPrefix;
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              content: Text(
                l10n.uploadedFolderIntoPrefixSnackbar(
                  baseDirName,
                  uploadedCount,
                  targetPrefixLabel,
                ),
              ),
              backgroundColor: Colors.green,
            ),
          );
        }
        if (uploadedCount > 0) {
          AppAccessibility.announce(
            context,
            l10n.uploadedFolderAnnouncement(baseDirName, uploadedCount),
          );
        }
      }

      return (uploadedCount: uploadedCount, errorCount: errorCount);
    } finally {
      if (cancelWebUpload != null) {
        _activeTransferCancels.remove(cancelWebUpload);
      }
      if (mounted && newFolderItems.isNotEmpty) {
        _updateExplorerState(() {
          for (final item in newFolderItems) {
            _uploadingFolders.remove(item);
          }
        });
      }
      if (_bucketSwitchGeneration == initialBucketGen &&
          widget.session.currentBucket() == initialBucket) {
        _activeUploadRootPrefixes.remove(resolvedRootKey);
      }
    }
  }
}
