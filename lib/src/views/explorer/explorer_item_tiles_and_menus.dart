part of "../bucket_explorer_view.dart";

extension _ExplorerItemTilesAndMenus on _StorageExplorerViewState {
  Future<void> _showFolderContextMenu(
    BuildContext context,
    Offset globalPosition,
    String folder, {
    FocusNode? returnFocusNode,
  }) async {
    final triggerNode = returnFocusNode ?? _getFolderOptionsFocusNode(folder);
    _lastTriggerFocusNode = triggerNode;
    final overlay =
        Overlay.maybeOf(context)?.context.findRenderObject() as RenderBox?;
    final position = overlay != null
        ? RelativeRect.fromRect(
            globalPosition & Size.zero,
            Offset.zero & overlay.size,
          )
        : RelativeRect.fromLTRB(
            globalPosition.dx,
            globalPosition.dy,
            globalPosition.dx,
            globalPosition.dy,
          );

    final openIcon = _isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.folder_open,
            size: 20,
            color: Colors.amber,
          )
        : (_isFluent
              ? const Icon(
                  fluent.FluentIcons.folder_open,
                  size: 18,
                  color: Colors.amber,
                )
              : const Icon(Icons.folder_open, size: 20, color: Colors.amber));
    final downloadFolderIcon = _isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.cloud_download,
            size: 20,
            color: Colors.blueAccent,
          )
        : (_isFluent
              ? const Icon(
                  fluent.FluentIcons.download,
                  size: 18,
                  color: Colors.blueAccent,
                )
              : const Icon(
                  Icons.download_for_offline_outlined,
                  size: 20,
                  color: Colors.blueAccent,
                ));
    final deleteFolderIcon = _isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.trash,
            size: 20,
            color: Colors.redAccent,
          )
        : (_isFluent
              ? const Icon(
                  fluent.FluentIcons.delete,
                  size: 18,
                  color: Colors.redAccent,
                )
              : const Icon(
                  Icons.delete_outline,
                  size: 20,
                  color: Colors.redAccent,
                ));

    final l10n = context.l10n;
    final selectedValue = await showMenu<String>(
      context: context,
      position: position,
      items: [
        PopupMenuItem<String>(
          key: AppKeys.menuItemOpenFolder,
          value: 'open',
          child: Row(
            children: [
              openIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.openFolderMenu)),
            ],
          ),
        ),
        PopupMenuItem<String>(
          key: AppKeys.menuItemDownloadFolder,
          value: 'download',
          child: Row(
            children: [
              downloadFolderIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.downloadFolderMenu)),
            ],
          ),
        ),
        PopupMenuItem<String>(
          key: AppKeys.menuItemDeleteFolder,
          value: 'delete',
          child: Row(
            children: [
              deleteFolderIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.deleteFolderMenu)),
            ],
          ),
        ),
      ],
    );

    if (!mounted) return;
    if (selectedValue == null) {
      AppAccessibility.restoreFocus(triggerNode, _explorerFocusNode);
      return;
    }

    switch (selectedValue) {
      case 'open':
        _navigateIntoFolder(folder);
        break;
      case 'download':
        await _downloadFolder(folder);
        if (mounted) {
          AppAccessibility.restoreFocus(triggerNode, _explorerFocusNode);
        }
        break;
      case 'delete':
        await _promptAndDeleteFolder(folder, returnFocusNode: triggerNode);
        break;
    }
  }

  Future<void> _showFileContextMenu(
    BuildContext context,
    Offset globalPosition,
    int idx,
    ObjectMetadata item, {
    FocusNode? returnFocusNode,
  }) async {
    final triggerNode = returnFocusNode ?? _getObjectOptionsFocusNode(item.key);
    _lastTriggerFocusNode = triggerNode;
    final overlay =
        Overlay.maybeOf(context)?.context.findRenderObject() as RenderBox?;
    final position = overlay != null
        ? RelativeRect.fromRect(
            globalPosition & Size.zero,
            Offset.zero & overlay.size,
          )
        : RelativeRect.fromLTRB(
            globalPosition.dx,
            globalPosition.dy,
            globalPosition.dx,
            globalPosition.dy,
          );

    final downloadFileIcon = _isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.cloud_download,
            size: 20,
            color: Colors.blueAccent,
          )
        : (_isFluent
              ? const Icon(
                  fluent.FluentIcons.download,
                  size: 18,
                  color: Colors.blueAccent,
                )
              : const Icon(
                  Icons.download_for_offline_outlined,
                  size: 20,
                  color: Colors.blueAccent,
                ));
    final previewFileIcon = _isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.shield,
            size: 20,
            color: Colors.indigoAccent,
          )
        : (_isFluent
              ? const Icon(
                  fluent.FluentIcons.shield,
                  size: 18,
                  color: Colors.indigoAccent,
                )
              : const Icon(
                  Icons.shield_outlined,
                  size: 20,
                  color: Colors.indigoAccent,
                ));
    final inspectFileIcon = _isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.graph_square,
            size: 20,
            color: Colors.teal,
          )
        : (_isFluent
              ? const Icon(
                  fluent.FluentIcons.analytics_view,
                  size: 18,
                  color: Colors.teal,
                )
              : const Icon(
                  Icons.analytics_outlined,
                  size: 20,
                  color: Colors.teal,
                ));
    final deleteFileIcon = _isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.trash,
            size: 20,
            color: Colors.redAccent,
          )
        : (_isFluent
              ? const Icon(
                  fluent.FluentIcons.delete,
                  size: 18,
                  color: Colors.redAccent,
                )
              : const Icon(
                  Icons.delete_outline,
                  size: 20,
                  color: Colors.redAccent,
                ));

    final l10n = context.l10n;
    final selectedValue = await showMenu<String>(
      context: context,
      position: position,
      items: [
        PopupMenuItem<String>(
          key: AppKeys.menuItemDownloadFile,
          value: 'download',
          child: Row(
            children: [
              downloadFileIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.downloadFileMenu)),
            ],
          ),
        ),
        PopupMenuItem<String>(
          key: AppKeys.menuItemPreviewFile,
          value: 'preview',
          child: Row(
            children: [
              previewFileIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.secureDrmPreviewMenu)),
            ],
          ),
        ),
        PopupMenuItem<String>(
          key: AppKeys.menuItemInspectFile,
          value: 'inspect',
          child: Row(
            children: [
              inspectFileIcon,
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  l10n.inspectCoordinatesMenu,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ],
          ),
        ),
        PopupMenuItem<String>(
          key: AppKeys.menuItemDeleteFile,
          value: 'delete',
          child: Row(
            children: [
              deleteFileIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.deleteObjectMenu)),
            ],
          ),
        ),
      ],
    );

    if (!mounted) return;
    if (selectedValue == null) {
      AppAccessibility.restoreFocus(triggerNode, _explorerFocusNode);
      return;
    }

    switch (selectedValue) {
      case 'download':
        await _downloadObject(item.key);
        if (mounted) {
          AppAccessibility.restoreFocus(triggerNode, _explorerFocusNode);
        }
        break;
      case 'preview':
        AppAccessibility.recordTriggerFocus(triggerNode);
        _pendingRestoreObjectKeyBySession[identityHashCode(widget.session)] =
            item.key;
        _previewObjectSecureDrm(item);
        break;
      case 'inspect':
        AppAccessibility.recordTriggerFocus(triggerNode);
        _pendingRestoreObjectKeyBySession[identityHashCode(widget.session)] =
            item.key;
        widget.onInspectDurability(item);
        break;
      case 'delete':
        await _promptAndDeleteObject(item, returnFocusNode: triggerNode);
        break;
    }
  }

  Future<void> _promptAndDeleteFolder(
    String folder, {
    FocusNode? returnFocusNode,
  }) async {
    final normalizedPrefix = s3NormalizeFolderPrefix(folder);
    if (normalizedPrefix.isEmpty) return;
    if (_hasAnyOverlappingFolderTransfer(normalizedPrefix)) {
      if (mounted) {
        AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
      }
      return;
    }
    final initialBucket = widget.session.currentBucket();
    final confirmed = await _confirmDeleteFolderDialog(
      folder,
      returnFocusNode: returnFocusNode,
    );
    if (!mounted || widget.session.currentBucket() != initialBucket) return;
    if (confirmed) {
      if (_focusedFolderPrefix == folder) {
        _focusedFolderPrefix = null;
      }
      await _deleteFolder(folder);
      if (mounted) {
        AppAccessibility.restoreFocus(_explorerFocusNode);
      }
    } else {
      AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
    }
  }

  Future<void> _promptAndDeleteObject(
    ObjectMetadata item, {
    FocusNode? returnFocusNode,
  }) async {
    if (_hasAnyActiveObjectTransfer(item.key)) {
      if (mounted) {
        AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
      }
      return;
    }
    final initialBucket = widget.session.currentBucket();
    final confirmed = await _confirmDeleteFileDialog(
      item.key,
      returnFocusNode: returnFocusNode,
    );
    if (!mounted || widget.session.currentBucket() != initialBucket) return;
    if (confirmed) {
      if (_focusedObjectKey == item.key) {
        _focusedObjectKey = null;
      }
      await _deleteObject(item.key, bucket: initialBucket);
      if (mounted) {
        AppAccessibility.restoreFocus(_explorerFocusNode);
      }
    } else {
      AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
    }
  }

  bool _isEditingText() {
    final primary = FocusManager.instance.primaryFocus;
    final ctx = primary?.context;
    if (ctx == null) return false;
    if (ctx.widget is EditableText) return true;
    return ctx.findAncestorWidgetOfExactType<EditableText>() != null;
  }

  void _handleRefresh() {
    unawaited(
      _loadStateFromRust(syncGateway: true, showSyncErrorSnackBar: true),
    );
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.storageObjectsRefreshedAnnouncement,
      );
    }
  }

  void _handleDeleteShortcut() {
    if (_isEditingText()) return;

    String? targetFolder;
    for (final entry in _folderScopeFocusNodes.entries) {
      if (entry.value.hasFocus) {
        targetFolder = entry.key;
        break;
      }
    }
    targetFolder ??= _focusedFolderPrefix;

    String? targetObjectKey;
    for (final entry in _objectScopeFocusNodes.entries) {
      if (entry.value.hasFocus) {
        targetObjectKey = entry.key;
        break;
      }
    }
    targetObjectKey ??= _focusedObjectKey;

    if (targetObjectKey != null) {
      final idx = _files.indexWhere((f) => f.key == targetObjectKey);
      if (idx >= 0) {
        final item = _files[idx];
        unawaited(
          _promptAndDeleteObject(
            item,
            returnFocusNode:
                _objectTileFocusNodes[item.key] ?? _explorerFocusNode,
          ),
        );
        return;
      }
    }

    if (targetFolder != null && _subfolders.contains(targetFolder)) {
      unawaited(
        _promptAndDeleteFolder(
          targetFolder,
          returnFocusNode:
              _folderTileFocusNodes[targetFolder] ?? _explorerFocusNode,
        ),
      );
    }
  }

  IconData _getFileIcon(String key) {
    final lower = key.toLowerCase();
    if (lower.endsWith('.txt') ||
        lower.endsWith('.md') ||
        lower.endsWith('.doc')) {
      return Icons.description_outlined;
    } else if (lower.endsWith('.png') ||
        lower.endsWith('.jpg') ||
        lower.endsWith('.svg')) {
      return Icons.image_outlined;
    } else if (lower.endsWith('.json') ||
        lower.endsWith('.yaml') ||
        lower.endsWith('.xml') ||
        lower.endsWith('.rs') ||
        lower.endsWith('.dart') ||
        lower.endsWith('.js')) {
      return Icons.data_object_outlined;
    } else if (lower.endsWith('.zip') ||
        lower.endsWith('.tar') ||
        lower.endsWith('.gz')) {
      return Icons.folder_zip_outlined;
    } else {
      return Icons.lock;
    }
  }

  IconData _getCupertinoFileIcon(String key) {
    final lower = key.toLowerCase();
    if (lower.endsWith('.txt') ||
        lower.endsWith('.md') ||
        lower.endsWith('.doc')) {
      return cupertino.CupertinoIcons.doc_text;
    } else if (lower.endsWith('.png') ||
        lower.endsWith('.jpg') ||
        lower.endsWith('.svg')) {
      return cupertino.CupertinoIcons.photo;
    } else if (lower.endsWith('.json') ||
        lower.endsWith('.yaml') ||
        lower.endsWith('.xml') ||
        lower.endsWith('.rs') ||
        lower.endsWith('.dart') ||
        lower.endsWith('.js')) {
      return cupertino.CupertinoIcons.chevron_left_slash_chevron_right;
    } else if (lower.endsWith('.zip') ||
        lower.endsWith('.tar') ||
        lower.endsWith('.gz')) {
      return cupertino.CupertinoIcons.archivebox;
    } else {
      return cupertino.CupertinoIcons.lock_fill;
    }
  }

  IconData _getFluentFileIcon(String key) {
    final lower = key.toLowerCase();
    if (lower.endsWith('.txt') ||
        lower.endsWith('.md') ||
        lower.endsWith('.doc')) {
      return fluent.FluentIcons.page;
    } else if (lower.endsWith('.png') ||
        lower.endsWith('.jpg') ||
        lower.endsWith('.svg')) {
      return fluent.FluentIcons.photo2;
    } else if (lower.endsWith('.json') ||
        lower.endsWith('.yaml') ||
        lower.endsWith('.xml') ||
        lower.endsWith('.rs') ||
        lower.endsWith('.dart') ||
        lower.endsWith('.js')) {
      return fluent.FluentIcons.code;
    } else if (lower.endsWith('.zip') ||
        lower.endsWith('.tar') ||
        lower.endsWith('.gz')) {
      return fluent.FluentIcons.archive;
    } else {
      return fluent.FluentIcons.lock;
    }
  }

  Widget _buildBreadcrumbs() {
    return ExplorerBreadcrumbBar(
      currentPrefix: _currentPrefix,
      selectedBucket: _selectedBucket,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      onNavigateUp: _navigateUp,
      onNavigateToPrefix: _navigateToPrefix,
      onNewFolder: _showNewFolderDialog,
      upButtonFocusNode: _upButtonFocusNode,
      newFolderFocusNode: _newFolderFocusNode,
    );
  }

  Widget _buildScanningFolderTile(String folderName) {
    return ScanningFolderTile(
      folderName: folderName,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
    );
  }

  Widget _buildUploadingFolderTile(
    UploadingFolderItem item, {
    Key? indicatorKey,
  }) {
    return UploadingFolderTile(
      item: item,
      currentPrefix: _currentPrefix,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      onTap: () => _navigateIntoFolder(item.key),
      indicatorKey: indicatorKey,
    );
  }

  Widget _buildDownloadingFolderTile(DownloadingFolderItem item) {
    return DownloadingFolderTile(
      item: item,
      currentPrefix: _currentPrefix,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      onTap: item.key == _currentPrefix
          ? null
          : () => _navigateIntoFolder(item.key),
    );
  }

  Widget _buildDeletingFolderTile(DeletingFolderItem item) {
    return DeletingFolderTile(
      item: item,
      currentPrefix: _currentPrefix,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
    );
  }

  Widget _buildFolderTile(int idx, String folder) {
    final l10n = context.l10n;
    final cleanFolder = s3NormalizeFolderPrefix(folder);
    final cleanCurrent = s3NormalizeFolderPrefix(_currentPrefix);
    final displayName =
        (cleanFolder.isNotEmpty && cleanFolder.startsWith(cleanCurrent))
        ? cleanFolder.substring(cleanCurrent.length)
        : folder;
    final folderScopeNode = _getFolderScopeFocusNode(folder);
    final folderTileNode = _getFolderTileFocusNode(folder);
    final folderOptionsNode = _getFolderOptionsFocusNode(folder);

    final folderIcon = _isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.folder_fill,
            color: cupertino.CupertinoColors.systemYellow,
            size: 28,
          )
        : (_isFluent
              ? const Icon(
                  fluent.FluentIcons.folder_fill,
                  color: Colors.amber,
                  size: 26,
                )
              : const Icon(Icons.folder, color: Colors.amber, size: 28));

    final chevronIcon = _isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.chevron_right,
            size: 16,
            color: cupertino.CupertinoColors.systemGrey,
          )
        : (_isFluent
              ? const Icon(
                  fluent.FluentIcons.chevron_right,
                  size: 12,
                  color: Colors.grey,
                )
              : const Icon(Icons.chevron_right, color: Colors.grey));

    Widget buildOptionsButton(BuildContext btnContext) {
      if (_isCupertino) {
        return Focus(
          skipTraversal: true,
          child: Tooltip(
            message: l10n.folderOptionsTooltip,
            child: cupertino.CupertinoButton(
              key: AppKeys.folderOptions(idx),
              focusNode: folderOptionsNode,
              padding: EdgeInsets.zero,
              minimumSize: const Size(48, 48),
              onPressed: () {
                final box = btnContext.findRenderObject() as RenderBox?;
                final pos = box != null
                    ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                    : Offset.zero;
                unawaited(
                  _showFolderContextMenu(
                    btnContext,
                    pos,
                    folder,
                    returnFocusNode: folderOptionsNode,
                  ),
                );
              },
              child: const Icon(
                cupertino.CupertinoIcons.ellipsis,
                color: cupertino.CupertinoColors.systemGrey,
                size: 20,
              ),
            ),
          ),
        );
      } else if (_isFluent) {
        return Focus(
          skipTraversal: true,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: Tooltip(
              message: l10n.folderOptionsTooltip,
              child: fluent.IconButton(
                key: AppKeys.folderOptions(idx),
                focusNode: folderOptionsNode,
                icon: const Icon(
                  fluent.FluentIcons.more,
                  color: Colors.grey,
                  size: 16,
                ),
                onPressed: () {
                  final box = btnContext.findRenderObject() as RenderBox?;
                  final pos = box != null
                      ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                      : Offset.zero;
                  unawaited(
                    _showFolderContextMenu(
                      btnContext,
                      pos,
                      folder,
                      returnFocusNode: folderOptionsNode,
                    ),
                  );
                },
              ),
            ),
          ),
        );
      } else {
        return Focus(
          skipTraversal: true,
          child: IconButton(
            key: AppKeys.folderOptions(idx),
            focusNode: folderOptionsNode,
            icon: const Icon(Icons.more_vert, color: Colors.grey),
            tooltip: l10n.folderOptionsTooltip,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            onPressed: () {
              final box = btnContext.findRenderObject() as RenderBox?;
              final pos = box != null
                  ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                  : Offset.zero;
              unawaited(
                _showFolderContextMenu(
                  btnContext,
                  pos,
                  folder,
                  returnFocusNode: folderOptionsNode,
                ),
              );
            },
          ),
        );
      }
    }

    return Semantics(
      container: true,
      button: true,
      label: l10n.folderTileSemantic(displayName),
      child: Focus(
        focusNode: folderScopeNode,
        skipTraversal: true,
        onFocusChange: (hasFocus) {
          if (hasFocus) {
            _focusedFolderPrefix = folder;
            _focusedObjectKey = null;
          } else if (!_doesFolderRowHaveFocus(folder) &&
              _focusedFolderPrefix == folder) {
            _focusedFolderPrefix = null;
          }
        },
        child: GestureDetector(
          key: AppKeys.folderGesture(idx),
          behavior: HitTestBehavior.opaque,
          onSecondaryTapDown: (details) => unawaited(
            _showFolderContextMenu(
              context,
              details.globalPosition,
              folder,
              returnFocusNode: folderTileNode,
            ),
          ),
          onLongPressStart: (details) => unawaited(
            _showFolderContextMenu(
              context,
              details.globalPosition,
              folder,
              returnFocusNode: folderTileNode,
            ),
          ),
          child: ListTile(
            key: AppKeys.folderTile(idx),
            focusNode: folderTileNode,
            leading: folderIcon,
            title: Text(
              displayName,
              style: TextStyle(
                fontWeight: FontWeight.bold,
                fontSize: 15,
                fontFamily: _isCupertino
                    ? '.SF Pro Text'
                    : (_isFluent ? 'Segoe UI' : null),
              ),
            ),
            subtitle: Text(
              l10n.folderTileSubtitle(folder),
              style: TextStyle(
                fontSize: 12,
                fontFamily: _isCupertino
                    ? '.SF Pro Text'
                    : (_isFluent ? 'Segoe UI' : null),
              ),
            ),
            onTap: () => _navigateIntoFolder(folder),
            trailing: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Builder(
                  builder: (btnContext) {
                    return Semantics(
                      button: true,
                      label: l10n.optionsForFolderSemantic(displayName),
                      child: buildOptionsButton(btnContext),
                    );
                  },
                ),
                chevronIcon,
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildObjectTile(int idx) {
    final l10n = context.l10n;
    final item = _files[idx];
    final displayName = item.getDisplayName(prefix: _currentPrefix);
    final kbSize = (item.sizeBytes.toInt() / 1024).toStringAsFixed(2);
    final objectScopeNode = _getObjectScopeFocusNode(item.key);
    final objectTileNode = _getObjectTileFocusNode(item.key);
    final objectOptionsNode = _getObjectOptionsFocusNode(item.key);
    final isDark =
        Theme.of(context).brightness == Brightness.dark ||
        (_isCupertino &&
            cupertino.CupertinoTheme.of(context).brightness ==
                Brightness.dark) ||
        (_isFluent &&
            fluent.FluentTheme.maybeOf(context)?.brightness ==
                fluent.Brightness.dark);
    final spooledFg = isDark ? Colors.amber.shade300 : const Color(0xFF78350F);
    final spooledBorder = isDark
        ? Colors.amber.shade400
        : Colors.amber.shade700;

    final fileIcon = _isCupertino
        ? Icon(
            _getCupertinoFileIcon(item.key),
            color: cupertino.CupertinoColors.activeBlue,
            size: 26,
          )
        : (_isFluent
              ? Icon(
                  _getFluentFileIcon(item.key),
                  color: Colors.blueAccent,
                  size: 24,
                )
              : Icon(_getFileIcon(item.key), color: Colors.blueAccent));

    final datamapCheckIcon = _isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.check_mark_circled_solid,
            size: 16,
            color: cupertino.CupertinoColors.systemGreen,
          )
        : (_isFluent
              ? const Icon(
                  fluent.FluentIcons.completed_solid,
                  size: 16,
                  color: Colors.green,
                )
              : const Icon(Icons.check_circle, size: 16, color: Colors.green));

    final spooledIcon = _isCupertino
        ? Icon(cupertino.CupertinoIcons.clock, size: 12, color: spooledFg)
        : (_isFluent
              ? Icon(fluent.FluentIcons.clock, size: 12, color: spooledFg)
              : Icon(Icons.hourglass_top, size: 12, color: spooledFg));

    Widget buildOptionsButton(BuildContext btnContext) {
      if (_isCupertino) {
        return Focus(
          skipTraversal: true,
          child: Tooltip(
            message: l10n.optionsTooltip,
            child: cupertino.CupertinoButton(
              key: AppKeys.fileOptions(idx),
              focusNode: objectOptionsNode,
              padding: EdgeInsets.zero,
              minimumSize: const Size(48, 48),
              onPressed: () {
                final box = btnContext.findRenderObject() as RenderBox?;
                final pos = box != null
                    ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                    : Offset.zero;
                unawaited(
                  _showFileContextMenu(
                    btnContext,
                    pos,
                    idx,
                    item,
                    returnFocusNode: objectOptionsNode,
                  ),
                );
              },
              child: const Icon(
                cupertino.CupertinoIcons.ellipsis,
                color: cupertino.CupertinoColors.systemGrey,
                size: 20,
              ),
            ),
          ),
        );
      } else if (_isFluent) {
        return Focus(
          skipTraversal: true,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: Tooltip(
              message: l10n.optionsTooltip,
              child: fluent.IconButton(
                key: AppKeys.fileOptions(idx),
                focusNode: objectOptionsNode,
                icon: const Icon(
                  fluent.FluentIcons.more,
                  color: Colors.grey,
                  size: 16,
                ),
                onPressed: () {
                  final box = btnContext.findRenderObject() as RenderBox?;
                  final pos = box != null
                      ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                      : Offset.zero;
                  unawaited(
                    _showFileContextMenu(
                      btnContext,
                      pos,
                      idx,
                      item,
                      returnFocusNode: objectOptionsNode,
                    ),
                  );
                },
              ),
            ),
          ),
        );
      } else {
        return Focus(
          skipTraversal: true,
          child: IconButton(
            key: AppKeys.fileOptions(idx),
            focusNode: objectOptionsNode,
            icon: const Icon(Icons.more_vert, color: Colors.grey),
            tooltip: l10n.optionsTooltip,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            onPressed: () {
              final box = btnContext.findRenderObject() as RenderBox?;
              final pos = box != null
                  ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                  : Offset.zero;
              unawaited(
                _showFileContextMenu(
                  btnContext,
                  pos,
                  idx,
                  item,
                  returnFocusNode: objectOptionsNode,
                ),
              );
            },
          ),
        );
      }
    }

    return Semantics(
      container: true,
      label: l10n.objectTileSemantic(displayName, item.key, kbSize),
      child: Focus(
        focusNode: objectScopeNode,
        skipTraversal: true,
        onFocusChange: (hasFocus) {
          if (hasFocus) {
            _focusedObjectKey = item.key;
            _focusedFolderPrefix = null;
          } else if (!_doesObjectRowHaveFocus(item.key) &&
              _focusedObjectKey == item.key) {
            _focusedObjectKey = null;
          }
        },
        child: GestureDetector(
          key: AppKeys.fileGesture(idx),
          behavior: HitTestBehavior.opaque,
          onSecondaryTapDown: (details) => _showFileContextMenu(
            context,
            details.globalPosition,
            idx,
            item,
            returnFocusNode: objectTileNode,
          ),
          onLongPressStart: (details) => _showFileContextMenu(
            context,
            details.globalPosition,
            idx,
            item,
            returnFocusNode: objectTileNode,
          ),
          child: ListTile(
            key: AppKeys.fileTile(idx),
            focusNode: objectTileNode,
            onTap: () {
              _focusedObjectKey = item.key;
              _focusedFolderPrefix = null;
              objectTileNode.requestFocus();
            },
            leading: fileIcon,
            title: Text(
              displayName,
              style: TextStyle(
                fontWeight: FontWeight.w600,
                fontFamily: _isCupertino
                    ? '.SF Pro Text'
                    : (_isFluent ? 'Segoe UI' : null),
              ),
            ),
            subtitle: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  l10n.objectTileSubtitle(kbSize, item.key),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontFamily: _isCupertino
                        ? '.SF Pro Text'
                        : (_isFluent ? 'Segoe UI' : null),
                  ),
                ),
                const SizedBox(height: 3),
                if (item.dataMap == 'spooled' || item.dataMap.isEmpty)
                  Wrap(
                    children: [
                      Tooltip(
                        message: l10n.spooledBadgeTooltip,
                        child: Container(
                          key: AppKeys.spooledBadge(idx),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 6,
                            vertical: 2,
                          ),
                          decoration: BoxDecoration(
                            color: Colors.amber.withAlpha(40),
                            borderRadius: BorderRadius.circular(4),
                            border: Border.all(color: spooledBorder),
                          ),
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              spooledIcon,
                              const SizedBox(width: 4),
                              Text(
                                l10n.spooledBadgeLabel,
                                style: TextStyle(
                                  fontSize: 11,
                                  color: spooledFg,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                  )
                else if (s3IsCommittedDatamap(item.dataMap))
                  Tooltip(
                    message: l10n.confirmedOnAutonomiTooltip(item.dataMap),
                    child: Padding(
                      padding: const EdgeInsets.only(top: 2.0),
                      child: datamapCheckIcon,
                    ),
                  ),
              ],
            ),
            trailing: Builder(
              builder: (btnContext) {
                return Semantics(
                  button: true,
                  label: l10n.optionsForObjectSemantic(displayName),
                  child: buildOptionsButton(btnContext),
                );
              },
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildFastModeToggle() {
    final l10n = context.l10n;
    final semanticLabel = _fastMode
        ? l10n.fastModeActiveSemantic
        : l10n.syncModeActiveSemantic;
    final tooltipMsg = _fastMode ? l10n.fastModeTooltip : l10n.syncModeTooltip;

    void toggle() {
      _updateExplorerState(() => _fastMode = !_fastMode);
      widget.session.setFastMode(enabled: _fastMode);
      unawaited(
        AppPersistenceService.instance.persistUiPreferencesFromSession(
          widget.session,
        ),
      );
      if (mounted) {
        AppAccessibility.announce(
          context,
          _fastMode
              ? context.l10n.fastModeEnabledAnnouncement
              : context.l10n.syncModeEnabledAnnouncement,
        );
      }
    }

    if (_isCupertino) {
      final isDark =
          Theme.of(context).brightness == Brightness.dark ||
          cupertino.CupertinoTheme.of(context).brightness == Brightness.dark;
      final cupFastFg = _fastMode
          ? (isDark ? Colors.amber.shade200 : const Color(0xFF78350F))
          : (isDark ? Colors.tealAccent.shade200 : Colors.teal.shade900);
      return Tooltip(
        message: tooltipMsg,
        child: Semantics(
          button: true,
          label: semanticLabel,
          child: Focus(
            skipTraversal: true,
            child: cupertino.CupertinoButton(
              key: AppKeys.btnToggleFastMode,
              focusNode: _fastModeFocusNode,
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
              minimumSize: const Size(48, 48),
              color: _fastMode
                  ? cupertino.CupertinoColors.systemYellow.withAlpha(45)
                  : cupertino.CupertinoColors.systemTeal.withAlpha(45),
              borderRadius: BorderRadius.circular(16),
              onPressed: toggle,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(
                    _fastMode
                        ? cupertino.CupertinoIcons.bolt_fill
                        : cupertino.CupertinoIcons.cloud_fill,
                    size: 14,
                    color: cupFastFg,
                  ),
                  const SizedBox(width: 5),
                  Flexible(
                    child: Text(
                      _fastMode ? l10n.fastModeLabel : l10n.syncModeLabel,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: cupFastFg,
                        fontFamily: '.SF Pro Text',
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
    } else if (_isFluent) {
      return Tooltip(
        message: tooltipMsg,
        child: Semantics(
          button: true,
          label: semanticLabel,
          child: Focus(
            skipTraversal: true,
            child: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: fluent.Button(
                key: AppKeys.btnToggleFastMode,
                focusNode: _fastModeFocusNode,
                onPressed: toggle,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(
                      _fastMode
                          ? fluent.FluentIcons.lightning_bolt
                          : fluent.FluentIcons.cloud,
                      size: 14,
                      color: _fastMode ? Colors.amber.shade800 : Colors.teal,
                    ),
                    const SizedBox(width: 6),
                    Text(
                      _fastMode ? l10n.fastModeLabel : l10n.syncModeLabel,
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        fontFamily: 'Segoe UI',
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      );
    } else {
      return Tooltip(
        message: tooltipMsg,
        child: Semantics(
          button: true,
          label: semanticLabel,
          child: Focus(
            skipTraversal: true,
            child: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: FilterChip(
                key: AppKeys.btnToggleFastMode,
                focusNode: _fastModeFocusNode,
                materialTapTargetSize: MaterialTapTargetSize.padded,
                selected: _fastMode,
                avatar: Icon(
                  _fastMode ? Icons.bolt : Icons.cloud_done,
                  size: 18,
                  color: _fastMode ? Colors.amber.shade800 : Colors.teal,
                ),
                label: Text(
                  _fastMode ? l10n.fastModeLabel : l10n.syncModeLabel,
                ),
                onSelected: (val) {
                  _updateExplorerState(() {
                    _fastMode = val;
                  });
                  widget.session.setFastMode(enabled: _fastMode);
                  unawaited(
                    AppPersistenceService.instance
                        .persistUiPreferencesFromSession(widget.session),
                  );
                  if (mounted) {
                    AppAccessibility.announce(
                      context,
                      _fastMode
                          ? context.l10n.fastModeEnabledAnnouncement
                          : context.l10n.syncModeEnabledAnnouncement,
                    );
                  }
                },
              ),
            ),
          ),
        ),
      );
    }
  }

  Widget _buildRefreshButton() {
    final l10n = context.l10n;
    if (_isCupertino) {
      return Semantics(
        button: true,
        label: l10n.refreshObjectsSemantic,
        child: Focus(
          skipTraversal: true,
          child: Tooltip(
            message: l10n.refreshObjectsTooltip,
            child: cupertino.CupertinoButton(
              key: AppKeys.btnRefreshObjects,
              focusNode: _refreshButtonFocusNode,
              padding: EdgeInsets.zero,
              minimumSize: const Size(48, 48),
              onPressed: _handleRefresh,
              child: const Icon(
                cupertino.CupertinoIcons.arrow_clockwise,
                size: 20,
              ),
            ),
          ),
        ),
      );
    } else if (_isFluent) {
      return Semantics(
        button: true,
        label: l10n.refreshObjectsSemantic,
        child: Focus(
          skipTraversal: true,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: Tooltip(
              message: l10n.refreshObjectsTooltip,
              child: fluent.IconButton(
                key: AppKeys.btnRefreshObjects,
                focusNode: _refreshButtonFocusNode,
                icon: const Icon(fluent.FluentIcons.refresh, size: 16),
                onPressed: _handleRefresh,
              ),
            ),
          ),
        ),
      );
    } else {
      return Semantics(
        button: true,
        label: l10n.refreshObjectsSemantic,
        child: Focus(
          skipTraversal: true,
          child: IconButton(
            key: AppKeys.btnRefreshObjects,
            focusNode: _refreshButtonFocusNode,
            icon: const Icon(Icons.refresh),
            tooltip: l10n.refreshObjectsTooltip,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            onPressed: _handleRefresh,
          ),
        ),
      );
    }
  }

  Widget _buildFabUpload() {
    final l10n = context.l10n;
    if (_isCupertino) {
      return Focus(
        skipTraversal: true,
        child: cupertino.CupertinoButton.filled(
          key: AppKeys.fabUpload,
          focusNode: _fabUploadFocusNode,
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 12),
          borderRadius: BorderRadius.circular(24),
          onPressed: _openUploadPickerMenu,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(
                cupertino.CupertinoIcons.cloud_upload,
                size: 20,
                color: cupertino.CupertinoColors.white,
              ),
              const SizedBox(width: 8),
              Text(
                l10n.uploadButton,
                style: const TextStyle(
                  fontWeight: FontWeight.w600,
                  color: cupertino.CupertinoColors.white,
                  fontFamily: '.SF Pro Text',
                ),
              ),
            ],
          ),
        ),
      );
    } else if (_isFluent) {
      return Focus(
        skipTraversal: true,
        child: fluent.FilledButton(
          key: AppKeys.fabUpload,
          focusNode: _fabUploadFocusNode,
          onPressed: _openUploadPickerMenu,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(
                fluent.FluentIcons.upload,
                size: 16,
                color: Colors.white,
              ),
              const SizedBox(width: 8),
              Text(
                l10n.uploadButton,
                style: const TextStyle(
                  fontWeight: FontWeight.w600,
                  color: Colors.white,
                  fontFamily: 'Segoe UI',
                ),
              ),
            ],
          ),
        ),
      );
    } else {
      return Focus(
        skipTraversal: true,
        child: FloatingActionButton.extended(
          key: AppKeys.fabUpload,
          focusNode: _fabUploadFocusNode,
          tooltip: l10n.uploadToBucketTooltip(_selectedBucket),
          onPressed: _openUploadPickerMenu,
          icon: const Icon(Icons.file_upload),
          label: Text(l10n.uploadButton),
        ),
      );
    }
  }
}
