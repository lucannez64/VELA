import { useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { useApp, VaultItem } from '../context/AppContext';
import { t, tp, locale } from '../i18n';

interface ConflictItem {
  item_id: string;
  local_version: VaultItem;
  server_version: VaultItem;
  conflict_detected_at: string;
}

interface Props {
  conflicts: ConflictItem[];
  onResolved: () => void;
  onClose: () => void;
}

export default function ConflictResolution({ conflicts, onResolved, onClose }: Props) {
  const { showToast } = useApp();
  const [currentIndex, setCurrentIndex] = useState(0);
  const conflict = conflicts[currentIndex];

  const handleKeepLocal = async () => {
    try {
      await invoke('update_item', { item: conflict.local_version });
      await invoke('resolve_conflict', { itemId: conflict.item_id, useLocal: true });
      showToast(t('conflictResolution.keptLocal'), 'success');
      moveToNext();
    } catch (e) {
      showToast(t('conflictResolution.resolveFailed'), 'error');
    }
  };

  const handleKeepServer = async () => {
    try {
      await invoke('update_item', { item: conflict.server_version });
      await invoke('resolve_conflict', { itemId: conflict.item_id, useLocal: false });
      showToast(t('conflictResolution.keptServer'), 'success');
      moveToNext();
    } catch (e) {
      showToast(t('conflictResolution.resolveFailed'), 'error');
    }
  };

  const handleKeepBoth = async () => {
    try {
      const duplicated = {
        ...conflict.local_version,
        id: '',
        name: t('conflictResolution.copyName', { name: conflict.local_version.name }),
      };
      await invoke('add_item', { item: duplicated });
      await invoke('resolve_conflict', { itemId: conflict.item_id, useLocal: true });
      showToast(t('conflictResolution.keptBoth'), 'success');
      moveToNext();
    } catch (e) {
      showToast(t('conflictResolution.resolveFailed'), 'error');
    }
  };

  const moveToNext = () => {
    if (currentIndex < conflicts.length - 1) {
      setCurrentIndex(prev => prev + 1);
    } else {
      onResolved();
    }
  };

  const formatDate = (dateStr: string) => {
    return new Date(dateStr).toLocaleString(locale, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  };

  const getChangedFields = () => {
    const local = conflict.local_version;
    const server = conflict.server_version;
    const changed: string[] = [];

    if (local.username !== server.username) changed.push('Username');
    if (local.password !== server.password) changed.push('Password');
    if (local.totp !== server.totp) changed.push('TOTP');
    if (local.notes !== server.notes) changed.push('Notes');
    if (local.url !== server.url) changed.push('URL');
    if (local.email !== server.email) changed.push('Email');
    if (local.card_number !== server.card_number) changed.push('Card number');
    if (local.card_exp !== server.card_exp) changed.push('Expiration');
    if (local.card_cvv !== server.card_cvv) changed.push('CVV');
    if (local.card_pin !== server.card_pin) changed.push('PIN');
    if (local.cardholder_name !== server.cardholder_name) changed.push('Cardholder name');
    if (local.secure_note_content !== server.secure_note_content) changed.push('Note content');

    return changed;
  };

  const changedFields = conflict ? getChangedFields() : [];

  const fieldLabel = (field: string) => {
    switch (field) {
      case 'Username': return t('common.username');
      case 'Password': return t('common.password');
      case 'TOTP': return t('common.totp');
      default: return field;
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4" onClick={onClose}>
      <div
        className="bg-surface-container w-full max-w-3xl max-h-[90vh] overflow-y-auto rounded-2xl shadow-2xl border border-amber-500/30"
        onClick={e => e.stopPropagation()}
      >
        <div className="p-6 border-b border-outline-variant/10">
          <div className="flex items-center gap-3 mb-2">
            <span className="material-symbols-outlined text-amber-500">warning</span>
            <h2 className="font-headline text-2xl font-bold text-on-surface">
              {t('conflictResolution.title', { name: conflict?.local_version.name })}
            </h2>
          </div>
          <p className="text-on-surface-variant">
            {t('conflictResolution.choose')}
          </p>
          <div className="flex items-center gap-2 mt-2">
            <span className="text-xs text-amber-500 font-label">
              {tp(conflicts.length, 'conflictResolution.counterOne', 'conflictResolution.counterOther', { current: currentIndex + 1, total: conflicts.length })}
            </span>
          </div>
        </div>

        <div className="p-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="p-6 bg-surface-container-high rounded-xl border border-outline-variant/5">
              <div className="flex items-center justify-between mb-4">
                <h3 className="font-headline font-bold text-on-surface">{t('conflictResolution.thisDevice')}</h3>
                <span className="text-xs text-on-surface-variant font-mono">
                  {formatDate(conflict?.local_version.updated_at || '')}
                </span>
              </div>
              <div className="space-y-3">
                {changedFields.includes('Username') && (
                  <div>
                    <span className="text-xs text-amber-500 font-label">{fieldLabel('Username')}</span>
                    <p className="text-sm text-on-surface">{conflict?.local_version.username || t('common.none')}</p>
                  </div>
                )}
                {changedFields.includes('Password') && (
                  <div>
                    <span className="text-xs text-amber-500 font-label">{fieldLabel('Password')}</span>
                    <p className="text-sm text-on-surface font-mono">{t('conflictResolution.changed')}</p>
                  </div>
                )}
                {changedFields.includes('TOTP') && (
                  <div>
                    <span className="text-xs text-amber-500 font-label">{fieldLabel('TOTP')}</span>
                    <p className="text-sm text-on-surface">
                      {conflict?.local_version.totp || t('common.none')}
                    </p>
                  </div>
                )}
              </div>
            </div>

            <div className="p-6 bg-surface-container-high rounded-xl border border-outline-variant/5">
              <div className="flex items-center justify-between mb-4">
                <h3 className="font-headline font-bold text-on-surface">{t('conflictResolution.serverVersion')}</h3>
                <span className="text-xs text-on-surface-variant font-mono">
                  {formatDate(conflict?.server_version.updated_at || '')}
                </span>
              </div>
              <div className="space-y-3">
                {changedFields.includes('Username') && (
                  <div>
                    <span className="text-xs text-amber-500 font-label">{fieldLabel('Username')}</span>
                    <p className="text-sm text-on-surface">{conflict?.server_version.username || t('common.none')}</p>
                  </div>
                )}
                {changedFields.includes('Password') && (
                  <div>
                    <span className="text-xs text-amber-500 font-label">{fieldLabel('Password')}</span>
                    <p className="text-sm text-on-surface font-mono">{t('conflictResolution.changed')}</p>
                  </div>
                )}
                {changedFields.includes('TOTP') && (
                  <div>
                    <span className="text-xs text-amber-500 font-label">{fieldLabel('TOTP')}</span>
                    <p className="text-sm text-on-surface">
                      {conflict?.server_version.totp || t('common.none')}
                    </p>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row gap-4 p-6 border-t border-outline-variant/10">
          <button
            onClick={handleKeepLocal}
            className="flex-1 py-3 bg-surface-container-highest text-on-surface rounded-xl font-medium hover:bg-surface-bright transition-colors"
          >
            {t('conflictResolution.keepThisDevice')}
          </button>
          <button
            onClick={handleKeepServer}
            className="flex-1 py-3 bg-surface-container-highest text-on-surface rounded-xl font-medium hover:bg-surface-bright transition-colors"
          >
            {t('conflictResolution.keepServer')}
          </button>
          <button
            onClick={handleKeepBoth}
            className="flex-1 py-3 bg-primary/20 text-primary rounded-xl font-medium hover:bg-primary/30 transition-colors"
          >
            {t('conflictResolution.keepBoth')}
          </button>
        </div>
      </div>
    </div>
  );
}
