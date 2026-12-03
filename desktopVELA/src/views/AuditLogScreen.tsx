import { useState, useEffect } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { useApp } from '../context/AppContext';
import { t, locale } from '../i18n';

interface AuditAction {
  action_type: string;
  // VaultSync
  chunk_count?: number;
  // DeviceEnrolled / DeviceRevoked
  device_id?: string;
  enrolling_device_id?: string;
  revoking_device_id?: string;
  // ShareSent / ShareReceived
  recipient_user_id?: string;
  sender_user_id?: string;
  // ItemAdded / ItemUpdated / ItemDeleted
  item_type?: string;
  // PasswordGenerated
  length?: number;
  // CredentialReleased
  caller?: string;
  domain?: string;
}

interface AuditEntry {
  id: string;
  timestamp: string;
  action: AuditAction;
  device_name: string;
}

const actionLabels: Record<string, { label: string; icon: string; color: string }> = {
  vault_sync: { label: t('audit.action.vaultSync'), icon: 'sync', color: 'text-primary' },
  vault_created: { label: t('audit.action.vaultCreated'), icon: 'add_circle', color: 'text-secondary' },
  vault_unlocked: { label: t('audit.action.vaultUnlocked'), icon: 'lock_open', color: 'text-primary' },
  vault_locked: { label: t('audit.action.vaultLocked'), icon: 'lock', color: 'text-on-surface-variant' },
  device_enrolled: { label: t('audit.action.deviceEnrolled'), icon: 'devices', color: 'text-secondary' },
  device_revoked: { label: t('audit.action.deviceRevoked'), icon: 'device_unknown', color: 'text-red-400' },
  share_sent: { label: t('audit.action.shareSent'), icon: 'send', color: 'text-primary' },
  share_received: { label: t('audit.action.shareReceived'), icon: 'inbox', color: 'text-secondary' },
  share_link_created: { label: t('audit.action.shareLinkCreated'), icon: 'link', color: 'text-primary' },
  share_link_revoked: { label: t('audit.action.shareLinkRevoked'), icon: 'link_off', color: 'text-on-surface-variant' },
  item_added: { label: t('audit.action.itemAdded'), icon: 'add', color: 'text-primary' },
  item_updated: { label: t('audit.action.itemUpdated'), icon: 'edit', color: 'text-secondary' },
  item_deleted: { label: t('audit.action.itemDeleted'), icon: 'delete', color: 'text-red-400' },
  password_generated: { label: t('audit.action.passwordGenerated'), icon: 'password', color: 'text-primary' },
  settings_changed: { label: t('audit.action.settingsChanged'), icon: 'settings', color: 'text-on-surface-variant' },
  // A plaintext credential was handed to a browser over IPC — the visible
  // counterpart of the audit entry, so a drain reads as a list of fills.
  credential_released: { label: t('audit.action.credentialReleased'), icon: 'key', color: 'text-primary' },
  // Red on purpose: this one reports that something already went wrong, not a
  // routine action.
  plaintext_identity_keys_migrated: {
    label: t('audit.action.plaintextMigrated'),
    icon: 'warning',
    color: 'text-red-400',
  },
};

function getActionDetails(action: AuditAction): string | null {
  switch (action.action_type) {
    case 'plaintext_identity_keys_migrated':
      return t('audit.plaintextMigration');
    case 'vault_sync': return action.chunk_count != null ? t('audit.chunks', { count: action.chunk_count }) : null;
    case 'device_enrolled': return action.device_id ? t('audit.device', { id: action.device_id.slice(0, 8) }) : null;
    case 'device_revoked': return action.device_id ? t('audit.device', { id: action.device_id.slice(0, 8) }) : null;
    case 'share_sent': return action.recipient_user_id ? t('audit.to', { id: action.recipient_user_id.slice(0, 8) }) : null;
    case 'share_received': return action.sender_user_id ? t('audit.from', { id: action.sender_user_id.slice(0, 8) }) : null;
    case 'item_added':
    case 'item_updated':
    case 'item_deleted': return action.item_type ?? null;
    case 'password_generated': return action.length != null ? t('audit.characters', { count: action.length }) : null;
    case 'credential_released': return [action.domain, action.caller].filter(Boolean).join(' → ') || null;
    default: return null;
  }
}

export default function AuditLogScreen() {
  const { showToast } = useApp();
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadAuditLog();
    // Mount-once load.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const loadAuditLog = async () => {
    setLoading(true);
    try {
      const result = await invoke<AuditEntry[]>('get_audit_log');
      setEntries(result.slice().reverse());
    } catch (e) {
      showToast(t('audit.loadFailed'), 'error');
    } finally {
      setLoading(false);
    }
  };

  const getActionInfo = (action: AuditAction) => {
    return actionLabels[action.action_type] || { label: action.action_type, icon: 'info', color: 'text-on-surface-variant' };
  };

  const groupByDate = (entries: AuditEntry[]) => {
    const groups: Record<string, AuditEntry[]> = {};
    entries.forEach(entry => {
      const date = new Date(entry.timestamp).toLocaleDateString(locale, { 
        month: 'long', 
        day: 'numeric', 
        year: 'numeric' 
      });
      if (!groups[date]) groups[date] = [];
      groups[date].push(entry);
    });
    return groups;
  };

  const groupedEntries = groupByDate(entries);

  return (
    <div className="flex-1 min-w-0 min-h-0 p-4 sm:p-6 lg:p-8 overflow-y-auto">
      <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-4 mb-8">
        <div>
          <h1 className="font-headline text-2xl sm:text-3xl font-bold text-on-surface mb-2">{t('audit.title')}</h1>
          <div className="flex items-center gap-2">
            <span className="material-symbols-outlined text-secondary text-lg">lock</span>
            <p className="text-on-surface-variant text-sm">{t('audit.subtitle')}</p>
          </div>
        </div>
        <div className="flex items-center gap-2 px-4 py-2 bg-secondary/10 rounded-full self-start sm:self-center">
          <span className="w-2 h-2 bg-secondary rounded-full"></span>
          <span className="font-label text-xs text-secondary uppercase tracking-widest">{t('audit.encrypted')}</span>
        </div>
      </div>

      {loading ? (
        <div className="flex items-center justify-center py-16">
          <span className="material-symbols-outlined text-4xl text-primary animate-spin">progress_activity</span>
        </div>
      ) : (
        <>
          <div className="space-y-8">
            {Object.entries(groupedEntries).map(([date, dateEntries]) => (
              <div key={date}>
                <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{date}</h2>
                <div className="space-y-2">
                  {dateEntries.map(entry => {
                    const actionInfo = getActionInfo(entry.action);
                    const details = getActionDetails(entry.action);
                    return (
                      <div
                        key={entry.id}
                        className="flex items-center gap-4 p-4 bg-surface-container rounded-xl hover:bg-surface-container-high transition-colors"
                      >
                        <div className="w-10 h-10 rounded-full bg-surface-container-highest flex items-center justify-center">
                          <span className={`material-symbols-outlined ${actionInfo.color}`}>{actionInfo.icon}</span>
                        </div>
                        <div className="flex-1">
                          <div className="flex items-center gap-2">
                            <span className="font-body font-medium text-on-surface">{actionInfo.label}</span>
                          </div>
                          {details && (
                            <p className="text-sm text-on-surface-variant">{details}</p>
                          )}
                        </div>
                        <span className="text-sm text-on-surface-variant font-mono shrink-0">
                          {new Date(entry.timestamp).toLocaleTimeString(locale, { 
                            hour: '2-digit', 
                            minute: '2-digit' 
                          })}
                        </span>
                        <span className="hidden md:block text-sm text-on-surface-variant truncate">{entry.device_name}</span>
                      </div>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
