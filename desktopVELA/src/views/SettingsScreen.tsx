import { useState, useEffect } from 'react';
import { invoke, localizeBackendText } from '../lib/invoke';
import { save } from '@tauri-apps/plugin-dialog';
import { useApp, Settings } from '../context/AppContext';
import { THEMES, ThemeSetting } from '../themes';
import RecoverySettings from '../components/RecoverySettings';
import { setLanguagePreference, t, type LanguagePreference } from '../i18n';

export default function SettingsScreen() {
  const { showToast, setSession, setItems, setSelectedItem, settings: contextSettings, setSettings: setContextSettings } = useApp();
  const [settings, setSettings] = useState<Settings | null>(null);
  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [deleteConfirmText, setDeleteConfirmText] = useState('');
  const [syncing, setSyncing] = useState(false);
  const [editingServerUrl, setEditingServerUrl] = useState(false);
  const [serverUrlDraft, setServerUrlDraft] = useState('');
  const [editingShortcut, setEditingShortcut] = useState(false);
  const [shortcutDraft, setShortcutDraft] = useState('');
  const [shortcutBackend, setShortcutBackend] = useState<'plugin' | 'portal' | null>(null);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeyStatus, setPasskeyStatus] = useState<string | null>(null);

  // Encrypted backup (.vela): a passphrase chosen at export time protects
  // the archive, so it restores without the master key — on this device or a
  // fresh one. Shared by export (path is picked after the passphrase) and
  // import (the picked archive's bytes wait here for its passphrase).
  const [archiveModal, setArchiveModal] = useState<
    | { mode: 'export' }
    | { mode: 'import'; data: Uint8Array; fileName: string }
    | null
  >(null);
  const [archivePassphrase, setArchivePassphrase] = useState('');
  const [archivePassphraseConfirm, setArchivePassphraseConfirm] = useState('');
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [archiveError, setArchiveError] = useState<string | null>(null);

  const closeArchiveModal = () => {
    setArchiveModal(null);
    setArchivePassphrase('');
    setArchivePassphraseConfirm('');
    setArchiveError(null);
  };

  const confirmArchive = async () => {
    const modal = archiveModal;
    if (!modal || archiveBusy) return;
    if (archivePassphrase.length < 8) {
      setArchiveError(t('settings.archivePassphraseTooShort'));
      return;
    }
    if (archivePassphrase !== archivePassphraseConfirm) {
      setArchiveError(t('settings.archivePassphraseMismatch'));
      return;
    }
    setArchiveBusy(true);
    setArchiveError(null);
    try {
      if (modal.mode === 'export') {
        const path = await save({
          title: t('settings.exportBackupTitle'),
          defaultPath: `vela-backup-${new Date().toISOString().slice(0, 10)}.vela`,
          filters: [{ name: t('settings.backupFilterName'), extensions: ['vela'] }],
        });
        if (!path) return;
        await invoke('export_vault_encrypted_file', { path, passphrase: archivePassphrase });
        showToast(t('settings.backupSaved'), 'success');
        closeArchiveModal();
      } else {
        const result = await invoke<{ added: number; skipped: number; duplicates: number; total: number }>(
          'import_vela_archive',
          { data: Array.from(modal.data), passphrase: archivePassphrase },
        );
        showToast(
          t('settings.restored', {
            added: result.added,
            total: result.total,
            duplicates: result.duplicates > 0 ? t('settings.restoredDuplicates', { count: result.duplicates }) : '',
          }),
          'success',
        );
        closeArchiveModal();
      }
    } catch (err) {
      setArchiveError(String(err));
    } finally {
      setArchiveBusy(false);
    }
  };


  // Windows system-wide passkey provider. Same integration path as the
  // password managers that ship MSIX builds; the user still flips the final
  // toggle in Settings > Accounts > Passkeys > Advanced options.
  const passkeyAction = async (action: 'enable' | 'sync' | 'disable') => {
    if (passkeyBusy) return;
    setPasskeyBusy(true);
    setPasskeyStatus(null);
    try {
      if (action === 'enable') {
        const summary = await invoke<{ com_registered: boolean; os_registered: boolean; enabled: boolean }>('passkey_provider_register');
        if (!summary.os_registered) {
          showToast(t('settings.passkeyOsRejected'), 'error');
          return;
        }
        const synced = await invoke<number>('passkey_provider_sync');
        setPasskeyStatus(t('settings.passkeyStatusRegistered', { count: synced }));
        showToast(t('settings.passkeyEnableHint'), 'success');
      } else if (action === 'sync') {
        const synced = await invoke<number>('passkey_provider_sync');
        setPasskeyStatus(t('settings.passkeyStatusSynced', { count: synced }));
        showToast(t('settings.passkeySyncedToast', { count: synced }), 'success');
      } else {
        await invoke('passkey_provider_unregister');
        setPasskeyStatus(t('settings.passkeyDisabled'));
        showToast(t('settings.providerDisabled'), 'success');
      }
    } catch (e) {
      showToast(t('settings.providerError', { error: String(e) }), 'error');
    } finally {
      setPasskeyBusy(false);
    }
  };

  useEffect(() => {
    // Best-effort current state, so the section reflects reality on mount.
    (async () => {
      try {
        const summary = await invoke<{ com_registered: boolean; os_registered: boolean; enabled: boolean } | null>('passkey_provider_status');
        if (summary?.os_registered) {
          setPasskeyStatus(summary.enabled ? t('settings.statusEnabledWindows') : t('settings.statusRegisteredEnable'));
        } else {
          setPasskeyStatus(t('settings.statusNotRegistered'));
        }
      } catch {
        setPasskeyStatus(null);
      }
    })();
  }, []);

  const handleSyncNow = async () => {
    if (syncing) return;
    setSyncing(true);
    try {
      const status = await invoke<{ error?: string | null }>('trigger_sync');
      if (status.error) {
        showToast(status.error, 'error');
        return;
      }
      showToast(t('settings.syncOk'), 'success');
    } catch (e) {
      showToast(t('settings.syncFailed', { error: String(e) }), 'error');
    } finally {
      setSyncing(false);
    }
  };

  useEffect(() => {
    if (contextSettings) {
      setSettings(contextSettings);
    }
    loadSettings();
    invoke<string>('get_shortcut_backend')
      .then(backend => setShortcutBackend(backend === 'portal' ? 'portal' : 'plugin'))
      .catch(() => setShortcutBackend('plugin'));
    // Mount-once probe.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // The extension's native-messaging host is short-lived (one process per
  // request), so the backend remembers "we have talked to it this session".
  // Poll while this screen is open: opening the popup pings the desktop, and
  // the indicator should turn green without leaving and re-entering Settings.
  useEffect(() => {
    let cancelled = false;
    const refreshExtensionStatus = async () => {
      try {
        const connected = await invoke<boolean>('get_extension_status');
        if (cancelled) return;
        setSettings(prev =>
          prev && prev.extension_connected !== connected
            ? { ...prev, extension_connected: connected }
            : prev
        );
      } catch {
        // Older backend without the command: keep the value from get_settings.
      }
    };
    void refreshExtensionStatus();
    const timer = window.setInterval(refreshExtensionStatus, 2000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, []);

  const loadSettings = async () => {
    try {
      const result = await invoke<Settings>('get_settings');
      setSettings(result);
      setContextSettings(result);
    } catch (e) {
      showToast(t('settings.loadFailed'), 'error');
    }
  };

  const handleUpdateSettings = async (newSettings: Settings) => {
    try {
      await invoke('update_settings', { settings: newSettings });
      setLanguagePreference(newSettings.language ?? 'system');
      setSettings(newSettings);
      setContextSettings(newSettings);
      showToast(t('settings.saved'), 'success');
      return true;
    } catch (e) {
      showToast(t('settings.saveFailed', { error: String(e) }), 'error');
      return false;
    }
  };

  const handleCopyUserId = () => {
    if (settings?.user_id) {
      navigator.clipboard.writeText(settings.user_id);
      showToast(t('settings.userIdCopied'), 'success');
    }
  };

  const handleSignOut = async () => {
    try {
      await invoke('lock_session');
      setSession(prev => prev ? { ...prev, active: false, lock_state: 'locked' as const } : null);
      setItems([]);
      setSelectedItem(null);
      showToast(t('settings.signedOut'), 'info');
    } catch (e) {
      showToast(t('settings.signOutFailed'), 'error');
    }
  };

  const handleDeleteVault = async () => {
    try {
      await invoke('reset_vault', { confirm: deleteConfirmText });
      setSession(null);
      setItems([]);
      setSelectedItem(null);
      setShowDeleteModal(false);
      setDeleteConfirmText('');
      window.location.reload();
    } catch (e) {
      showToast(t('settings.deleteFailed', { error: String(e) }), 'error');
    }
  };

  if (!settings) {
    return (
      <div className="flex-1 min-w-0 min-h-0 flex items-center justify-center">
        <span className="material-symbols-outlined text-4xl text-primary animate-spin">progress_activity</span>
      </div>
    );
  }

  return (
    <div className="flex-1 min-w-0 min-h-0 p-4 sm:p-6 lg:p-8 overflow-y-auto">
      <h1 className="font-headline text-2xl sm:text-3xl font-bold text-on-surface mb-8">{t('settings.title')}</h1>

      <div className="max-w-2xl space-y-8">
        <section>
          <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{t('settings.appearance')}</h2>
          <div className="bg-surface-container rounded-xl p-6">
            <label className="font-body font-medium text-on-surface">{t('settings.theme')}</label>
            <p className="text-sm text-on-surface-variant mb-4">{t('settings.themeHint')}</p>
            <div className="grid grid-cols-1 min-[480px]:grid-cols-2 sm:grid-cols-3 gap-3">
              {[
                {
                  id: 'system' as ThemeSetting,
                  label: t('settings.system'),
                  description: t('settings.systemHint'),
                  swatches: ['#121416', '#73db9a', '#eff1f5', '#40a02b'] as [string, string, string, string],
                },
                ...THEMES,
              ].map(theme => {
                const selected = (settings.theme ?? 'system') === theme.id
                  || (settings.theme === 'dark' && theme.id === 'vela')
                  || (settings.theme === 'light' && theme.id === 'latte');
                return (
                  <button
                    key={theme.id}
                    onClick={() => handleUpdateSettings({ ...settings, theme: theme.id })}
                    className={`relative p-3 rounded-xl border text-left transition-all ${
                      selected
                        ? 'border-primary bg-primary/5 ring-1 ring-primary/40'
                        : 'border-outline-variant/20 bg-surface-container-low hover:border-outline-variant/60 hover:bg-surface-container-high'
                    }`}
                  >
                    <div className="flex gap-1.5 mb-3">
                      {theme.swatches.map(color => (
                        <span
                          key={color}
                          className="w-5 h-5 rounded-md border border-black/20"
                          style={{ backgroundColor: color }}
                        />
                      ))}
                    </div>
                    <p className="font-body text-sm font-medium text-on-surface">{theme.label}</p>
                    <p className="text-xs text-on-surface-variant">{theme.description}</p>
                    {selected && (
                      <span className="absolute top-2 right-2 material-symbols-outlined text-primary text-lg" style={{ fontVariationSettings: "'FILL' 1" }}>
                        check_circle
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
            <div className="flex items-center justify-between gap-4 flex-wrap mt-6">
              <div>
                <label htmlFor="settings-language" className="font-body font-medium text-on-surface">{t('settings.language')}</label>
                <p className="text-sm text-on-surface-variant">{t('settings.languageHint')}</p>
              </div>
              <select
                id="settings-language"
                value={settings.language ?? 'system'}
                onChange={e => handleUpdateSettings({ ...settings, language: e.target.value as LanguagePreference })}
                className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
              >
                <option value="system">{t('settings.languageSystem')}</option>
                <option value="en" lang="en">{t('settings.languageEnglish')}</option>
                <option value="fr" lang="fr">{t('settings.languageFrench')}</option>
              </select>
            </div>
          </div>
        </section>

        <section>
          <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{t('settings.security')}</h2>
          <div className="bg-surface-container rounded-xl p-6 space-y-6">
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.autoLock')}</label>
                <p className="text-sm text-on-surface-variant">{t('settings.autoLockHint')}</p>
              </div>
              <select 
                value={settings.auto_lock_minutes}
                onChange={e => handleUpdateSettings({ ...settings, auto_lock_minutes: Number(e.target.value) })}
                className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
              >
                <option value={1}>{t('settings.minutesOne')}</option>
                <option value={5}>{t('settings.minutes5')}</option>
                <option value={15}>{t('settings.minutes15')}</option>
                <option value={30}>{t('settings.minutes30')}</option>
                <option value={60}>{t('settings.hours1')}</option>
              </select>
            </div>

            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.clipboardDelay')}</label>
                <p className="text-sm text-on-surface-variant">{t('settings.clipboardHint')}</p>
              </div>
              <select 
                value={settings.clipboard_clear_seconds}
                onChange={e => handleUpdateSettings({ ...settings, clipboard_clear_seconds: Number(e.target.value) })}
                className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
              >
                <option value={15}>{t('settings.seconds15')}</option>
                <option value={30}>{t('settings.seconds30')}</option>
                <option value={60}>{t('settings.minutes1')}</option>
                <option value={120}>{t('settings.minutes2')}</option>
              </select>
            </div>

            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.requireBiometric')}</label>
                <p className="text-sm text-on-surface-variant">{t('settings.requireBiometricHint')}</p>
              </div>
              <button 
                onClick={() => handleUpdateSettings({ ...settings, require_biometric_on_reveal: !settings.require_biometric_on_reveal })}
                className={`w-12 h-7 rounded-full transition-colors ${settings.require_biometric_on_reveal ? 'bg-primary' : 'bg-surface-container-highest'}`}
              >
                <div className={`w-5 h-5 rounded-full bg-white transition-transform ${settings.require_biometric_on_reveal ? 'translate-x-6' : 'translate-x-1'}`} />
              </button>
            </div>

            <div>
              <div className="flex items-center justify-between mb-2">
                <div>
                  <label className="font-body font-medium text-on-surface">{t('settings.quickSearchShortcut')}</label>
                  <p className="text-sm text-on-surface-variant">{t('settings.quickSearchHint')}</p>
                </div>
                {!editingShortcut && (
                  <button
                    onClick={() => { setEditingShortcut(true); setShortcutDraft(settings.quick_search_shortcut); }}
                    className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors"
                  >
                    {t('settings.change')}
                  </button>
                )}
              </div>
              {editingShortcut ? (
                <div className="flex gap-2 mt-1">
                  <input
                    type="text"
                    value={shortcutDraft}
                    onChange={e => setShortcutDraft(e.target.value)}
                    placeholder={t('settings.shortcutPlaceholder')}
                    className="flex-1 px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface font-mono text-sm placeholder:text-on-surface-variant/50 outline-none focus:ring-2 focus:ring-primary/40"
                    onKeyDown={async e => {
                      if (e.key === 'Enter') {
                        const saved = await handleUpdateSettings({ ...settings, quick_search_shortcut: shortcutDraft.trim() });
                        if (saved) setEditingShortcut(false);
                      } else if (e.key === 'Escape') {
                        setEditingShortcut(false);
                      }
                    }}
                    autoFocus
                  />
                  <button
                    onClick={async () => {
                      const saved = await handleUpdateSettings({ ...settings, quick_search_shortcut: shortcutDraft.trim() });
                      if (saved) setEditingShortcut(false);
                    }}
                    className="px-4 py-2 bg-primary text-on-primary rounded-lg hover:opacity-90 transition-opacity"
                  >
                    {t('common.save')}
                  </button>
                  <button
                    onClick={() => setEditingShortcut(false)}
                    className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors"
                  >
                    {t('common.cancel')}
                  </button>
                </div>
              ) : (
                <p className="font-mono text-sm text-on-surface-variant">{settings.quick_search_shortcut}</p>
              )}
              {shortcutBackend === 'portal' && (
                <div className="mt-3 p-3 bg-surface-container-low rounded-lg border border-outline-variant/20">
                  <div className="flex items-start gap-2">
                    <span className="material-symbols-outlined text-primary text-lg">info</span>
                    <div className="text-sm text-on-surface-variant space-y-1">
                      <p>
                        {t('settings.waylandInfo')}
                      </p>
                      <p className="font-mono text-xs text-on-surface bg-surface-container-highest rounded p-2 select-text">
                        bind = CTRL ALT, V, global, com.vela.vault:quick-search
                      </p>
                      <p>
                        {t('settings.waylandRunBefore')}<span className="font-mono text-on-surface">hyprctl globalshortcuts</span>{t('settings.waylandRunBetween')}<span className="font-mono">appid:id</span>{t('settings.waylandRunAfter')}
                      </p>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        </section>

        <section>
          <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{t('settings.recovery')}</h2>
          <RecoverySettings />
        </section>

        <section>
          <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{t('settings.sync')}</h2>
          <div className="bg-surface-container rounded-xl p-6 space-y-6">
            <div>
              <div className="flex items-center justify-between mb-2">
                <div>
                  <label className="font-body font-medium text-on-surface">{t('settings.serverUrl')}</label>
                  <p className="text-sm text-on-surface-variant">{t('settings.serverUrlHint')}</p>
                </div>
                {!editingServerUrl && (
                  <button
                    onClick={() => { setEditingServerUrl(true); setServerUrlDraft(settings.server_url); }}
                    className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors"
                  >
                    {t('settings.edit')}
                  </button>
                )}
              </div>
              {editingServerUrl ? (
                <div className="flex gap-2 mt-1">
                  <input
                    type="text"
                    value={serverUrlDraft}
                    onChange={e => setServerUrlDraft(e.target.value)}
                    placeholder={t('settings.serverPlaceholder')}
                    className="flex-1 px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface font-mono text-sm placeholder:text-on-surface-variant/50 outline-none focus:ring-2 focus:ring-primary/40"
                    onKeyDown={e => {
                      if (e.key === 'Enter') {
                        handleUpdateSettings({ ...settings, server_url: serverUrlDraft.trim() });
                        setEditingServerUrl(false);
                      } else if (e.key === 'Escape') {
                        setEditingServerUrl(false);
                      }
                    }}
                    autoFocus
                  />
                  <button
                    onClick={() => {
                      handleUpdateSettings({ ...settings, server_url: serverUrlDraft.trim() });
                      setEditingServerUrl(false);
                    }}
                    className="px-4 py-2 bg-primary text-on-primary rounded-lg hover:opacity-90 transition-opacity"
                  >
                    {t('common.save')}
                  </button>
                  <button
                    onClick={() => setEditingServerUrl(false)}
                    className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors"
                  >
                    {t('common.cancel')}
                  </button>
                </div>
              ) : (
                <p className="font-mono text-sm text-on-surface-variant">{settings.server_url || t('settings.notConfigured')}</p>
              )}
            </div>

            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.syncOnStartup')}</label>
                <p className="text-sm text-on-surface-variant">{t('settings.syncOnStartupHint')}</p>
              </div>
              <button 
                onClick={() => handleUpdateSettings({ ...settings, sync_on_startup: !settings.sync_on_startup })}
                className={`w-12 h-7 rounded-full transition-colors ${settings.sync_on_startup ? 'bg-primary' : 'bg-surface-container-highest'}`}
              >
                <div className={`w-5 h-5 rounded-full bg-white transition-transform ${settings.sync_on_startup ? 'translate-x-6' : 'translate-x-1'}`} />
              </button>
            </div>

            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.backgroundSync')}</label>
                <p className="text-sm text-on-surface-variant">{t('settings.backgroundSyncHint')}</p>
              </div>
              <select 
                value={settings.background_sync_minutes}
                onChange={e => handleUpdateSettings({ ...settings, background_sync_minutes: Number(e.target.value) })}
                className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
              >
                <option value={1}>{t('settings.minutesOne')}</option>
                <option value={5}>{t('settings.minutes5')}</option>
                <option value={15}>{t('settings.minutes15')}</option>
                <option value={30}>{t('settings.minutes30')}</option>
              </select>
            </div>

            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.lastSynced')}</label>
                <p className="text-sm text-on-surface-variant">{t('settings.lastSyncedHint')}</p>
              </div>
              <button onClick={handleSyncNow} disabled={syncing} className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors disabled:opacity-50">
                {syncing ? t('settings.syncing') : t('settings.syncNow')}
              </button>
            </div>
          </div>
        </section>

        <section>
          <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{t('settings.importExport')}</h2>
          <div className="bg-surface-container rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.exportVault')}</label>
                <p className="text-sm text-on-surface-variant">{t('settings.exportVaultHint')}</p>
              </div>
              <button
                onClick={async () => {
                  try {
                    const json = await invoke<string>('export_vault_bitwarden_json');
                    const path = await save({
                      title: t('settings.exportVaultTitle'),
                      defaultPath: `vela-export-${new Date().toISOString().slice(0, 10)}.json`,
                      filters: [{ name: 'JSON', extensions: ['json'] }],
                    });
                    if (!path) return;
                    await invoke('save_vault_export_file', { path, data: json });
                    showToast(t('settings.vaultExported'), 'success');
                  } catch (e) {
                    showToast(t('settings.exportFailed', { error: String(e) }), 'error');
                  }
                }}
                className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors"
              >
                {t('settings.export')}
              </button>
            </div>
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.exportCsv')}</label>
                <p className="text-sm text-on-surface-variant">{t('settings.exportCsvHint')}</p>
              </div>
              <button
                onClick={async () => {
                  try {
                    const csv = await invoke<string>('export_vault_csv');
                    const path = await save({
                      title: t('settings.exportCsvTitle'),
                      defaultPath: `vela-export-${new Date().toISOString().slice(0, 10)}.csv`,
                      filters: [{ name: 'CSV', extensions: ['csv'] }],
                    });
                    if (!path) return;
                    await invoke('save_vault_export_file', { path, data: csv });
                    showToast(t('settings.csvExported'), 'success');
                  } catch (e) {
                    showToast(t('settings.exportFailed', { error: String(e) }), 'error');
                  }
                }}
                className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors"
              >
                {t('settings.export')}
              </button>
            </div>
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.encryptedBackup')}</label>
                <p className="text-sm text-on-surface-variant">
                  {t('settings.encryptedBackupHint')}
                </p>
              </div>
              <button
                onClick={() => setArchiveModal({ mode: 'export' })}
                className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors"
              >
                {t('settings.backup')}
              </button>
            </div>
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.importVault')}</label>
                <p className="text-sm text-on-surface-variant">
                  {t('settings.importVaultHint')}
                </p>
              </div>
              <input
                type="file"
                accept=".json,.csv,.1pif,.1pux,.vela"
                id="import-file-input"
                className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  try {
                    if (file.name.toLowerCase().endsWith('.vela')) {
                      const data = new Uint8Array(await file.arrayBuffer());
                      setArchiveModal({ mode: 'import', data, fileName: file.name });
                    } else {
                      const bytes = Array.from(new Uint8Array(await file.arrayBuffer()));
                      const result = await invoke<{ added: number; skipped: number; duplicates: number; total: number; preserved: number; converted: number; unsupported: string[]; source: string }>('import_vault_archive', { data: bytes });
                      const skippedNote = result.skipped > 0 ? t('settings.importSkipped', { count: result.skipped }) : '';
                      const dupNote = result.duplicates > 0 ? t('settings.importDuplicates', { count: result.duplicates }) : '';
                      const richNote = result.preserved > 0 ? t('settings.importRich', { count: result.preserved }) : '';
                      const convertedNote = result.converted > 0 ? t('settings.importConverted', { count: result.converted }) : '';
                      const unsupportedNote = result.unsupported?.length ? t('settings.importUnsupported', { list: result.unsupported.map(localizeBackendText).join(', ') }) : '';
                      showToast(t('settings.importSummary', {
                        source: result.source ? t('settings.importSource', { source: result.source }) : '',
                        added: result.added,
                        total: result.total,
                        notes: `${dupNote}${richNote}${convertedNote}${skippedNote}${unsupportedNote}`,
                      }), 'success');
                    }
                  } catch (err) {
                    showToast(t('settings.importFailed', { error: String(err) }), 'error');
                  }
                  e.target.value = '';
                }}
              />
              <button
                onClick={() => document.getElementById('import-file-input')?.click()}
                className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors"
              >
                {t('settings.import')}
              </button>
            </div>
          </div>
        </section>

        {archiveModal && (
          <div
            className="fixed inset-0 bg-black/60 flex items-center justify-center p-4 z-50"
            onClick={closeArchiveModal}
          >
            <div
              className="bg-surface-container rounded-xl p-6 w-full max-w-md space-y-4 border border-outline-variant"
              onClick={(e) => e.stopPropagation()}
            >
              <h3 className="font-label text-xs uppercase tracking-widest text-outline">
                {archiveModal.mode === 'export' ? t('settings.backupPassphraseTitle') : t('settings.restoreTitle', { fileName: archiveModal.fileName })}
              </h3>
              <p className="text-sm text-on-surface-variant">
                {archiveModal.mode === 'export'
                  ? t('settings.backupPassphraseHint')
                  : t('settings.restoreHint')}
              </p>
              <input
                type="password"
                value={archivePassphrase}
                onChange={(e) => setArchivePassphrase(e.target.value)}
                placeholder={t('settings.passphrasePlaceholder')}
                autoComplete="new-password"
                className="w-full px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
              />
              <input
                type="password"
                value={archivePassphraseConfirm}
                onChange={(e) => setArchivePassphraseConfirm(e.target.value)}
                placeholder={archiveModal.mode === 'export' ? t('settings.repeatPlaceholder') : t('settings.repeatConfirmPlaceholder')}
                autoComplete="new-password"
                className="w-full px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
              />
              {archiveError && <p className="text-sm text-error">{archiveError}</p>}
              <div className="flex gap-3 justify-end">
                <button
                  onClick={closeArchiveModal}
                  className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors"
                >
                  {t('common.cancel')}
                </button>
                <button
                  onClick={confirmArchive}
                  disabled={archiveBusy}
                  className="px-4 py-2 bg-primary rounded-lg text-on-primary font-medium hover:opacity-90 transition-opacity disabled:opacity-50"
                >
                  {archiveBusy ? t('common.working') : archiveModal.mode === 'export' ? t('settings.createBackup') : t('settings.restore')}
                </button>
              </div>
            </div>
          </div>
        )}

        <section>
          <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{t('settings.browserExtension')}</h2>
          <div className="bg-surface-container rounded-xl p-6">
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div className="flex items-center gap-3">
                <span className={`w-3 h-3 rounded-full ${settings.extension_connected ? 'bg-primary' : 'bg-amber-500'}`}></span>
                <div>
                  <label className="font-body font-medium text-on-surface">
                    {settings.extension_connected ? t('settings.extensionConnected') : t('settings.extensionNotDetected')}
                  </label>
                  {settings.extension_version && (
                    <p className="text-sm text-on-surface-variant">{settings.extension_version}</p>
                  )}
                </div>
              </div>
              <button className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors">
                {t('settings.manageExtension')}
              </button>
            </div>
          </div>
        </section>

        <section>
          <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{t('settings.systemPasskeys')}</h2>
          <div className="bg-surface-container rounded-xl p-6 space-y-4">
            <p className="text-sm text-on-surface-variant">
              {t('settings.systemPasskeysHint')}
            </p>
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <p className="text-sm text-on-surface-variant">
                {passkeyStatus ?? (passkeyBusy ? t('settings.workingDots') : '')}
              </p>
              <div className="flex gap-2 flex-wrap">
                <button
                  disabled={passkeyBusy}
                  onClick={() => passkeyAction('enable')}
                  className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors disabled:opacity-50"
                >
                  {t('common.enable')}
                </button>
                <button
                  disabled={passkeyBusy}
                  onClick={() => passkeyAction('sync')}
                  className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors disabled:opacity-50"
                >
                  {t('settings.syncPasskeys')}
                </button>
                <button
                  disabled={passkeyBusy}
                  onClick={() => passkeyAction('disable')}
                  className="px-4 py-2 bg-red-500/10 text-red-400 rounded-lg hover:bg-red-500/20 transition-colors disabled:opacity-50"
                >
                  {t('settings.disable')}
                </button>
              </div>
            </div>
          </div>
        </section>

        <section>
          <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{t('settings.account')}</h2>
          <div className="bg-surface-container rounded-xl p-6 space-y-6">
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <label className="font-body font-medium text-on-surface">{t('settings.userId')}</label>
                <p className="font-mono text-xs text-on-surface-variant">{settings.user_id}</p>
              </div>
              <button onClick={handleCopyUserId} className="px-4 py-2 bg-surface-container-highest rounded-lg text-on-surface hover:bg-surface-bright transition-colors">
                {t('settings.copy')}
              </button>
            </div>

            <div className="flex flex-col sm:flex-row gap-4">
              <button
                onClick={handleSignOut}
                className="flex-1 py-3 bg-surface-container-highest text-on-surface rounded-xl font-medium hover:bg-surface-bright transition-colors"
              >
                {t('settings.signOutLock')}
              </button>
              <button 
                onClick={() => setShowDeleteModal(true)}
                className="flex-1 py-3 bg-red-500/10 text-red-400 rounded-xl font-medium hover:bg-red-500/20 transition-colors"
              >
                {t('settings.deleteVault')}
              </button>
            </div>
          </div>
        </section>
      </div>

      {showDeleteModal && (
        <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4" onClick={() => setShowDeleteModal(false)}>
          <div
            className="bg-surface-container rounded-2xl p-4 sm:p-8 max-w-md w-full shadow-2xl border border-red-500/30"
            onClick={e => e.stopPropagation()}
          >
            <div className="flex items-center gap-3 mb-4">
              <span className="material-symbols-outlined text-red-400 text-2xl">warning</span>
              <h2 className="font-headline text-2xl font-bold text-on-surface">{t('settings.deleteTitle')}</h2>
            </div>
            <p className="text-on-surface-variant mb-6">
              {t('settings.deleteWarningBefore')}<span className="font-mono text-red-400">DELETE</span>{t('settings.deleteWarningAfter')}
            </p>
            <input 
              type="text"
              value={deleteConfirmText}
              onChange={e => setDeleteConfirmText(e.target.value)}
              placeholder={t('settings.deletePlaceholder')}
              className="w-full px-4 py-3 bg-surface-container-highest rounded-xl text-on-surface placeholder:text-on-surface-variant/50 outline-none focus:ring-2 focus:ring-red-500/40 mb-6"
            />
            <div className="flex gap-4">
              <button 
                onClick={() => { setShowDeleteModal(false); setDeleteConfirmText(''); }}
                className="flex-1 py-3 bg-surface-container-highest text-on-surface rounded-xl font-medium hover:bg-surface-bright transition-colors"
              >
                {t('common.cancel')}
              </button>
              <button 
                disabled={deleteConfirmText !== 'DELETE'}
                onClick={handleDeleteVault}
                className="flex-1 py-3 bg-red-500 text-white rounded-xl font-medium hover:bg-red-600 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {t('settings.deleteForever')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
