import { useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { useApp } from '../context/AppContext';
import { t, type TranslationKey } from '../i18n';

interface Props {
  open: boolean;
  onClose: () => void;
}

const TTL_PRESETS: { labelKey: TranslationKey; secs: number }[] = [
  { labelKey: 'webAccess.duration.30m', secs: 30 * 60 },
  { labelKey: 'webAccess.duration.1h', secs: 60 * 60 },
  { labelKey: 'webAccess.duration.8h', secs: 8 * 60 * 60 },
  { labelKey: 'webAccess.duration.24h', secs: 24 * 60 * 60 },
];

/**
 * Approve a browser's temporary, revocable web access to this vault
 * (EPHEMERAL_WEB_ACCESS_DESIGN.md). Paste the code shown by the web page, pick a
 * mode and duration, and seal the capsule to the browser's ephemeral key.
 */
export default function WebAccessModal({ open, onClose }: Props) {
  const { showToast } = useApp();
  const [code, setCode] = useState('');
  const [mode, setMode] = useState<'ro' | 'rw'>('ro');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [ttlSecs, setTtlSecs] = useState(TTL_PRESETS[0].secs);
  const [submitting, setSubmitting] = useState(false);

  if (!open) return null;

  const approve = async () => {
    if (!code.trim()) {
      showToast(t('webAccess.pasteCodeFirst'), 'error');
      return;
    }
    setSubmitting(true);
    try {
      const res = await invoke<{ expires_at: string; mode: string }>('grant_web_session', {
        qrPayload: code.trim(),
        mode,
        ttlSecs,
      });
      const until = new Date(res.expires_at).toLocaleTimeString();
      showToast(
        t('webAccess.granted', {
          mode: t(res.mode === 'rw' ? 'webAccess.mode.readWrite' : 'webAccess.mode.readOnly'),
          until,
        }),
        'success',
      );
      setCode('');
      setMode('ro');
      setShowAdvanced(false);
      onClose();
    } catch (e) {
      showToast(t('webAccess.grantFailed', { error: String(e) }), 'error');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
      <div className="w-full max-w-lg rounded-2xl bg-surface-container p-8 shadow-xl">
        <h2 className="font-headline text-2xl font-bold text-on-surface mb-1">{t('webAccess.title')}</h2>
        <p className="text-on-surface-variant mb-6 text-sm">
          {t('webAccess.intro')}
        </p>

        <label className="block text-xs uppercase tracking-widest text-outline mb-2">
          {t('webAccess.codeLabel')}
        </label>
        <textarea
          value={code}
          onChange={(e) => setCode(e.target.value)}
          placeholder={t('webAccess.codePlaceholder')}
          rows={4}
          className="w-full rounded-xl bg-surface p-3 text-sm font-mono text-on-surface border border-outline-variant/20 mb-6 resize-none"
        />

        <label className="block text-xs uppercase tracking-widest text-outline mb-2">{t('webAccess.durationLabel')}</label>
        <select
          value={ttlSecs}
          onChange={(e) => setTtlSecs(Number(e.target.value))}
          className="w-full rounded-xl bg-surface p-3 text-sm text-on-surface border border-outline-variant/20 mb-6"
        >
          {TTL_PRESETS.map((p) => (
            <option key={p.secs} value={p.secs}>
              {t(p.labelKey)}
            </option>
          ))}
        </select>

        {!showAdvanced ? (
          <button
            onClick={() => setShowAdvanced(true)}
            className="text-sm text-on-surface-variant underline mb-6"
          >
            {t('webAccess.advanced')}
          </button>
        ) : (
          <div className="mb-6">
            <label className="block text-xs uppercase tracking-widest text-outline mb-2">{t('webAccess.modeLabel')}</label>
            <div className="flex gap-3">
              <button
                onClick={() => setMode('ro')}
                className={`flex-1 rounded-xl p-3 text-sm font-label border ${
                  mode === 'ro'
                    ? 'bg-primary text-on-primary border-primary'
                    : 'bg-surface text-on-surface border-outline-variant/20'
                }`}
              >
                {t('webAccess.readOnly')}
              </button>
              <button
                onClick={() => setMode('rw')}
                className={`flex-1 rounded-xl p-3 text-sm font-label border ${
                  mode === 'rw'
                    ? 'bg-primary text-on-primary border-primary'
                    : 'bg-surface text-on-surface border-outline-variant/20'
                }`}
              >
                {t('webAccess.readWrite')}
              </button>
            </div>
            {mode === 'rw' && (
              <p className="text-xs text-amber-500 mt-2">
                {t('webAccess.readWriteWarning')}
              </p>
            )}
          </div>
        )}

        <div className="flex justify-end gap-3">
          <button
            onClick={onClose}
            disabled={submitting}
            className="px-6 py-3 rounded-xl font-bold text-on-surface-variant hover:bg-surface transition-colors disabled:opacity-50"
          >
            {t('common.cancel')}
          </button>
          <button
            onClick={approve}
            disabled={submitting}
            className="px-6 py-3 rounded-xl font-bold bg-primary text-on-primary hover:bg-primary/90 transition-colors disabled:opacity-50"
          >
            {submitting ? t('webAccess.approving') : t('webAccess.approve')}
          </button>
        </div>
      </div>
    </div>
  );
}
