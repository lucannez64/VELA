import { useState, useEffect } from 'react';
import { invoke } from '../lib/invoke';
import { useApp, VaultItem, toBackendItem } from '../context/AppContext';
import { useClipboard } from '../hooks/useClipboard';
import FaviconIcon from '../components/FaviconIcon';
import RichItemDetails from '../components/RichItemDetails';
import { t } from '../i18n';

// The subtitle shows the item type; item_type itself is an untranslated id.
function itemTypeLabel(type: string): string {
  switch (type) {
    case 'login': return t('addItem.type.login');
    case 'creditCard': return t('addItem.type.card');
    case 'secureNote': return t('addItem.type.secureNote');
    case 'identity': return t('addItem.type.identity');
    case 'passkey': return t('addItem.type.passkey');
    default: return type;
  }
}

interface Props {
  item: VaultItem;
  onEdit?: () => void;
  /** When true the live TOTP refresh is suspended (e.g. the edit modal is open). */
  paused?: boolean;
}

export default function ItemDetail({ item, onEdit, paused = false }: Props) {
  const { setSelectedItem, showToast, setCurrentView, setPendingShareItemId } = useApp();
  const { copyToClipboard } = useClipboard();
  const [showPassword, setShowPassword] = useState(false);
  const [showCardNumber, setShowCardNumber] = useState(false);
  const [showCVV, setShowCVV] = useState(false);
  const [showCardPin, setShowCardPin] = useState(false);
  const [totpTimeLeft, setTotpTimeLeft] = useState(30);
  const [totpPeriod, setTotpPeriod] = useState(30);
  const [totpCode, setTotpCode] = useState('--- ---');
  const [favorite, setFavorite] = useState(item.favorite);

  useEffect(() => {
    setFavorite(item.favorite);
  }, [item.favorite]);

  useEffect(() => {
    setShowPassword(false);
    setShowCardNumber(false);
    setShowCVV(false);
    setShowCardPin(false);
  }, [item.id]);

  useEffect(() => {
    if (!item.totp || paused) return;

    // main's fix: drive the countdown from the local clock, not a per-second
    // backend round trip — the backend is consulted once per code, and every
    // tick re-derives the seconds-remaining from `expiresAt`. Keeps the timer
    // correct when renderer timers are throttled (hidden/busy window) and
    // stops the edit modal from being drowned in IPC+HMAC churn (the source
    // of the selection lag this fixed).
    let busy = false;
    let stopped = false;
    let period = 30;
    let expiresAt = 0;

    const fetchCode = async () => {
      if (busy || stopped) return;
      busy = true;
      try {
        const result = await invoke<{ code: string; remaining_secs: number; period: number }>(
          'generate_totp',
          { secret: item.totp },
        );
        if (stopped) return;
        period = result.period || 30;
        expiresAt = Date.now() + result.remaining_secs * 1000;
        const mid = Math.ceil(result.code.length / 2);
        setTotpCode(`${result.code.slice(0, mid)} ${result.code.slice(mid)}`);
        setTotpPeriod(period);
        setTotpTimeLeft(result.remaining_secs);
      } catch (e) {
        console.error('Failed to generate TOTP:', e);
      } finally {
        busy = false;
      }
    };

    const tick = () => {
      if (stopped) return;
      if (expiresAt <= 0) {
        fetchCode();
        return;
      }
      const remainingMs = expiresAt - Date.now();
      if (remainingMs <= 0) {
        fetchCode();
        return;
      }
      setTotpTimeLeft(Math.max(1, Math.ceil(remainingMs / 1000)));
    };

    const onActive = () => {
      if (document.visibilityState === 'visible') tick();
    };

    fetchCode();
    const interval = setInterval(tick, 500);

    document.addEventListener('visibilitychange', onActive);
    window.addEventListener('focus', onActive);

    return () => {
      stopped = true;
      clearInterval(interval);
      document.removeEventListener('visibilitychange', onActive);
      window.removeEventListener('focus', onActive);
    };
  }, [item.totp, paused]);

  const handleDelete = async () => {
    if (confirm(t('itemDetail.deleteConfirm'))) {
      try {
        await invoke('delete_item', { id: item.id });
        setSelectedItem(null);
        showToast(t('itemDetail.deleted'), 'success');
      } catch (e) {
        showToast(t('itemDetail.deleteFailed'), 'error');
      }
    }
  };

  const handleToggleFavorite = async () => {
    const newValue = !favorite;
    setFavorite(newValue);
    try {
      await invoke('update_item', { item: { ...toBackendItem({ ...item, favorite: newValue }), favorite: newValue } });
    } catch (e) {
      setFavorite(!newValue);
      showToast(t('itemDetail.updateFailed'), 'error');
    }
  };

  const handleShare = () => {
    setPendingShareItemId(item.id);
    setCurrentView('sharing');
  };

  const getIcon = () => {
    switch (item.item_type) {
      case 'login': return 'key';
      case 'creditCard': return 'credit_card';
      case 'secureNote': return 'note';
      case 'passkey': return 'passkey';
      default: return 'shield';
    }
  };

  // Passkeys are ceremony-created credentials whose private key never
  // crosses the IPC boundary, so the generic editor (which round-trips
  // fields) has nothing to edit and sharing one would need its own flow.
  const isPasskey = item.item_type === 'passkey';

  const isReceivedShare = item.shared && !item.share_recipient;

  return (
    <div className="flex-1 min-w-0 min-h-0 bg-surface-container-lowest overflow-y-auto">
      <div className="max-w-5xl mx-auto py-6 sm:py-10 px-4 sm:px-6 lg:px-10">
        <div className="flex flex-col xl:flex-row xl:items-start xl:justify-between gap-6 mb-10">
          <div className="flex flex-1 items-start gap-3 sm:gap-5 min-w-0">
            <button aria-label={t('itemDetail.backToVaultAria')} onClick={() => setSelectedItem(null)} className="mt-7 shrink-0 text-on-surface-variant hover:text-primary transition-colors">
              <span className="material-symbols-outlined">arrow_back</span>
            </button>
            <div className="relative shrink-0">
              <FaviconIcon
                url={item.url}
                itemType={item.item_type}
                icon={getIcon()}
                className="w-12 h-12 sm:w-20 sm:h-20 rounded-2xl bg-surface-bright shadow-2xl"
                fallbackClassName="text-4xl text-primary"
              />
              <div className="absolute -bottom-2 -right-2 bg-secondary text-on-secondary px-2 py-0.5 rounded text-[10px] font-bold tracking-widest uppercase">{t('itemDetail.secure')}</div>
            </div>
            <div className="min-w-0 pt-2">
              <h1 className="font-headline text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight mb-1 [overflow-wrap:anywhere] leading-tight">{item.name}</h1>
              <div className="flex flex-wrap items-center gap-2">
                <span className="w-2 h-2 shrink-0 rounded-full bg-primary"></span>
                <p className="text-on-surface-variant font-label text-xs tracking-wider uppercase">{t('itemDetail.zeroKnowledge', { type: itemTypeLabel(item.item_type) })}</p>
                {isReceivedShare && (
                  <span className="ml-2 px-2 py-0.5 rounded bg-on-secondary-container/20 text-[10px] text-secondary font-label font-bold uppercase tracking-widest">{t('itemDetail.sharedWithYou')}</span>
                )}
              </div>
            </div>
          </div>
          <div className="flex flex-wrap gap-3 shrink-0 xl:justify-end">
            <button aria-label={favorite ? t('itemDetail.removeFavorite') : t('itemDetail.addFavorite')} onClick={handleToggleFavorite} className={`w-10 h-10 rounded-full flex items-center justify-center bg-surface-container-highest hover:bg-surface-bright transition-colors ${favorite ? 'text-amber-400' : ''}`}>
              <span className="material-symbols-outlined text-xl text-amber-400" style={favorite ? { fontVariationSettings: "'FILL' 1" } : undefined}>star</span>
            </button>
            {!isReceivedShare && !isPasskey && (
              <button
                aria-label={t('itemDetail.editAria')}
                onClick={onEdit}
                className="w-10 h-10 rounded-full flex items-center justify-center bg-surface-container-highest hover:bg-surface-bright transition-colors">
                <span className="material-symbols-outlined text-xl">edit</span>
              </button>
            )}
            {!isReceivedShare && !isPasskey && (
              <button
                onClick={handleShare}
                className="px-5 h-10 rounded-full flex items-center gap-2 bg-primary text-on-primary font-bold text-sm glow-button transition-all"
              >
                <span className="material-symbols-outlined text-sm">share</span>
                {t('itemDetail.shareAccess')}
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {item.username && (
            <div className="p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5 min-w-0">
              <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-4">{t('common.username')}</label>
              <div className="flex items-center justify-between gap-3 min-w-0">
                <span className="text-on-surface text-lg font-medium min-w-0 break-all">{item.username}</span>
                <button 
                  onClick={() => copyToClipboard(item.username!, t('common.username'))}
                  className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-primary"
                >
                  <span className="material-symbols-outlined text-xl">content_copy</span>
                </button>
              </div>
            </div>
          )}

          {item.password && (
            <div className="p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5 min-w-0">
              <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-4">{t('common.password')}</label>
              <div className="flex items-center justify-between gap-3 min-w-0">
                <span className={`text-on-surface text-xl lg:text-2xl tracking-[0.2em] font-mono leading-none pt-1 min-w-0 break-all ${!showPassword ? '' : 'text-primary'}`}>
                  {showPassword ? item.password : '••••••••••••'}
                </span>
                <div className="flex gap-1 shrink-0">
                  <button 
                    onClick={() => setShowPassword(!showPassword)}
                    className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-on-surface-variant"
                  >
                    <span className="material-symbols-outlined text-xl">{showPassword ? 'visibility_off' : 'visibility'}</span>
                  </button>
                  <button 
                    onClick={() => item.password && copyToClipboard(item.password, t('common.password'))}
                    className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-primary"
                  >
                    <span className="material-symbols-outlined text-xl">content_copy</span>
                  </button>
                </div>
              </div>
            </div>
          )}

          {item.totp && (
            <div className="p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5 col-span-1 md:col-span-2">
              <div className="flex items-center justify-between mb-4">
                <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline">
                  {t('itemDetail.totp2fa')} <span className="ml-2 text-primary">{t('itemDetail.active')}</span>
                </label>
                <span className="text-[10px] text-outline font-mono">{t('itemDetail.expiresIn', { seconds: totpTimeLeft })}</span>
              </div>
              <div className="flex items-center justify-between">
                <div className="flex items-baseline gap-4">
                  <span className="text-on-surface text-3xl sm:text-4xl font-mono tracking-widest font-light break-all">{totpCode}</span>
                </div>
                <button 
                  onClick={() => copyToClipboard(totpCode.replace(' ', ''), t('itemDetail.codeLabel'))}
                  className="px-4 py-2 bg-surface-container-highest rounded-lg flex items-center gap-2 hover:bg-surface-bright transition-colors text-sm font-medium"
                >
                  <span className="material-symbols-outlined text-sm">content_copy</span>
                  {t('itemDetail.copyCode')}
                </button>
              </div>
              <div className="mt-6 h-1.5 w-full bg-surface-container-highest rounded-full overflow-hidden">
                <div 
                  className="h-full bg-primary rounded-full transition-all duration-1000" 
                  style={{ width: `${(totpTimeLeft / totpPeriod) * 100}%` }}
                />
              </div>
            </div>
          )}

          {item.url && (
            <div className="p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5 min-w-0">
              <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-4">{t('common.website')}</label>
              <div className="flex items-center justify-between gap-3 min-w-0">
                <a
                  href={item.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-on-surface hover:text-primary transition-colors text-sm flex items-center gap-2 underline decoration-outline-variant underline-offset-4 min-w-0 break-all"
                >
                  {item.url}
                  <span className="material-symbols-outlined text-xs shrink-0">open_in_new</span>
                </a>
                <button
                  onClick={() => copyToClipboard(item.url!, t('common.url'))}
                  className="p-2 shrink-0 hover:bg-surface-container-highest rounded-lg transition-colors text-outline"
                >
                  <span className="material-symbols-outlined text-xl">content_copy</span>
                </button>
              </div>
            </div>
          )}

          {item.item_type === 'passkey' && item.rp_id && (
            <div className="p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5 min-w-0">
              <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-4">{t('common.website')}</label>
              <div className="flex items-center justify-between gap-3 min-w-0">
                <span className="text-on-surface text-sm flex items-center gap-2 min-w-0 break-all">
                  {item.rp_id}
                </span>
                <button
                  onClick={() => copyToClipboard(item.rp_id!, t('common.website'))}
                  className="p-2 shrink-0 hover:bg-surface-container-highest rounded-lg transition-colors text-outline"
                >
                  <span className="material-symbols-outlined text-xl">content_copy</span>
                </button>
              </div>
            </div>
          )}

          {/*
            Shown only when it is on, and worded as what it does rather than
            what it is called. This is the one setting in VELA that weakens a
            site's own choice of factor, and somebody who turned it on weeks ago
            should be able to see that from the item without going looking.
          */}
          {item.allow_second_factor_downgrade && (
            <div className="p-6 rounded-2xl bg-error-container/20 border border-error/30 min-w-0">
              <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-3">
                {t('itemDetail.signInBehaviour')}
              </label>
              <div className="flex items-start gap-3">
                <span className="material-symbols-outlined text-error text-xl shrink-0">key_off</span>
                <div className="text-sm text-on-surface min-w-0">
                  {t('itemDetail.mayAnswer')}
                  <span className="block text-xs text-on-surface-variant mt-1">
                    {t('itemDetail.weakerFactor')}
                  </span>
                </div>
              </div>
            </div>
          )}

          {item.card_number && (
            <>
              {item.cardholder_name && (
                <div className="p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5">
                  <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-4">{t('itemDetail.cardholderNameLabel')}</label>
                  <div className="flex items-center justify-between">
                    <span className="text-on-surface text-lg font-medium">{item.cardholder_name}</span>
                    <button 
                      onClick={() => copyToClipboard(item.cardholder_name!, t('common.cardholderName'))}
                      className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-primary"
                    >
                      <span className="material-symbols-outlined text-xl">content_copy</span>
                    </button>
                  </div>
                </div>
              )}

              <div className="p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5">
                <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-4">{t('itemDetail.cardNumberLabel')}</label>
                <div className="flex items-center justify-between">
                  <span className="text-on-surface text-xl font-mono tracking-wider">
                    {showCardNumber ? item.card_number : `•••• •••• •••• ${item.card_number?.slice(-4)}`}
                  </span>
                  <div className="flex gap-1">
                    <button 
                      onClick={() => setShowCardNumber(!showCardNumber)}
                      className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-on-surface-variant"
                    >
                      <span className="material-symbols-outlined text-xl">{showCardNumber ? 'visibility_off' : 'visibility'}</span>
                    </button>
                    <button 
                      onClick={() => copyToClipboard(item.card_number!, t('common.cardNumber'))}
                      className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-primary"
                    >
                      <span className="material-symbols-outlined text-xl">content_copy</span>
                    </button>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5">
                  <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-4">{t('common.expiry')}</label>
                  <div className="flex items-center justify-between">
                    <span className="text-on-surface font-mono">{item.card_exp || '—'}</span>
                    {item.card_exp && (
                      <button 
                        onClick={() => copyToClipboard(item.card_exp!, t('common.expiry'))}
                        className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-primary"
                      >
                        <span className="material-symbols-outlined text-xl">content_copy</span>
                      </button>
                    )}
                  </div>
                </div>

                <div className="p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5">
                  <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-4">{t('common.cvv')}</label>
                  <div className="flex items-center justify-between">
                    <span className="text-on-surface font-mono">{showCVV ? item.card_cvv : '•••'}</span>
                    <div className="flex gap-1">
                      <button 
                        onClick={() => setShowCVV(!showCVV)}
                        className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-on-surface-variant"
                      >
                        <span className="material-symbols-outlined text-xl">{showCVV ? 'visibility_off' : 'visibility'}</span>
                      </button>
                      {item.card_cvv && (
                        <button 
                          onClick={() => copyToClipboard(item.card_cvv!, t('common.cvv'))}
                          className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-primary"
                        >
                          <span className="material-symbols-outlined text-xl">content_copy</span>
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              </div>

              {item.card_pin && (
                <div className="p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5">
                  <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-4">{t('common.pin')}</label>
                  <div className="flex items-center justify-between">
                    <span className="text-on-surface font-mono">{showCardPin ? item.card_pin : '••••'}</span>
                    <div className="flex gap-1">
                      <button 
                        onClick={() => setShowCardPin(!showCardPin)}
                        className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-on-surface-variant"
                      >
                        <span className="material-symbols-outlined text-xl">{showCardPin ? 'visibility_off' : 'visibility'}</span>
                      </button>
                      <button 
                        onClick={() => copyToClipboard(item.card_pin!, t('common.pin'))}
                        className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-primary"
                      >
                        <span className="material-symbols-outlined text-xl">content_copy</span>
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </>
          )}
        </div>

        {item.secure_note_content && (
          <div className="mt-6 p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5">
            <div className="flex items-center justify-between mb-4">
              <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline">{t('itemDetail.secureNoteLabel')}</label>
              <button
                onClick={() => copyToClipboard(item.secure_note_content!, t('common.secureNote'))}
                className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors text-primary"
              >
                <span className="material-symbols-outlined text-xl">content_copy</span>
              </button>
            </div>
            <p className="text-on-surface whitespace-pre-wrap font-mono">{item.secure_note_content}</p>
          </div>
        )}

        <RichItemDetails item={item}/>
        {item.notes && (
          <div className="mt-6 p-6 rounded-2xl bg-surface-container-low border border-outline-variant/5">
            <label className="font-label text-[10px] tracking-[0.2em] uppercase text-outline block mb-4">{t('itemDetail.additionalNotes')}</label>
            <p className="text-on-surface whitespace-pre-wrap text-sm leading-relaxed">{item.notes}</p>
          </div>
        )}

        <div className="mt-12 pt-8 border-t border-outline-variant/10 flex justify-between items-center">
          {!isReceivedShare ? (
            <button
              onClick={handleDelete}
              className="px-4 py-2 text-red-400 hover:bg-red-500/10 rounded-lg transition-colors"
            >
              <span className="material-symbols-outlined text-sm mr-2">delete</span>
              {t('itemDetail.delete')}
            </button>
          ) : (
            <div />
          )}
          <div className="flex flex-wrap gap-8">
            <div className="flex flex-col">
              <span className="font-label text-[10px] tracking-[0.2em] uppercase text-outline mb-1">{t('itemDetail.lastModified')}</span>
              <span className="text-xs text-on-surface">{new Date(item.updated_at).toLocaleDateString()}</span>
            </div>
            <div className="flex flex-col">
              <span className="font-label text-[10px] tracking-[0.2em] uppercase text-outline mb-1">{t('itemDetail.encryption')}</span>
              <span className="text-xs text-secondary font-mono">AES-256-GCM</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
