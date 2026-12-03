import { useState, useEffect } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { useApp, VaultItem } from '../context/AppContext';
import { t, locale } from '../i18n';

interface Share {
  id: string;
  item_id: string;
  item_name: string;
  item_type: string;
  direction: 'received' | 'sent';
  from: string;
  to: string | null;
  shared_at: string;
  accepted: boolean | null;
}

interface ShareLink {
  id: string;
  item_id: string;
  item_name: string;
  url: string;
  created_at: string;
  expires_at: string;
  has_passphrase: boolean;
  view_once: boolean;
  max_views: number | null;
}

export default function SharingScreen() {
  const { showToast, items, pendingShareItemId, setPendingShareItemId } = useApp();
  const [shares, setShares] = useState<Share[]>([]);
  const [links, setLinks] = useState<ShareLink[]>([]);
  const [activeTab, setActiveTab] = useState<'received' | 'sent' | 'links'>('received');
  const [showShareModal, setShowShareModal] = useState(false);
  const [showLinkModal, setShowLinkModal] = useState(false);
  const [shareModalItemId, setShareModalItemId] = useState<string | null>(null);

  useEffect(() => {
    loadShares();
    loadLinks();
    if (pendingShareItemId) {
      setShareModalItemId(pendingShareItemId);
      setShowShareModal(true);
      setPendingShareItemId(null);
    }
    // Mount-once: consume the deep-link intent and load shares.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const loadShares = async () => {
    try {
      const result = await invoke<Share[]>('get_shares');
      setShares(result);
    } catch (e) {
      showToast(t('sharing.loadFailed'), 'error');
    }
  };

  const loadLinks = async () => {
    try {
      const result = await invoke<ShareLink[]>('get_share_links');
      setLinks(result);
    } catch (e) {
      // A locked vault cannot list links; the tab simply shows empty.
    }
  };

  const handleRevokeLink = async (linkId: string) => {
    try {
      await invoke('revoke_share_link', { linkId });
      showToast(t('sharing.linkRevoked'), 'success');
      loadLinks();
    } catch (e) {
      showToast(t('sharing.revokeLinkFailed', { error: String(e) }), 'error');
    }
  };

  const copyLink = async (url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      showToast(t('sharing.linkCopied'), 'success');
    } catch {
      showToast(t('sharing.copyLinkFailed'), 'error');
    }
  };

  const handleAccept = async (shareId: string) => {
    try {
      await invoke('accept_share', { shareId });
      showToast(t('sharing.accepted'), 'success');
      loadShares();
    } catch (e) {
      showToast(t('sharing.acceptFailed'), 'error');
    }
  };

  const handleDecline = async (shareId: string) => {
    try {
      await invoke('decline_share', { shareId });
      showToast(t('sharing.declined'), 'info');
      loadShares();
    } catch (e) {
      showToast(t('sharing.declineFailed', { error: String(e) }), 'error');
    }
  };

  const handleDismiss = async (shareId: string) => {
    try {
      await invoke('delete_share', { shareId });
      loadShares();
    } catch (e) {
      showToast(t('sharing.dismissFailed', { error: String(e) }), 'error');
    }
  };

  const handleRevokeSent = async (shareId: string) => {
    try {
      await invoke('delete_share', { shareId });
      showToast(t('sharing.accessRevoked'), 'success');
      loadShares();
    } catch (e) {
      showToast(t('sharing.revokeAccessFailed'), 'error');
    }
  };

  const filteredShares = shares.filter(s => s.direction === activeTab);

  const getIcon = (type: string) => {
    switch (type) {
      case 'login': return 'key';
      case 'creditCard': return 'credit_card';
      case 'secureNote': return 'note';
      default: return 'shield';
    }
  };

  const formatDate = (dateStr: string) => {
    const date = new Date(dateStr);
    return date.toLocaleDateString(locale, { month: 'short', day: 'numeric' });
  };

  return (
    <div className="flex-1 min-w-0 min-h-0 p-4 sm:p-6 lg:p-8 overflow-y-auto">
      <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-4 mb-2">
        <div>
          <h1 className="font-headline text-2xl sm:text-3xl font-bold text-on-surface mb-2">{t('sharing.title')}</h1>
          <p className="text-on-surface-variant">{t('sharing.subtitle')}</p>
        </div>
        <button
          onClick={() => { setShareModalItemId(null); setShowShareModal(true); }}
          className="flex items-center gap-2 bg-primary text-on-primary px-6 py-3 rounded-xl font-bold hover:bg-primary/90 transition-colors"
        >
          <span className="material-symbols-outlined">share</span>
          {t('sharing.shareItem')}
        </button>
      </div>

      <div className="flex flex-wrap gap-2 sm:gap-4 mb-6">
        <button
          onClick={() => setActiveTab('received')}
          className={`px-4 py-2 rounded-lg font-label text-sm transition-colors ${
            activeTab === 'received'
              ? 'bg-primary/10 text-primary'
              : 'text-on-surface-variant hover:bg-surface-container'
          }`}
        >
          {t('sharing.tab.received')}
        </button>
        <button
          onClick={() => setActiveTab('sent')}
          className={`px-4 py-2 rounded-lg font-label text-sm transition-colors ${
            activeTab === 'sent'
              ? 'bg-primary/10 text-primary'
              : 'text-on-surface-variant hover:bg-surface-container'
          }`}
        >
          {t('sharing.tab.sent')}
        </button>
        <button
          onClick={() => setActiveTab('links')}
          className={`px-4 py-2 rounded-lg font-label text-sm transition-colors ${
            activeTab === 'links'
              ? 'bg-primary/10 text-primary'
              : 'text-on-surface-variant hover:bg-surface-container'
          }`}
        >
          {t('sharing.tab.links')}
        </button>
      </div>

      {activeTab === 'received' && (
        <div className="mb-8">
          <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{t('sharing.tab.received')}</h2>
          {filteredShares.length === 0 ? (
            <div className="p-8 bg-surface-container rounded-xl text-center">
              <span className="material-symbols-outlined text-4xl text-outline-variant mb-2 block">inbox</span>
              <p className="text-on-surface-variant">{t('sharing.noReceived')}</p>
            </div>
          ) : (
            <div className="space-y-4">
              {filteredShares.map(share => (
                <div key={share.id} className="p-4 sm:p-6 bg-surface-container rounded-xl border border-outline-variant/5">
                  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                    <div className="flex items-center gap-4 min-w-0">
                      <div className="w-12 h-12 shrink-0 rounded-xl bg-surface-bright flex items-center justify-center">
                        <span className="material-symbols-outlined text-primary">{getIcon(share.item_type)}</span>
                      </div>
                      <div className="min-w-0">
                        <h3 className="font-body font-bold text-on-surface break-words">{share.item_name}</h3>
                        <p className="text-sm text-on-surface-variant">
                          {t('sharing.from', { from: share.from, date: formatDate(share.shared_at) })}
                        </p>
                      </div>
                    </div>
                    {share.accepted === null ? (
                      <div className="flex gap-2 shrink-0">
                        <button
                          onClick={() => handleDecline(share.id)}
                          className="px-4 py-2 bg-surface-container-highest hover:bg-surface-bright rounded-lg text-sm transition-colors"
                        >
                          {t('sharing.decline')}
                        </button>
                        <button
                          onClick={() => handleAccept(share.id)}
                          className="px-4 py-2 bg-primary text-on-primary rounded-lg text-sm font-medium hover:bg-primary/90 transition-colors"
                        >
                          {t('sharing.accept')}
                        </button>
                      </div>
                    ) : (
                      <div className="flex items-center gap-3">
                        <span className={`px-3 py-1 rounded-full text-xs font-label ${share.accepted ? 'bg-primary/10 text-primary' : 'bg-surface-container-highest text-on-surface-variant'}`}>
                          {share.accepted ? t('sharing.acceptedBadge') : t('sharing.declinedBadge')}
                        </span>
                        <button
                          onClick={() => handleDismiss(share.id)}
                          className="p-1.5 hover:bg-surface-bright rounded-lg transition-colors text-on-surface-variant hover:text-on-surface"
                          title={t('sharing.clearInbox')}
                        >
                          <span className="material-symbols-outlined text-sm">close</span>
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {activeTab === 'sent' && (
        <div className="mb-8">
          <h2 className="font-label text-xs uppercase tracking-widest text-outline mb-4">{t('sharing.tab.sent')}</h2>
          {filteredShares.length === 0 ? (
            <div className="p-8 bg-surface-container rounded-xl text-center">
              <span className="material-symbols-outlined text-4xl text-outline-variant mb-2 block">send</span>
              <p className="text-on-surface-variant">{t('sharing.noSent')}</p>
            </div>
          ) : (
            <div className="space-y-4">
              {filteredShares.map(share => (
                <div key={share.id} className="p-4 sm:p-6 bg-surface-container rounded-xl border border-outline-variant/5">
                  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                    <div className="flex items-center gap-4 min-w-0">
                      <div className="w-12 h-12 shrink-0 rounded-xl bg-surface-bright flex items-center justify-center">
                        <span className="material-symbols-outlined text-primary">{getIcon(share.item_type)}</span>
                      </div>
                      <div className="min-w-0">
                        <h3 className="font-body font-bold text-on-surface break-words">
                          {share.item_name}
                          <span className="ml-2 text-on-surface-variant font-normal">→ {share.to}</span>
                        </h3>
                        <p className="text-sm text-on-surface-variant">{formatDate(share.shared_at)}</p>
                      </div>
                    </div>
                    <button
                      onClick={() => handleRevokeSent(share.id)}
                      className="self-start sm:self-center shrink-0 px-4 py-2 text-red-400 hover:bg-red-500/10 rounded-lg text-sm transition-colors"
                    >
                      {t('sharing.revokeAccess')}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {activeTab === 'links' && (
        <div className="mb-8">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-label text-xs uppercase tracking-widest text-outline">
              {t('sharing.linksHeading')}
            </h2>
            <button
              onClick={() => setShowLinkModal(true)}
              className="flex items-center gap-2 bg-primary text-on-primary px-4 py-2 rounded-lg text-sm font-bold hover:bg-primary/90 transition-colors"
            >
              <span className="material-symbols-outlined text-base">link</span>
              {t('sharing.createLink')}
            </button>
          </div>
          <p className="text-sm text-on-surface-variant mb-4">
            {t('sharing.linksIntro')}
          </p>
          {links.length === 0 ? (
            <div className="p-8 bg-surface-container rounded-xl text-center">
              <span className="material-symbols-outlined text-4xl text-outline-variant mb-2 block">link_off</span>
              <p className="text-on-surface-variant">{t('sharing.noLinks')}</p>
            </div>
          ) : (
            <div className="space-y-4">
              {links.map(link => (
                <div key={link.id} className="p-4 sm:p-6 bg-surface-container rounded-xl border border-outline-variant/5">
                  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                    <div className="flex items-center gap-4 min-w-0">
                      <div className="w-12 h-12 shrink-0 rounded-xl bg-surface-bright flex items-center justify-center">
                        <span className="material-symbols-outlined text-primary">link</span>
                      </div>
                      <div className="min-w-0">
                        <h3 className="font-body font-bold text-on-surface break-words">{link.item_name}</h3>
                        <p className="text-sm text-on-surface-variant">
                          {t('sharing.expires', { date: formatDate(link.expires_at) })}
                          {link.view_once ? t('sharing.viewOnce') : link.max_views ? t('sharing.upToViews', { count: link.max_views }) : ''}
                          {link.has_passphrase ? t('sharing.passphrase') : ''}
                        </p>
                      </div>
                    </div>
                    <div className="flex gap-2 shrink-0 self-start sm:self-center">
                      <button
                        onClick={() => copyLink(link.url)}
                        className="px-4 py-2 bg-surface-container-highest hover:bg-surface-bright rounded-lg text-sm transition-colors"
                      >
                        {t('sharing.copyLink')}
                      </button>
                      <button
                        onClick={() => handleRevokeLink(link.id)}
                        className="px-4 py-2 text-red-400 hover:bg-red-500/10 rounded-lg text-sm transition-colors"
                      >
                        {t('sharing.revoke')}
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {showShareModal && (
        <ShareModal
          items={items}
          initialItemId={shareModalItemId}
          onClose={() => setShowShareModal(false)}
          onShared={() => { setShowShareModal(false); loadShares(); }}
        />
      )}

      {showLinkModal && (
        <ShareLinkModal
          items={items}
          onClose={() => setShowLinkModal(false)}
          onCreated={() => { setShowLinkModal(false); loadLinks(); }}
        />
      )}
    </div>
  );
}

function ShareModal({ items, initialItemId, onClose, onShared }: { items: VaultItem[]; initialItemId: string | null; onClose: () => void; onShared: () => void }) {
  const { showToast } = useApp();
  const [selectedItemId, setSelectedItemId] = useState(initialItemId ?? '');
  const [recipient, setRecipient] = useState('');
  const [sending, setSending] = useState(false);

  const shareableItems = items.filter(i => !i.shared);

  const handleSend = async () => {
    if (!selectedItemId || !recipient.trim()) {
      showToast(t('sharing.selectItemRecipient'), 'error');
      return;
    }
    setSending(true);
    try {
      await invoke('send_share', {
        request: {
          item_id: selectedItemId,
          recipient: recipient.trim(),
          allow_edit: false,
          notify_on_accept: true,
        },
      });
      showToast(t('sharing.sharedToast'), 'success');
      onShared();
    } catch (e) {
      showToast(t('sharing.shareFailed', { error: String(e) }), 'error');
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center" onClick={onClose}>
      <div 
        className="bg-surface-container rounded-2xl p-4 sm:p-8 max-w-md w-full mx-4 max-h-[calc(100dvh-2rem)] overflow-y-auto shadow-2xl border border-outline-variant/20"
        onClick={e => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 mb-6">
          <div className="w-10 h-10 rounded-xl bg-primary/10 flex items-center justify-center">
            <span className="material-symbols-outlined text-primary">share</span>
          </div>
          <h2 className="font-headline text-xl font-bold text-on-surface">{t('sharing.shareModalTitle')}</h2>
        </div>

        <div className="space-y-4">
          <div>
            <label className="font-label text-xs uppercase tracking-widest text-outline block mb-2">{t('sharing.itemLabel')}</label>
            <select 
              value={selectedItemId}
              onChange={e => setSelectedItemId(e.target.value)}
              className="w-full px-4 py-3 bg-surface-container-highest rounded-xl text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
            >
              <option value="">{t('sharing.selectItem')}</option>
              {shareableItems.map(item => (
                <option key={item.id} value={item.id}>{item.name}</option>
              ))}
            </select>
          </div>

          <div>
            <label className="font-label text-xs uppercase tracking-widest text-outline block mb-2">{t('sharing.recipientLabel')}</label>
            <input
              type="text"
              value={recipient}
              onChange={e => setRecipient(e.target.value)}
              placeholder={t('sharing.recipientPlaceholder')}
              className="w-full px-4 py-3 bg-surface-container-highest rounded-xl text-on-surface placeholder:text-on-surface-variant/50 outline-none focus:ring-2 focus:ring-primary/40"
            />
          </div>
        </div>

        <div className="flex gap-4 mt-6">
          <button 
            onClick={onClose}
            className="flex-1 py-3 bg-surface-container-highest text-on-surface rounded-xl font-medium hover:bg-surface-bright transition-colors"
          >
            {t('common.cancel')}
          </button>
          <button 
            onClick={handleSend}
            disabled={sending || !selectedItemId || !recipient.trim()}
            className="flex-1 py-3 bg-primary text-on-primary rounded-xl font-medium hover:bg-primary/90 transition-colors disabled:opacity-50"
          >
            {sending ? t('sharing.sharing') : t('sharing.share')}
          </button>
        </div>
      </div>
    </div>
  );
}

function ShareLinkModal({ items, onClose, onCreated }: { items: VaultItem[]; onClose: () => void; onCreated: () => void }) {
  const { showToast } = useApp();
  const [selectedItemId, setSelectedItemId] = useState('');
  const [ttlSecs, setTtlSecs] = useState(86400);
  const [viewOnce, setViewOnce] = useState(false);
  const [maxViews, setMaxViews] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [creating, setCreating] = useState(false);
  const [createdUrl, setCreatedUrl] = useState<string | null>(null);

  // Only items with a single secret to render: logins and secure notes.
  const shareableItems = items.filter(i => !i.shared && (i.item_type === 'login' || i.item_type === 'secureNote'));

  const handleCreate = async () => {
    if (!selectedItemId) {
      showToast(t('sharing.selectItemError'), 'error');
      return;
    }
    setCreating(true);
    try {
      const result = await invoke<{ url: string }>('create_share_link', {
        request: {
          item_id: selectedItemId,
          ttl_secs: ttlSecs,
          view_once: viewOnce,
          max_views: viewOnce ? null : (maxViews.trim() ? Number(maxViews) : null),
          passphrase: passphrase.trim() ? passphrase.trim() : null,
        },
      });
      setCreatedUrl(result.url);
    } catch (e) {
      showToast(t('sharing.createLinkFailed', { error: String(e) }), 'error');
    } finally {
      setCreating(false);
    }
  };

  const copy = async () => {
    if (!createdUrl) return;
    try {
      await navigator.clipboard.writeText(createdUrl);
      showToast(t('sharing.linkCopied'), 'success');
    } catch {
      showToast(t('sharing.copyLinkFailed'), 'error');
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center" onClick={onClose}>
      <div
        className="bg-surface-container rounded-2xl p-4 sm:p-8 max-w-md w-full mx-4 max-h-[calc(100dvh-2rem)] overflow-y-auto shadow-2xl border border-outline-variant/20"
        onClick={e => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 mb-6">
          <div className="w-10 h-10 rounded-xl bg-primary/10 flex items-center justify-center">
            <span className="material-symbols-outlined text-primary">link</span>
          </div>
          <h2 className="font-headline text-xl font-bold text-on-surface">{t('sharing.linkModalTitle')}</h2>
        </div>

        {createdUrl ? (
          <div className="space-y-4">
            <p className="text-sm text-on-surface-variant">
              {t('sharing.linkModalIntro')}
            </p>
            <div className="p-3 bg-surface-container-highest rounded-xl text-sm text-on-surface break-all font-mono">
              {createdUrl}
            </div>
            <div className="flex gap-4">
              <button onClick={copy} className="flex-1 py-3 bg-primary text-on-primary rounded-xl font-medium hover:bg-primary/90 transition-colors">
                {t('sharing.copyLink')}
              </button>
              <button onClick={onCreated} className="flex-1 py-3 bg-surface-container-highest text-on-surface rounded-xl font-medium hover:bg-surface-bright transition-colors">
                {t('common.done')}
              </button>
            </div>
          </div>
        ) : (
          <>
            <div className="space-y-4">
              <div>
                <label className="font-label text-xs uppercase tracking-widest text-outline block mb-2">{t('sharing.itemLabel')}</label>
                <select
                  value={selectedItemId}
                  onChange={e => setSelectedItemId(e.target.value)}
                  className="w-full px-4 py-3 bg-surface-container-highest rounded-xl text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
                >
                  <option value="">{t('sharing.selectLoginOrNote')}</option>
                  {shareableItems.map(item => (
                    <option key={item.id} value={item.id}>{item.name}</option>
                  ))}
                </select>
              </div>

              <div>
                <label className="font-label text-xs uppercase tracking-widest text-outline block mb-2">{t('sharing.expiresLabel')}</label>
                <select
                  value={ttlSecs}
                  onChange={e => setTtlSecs(Number(e.target.value))}
                  className="w-full px-4 py-3 bg-surface-container-highest rounded-xl text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
                >
                  <option value={3600}>{t('sharing.in1Hour')}</option>
                  <option value={86400}>{t('sharing.in24Hours')}</option>
                  <option value={604800}>{t('sharing.in7Days')}</option>
                  <option value={2592000}>{t('sharing.in30Days')}</option>
                </select>
              </div>

              <label className="flex items-center gap-3 text-sm text-on-surface">
                <input type="checkbox" checked={viewOnce} onChange={e => setViewOnce(e.target.checked)} className="accent-primary" />
                {t('sharing.deleteAfterFirstView')}
              </label>

              {!viewOnce && (
                <div>
                  <label className="font-label text-xs uppercase tracking-widest text-outline block mb-2">{t('sharing.maxViews')}</label>
                  <input
                    type="number"
                    min={1}
                    max={1000}
                    value={maxViews}
                    onChange={e => setMaxViews(e.target.value)}
                    placeholder={t('sharing.unlimited')}
                    className="w-full px-4 py-3 bg-surface-container-highest rounded-xl text-on-surface placeholder:text-on-surface-variant/50 outline-none focus:ring-2 focus:ring-primary/40"
                  />
                </div>
              )}

              <div>
                <label className="font-label text-xs uppercase tracking-widest text-outline block mb-2">{t('sharing.passphraseLabel')}</label>
                <input
                  type="password"
                  value={passphrase}
                  onChange={e => setPassphrase(e.target.value)}
                  placeholder={t('sharing.passphrasePlaceholder')}
                  className="w-full px-4 py-3 bg-surface-container-highest rounded-xl text-on-surface placeholder:text-on-surface-variant/50 outline-none focus:ring-2 focus:ring-primary/40"
                />
              </div>
            </div>

            <div className="flex gap-4 mt-6">
              <button onClick={onClose} className="flex-1 py-3 bg-surface-container-highest text-on-surface rounded-xl font-medium hover:bg-surface-bright transition-colors">
                {t('common.cancel')}
              </button>
              <button
                onClick={handleCreate}
                disabled={creating || !selectedItemId}
                className="flex-1 py-3 bg-primary text-on-primary rounded-xl font-medium hover:bg-primary/90 transition-colors disabled:opacity-50"
              >
                {creating ? t('sharing.creating') : t('sharing.create')}
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
