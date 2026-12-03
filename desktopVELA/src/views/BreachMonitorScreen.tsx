import { useState } from 'react';
import { invoke, localizeBackendText } from '../lib/invoke';
import { useApp, BreachEntry, isBreachMonitorItem, VaultItem } from '../context/AppContext';
import { t, tp, locale } from '../i18n';

interface BreachMonitorItem {
  id: string;
  email: string;
  checked_at: string | null;
  breach_count: number;
  breaches: BreachEntry[];
}

interface PasswordBreachResult {
  breached: boolean;
  count: number;
  description: string;
}

export default function BreachMonitorScreen() {
  const { items, showToast, session } = useApp();
  const [email, setEmail] = useState('');
  const [checking, setChecking] = useState(false);
  const [passwordChecking, setPasswordChecking] = useState(false);
  const [showAddEmail, setShowAddEmail] = useState(false);
  const [passwordResults, setPasswordResults] = useState<PasswordBreachResult[]>([]);

  const breachMonitorItems = items.filter(isBreachMonitorItem) as (VaultItem & { email: string; checked_at: string | null; breach_count: number; breaches: BreachEntry[] })[];

  const handleAddEmail = async () => {
    if (!email.trim() || !email.includes('@')) {
      showToast(t('breach.invalidEmail'), 'error');
      return;
    }

    try {
      const result = await invoke<BreachEntry[]>('check_email_breach', { email: email.trim() });
      
      const now = new Date().toISOString();
      const newMonitorItem = {
        id: crypto.randomUUID(),
        name: email.trim(),
        item_type: 'breachMonitor' as const,
        email: email.trim(),
        checked_at: now,
        breach_count: result.length,
        breaches: result,
        created_at: now,
        updated_at: now,
        favorite: false,
        shared: false,
      };

      await invoke('add_item', { item: newMonitorItem });
      showToast(t('breach.added', { email, count: result.length }), result.length > 0 ? 'error' : 'success');
      setEmail('');
      setShowAddEmail(false);
    } catch (e) {
      showToast(t('breach.checkEmailFailed', { error: String(e) }), 'error');
    }
  };

  const handleCheckAll = async () => {
    if (!session?.active) {
      showToast(t('breach.sessionInactive'), 'error');
      return;
    }
    setChecking(true);
    try {
      const total = await invoke<number>('check_all_vault_emails');
      showToast(t('breach.foundTotal', { count: total }), total > 0 ? 'error' : 'info');
    } catch (e) {
      showToast(t('breach.checkFailed', { error: String(e) }), 'error');
    } finally {
      setChecking(false);
    }
  };

  const handleRefresh = async (item: BreachMonitorItem) => {
    try {
      const result = await invoke<BreachEntry[]>('check_email_breach', { email: item.email });
      showToast(t('breach.foundFor', { count: result.length, email: item.email }), result.length > 0 ? 'error' : 'info');
    } catch (e) {
      showToast(t('breach.refreshFailed', { error: String(e) }), 'error');
    }
  };

  const handleCheckAllPasswords = async () => {
    if (!session?.active) {
      showToast(t('breach.sessionInactive'), 'error');
      return;
    }
    setPasswordChecking(true);
    setPasswordResults([]);
    try {
      const results = await invoke<PasswordBreachResult[]>('check_all_vault_passwords');
      setPasswordResults(results);
      const breached = results.filter(r => r.breached).length;
      if (breached > 0) {
        showToast(t('breach.passwordsFound', { count: breached }), 'error');
      } else {
        showToast(t('breach.allSafe'), 'success');
      }
    } catch (e) {
      showToast(t('breach.checkFailed', { error: String(e) }), 'error');
    } finally {
      setPasswordChecking(false);
    }
  };

  const formatDate = (dateStr: string | null) => {
    if (!dateStr) return t('common.never');
    return new Date(dateStr).toLocaleDateString(locale, {
      year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
    });
  };

  return (
    <div className="flex-1 min-w-0 min-h-0 p-4 sm:p-6 lg:p-8 overflow-y-auto">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 mb-8">
        <div>
          <h1 className="font-headline text-2xl sm:text-3xl font-bold text-on-surface">{t('breach.title')}</h1>
          <p className="text-on-surface-variant mt-1">{t('breach.subtitle')}</p>
        </div>
        <div className="flex gap-3">
          <button
            onClick={handleCheckAll}
            disabled={checking || !session?.active}
            className="px-4 py-2 bg-primary/10 text-primary rounded-xl font-label text-sm hover:bg-primary/20 transition-colors disabled:opacity-50"
          >
            {checking ? t('breach.checking') : t('breach.checkAllEmails')}
          </button>
          <button
            onClick={() => setShowAddEmail(true)}
            className="px-4 py-2 bg-primary text-on-primary rounded-xl font-label text-sm hover:bg-primary/90 transition-colors"
          >
            {t('breach.addEmail')}
          </button>
        </div>
      </div>

      {showAddEmail && (
        <div className="bg-surface-container rounded-xl p-6 mb-6 border border-outline-variant/20">
          <h3 className="font-body font-medium text-on-surface mb-4">{t('breach.addEmailTitle')}</h3>
          <div className="flex flex-col sm:flex-row gap-3">
            <input
              type="email"
              value={email}
              onChange={e => setEmail(e.target.value)}
              placeholder="email@example.com"
              className="flex-1 px-4 py-3 bg-surface-container-highest rounded-xl text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
              onKeyDown={e => e.key === 'Enter' && handleAddEmail()}
            />
            <button
              onClick={handleAddEmail}
              className="px-6 py-3 bg-primary text-on-primary rounded-xl font-label text-sm hover:bg-primary/90"
            >
              {t('breach.checkAndAdd')}
            </button>
            <button
              onClick={() => { setShowAddEmail(false); setEmail(''); }}
              className="px-6 py-3 bg-surface-container-highest text-on-surface rounded-xl font-label text-sm hover:bg-surface-bright"
            >
              {t('common.cancel')}
            </button>
          </div>
        </div>
      )}

      {breachMonitorItems.length === 0 ? (
        <div className="text-center py-16">
          <div className="w-16 h-16 bg-surface-container rounded-full flex items-center justify-center mx-auto mb-4">
            <span className="material-symbols-outlined text-3xl text-on-surface-variant">security</span>
          </div>
          <h3 className="font-body text-lg font-medium text-on-surface mb-2">{t('breach.noEmails')}</h3>
          <p className="text-on-surface-variant text-sm mb-6">{t('breach.noEmailsHint')}</p>
        </div>
      ) : (
        <div className="space-y-4">
          {breachMonitorItems.map(item => (
            <div key={item.id} className="bg-surface-container rounded-xl p-6 border border-outline-variant/10">
              <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 mb-4">
                <div className="min-w-0">
                  <h3 className="font-body font-medium text-on-surface text-lg break-all">{item.email}</h3>
                  <p className="text-sm text-on-surface-variant">
                    {t('breach.lastChecked', { date: formatDate(item.checked_at) })}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {item.breach_count > 0 ? (
                    <span className="px-3 py-1 bg-red-500/10 text-red-400 rounded-full text-xs font-label font-bold">
                      {tp(item.breach_count, 'breach.badgeOne', 'breach.badgeOther')}
                    </span>
                  ) : (
                    <span className="px-3 py-1 bg-green-500/10 text-green-400 rounded-full text-xs font-label font-bold">
                      {t('breach.noBreaches')}
                    </span>
                  )}
                  <button
                    onClick={() => handleRefresh(item)}
                    className="p-2 hover:bg-surface-container-highest rounded-lg transition-colors"
                    title={t('breach.refresh')}
                  >
                    <span className="material-symbols-outlined text-xl text-on-surface-variant">refresh</span>
                  </button>
                </div>
              </div>

              {item.breaches.length > 0 && (
                <div className="space-y-2">
                  <h4 className="font-label text-xs uppercase tracking-widest text-outline">{t('breach.breachedSites')}</h4>
                  {item.breaches.map((breach, idx) => (
                    <div key={idx} className="bg-surface-container-highest rounded-lg p-4">
                      <div className="flex items-start justify-between mb-2">
                        <div>
                          <span className="font-body font-medium text-on-surface">{breach.title}</span>
                          <span className="text-xs text-on-surface-variant ml-2">({breach.domain})</span>
                        </div>
                        <span className="text-xs text-on-surface-variant">{breach.breach_date}</span>
                      </div>
                      <p className="text-xs text-on-surface-variant line-clamp-2 mb-2">{breach.description.replace(/<[^>]*>/g, '')}</p>
                      <div className="flex flex-wrap gap-1">
                        {breach.data_classes.map((dataClass, i) => (
                          <span key={i} className="px-2 py-0.5 bg-surface-bright rounded text-[10px] text-on-surface-variant">
                            {dataClass}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      <div className="mt-8 pt-8 border-t border-outline-variant/10">
        <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 mb-6">
          <div>
            <h2 className="font-headline text-2xl font-bold text-on-surface">{t('breach.passwordCheck')}</h2>
            <p className="text-on-surface-variant mt-1">{t('breach.passwordCheckHint')}</p>
          </div>
          <button
            onClick={handleCheckAllPasswords}
            disabled={passwordChecking || !session?.active}
            className="px-4 py-2 bg-orange-500/10 text-orange-400 rounded-xl font-label text-sm hover:bg-orange-500/20 transition-colors disabled:opacity-50"
          >
            {passwordChecking ? t('breach.checking') : t('breach.checkAllPasswords')}
          </button>
        </div>

        {passwordResults.length > 0 && passwordResults.filter(r => r.breached).length > 0 && (
          <div className="space-y-3">
            {passwordResults.filter(r => r.breached).map((result, idx) => (
              <div key={idx} className="p-4 rounded-xl border bg-red-500/5 border-red-500/20">
                <div className="flex items-start gap-3">
                  <span className="material-symbols-outlined text-xl mt-0.5 text-red-400">
                    warning
                  </span>
                  <div className="flex-1">
                    <p className="font-body font-medium text-red-400">
                      {t('breach.exposedTimes', { count: result.count.toLocaleString(locale) })}
                    </p>
                    <p className="text-sm text-on-surface-variant mt-1">{localizeBackendText(result.description)}</p>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {passwordResults.length > 0 && passwordResults.every(r => !r.breached) && (
          <div className="mt-4 p-4 bg-green-500/10 rounded-xl border border-green-500/20">
            <div className="flex items-center gap-3">
              <span className="material-symbols-outlined text-2xl text-green-400">verified_user</span>
              <div>
                <p className="font-body font-medium text-green-400">{t('breach.allSecure')}</p>
                <p className="text-sm text-on-surface-variant">{t('breach.noneFound')}</p>
              </div>
            </div>
          </div>
        )}

        {passwordResults.filter(r => r.breached).length > 0 && (
          <div className="mt-4 p-4 bg-red-500/10 rounded-xl border border-red-500/20">
            <div className="flex items-center gap-3">
              <span className="material-symbols-outlined text-2xl text-red-400">gpp_bad</span>
              <div>
                <p className="font-body font-medium text-red-400">{t('breach.compromisedWarning')}</p>
                <p className="text-sm text-on-surface-variant mt-1">
                  {t('breach.compromisedBody', { count: passwordResults.filter(r => r.breached).length })}
                </p>
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="mt-8 p-4 bg-surface-container rounded-xl border border-outline-variant/10">
        <h4 className="font-label text-xs uppercase tracking-widest text-outline mb-3">{t('breach.howItWorks')}</h4>
        <ul className="text-sm text-on-surface-variant space-y-1">
          <li>• <strong>{t('breach.how.emailLabel')}</strong> {t('breach.how.emailText')}</li>
          <li>• <strong>{t('breach.how.passwordLabel')}</strong> {t('breach.how.passwordText')}</li>
          <li>• <strong>{t('breach.how.privacyLabel')}</strong> {t('breach.how.privacyText')}</li>
          <li>• <strong>{t('breach.how.noApiLabel')}</strong> {t('breach.how.noApiText')}</li>
        </ul>
      </div>
    </div>
  );
}
