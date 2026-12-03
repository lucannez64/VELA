import { useState, useEffect, useMemo, useRef, useCallback, memo } from 'react';
import { invoke, localizeBackendText } from '../lib/invoke';
import { useVirtualizer } from '@tanstack/react-virtual';
import { useApp, VaultItem } from '../context/AppContext';
import { useClipboard } from '../hooks/useClipboard';
import FaviconIcon from '../components/FaviconIcon';
import OrganizationPanel from '../components/OrganizationPanel';
import { OrganizationStatus, matchesOrganization } from '../lib/organization';
import { t, useLanguage, type TranslationKey } from '../i18n';

interface Props {
  items: VaultItem[];
  onRefresh: () => void;
  onAddItem: () => void;
}

interface VaultHealth {
  weak_passwords: number;
  reused_passwords: number;
  total_logins: number;
  health_score: number;
  status: string;
}

type FilterType = 'all' | 'login' | 'creditCard' | 'secureNote' | 'passkey' | 'identity';

const filterLabelKeys: Record<FilterType, TranslationKey> = {
  all: 'vault.filter.all',
  login: 'vault.filter.logins',
  creditCard: 'vault.filter.cards',
  secureNote: 'vault.filter.secureNotes',
  passkey: 'vault.filter.passkeys',
  identity: 'vault.filter.identities',
};

function getIcon(type: string) {
  switch (type) {
    case 'login': return 'key';
    case 'creditCard': return 'credit_card';
    case 'secureNote': return 'note';
    case 'passkey': return 'passkey';
    default: return 'shield';
  }
}

// A row is either a group header ("A", "B", ...) or a vault item. Flattening
// both into one array lets a single virtualizer window the whole list —
// otherwise every letter section and all ~200+ items mount into the DOM (and
// each login row fires its own favicon IPC call) regardless of scroll
// position.
type Row = { kind: 'header'; letter: string } | { kind: 'item'; item: VaultItem };

interface ItemRowProps {
  item: VaultItem;
  selected: boolean;
  onToggle: (id: string) => void;
  onSelect: (item: VaultItem) => void;
  onCopy: (item: VaultItem) => void;
  onOpenUrl: (url: string) => void;
}

const VaultItemRow = memo(function VaultItemRow({ item, selected, onToggle, onSelect, onCopy, onOpenUrl }: ItemRowProps) {
  // Memoized: subscribe directly so a language change still redraws the row.
  useLanguage();
  return (
    <div
      onClick={() => onSelect(item)}
      className="group flex items-center justify-between gap-2 sm:gap-4 p-3 sm:p-4 bg-surface-container-low rounded-xl hover:bg-surface-container transition-all cursor-pointer"
    >
      <div className="flex flex-1 items-center gap-2 sm:gap-4 min-w-0">
        <input type="checkbox" aria-label={t('vault.selectAria', { name: item.name })} checked={selected} disabled={item.shared && !item.share_recipient} onClick={e => e.stopPropagation()} onChange={() => onToggle(item.id)}/>
        <FaviconIcon
          url={item.url}
          itemType={item.item_type}
          icon={getIcon(item.item_type)}
        />
        <div className="min-w-0">
          <h3 className="font-body font-bold text-on-surface truncate">{item.name}</h3>
          <p className="font-mono text-xs text-on-surface-variant/60 truncate">
            {item.username || item.url || (item.item_type === 'creditCard' ? t('vault.endingIn', { last4: item.card_number?.slice(-4) ?? '' }) : '••••••••')}
          </p>
        </div>
      </div>
      <div className="flex items-center gap-1 sm:gap-4 shrink-0">
        {item.shared && (
          item.share_recipient
            ? <div title={t('vault.shared')} aria-label={t('vault.shared')} className="px-2 py-0.5 rounded bg-primary/10 text-[10px] text-primary font-label font-bold uppercase tracking-widest flex items-center gap-1">
                <span className="material-symbols-outlined text-[10px]" style={{fontSize:'10px'}}>share</span><span className="hidden sm:inline">{t('vault.shared')}</span>
              </div>
            : <div title={t('vault.received')} aria-label={t('vault.received')} className="px-2 py-0.5 rounded bg-on-secondary-container/20 text-[10px] text-secondary font-label font-bold uppercase tracking-widest flex items-center gap-1">
                <span className="material-symbols-outlined text-[10px]" style={{fontSize:'10px'}}>download</span><span className="hidden sm:inline">{t('vault.received')}</span>
              </div>
        )}
        <span className="hidden xl:block font-mono text-xs text-outline-variant tracking-tighter">
          {item.item_type === 'creditCard' ? t('vault.exp', { exp: item.card_exp ?? '' }) : '••••••••••••'}
        </span>
        <div className="flex items-center gap-1 sm:gap-2 text-on-surface-variant transition-colors">
          <button
            aria-label={t('vault.copyAria', { name: item.name })}
            title={t('common.copy')}
            onClick={(e) => { e.stopPropagation(); onCopy(item); }}
            className="p-2 hover:text-primary transition-colors"
          >
            <span className="material-symbols-outlined text-sm">content_copy</span>
          </button>
          {item.url && (
            <button
              aria-label={t('vault.openWebsiteAria', { name: item.name })}
              title={t('vault.openWebsite')}
              onClick={(e) => { e.stopPropagation(); onOpenUrl(item.url || ''); }}
              className="p-2 hover:text-primary transition-colors"
            >
              <span className="material-symbols-outlined text-sm">open_in_new</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );
});

export default function VaultBrowser({ items: propItems, onRefresh, onAddItem }: Props) {
  const { setSelectedItem, showToast, setCurrentView } = useApp();
  const { copyToClipboard } = useClipboard();
  const [organization, setOrganization] = useState<OrganizationStatus | null>(null);
  const [folder, setFolder] = useState('all');
  const [tag, setTag] = useState('');
  const [descendants, setDescendants] = useState(true);
  const [selected, setSelected] = useState<string[]>([]);
  const reloadOrganization = useCallback(async () => { setOrganization(await invoke<OrganizationStatus>('get_organization')); }, []);
  useEffect(() => { void reloadOrganization().catch(() => {}); setSelected(current => current.filter(id => propItems.some(i => i.id === id))); }, [propItems, reloadOrganization]);
  const [searchQuery, setSearchQuery] = useState('');
  const [filter, setFilter] = useState<FilterType>('all');
  const [vaultHealth, setVaultHealth] = useState<VaultHealth | null>(null);
  const scrollParentRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const filteredItems = useMemo(() => {
    let result = organization ? propItems.filter(i => matchesOrganization(i, organization.organization, folder, tag, descendants)) : propItems;

    if (filter !== 'all') {
      result = result.filter(item => item.item_type === filter);
    }

    if (searchQuery) {
      const query = searchQuery.toLowerCase();
      result = result.filter(item =>
        item.name.toLowerCase().includes(query) ||
        item.username?.toLowerCase().includes(query) ||
        item.url?.toLowerCase().includes(query)
      );
    }

    return result;
  }, [propItems, filter, searchQuery, organization, folder, tag, descendants]);

  useEffect(() => {
    const fetchHealth = async () => {
      try {
        const health = await invoke<VaultHealth>('get_vault_health');
        setVaultHealth(health);
      } catch (e) {
        console.error('Failed to fetch vault health:', e);
      }
    };
    fetchHealth();
  }, [propItems]);

  const rows = useMemo(() => {
    const grouped = filteredItems.reduce((acc, item) => {
      const letter = (item.name.trim()[0] || '#').toUpperCase();
      if (!acc[letter]) acc[letter] = [];
      acc[letter].push(item);
      return acc;
    }, {} as Record<string, VaultItem[]>);

    const flat: Row[] = [];
    for (const [letter, items] of Object.entries(grouped).sort(([a], [b]) => a.localeCompare(b))) {
      flat.push({ kind: 'header', letter });
      for (const item of items) {
        flat.push({ kind: 'item', item });
      }
    }
    return flat;
  }, [filteredItems]);

  // The virtualizer's internal size cache and scroll offset are keyed to row
  // indices by default. When a search/filter swaps the dataset, index-keyed
  // rows get reused with stale per-index positions and cached sizes, so the
  // row that ends up at a given screen position can belong to a different
  // item than the one whose click handler fires. Key rows by their content
  // (item id / header letter) so the virtualizer reconciles and re-measures
  // against the real item instead of a stale position.
  const rowsRef = useRef(rows);
  rowsRef.current = rows;

  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollParentRef.current,
    getItemKey: (index) => {
      const row = rowsRef.current[index];
      return row
        ? row.kind === 'header'
          ? `header:${row.letter}`
          : `item:${row.item.id}`
        : index;
    },
    estimateSize: (index) => (rowsRef.current[index]?.kind === 'header' ? 48 : 84),
    overscan: 10,
    scrollMargin: listRef.current?.offsetTop ?? 0,
  });

  // The dataset changed: reset the scroll position and drop the stale per-index
  // size cache so the filtered results render fresh from the top instead of
  // continuing where the previous list left off.
  useEffect(() => {
    rowVirtualizer.scrollToOffset(0);
    rowVirtualizer.measure();
  }, [rows, rowVirtualizer]);

  const handleOpenUrl = useCallback((url: string) => {
    if (url) {
      window.open(url, '_blank');
    }
  }, []);

  const handleCopy = useCallback((item: VaultItem) => {
    if (item.password) {
      copyToClipboard(item.password, t('common.password'));
    } else if (item.card_number) {
      copyToClipboard(item.card_number, t('common.cardNumber'));
    } else if (item.username) {
      copyToClipboard(item.username, t('common.username'));
    } else if (item.secure_note_content) {
      copyToClipboard(item.secure_note_content, t('common.secureNote'));
    } else {
      showToast(t('vault.nothingToCopy'), 'info');
    }
  }, [copyToClipboard, showToast]);

  // One full vault scan per render (previously inline, so every re-render —
  // including the auto-lock countdown's context churn — re-scanned all items).
  const typeCounts = useMemo(() => ({
    all: propItems.length,
    login: propItems.filter(i => i.item_type === 'login').length,
    creditCard: propItems.filter(i => i.item_type === 'creditCard').length,
    secureNote: propItems.filter(i => i.item_type === 'secureNote').length,
    identity: propItems.filter(i => i.item_type === 'identity').length,
    passkey: propItems.filter(i => i.item_type === 'passkey').length,
  }), [propItems]);

  return (
    <div ref={scrollParentRef} className="flex-1 min-w-0 min-h-0 p-4 sm:p-6 lg:p-8 overflow-y-auto">
      <OrganizationPanel status={organization} reload={async () => {await reloadOrganization();onRefresh();}} folder={folder} setFolder={setFolder} tag={tag} setTag={setTag} descendants={descendants} setDescendants={setDescendants} selected={selected} clearSelection={() => setSelected([])}/>
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 md:gap-6 mb-8">
        <div className="relative w-full min-w-0 md:flex-1 max-w-xl">
          <span className="material-symbols-outlined absolute left-4 top-1/2 -translate-y-1/2 text-outline-variant">search</span>
          <input
            value={searchQuery}
            onChange={e => setSearchQuery(e.target.value)}
            className="w-full bg-surface-container-lowest border-none rounded-xl py-4 pl-12 pr-6 text-on-surface placeholder:text-on-surface-variant/50 focus:ring-1 focus:ring-primary/40 focus:bg-surface-container-low transition-all font-body"
            placeholder={t('vault.searchPlaceholder')}
            type="text"
          />
        </div>
        <button
          onClick={onAddItem}
          className="flex shrink-0 items-center gap-2 bg-primary text-on-primary px-6 py-3 rounded-xl font-bold hover:bg-primary/90 transition-colors"
        >
          <span className="material-symbols-outlined">add</span>
          <span>{t('vault.addItem')}</span>
        </button>
      </div>

      <div className="flex items-center gap-4 sm:gap-8 mb-8 overflow-x-auto pb-2">
        {(['all', 'login', 'creditCard', 'secureNote', 'passkey', 'identity'] as FilterType[]).map(type => (
          <button
            key={type}
            onClick={() => setFilter(type)}
            className={`group flex items-center gap-2 pb-4 font-label font-medium text-sm border-b-2 transition-colors ${
              filter === type
                ? 'text-primary border-primary'
                : 'text-on-surface-variant hover:text-on-surface border-transparent'
            }`}
          >
            {t(filterLabelKeys[type])}
            <span className={`px-2 py-0.5 rounded text-[10px] ${filter === type ? 'bg-primary/10' : 'bg-surface-container-highest'}`}>
              {typeCounts[type]}
            </span>
          </button>
        ))}
      </div>

      <div ref={listRef} style={{ position: 'relative', height: rowVirtualizer.getTotalSize() }}>
        {rowVirtualizer.getVirtualItems().map(virtualRow => {
          const row = rows[virtualRow.index];
          return (
            <div
              key={virtualRow.key}
              data-index={virtualRow.index}
              ref={rowVirtualizer.measureElement}
              style={{
                position: 'absolute',
                top: 0,
                left: 0,
                width: '100%',
                transform: `translateY(${virtualRow.start - rowVirtualizer.options.scrollMargin}px)`,
              }}
            >
              {row.kind === 'header' ? (
                <div className="flex items-center gap-4 mb-4 pt-4">
                  <span className="font-headline text-2xl font-bold text-outline-variant/30">{row.letter}</span>
                  <div className="h-px flex-1 bg-outline-variant/10"></div>
                </div>
              ) : (
                <div className="pb-3">
                  <VaultItemRow
                    selected={selected.includes(row.item.id)}
                    onToggle={id => setSelected(old => old.includes(id) ? old.filter(x => x !== id) : [...old,id])}
                    item={row.item}
                    onSelect={setSelectedItem}
                    onCopy={handleCopy}
                    onOpenUrl={handleOpenUrl}
                  />
                </div>
              )}
            </div>
          );
        })}
      </div>

      {filteredItems.length === 0 && (
        <div className="text-center py-16">
          <span className="material-symbols-outlined text-6xl text-outline-variant mb-4 block">search_off</span>
          <p className="text-on-surface-variant mb-4">{t('vault.noItems')}</p>
          <button
            onClick={onAddItem}
            className="px-6 py-3 bg-primary/10 text-primary rounded-xl font-medium hover:bg-primary/20 transition-colors"
          >
            {t('vault.addFirst')}
          </button>
        </div>
      )}

      <div className="mt-12 grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 glass-panel p-4 sm:p-8 rounded-2xl border border-outline-variant/10">
          <div className="flex justify-between items-start mb-6">
            <div>
              <h4 className="font-headline text-xl font-bold text-on-surface mb-1">{t('vault.healthTitle')}</h4>
              <p className="text-sm text-on-surface-variant">{t('vault.healthSubtitle')}</p>
            </div>
            <span className={`px-3 py-1 rounded-full text-xs font-bold font-label ${
              vaultHealth?.status === 'OPTIMAL' ? 'bg-primary/20 text-primary' :
              vaultHealth?.status === 'GOOD' ? 'bg-green-500/20 text-green-400' :
              vaultHealth?.status === 'FAIR' ? 'bg-amber-500/20 text-amber-400' :
              'bg-red-500/20 text-red-400'
            }`}>
              {vaultHealth?.status ? localizeBackendText(vaultHealth.status) : t('vault.loading')}
            </span>
          </div>
          <div className="space-y-6">
            <div>
              <div className="flex justify-between text-xs mb-2">
                <span className="font-label text-outline-variant">{t('vault.securityScore')}</span>
                <span className="font-mono text-primary">{Math.round(vaultHealth?.health_score || 0)}%</span>
              </div>
              <div className="h-2 bg-surface-container-highest rounded-full overflow-hidden">
                <div
                  className={`h-full rounded-full ${
                    (vaultHealth?.health_score || 0) >= 90 ? 'bg-primary shadow-[0_0_12px_rgb(var(--color-primary))]' :
                    (vaultHealth?.health_score || 0) >= 70 ? 'bg-green-400' :
                    (vaultHealth?.health_score || 0) >= 50 ? 'bg-amber-400' :
                    'bg-red-400'
                  }`}
                  style={{ width: `${vaultHealth?.health_score || 0}%` }}
                ></div>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="p-4 bg-surface-container rounded-xl">
                <p className="text-[10px] font-label text-outline-variant uppercase tracking-widest mb-1">{t('vault.weakPasswords')}</p>
                <p className={`text-2xl font-headline font-bold ${(vaultHealth?.weak_passwords || 0) > 0 ? 'text-amber-400' : 'text-on-surface'}`}>
                  {vaultHealth?.weak_passwords || 0}
                </p>
              </div>
              <div className="p-4 bg-surface-container rounded-xl">
                <p className="text-[10px] font-label text-outline-variant uppercase tracking-widest mb-1">{t('vault.reusedItems')}</p>
                <p className={`text-2xl font-headline font-bold ${(vaultHealth?.reused_passwords || 0) > 0 ? 'text-tertiary' : 'text-on-surface'}`}>
                  {vaultHealth?.reused_passwords || 0}
                </p>
              </div>
            </div>
          </div>
        </div>

        <div className="bg-gradient-to-br from-surface-container-highest to-surface-container p-4 sm:p-8 rounded-2xl border border-outline-variant/10 flex flex-col justify-between">
          <div>
            <span className="material-symbols-outlined text-primary mb-4 text-3xl">security</span>
            <h4 className="font-headline text-lg font-bold text-on-surface mb-2">{t('vault.darkWeb')}</h4>
            <p className="text-sm text-on-surface-variant leading-relaxed">{t('vault.darkWebBody')}</p>
          </div>
          <button
            onClick={() => setCurrentView('breachMonitor')}
            className="mt-8 text-xs font-bold font-label text-primary uppercase tracking-[0.2em] flex items-center gap-2 group"
          >
            {t('vault.runFullScan')}
            <span className="material-symbols-outlined text-sm group-hover:translate-x-1 transition-transform">arrow_forward</span>
          </button>
        </div>
      </div>
    </div>
  );
}
