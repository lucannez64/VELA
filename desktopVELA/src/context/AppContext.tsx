import { createContext, useContext, useState, useCallback, useMemo, useRef, ReactNode, Dispatch, SetStateAction } from 'react';
import type { ThemeSetting } from '../themes';
import type { LanguagePreference } from '../i18n';
import { localizeBackendText } from '../lib/invoke';

export interface SessionStatus {
  active: boolean;
  session_time_remaining_secs: number;
  device_name: string | null;
  lock_state: 'locked' | 'unlocked' | 'syncing' | 'error' | 'conflict';
}

export interface CustomField { id: string; label: string; type: string; value: unknown; [key: string]: unknown }
export interface AdditionalUrl { id: string; url: string; match: string; [key: string]: unknown }
export interface PostalAddress { id: string; label?: string | null; line1?: string | null; line2?: string | null; city?: string | null; region?: string | null; postalCode?: string | null; countryCode?: string | null; [key: string]: unknown }
export interface IdentityDetails { middleName?: string | null; preferredName?: string | null; email?: string | null; phone?: string | null; company?: string | null; jobTitle?: string | null; addresses: PostalAddress[]; [key: string]: unknown }
export interface VaultItem {
  folderId?: string;
  tagIds?: string[];
  customFields?: CustomField[];
  additionalUrls?: AdditionalUrl[];
  identityDetails?: IdentityDetails;
  firstName?: string;
  first_name?: string;
  last_name?: string;
  lastName?: string;
  ssn?: string;
  id: string;
  name: string;
  item_type:
    | 'login'
    | 'creditCard'
    | 'secureNote'
    | 'identity'
    | 'file'
    | 'breachMonitor'
    | 'passkey';
  username?: string;
  password?: string;
  url?: string;
  totp?: string;
  notes?: string;
  // Passkey metadata. The private key never leaves the vault — the backend
  // deliberately does not expose it over IPC (VaultItem::Passkey has no
  // Serialize exposure of the key), so none of these are secrets.
  rp_id?: string;
  rp_name?: string;
  credential_id?: string;
  user_handle?: string;
  sign_count?: number;
  /// Does this site make you re-prove the old password before changing it?
  /// Decides what an in-core login session is worth if it leaks.
  credential_change_needs_reauth?: boolean;
  /// May VELA answer a second-factor prompt with this item's TOTP code when the
  /// site asked for something stronger? Weakens the site's own choice, so it is
  /// off unless the owner turns it on.
  allow_second_factor_downgrade?: boolean;
  card_number?: string;
  card_exp?: string;
  card_cvv?: string;
  card_pin?: string;
  cardholder_name?: string;
  secure_note_content?: string;
  email?: string;
  checked_at?: string;
  breach_count?: number;
  breaches?: BreachEntry[];
  createdAt?: string;
  updatedAt?: string;
  lastModifiedDevice?: string;
  shareRecipient?: string;
  cardholderName?: string;
  created_at: string;
  updated_at: string;
  last_modified_device?: string;
  favorite: boolean;
  shared: boolean;
  share_recipient?: string;
}

export interface BreachEntry {
  name: string;
  title: string;
  domain: string;
  breach_date: string;
  description: string;
  data_classes: string[];
  is_verified: boolean;
  is_fabricated: boolean;
  is_sensitive: boolean;
  is_retired: boolean;
  is_spam_list: boolean;
}

export function isLoginItem(item: VaultItem): item is VaultItem & { item_type: 'login' } {
  return item.item_type === 'login';
}

export function isCreditCardItem(item: VaultItem): item is VaultItem & { item_type: 'creditCard' } {
  return item.item_type === 'creditCard';
}

export function isSecureNoteItem(item: VaultItem): item is VaultItem & { item_type: 'secureNote' } {
  return item.item_type === 'secureNote';
}

export function isBreachMonitorItem(item: VaultItem): item is VaultItem & { item_type: 'breachMonitor' } {
  return item.item_type === 'breachMonitor';
}

export function isPasskeyItem(item: VaultItem): item is VaultItem & { item_type: 'passkey' } {
  return item.item_type === 'passkey';
}

export function toBackendItem(item: VaultItem): object {
  const base = {
    folderId: item.folderId,
    tagIds: item.tagIds,
    customFields: item.customFields,
    additionalUrls: item.additionalUrls,
    identityDetails: item.identityDetails,
    firstName: item.firstName ?? item.first_name,
    lastName: item.lastName ?? item.last_name,
    ssn: item.ssn,
    id: item.id,
    name: item.name,
    created_at: item.created_at,
    updated_at: item.updated_at,
    last_modified_device: item.last_modified_device || null,
    favorite: item.favorite,
    shared: item.shared,
    share_recipient: item.share_recipient || null,
  };

  switch (item.item_type) {
    case 'identity':
      return { ...base, item_type: 'identity', firstName: item.firstName ?? item.first_name ?? '', lastName: item.lastName ?? item.last_name ?? '', ssn: item.ssn ?? '', notes: item.notes };
    case 'login':
      return {
        ...base,
        item_type: 'login',
        url: item.url || '',
        username: item.username || '',
        password: item.password || '',
        totp: item.totp || null,
        notes: item.notes || null,
        // Omitted, not `false`, when the user has never decided. The backend
        // treats an absent key as "unchanged" and an explicit `false` as
        // "turned off" — sending false here would silently clear a decision
        // made on another device. See VaultItem::preserving_app_ids.
        ...(item.credential_change_needs_reauth === undefined
          ? {}
          : { credential_change_needs_reauth: item.credential_change_needs_reauth }),
        ...(item.allow_second_factor_downgrade === undefined
          ? {}
          : { allow_second_factor_downgrade: item.allow_second_factor_downgrade }),
      };
    case 'creditCard':
      return {
        ...base,
        item_type: 'creditCard',
        number: item.card_number || '',
        exp: item.card_exp || '',
        cvv: item.card_cvv || '',
        pin: item.card_pin || null,
        cardholder_name: item.cardholder_name || null,
        notes: item.notes || null,
      };
    case 'secureNote':
      return {
        ...base,
        item_type: 'secureNote',
        title: item.name,
        content: item.secure_note_content || '',
        notes: item.notes || null,
      };
    case 'breachMonitor':
      return {
        ...base,
        item_type: 'breachMonitor',
        email: item.email || '',
        checked_at: item.checked_at || null,
        breach_count: item.breach_count || 0,
        breaches: item.breaches || [],
      };
    case 'passkey':
      // Read-only round-trip: the UI never holds the private key, and
      // `update_item` restores the stored credential server-side (well,
      // desktop-side) from the vault. Send what we have.
      return {
        ...base,
        item_type: 'passkey',
        rp_id: item.rp_id || '',
        rp_name: item.rp_name || '',
        credential_id: item.credential_id || '',
        user_handle: item.user_handle || '',
        user_name: item.username || '',
        user_display_name: item.username || '',
      };
    default:
      return { ...base, item_type: item.item_type };
  }
}

export function fromBackendItem(item: any): VaultItem {
  const base = {
    folderId: item.folderId,
    tagIds: item.tagIds,
    customFields: item.customFields,
    additionalUrls: item.additionalUrls,
    identityDetails: item.identityDetails,
    firstName: item.firstName ?? item.first_name,
    lastName: item.lastName ?? item.last_name,
    ssn: item.ssn,
    id: item.id || '',
    name: item.name || '',
    created_at: (item.createdAt ?? item.created_at) || new Date().toISOString(),
    updated_at: (item.updatedAt ?? item.updated_at) || new Date().toISOString(),
    last_modified_device: item.last_modified_device ?? item.lastModifiedDevice,
    favorite: item.favorite || false,
    shared: item.shared || false,
    share_recipient: item.share_recipient ?? item.shareRecipient,
  };

  switch (item.item_type) {
    case 'identity':
      return { ...base, item_type: 'identity', firstName: item.firstName ?? item.first_name ?? '', lastName: item.lastName ?? item.last_name ?? '', ssn: item.ssn ?? '', notes: item.notes };
    case 'login':
      return {
        ...base,
        item_type: 'login',
        url: item.url,
        username: item.username,
        password: item.password,
        totp: item.totp,
        notes: item.notes,
        credential_change_needs_reauth: item.credential_change_needs_reauth,
        allow_second_factor_downgrade: item.allow_second_factor_downgrade,
      };
    case 'creditCard':
      return {
        ...base,
        item_type: 'creditCard',
        card_number: item.number,
        card_exp: item.exp,
        card_cvv: item.cvv,
        card_pin: item.pin,
        cardholder_name: item.cardholderName ?? item.cardholder_name,
        notes: item.notes,
      };
    case 'secureNote':
      return {
        ...base,
        item_type: 'secureNote',
        secure_note_content: item.content,
        notes: item.notes,
      };
    case 'breachMonitor':
      return {
        ...base,
        item_type: 'breachMonitor',
        email: item.email,
        checked_at: item.checked_at,
        breach_count: item.breach_count || 0,
        breaches: item.breaches || [],
      };
    case 'passkey':
      return {
        ...base,
        item_type: 'passkey',
        rp_id: item.rp_id,
        rp_name: item.rp_name,
        credential_id: item.credential_id,
        user_handle: item.user_handle,
        // The username the passkey authenticates as — rendered by the same
        // field the logins use.
        username: item.user_name,
      };
    default:
      return { ...base, item_type: item.item_type };
  }
}

export interface Settings {
  auto_lock_minutes: number;
  clipboard_clear_seconds: number;
  require_biometric_on_reveal: boolean;
  sync_on_startup: boolean;
  background_sync_minutes: number;
  theme: ThemeSetting;
  compact_list: boolean;
  user_id: string;
  server_url: string;
  quick_search_shortcut: string;
  extension_connected: boolean;
  extension_version?: string;
  /** Missing in settings saved before the language setting existed. */
  language?: LanguagePreference;
}

type View = 'vault' | 'devices' | 'sharing' | 'audit' | 'settings' | 'breachMonitor';
type SetupStep = 'welcome' | 'biometric' | 'recovery' | 'complete';

interface AppContextType {
  session: SessionStatus | null;
  setSession: Dispatch<SetStateAction<SessionStatus | null>>;
  isSetupComplete: boolean;
  setSetupComplete: (complete: boolean) => void;
  currentView: View;
  setCurrentView: (view: View) => void;
  selectedItem: VaultItem | null;
  setSelectedItem: (item: VaultItem | null) => void;
  quickSearchOpen: boolean;
  setQuickSearchOpen: (open: boolean) => void;
  toast: { message: string; type: 'success' | 'error' | 'info' } | null;
  showToast: (message: string, type: 'success' | 'error' | 'info') => void;
  items: VaultItem[];
  setItems: (items: VaultItem[]) => void;
  settings: Settings | null;
  setSettings: (settings: Settings | null) => void;
  clipboardTimer: ReturnType<typeof setTimeout> | null;
  setClipboardTimer: (timer: ReturnType<typeof setTimeout> | null) => void;
  pendingShareItemId: string | null;
  setPendingShareItemId: (id: string | null) => void;
}

const AppContext = createContext<AppContextType | null>(null);

export function AppProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<SessionStatus | null>(null);
  const [isSetupComplete, setSetupComplete] = useState(false);
  const [currentView, setCurrentView] = useState<View>('vault');
  const [selectedItem, setSelectedItem] = useState<VaultItem | null>(null);
  const [quickSearchOpen, setQuickSearchOpen] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: 'success' | 'error' | 'info' } | null>(null);
  const [items, setItems] = useState<VaultItem[]>([]);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [clipboardTimer, setClipboardTimer] = useState<NodeJS.Timeout | null>(null);
  const [pendingShareItemId, setPendingShareItemId] = useState<string | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const showToast = useCallback((message: string, type: 'success' | 'error' | 'info') => {
    if (toastTimerRef.current) {
      clearTimeout(toastTimerRef.current);
    }
    // Backend toasts and error text arrive in English from Rust.
    setToast({ message: localizeBackendText(message), type });
    toastTimerRef.current = setTimeout(() => {
      setToast(null);
      toastTimerRef.current = null;
    }, 3000);
  }, []);

  const value: AppContextType = useMemo(() => ({
    session,
    setSession,
    isSetupComplete,
    setSetupComplete,
    currentView,
    setCurrentView,
    selectedItem,
    setSelectedItem,
    quickSearchOpen,
    setQuickSearchOpen,
    toast,
    showToast,
    items,
    setItems,
    settings,
    setSettings,
    clipboardTimer,
    setClipboardTimer,
    pendingShareItemId,
    setPendingShareItemId,
  }), [
    session,
    isSetupComplete,
    currentView,
    selectedItem,
    quickSearchOpen,
    toast,
    showToast,
    items,
    settings,
    clipboardTimer,
    pendingShareItemId,
  ]);

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}

export function useApp() {
  const context = useContext(AppContext);
  if (!context) {
    throw new Error('useApp must be used within AppProvider');
  }
  return context;
}

export type { View, SetupStep };
