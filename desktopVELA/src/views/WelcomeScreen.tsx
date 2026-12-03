import { useState, useEffect } from 'react';
import { invoke } from '@tauri-apps/api/core';
import ConfirmResetModal from '../components/ConfirmResetModal';
import RecoverAccountModal from '../components/RecoverAccountModal';
import JoinAccountModal from '../components/JoinAccountModal';
import { t } from '../i18n';

interface Props {
  onCreateVault: () => void;
  onAddExisting: () => void;
  onImportComplete?: () => void;
  onAccountRecovered?: () => void;
}

export default function WelcomeScreen({ onCreateVault, onAddExisting, onImportComplete, onAccountRecovered }: Props) {
  const [biometricAvailable, setBiometricAvailable] = useState<boolean | null>(null);
  const [showImportModal, setShowImportModal] = useState(false);

  useEffect(() => {
    checkBiometric();
  }, []);

  const checkBiometric = async () => {
    try {
      const status = await invoke<{ enrolled: boolean; provider: string }>('check_enrollment');
      const hasRealBiometric = status.enrolled && status.provider !== 'none' && status.provider !== 'masterpassword';
      setBiometricAvailable(hasRealBiometric);
    } catch (e) {
      setBiometricAvailable(false);
    }
  };

  const handleCreateVault = () => {
    if (biometricAvailable === false) {
      onAddExisting();
    } else {
      onCreateVault();
    }
  };

  const [showResetModal, setShowResetModal] = useState(false);
  const [showRecoverModal, setShowRecoverModal] = useState(false);

  const handleResetAndCreate = () => setShowResetModal(true);

  return (
    <main className="flex-1 flex items-center justify-center p-4 sm:p-6 relative overflow-y-auto">
      <div className="fixed inset-0 z-0 overflow-hidden pointer-events-none">
        <div className="absolute top-[-10%] right-[-10%] w-[50%] h-[50%] bg-primary/5 rounded-full blur-[120px]"></div>
        <div className="absolute bottom-[-10%] left-[-10%] w-[40%] h-[40%] bg-secondary/5 rounded-full blur-[100px]"></div>
      </div>

      <div className="z-10 w-full max-w-4xl grid md:grid-cols-12 gap-0 overflow-hidden rounded-xl shadow-2xl bg-surface-container-low my-auto">
        <div className="hidden md:flex md:col-span-5 bg-surface-container flex-col justify-between p-12 relative overflow-hidden">
          <div className="z-10">
            <div 
              className="text-primary font-headline font-bold text-2xl tracking-[0.2em] mb-8 cursor-pointer hover:text-primary/80"
              onClick={handleResetAndCreate}
              title={t('welcome.resetTitle')}
            >VELA</div>
            {showResetModal && (
              <ConfirmResetModal
                onReset={() => { setShowResetModal(false); handleCreateVault(); }}
                onCancel={() => setShowResetModal(false)}
              />
            )}
            <div className="space-y-4">
              <div className="flex items-center gap-3 text-secondary">
                <span className="material-symbols-outlined text-sm">verified_user</span>
                <span className="font-label text-xs uppercase tracking-widest font-semibold">{t('welcome.postQuantumReady')}</span>
              </div>
              <h2 className="font-headline text-3xl font-light leading-tight text-on-surface">
                {t('welcome.secureIdentity')}
              </h2>
            </div>
          </div>

          <div className="z-10 mt-auto">
            <div className="bg-on-secondary-container/40 p-4 rounded-lg border border-primary/10 security-pulse">
              <div className="flex items-center gap-3">
                <span className="material-symbols-outlined text-primary" style={{ fontVariationSettings: "'FILL' 1" }}>security</span>
                <div>
                  <div className="font-headline font-bold text-sm text-primary">{t('welcome.activeProtection')}</div>
                  <div className="font-label text-[10px] text-on-surface-variant uppercase tracking-wider">{t('welcome.zeroKnowledgeEngaged')}</div>
                </div>
              </div>
            </div>
          </div>
        </div>

        <div className="md:col-span-7 p-6 sm:p-10 md:p-16 flex flex-col justify-center bg-surface-container-low">
          <div className="max-w-md mx-auto w-full">
            <header className="mb-8 sm:mb-12">
              <h1 className="font-headline text-3xl sm:text-4xl md:text-5xl font-bold tracking-tight text-on-surface mb-4">
                {t('welcome.headline1')}<br />{t('welcome.headline2')}
              </h1>
              <p className="text-on-surface-variant font-body text-lg leading-relaxed">
                {t('welcome.intro')}
              </p>
            </header>

            <div className="space-y-4">
              <button 
                onClick={handleCreateVault}
                disabled={biometricAvailable === null}
                className="w-full group relative flex items-center justify-between bg-gradient-to-r from-primary to-primary-dim p-[1px] rounded-xl transition-all active:scale-95 duration-200 disabled:opacity-50"
              >
                <div className="w-full bg-surface-container-lowest group-hover:bg-transparent transition-colors py-4 px-6 rounded-[calc(0.75rem-1px)] flex items-center justify-between">
                  <span className="font-headline font-bold text-on-surface tracking-wide">
                    {biometricAvailable === null ? t('welcome.checking') : t('welcome.createVault')}
                  </span>
                  <span className="material-symbols-outlined text-primary group-hover:text-on-primary transition-colors" style={{ fontVariationSettings: "'FILL' 1" }}>add_circle</span>
                </div>
              </button>

              <button
                onClick={onAddExisting}
                disabled={biometricAvailable === null}
                className="w-full flex items-center justify-between bg-surface-container-highest hover:bg-surface-bright py-4 px-6 rounded-xl transition-all active:scale-95 duration-200 disabled:opacity-50"
              >
                <span className="font-headline font-medium text-on-surface tracking-wide">{t('welcome.addExisting')}</span>
                <span className="material-symbols-outlined text-on-surface-variant">devices</span>
              </button>

              <button
                onClick={() => setShowImportModal(true)}
                className="w-full flex items-center justify-between bg-surface-container-highest hover:bg-surface-bright py-4 px-6 rounded-xl transition-all active:scale-95 duration-200"
              >
                <span className="font-headline font-medium text-on-surface tracking-wide">{t('welcome.joinAccount')}</span>
                <span className="material-symbols-outlined text-on-surface-variant">vpn_key</span>
              </button>

              <button
                onClick={() => setShowRecoverModal(true)}
                className="w-full flex items-center justify-between bg-surface-container-highest hover:bg-surface-bright py-4 px-6 rounded-xl transition-all active:scale-95 duration-200"
              >
                <span className="font-headline font-medium text-on-surface tracking-wide">{t('welcome.recoverAccount')}</span>
                <span className="material-symbols-outlined text-on-surface-variant">restore</span>
              </button>
            </div>

            <footer className="mt-10 sm:mt-16 pt-8 border-t border-outline-variant/10">
              <div className="flex items-center gap-6">
                <div className="flex -space-x-2">
                  <div className="w-8 h-8 rounded-full border-2 border-surface-container-low bg-surface-bright flex items-center justify-center">
                    <span className="material-symbols-outlined text-[14px]">key</span>
                  </div>
                  <div className="w-8 h-8 rounded-full border-2 border-surface-container-low bg-surface-bright flex items-center justify-center">
                    <span className="material-symbols-outlined text-[14px]">fingerprint</span>
                  </div>
                  <div className="w-8 h-8 rounded-full border-2 border-surface-container-low bg-surface-bright flex items-center justify-center">
                    <span className="material-symbols-outlined text-[14px]">face</span>
                  </div>
                </div>
                <p className="font-label text-xs text-on-surface-variant leading-tight">
                  {t('welcome.trustedBy')}<br />
                  <span className="text-secondary">{t('welcome.sovereign')}</span>
                </p>
              </div>
            </footer>
          </div>
        </div>
      </div>
      {showImportModal && (
        <JoinAccountModal
          onClose={() => setShowImportModal(false)}
          onComplete={() => {
            setShowImportModal(false);
            onImportComplete?.();
          }}
        />
      )}
      {showRecoverModal && (
        <RecoverAccountModal
          onClose={() => setShowRecoverModal(false)}
          onComplete={() => {
            setShowRecoverModal(false);
            onAccountRecovered?.();
          }}
        />
      )}
    </main>
  );
}
