import { useState, useEffect } from 'react';
import { invoke } from '@tauri-apps/api/core';
import TrustedContactRecovery from '../components/TrustedContactRecovery';
import { unwrapPublicKeyOptions, decodeCreationOptions, credentialToJSON } from '../lib/webauthn';
import { t } from '../i18n';

type SetupStep = 'welcome' | 'biometric' | 'password' | 'recovery' | 'complete';

interface Props {
  step: SetupStep;
  onStepChange: (step: SetupStep) => void;
  onComplete: () => void;
}

export default function SetupScreen({ step, onStepChange, onComplete }: Props) {
  const [recoverySteps, setRecoverySteps] = useState({
    cloudBackup: false,
    securityKey: false,
    trustedContact: false,
  });
  const [isEnrolling, setIsEnrolling] = useState(false);
  const [showTrustedContact, setShowTrustedContact] = useState(false);
  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordVisible, setPasswordVisible] = useState(false);
  const [passwordError, setPasswordError] = useState('');
  const [biometricAvailable, setBiometricAvailable] = useState<boolean | null>(null);
  const [biometricError, setBiometricError] = useState('');
  const [recoveryError, setRecoveryError] = useState('');
  const [confirmingDefer, setConfirmingDefer] = useState(false);
  const [isSettingUpSecurityKey, setIsSettingUpSecurityKey] = useState(false);
  const [showCloudBackupPicker, setShowCloudBackupPicker] = useState(false);
  const [cloudRemotes, setCloudRemotes] = useState<string[] | null>(null);
  const [selectedRemote, setSelectedRemote] = useState('');
  const [cloudBackupError, setCloudBackupError] = useState('');
  const [isLoadingRemotes, setIsLoadingRemotes] = useState(false);
  const [isSettingUpCloudBackup, setIsSettingUpCloudBackup] = useState(false);

  useEffect(() => {
    checkBiometricAvailability();
  }, []);

  useEffect(() => {
    if (step === 'biometric' && biometricAvailable === false) {
      onStepChange('password');
    }
  }, [step, biometricAvailable, onStepChange]);

  const checkBiometricAvailability = async () => {
    try {
      const status = await invoke<{ enrolled: boolean; provider: string }>('check_enrollment');
      setBiometricAvailable(status.provider !== 'none' && status.provider !== 'masterpassword');
    } catch (e) {
      setBiometricAvailable(false);
    }
  };

  const handleCreateVault = () => {
    if (biometricAvailable === null) {
      return;
    }
    if (biometricAvailable === true) {
      onStepChange('biometric');
    } else {
      onStepChange('password');
    }
  };

  const handleBiometricEnroll = async () => {
    setIsEnrolling(true);
    setBiometricError('');
    try {
      const status = await invoke<{ enrolled: boolean; provider: string }>('check_enrollment');
      if (!status.enrolled || status.provider === 'none' || status.provider === 'masterpassword') {
        onStepChange('password');
        return;
      }
      
      const hasVault = await invoke<boolean>('check_vault_exists');
      
      if (!hasVault) {
        onStepChange('password');
        return;
      }
      
      const result = await invoke<{ success: boolean; error_message?: string }>('authenticate');
      if (result.success) {
        onStepChange('recovery');
      } else {
        setBiometricError(result.error_message || t('setup.authFailedPassword'));
        setIsEnrolling(false);
      }
    } catch (e) {
      onStepChange('password');
    } finally {
      setIsEnrolling(false);
    }
  };

  const handlePasswordSetup = async () => {
    if (masterPassword.length < 8) {
      setPasswordError(t('setup.passwordTooShort'));
      return;
    }
    if (masterPassword !== confirmPassword) {
      setPasswordError(t('setup.passwordsMismatch'));
      return;
    }
    
    setIsEnrolling(true);
    setPasswordError('');
    try {
      await invoke('create_vault_with_password', { password: masterPassword });
      onStepChange('recovery');
    } catch (e) {
      console.error('Vault creation failed:', e);
      setPasswordError(t('setup.createFailed'));
    } finally {
      setIsEnrolling(false);
    }
  };

  const requiredStepsCompleted = Number(recoverySteps.cloudBackup)
    + Number(recoverySteps.securityKey);
  const publicationReady = requiredStepsCompleted === 2;

  const handleOpenCloudBackupPicker = async () => {
    setCloudBackupError('');
    setShowCloudBackupPicker(true);
    setIsLoadingRemotes(true);
    try {
      const remotes = await invoke<string[]>('list_cloud_backup_remotes');
      setCloudRemotes(remotes);
      if (remotes.length > 0) setSelectedRemote(remotes[0]);
    } catch (e) {
      setCloudRemotes([]);
      setCloudBackupError(
        e instanceof Error ? e.message : t('setup.listRemotesFailed')
      );
    } finally {
      setIsLoadingRemotes(false);
    }
  };

  const handleConfirmCloudBackup = async () => {
    if (!selectedRemote) return;
    setIsSettingUpCloudBackup(true);
    setCloudBackupError('');
    try {
      await invoke('setup_cloud_backup_recovery', { remote: selectedRemote });
      setRecoverySteps(prev => ({ ...prev, cloudBackup: true }));
      setShowCloudBackupPicker(false);
    } catch (e) {
      setCloudBackupError(e instanceof Error ? e.message : t('setup.cloudUploadFailed'));
    } finally {
      setIsSettingUpCloudBackup(false);
    }
  };

  const handleFinishRecoverySetup = async () => {
    setRecoveryError('');
    try {
      await invoke('finalize_recovery_setup');
    } catch (e) {
      setRecoveryError(e instanceof Error ? e.message : String(e));
      return;
    }
    onStepChange('complete');
  };

  /// Leave setup without recovery configured.
  ///
  /// The gate above exists for a good reason — a vault with no recovery is one
  /// forgotten password away from being gone, and nobody, VELA included, can
  /// get it back. But refusing to let anyone past it is its own failure: it
  /// strands people who have not yet got a security key to hand, or who are
  /// setting up on a machine where the only rclone remote belongs to another
  /// account, and the honest ones among them then hunt for a workaround.
  ///
  /// So this defers rather than dismisses. It costs a second, deliberate click
  /// on a button that says what is being given up, and the banner in the main
  /// window stays until recovery is actually configured, which is the part that
  /// keeps "later" from meaning "never".
  const handleDeferRecoverySetup = async () => {
    try {
      await invoke('discard_recovery_setup');
    } catch (e) {
      // Best-effort, same as the completed path.
    }
    onStepChange('complete');
  };

  const handleSecurityKeySetup = async () => {
    if (!navigator.credentials?.create) {
      setRecoveryError(t('common.webauthnUnavailable'));
      return;
    }

      setRecoveryError('');
      setIsSettingUpSecurityKey(true);
      try {
      const response = await invoke<any>('start_recovery_webauthn_registration');
      const publicKey = unwrapPublicKeyOptions(response);
      const credential = await navigator.credentials.create({
        publicKey: decodeCreationOptions(publicKey),
      });
      if (!credential) {
        throw new Error(t('setup.noCredential'));
      }
      const registered = await invoke<boolean>('finish_recovery_webauthn_registration', {
        credential: credentialToJSON(credential as PublicKeyCredential),
      });
      if (registered) {
        setRecoverySteps(prev => ({ ...prev, securityKey: true }));
      }
    } catch (e) {
      setRecoveryError(e instanceof Error ? e.message : t('setup.securitySetupFailed'));
    } finally {
      setIsSettingUpSecurityKey(false);
    }
  };

  if (showTrustedContact) {
    return (
      <main className="relative flex-1 flex items-center justify-center p-6 overflow-y-auto">
        <button
          onClick={() => setShowTrustedContact(false)}
          className="absolute top-4 left-4 sm:top-6 sm:left-6 flex items-center gap-2 text-on-surface-variant hover:text-on-surface"
        >
          <span className="material-symbols-outlined">arrow_back</span>
          {t('common.back')}
        </button>
        <TrustedContactRecovery 
          onComplete={() => {
            setRecoverySteps(prev => ({ ...prev, trustedContact: true }));
            setShowTrustedContact(false);
          }}
          onSkip={() => {
            setShowTrustedContact(false);
          }}
        />
      </main>
  );
}

  if (step === 'welcome') {
    return (
      <main className="relative flex-1 flex items-center justify-center p-6 overflow-y-auto">
        <div className="max-w-lg w-full text-center my-auto">
          <div className="w-24 h-24 mx-auto mb-8 bg-surface-container rounded-2xl flex items-center justify-center">
            <span className="material-symbols-outlined text-primary text-6xl" style={{ fontVariationSettings: "'FILL' 1" }}>lock</span>
          </div>
          
          <h2 className="font-headline text-3xl font-bold text-on-surface mb-4">{t('setup.welcomeTitle')}</h2>
          <p className="text-on-surface-variant mb-8 leading-relaxed">
            {t('setup.welcomeBody')}
          </p>

          <div className="space-y-4">
            <button
              onClick={handleCreateVault}
              disabled={biometricAvailable === null}
              className="w-full py-4 px-6 bg-gradient-to-r from-primary to-primary-dim text-on-primary font-bold rounded-xl hover:opacity-90 transition-opacity disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {biometricAvailable === null ? t('setup.checking') : t('setup.createVault')}
            </button>
            
            <button
              onClick={() => onStepChange('password')}
              disabled={biometricAvailable === null}
              className="w-full py-4 px-6 bg-surface-container text-on-surface font-bold rounded-xl hover:bg-surface-container-high transition-colors border border-outline-variant disabled:opacity-50"
            >
              {t('setup.existingVault')}
            </button>
          </div>
        </div>
      </main>
    );
  }

  if (step === 'biometric') {
    if (biometricAvailable === null || biometricAvailable === false) {
      return null;
    }

    return (
      <main className="relative flex-1 flex items-center justify-center p-6 overflow-y-auto">
        <div className="max-w-lg w-full text-center my-auto">
          <button
            onClick={() => onStepChange('welcome')}
            className="absolute top-4 left-4 sm:top-6 sm:left-6 flex items-center gap-2 text-on-surface-variant hover:text-on-surface"
          >
            <span className="material-symbols-outlined">arrow_back</span>
            {t('common.back')}
          </button>
          
          <div className="w-20 h-20 mx-auto mb-8 bg-surface-container rounded-2xl flex items-center justify-center">
            <span className="material-symbols-outlined text-primary text-5xl" style={{ fontVariationSettings: "'FILL' 1" }}>fingerprint</span>
          </div>
          
          <h2 className="font-headline text-3xl font-bold text-on-surface mb-4">{t('setup.biometricsTitle')}</h2>
          <p className="text-on-surface-variant mb-8 leading-relaxed">
            {t('setup.biometricsBody')}
          </p>

          <button
            onClick={handleBiometricEnroll}
            disabled={isEnrolling}
            className="w-full py-4 px-6 bg-gradient-to-r from-primary to-primary-dim text-on-primary font-bold rounded-xl hover:opacity-90 transition-opacity disabled:opacity-50"
          >
            {isEnrolling ? t('setup.settingUp') : t('setup.enableWindowsHello')}
          </button>

          {biometricError && (
            <div className="mt-4 p-4 bg-red-500/10 border border-red-500/30 rounded-xl">
              <p className="text-red-400 text-sm">{biometricError}</p>
              <button
                onClick={() => onStepChange('password')}
                className="mt-2 text-primary hover:underline text-sm"
              >
                {t('setup.usePasswordInstead')}
              </button>
            </div>
          )}

          <div className="mt-6 p-4 bg-amber-500/10 border border-amber-500/30 rounded-xl">
            <div className="flex items-start gap-3">
              <span className="material-symbols-outlined text-amber-500">info</span>
              <p className="text-sm text-left text-amber-200">
                {t('setup.masterPasswordBackup')}
              </p>
            </div>
          </div>
        </div>
      </main>
    );
  }

  if (step === 'password') {
    return (
      <main className="relative flex-1 flex items-center justify-center p-6 overflow-y-auto">
        <div className="max-w-lg w-full text-center my-auto">
          <button
            onClick={() => onStepChange('welcome')}
            className="absolute top-4 left-4 sm:top-6 sm:left-6 flex items-center gap-2 text-on-surface-variant hover:text-on-surface"
          >
            <span className="material-symbols-outlined">arrow_back</span>
            {t('common.back')}
          </button>
          
          <div className="w-20 h-20 mx-auto mb-8 bg-surface-container rounded-2xl flex items-center justify-center">
            <span className="material-symbols-outlined text-primary text-5xl" style={{ fontVariationSettings: "'FILL' 1" }}>password</span>
          </div>
          
          <h2 className="font-headline text-3xl font-bold text-on-surface mb-4">{t('setup.masterTitle')}</h2>
          <p className="text-on-surface-variant mb-8 leading-relaxed">
            {t('setup.masterBody')}
          </p>

          <div className="space-y-4 text-left">
            <div>
              <label className="block text-sm text-on-surface-variant mb-2">{t('setup.masterPasswordLabel')}</label>
              <div className="relative">
              <input
                type={passwordVisible ? 'text' : 'password'}
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
                placeholder={t('setup.masterPlaceholder')}
                className="w-full px-4 py-3 pr-12 bg-surface-container rounded-xl border border-outline-variant focus:border-primary outline-none text-on-surface placeholder:text-on-surface-variant/50"
                disabled={isEnrolling}
              />
              <button
                type="button"
                onClick={(e) => { e.preventDefault(); e.stopPropagation(); setPasswordVisible(v => !v); }}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-on-surface-variant hover:text-on-surface transition-colors"
                tabIndex={-1}
              >
                <span className="material-symbols-outlined text-xl">{passwordVisible ? 'visibility_off' : 'visibility'}</span>
              </button>
              </div>
            </div>
            
            <div>
              <label className="block text-sm text-on-surface-variant mb-2">{t('setup.confirmPasswordLabel')}</label>
              <div className="relative">
              <input
                type={passwordVisible ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder={t('setup.confirmPlaceholder')}
                className="w-full px-4 py-3 pr-12 bg-surface-container rounded-xl border border-outline-variant focus:border-primary outline-none text-on-surface placeholder:text-on-surface-variant/50"
                disabled={isEnrolling}
              />
              <button
                type="button"
                onClick={(e) => { e.preventDefault(); e.stopPropagation(); setPasswordVisible(v => !v); }}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-on-surface-variant hover:text-on-surface transition-colors"
                tabIndex={-1}
              >
                <span className="material-symbols-outlined text-xl">{passwordVisible ? 'visibility_off' : 'visibility'}</span>
              </button>
              </div>
            </div>

            {passwordError && (
              <p className="text-red-400 text-sm">{passwordError}</p>
            )}

            <button
              onClick={handlePasswordSetup}
              disabled={isEnrolling || masterPassword.length < 8}
              className="w-full py-4 px-6 bg-gradient-to-r from-primary to-primary-dim text-on-primary font-bold rounded-xl hover:opacity-90 transition-opacity disabled:opacity-50"
            >
              {isEnrolling ? t('setup.creatingVault') : t('setup.createVaultAction')}
            </button>
          </div>
        </div>
      </main>
    );
  }

  if (step === 'recovery') {
    return (
      <main className="relative flex-1 flex items-center justify-center p-6 overflow-y-auto">
        <button
          onClick={() => onStepChange('password')}
          className="absolute top-4 left-4 sm:top-6 sm:left-6 flex items-center gap-2 text-on-surface-variant hover:text-on-surface"
        >
          <span className="material-symbols-outlined">arrow_back</span>
          {t('common.back')}
        </button>
        
        <div className="max-w-xl w-full my-auto">
          <h2 className="font-headline text-3xl font-bold text-on-surface mb-2">{t('setup.recoveryTitle')}</h2>
          <p className="text-on-surface-variant mb-8">
            {t('setup.recoveryBody')}
          </p>

          <div className="space-y-4 mb-8">
            <div className={`p-6 rounded-xl border ${recoverySteps.cloudBackup ? 'border-primary bg-primary/5' : 'border-outline-variant bg-surface-container'}`}>
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className={`w-8 h-8 rounded-full flex items-center justify-center ${recoverySteps.cloudBackup ? 'bg-primary' : 'bg-surface-container-highest'}`}>
                    {recoverySteps.cloudBackup ? (
                      <span className="material-symbols-outlined text-on-primary text-lg">check</span>
                    ) : (
                      <span className="font-bold text-sm">1</span>
                    )}
                  </div>
                  <div>
                    <div className="font-body font-medium text-on-surface">{t('setup.cloudBackup')}</div>
                    <div className="text-sm text-on-surface-variant">
                      {recoverySteps.cloudBackup ? t('setup.uploadedTo', { remote: selectedRemote }) : t('setup.cloudTodo')}
                    </div>
                  </div>
                </div>
                {!recoverySteps.cloudBackup && !showCloudBackupPicker && (
                  <div className="flex gap-2">
                    <button
                      onClick={handleOpenCloudBackupPicker}
                      className="px-4 py-2 bg-surface-container-highest hover:bg-surface-bright rounded-lg text-sm transition-colors"
                    >
                      {t('common.enable')}
                    </button>
                  </div>
                )}
              </div>

              {!recoverySteps.cloudBackup && showCloudBackupPicker && (
                <div className="mt-4 pt-4 border-t border-outline-variant/20 space-y-3">
                  {isLoadingRemotes ? (
                    <p className="text-sm text-on-surface-variant">{t('recoverySettings.lookingRemotes')}</p>
                  ) : cloudRemotes && cloudRemotes.length > 0 ? (
                    <>
                      <label className="block text-xs font-label uppercase tracking-widest text-outline">
                        {t('recoverySettings.chooseRemote')}
                      </label>
                      <select
                        value={selectedRemote}
                        onChange={e => setSelectedRemote(e.target.value)}
                        className="w-full px-4 py-3 bg-surface-container-highest rounded-xl text-on-surface outline-none focus:ring-2 focus:ring-primary/40"
                      >
                        {cloudRemotes.map(remote => (
                          <option key={remote} value={remote}>{remote}</option>
                        ))}
                      </select>
                      <div className="flex gap-2">
                        <button
                          onClick={() => setShowCloudBackupPicker(false)}
                          className="flex-1 py-2 bg-surface-container-highest hover:bg-surface-bright rounded-lg text-sm transition-colors"
                        >
                          {t('common.cancel')}
                        </button>
                        <button
                          onClick={handleConfirmCloudBackup}
                          disabled={isSettingUpCloudBackup}
                          className="flex-1 py-2 bg-primary text-on-primary rounded-lg text-sm font-bold hover:bg-primary/90 transition-colors disabled:opacity-50"
                        >
                          {isSettingUpCloudBackup ? t('recoverySettings.uploading') : t('recoverySettings.uploadShare')}
                        </button>
                      </div>
                    </>
                  ) : (
                    <>
                      <p className="text-sm text-on-surface-variant">
                        {t('recoverySettings.noRemotesBefore')}
                        <span className="font-mono text-on-surface">rclone</span>
                        {t('recoverySettings.noRemotesBetween')}
                        <span className="font-mono text-on-surface">rclone config</span>
                        {t('recoverySettings.noRemotesAfter')}
                      </p>
                      <button
                        onClick={() => setShowCloudBackupPicker(false)}
                        className="w-full py-2 bg-surface-container-highest hover:bg-surface-bright rounded-lg text-sm transition-colors"
                      >
                        {t('common.close')}
                      </button>
                    </>
                  )}
                  {cloudBackupError && (
                    <p className="text-sm text-error">{cloudBackupError}</p>
                  )}
                </div>
              )}
            </div>

            <div className={`p-6 rounded-xl border ${recoverySteps.securityKey ? 'border-primary bg-primary/5' : 'border-outline-variant bg-surface-container'}`}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className={`w-8 h-8 rounded-full flex items-center justify-center ${recoverySteps.securityKey ? 'bg-primary' : 'bg-surface-container-highest'}`}>
                    {recoverySteps.securityKey ? (
                      <span className="material-symbols-outlined text-on-primary text-lg">check</span>
                    ) : (
                      <span className="font-bold text-sm">2</span>
                    )}
                  </div>
                  <div>
                    <div className="font-body font-medium text-on-surface">{t('setup.securityKey')}</div>
                    <div className="text-sm text-on-surface-variant">
                      {recoverySteps.securityKey ? t('setup.passkeyRegistered') : t('setup.passkeyEnabled')}
                    </div>
                  </div>
                </div>
                {!recoverySteps.securityKey && (
                  <button 
                    onClick={handleSecurityKeySetup}
                    disabled={isSettingUpSecurityKey}
                    className="px-4 py-2 bg-surface-container-highest hover:bg-surface-bright rounded-lg text-sm transition-colors"
                  >
                    {isSettingUpSecurityKey ? t('recoverySettings.waiting') : t('common.enable')}
                  </button>
                )}
              </div>
              {recoveryError && (
                <p className="mt-3 text-sm text-error">{recoveryError}</p>
              )}
            </div>

            <div className="p-6 rounded-xl border border-outline-variant bg-surface-container">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className={`w-8 h-8 rounded-full flex items-center justify-center ${recoverySteps.trustedContact ? 'bg-primary' : 'bg-surface-container-highest'}`}>
                    {recoverySteps.trustedContact ? (
                      <span className="material-symbols-outlined text-on-primary text-lg">check</span>
                    ) : (
                      <span className="font-bold text-sm">3</span>
                    )}
                  </div>
                  <div>
                    <div className="font-body font-medium text-on-surface">{t('setup.trustedContact')}</div>
                    <div className="text-sm text-on-surface-variant">
                      {recoverySteps.trustedContact ? t('setup.shareSent') : t('setup.optionalRecommended')}
                    </div>
                  </div>
                </div>
                {!recoverySteps.trustedContact && (
                  <div className="flex gap-2">
                    <button
                      onClick={() => setShowTrustedContact(true)}
                      className="px-4 py-2 bg-surface-container-highest hover:bg-surface-bright rounded-lg text-sm transition-colors"
                    >
                      {t('setup.getMyShare')}
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="mb-6">
            <div className="flex justify-between text-sm text-on-surface-variant mb-2">
              <span>{t('setup.recoveryProgress')}</span>
              <span>{publicationReady ? t('setup.complete') : t('setup.required', { count: requiredStepsCompleted })}</span>
            </div>
            <div className="h-2 bg-surface-container-highest rounded-full overflow-hidden">
              <div
                className="h-full bg-primary rounded-full transition-all"
                style={{ width: `${requiredStepsCompleted / 2 * 100}%` }}
              />
            </div>
          </div>

          <button
            onClick={handleFinishRecoverySetup}
            disabled={!publicationReady}
            className="w-full py-4 px-6 bg-gradient-to-r from-primary to-primary-dim text-on-primary font-bold rounded-xl hover:opacity-90 transition-opacity disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {t('common.continue')}
          </button>

          {!publicationReady && (
            <div className="mt-4">
              {!confirmingDefer ? (
                <button
                  onClick={() => setConfirmingDefer(true)}
                  className="w-full py-3 px-6 text-sm text-on-surface-variant hover:text-on-surface transition-colors underline decoration-outline-variant underline-offset-4"
                >
                  {t('setup.setUpLater')}
                </button>
              ) : (
                <div className="p-4 rounded-xl bg-error-container/20 border border-error/30">
                  <div className="text-sm text-on-surface mb-1 font-medium">
                    {t('setup.withoutRecovery')}
                  </div>
                  <div className="text-xs text-on-surface-variant mb-4">
                    {t('setup.notRecoverable')}
                  </div>
                  <div className="flex gap-2">
                    <button
                      onClick={() => setConfirmingDefer(false)}
                      className="flex-1 py-2.5 px-4 rounded-lg bg-surface-container-highest text-on-surface text-sm hover:opacity-90 transition-opacity"
                    >
                      {t('setup.goBack')}
                    </button>
                    <button
                      onClick={handleDeferRecoverySetup}
                      className="flex-1 py-2.5 px-4 rounded-lg border border-error/50 text-error text-sm hover:bg-error-container/30 transition-colors"
                    >
                      {t('setup.continueWithout')}
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </main>
    );
  }

  if (step === 'complete') {
    return (
      <main className="relative flex-1 flex items-center justify-center p-6 overflow-y-auto">
        <button
          onClick={() => onStepChange('recovery')}
          className="absolute top-4 left-4 sm:top-6 sm:left-6 flex items-center gap-2 text-on-surface-variant hover:text-on-surface"
        >
          <span className="material-symbols-outlined">arrow_back</span>
          {t('common.back')}
        </button>

        <div className="max-w-lg w-full text-center my-auto">
          <div className="w-24 h-24 mx-auto mb-8 bg-primary/20 rounded-full flex items-center justify-center">
            <span className="material-symbols-outlined text-primary text-6xl" style={{ fontVariationSettings: "'FILL' 1" }}>check_circle</span>
          </div>
          
          <h2 className="font-headline text-3xl font-bold text-on-surface mb-8">{t('setup.allSet')}</h2>

          <div className="space-y-3 mb-8 text-left">
            <div className="flex items-center gap-3 p-3 bg-primary/5 rounded-lg">
              <span className="material-symbols-outlined text-primary">check</span>
              <span className="text-on-surface">{t('setup.vaultCreated')}</span>
            </div>
            <div className="flex items-center gap-3 p-3 bg-primary/5 rounded-lg">
              <span className="material-symbols-outlined text-primary">check</span>
              <span className="text-on-surface">{t('setup.recoveryConfigured')}</span>
            </div>
          </div>

          <button
            onClick={onComplete}
            className="w-full py-4 px-6 bg-gradient-to-r from-primary to-primary-dim text-on-primary font-bold rounded-xl hover:opacity-90 transition-opacity"
          >
            {t('setup.openVault')}
          </button>
        </div>
      </main>
    );
  }

  return null;
}
