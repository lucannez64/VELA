import { invoke as tauriInvoke } from '@tauri-apps/api/core';
import { localizeCoreMessage } from '../../../i18n/core-messages';
import { language } from '../i18n';

/**
 * Tauri's `invoke`, with backend error text translated. Commands reject with
 * the Rust error string, which is English; this shows it in the UI language.
 */
export async function invoke<T>(...params: Parameters<typeof tauriInvoke>): Promise<T> {
  try {
    return await tauriInvoke<T>(...params);
  } catch (error) {
    throw typeof error === 'string' ? localizeCoreMessage(error, language) : error;
  }
}

/** Translate backend text that arrives outside an error (statuses, labels, toasts). */
export function localizeBackendText(text: string): string {
  return localizeCoreMessage(text, language);
}
