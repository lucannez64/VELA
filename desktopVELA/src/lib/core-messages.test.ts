import { describe, expect, it } from 'vitest';
import { localizeCoreMessage } from '../../../i18n/core-messages';

describe('localizeCoreMessage', () => {
  it('leaves English and unknown text unchanged', () => {
    expect(localizeCoreMessage('Authentication failed', 'en')).toBe('Authentication failed');
    expect(localizeCoreMessage('Something only the UI says', 'fr')).toBe('Something only the UI says');
  });

  it('translates exact messages and fills named placeholders', () => {
    expect(localizeCoreMessage('Authentication failed', 'fr')).toBe('Échec de l’authentification');
    expect(localizeCoreMessage('Insufficient shares: need 3, got 2', 'fr')).toBe(
      'Parts insuffisantes : 3 nécessaires, 2 obtenues',
    );
  });

  it('translates a core message nested inside another one', () => {
    expect(localizeCoreMessage('Possession proof rejected: Authentication failed', 'fr')).toBe(
      'Preuve de possession rejetée : Échec de l’authentification',
    );
  });

  it('keeps positional placeholders in order', () => {
    expect(localizeCoreMessage('Device enrollment failed: timeout — retry later', 'fr')).toBe(
      'Échec de l’inscription de l’appareil : timeout — retry later',
    );
  });
});
