import { PII_CATEGORIES, type PiiCategory } from '../types/pii.js';

const CATEGORY_PREFIX: Record<PiiCategory, string> = {
  EMAIL: 'EMAIL',
  PHONE_IN: 'PHONE',
  IP_ADDRESS: 'IP',
  PAN: 'PAN',
  AADHAAR: 'AADHAAR',
  CREDIT_CARD: 'CARD',
};

/**
 * Ephemeral, session-scoped pseudonymizer using isolated in-memory Maps per PII category.
 * Original-to-placeholder mappings are kept strictly private in memory and never persisted or exported.
 */
export class Pseudonymizer {
  readonly #maps = new Map<PiiCategory, Map<string, string>>();
  readonly #counters = new Map<PiiCategory, number>();

  constructor() {
    this.reset();
  }

  /**
   * Returns a deterministic placeholder (e.g. "EMAIL_01") for a normalized PII value
   * within its category namespace for the active document/session.
   */
  public getPlaceholder(category: PiiCategory, normalizedValue: string): string {
    const categoryMap = this.#maps.get(category);
    if (!categoryMap) {
      throw new Error(`Unsupported PII category namespace: ${category}`);
    }

    const existing = categoryMap.get(normalizedValue);
    if (existing !== undefined) {
      return existing;
    }

    const nextIndex = (this.#counters.get(category) ?? 0) + 1;
    this.#counters.set(category, nextIndex);

    const suffix = String(nextIndex).padStart(2, '0');
    const placeholder = `${CATEGORY_PREFIX[category]}_${suffix}`;
    categoryMap.set(normalizedValue, placeholder);
    return placeholder;
  }

  /**
   * Clears all in-memory mappings and counters when starting a new document or resetting the session.
   */
  public reset(): void {
    this.#maps.clear();
    this.#counters.clear();
    for (const category of PII_CATEGORIES) {
      this.#maps.set(category, new Map<string, string>());
      this.#counters.set(category, 0);
    }
  }

  /**
   * Returns only non-sensitive unique entity counts per category (never exposes mappings).
   */
  public getSummaryCounts(): Record<PiiCategory, number> {
    return {
      EMAIL: this.#counters.get('EMAIL') ?? 0,
      PHONE_IN: this.#counters.get('PHONE_IN') ?? 0,
      IP_ADDRESS: this.#counters.get('IP_ADDRESS') ?? 0,
      PAN: this.#counters.get('PAN') ?? 0,
      AADHAAR: this.#counters.get('AADHAAR') ?? 0,
      CREDIT_CARD: this.#counters.get('CREDIT_CARD') ?? 0,
    };
  }

  /**
   * Ensures JSON serialization never exposes internal Maps.
   */
  public toJSON(): Record<PiiCategory, number> {
    return this.getSummaryCounts();
  }
}
