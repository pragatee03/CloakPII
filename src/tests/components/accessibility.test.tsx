import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { axe } from 'vitest-axe';
import { App } from '../../App.js';

async function expectNoA11yViolations(container: HTMLElement) {
  const results = await axe(container, {
    rules: {
      // jsdom does not compute visual layout CSS colors for contrast reliably; real Chrome axe checks color-contrast
      'color-contrast': { enabled: false },
    },
  });
  expect(results.violations).toEqual([]);
}

describe('Accessibility Audit (WCAG 2.2 AA via vitest-axe)', () => {
  it('has zero axe violations in EMPTY state, SANITIZED sample state, and documentation views', async () => {
    const user = userEvent.setup();
    const { container } = render(<App />);

    // 1. Empty workspace
    await expectNoA11yViolations(container);

    // 2. Populated sample workspace (diff, cards, audit table, processing log)
    await user.click(screen.getByRole('button', { name: /Load Sample Data/i }));
    expect(screen.getByLabelText('Sanitized document diff panel')).toBeInTheDocument();
    await expectNoA11yViolations(container);

    // 3. Documentation views
    await user.click(screen.getByRole('button', { name: /How It Works/i }));
    expect(await screen.findByRole('heading', { name: /How PrivacyGuard Works/i })).toBeInTheDocument();
    await expectNoA11yViolations(container);

    await user.click(screen.getByRole('button', { name: /Privacy & Security/i }));
    expect(
      await screen.findByRole('heading', { name: /Privacy & Security Architecture/i }),
    ).toBeInTheDocument();
    await expectNoA11yViolations(container);
  });
});
