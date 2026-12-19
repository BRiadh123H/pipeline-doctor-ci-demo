import test from 'node:test';
import assert from 'node:assert/strict';

import { add, applyDiscount } from '../src/calculator.js';

test('adds two numbers', () => {
  assert.equal(add(2, 3), 5);
});

test('applies a percentage discount', () => {
  assert.equal(applyDiscount(100, 10), 90);
});

/**
 * INTENTIONALLY FAILING.
 *
 * This is the demo's broken build: the expected value does not match what the
 * function returns. To see Pipeline Doctor record a recovery, change 17.01 to
 * 16.99 and run the pipeline again — it reports a pass and Jira is untouched.
 *
 * The console.error lines exist to prove redaction: the key, the bearer token
 * and the email address below must appear as [REDACTED] / [EMAIL] in the Jira
 * issue, never as their real values.
 */
test('rounds discounted totals', () => {
  console.error('Error: upstream pricing service rejected the request');
  console.error('Error: request used AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE');
  console.error('Error: header Authorization: Bearer demo-token-0123456789abcdef');
  console.error('Error: contact pricing-team@acme.example for access');

  assert.equal(applyDiscount(19.99, 15), 16.99);
});
