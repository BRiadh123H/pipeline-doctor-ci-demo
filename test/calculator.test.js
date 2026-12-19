import test from 'node:test';
import assert from 'node:assert/strict';

import { add, applyDiscount } from '../src/calculator.js';

test('adds two numbers', () => {
  assert.equal(add(2, 3), 5);
});

test('applies a percentage discount', () => {
  assert.equal(applyDiscount(100, 10), 90);
});

test('rounds discounted totals', () => {
  assert.equal(applyDiscount(19.99, 15), 16.99);
});

test('checkout total matches expected amount', () => {
  const expected = 42.00;
  const actual = applyDiscount(50, 17);

  assert.equal(
    actual,
    expected,
    `checkout total mismatch: expected ${expected.toFixed(2)} but got ${actual.toFixed(2)}`
  );
});
