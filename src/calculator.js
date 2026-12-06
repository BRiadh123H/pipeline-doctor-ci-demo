/**
 * Deliberately trivial application code.
 *
 * It exists so the test suite has something real to exercise: Pipeline Doctor
 * is demonstrated against an actual failing assertion, not a scripted HTTP call.
 */

/**
 * @param {number} a
 * @param {number} b
 * @returns {number}
 */
export function add(a, b) {
  return a + b;
}

/**
 * Applies a percentage discount.
 *
 * @param {number} price
 * @param {number} percent
 * @returns {number}
 */
export function applyDiscount(price, percent) {
  return Math.round(price * (1 - percent / 100) * 100) / 100;
}
