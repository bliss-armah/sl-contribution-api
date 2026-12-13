/**
 * Money rules (decided 2026-12-13):
 * - All money is integer pesewas. Never floats.
 * - The contributor covers Paystack's 1.95% fee on top, so the full
 *   intended amount reaches the drive.
 * - Gross-up: charge = ceil(amount_pesewas / 0.9805).
 *   Example: GHc100.00 (10000) -> charged 10199 (GHc101.99).
 *
 * Implemented with integer arithmetic (amount * 10000 / 9805) so no
 * floating-point rounding can creep into a charge.
 */
export const PAYSTACK_FEE_BPS = 195; // 1.95%

export function grossUpPesewas(amountPesewas: number): number {
  if (!Number.isSafeInteger(amountPesewas) || amountPesewas <= 0) {
    throw new Error('amountPesewas must be a positive integer');
  }
  const numerator = BigInt(amountPesewas) * 10_000n;
  const denominator = 9_805n; // 10000 - 195
  const charged = (numerator + denominator - 1n) / denominator; // ceil
  return Number(charged);
}

/**
 * Integer pesewas -> "GHS 100.00" for receipts. Integer arithmetic
 * only; the cedi sign is avoided so SMS stays in the GSM charset.
 */
export function formatGhs(amountPesewas: number): string {
  if (!Number.isSafeInteger(amountPesewas)) {
    throw new Error('amountPesewas must be an integer');
  }
  const sign = amountPesewas < 0 ? '-' : '';
  const abs = Math.abs(amountPesewas);
  const cedis = Math.floor(abs / 100);
  const pesewas = abs % 100;
  return `${sign}GHS ${cedis}.${String(pesewas).padStart(2, '0')}`;
}
