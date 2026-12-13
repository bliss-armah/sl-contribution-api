/**
 * Masking for admin list views (Phase 3). Contributor phone/email are
 * shown masked by default; the full values come only from the audited
 * reveal endpoint. Masking keeps just enough to recognise a row
 * (country prefix + last 4 of phone, first letter + domain of email).
 */
export function maskPhone(phone: string): string {
  const digits = phone.replace(/\D/g, '');
  if (digits.length <= 4) return '•••';
  const last4 = digits.slice(-4);
  // Ghana numbers are stored normalized as 233XXXXXXXXX.
  const prefix = digits.startsWith('233') ? '233' : digits.slice(0, 3);
  return `${prefix}•••${last4}`;
}

export function maskEmail(email: string | null): string | null {
  if (!email) return null;
  const at = email.indexOf('@');
  if (at <= 0) return '•••';
  return `${email[0]}•••@${email.slice(at + 1)}`;
}
