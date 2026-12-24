import argon2 from 'argon2';

// OWASP-recommended Argon2id parameters for interactive authentication.
const ARGON2_OPTIONS: argon2.HashOptions = {
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
};

export async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, ARGON2_OPTIONS);
}

export async function verifyPassword(passwordHash: string, password: string): Promise<boolean> {
  try {
    return await argon2.verify(passwordHash, password);
  } catch {
    return false;
  }
}

/**
 * Run a verification against a dummy hash when the account does not exist so
 * that response timing does not reveal whether an email is registered.
 */
const DUMMY_HASH =
  '$argon2id$v=19$m=19456,t=2,p=1$c2hpZWxkeC1kdW1teS1zYWx0$3sJ0B8H7lF5gQ0m9Xk1YvQ5m6r9Kq2hJ0wQm8Yp3s6A';

export async function verifyPasswordConstantTime(
  passwordHash: string | null,
  password: string,
): Promise<boolean> {
  return verifyPassword(passwordHash ?? DUMMY_HASH, password);
}
