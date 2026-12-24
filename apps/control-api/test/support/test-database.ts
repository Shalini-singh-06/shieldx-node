import type { PrismaClient } from '@shieldx/database';

/**
 * Clears data created by the control-api integration suites.
 *
 * The suites used to run `DELETE FROM "organizations"` / `"users"` against the
 * same `shieldx_test` database the local application uses. Running `npm test`
 * therefore destroyed the local demo account and every tenant row. Test
 * accounts always use the reserved `@example.test` domain, so this helper only
 * removes test-owned rows and leaves real local accounts (for example
 * `admin@shieldx.local`) and their organizations intact.
 */
export async function resetTestData(admin: PrismaClient): Promise<void> {
  // `incident_timeline` is append-only at the database level, so cascading a
  // test-organization delete into it would raise `P0001: incident_timeline is
  // append-only`. Disabling the guard for the duration of the test reset is the
  // only sanctioned way to clear test rows; runtime writes never disable it.
  await admin.$executeRawUnsafe(
    'ALTER TABLE "incident_timeline" DISABLE TRIGGER "incident_timeline_append_only"',
  );
  try {
    // Delete organizations whose members are all test users. Any organization
    // that still has a non-test member is preserved for the running application.
    await admin.$executeRawUnsafe(`
      DELETE FROM "organizations" o
      WHERE EXISTS (
        SELECT 1 FROM "organization_members" m
        JOIN "users" u ON u.id = m."userId"
        WHERE m."organizationId" = o.id AND u.email LIKE '%@example.test'
      )
      AND NOT EXISTS (
        SELECT 1 FROM "organization_members" m
        JOIN "users" u ON u.id = m."userId"
        WHERE m."organizationId" = o.id AND u.email NOT LIKE '%@example.test'
      )
    `);
    await admin.$executeRawUnsafe(
      `DELETE FROM "login_audits" WHERE email LIKE '%@example.test'`,
    );
    await admin.$executeRawUnsafe(`DELETE FROM "users" WHERE email LIKE '%@example.test'`);
  } finally {
    await admin.$executeRawUnsafe(
      'ALTER TABLE "incident_timeline" ENABLE TRIGGER "incident_timeline_append_only"',
    );
  }
}
