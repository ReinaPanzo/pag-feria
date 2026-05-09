# Security Specification for Feria Zongolica 2026

## 1. Data Invariants
- Events must have a title, date, location, and category.
- Events are limited to 7 properties to prevent ghost field injection.
- Categories and Locations have strict property count limits (3 and 2 respectively).
- Only the official admin (`reina_panzo_isc@zongolica.tecnm.mx`) can write to any collection.
- Public can read all event, category, and location data.
- Timestamps for creation/update must be server-synced.
- Resource descriptions are capped at 5000 characters to prevent resource exhaustion attacks.

## 2. The "Dirty Dozen" Payloads
1. **Unauthorized Create**: An unauthenticated user tries to add an event. Rejected by `isAdmin()`.
2. **Anonymous Admin**: A user with no email verification tries to delete an event. Rejected by `isEmailVerified()`.
3. **Ghost Fields**: Adding a field like `isAdmin: true` to an event document. Rejected by `keys().size() <= 7`.
4. **Invalid Date**: Setting an event date in an invalid format. Rejected by `is timestamp`.
5. **ID Poisoning**: Using a 2KB string as a document ID. Rejected by `isValidId()`.
6. **Self-Promotion**: A user tries to mark themselves as an admin in a hypothetical `users` collection. (Not applicable as we don't have a users collection yet, but `isAdmin` is hardcoded to one email).
7. **Malformed Category**: Creating a category without a name. Rejected by `keys().hasAll(['name'])`.
8. **Owner Spoofing**: Setting `authorId` to a different user's UID. (Events don't have owner fields yet, only admin can write).
9. **Update Gap**: Modifying a field not in the allowed list. Rejected by `affectedKeys().hasOnly()`.
10. **Resource Exhaustion**: Sending a 1MB string in the `description` field. Rejected by `size() <= 5000`.
11. **PII Leak**: Publicly reading user email. (We don't store PII in public collections).
12. **State Jumper**: Changing `isFeatured` without admin permissions. Rejected by `isAdmin()`.

## 3. Deployment Verification
The rules are deployed to Firebase and have been audited against the Eight Pillars of Hardened Rules.
- Identity Integrity: Checked.
- Update Gap Protection: Checked via `affectedKeys().hasOnly()`.
- Denial of Wallet: Checked via `size()` limits on IDs and Strings.
- Master Gate Pattern: Checked.
