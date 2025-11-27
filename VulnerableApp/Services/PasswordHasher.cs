using System;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;

namespace VulnerableApp.Services
{
    public static class PasswordHasher
    {
        // Hash a password with a generated salt using PBKDF2 (HMACSHA256)
        // Returns: {saltBase64}:{hashBase64}
        public static string Hash(string password)
        {
            if (password == null) throw new ArgumentNullException(nameof(password));

            byte[] salt = new byte[128 / 8];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(salt);
            }

            byte[] subkey = KeyDerivation.Pbkdf2(
                password: password,
                salt: salt,
                prf: KeyDerivationPrf.HMACSHA256,
                iterationCount: 10000,
                numBytesRequested: 256 / 8
            );

            string saltB64 = Convert.ToBase64String(salt);
            string subkeyB64 = Convert.ToBase64String(subkey);

            return saltB64 + ":" + subkeyB64;
        }

        // Verify a password against the stored salt:hash value
        public static bool Verify(string password, string storedSaltHash)
        {
            if (password == null) throw new ArgumentNullException(nameof(password));
            if (string.IsNullOrEmpty(storedSaltHash)) return false;

            var parts = storedSaltHash.Split(':');
            if (parts.Length != 2) return false;

            byte[] salt = Convert.FromBase64String(parts[0]);
            byte[] expectedSubkey = Convert.FromBase64String(parts[1]);

            byte[] actualSubkey = KeyDerivation.Pbkdf2(
                password: password,
                salt: salt,
                prf: KeyDerivationPrf.HMACSHA256,
                iterationCount: 10000,
                numBytesRequested: 256 / 8
            );

            // Use a time-constant comparison to prevent timing attacks
            return CryptographicOperations.FixedTimeEquals(actualSubkey, expectedSubkey);
        }
    }
}
