using System;
using System.IO;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg
{
    partial class S2k
    {
        /// <summary>Generate a salted string-to-key specifier.</summary>
        /// <param name="secureRandom">The source of randomness for the salt.</param>
        /// <param name="hashAlgorithm">The hash algorithm.</param>
        /// <returns>The specifier.</returns>
        public static S2k GenerateSalted(SecureRandom secureRandom, HashAlgorithmTag hashAlgorithm)
        {
            var iv = GenerateIV(secureRandom);
            return new S2k(hashAlgorithm, iv);
        }

        /// <summary>Generate an iterated and salted string-to-key specifier.</summary>
        /// <param name="secureRandom">The source of randomness for the salt.</param>
        /// <param name="hashAlgorithm">The hash algorithm.</param>
        /// <param name="itCount">The iteration count.</param>
        /// <returns>The specifier.</returns>
        public static S2k GenerateSaltedAndIterated(SecureRandom secureRandom, HashAlgorithmTag hashAlgorithm,
            int itCount)
        {
            if (itCount < 0x00 || itCount > 0xFF)
                throw new ArgumentOutOfRangeException(nameof(itCount), "Coded S2K iteration count must be in range 0-255");

            var iv = GenerateIV(secureRandom);
            return new S2k(hashAlgorithm, iv, itCount);
        }

        private const int ExpBias = 6;

        private static long DeriveIterationCount(int itCount) => (16 + (itCount & 15)) << ((itCount >> 4) + ExpBias);

        private static byte[] GenerateIV(SecureRandom secureRandom) => SecureRandom.GetNextBytes(secureRandom, 8);

        private static void WriteCheckedByte(BcpgOutputStream bcpgOut, int val, string valName)
        {
            if ((val & 0xFFFFFF00) != 0)
                throw new InvalidOperationException(valName + " not encodable");

            bcpgOut.WriteByte((byte)val);
        }
        partial class Argon2Params
        {
            /// <summary>Get the default source of randomness.</summary>
            /// <returns>The source of randomness.</returns>
            public static SecureRandom DefaultSecureRandom() => CryptoServicesRegistrar.GetSecureRandom();

            /// <summary>
            /// Get the recommended parameters for memory-constrained environments (RFC 9106 section 4, second
            /// recommended option).
            /// </summary>
            /// <param name="secureRandom">The source of randomness for the salt.</param>
            /// <returns>The parameters.</returns>
            public static Argon2Params MemoryConstrainedParameters(SecureRandom secureRandom) =>
                new Argon2Params(3, 4, 16, secureRandom);

            /// <summary>Get the recommended parameters (RFC 9106 section 4, first recommended option).</summary>
            /// <param name="secureRandom">The source of randomness for the salt.</param>
            /// <returns>The parameters.</returns>
            public static Argon2Params RecommendedParameters(SecureRandom secureRandom) =>
                new Argon2Params(1, 4, 21, secureRandom);

            private static byte[] GenerateSalt(SecureRandom secureRandom) =>
                SecureRandom.GetNextBytes(secureRandom, 16);
        }
    }
}
