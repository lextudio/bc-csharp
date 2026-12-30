using System;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Agreement.Srp
{
    partial class Srp6Utilities
    {

        /// <summary>Calculate the private key <c>x = H(salt | H(identity | ":" | password))</c>.</summary>
        /// <param name="digest">The digest to use.</param>
        /// <param name="N">The safe prime modulus.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="identity">The user identity.</param>
        /// <param name="password">The user password.</param>
        /// <returns>The value <c>x</c>.</returns>
        public static BigInteger CalculateX(IDigest digest, BigInteger N, ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> identity, ReadOnlySpan<byte> password)
        {
            int digestSize = digest.GetDigestSize();
            Span<byte> output = digestSize <= 128
                ? stackalloc byte[digestSize]
                : new byte[digestSize];

            digest.BlockUpdate(identity);
            digest.Update((byte)':');
            digest.BlockUpdate(password);
            digest.DoFinal(output);

            digest.BlockUpdate(salt);
            digest.BlockUpdate(output);
            digest.DoFinal(output);

            return new BigInteger(1, output);
        }
    }
}
