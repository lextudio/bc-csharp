using System;
using System.IO;

using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class X25519PrivateKeyParameters
    {

        /// <summary>Write the 32-byte scalar into the supplied span.</summary>
        public void Encode(Span<byte> buf)
        {
            data.CopyTo(buf);
        }

        internal ReadOnlySpan<byte> DataSpan => data;

        internal ReadOnlyMemory<byte> DataMemory => data;

        /// <summary>
        /// Span-based overload of <see cref="GenerateSecret(X25519PublicKeyParameters, byte[], int)"/>.
        /// </summary>
        /// <exception cref="InvalidOperationException">If the agreement produces an all-zero secret;
        /// <paramref name="buf"/> is then left unchanged.</exception>
        public void GenerateSecret(X25519PublicKeyParameters publicKey, Span<byte> buf)
        {
            // refuse a short buffer before any work is done
            buf = buf[..X25519.PointSize];

            Span<byte> encoded = stackalloc byte[X25519.PointSize];
            publicKey.Encode(encoded);

            // computed aside and copied out only once checked, so a failed agreement leaves buf as it was rather
            // than holding the all-zero result
            Span<byte> secret = stackalloc byte[X25519.PointSize];
            try
            {
                if (!X25519.CalculateAgreement(data, encoded, secret))
                    throw new InvalidOperationException("X25519 agreement failed");

                secret.CopyTo(buf);
            }
            finally
            {
                Arrays.ZeroMemory(secret);
            }
        }
    }
}
