using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Agreement
{
    partial class X25519Agreement
    {

        /// <summary>Span-based overload of <see cref="CalculateAgreement(ICipherParameters, byte[], int)"/>.</summary>
        /// <exception cref="InvalidCastException">If <paramref name="publicKey"/> is not an
        /// <see cref="X25519PublicKeyParameters"/>.</exception>
        /// <exception cref="InvalidOperationException">If the agreement produces an all-zero secret
        /// (degenerate peer key); <paramref name="buf"/> is then left unchanged.</exception>
        public void CalculateAgreement(ICipherParameters publicKey, Span<byte> buf)
        {
            privateKey.GenerateSecret((X25519PublicKeyParameters)publicKey, buf);
        }
    }
}
