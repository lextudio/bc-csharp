using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Tls.Crypto.Impl.BC
{
    partial class BcTlsMLKemDomain
    {

        /// <summary>Encapsulate a shared secret.</summary>
        /// <param name="publicKey">The public key.</param>
        /// <param name="secret">On return, the shared secret.</param>
        /// <returns>The ciphertext.</returns>
        public virtual byte[] Encapsulate(MLKemPublicKeyParameters publicKey, out ITlsSecret secret)
        {
            var encapsulator = KemUtilities.GetEncapsulator(m_domainParameters.Oid);
            encapsulator.Init(new ParametersWithRandom(publicKey, m_crypto.SecureRandom));
            var enc_sec = KemUtilities.Encapsulate(encapsulator);
            secret = m_crypto.AdoptLocalSecret(enc_sec.Item2);
            return enc_sec.Item1;
        }
    }
}
