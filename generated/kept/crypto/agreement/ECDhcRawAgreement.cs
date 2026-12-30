using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Agreement
{
    partial class ECDhcRawAgreement
    {

        /// <inheritdoc/>
        public void CalculateAgreement(ICipherParameters publicKey, Span<byte> output)
        {
            ECDHCBasicAgreement.CalculateAgreementFieldElement(privateKey, (ECPublicKeyParameters)publicKey)
                .EncodeTo(output[..AgreementSize]);
        }
    }
}
