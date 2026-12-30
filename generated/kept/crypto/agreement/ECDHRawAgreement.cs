using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Agreement
{
    partial class ECDHRawAgreement
    {

        /// <inheritdoc/>
        public void CalculateAgreement(ICipherParameters publicKey, Span<byte> output)
        {
            ECDHBasicAgreement.CalculateAgreementFieldElement(privateKey, (ECPublicKeyParameters)publicKey)
                .EncodeTo(output[..AgreementSize]);
        }
    }
}
