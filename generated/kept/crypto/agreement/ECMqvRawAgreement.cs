using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Agreement
{
    partial class ECMqvRawAgreement
    {

        public void CalculateAgreement(ICipherParameters publicKey, Span<byte> output)
        {
            ECMqvBasicAgreement.CalculateAgreementFieldElement(privateParams, (MqvPublicParameters)publicKey)
                .EncodeTo(output[..AgreementSize]);
        }
    }
}
