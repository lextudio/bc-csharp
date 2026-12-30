using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Agreement
{
    partial class ECVkoAgreement
: IRawAgreement
    {

        /// <inheritdoc/>
        public void CalculateAgreement(ICipherParameters publicKey, byte[] buf, int off)
        {
            CalculateAgreement(publicKey, buf.AsSpan(off));
        }

        /// <inheritdoc/>
        public void CalculateAgreement(ICipherParameters publicKey, Span<byte> buf)
        {
            ImplUpdateDigest(publicKey);
            digest.DoFinal(buf);
        }

        private void ImplUpdateDigest(ICipherParameters publicKey)
        {
            ECPublicKeyParameters pub = (ECPublicKeyParameters)publicKey;
            ECDomainParameters parameters = key.Parameters;

            if (!parameters.Equals(pub.Parameters))
                throw new InvalidOperationException("ECVKO public key has wrong domain parameters");

            BigInteger hd = parameters.H.Multiply(ukm).Multiply(key.D).Mod(parameters.N);

            // Always perform calculations on the exact curve specified by our private key's parameters
            ECPoint pubPoint = ECAlgorithms.CleanPoint(parameters.Curve, pub.Q);
            if (pubPoint.IsInfinity)
                throw new InvalidOperationException("Infinity is not a valid public key for ECVKO");

            ECPoint p = ECAlgorithms.MultiplySecret(pubPoint, hd).Normalize();
            if (p.IsInfinity)
                throw new InvalidOperationException("Infinity is not a valid agreement value for ECVKO");

            byte[] encoding = p.GetEncoded(compressed: false);
            int feSize = encoding.Length / 2;

            Arrays.ReverseInPlace(encoding, 1, feSize);
            Arrays.ReverseInPlace(encoding, 1 + feSize, feSize);

            digest.BlockUpdate(encoding, 1, feSize * 2);
        }
    }
}
