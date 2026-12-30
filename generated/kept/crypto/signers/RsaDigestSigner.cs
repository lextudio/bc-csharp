using System;
using System.Collections.Generic;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.TeleTrust;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class RsaDigestSigner
    {

        private static readonly IDictionary<string, DerObjectIdentifier> OidMap =
            new Dictionary<string, DerObjectIdentifier>(StringComparer.OrdinalIgnoreCase);

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input) => digest.BlockUpdate(input);

        /// <inheritdoc/>
        public virtual int GetMaxSignatureSize() => rsaEngine.GetOutputBlockSize();

        private static byte[] CheckDerEncoded(byte[] hash)
        {
            DigestInfo.GetInstance(hash);
            return hash;
        }

        private static byte[] DerEncode(AlgorithmIdentifier digestAlgID, byte[] hash) =>
            new DigestInfo(digestAlgID, DerOctetString.WithContents(hash)).GetEncoded(Asn1Encodable.Der);

        private static bool TryGetAltAlgID(AlgorithmIdentifier algID, out AlgorithmIdentifier altAlgID)
        {
            var parameters = algID.Parameters;
            if (parameters == null)
            {
                altAlgID = new AlgorithmIdentifier(algID.Algorithm, DerNull.Instance);
            }
            else if (DerNull.Instance.Equals(parameters))
            {
                altAlgID = new AlgorithmIdentifier(algID.Algorithm, null);
            }
            else
            {
                altAlgID = default;
                return false;
            }
            return true;
        }
    }
}
