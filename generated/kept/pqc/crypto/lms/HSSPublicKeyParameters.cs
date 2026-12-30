using System;
using System.IO;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class HssPublicKeyParameters
    {

        internal static HssPublicKeyParameters Parse(BinaryReader binaryReader)
        {
            int L = BinaryReaders.ReadInt32BigEndian(binaryReader);
            if (L < 1 || L > 8)    // RFC 8554, Section 6.
                throw new IOException($"L value of HSS public key out of range: {L}");

            LmsPublicKeyParameters lmsPublicKey = LmsPublicKeyParameters.Parse(binaryReader);
            return new HssPublicKeyParameters(L, lmsPublicKey);
        }

        internal static HssPublicKeyParameters Parse(byte[] buf) => Parse(buf, 0, buf.Length);

        internal static HssPublicKeyParameters Parse(byte[] buf, int off, int len) =>
            BinaryReaders.Parse(Parse, buf, off, len, "HSS public key");

        /// <summary>Gets the level.</summary>
        public int Level => l;

        internal LmsContext GenerateLmsContext(HssSignature signature)
        {
            LmsSignedPubKey[] signedPubKeys = signature.SignedPubKeys;
            LmsPublicKeyParameters key = LmsPublicKey;
            if (signedPubKeys.Length != 0)
            {
                key = signedPubKeys[signedPubKeys.Length - 1].PublicKey;
            }

            return key.GenerateOtsContext(signature.Signature).WithSignedPublicKeys(signedPubKeys);
        }
    }
}
