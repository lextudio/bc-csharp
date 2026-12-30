using System;

using Org.BouncyCastle.Crypto.Signers.MLDsa;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class MLDsaPublicKeyParameters
    {

        /// <summary>
        /// Decode the encoding at <paramref name="off"/> in <paramref name="buf"/>, which the caller has checked holds
        /// a whole public key. The key takes its own copies.
        /// </summary>
        internal static MLDsaPublicKeyParameters FromEncoding(MLDsaParameters parameters, byte[] buf, int off)
        {
            int t1Length = parameters.ParameterSet.PublicKeyLength - MLDsaEngine.SeedBytes;

            byte[] rho = Arrays.InternalCopySegment(buf, off, MLDsaEngine.SeedBytes);
            byte[] t1 = Arrays.InternalCopySegment(buf, off + MLDsaEngine.SeedBytes, t1Length);
            return new MLDsaPublicKeyParameters(parameters, rho, t1);
        }

        private static byte[] CreatePublicKeyHash(MLDsaPublicKeyParameters publicKey) =>
            MLDsaEngine.CalculatePublicKeyHash(publicKey.rho, publicKey.t1);
    }
}
