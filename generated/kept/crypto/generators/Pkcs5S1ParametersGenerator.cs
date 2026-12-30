using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class Pkcs5S1ParametersGenerator
    {

        /// <inheritdoc/>
        public override ICipherParameters GenerateDerivedParameters(
            string algorithm,
            int keySize)
        {
            keySize /= 8;

            if (keySize > digest.GetDigestSize())
            {
                throw new ArgumentException(
                    "Can't Generate a derived key " + keySize + " bytes long.");
            }

            byte[] dKey = GenerateDerivedKey();

            return ParameterUtilities.CreateKeyParameter(algorithm, dKey, 0, keySize);
        }

        /// <inheritdoc/>
        public override ICipherParameters GenerateDerivedParameters(
            string algorithm,
            int keySize,
            int ivSize)
        {
            keySize /= 8;
            ivSize /= 8;

            if ((keySize + ivSize) > digest.GetDigestSize())
            {
                throw new ArgumentException(
                    "Can't Generate a derived key " + (keySize + ivSize) + " bytes long.");
            }

            byte[] dKey = GenerateDerivedKey();
            KeyParameter key = ParameterUtilities.CreateKeyParameter(algorithm, dKey, 0, keySize);

            return new ParametersWithIV(key, dKey, keySize, ivSize);
        }
    }
}
