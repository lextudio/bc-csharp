using System;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class OpenSslPbeParametersGenerator
    {

        /// <inheritdoc/>
        public override void Init(
            byte[] password,
            byte[] salt,
            int iterationCount)
        {
            // Ignore the provided iterationCount
            base.Init(password, salt, 1);
        }

        /// <inheritdoc/>
        public override void Init(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterationCount)
        {
            // Ignore the provided iterationCount
            base.Init(password, salt, 1);
        }

        /// <summary>Initialise the generator with the password and salt.</summary>
        /// <param name="password">The password, as bytes.</param>
        /// <param name="salt">The salt.</param>
        public virtual void Init(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt)
        {
            base.Init(password, salt, 1);
        }

        /// <inheritdoc/>
        public override ICipherParameters GenerateDerivedParameters(
            string algorithm,
            int keySize)
        {
            keySize /= 8;

            byte[] dKey = GenerateDerivedKey(keySize);

            return ParameterUtilities.CreateKeyParameter(algorithm, dKey, 0, keySize);
        }

        /// <inheritdoc/>
        public override ICipherParameters GenerateDerivedParameters(
            string algorithm,
            int keySize,
            int     ivSize)
        {
            keySize /= 8;
            ivSize /= 8;

            byte[] dKey = GenerateDerivedKey(keySize + ivSize);
            KeyParameter key = ParameterUtilities.CreateKeyParameter(algorithm, dKey, 0, keySize);

            return new ParametersWithIV(key, dKey, keySize, ivSize);
        }
    }
}
