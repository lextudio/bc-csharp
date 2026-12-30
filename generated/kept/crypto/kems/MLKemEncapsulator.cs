using System;

using Org.BouncyCastle.Crypto.Kems.MLKem;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Kems
{
    /// <summary>Encapsulator for the ML-KEM key encapsulation mechanism.</summary>
    public sealed class MLKemEncapsulator
        : IKemEncapsulator
    {
        private readonly MLKemParameters m_parameters;

        private MLKemPublicKeyParameters m_publicKey;
        private SecureRandom m_random;
        private MLKemEngine m_engine;

        /// <summary>Create a new <see cref="MLKemEncapsulator"/>.</summary>
        /// <param name="parameters">The parameters.</param>
        public MLKemEncapsulator(MLKemParameters parameters)
        {
            m_parameters = parameters;
        }

        /// <inheritdoc/>
        public void Init(ICipherParameters parameters)
        {
            parameters = ParameterUtilities.GetRandom(parameters, out var providedRandom);

            if (!(parameters is MLKemPublicKeyParameters publicKey))
                throw new ArgumentException($"{nameof(MLKemEncapsulator)} expects {nameof(MLKemPublicKeyParameters)}");

            m_publicKey = publicKey;
            m_random = CryptoServicesRegistrar.GetSecureRandom(providedRandom);
            m_engine = GetEngine(m_publicKey.Parameters);
        }

        /// <inheritdoc/>
        public int EncapsulationLength => m_engine.GetCipherTextBytes();

        /// <inheritdoc/>
        public int SecretLength => MLKemEngine.SharedSecretBytes;

        /// <inheritdoc/>
        public void Encapsulate(byte[] encBuf, int encOff, int encLen, byte[] secBuf, int secOff, int secLen)
        {
            Arrays.ValidateSegment(encBuf, encOff, encLen);
            Arrays.ValidateSegment(secBuf, secOff, secLen);

            Encapsulate(encBuf.AsSpan(encOff, encLen), secBuf.AsSpan(secOff, secLen));
        }

        /// <inheritdoc/>
        public void Encapsulate(Span<byte> encapsulation, Span<byte> secret)
        {
            if (EncapsulationLength != encapsulation.Length)
                throw new ArgumentException($"Expected length {EncapsulationLength}", nameof(encapsulation));
            if (SecretLength != secret.Length)
                throw new ArgumentException($"Expected length {SecretLength}", nameof(secret));

            byte[] randBytes = new byte[MLKemEngine.SymBytes];
            m_random.NextBytes(randBytes);

            byte[][] made = m_engine.KemEncrypt(m_publicKey, randBytes);
made[0].CopyTo(secret);
made[1].CopyTo(encapsulation);
        }

        private MLKemEngine GetEngine(MLKemParameters keyParameters)
        {
            var keyParameterSet = keyParameters.ParameterSet;

            if (keyParameterSet != m_parameters.ParameterSet)
                throw new ArgumentException("Mismatching key parameter set", nameof(keyParameters));

            return MLKemEngine.GetInstance(keyParameters);
        }
    }
}
