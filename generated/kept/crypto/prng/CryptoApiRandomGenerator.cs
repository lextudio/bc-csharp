using System;
using System.Security.Cryptography;

namespace Org.BouncyCastle.Crypto.Prng
{
    /// <summary>
    /// Uses RandomNumberGenerator.Create() to get randomness generator
    /// </summary>
    public sealed class CryptoApiRandomGenerator
        : IRandomGenerator, IDisposable
    {
        private readonly RandomNumberGenerator m_randomNumberGenerator;

        /// <summary>Create a new <see cref="CryptoApiRandomGenerator"/>.</summary>
        public CryptoApiRandomGenerator()
            : this(RandomNumberGenerator.Create())
        {
        }

        /// <summary>Create a new <see cref="CryptoApiRandomGenerator"/>.</summary>
        /// <param name="randomNumberGenerator">The random number generator.</param>
        public CryptoApiRandomGenerator(RandomNumberGenerator randomNumberGenerator)
        {
            m_randomNumberGenerator = randomNumberGenerator ??
                throw new ArgumentNullException(nameof(randomNumberGenerator));
        }

        
        /// <inheritdoc/>
        public void AddSeedMaterial(byte[] seed)
        {
            // We don't care about the seed
        }

        /// <inheritdoc/>
        public void AddSeedMaterial(ReadOnlySpan<byte> inSeed)
        {
            // We don't care about the seed
        }

        /// <inheritdoc/>
        public void AddSeedMaterial(long seed)
        {
            // We don't care about the seed
        }

        /// <inheritdoc/>
        public void NextBytes(byte[] bytes)
        {
            m_randomNumberGenerator.GetBytes(bytes);
        }

        /// <inheritdoc/>
        public void NextBytes(byte[] bytes, int start, int len)
        {
            m_randomNumberGenerator.GetBytes(bytes, start, len);
        }

        /// <inheritdoc/>
        public void NextBytes(Span<byte> bytes)
        {
            m_randomNumberGenerator.GetBytes(bytes);
        }

        
        
        /// <summary>Release the underlying random number generator.</summary>
        public void Dispose()
        {
            m_randomNumberGenerator.Dispose();
            GC.SuppressFinalize(this);
        }

            }
}
