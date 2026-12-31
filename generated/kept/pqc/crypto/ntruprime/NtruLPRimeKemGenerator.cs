using System;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime
{
    partial class NtruLPRimeKemGenerator
    {

        /// <summary>A shared secret together with its encapsulation.</summary>
        // TODO[api] private sealed
        public class SecretWithEncapsulationImpl : ISecretWithEncapsulation
        {
            private volatile bool hasBeenDestroyed = false;

            private byte[] sessionKey;
            private byte[] cipherText;

            /// <summary>Create a new <see cref="SecretWithEncapsulationImpl"/>.</summary>
            /// <param name="sessionKey">The session key.</param>
            /// <param name="cipherText">The cipher text.</param>
            public SecretWithEncapsulationImpl(byte[] sessionKey, byte[] cipherText)
            {
                this.sessionKey = sessionKey;
                this.cipherText = cipherText;
            }

            /// <inheritdoc/>
            public byte[] Secret {
            	get {
	                CheckDestroyed();
	                return Arrays.Clone(sessionKey);
	            }
            }

            /// <inheritdoc/>
            public byte[] Encapsulation {
            	get {
	                return Arrays.Clone(cipherText);
	            }
            }

            /// <summary>Destroy the secret.</summary>
            public void Dispose()
            {
                Dispose(disposing: true);
                GC.SuppressFinalize(this);
            }

            /// <summary>Destroy the secret.</summary>
            /// <param name="disposing">
            /// true when called from <c>Dispose</c>, false when called from a finalizer.
            /// </param>
            protected virtual void Dispose(bool disposing)
            {
                if (disposing)
                {
                    if (!hasBeenDestroyed)
                    {
                        Arrays.Clear(sessionKey);
                        Arrays.Clear(cipherText);
                        hasBeenDestroyed = true;
                    }
                }
            }

            /// <summary>Determine whether the secret has been destroyed.</summary>
            /// <returns>true if it has been destroyed, false otherwise.</returns>
            public bool IsDestroyed()
            {
                return hasBeenDestroyed;
            }

            void CheckDestroyed()
            {
                if (IsDestroyed())
                {
                    throw new Exception("data has been destroyed");
                }
            }

        }

    }
}
