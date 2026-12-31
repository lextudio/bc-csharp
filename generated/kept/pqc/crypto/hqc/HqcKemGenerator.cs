using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    partial class HqcKemGenerator
    {

        private sealed class SecretWithEncapsulationImpl
            : ISecretWithEncapsulation
        {
            private volatile bool m_hasBeenDestroyed;

            private readonly byte[] m_sessionKey;
            private readonly byte[] m_cipherText;

            internal SecretWithEncapsulationImpl(byte[] sessionKey, byte[] cipherText)
            {
                m_sessionKey = sessionKey;
                m_cipherText = cipherText;
            }

            public byte[] Secret {
            	get {
	                CheckDestroyed();
	                return Arrays.Clone(m_sessionKey);
	            }
            }

            public byte[] Encapsulation {
            	get {
	                CheckDestroyed();
	                return Arrays.Clone(m_cipherText);
	            }
            }

            public void Dispose()
            {
                if (!m_hasBeenDestroyed)
                {
                    Arrays.ZeroMemory(m_sessionKey);
                    Arrays.Clear(m_cipherText);
                    m_hasBeenDestroyed = true;
                }
                GC.SuppressFinalize(this);
            }

            public bool IsDestroyed() => m_hasBeenDestroyed;

            private void CheckDestroyed()
            {
                if (IsDestroyed())
                    throw new Exception("data has been destroyed");
            }
        }
    }
}
