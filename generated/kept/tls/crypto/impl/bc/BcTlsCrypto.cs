using System;
using System.Collections.Generic;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement.Srp;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls.Crypto.Impl.BC
{
    partial class BcTlsCrypto
    {

        /// <summary>Create an AES-CCM AEAD cipher.</summary>
        /// <returns>The cipher.</returns>
        protected virtual CcmBlockCipher CreateAeadCipher_Aes_Ccm()
        {
            return CreateCcmMode(CreateAesEngine());
        }

        /// <summary>Create an AES-GCM AEAD cipher.</summary>
        /// <returns>The cipher.</returns>
        protected virtual IAeadCipher CreateAeadCipher_Aes_Gcm()
        {
            return CreateGcmMode(CreateAesEngine());
        }

        /// <summary>Create an ARIA-GCM AEAD cipher.</summary>
        /// <returns>The cipher.</returns>
        protected virtual IAeadCipher CreateAeadCipher_Aria_Gcm()
        {
            return CreateGcmMode(CreateAriaEngine());
        }

        /// <summary>Create a Camellia-GCM AEAD cipher.</summary>
        /// <returns>The cipher.</returns>
        protected virtual IAeadCipher CreateAeadCipher_Camellia_Gcm()
        {
            return CreateGcmMode(CreateCamelliaEngine());
        }

        /// <summary>Create an SM4-CCM AEAD cipher.</summary>
        /// <returns>The cipher.</returns>
        protected virtual CcmBlockCipher CreateAeadCipher_SM4_Ccm()
        {
            return CreateCcmMode(CreateSM4Engine());
        }

        /// <summary>Create an SM4-GCM AEAD cipher.</summary>
        /// <returns>The cipher.</returns>
        protected virtual IAeadCipher CreateAeadCipher_SM4_Gcm()
        {
            return CreateGcmMode(CreateSM4Engine());
        }
    }
}
